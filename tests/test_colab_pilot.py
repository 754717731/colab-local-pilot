"""Automated zero-account unit & integration tests for Colab Local Pilot.

Verifies:
  1. ``colab-pilot.cmd doctor`` and ``--help`` across all subcommands return 0.
  2. Real ``google-colab-cli`` (``colab.exe``) executes cleanly inside ``_runtime``
     and uses ``IsolatedFileKeyring`` (never C:\\ or Windows Credential Vault).
  3. Real ``colab-monitor`` local web server starts via ``colab-pilot.cmd monitor``,
     serves HTTP 200 on ``/`` and ``/api/state``, and exits cleanly without orphans.
  4. Anti-ban rate limit (>=180s clamping), exponential backoff (5->8->12 min),
     403/DENYLISTED immediate circuit-breaker abort, nvidia-smi physical GPU check,
     anti-downgrade instant release, fallback switching, auto-exec + auto-stop,
     secret redaction (``***TOKEN***``), and zero-C:\\ write enforcement.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"
CMD_PATH = PROJECT_ROOT / "colab-pilot.cmd"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import colab_pilot as cp  # noqa: E402
from colab_pilot_keyring import (  # noqa: E402
    COLAB_SCOPE,
    IsolatedFileKeyring,
    ensure_fresh_credentials,
    inspect_auth_state,
    mask_email,
)


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _run_cmd(*args: str, timeout: float = 45.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["cmd.exe", "/c", str(CMD_PATH), *args],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


# ---------------------------------------------------------------------------
# 1. CLI & Real Upstream Integration Tests
# ---------------------------------------------------------------------------


def test_cli_doctor_and_all_subcommand_helps() -> None:
    res = _run_cmd("--help")
    assert res.returncode == 0, res.stderr
    assert "Colab Local Pilot" in res.stdout

    for subcmd in ("doctor", "login", "status", "watch", "monitor", "stop", "colab"):
        h = _run_cmd(subcmd, "--help")
        assert h.returncode == 0, f"{subcmd} --help failed: {h.stderr}"

    doc = _run_cmd("doctor")
    assert doc.returncode == 0, doc.stderr
    assert "PASS" in doc.stdout

    doc_json = _run_cmd("doctor", "--json")
    assert doc_json.returncode == 0, doc_json.stderr
    data = json.loads(doc_json.stdout)
    assert data["zero_c_drive_isolated"] is True
    assert data["google_colab_cli"]["ready"] is True
    assert data["google_colab_cli"]["oauth_config_bundled"] is True
    assert data["colab_monitor"]["ready"] is True
    assert data["keyring"]["isolated_ok"] is True
    assert not cp.is_c_drive_path(data["keyring"]["store_path"])


def test_real_google_colab_cli_and_isolated_home_and_keyring() -> None:
    paths = cp.ensure_runtime_dirs(PROJECT_ROOT)
    env = cp.build_isolated_env(PROJECT_ROOT)

    h = subprocess.run(
        [str(paths["colab_exe"]), "--help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=30,
    )
    assert h.returncode == 0, h.stderr
    assert "sessions" in h.stdout and "usage" in h.stdout

    v = subprocess.run(
        [str(paths["colab_exe"]), "version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=30,
    )
    assert v.returncode == 0, v.stderr
    assert "Version:" in v.stdout

    # Verify inside the venv subprocess that keyring & expanduser("~") stay strictly off C:\
    probe = subprocess.run(
        [
            str(paths["venv_python"]),
            "-c",
            (
                "import json, os, keyring; "
                "kr = keyring.get_keyring(); "
                "print(json.dumps({'home': os.path.expanduser('~'), "
                "'keyring_cls': type(kr).__name__, "
                "'store': str(getattr(kr, 'store_path', ''))}))"
            ),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=20,
    )
    assert probe.returncode == 0, probe.stderr
    info = json.loads(probe.stdout)
    assert not cp.is_c_drive_path(info["home"]), info
    assert "_runtime" in info["home"]
    assert info["keyring_cls"] == "IsolatedFileKeyring", info
    assert not cp.is_c_drive_path(info["store"]), info
    assert "_runtime" in info["store"]


def test_real_colab_monitor_web_server_http_200_and_clean_shutdown() -> None:
    port = _free_local_port()
    proc = subprocess.Popen(
        [
            "cmd.exe",
            "/c",
            str(CMD_PATH),
            "monitor",
            "--port",
            str(port),
            "--host",
            "127.0.0.1",
            "--no-api",
        ],
        cwd=str(PROJECT_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        # Bypass any local HTTP proxy for loopback check
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.time() + 20.0
        last_err: Exception | None = None
        html_ok = False
        html_body = ""
        api_data: dict | None = None

        while time.time() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=5)
                pytest.fail(f"monitor exited prematurely ({proc.returncode}): {out}\n{err}")
            try:
                with opener.open(f"http://127.0.0.1:{port}/", timeout=2.0) as resp:
                    if resp.status == 200 and "text/html" in (resp.headers.get("Content-Type") or ""):
                        html_body = resp.read().decode("utf-8", errors="replace")
                        html_ok = True
                with opener.open(f"http://127.0.0.1:{port}/api/state", timeout=2.0) as resp:
                    if resp.status == 200:
                        server_hdr = resp.headers.get("Server") or ""
                        assert server_hdr.startswith("colab-monitor/")
                        api_data = json.loads(resp.read().decode("utf-8"))
                if html_ok and api_data is not None:
                    break
            except Exception as exc:
                last_err = exc
                time.sleep(0.35)

        assert html_ok, f"Dashboard HTML failed to return 200: {last_err}"
        assert "Colab 算力监控" in html_body
        assert "剩余算力点" in html_body
        assert "每小时耗点速度" in html_body
        assert api_data is not None, f"Dashboard /api/state failed: {last_err}"
        assert "insights" in api_data
        assert api_data.get("pilot", {}).get("locale") == "zh-CN"
        # Ensure all monitor data paths are strictly inside _runtime and never on C:\
        cfg = api_data["config"]
        assert not cp.is_c_drive_path(cfg["history_dir"])
        assert not cp.is_c_drive_path(cfg["usage_log"])
        for p in cfg["sessions_paths"]:
            assert not cp.is_c_drive_path(p)
        for d in cfg["log_dirs"]:
            assert not cp.is_c_drive_path(d)
    finally:
        # Kill entire process tree on Windows so no orphan python.exe survives
        subprocess.run(
            ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
            capture_output=True,
            timeout=10,
        )
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


# ---------------------------------------------------------------------------
# 2. Anti-Ban Rate Limit, Backoff, Risk Abort & Anti-Downgrade Mock Tests
# ---------------------------------------------------------------------------


def _make_isolated_tmp_root(tmp_path: Path) -> Path:
    # pytest tmp_path may be redirected via TMP under D:\..., assert it is not on C:\
    root = tmp_path / "pilot_sandbox"
    if cp.is_c_drive_path(root):
        root = PROJECT_ROOT / "_runtime" / "tmp" / f"pytest_{os.getpid()}_{time.time_ns()}"
    root.mkdir(parents=True, exist_ok=True)
    return root


def test_watch_interval_clamped_to_180s_and_backoff_ladder(tmp_path: Path) -> None:
    root = _make_isolated_tmp_root(tmp_path)
    sleeps: list[float] = []
    logs: list[str] = []

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        return cp.CmdResult(
            returncode=1,
            stdout="",
            stderr="[colab] Backend returned HTTP 503 while allocating A100: capacity temporarily unavailable",
        )

    runner = cp.WatchRunner(
        gpu="A100",
        interval_sec=30,  # Below 180s red line!
        max_attempts=4,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=sleeps.append,
        jitter_fn=lambda lo, hi: 20,  # Deterministic +20s jitter
        log_fn=logs.append,
    )
    rc = runner.run()
    assert rc == cp.EXIT_MAX_ATTEMPTS
    assert runner.interval_clamped is True
    assert runner.interval_sec == 180
    assert any("防封号保护" in line for line in logs)
    # 4 attempts -> 3 waits following 5m(300) -> 8m(480) -> 12m(720), each + 20s jitter
    assert sleeps == [320, 500, 740]

    ws = json.loads(runner.status_file.read_text(encoding="utf-8"))
    assert ws["state"] == "max_attempts_reached"
    assert ws["interval_sec"] == 180
    assert ws["interval_clamped"] is True


def test_watch_risk_control_403_denylisted_immediate_abort(tmp_path: Path) -> None:
    root = _make_isolated_tmp_root(tmp_path)
    calls: list[list[str]] = []
    sleeps: list[float] = []

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        calls.append(list(cmd))
        return cp.CmdResult(
            returncode=1,
            stdout="",
            stderr="HTTP 403 Forbidden: DENYLISTED account access denied",
        )

    runner = cp.WatchRunner(
        gpu="A100",
        interval_sec=240,
        max_attempts=10,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=sleeps.append,
        jitter_fn=lambda lo, hi: 15,
        log_fn=lambda _: None,
    )
    rc = runner.run()
    assert rc == cp.EXIT_RISK_ABORT
    assert len(calls) == 1, "Must abort immediately on 403/DENYLISTED without retrying"
    assert sleeps == [], "Must NOT sleep/retry after risk-control circuit breaker"

    ws = json.loads(runner.status_file.read_text(encoding="utf-8"))
    assert ws["state"] == "risk_control_aborted"
    assert ws["last_error_kind"] == "risk_control"


def test_watch_downgrade_instant_stop_then_true_a100_exec_and_autostop(tmp_path: Path) -> None:
    root = _make_isolated_tmp_root(tmp_path)
    script = root / "train_smoke.py"
    script.write_text("print('training ok')\n", encoding="utf-8")

    actions: list[str] = []
    sleeps: list[float] = []
    new_call_count = 0

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        nonlocal new_call_count
        sub = cmd[1]
        actions.append(sub)
        if sub == "new":
            new_call_count += 1
            return cp.CmdResult(returncode=0, stdout="[colab] Session READY.\n", stderr="")
        if sub == "exec" and input_text and "nvidia-smi" in input_text:
            # First attempt downgraded to T4; second attempt gives real A100!
            if new_call_count == 1:
                return cp.CmdResult(returncode=0, stdout="Tesla T4, 15360 MiB\n", stderr="")
            return cp.CmdResult(returncode=0, stdout="NVIDIA A100-SXM4-40GB, 40960 MiB\n", stderr="")
        if sub == "exec" and "-f" in cmd:
            return cp.CmdResult(
                returncode=0,
                stdout="epoch=1 loss=0.123 Bearer ya29.a0AfB_secret_token_987654321\n",
                stderr="",
            )
        if sub == "stop":
            return cp.CmdResult(returncode=0, stdout="[colab] Session terminated.\n", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    logs: list[str] = []
    runner = cp.WatchRunner(
        gpu="A100",
        session_name="unit-a100",
        interval_sec=240,
        max_attempts=5,
        exec_script=str(script),
        auto_stop=True,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=sleeps.append,
        jitter_fn=lambda lo, hi: 25,
        log_fn=logs.append,
    )
    rc = runner.run()
    assert rc == cp.EXIT_OK
    # Sequence: new(1) -> exec(nvidia-smi T4) -> stop(downgrade!) -> sleep -> new(2) -> exec(nvidia-smi A100) -> exec(script) -> stop(auto-stop)
    assert actions == ["new", "exec", "stop", "new", "exec", "exec", "stop"]
    assert len(sleeps) == 1 and sleeps[0] == 325  # 300s backoff + 25s jitter

    # Check watch_status.json and exec log for secret redaction
    ws_text = runner.status_file.read_text(encoding="utf-8")
    assert "ya29.a0AfB_secret_token_987654321" not in ws_text
    ws = json.loads(ws_text)
    assert ws["state"] == "completed"
    assert ws["assigned_gpu"] == "A100"
    assert ws["nvidia_smi"]["memory_mib"] == 40960

    exec_log = (root / "_runtime" / "logs" / "unit-a100_exec.log").read_text(encoding="utf-8")
    assert "ya29.a0AfB_secret_token_987654321" not in exec_log
    assert "***TOKEN***" in exec_log
    assert all("ya29.a0AfB_secret_token_987654321" not in line for line in logs)


def test_watch_fallback_gpu_after_primary_misses(tmp_path: Path) -> None:
    root = _make_isolated_tmp_root(tmp_path)
    requested_gpus: list[str] = []

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        sub = cmd[1]
        if sub == "new":
            gpu_arg = cmd[cmd.index("--gpu") + 1]
            requested_gpus.append(gpu_arg)
            if gpu_arg == "A100":
                return cp.CmdResult(returncode=1, stdout="", stderr="HTTP 503 Unavailable")
            return cp.CmdResult(returncode=0, stdout="[colab] Session READY.\n", stderr="")
        if sub == "exec" and input_text and "nvidia-smi" in input_text:
            return cp.CmdResult(returncode=0, stdout="NVIDIA L4, 23034 MiB\n", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    runner = cp.WatchRunner(
        gpu="A100",
        fallback="L4",
        fallback_after=2,
        interval_sec=180,
        max_attempts=5,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=lambda _: None,
        jitter_fn=lambda lo, hi: 15,
        log_fn=lambda _: None,
    )
    rc = runner.run()
    assert rc == cp.EXIT_OK
    assert requested_gpus == ["A100", "A100", "L4"]


# ---------------------------------------------------------------------------
# 3. Secret Redaction, Isolated Keyring & Zero-C:\ Policy Assertions
# ---------------------------------------------------------------------------


def test_secret_redaction_and_isolated_keyring_roundtrip(tmp_path: Path) -> None:
    raw = (
        'access="ya29.a0ARrdaM_FakeAccessToken123456" '
        'refresh="1//0gFakeRefreshTokenABCDEF123456" '
        'pat="ghp_FakeGitHubToken1234567890abcd" '
        '{"runtime_proxy_token": "proxy_secret_xyz98765"}'
    )
    cleaned = cp.redact_secrets(raw)
    assert "ya29." not in cleaned
    assert "1//0gFake" not in cleaned
    assert "ghp_Fake" not in cleaned
    assert "proxy_secret_xyz98765" not in cleaned
    assert cleaned.count("***TOKEN***") >= 4

    root = _make_isolated_tmp_root(tmp_path)
    auth_dir = root / "_runtime" / "auth"
    kr = IsolatedFileKeyring(auth_dir=auth_dir)
    fake_payload = json.dumps(
        {
            "token": "ya29.a0FakeTestToken000000",
            "refresh_token": "1//0gFakeRefresh000000",
            "client_id": "764086051850-example.apps.googleusercontent.com",
            "scopes": ["openid", "https://www.googleapis.com/auth/colaboratory"],
            "expiry": "2099-01-01T00:00:00Z",
        }
    )
    kr.set_password("google-colab-cli", "oauth_token", fake_payload)
    assert kr.get_password("google-colab-cli", "oauth_token") == fake_payload

    state = inspect_auth_state(auth_dir)
    assert state["bound"] is True
    assert state["has_refresh_token"] is True
    assert state["expired"] is False
    # Inspect output MUST never contain raw tokens
    state_json = json.dumps(state)
    assert "ya29.a0FakeTestToken000000" not in state_json
    assert "1//0gFakeRefresh000000" not in state_json

    kr.delete_password("google-colab-cli", "oauth_token")
    assert kr.get_password("google-colab-cli", "oauth_token") is None


def test_zero_c_drive_guard_rejects_c_paths() -> None:
    assert cp.is_c_drive_path("C:\\Users\\Aurora\\test") is True
    assert cp.is_c_drive_path("c:/temp/file.json") is True
    assert cp.is_c_drive_path(PROJECT_ROOT) is False

    with pytest.raises(RuntimeError, match="Zero-C-drive"):
        cp.runtime_paths(Path("C:/colab_pilot_forbidden"))

    with pytest.raises(RuntimeError, match="C: drive"):
        cp.write_json_atomic(Path("C:/tmp_forbidden.json"), {"a": 1})

    with pytest.raises(RuntimeError, match="C: drive"):
        IsolatedFileKeyring(auth_dir=Path("C:/Users/Aurora/auth")).store_path


def test_oauth_scope_detection_and_email_masking(tmp_path: Path) -> None:
    assert mask_email("alice.researcher@gmail.com") == "al***@gmail.com"
    assert mask_email("ab@example.com") == "a***@example.com"
    assert mask_email(None) is None

    root = _make_isolated_tmp_root(tmp_path)
    auth_dir = root / "_runtime" / "auth"
    kr = IsolatedFileKeyring(auth_dir=auth_dir)

    # Partial consent missing colaboratory scope -> detected immediately
    partial_payload = json.dumps(
        {
            "token": "ya29.a0FakePartialToken111111",
            "refresh_token": "1//0gFakePartialRefresh111111",
            "client_id": "764086051850-example.apps.googleusercontent.com",
            "scopes": ["openid", "https://www.googleapis.com/auth/userinfo.email"],
            "expiry": "2099-01-01T00:00:00Z",
        }
    )
    kr.set_password("google-colab-cli", "oauth_token", partial_payload)
    partial_state = inspect_auth_state(auth_dir)
    assert partial_state["bound"] is True
    assert partial_state["has_colab_scope"] is False
    assert partial_state["scopes_complete"] is False
    assert COLAB_SCOPE in partial_state["missing_required_scopes"]

    # Complete consent with colaboratory scope
    full_payload = json.dumps(
        {
            "token": "ya29.a0FakeFullToken222222",
            "refresh_token": "1//0gFakeFullRefresh222222",
            "client_id": "764086051850-example.apps.googleusercontent.com",
            "scopes": ["openid", "https://www.googleapis.com/auth/userinfo.email", COLAB_SCOPE],
            "expiry": "2099-01-01T00:00:00Z",
        }
    )
    kr.set_password("google-colab-cli", "oauth_token", full_payload)
    full_state = inspect_auth_state(auth_dir)
    assert full_state["has_colab_scope"] is True
    assert full_state["scopes_complete"] is True
    assert full_state["missing_required_scopes"] == []


def test_silent_refresh_token_persistence_atomic_writeback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt

    from google.oauth2.credentials import Credentials

    root = _make_isolated_tmp_root(tmp_path)
    auth_dir = root / "_runtime" / "auth"
    kr = IsolatedFileKeyring(auth_dir=auth_dir)

    expired_payload = json.dumps(
        {
            "token": "ya29.a0ExpiredTokenOld000000",
            "refresh_token": "1//0gPersistentRefresh999999",
            "token_uri": "https://oauth2.googleapis.com/token",
            "client_id": "764086051850-example.apps.googleusercontent.com",
            "client_secret": "fake-client-secret-value",
            "scopes": ["openid", COLAB_SCOPE],
            "expiry": "2020-01-01T00:00:00Z",
        }
    )
    kr.set_password("google-colab-cli", "oauth_token", expired_payload)
    assert inspect_auth_state(auth_dir)["expired"] is True

    def fake_refresh(self, request):
        self.token = "ya29.a0FreshRotatedToken888888"
        self.expiry = dt.datetime(2099, 6, 1, 0, 0, 0)

    monkeypatch.setattr(Credentials, "refresh", fake_refresh)
    creds, refreshed, err = ensure_fresh_credentials(
        auth_dir,
        min_ttl_seconds=120,
        request_factory=lambda: object(),
    )
    assert err is None
    assert refreshed is True
    assert creds is not None and creds.token == "ya29.a0FreshRotatedToken888888"

    # Verify atomic write-back persisted into oauth_keyring.json
    saved_raw = kr.get_password("google-colab-cli", "oauth_token")
    assert saved_raw is not None
    saved = json.loads(saved_raw)
    assert saved["token"] == "ya29.a0FreshRotatedToken888888"
    assert saved["refresh_token"] == "1//0gPersistentRefresh999999"

    state = inspect_auth_state(auth_dir)
    assert state["expired"] is False
    assert "ya29.a0FreshRotatedToken888888" not in json.dumps(state)


def test_monitor_daemon_start_and_stop_lifecycle() -> None:
    port = _free_local_port()
    try:
        start_res = _run_cmd("monitor", "--daemon", "--port", str(port), "--host", "127.0.0.1", "--no-api")
        assert start_res.returncode == 0, start_res.stderr + start_res.stdout
        assert "后台常驻启动" in start_res.stdout

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/api/state", timeout=3.0) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["pilot"]["locale"] == "zh-CN"
            assert not cp.is_c_drive_path(data["config"]["usage_log"])
    finally:
        stop_res = _run_cmd("monitor", "--stop", "--port", str(port), "--host", "127.0.0.1")
        assert stop_res.returncode == 0, stop_res.stderr + stop_res.stdout
        assert not cp.check_tcp_port("127.0.0.1", port, timeout=0.3)


# ---------------------------------------------------------------------------
# 4. Monitor Watch API, CSRF Protection, Duplicate Guard & Desktop Alert Tests
# ---------------------------------------------------------------------------


def _http_post_json(
    url: str,
    payload: dict | None = None,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    import urllib.error

    body = json.dumps(payload or {}).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=8.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw)
        except Exception:
            data = {"raw": raw}
        return exc.code, data


def test_monitor_watch_api_csrf_clamping_and_dry_run_closed_loop(tmp_path: Path) -> None:
    import threading
    import urllib.error

    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)
    watch_status = root / "_runtime" / "logs" / "watch_status.json"
    sessions_file = root / "_runtime" / "home" / ".config" / "colab-cli" / "sessions.json"
    history_dir = root / "_runtime" / "home" / ".config" / "colab-cli" / "history"
    usage_log_file = root / "_runtime" / "home" / ".config" / "colab-monitor" / "usage.jsonl"
    for p in (watch_status.parent, sessions_file.parent, history_dir, usage_log_file.parent):
        p.mkdir(parents=True, exist_ok=True)

    mgr = cpm.WatchProcessManager(watch_status_path=watch_status, root_dir=root)
    app = cpm.PilotDashboard(
        poller=None,
        sessions_path=str(sessions_file),
        history_dir=str(history_dir),
        log_files=[],
        log_dirs=[str(watch_status.parent)],
        usage_log=cpm.UsageLog(str(usage_log_file)),
        auth=None,
        watch_status_path=watch_status,
        auth_dir=root / "_runtime" / "auth",
        runtime_dir=root / "_runtime",
        watch_manager=mgr,
    )

    # Binding 0.0.0.0 MUST be strictly rejected
    with pytest.raises(ValueError, match="loopback"):
        cpm.make_pilot_server(app, "0.0.0.0", _free_local_port())

    port = _free_local_port()
    server = cpm.make_pilot_server(app, "127.0.0.1", port)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"

        # 1) CSRF: missing custom X-Colab-Pilot-Request header -> 403
        st_no_hdr, d_no_hdr = _http_post_json(
            f"{base}/api/watch/start",
            {"gpu": "A100", "dry_run": True},
            headers={"Origin": base},
        )
        assert st_no_hdr == 403, d_no_hdr

        # 2) CSRF: evil external Origin even with header -> 403
        st_evil, d_evil = _http_post_json(
            f"{base}/api/watch/start",
            {"gpu": "A100", "dry_run": True},
            headers={"Origin": "https://evil.example.com", "X-Colab-Pilot-Request": "1"},
        )
        assert st_evil == 403, d_evil

        # 3) CSRF: OPTIONS preflight rejected with 403 (no CORS allowed)
        opt_req = urllib.request.Request(
            f"{base}/api/watch/start",
            headers={"Origin": "https://evil.example.com"},
            method="OPTIONS",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with pytest.raises(urllib.error.HTTPError) as opt_exc:
            opener.open(opt_req, timeout=5.0)
        assert opt_exc.value.code == 403

        # 4) Valid local POST with interval_sec=45 (<180s) & dry_run=True -> clamped to 180s and completes cleanly
        st_ok, d_ok = _http_post_json(
            f"{base}/api/watch/start",
            {
                "gpu": "A100",
                "fallback": "L4",
                "high_mem": True,
                "interval_sec": 45,
                "max_attempts": 10,
                "desktop_notify": False,
                "dry_run": True,
            },
            headers={"Origin": base, "X-Colab-Pilot-Request": "1"},
        )
        assert st_ok == 200, d_ok
        assert d_ok["ok"] is True
        assert d_ok["interval_sec"] == 180
        assert d_ok["interval_clamped"] is True
        assert d_ok["dry_run"] is True

        # Wait briefly for isolated dry-run watch_status.json to settle
        deadline = time.time() + 5.0
        state_data = {}
        while time.time() < deadline:
            with opener.open(f"{base}/api/state", timeout=3.0) as resp:
                state_data = json.loads(resp.read().decode("utf-8"))
            if state_data.get("watcher", {}).get("state") == "dry_run_ok":
                break
            time.sleep(0.15)

        assert state_data["watcher"]["state"] == "dry_run_ok"
        assert state_data["watcher"]["requested_gpu"] == "A100"
        assert state_data["watcher"]["fallback_gpu"] == "L4"
        assert state_data["watcher"]["interval_sec"] == 180
        assert state_data["watcher"]["interval_clamped"] is True
        assert state_data["watcher"]["running"] is False

        # 5) Invalid GPU -> 400
        st_bad, _ = _http_post_json(
            f"{base}/api/watch/start",
            {"gpu": "RTX9999", "dry_run": True},
            headers={"Origin": base, "X-Colab-Pilot-Request": "1"},
        )
        assert st_bad == 400
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=3.0)


def test_monitor_watch_duplicate_start_guard_and_safe_stop(tmp_path: Path) -> None:
    import threading

    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)
    watch_status = root / "_runtime" / "logs" / "watch_status.json"
    sessions_file = root / "_runtime" / "home" / ".config" / "colab-cli" / "sessions.json"
    history_dir = root / "_runtime" / "home" / ".config" / "colab-cli" / "history"
    usage_log_file = root / "_runtime" / "home" / ".config" / "colab-monitor" / "usage.jsonl"
    for p in (watch_status.parent, sessions_file.parent, history_dir, usage_log_file.parent):
        p.mkdir(parents=True, exist_ok=True)

    spawned_cmds: list[list[str]] = []
    terminated_pids: list[int] = []

    class FakeProc:
        def __init__(self, pid: int) -> None:
            self.pid = pid
            self._alive = True

        def poll(self):
            return None if self._alive else 0

        def wait(self, timeout=None):
            self._alive = False
            return 0

    fake_holder: list[FakeProc] = []

    def fake_popen(cmd, **kwargs):
        spawned_cmds.append(list(cmd))
        p = FakeProc(pid=54321)
        fake_holder.append(p)
        return p

    def fake_terminate(pid: int) -> None:
        terminated_pids.append(pid)
        for p in fake_holder:
            if p.pid == pid:
                p._alive = False

    mgr = cpm.WatchProcessManager(
        watch_status_path=watch_status,
        root_dir=root,
        popen_fn=fake_popen,
        terminate_fn=fake_terminate,
    )
    app = cpm.PilotDashboard(
        poller=None,
        sessions_path=str(sessions_file),
        history_dir=str(history_dir),
        log_files=[],
        log_dirs=[str(watch_status.parent)],
        usage_log=cpm.UsageLog(str(usage_log_file)),
        auth=None,
        watch_status_path=watch_status,
        auth_dir=root / "_runtime" / "auth",
        runtime_dir=root / "_runtime",
        watch_manager=mgr,
    )

    port = _free_local_port()
    server = cpm.make_pilot_server(app, "127.0.0.1", port)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        hdrs = {"Origin": base, "X-Colab-Pilot-Request": "1"}

        # First start succeeds
        st1, d1 = _http_post_json(
            f"{base}/api/watch/start",
            {"gpu": "H100", "interval_sec": 240, "max_attempts": 15, "desktop_notify": True},
            headers=hdrs,
        )
        assert st1 == 200, d1
        assert d1["ok"] is True
        assert d1["pid"] == 54321
        assert d1["watcher"]["running"] is True
        assert len(spawned_cmds) == 1
        assert "--desktop-notify" in spawned_cmds[0]

        # Second start while active MUST be rejected with 409 Conflict
        st2, d2 = _http_post_json(
            f"{base}/api/watch/start",
            {"gpu": "A100", "interval_sec": 240},
            headers=hdrs,
        )
        assert st2 == 409, d2
        assert d2["ok"] is False
        assert len(spawned_cmds) == 1, "Duplicate start must not spawn a second watcher process"

        # Stop terminates ONLY local watcher PID and marks watch_status.json as cancelled
        st_stop, d_stop = _http_post_json(f"{base}/api/watch/stop", {}, headers=hdrs)
        assert st_stop == 200, d_stop
        assert d_stop["ok"] is True
        assert d_stop["stopped"] is True
        assert d_stop["pid"] == 54321
        assert terminated_pids == [54321]
        assert d_stop["watcher"]["running"] is False
        assert d_stop["watcher"]["state"] == "cancelled"

        saved = json.loads(watch_status.read_text(encoding="utf-8"))
        assert saved["state"] == "cancelled"
        assert "手动停止蹲卡" in saved["last_message"]
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=3.0)


def test_watch_desktop_notify_toggle_on_gpu_acquired(tmp_path: Path) -> None:
    root = _make_isolated_tmp_root(tmp_path)

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        sub = cmd[1]
        if sub == "new":
            return cp.CmdResult(returncode=0, stdout="[colab] Session READY.\n", stderr="")
        if sub == "exec" and input_text and "nvidia-smi" in input_text:
            return cp.CmdResult(returncode=0, stdout="NVIDIA A100-SXM4-40GB, 40960 MiB\n", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    # 1) desktop_notify=True -> triggers desktop alert callback & writes acquired_event_id
    alerts_on: list[tuple[str, str]] = []
    runner_on = cp.WatchRunner(
        gpu="A100",
        session_name="notify-on-a100",
        interval_sec=240,
        max_attempts=2,
        desktop_notify=True,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=lambda _: None,
        jitter_fn=lambda lo, hi: 20,
        log_fn=lambda _: None,
        desktop_notify_fn=lambda title, body: alerts_on.append((title, body)),
    )
    assert runner_on.run() == cp.EXIT_OK
    assert len(alerts_on) == 1
    assert "抢卡成功" in alerts_on[0][0]
    assert "A100" in alerts_on[0][1]
    assert "notify-on-a100" in alerts_on[0][1]

    ws_on = json.loads(runner_on.status_file.read_text(encoding="utf-8"))
    assert ws_on["assigned_gpu"] == "A100"
    assert ws_on["acquired_event_id"] and ws_on["acquired_event_id"].startswith("acq-")
    assert ws_on["acquired_at"] is not None

    # 2) desktop_notify=False -> skips desktop alert callback, still records acquired_event_id
    alerts_off: list[tuple[str, str]] = []
    runner_off = cp.WatchRunner(
        gpu="A100",
        session_name="notify-off-a100",
        interval_sec=240,
        max_attempts=2,
        desktop_notify=False,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=lambda _: None,
        jitter_fn=lambda lo, hi: 20,
        log_fn=lambda _: None,
        desktop_notify_fn=lambda title, body: alerts_off.append((title, body)),
    )
    assert runner_off.run() == cp.EXIT_OK
    assert alerts_off == []
    ws_off = json.loads(runner_off.status_file.read_text(encoding="utf-8"))
    assert ws_off["acquired_event_id"] and ws_off["acquired_event_id"].startswith("acq-")
