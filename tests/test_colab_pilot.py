"""Automated zero-account unit & integration tests for Colab Local Pilot.

Verifies:
  1. ``colab-pilot.cmd doctor`` and ``--help`` across all subcommands return 0.
  2. Real ``google-colab-cli`` (``colab.exe``) executes cleanly inside ``_runtime``
     and uses ``IsolatedFileKeyring`` (never C:\\ or Windows Credential Vault).
  3. Real ``colab-monitor`` local web server starts via ``colab-pilot.cmd monitor``,
     serves HTTP 200 on ``/`` and ``/api/state``, and exits cleanly without orphans.
  4. Anti-ban rate limit (>=120s floor, strict 120~180s per-round random wait on routine 503),
     HTTP 429 rate-limit backoff (240~300s), 403/DENYLISTED immediate circuit-breaker abort,
     nvidia-smi physical GPU check, anti-downgrade instant release, fallback switching,
     auto-exec + auto-stop, secret redaction (``***TOKEN***``), and zero-C:\\ write enforcement.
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

    for subcmd in ("doctor", "login", "status", "watch", "monitor", "stop", "colab", "autostart", "job", "queue", "adopt", "host-bundle"):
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


def test_watch_interval_clamped_to_120s_and_random_backoff_windows(tmp_path: Path) -> None:
    root = _make_isolated_tmp_root(tmp_path)
    sleeps: list[float] = []
    logs: list[str] = []
    seen_envs: list[dict[str, str]] = []
    seen_timeouts: list[float | None] = []

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        seen_envs.append(dict(env))
        seen_timeouts.append(timeout)
        return cp.CmdResult(
            returncode=1,
            stdout="",
            stderr="[colab] Backend returned HTTP 503 while allocating A100: capacity temporarily unavailable",
        )

    runner = cp.WatchRunner(
        gpu="A100",
        min_interval_sec=30,  # Below 120s red line!
        max_interval_sec=180,
        max_attempts=5,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=sleeps.append,
        uniform_fn=lambda lo, hi: (lo + hi) / 2.0 + 3.4,  # Deterministic mid-window float
        log_fn=logs.append,
    )
    rc = runner.run()
    assert rc == cp.EXIT_MAX_ATTEMPTS
    assert runner.interval_clamped is True
    assert runner.min_interval_sec == 120
    assert runner.max_interval_sec == 180
    assert any("防封号保护" in line for line in logs)
    # Every colab new invocation MUST disable hidden retries & cap request/subprocess timeout
    assert len(seen_envs) == 5
    for e in seen_envs:
        assert e.get("COLAB_CLI_ASSIGN_RETRIES") == "0"
        assert e.get("COLAB_CLI_REQUEST_TIMEOUT") == "75"
    assert all(t == 150.0 for t in seen_timeouts)

    # 5 consecutive 503 attempts -> all 4 waits MUST stay strictly inside [120, 180] (no 5-min inflation)
    assert sleeps == [153.4, 153.4, 153.4, 153.4]
    assert all(120.0 <= s <= 180.0 for s in sleeps)

    ws = json.loads(runner.status_file.read_text(encoding="utf-8"))
    assert ws["state"] == "max_attempts_reached"
    assert ws["min_interval_sec"] == 120
    assert ws["max_interval_sec"] == 180
    assert ws["interval_clamped"] is True
    assert ws["consecutive_capacity_errors"] == 5
    assert ws["next_wait_window"] == [120, 180]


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
        min_interval_sec=120,
        max_interval_sec=180,
        max_attempts=5,
        exec_script=str(script),
        auto_stop=True,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=sleeps.append,
        uniform_fn=lambda lo, hi: 146.5,
        log_fn=logs.append,
    )
    rc = runner.run()
    assert rc == cp.EXIT_OK
    # Sequence: new(1) -> exec(nvidia-smi T4) -> stop(downgrade!) -> sleep -> new(2) -> exec(nvidia-smi A100) -> exec(script) -> stop(auto-stop)
    assert actions == ["new", "exec", "stop", "new", "exec", "exec", "stop"]
    assert len(sleeps) == 1 and sleeps[0] == 146.5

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
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"{base}/api/state", timeout=3.0) as resp:
            init_state = json.loads(resp.read().decode("utf-8"))
        csrf_tok = init_state["csrf_token"]
        assert isinstance(csrf_tok, str) and len(csrf_tok) >= 24

        # 1) CSRF: missing custom X-Colab-Pilot-Request or X-Colab-Pilot-CSRF header -> 403
        st_no_hdr, d_no_hdr = _http_post_json(
            f"{base}/api/watch/start",
            {"gpu": "A100", "dry_run": True},
            headers={"Origin": base},
        )
        assert st_no_hdr == 403, d_no_hdr

        st_no_csrf, d_no_csrf = _http_post_json(
            f"{base}/api/watch/start",
            {"gpu": "A100", "dry_run": True},
            headers={"Origin": base, "X-Colab-Pilot-Request": "1"},
        )
        assert st_no_csrf == 403, d_no_csrf

        # 2) CSRF: evil external Origin even with valid CSRF token -> 403
        st_evil, d_evil = _http_post_json(
            f"{base}/api/watch/start",
            {"gpu": "A100", "dry_run": True},
            headers={"Origin": "https://evil.example.com", "X-Colab-Pilot-Request": "1", "X-Colab-Pilot-CSRF": csrf_tok},
        )
        assert st_evil == 403, d_evil

        # 3) CSRF: OPTIONS preflight rejected with 403 (no CORS allowed)
        opt_req = urllib.request.Request(
            f"{base}/api/watch/start",
            headers={"Origin": "https://evil.example.com"},
            method="OPTIONS",
        )
        with pytest.raises(urllib.error.HTTPError) as opt_exc:
            opener.open(opt_req, timeout=5.0)
        assert opt_exc.value.code == 403

        # 4) Valid local POST with min_interval_sec=45 (<120s) & dry_run=True -> clamped to 120~180s and completes cleanly
        st_ok, d_ok = _http_post_json(
            f"{base}/api/watch/start",
            {
                "gpu": "A100",
                "fallback": "L4",
                "high_mem": True,
                "min_interval_sec": 45,
                "max_interval_sec": 180,
                "max_attempts": 10,
                "desktop_notify": False,
                "dry_run": True,
            },
            headers={"Origin": base, "X-Colab-Pilot-Request": "1", "X-Colab-Pilot-CSRF": csrf_tok},
        )
        assert st_ok == 200, d_ok
        assert d_ok["ok"] is True
        assert d_ok["min_interval_sec"] == 120
        assert d_ok["max_interval_sec"] == 180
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
        assert state_data["watcher"]["min_interval_sec"] == 120
        assert state_data["watcher"]["max_interval_sec"] == 180
        assert state_data["watcher"]["interval_clamped"] is True
        assert state_data["watcher"]["running"] is False

        # 5) Invalid GPU -> 400
        st_bad, _ = _http_post_json(
            f"{base}/api/watch/start",
            {"gpu": "RTX9999", "dry_run": True},
            headers={"Origin": base, "X-Colab-Pilot-Request": "1", "X-Colab-Pilot-CSRF": csrf_tok},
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
        hdrs = {"Origin": base, "X-Colab-Pilot-Request": "1", "X-Colab-Pilot-CSRF": app.csrf_token}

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


# ---------------------------------------------------------------------------
# 5. V3 Tests: pythonw Autostart, Lazy Sleep, Bundler, Offline Daemon, Queue & Guard
# ---------------------------------------------------------------------------


def test_autostart_hkcu_pythonw_command_and_lifecycle(tmp_path: Path) -> None:
    root = _make_isolated_tmp_root(tmp_path)
    (root / "_runtime" / "venv" / "Scripts").mkdir(parents=True, exist_ok=True)
    (root / "_runtime" / "venv" / "Scripts" / "pythonw.exe").write_bytes(b"")
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / "colab_pilot.py").write_text("# stub\n", encoding="utf-8")

    class FakeRegBackend:
        def __init__(self) -> None:
            self.store: dict[str, str] = {}

        def get_value(self, name: str) -> str | None:
            return self.store.get(name)

        def set_value(self, name: str, value: str) -> None:
            self.store[name] = value

        def delete_value(self, name: str) -> bool:
            return self.store.pop(name, None) is not None

    backend = FakeRegBackend()
    mgr = cp.AutostartManager(root_dir=root, backend=backend)

    st0 = mgr.status(port=8765)
    assert st0["enabled"] is False
    assert st0["zero_c_drive_files"] is True
    assert "pythonw.exe" in st0["expected_command"].lower()
    assert "--foreground-quiet" in st0["expected_command"]
    assert not cp.is_c_drive_path(st0["pythonw_path"])

    st_on = mgr.enable(port=8765)
    assert st_on["enabled"] is True
    assert st_on["windowless"] is True
    assert st_on["matches_expected"] is True
    assert backend.get_value(cp.AUTOSTART_VALUE_NAME) == st_on["expected_command"]

    st_off = mgr.disable(port=8765)
    assert st_off["enabled"] is False
    assert st_off["removed"] is True
    assert backend.get_value(cp.AUTOSTART_VALUE_NAME) is None


def test_lazy_sleep_mode_enters_zero_traffic_and_wakes_on_client() -> None:
    import threading

    import colab_pilot_monitor as cpm

    fake_now = [1000.0]
    stay_awake = [False]
    poll_calls = [0]

    class FakeBridge:
        def has_external_update(self) -> bool:
            return False

        def fetch_usage(self) -> dict:
            poll_calls[0] += 1
            return {"balance": 500.0, "rate_per_hour": 0.0, "assignments_count": 0}

        def fetch_assignments(self) -> list[dict]:
            return []

    poller = cpm.HotReloadApiPoller(
        FakeBridge(),  # type: ignore[arg-type]
        interval=60.0,
        idle_sleep_after_sec=180.0,
        should_stay_awake_fn=lambda: stay_awake[0],
        clock=lambda: fake_now[0],
    )

    # Not idle yet -> should NOT sleep
    assert poller.should_sleep() is False

    # Advance >180s with no active tasks -> MUST enter sleep
    fake_now[0] += 185.0
    assert poller.should_sleep() is True

    # If watcher / auto-stop guard / active job is running -> MUST stay awake
    stay_awake[0] = True
    assert poller.should_sleep() is False
    stay_awake[0] = False
    assert poller.should_sleep() is True

    # Run poller thread while already idle -> should sleep with ZERO fetch_usage calls
    stop = threading.Event()
    t = threading.Thread(target=poller.run, args=(stop,), daemon=True)
    t.start()
    try:
        deadline = time.time() + 3.0
        while time.time() < deadline and not poller.lazy_sleep_snapshot()["sleeping"]:
            time.sleep(0.05)
        assert poller.lazy_sleep_snapshot()["sleeping"] is True
        assert poll_calls[0] == 0, "Poller must make ZERO cloud calls while in Lazy Sleep Mode"

        # Browser opens /api/state -> touch_client wakes poller in milliseconds
        woke = poller.touch_client(wake_if_sleeping=True)
        assert woke is True
        deadline = time.time() + 3.0
        while time.time() < deadline and poll_calls[0] < 1:
            time.sleep(0.05)
        assert poll_calls[0] >= 1
        snap = poller.lazy_sleep_snapshot()
        assert snap["sleeping"] is False
        assert snap["wake_count"] == 1
    finally:
        stop.set()
        poller._wake_event.set()
        t.join(timeout=3.0)


def test_code_bundler_filters_secrets_caches_weights_and_generates_offline_daemon(tmp_path: Path) -> None:
    import tarfile

    import colab_pilot_jobs as cpj

    root = _make_isolated_tmp_root(tmp_path)
    proj = root / "sample_proj"
    proj.mkdir(parents=True)
    (proj / "train.py").write_text("print('hello train')\n", encoding="utf-8")
    (proj / "utils").mkdir()
    (proj / "utils" / "data.py").write_text("X = 1\n", encoding="utf-8")

    # Things that MUST be excluded
    (proj / ".env").write_text("SECRET=123\n", encoding="utf-8")
    (proj / "github_token.txt").write_text("ghp_1234567890abcdef1234567890\n", encoding="utf-8")
    (proj / "my_secret.json").write_text("{}\n", encoding="utf-8")
    (proj / "weights.safetensors").write_bytes(b"0" * 128)
    (proj / "big_blob.dat").write_bytes(b"x" * 2048)
    for bad_dir in (".git", "_hf_cache", "_tmp_cache", "_runtime", "node_modules", "__pycache__"):
        d = proj / bad_dir
        d.mkdir()
        (d / "junk.txt").write_text("ignore me\n", encoding="utf-8")

    out_tar = root / "_runtime" / "tmp" / "bundle_test.tar.gz"
    manifest = cpj.create_code_bundle(proj, "train.py", out_tar, max_file_bytes=1024)
    assert manifest.included_files == ["train.py", "utils/data.py"]
    assert len(manifest.skipped_files) >= 10

    with tarfile.open(out_tar, "r:gz") as tf:
        names = set(tf.getnames())
    assert names == {"train.py", "utils/data.py"}

    # Verify generated cloud offline daemon script contains all required V3 guarantees
    daemon_src = cpj.render_remote_daemon_script(
        job_id="job-unit-01",
        entry_rel="train.py",
        drive_dir="Colab_Shared/sample_proj",
        gh_repo="754717731/sample-sync",
        auto_stop=True,
    )
    assert "/content/pilot_cache" in daemon_src
    assert "Colab_Shared/sample_proj" in daemon_src
    assert "http.https://github.com/.extraheader=AUTHORIZATION: basic" in daemon_src
    assert "***TOKEN***" in daemon_src
    assert "os.sync()" in daemon_src
    assert "time.sleep(10)" in daemon_src
    assert "runtime.unassign()" in daemon_src

    # Verify JobManager dry-run and mocked live submit
    commands: list[list[str]] = []

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        commands.append(list(cmd))
        sub = cmd[1]
        if sub == "exec" and input_text and "detached_pid" in input_text:
            return cp.CmdResult(returncode=0, stdout='{"detached_pid": 9876, "job_id": "x"}\n', stderr="")
        if sub == "exec" and input_text and "ismount" in input_text:
            return cp.CmdResult(
                returncode=0,
                stdout='{"mounted": true, "verified": true, "probe_path": "/content/drive/MyDrive/Colab_Shared/unit_test/_mount_verified.json"}\n',
                stderr="",
            )
        return cp.CmdResult(returncode=0, stdout="OK\n", stderr="")

    jm = cpj.JobManager(root_dir=root, runner_fn=fake_runner)
    dry_rec = jm.submit(code_dir=proj, entry="train.py", gpu="A100", dry_run=True)
    assert dry_rec["state"] == "dry_run_ok"
    assert commands == []

    live_rec = jm.submit(
        code_dir=proj,
        entry="train.py",
        gpu="A100",
        session="existing-a100",
        drive_dir="Colab_Shared/unit_test",
        auto_stop=True,
        dry_run=False,
    )
    assert live_rec["state"] == "running"
    assert live_rec["detached_pid"] == 9876
    subs = [c[1] for c in commands]
    assert "new" not in subs  # Reused existing session
    assert subs.count("upload") == 2  # bundle + daemon
    assert "exec" in subs


def test_multi_agent_queue_manager_priority_and_cancel(tmp_path: Path) -> None:
    import colab_pilot_jobs as cpj

    root = _make_isolated_tmp_root(tmp_path)
    qm = cpj.QueueManager(root_dir=root)
    q1 = qm.add(agent="worker-codex", gpu="L4", project="proj-a", priority=3)
    q2 = qm.add(agent="worker-neon", gpu="A100", project="proj-b", priority=9)
    q3 = qm.add(agent="worker-claude", gpu="A100", project="proj-c", priority=5)

    items = qm.list_items(include_done=False)
    assert [i["id"] for i in items] == [q2["id"], q3["id"], q1["id"]]

    claimed = qm.claim_next(gpu="A100")
    assert claimed is not None and claimed["id"] == q2["id"]
    assert claimed["status"] == "running"

    cancelled = qm.cancel(q3["id"])
    assert cancelled is not None and cancelled["status"] == "cancelled"
    active = qm.list_items(include_done=False)
    assert [i["id"] for i in active] == [q2["id"], q1["id"]]


def test_monitor_v3_ops_apis_guard_orphan_protection_and_csrf(tmp_path: Path) -> None:
    import threading

    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)
    watch_status = root / "_runtime" / "logs" / "watch_status.json"
    sessions_file = root / "_runtime" / "home" / ".config" / "colab-cli" / "sessions.json"
    history_dir = root / "_runtime" / "home" / ".config" / "colab-cli" / "history"
    usage_log_file = root / "_runtime" / "home" / ".config" / "colab-monitor" / "usage.jsonl"
    for p in (watch_status.parent, sessions_file.parent, history_dir, usage_log_file.parent):
        p.mkdir(parents=True, exist_ok=True)

    proj = root / "mini_code"
    proj.mkdir()
    (proj / "train.py").write_text("print('ok')\n", encoding="utf-8")

    runner_calls: list[list[str]] = []

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        runner_calls.append(list(cmd))
        sub = cmd[1]
        if sub == "exec" and input_text and "nvidia-smi" in input_text:
            return cp.CmdResult(
                returncode=0,
                stdout="NVIDIA A100-SXM4-40GB, 18432 MiB, 40960 MiB, 92 %, 64\n",
                stderr="",
            )
        if sub == "exec" and input_text and "os.scandir" in input_text:
            return cp.CmdResult(
                returncode=0,
                stdout=json.dumps(
                    {
                        "ok": True,
                        "path": "/content",
                        "items": [
                            {"name": "checkpoints", "path": "/content/checkpoints", "is_dir": True, "size_bytes": 4096, "mtime": 1.0},
                            {"name": "metrics.json", "path": "/content/metrics.json", "is_dir": False, "size_bytes": 512, "mtime": 2.0},
                        ],
                    }
                ),
                stderr="",
            )
        if sub == "exec" and input_text and "dst_dir" in input_text:
            return cp.CmdResult(
                returncode=0,
                stdout=json.dumps({"ok": True, "saved_to": "/content/drive/MyDrive/Colab_Shared/demo/checkpoints.zip", "size_bytes": 4096}),
                stderr="",
            )
        if sub == "stop":
            return cp.CmdResult(returncode=0, stdout="[colab] Session terminated.\n", stderr="")
        return cp.CmdResult(returncode=0, stdout="OK\n", stderr="")

    guard = cpm.IdleGuardManager(root_dir=root)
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
        guard_manager=guard,
        runner_fn=fake_runner,
        root_dir=root,
    )

    port = _free_local_port()
    server = cpm.make_pilot_server(app, "127.0.0.1", port)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        hdrs = {"Origin": base, "X-Colab-Pilot-Request": "1", "X-Colab-Pilot-CSRF": app.csrf_token}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        # 1) CSRF must reject POST without custom header on new endpoints
        st_csrf, _ = _http_post_json(f"{base}/api/sessions/probe", {"session": "demo-a100"}, headers={"Origin": base})
        assert st_csrf == 403
        st_csrf2, _ = _http_post_json(f"{base}/api/sessions/stop", {"session": "demo-a100", "confirm": True, "confirm_target": "demo-a100"})
        assert st_csrf2 == 403

        # 2) Probe VRAM / GPU utilization / temperature
        st_p, d_p = _http_post_json(f"{base}/api/sessions/probe", {"session": "demo-a100"}, headers=hdrs)
        assert st_p == 200, d_p
        assert d_p["probe"]["memory_used_mib"] == 18432
        assert d_p["probe"]["memory_total_mib"] == 40960
        assert d_p["probe"]["utilization_gpu"] == 92
        assert d_p["probe"]["temperature_c"] == 64
        assert "满血训练中" in d_p["probe"]["verdict_zh"]

        # 3) Remote files listing + Drive transfer
        with opener.open(f"{base}/api/sessions/files?session=demo-a100&path=/content", timeout=5.0) as resp:
            files_data = json.loads(resp.read().decode("utf-8"))
        assert files_data["ok"] is True
        assert len(files_data["items"]) == 2

        st_tr, d_tr = _http_post_json(
            f"{base}/api/sessions/transfer-drive",
            {"session": "demo-a100", "remote_path": "/content/checkpoints", "drive_dir": "Colab_Shared/demo"},
            headers=hdrs,
        )
        assert st_tr == 200 and d_tr["ok"] is True
        assert "Colab_Shared/demo" in d_tr["saved_to"]

        # 4) Stop requires explicit secondary confirmation!
        st_unconf, _ = _http_post_json(f"{base}/api/sessions/stop", {"session": "demo-a100"}, headers=hdrs)
        assert st_unconf == 400
        assert not any(c[1] == "stop" for c in runner_calls)

        st_conf, d_conf = _http_post_json(
            f"{base}/api/sessions/stop",
            {"session": "demo-a100", "confirm": True, "confirm_target": "demo-a100"},
            headers=hdrs,
        )
        assert st_conf == 200 and d_conf["ok"] is True and d_conf["stopped"] == "demo-a100"

        # 5) Dry-run offline job submission via API
        st_job, d_job = _http_post_json(
            f"{base}/api/jobs/submit",
            {"code_dir": str(proj), "entry": "train.py", "gpu": "A100", "dry_run": True},
            headers=hdrs,
        )
        assert st_job == 200 and d_job["ok"] is True and d_job["job"]["state"] == "dry_run_ok"

        # 6) Guard config update & ORPHAN protection test
        # Default must be safe alert_only + protect_orphan_sessions=True
        assert guard.get_config()["idle_action"] == "alert_only"
        assert guard.get_config()["protect_orphan_sessions"] is True

        st_g, d_g = _http_post_json(
            f"{base}/api/guard/config",
            {
                "low_balance_alert_enabled": True,
                "low_balance_threshold": 300,
                "idle_guard_enabled": True,
                "idle_minutes_threshold": 10,
                "idle_action": "auto_stop",
                "protect_orphan_sessions": True,
            },
            headers=hdrs,
        )
        assert st_g == 200 and d_g["ok"] is True
        assert guard.config_path.exists()

        stopped_by_guard: list[str] = []
        alerts_by_guard: list[tuple[str, str]] = []
        events = guard.evaluate(
            usage={"balance": 150.0, "rate_per_hour": 9.59},
            sessions=[
                {
                    "name": None,
                    "endpoint": "gpu-a100-s-ass1c0-3y4n554gi6in",
                    "status": "orphan",
                    "metrics": {"idle_s": 3600},
                },
                {
                    "name": "managed-l4",
                    "endpoint": "gpu-l4-managed",
                    "status": "idle",
                    "metrics": {"idle_s": 1800},
                },
            ],
            probes={
                "gpu-a100-s-ass1c0-3y4n554gi6in": {"utilization_gpu": 0},
                "managed-l4": {"utilization_gpu": 0},
            },
            stop_session_fn=lambda k: (stopped_by_guard.append(k) or (200, {"ok": True})),
            notify_fn=lambda title, body: alerts_by_guard.append((title, body)),
            now_ts=10000.0,
        )
        # Orphan A100 MUST NEVER be auto-stopped while protect_orphan_sessions=True!
        assert "gpu-a100-s-ass1c0-3y4n554gi6in" not in stopped_by_guard
        assert "managed-l4" in stopped_by_guard
        assert any(e["kind"] == "low_balance_alert" for e in events)
        assert any(e["kind"] == "idle_alert" and e.get("session") == "gpu-a100-s-ass1c0-3y4n554gi6in" for e in events)
        assert any(e["kind"] == "idle_auto_stopped" and e.get("session") == "managed-l4" for e in events)
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=3.0)


# ---------------------------------------------------------------------------
# 6. High-Mem (--high-mem) Guard Tests for H100 / L4 / G4 & Fallback Switching
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("gpu,expected_smi", [
    ("H100", "NVIDIA H100 80GB HBM3, 81559 MiB\n"),
    ("L4", "NVIDIA L4, 23034 MiB\n"),
    ("G4", "NVIDIA RTX PRO 6000 G4, 24576 MiB\n"),
])
def test_watch_high_mem_guard_strips_flag_for_fixed_large_ram_gpus(
    tmp_path: Path, gpu: str, expected_smi: str
) -> None:
    assert cp.HIGH_MEM_SUPPORTED_GPUS == frozenset({"T4", "A100"})
    assert cp.supports_high_mem("A100") is True
    assert cp.supports_high_mem("T4") is True
    assert cp.supports_high_mem(gpu) is False

    root = _make_isolated_tmp_root(tmp_path)
    new_cmds: list[list[str]] = []
    logs: list[str] = []

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        sub = cmd[1]
        if sub == "new":
            new_cmds.append(list(cmd))
            return cp.CmdResult(returncode=0, stdout="[colab] Session READY.\n", stderr="")
        if sub == "exec" and input_text and "nvidia-smi" in input_text:
            return cp.CmdResult(returncode=0, stdout=expected_smi, stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    runner = cp.WatchRunner(
        gpu=gpu,
        high_mem=True,
        interval_sec=240,
        max_attempts=2,
        desktop_notify=False,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=lambda _: None,
        jitter_fn=lambda lo, hi: 20,
        log_fn=logs.append,
    )
    rc = runner.run()
    assert rc == cp.EXIT_OK
    assert len(new_cmds) == 1
    assert "--high-mem" not in new_cmds[0], f"{gpu} must NEVER receive --high-mem: {new_cmds[0]}"
    assert any("[防呆保护]" in line and gpu in line for line in logs)

    ws = json.loads(runner.status_file.read_text(encoding="utf-8"))
    assert ws["high_mem"] is False
    assert ws["effective_high_mem"] is False
    assert ws["high_mem_clamped"] is True
    assert any("[防呆保护]" in ev.get("message", "") and gpu in ev.get("message", "") for ev in ws["events"])


def test_watch_a100_high_mem_keeps_flag_then_strips_on_l4_fallback(tmp_path: Path) -> None:
    root = _make_isolated_tmp_root(tmp_path)
    new_cmds: list[list[str]] = []
    logs: list[str] = []

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        sub = cmd[1]
        if sub == "new":
            new_cmds.append(list(cmd))
            gpu_arg = cmd[cmd.index("--gpu") + 1]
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
        high_mem=True,
        interval_sec=180,
        max_attempts=5,
        desktop_notify=False,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=lambda _: None,
        jitter_fn=lambda lo, hi: 15,
        log_fn=logs.append,
    )
    rc = runner.run()
    assert rc == cp.EXIT_OK
    assert len(new_cmds) == 3

    # First 2 attempts target A100 -> MUST keep --high-mem
    assert new_cmds[0][new_cmds[0].index("--gpu") + 1] == "A100"
    assert "--high-mem" in new_cmds[0]
    assert new_cmds[1][new_cmds[1].index("--gpu") + 1] == "A100"
    assert "--high-mem" in new_cmds[1]

    # 3rd attempt falls back to L4 -> MUST strip --high-mem and emit guard notice
    assert new_cmds[2][new_cmds[2].index("--gpu") + 1] == "L4"
    assert "--high-mem" not in new_cmds[2]
    assert any("[防呆保护]" in line and "L4" in line for line in logs)

    ws = json.loads(runner.status_file.read_text(encoding="utf-8"))
    assert ws["assigned_gpu"] == "L4"
    assert ws["effective_high_mem"] is False
    assert ws["high_mem_clamped"] is True
    assert any("[防呆保护]" in ev.get("message", "") and "L4" in ev.get("message", "") for ev in ws["events"])


def test_api_watch_start_clamps_high_mem_for_h100_and_preserves_for_a100_fallback_l4(tmp_path: Path) -> None:
    import threading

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

    port = _free_local_port()
    server = cpm.make_pilot_server(app, "127.0.0.1", port)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        hdrs = {"Origin": base, "X-Colab-Pilot-Request": "1", "X-Colab-Pilot-CSRF": app.csrf_token}

        # 1) H100 + high_mem=True -> clamped to high_mem=False & high_mem_clamped=True
        st_h, d_h = _http_post_json(
            f"{base}/api/watch/start",
            {
                "gpu": "H100",
                "high_mem": True,
                "interval_sec": 240,
                "max_attempts": 10,
                "desktop_notify": False,
                "dry_run": True,
            },
            headers=hdrs,
        )
        assert st_h == 200, d_h
        assert d_h["ok"] is True
        assert d_h["high_mem"] is False
        assert d_h["high_mem_clamped"] is True
        assert d_h["watcher"]["high_mem"] is False
        assert d_h["watcher"]["high_mem_clamped"] is True

        saved_h = json.loads(watch_status.read_text(encoding="utf-8"))
        assert saved_h["requested_gpu"] == "H100"
        assert saved_h["high_mem"] is False
        assert saved_h["high_mem_clamped"] is True
        assert any("[防呆保护]" in ev.get("message", "") and "H100" in ev.get("message", "") for ev in saved_h["events"])

        # 2) A100 + fallback=L4 + high_mem=True -> primary A100 keeps high_mem=True at API entry
        st_a, d_a = _http_post_json(
            f"{base}/api/watch/start",
            {
                "gpu": "A100",
                "fallback": "L4",
                "high_mem": True,
                "interval_sec": 240,
                "max_attempts": 10,
                "desktop_notify": False,
                "dry_run": True,
            },
            headers=hdrs,
        )
        assert st_a == 200, d_a
        assert d_a["high_mem"] is True
        assert d_a["high_mem_clamped"] is False
        saved_a = json.loads(watch_status.read_text(encoding="utf-8"))
        assert saved_a["high_mem"] is True
        assert saved_a["high_mem_clamped"] is False
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=3.0)


def test_job_submit_high_mem_guard_on_primary_and_fallback(tmp_path: Path) -> None:
    import colab_pilot_jobs as cpj

    root = _make_isolated_tmp_root(tmp_path)
    proj = root / "hm_proj"
    proj.mkdir()
    (proj / "train.py").write_text("print('ok')\n", encoding="utf-8")

    new_cmds: list[list[str]] = []

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        sub = cmd[1]
        if sub == "new":
            new_cmds.append(list(cmd))
            gpu_arg = cmd[cmd.index("--gpu") + 1]
            if gpu_arg == "A100":
                return cp.CmdResult(returncode=1, stdout="", stderr="HTTP 503 Unavailable")
            return cp.CmdResult(returncode=0, stdout="[colab] Session READY.\n", stderr="")
        if sub == "exec" and input_text and "detached_pid" in input_text:
            return cp.CmdResult(returncode=0, stdout='{"detached_pid": 4321, "job_id": "x"}\n', stderr="")
        if sub == "exec" and input_text and "ismount" in input_text:
            return cp.CmdResult(
                returncode=0,
                stdout='{"mounted": true, "verified": true, "probe_path": "/content/drive/MyDrive/Colab_Shared/hm_proj/_mount_verified.json"}\n',
                stderr="",
            )
        return cp.CmdResult(returncode=0, stdout="OK\n", stderr="")

    jm = cpj.JobManager(root_dir=root, runner_fn=fake_runner)

    # Case 1: H100 + high_mem=True -> --high-mem stripped on primary
    rec_h = jm.submit(code_dir=proj, entry="train.py", gpu="H100", high_mem=True, dry_run=False)
    assert rec_h["high_mem"] is False
    assert rec_h["high_mem_clamped"] is True
    assert "--high-mem" not in new_cmds[0]

    # Case 2: A100 + fallback=L4 + high_mem=True -> A100 keeps --high-mem, L4 fallback strips it
    rec_fb = jm.submit(code_dir=proj, entry="train.py", gpu="A100", fallback="L4", high_mem=True, dry_run=False)
    assert "--high-mem" in new_cmds[1]
    assert new_cmds[2][new_cmds[2].index("--gpu") + 1] == "L4"
    assert "--high-mem" not in new_cmds[2]
    assert rec_fb["gpu"] == "L4"
    assert rec_fb["high_mem"] is False
    assert rec_fb["high_mem_clamped"] is True


# ---------------------------------------------------------------------------
# 7. Timeout Crash Fix, Server Reconciliation, True 120~180s Random Interval Tests
# ---------------------------------------------------------------------------


def test_default_subprocess_runner_catches_timeout_cleanly() -> None:
    paths = cp.ensure_runtime_dirs(PROJECT_ROOT)
    env = cp.build_isolated_env(PROJECT_ROOT)
    res = cp.default_subprocess_runner(
        [str(paths["venv_python"]), "-c", "import time; time.sleep(10)"],
        env=env,
        timeout=0.6,
    )
    assert res.timed_out is True
    assert res.returncode == 124
    assert "timed out" in res.stderr.lower()


def test_watch_timeout_no_server_instance_retries_smoothly_without_crashing(tmp_path: Path) -> None:
    root = _make_isolated_tmp_root(tmp_path)
    sleeps: list[float] = []
    logs: list[str] = []
    attempts = [0]

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        sub = cmd[1]
        if sub == "new":
            attempts[0] += 1
            assert env.get("COLAB_CLI_ASSIGN_RETRIES") == "0"
            assert env.get("COLAB_CLI_REQUEST_TIMEOUT") == "75"
            assert timeout == 150.0
            if attempts[0] == 1:
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=150.0)
            return cp.CmdResult(returncode=0, stdout="[colab] Session READY.\n", stderr="")
        if sub == "sessions":
            return cp.CmdResult(returncode=0, stdout="[colab] No active sessions found on server.\n", stderr="")
        if sub == "exec" and input_text and "nvidia-smi" in input_text:
            return cp.CmdResult(returncode=0, stdout="NVIDIA A100-SXM4-40GB, 40960 MiB\n", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    runner = cp.WatchRunner(
        gpu="A100",
        session_name="timeout-retry-a100",
        max_attempts=3,
        desktop_notify=False,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=sleeps.append,
        log_fn=logs.append,
    )
    rc = runner.run()
    assert rc == cp.EXIT_OK
    assert attempts[0] == 2
    assert len(sleeps) == 1
    assert 120.0 <= sleeps[0] <= 180.0
    assert any("[单次响应超时] Google 后端响应超时且核验未产生新实例" in line for line in logs)
    ws = json.loads(runner.status_file.read_text(encoding="utf-8"))
    assert ws["state"] == "completed"
    assert ws["assigned_gpu"] == "A100"


def test_watch_timeout_reconciles_newly_allocated_gpu_and_rejects_downgrade(tmp_path: Path) -> None:
    root = _make_isolated_tmp_root(tmp_path)
    logs: list[str] = []
    stopped_targets: list[str] = []
    round_num = [0]

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        sub = cmd[1]
        if sub == "new":
            round_num[0] += 1
            return cp.CmdResult(returncode=124, stdout="", stderr="timed out after 150.0s", timed_out=True)
        if sub == "sessions":
            if round_num[0] == 1:
                # Server actually allocated a downgraded T4 right as local timed out!
                return cp.CmdResult(
                    returncode=0,
                    stdout="[?] gpu-t4-s-late001 | Hardware: T4 | Shape: Standard | Variant: GPU\n",
                    stderr="",
                )
            # Round 2: Server allocated genuine A100 right as local timed out!
            return cp.CmdResult(
                returncode=0,
                stdout="[?] gpu-a100-s-late002 | Hardware: A100 | Shape: Standard | Variant: GPU\n",
                stderr="",
            )
        if sub == "exec" and input_text and "nvidia-smi" in input_text:
            if round_num[0] == 1:
                return cp.CmdResult(returncode=0, stdout="Tesla T4, 15360 MiB\n", stderr="")
            return cp.CmdResult(returncode=0, stdout="NVIDIA A100-SXM4-40GB, 40960 MiB\n", stderr="")
        if sub == "stop":
            stopped_targets.append(cmd[cmd.index("-s") + 1])
            return cp.CmdResult(returncode=0, stdout="[colab] Session terminated.\n", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    runner = cp.WatchRunner(
        gpu="A100",
        session_name="reconcile-a100",
        max_attempts=3,
        desktop_notify=False,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=lambda _: None,
        log_fn=logs.append,
    )
    rc = runner.run()
    assert rc == cp.EXIT_OK
    assert round_num[0] == 2
    assert len(stopped_targets) == 1
    assert any("[超时对账成功]" in line for line in logs)
    assert any("[防降级秒退]" in line for line in logs)
    ws = json.loads(runner.status_file.read_text(encoding="utf-8"))
    assert ws["state"] == "completed"
    assert ws["assigned_gpu"] == "A100"


def test_watch_true_random_intervals_vary_per_round_and_legacy_interval_compat() -> None:
    # Default window: 120~180s
    assert cp.resolve_watch_interval_window() == (120, 180, False)
    # Narrow max auto-expanded to min + 10
    assert cp.resolve_watch_interval_window(min_interval_sec=120, max_interval_sec=122) == (120, 130, True)
    # Legacy custom interval_sec=240 -> [210, 270]
    assert cp.resolve_watch_interval_window(interval_sec=240) == (210, 270, False)
    # Legacy under-floor interval_sec=60 -> clamped to [120, 150]
    assert cp.resolve_watch_interval_window(interval_sec=60) == (120, 150, True)

    # Fresh random draws across 10 rounds must all be in [120, 180] and NOT fixed to one constant
    samples = [cp.compute_random_wait_seconds(120, 180, 1)[2] for _ in range(10)]
    assert all(120.0 <= s <= 180.0 for s in samples)
    assert len(set(samples)) >= 5, f"Expected true per-round random intervals, got {samples}"

    # Even after 2, 3, 4, 10, 20 consecutive routine 503 misses, wait window MUST stay strictly [120, 180]
    for misses in (1, 2, 3, 4, 10, 20):
        win_lo, win_hi, wait_s = cp.compute_random_wait_seconds(120, 180, misses)
        assert (win_lo, win_hi) == (120, 180)
        assert 120.0 <= wait_s <= 180.0

    # Only genuine HTTP 429 rate_limited=True expands to RATE_LIMIT_BACKOFF_WINDOW (240~300s)
    rl_lo, rl_hi, rl_wait = cp.compute_random_wait_seconds(120, 180, 1, rate_limited=True)
    assert (rl_lo, rl_hi) == cp.RATE_LIMIT_BACKOFF_WINDOW == (240, 300)
    assert 240.0 <= rl_wait <= 300.0


def test_watch_consecutive_503_always_samples_120_to_180_and_429_rate_limit_and_403_abort(tmp_path: Path) -> None:
    # Part A: 10 consecutive HTTP 503 Service Unavailable -> all 9 waits strictly in [120, 180] and non-constant
    root_503 = _make_isolated_tmp_root(tmp_path) / "case_503"
    sleeps_503: list[float] = []

    def runner_503(cmd, *, env, input_text=None, timeout=None):
        return cp.CmdResult(
            returncode=1,
            stdout="",
            stderr="[colab] HTTP 503 Service Unavailable: capacity temporarily unavailable for A100",
        )

    w503 = cp.WatchRunner(
        gpu="A100",
        min_interval_sec=120,
        max_interval_sec=180,
        max_attempts=10,
        desktop_notify=False,
        root_dir=root_503,
        runner_fn=runner_503,
        sleep_fn=sleeps_503.append,
        log_fn=lambda _: None,
    )
    assert w503.run() == cp.EXIT_MAX_ATTEMPTS
    assert len(sleeps_503) == 9
    assert all(120.0 <= s <= 180.0 for s in sleeps_503), f"503 wait leaked outside 120~180s: {sleeps_503}"
    assert len(set(sleeps_503)) >= 5, f"Expected fresh random wait each round, got {sleeps_503}"
    ws_503 = json.loads(w503.status_file.read_text(encoding="utf-8"))
    assert ws_503["consecutive_capacity_errors"] == 10
    assert ws_503["next_wait_window"] == [120, 180]

    # Part B: HTTP 429 triggers 240~300s backoff -> next 503 returns to 120~180s -> HTTP 403 aborts immediately
    root_rl = _make_isolated_tmp_root(tmp_path) / "case_429_403"
    sleeps_rl: list[float] = []
    calls_rl = [0]

    def runner_429_503_403(cmd, *, env, input_text=None, timeout=None):
        calls_rl[0] += 1
        if calls_rl[0] == 1:
            return cp.CmdResult(returncode=1, stdout="", stderr="HTTP 429 Too Many Requests: rate limit exceeded")
        if calls_rl[0] == 2:
            return cp.CmdResult(returncode=1, stdout="", stderr="HTTP 503 Service Unavailable: capacity full")
        return cp.CmdResult(returncode=1, stdout="", stderr="HTTP 403 Forbidden: DENYLISTED")

    wrl = cp.WatchRunner(
        gpu="A100",
        min_interval_sec=120,
        max_interval_sec=180,
        max_attempts=5,
        desktop_notify=False,
        root_dir=root_rl,
        runner_fn=runner_429_503_403,
        sleep_fn=sleeps_rl.append,
        log_fn=lambda _: None,
    )
    assert wrl.run() == cp.EXIT_RISK_ABORT
    assert calls_rl[0] == 3
    assert len(sleeps_rl) == 2
    assert 240.0 <= sleeps_rl[0] <= 300.0, f"429 must use 240~300s rate-limit backoff, got {sleeps_rl[0]}"
    assert 120.0 <= sleeps_rl[1] <= 180.0, f"Routine 503 after 429 must return to 120~180s, got {sleeps_rl[1]}"
    ws_rl = json.loads(wrl.status_file.read_text(encoding="utf-8"))
    assert ws_rl["state"] == "risk_control_aborted"
    assert ws_rl["last_error_kind"] == "risk_control"


def test_watch_unexpected_exception_sets_error_state_never_stuck_requesting(tmp_path: Path) -> None:
    root = _make_isolated_tmp_root(tmp_path)

    def exploding_runner(cmd, *, env, input_text=None, timeout=None):
        raise RuntimeError("simulated unexpected boom with Bearer ya29.SecretToken1234567890")

    runner = cp.WatchRunner(
        gpu="A100",
        max_attempts=3,
        desktop_notify=False,
        root_dir=root,
        runner_fn=exploding_runner,
        sleep_fn=lambda _: None,
        log_fn=lambda _: None,
    )
    rc = runner.run()
    assert rc == cp.EXIT_ERROR
    ws_text = runner.status_file.read_text(encoding="utf-8")
    assert "ya29.SecretToken1234567890" not in ws_text
    ws = json.loads(ws_text)
    assert ws["state"] == "error"
    assert ws["last_error_kind"] == "unexpected_error"
    assert "未预料异常" in ws["last_message"]


def test_watch_ssl_eof_network_drop_reconciles_and_retries_cleanly(tmp_path: Path) -> None:
    root = _make_isolated_tmp_root(tmp_path)
    logs: list[str] = []
    attempts = [0]

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        sub = cmd[1]
        if sub == "new":
            attempts[0] += 1
            if attempts[0] == 1:
                return cp.CmdResult(
                    returncode=1,
                    stdout="",
                    stderr="SSLError: [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol",
                )
            return cp.CmdResult(returncode=0, stdout="[colab] Session READY.\n", stderr="")
        if sub == "sessions":
            return cp.CmdResult(returncode=0, stdout="[colab] No active sessions found on server.\n", stderr="")
        if sub == "exec" and input_text and "nvidia-smi" in input_text:
            return cp.CmdResult(returncode=0, stdout="NVIDIA L4, 23034 MiB\n", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    runner = cp.WatchRunner(
        gpu="L4",
        max_attempts=3,
        desktop_notify=False,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=lambda _: None,
        log_fn=logs.append,
    )
    assert runner.run() == cp.EXIT_OK
    assert attempts[0] == 2
    assert any("[代理/网络抖动]" in line for line in logs)


# ---------------------------------------------------------------------------
# 8. Windows NTFS Atomic I/O Retry, Non-Fatal Watch Status & Concurrency Tests
# ---------------------------------------------------------------------------


def test_write_json_atomic_retries_winerror5_five_times_and_cleans_tmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import colab_pilot_fs as cpfs

    root = _make_isolated_tmp_root(tmp_path)
    target = root / "_runtime" / "logs" / "watch_status.json"
    real_replace = os.replace
    attempts = [0]
    seen_tmps: list[str] = []
    backoff_sleeps: list[float] = []

    def flaky_replace(src, dst):
        attempts[0] += 1
        seen_tmps.append(str(src))
        if attempts[0] <= 5:
            raise PermissionError(13, "拒绝访问", str(src), 5, str(dst))
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", flaky_replace)
    monkeypatch.setattr(cpfs.time, "sleep", backoff_sleeps.append)

    cp.write_json_atomic(
        target,
        {"state": "watching", "gpu": "H100", "attempt": 13, "token": "ya29.SecretShouldRedact123456"},
    )

    assert attempts[0] == 6, f"Expected 5 failures + 1 success = 6 calls, got {attempts[0]}"
    assert len(backoff_sleeps) == 5
    assert all(0.01 <= s <= 0.25 for s in backoff_sleeps), backoff_sleeps
    # Unique PID + UUID temp naming (never fixed watch_status.json.tmp)
    assert seen_tmps and f".{os.getpid()}." in Path(seen_tmps[0]).name
    assert Path(seen_tmps[0]).name != "watch_status.json.tmp"

    saved = cp.read_json_safe(target)
    assert isinstance(saved, dict)
    assert saved["state"] == "watching"
    assert saved["gpu"] == "H100"
    assert saved["attempt"] == 13
    assert saved["token"] == "***TOKEN***"
    assert list(target.parent.glob("*.tmp")) == [], "No orphan .tmp files allowed after atomic write"


def test_watch_runner_survives_persistent_winerror5_on_status_file_and_acquires_gpu(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import colab_pilot_fs as cpfs

    root = _make_isolated_tmp_root(tmp_path)
    replace_calls = [0]
    logs: list[str] = []
    new_attempts = [0]

    def always_locked_replace(src, dst):
        replace_calls[0] += 1
        raise PermissionError(13, "拒绝访问", str(src), 5, str(dst))

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        sub = cmd[1]
        if sub == "new":
            new_attempts[0] += 1
            if new_attempts[0] == 1:
                return cp.CmdResult(
                    returncode=1,
                    stdout="",
                    stderr="HTTP 503 Service Unavailable: capacity full for H100",
                )
            return cp.CmdResult(returncode=0, stdout="[colab] Session READY.\n", stderr="")
        if sub == "exec" and input_text and "nvidia-smi" in input_text:
            return cp.CmdResult(returncode=0, stdout="NVIDIA H100 80GB HBM3, 81559 MiB\n", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(os, "replace", always_locked_replace)
    monkeypatch.setattr(cpfs.time, "sleep", lambda _: None)

    runner = cp.WatchRunner(
        gpu="H100",
        min_interval_sec=120,
        max_interval_sec=180,
        max_attempts=5,
        desktop_notify=False,
        root_dir=root,
        runner_fn=fake_runner,
        sleep_fn=lambda _: None,
        log_fn=logs.append,
    )
    rc = runner.run()

    assert rc == cp.EXIT_OK, f"WatchRunner must NEVER abort on status file lock! logs={logs}"
    assert new_attempts[0] == 2
    assert replace_calls[0] >= 20, f"Expected persistent >=20 failed os.replace calls, got {replace_calls[0]}"
    assert runner.status["state"] == "completed"
    assert runner.status["assigned_gpu"] == "H100"
    assert any("非致命" in line and "PermissionError" in line for line in logs), logs
    assert list(runner.status_file.parent.glob("*.tmp")) == [], "finally block must remove all failed .tmp files"


def test_windows_ntfs_multithreaded_concurrent_atomic_write_and_read_stress(tmp_path: Path) -> None:
    import threading

    root = _make_isolated_tmp_root(tmp_path)
    target = root / "_runtime" / "logs" / "watch_status.json"
    cp.write_json_atomic(
        target,
        {"seq": -1, "gpu": "H100", "state": "initializing", "events": []},
    )

    total_writes = 80
    stop_event = threading.Event()
    writer_errors: list[BaseException] = []
    reader_errors: list[BaseException] = []
    read_counts = [0, 0, 0, 0]

    def writer_worker() -> None:
        try:
            for seq in range(total_writes):
                payload = {
                    "seq": seq,
                    "gpu": "H100",
                    "state": "waiting_backoff",
                    "attempt": seq + 1,
                    "events": [{"seq": seq, "msg": f"attempt-{seq}-padding-" + ("x" * 120)}],
                }
                cp.write_json_atomic(target, payload)
        except BaseException as exc:
            writer_errors.append(exc)
        finally:
            stop_event.set()

    def reader_worker(idx: int) -> None:
        try:
            while not stop_event.is_set() or read_counts[idx] < 20:
                raw_bytes = cp.read_bytes_with_retry(target)
                parsed = json.loads(raw_bytes.decode("utf-8"))
                assert isinstance(parsed, dict)
                assert parsed["gpu"] == "H100"
                assert -1 <= int(parsed["seq"]) < total_writes
                read_counts[idx] += 1
        except BaseException as exc:
            reader_errors.append(exc)

    writer = threading.Thread(target=writer_worker, name="ntfs-stress-writer")
    readers = [
        threading.Thread(target=reader_worker, args=(i,), name=f"ntfs-stress-reader-{i}")
        for i in range(4)
    ]

    for r in readers:
        r.start()
    writer.start()

    writer.join(timeout=30.0)
    stop_event.set()
    for r in readers:
        r.join(timeout=30.0)

    assert not writer.is_alive()
    assert all(not r.is_alive() for r in readers)
    assert writer_errors == [], f"Writer encountered errors: {writer_errors!r}"
    assert reader_errors == [], f"Readers encountered errors (PermissionError/JSONDecodeError): {reader_errors!r}"
    assert all(c >= 20 for c in read_counts), f"Readers did too few iterations: {read_counts}"

    final_data = cp.read_json_safe(target)
    assert isinstance(final_data, dict)
    assert final_data["seq"] == total_writes - 1
    assert list(target.parent.glob("*.tmp")) == [], "Zero residual .tmp files allowed after concurrent stress test"


# ---------------------------------------------------------------------------
# 6. V4 Host Chrome Relay, Orphan Adoption, Proxy Token Refresh & Bundle Tests
# ---------------------------------------------------------------------------


def test_v4_relay_orphan_branch_etag_304_409_retry_and_redaction() -> None:
    import base64 as _b64
    import colab_pilot_relay as relay

    fake_pat = "github_pat_11FAKEVALUE0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    fake_secret = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6"

    branch_created = {"ok": False}
    commit_payloads: list[dict] = []
    tree_payloads: list[dict] = []
    seen_etags: list[str | None] = []
    files_db: dict[str, dict] = {}
    conflict_once = {"done": False}

    def fake_request(method, url, headers, body=None, *, timeout=20.0, proxy_url=None):
        req_json = json.loads(body.decode("utf-8")) if body else None
        # Never allow touching main/master!
        assert "/heads/main" not in url and "/heads/master" not in url
        if method == "GET" and url.endswith("/git/ref/heads/pilot-host-relay"):
            if not branch_created["ok"]:
                return relay.RelayHttpResponse(404, {}, b'{"message":"Not Found"}')
            return relay.RelayHttpResponse(200, {}, json.dumps({"object": {"sha": "commit-sha-1"}}).encode())
        if method == "POST" and url.endswith("/git/blobs"):
            return relay.RelayHttpResponse(201, {}, json.dumps({"sha": f"blob-{len(files_db)+1}"}).encode())
        if method == "POST" and url.endswith("/git/trees"):
            tree_payloads.append(req_json)
            return relay.RelayHttpResponse(201, {}, b'{"sha":"tree-sha-1"}')
        if method == "POST" and url.endswith("/git/commits"):
            commit_payloads.append(req_json)
            return relay.RelayHttpResponse(201, {}, b'{"sha":"commit-sha-1"}')
        if method == "POST" and url.endswith("/git/refs"):
            assert req_json["ref"] == "refs/heads/pilot-host-relay"
            branch_created["ok"] = True
            files_db["command.json"] = {
                "sha": "sha-cmd-1",
                "etag": '"etag-cmd-1"',
                "content": json.dumps({"cmd_id": "cmd-init", "action": "idle"}),
            }
            return relay.RelayHttpResponse(201, {}, b'{"ref":"refs/heads/pilot-host-relay"}')
        if method == "GET" and "/contents/" in url:
            fname = url.split("/contents/", 1)[1].split("?", 1)[0]
            inm = headers.get("If-None-Match")
            seen_etags.append(inm)
            entry = files_db.get(fname)
            if not entry:
                return relay.RelayHttpResponse(404, {}, b'{"message":"Not Found"}')
            if inm and inm == entry["etag"]:
                return relay.RelayHttpResponse(304, {"etag": entry["etag"]}, b"")
            enc = _b64.b64encode(entry["content"].encode("utf-8")).decode("ascii")
            return relay.RelayHttpResponse(
                200,
                {"etag": entry["etag"]},
                json.dumps({"sha": entry["sha"], "content": enc}).encode("utf-8"),
            )
        if method == "PUT" and "/contents/" in url:
            fname = url.split("/contents/", 1)[1].split("?", 1)[0]
            if not conflict_once["done"]:
                conflict_once["done"] = True
                # Simulate external writer advancing sha -> 409 Conflict
                files_db[fname]["sha"] = "sha-cmd-2"
                files_db[fname]["etag"] = '"etag-cmd-2"'
                return relay.RelayHttpResponse(
                    409,
                    {},
                    json.dumps({"message": f"sha mismatch token={fake_pat}"}).encode("utf-8"),
                )
            assert req_json["branch"] == "pilot-host-relay"
            assert req_json["sha"] == "sha-cmd-2"
            decoded = _b64.b64decode(req_json["content"]).decode("utf-8")
            files_db[fname] = {"sha": "sha-cmd-3", "etag": '"etag-cmd-3"', "content": decoded}
            return relay.RelayHttpResponse(
                200,
                {"etag": '"etag-cmd-3"'},
                json.dumps({"content": {"sha": "sha-cmd-3"}}).encode("utf-8"),
            )
        return relay.RelayHttpResponse(500, {}, f"unexpected {method} {url} {fake_pat}".encode())

    client = relay.GitHubRelayClient(
        repo="754717731/neumann-a100-sync",
        token=fake_pat,
        relay_secret=fake_secret,
        request_fn=fake_request,
    )
    br = client.ensure_orphan_branch()
    assert br["ok"] is True and br["created"] is True
    assert tree_payloads and "base_tree" not in tree_payloads[0], "Orphan tree MUST NOT set base_tree"
    assert commit_payloads and commit_payloads[0]["parents"] == [], "Orphan commit MUST have parents=[]"

    # First read populates ETag cache; second read sends If-None-Match and hits HTTP 304
    data1, sha1, not_mod1 = client.read_json_file("command.json", use_etag=True)
    assert data1["cmd_id"] == "cmd-init" and sha1 == "sha-cmd-1" and not_mod1 is False
    data2, sha2, not_mod2 = client.read_json_file("command.json", use_etag=True)
    assert data2["cmd_id"] == "cmd-init" and sha2 == "sha-cmd-1" and not_mod2 is True
    assert seen_etags[-1] == '"etag-cmd-1"'

    # Write hits 409 Conflict once, automatically re-fetches sha-cmd-2, and succeeds on attempt 2!
    cmd = client.write_command("acquire", gpu="H100", high_mem=True, min_interval_sec=45, max_interval_sec=180)
    assert cmd["high_mem"] is False, "H100 MUST auto-guard high_mem=False"
    assert cmd["min_interval_sec"] == 120 and cmd["max_interval_sec"] == 180
    assert relay.verify_relay_command(cmd, fake_secret) is True
    assert relay.verify_relay_command({**cmd, "gpu": "T4"}, fake_secret) is False

    # Verify token redaction in RelayError
    err_client = relay.GitHubRelayClient(
        repo="754717731/neumann-a100-sync",
        token=fake_pat,
        relay_secret=fake_secret,
        request_fn=lambda *a, **kw: relay.RelayHttpResponse(401, {}, f"Bad creds {fake_pat}".encode()),
    )
    with pytest.raises(relay.RelayError) as exc_info:
        err_client.read_json_file("command.json")
    assert fake_pat not in str(exc_info.value)
    assert "***TOKEN***" in str(exc_info.value)


def test_v4_adopt_orphan_session_and_proxy_token_refresh(tmp_path: Path) -> None:
    import datetime as _dt
    from types import SimpleNamespace
    from colab_cli.state import StateStore

    root = _make_isolated_tmp_root(tmp_path)
    paths = cp.ensure_runtime_dirs(root)

    class FakeProxy:
        def __init__(self, tok: str, url: str, ttl: int = 3600) -> None:
            self.token = tok
            self.url = url
            self.token_expires_in_seconds = ttl

        def expires_at(self):
            return _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(seconds=self.token_expires_in_seconds)

    live_assignments = [
        SimpleNamespace(
            endpoint="m-s-abc123456",
            accelerator=SimpleNamespace(name="A100", value="A100"),
            variant=SimpleNamespace(name="GPU", value=1),
            machine_shape=SimpleNamespace(name="HIGH_RAM", value=1),
            runtime_proxy_info=FakeProxy("proxy-tok-initial-999", "https://proxy-1.colab.example", ttl=3600),
        )
    ]

    adopted = cp.adopt_orphan_session(
        endpoint="m-s-abc123456",
        root_dir=root,
        list_assignments_fn=lambda: live_assignments,
    )
    assert adopted["ok"] is True
    assert adopted["already_tracked"] is False
    assert adopted["session"].startswith("host-a100-")
    assert adopted["accelerator"] == "A100"
    assert adopted["machine_shape"] == "HIGH_RAM"
    assert "proxy-tok-initial-999" not in json.dumps(adopted)

    store = StateStore(str(paths["colab_sessions"]))
    saved = store.get(adopted["session"])
    assert saved is not None
    assert saved.endpoint == "m-s-abc123456"
    assert saved.token == "proxy-tok-initial-999"
    assert saved.url == "https://proxy-1.colab.example"

    # Simulate Google rotating runtimeProxyInfo token after ~1 hour
    live_assignments[0].runtime_proxy_info = FakeProxy("proxy-tok-rotated-777", "https://proxy-2.colab.example", ttl=3600)
    ref = cp.refresh_session_proxy_token(
        adopted["session"],
        root_dir=root,
        list_assignments_fn=lambda: live_assignments,
    )
    assert ref["refreshed"] is True
    assert "proxy-tok-rotated-777" not in json.dumps(ref)

    saved2 = store.get(adopted["session"])
    assert saved2 is not None
    assert saved2.token == "proxy-tok-rotated-777"
    assert saved2.url == "https://proxy-2.colab.example"


def test_v4_monitor_host_acquire_auto_adopt_and_adopt_api(tmp_path: Path) -> None:
    import datetime as _dt
    from types import SimpleNamespace
    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)
    paths = cp.ensure_runtime_dirs(root)
    sent_commands: list[dict] = []
    remote_status = {
        "host_online": True,
        "heartbeat_at": cp.now_iso(),
        "chrome_ua_short": "Chrome/132 Windows",
        "active_cmd_id": None,
        "state": "idle",
        "attempt": 0,
        "max_attempts": 30,
        "target_gpu": None,
        "next_wait_sec": None,
        "next_attempt_at": None,
        "last_message": "主机待命中",
        "events": [],
    }

    class FakeRelayClient:
        repo = "754717731/neumann-a100-sync"
        branch = "pilot-host-relay"

        def ensure_orphan_branch(self):
            return {"ok": True, "created": False}

        def write_command(self, action, **kwargs):
            cmd = {"cmd_id": f"cmd-test-{len(sent_commands)+1}", "action": action, **kwargs}
            sent_commands.append(cmd)
            return cmd

        def read_host_status(self, *, use_etag=True):
            return dict(remote_status), False

    class FakeProxy:
        def __init__(self, tok: str, url: str) -> None:
            self.token = tok
            self.url = url

        def expires_at(self):
            return _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(seconds=3600)

    cloud_list: list[SimpleNamespace] = []
    notified: list[tuple[str, str]] = []

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        if "exec" in cmd:
            return cp.CmdResult(0, "NVIDIA A100-SXM4-40GB, 412 MiB, 40960 MiB, 0 %, 35", "")
        return cp.CmdResult(0, "", "")

    app = cpm.PilotDashboard(
        poller=None,
        sessions_path=str(paths["colab_sessions"]),
        history_dir=str(paths["colab_history"]),
        log_files=[],
        log_dirs=[str(paths["logs"])],
        usage_log=None,
        auth=None,
        root_dir=root,
        runner_fn=fake_runner,
    )
    app.host_relay._relay_client = FakeRelayClient()
    app.host_relay._list_assignments_fn = lambda: list(cloud_list)
    app.host_relay._notify_fn = lambda t, b: notified.append((t, b))
    # Also wire dashboard's _adopt_internal to read cloud_list
    app._list_live_assignments_for_adoption = lambda: list(cloud_list)

    # 1. Trigger POST /api/host/acquire for A100 + High-RAM + warm_t4_first
    code, res = app.handle_post(
        "/api/host/acquire",
        {"gpu": "A100", "high_mem": True, "warm_t4_first": True, "min_interval_sec": 60, "max_interval_sec": 180},
    )
    assert code == 200 and res["ok"] is True
    assert res["min_interval_sec"] == 120 and res["interval_clamped"] is True
    assert res["high_mem"] is True and res["warm_t4_first"] is True
    assert app.should_stay_awake() is True
    cmd_id = res["cmd_id"]

    # 2. Simulate host Chrome connecting A100 and new cloud assignment appearing
    remote_status["active_cmd_id"] = cmd_id
    remote_status["state"] = "connected"
    remote_status["attempt"] = 2
    remote_status["target_gpu"] = "A100"
    cloud_list.append(
        SimpleNamespace(
            endpoint="m-s-hosta10099",
            accelerator=SimpleNamespace(name="A100", value="A100"),
            variant=SimpleNamespace(name="GPU", value=1),
            machine_shape=SimpleNamespace(name="HIGH_RAM", value=1),
            runtime_proxy_info=FakeProxy("tok-host-a100", "https://host-a100.colab.example"),
        )
    )

    snap = app.host_relay.poll_once(force=True)
    assert snap["state"] == "gpu_acquired"
    assert snap["active"] is False
    assert snap["adopted_session"] and snap["adopted_session"].startswith("host-a100-")
    assert snap["nvidia_smi"] and "A100" in snap["nvidia_smi"]["gpu_name"]
    assert snap["acquired_event_id"] is not None
    assert len(notified) == 1

    # 3. Verify manual POST /api/sessions/adopt endpoint on another orphan GPU
    cloud_list.append(
        SimpleNamespace(
            endpoint="m-s-orphanl488",
            accelerator=SimpleNamespace(name="L4", value="L4"),
            variant=SimpleNamespace(name="GPU", value=1),
            machine_shape=SimpleNamespace(name="STANDARD", value=0),
            runtime_proxy_info=FakeProxy("tok-l4-88", "https://l4.colab.example"),
        )
    )
    c2, r2 = app.handle_post("/api/sessions/adopt", {"endpoint": "m-s-orphanl488", "name": "my-l4"})
    assert c2 == 200 and r2["ok"] is True
    assert r2["adopted"]["session"] == "my-l4"

    # 4. Verify remote dom_config hot-tuning endpoints (GET/POST /api/host/dom-config) and acquire forwarding
    c_dom1, r_dom1 = app.handle("/api/host/dom-config", {})
    assert c_dom1 == 200 and r_dom1["ok"] is True
    assert r_dom1["dom_config"]["ready_timeout_ms"] == 30000

    c_dom2, r_dom2 = app.handle_post(
        "/api/host/dom-config",
        {"ready_timeout_ms": 45000, "extra_safety_selectors": ["#custom-gate"]},
    )
    assert c_dom2 == 200 and r_dom2["ok"] is True
    assert r_dom2["dom_config"]["ready_timeout_ms"] == 45000
    assert r_dom2["dom_config"]["extra_safety_selectors"] == ["#custom-gate"]

    c_acq2, r_acq2 = app.handle_post("/api/host/acquire", {"gpu": "L4", "high_mem": True})
    assert c_acq2 == 200 and r_acq2["ok"] is True
    assert sent_commands[-1]["dom_config"]["ready_timeout_ms"] == 45000
    assert sent_commands[-1]["dom_config"]["extra_safety_selectors"] == ["#custom-gate"]

    # 5. Verify POST /api/host/cancel
    c3, r3 = app.handle_post("/api/host/cancel", {})
    assert c3 == 200 and r3["ok"] is True
    assert sent_commands[-1]["action"] == "cancel"


def test_v4_host_bundle_builder_and_zero_git_secret_leak(tmp_path: Path) -> None:
    import colab_pilot_relay as relay

    root = _make_isolated_tmp_root(tmp_path)
    # Copy clean git-tracked extension template into isolated sandbox
    import shutil as _shutil

    _shutil.copytree(PROJECT_ROOT / "host_chrome_extension", root / "host_chrome_extension")
    fake_env = root / "sync_test.env"
    fake_pat = "github_pat_11TESTBUNDLE0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    fake_env.write_text(
        f"NEUMANN_GH_REPO=754717731/neumann-a100-sync\nNEUMANN_GH_TOKEN={fake_pat}\n",
        encoding="utf-8",
    )
    out_dir = root / "host_bundle_out"

    res = relay.build_host_bundle(
        root_dir=root,
        output_dir=out_dir,
        init_github=False,
        env_candidates=[fake_env],
    )
    assert res["ok"] is True
    assert (out_dir / "一键安装主机代开卡助手.cmd").is_file()
    assert (out_dir / "一键热更新已装插件.cmd").is_file()
    assert (out_dir / "一键开启主机全自动云端更新.cmd").is_file()
    assert (out_dir / "ota" / "host_ota_updater.ps1").is_file()
    assert (out_dir / "ota" / "host_ota_launcher.vbs").is_file()
    assert (out_dir / "使用说明_只需做一次.txt").is_file()
    assert (out_dir / "chrome_extension" / "manifest.json").is_file()
    manifest_data = json.loads((out_dir / "chrome_extension" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest_data["version"] == "4.7.1"
    hot_txt = (out_dir / "一键热更新已装插件.cmd").read_text(encoding="utf-8")
    assert "D:\\ColabPilotHost\\chrome_extension" in hot_txt
    assert "4.7.0" in hot_txt
    assert "ColabPilotHostOTA" in hot_txt
    ota_cmd_txt = (out_dir / "一键开启主机全自动云端更新.cmd").read_text(encoding="utf-8")
    assert "ColabPilotHostOTA" in ota_cmd_txt
    assert "host_ota_launcher.vbs" in ota_cmd_txt
    assert (out_dir / "chrome_extension" / "background.js").is_file()
    assert (out_dir / "chrome_extension" / "colab_content.js").is_file()

    # Bundle copy has injected credentials; return payload MUST NOT expose raw token
    assert fake_pat not in json.dumps(cp.redact_obj(res))
    bundle_cfg = json.loads((out_dir / "chrome_extension" / "relay_config.json").read_text(encoding="utf-8"))
    assert bundle_cfg["repo"] == "754717731/neumann-a100-sync"
    assert bundle_cfg["token"] == fake_pat
    assert len(bundle_cfg["relay_secret"]) >= 32

    cmd_txt = (out_dir / "一键安装主机代开卡助手.cmd").read_text(encoding="utf-8")
    assert "powercfg /change standby-timeout-ac 0" in cmd_txt
    assert "ColabPilotHostChrome" in cmd_txt
    assert "chrome://extensions/" in cmd_txt

    # CRITICAL: Real Git-tracked template in PROJECT_ROOT MUST remain 100% clean placeholder!
    tpl_cfg = json.loads((PROJECT_ROOT / "host_chrome_extension" / "relay_config.json").read_text(encoding="utf-8"))
    assert "REPLACE_BY_" in tpl_cfg["token"]
    assert "REPLACE_BY_" in tpl_cfg["relay_secret"]
    assert "github_pat_" not in json.dumps(tpl_cfg)
    assert "ghp_" not in json.dumps(tpl_cfg)


def test_v42_host_relay_cpu_downgrade_auto_unassign_retry_and_baseline_protection(tmp_path: Path) -> None:
    import datetime as _dt
    from types import SimpleNamespace
    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)
    paths = cp.ensure_runtime_dirs(root)
    sent_commands: list[dict] = []
    unassigned_eps: list[str] = []
    now_clock = [1000.0]

    remote_status = {
        "host_online": True,
        "extension_version": "4.2.0",
        "heartbeat_at": cp.now_iso(),
        "chrome_ua_short": "Chrome/159 Windows",
        "active_cmd_id": None,
        "state": "idle",
        "attempt": 0,
        "max_attempts": 10,
        "target_gpu": None,
        "next_wait_sec": None,
        "next_attempt_at": None,
        "last_message": "主机待命中",
        "events": [],
    }

    class FakeRelayClient:
        repo = "754717731/neumann-a100-sync"
        branch = "pilot-host-relay"

        def ensure_orphan_branch(self):
            return {"ok": True, "created": False}

        def write_command(self, action, **kwargs):
            cmd = {"cmd_id": f"cmd-v42-{len(sent_commands)+1}", "action": action, **kwargs}
            sent_commands.append(cmd)
            return cmd

        def read_host_status(self, *, use_etag=True):
            return dict(remote_status), False

    class FakeProxy:
        def __init__(self, tok: str, url: str) -> None:
            self.token = tok
            self.url = url

        def expires_at(self):
            return _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(seconds=3600)

    # Pre-existing baseline session ALREADY running before task starts — MUST NEVER be unassigned!
    baseline_session = SimpleNamespace(
        endpoint="m-s-existing-baseline-l4",
        accelerator=SimpleNamespace(name="L4", value="L4"),
        variant=SimpleNamespace(name="GPU", value=1),
        machine_shape=SimpleNamespace(name="STANDARD", value=0),
        runtime_proxy_info=FakeProxy("tok-base-l4", "https://base-l4.colab.example"),
    )
    cloud_list: list[SimpleNamespace] = [baseline_session]

    def fake_unassign(ep: str) -> dict:
        unassigned_eps.append(ep)
        cloud_list[:] = [x for x in cloud_list if x.endpoint != ep]
        return {"ok": True, "endpoint": ep}

    ctrl = cpm.HostRelayController(
        root_dir=root,
        relay_client=FakeRelayClient(),
        list_assignments_fn=lambda: list(cloud_list),
        adopt_fn=lambda **kw: {"session": "host-a100-adopted", "accelerator": kw.get("gpu", "A100")},
        unassign_fn=fake_unassign,
        clock=lambda: now_clock[0],
        random_fn=lambda lo, hi: 145.0,
        fake_connect_timeout_sec=30.0,
    )

    # 1. Start acquire targeting A100 while baseline L4 is already running
    code, res = ctrl.acquire({"gpu": "A100", "high_mem": True, "max_attempts": 10})
    assert code == 200 and res["ok"] is True
    cmd1 = res["cmd_id"]
    assert "m-s-existing-baseline-l4" in ctrl._baseline_endpoints

    # 2. Host reports `connected`, BUT Google actually assigned a brand-new CPU (`accelerator="NONE"`)!
    remote_status["active_cmd_id"] = cmd1
    remote_status["state"] = "connected"
    remote_status["attempt"] = 2
    remote_status["target_gpu"] = "A100"
    cloud_list.append(
        SimpleNamespace(
            endpoint="m-s-wrong-cpu-999",
            accelerator=SimpleNamespace(name="NONE", value="NONE"),
            variant=SimpleNamespace(name="DEFAULT", value=0),
            machine_shape=SimpleNamespace(name="STANDARD", value=0),
            runtime_proxy_info=FakeProxy("tok-cpu-999", "https://cpu-999.colab.example"),
        )
    )

    snap1 = ctrl.poll_once(force=True)
    # CRITICAL ASSERTIONS:
    # (a) Wrong CPU was immediately unassigned; baseline L4 was 100% untouched!
    assert unassigned_eps == ["m-s-wrong-cpu-999"]
    assert [x.endpoint for x in cloud_list] == ["m-s-existing-baseline-l4"]
    # (b) Controller did NOT get stuck in "connected" ("正在自动收编") and immediately sent `close_tab`!
    assert snap1["state"] == "downgrade_rejected"
    assert snap1["active"] is True
    assert snap1["adopted_session"] is None
    assert 120.0 <= snap1["next_wait_sec"] <= 180.0
    assert snap1["next_attempt_at"] is not None
    assert "防降级止损" in snap1["last_message"]
    assert "CPU" in snap1["last_message"]
    assert len(sent_commands) == 2
    assert sent_commands[-1]["action"] == "close_tab"

    # 3. Polling while still inside the 145s random wait MUST NOT revert state back to `connected` or send premature acquire!
    now_clock[0] += 50.0
    snap_mid = ctrl.poll_once(force=True)
    assert snap_mid["state"] == "downgrade_rejected"
    assert [c["action"] for c in sent_commands] == ["acquire", "close_tab"]

    # 4. Once 145s random wait elapses, controller automatically dispatches fresh acquire cmd_id with attempt_offset=2!
    now_clock[0] += 100.0
    snap2 = ctrl.poll_once(force=True)
    assert snap2["state"] == "dispatched"
    assert [c["action"] for c in sent_commands] == ["acquire", "close_tab", "acquire"]
    assert sent_commands[-1]["gpu"] == "A100"
    assert sent_commands[-1]["attempt_offset"] == 2
    assert sent_commands[-1]["fresh_tab"] is True
    cmd2 = sent_commands[-1]["cmd_id"]
    assert cmd2 != cmd1

    # 5. Case 3: Phantom connect (>30s `connected` with 0 new assignments) MUST close dirty tab and NOT hang forever!
    remote_status["active_cmd_id"] = cmd2
    remote_status["state"] = "connected"
    remote_status["attempt"] = 3
    snap_p1 = ctrl.poll_once(force=True)
    assert snap_p1["state"] == "connected"  # Within 30s grace window

    now_clock[0] += 35.0
    snap_p2 = ctrl.poll_once(force=True)
    assert snap_p2["state"] == "waiting_random"
    assert snap_p2["active"] is True
    assert "假连接" in snap_p2["last_message"]
    assert "close_tab" in snap_p2["last_message"]
    assert 120.0 <= snap_p2["next_wait_sec"] <= 180.0
    assert sent_commands[-1]["action"] == "close_tab"
    assert unassigned_eps == ["m-s-wrong-cpu-999"]  # Baseline L4 still 100% untouched!


def test_v43_extension_release_packaging_hmac_and_tamper_rejection(tmp_path: Path) -> None:
    import base64 as _b64
    import copy as _copy
    import colab_pilot_relay as relay

    fake_secret = "a1b2c3d4e5f60718293a4b5c6d7e8f901122334455667788"
    fake_pat = "github_pat_11OTA_TEST_NEVER_LEAK_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    tpl_dir = PROJECT_ROOT / "host_chrome_extension"

    payload = relay.build_extension_release_payload(
        tpl_dir,
        fake_secret,
        forbidden_secrets=(fake_pat, fake_secret),
    )
    assert payload["version"] == "4.7.1"
    assert sorted(payload["files"].keys()) == sorted(relay.EXTENSION_RELEASE_FILES)
    assert "relay_config.json" not in payload["files"]

    serialized = json.dumps(payload, ensure_ascii=False)
    assert fake_secret not in serialized
    assert fake_pat not in serialized
    for pat in relay._OTA_FORBIDDEN_SECRET_PATTERNS:
        assert pat.search(serialized) is None, f"Unexpected real secret token match: {pat.pattern}"

    # Valid signature passes
    ok, reason = relay.verify_extension_release(payload, fake_secret)
    assert ok is True and reason == "ok"

    # Tampering any file content MUST be rejected
    tampered_file = _copy.deepcopy(payload)
    tampered_file["files"]["background.js"] += "\n// injected\n"
    ok_f, reason_f = relay.verify_extension_release(tampered_file, fake_secret)
    assert ok_f is False and reason_f == "signature_mismatch"

    # Wrong relay_secret MUST be rejected
    ok_s, reason_s = relay.verify_extension_release(payload, "wrong-secret-00000000000000000000")
    assert ok_s is False and reason_s == "signature_mismatch"

    # Injecting relay_config.json MUST be rejected even if re-signed
    bad_cfg = _copy.deepcopy(payload)
    bad_cfg["files"]["relay_config.json"] = "{}"
    bad_cfg["sig"] = relay.sign_extension_release(bad_cfg, fake_secret)
    ok_c, reason_c = relay.verify_extension_release(bad_cfg, fake_secret)
    assert ok_c is False and reason_c == "forbidden_relay_config_in_release"

    # Path traversal filename MUST be rejected even if re-signed
    bad_path = _copy.deepcopy(payload)
    bad_path["files"]["../evil.js"] = "alert(1)"
    bad_path["sig"] = relay.sign_extension_release(bad_path, fake_secret)
    ok_p, reason_p = relay.verify_extension_release(bad_path, fake_secret)
    assert ok_p is False and reason_p.startswith("unsafe_filename:")

    # Publishing via GitHubRelayClient preserves exact signed content (no redaction corruption!)
    uploaded_payloads: list[dict] = []

    def fake_request(method, url, headers, body, *, timeout=20.0, proxy_url=None):
        if method == "GET" and "/contents/extension_release.json" in url:
            return relay.RelayHttpResponse(status=404, headers={}, body=b"{}")
        if method == "PUT" and "/contents/extension_release.json" in url:
            req_json = json.loads(body.decode("utf-8"))
            decoded = json.loads(_b64.b64decode(req_json["content"]).decode("utf-8"))
            uploaded_payloads.append(decoded)
            return relay.RelayHttpResponse(
                status=201,
                headers={"etag": '"ota-etag-1"'},
                body=json.dumps({"content": {"sha": "ota-sha-430"}}).encode("utf-8"),
            )
        raise AssertionError(f"Unexpected HTTP call: {method} {url}")

    client = relay.GitHubRelayClient(
        "754717731/neumann-a100-sync",
        fake_pat,
        fake_secret,
        request_fn=fake_request,
    )
    pub_res = client.publish_extension_release(payload)
    assert pub_res["ok"] is True
    assert pub_res["version"] == "4.7.1"
    assert pub_res["sha"] == "ota-sha-430"
    assert len(uploaded_payloads) == 1
    ok_up, reason_up = relay.verify_extension_release(uploaded_payloads[0], fake_secret)
    assert ok_up is True and reason_up == "ok"


def test_v43_windows_wmi_breakaway_daemon_command_and_fallback(tmp_path: Path) -> None:
    import base64 as _b64

    root = _make_isolated_tmp_root(tmp_path)
    paths = cp.ensure_runtime_dirs(root)
    env = cp.build_isolated_env(root, auto_proxy=False)
    target_argv = [
        str(paths["venv_pythonw"]),
        "-B",
        str(paths["src"] / "colab_pilot.py"),
        "monitor",
        "--foreground-quiet",
        "--port",
        "8765",
    ]

    # 1. Verify WMI PowerShell EncodedCommand structure & single-quote escaping
    ps_argv = cp.build_windows_wmi_breakaway_ps_argv(target_argv, root)
    assert ps_argv[0].lower() == "powershell.exe"
    assert "-NoProfile" in ps_argv
    assert "-EncodedCommand" in ps_argv
    decoded_script = _b64.b64decode(ps_argv[ps_argv.index("-EncodedCommand") + 1]).decode("utf-16-le")
    assert "Invoke-CimMethod -ClassName Win32_Process -MethodName Create" in decoded_script
    assert "CommandLine =" in decoded_script
    assert "CurrentDirectory =" in decoded_script
    assert "--foreground-quiet" in decoded_script

    # 2. Primary WMI success path (never invokes fallback Popen)
    popen_calls: list[dict] = []

    class FakeProc:
        def __init__(self, pid: int) -> None:
            self.pid = pid

    def fake_wmi_ok(cmd, *, env, timeout=None):
        assert cmd[0].lower() == "powershell.exe"
        return cp.CmdResult(returncode=0, stdout="0|48484\n", stderr="")

    pid1, method1 = cp.launch_detached_monitor_daemon(
        target_argv,
        cwd=root,
        env=env,
        log_file=paths["monitor_daemon_log"],
        wmi_runner=fake_wmi_ok,
        popen_fn=lambda *a, **kw: popen_calls.append(kw) or FakeProc(999),
        platform_name="nt",
    )
    assert pid1 == 48484
    assert method1 == "wmi_breakaway"
    assert popen_calls == []

    # 3. Fallback when WMI fails -> Popen with DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB
    def fake_wmi_fail(cmd, *, env, timeout=None):
        return cp.CmdResult(returncode=1, stdout="", stderr="WMI service unavailable")

    def fake_popen_breakaway(cmd, **kw):
        popen_calls.append(kw)
        return FakeProc(55123)

    pid2, method2 = cp.launch_detached_monitor_daemon(
        target_argv,
        cwd=root,
        env=env,
        log_file=paths["monitor_daemon_log"],
        wmi_runner=fake_wmi_fail,
        popen_fn=fake_popen_breakaway,
        platform_name="nt",
    )
    assert pid2 == 55123
    assert method2 == "popen_breakaway"
    assert len(popen_calls) == 1
    flags_used = popen_calls[0]["creationflags"]
    assert flags_used & getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
    assert flags_used & getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)

    # 4. Second fallback when job object forbids CREATE_BREAKAWAY_FROM_JOB -> retries without breakaway flag
    popen_calls_2: list[int] = []

    def fake_popen_job_denied(cmd, **kw):
        fl = kw["creationflags"]
        popen_calls_2.append(fl)
        if fl & getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000):
            raise PermissionError("Access is denied (job forbids breakaway)")
        return FakeProc(66789)

    pid3, method3 = cp.launch_detached_monitor_daemon(
        target_argv,
        cwd=root,
        env=env,
        log_file=paths["monitor_daemon_log"],
        wmi_runner=fake_wmi_fail,
        popen_fn=fake_popen_job_denied,
        platform_name="nt",
    )
    assert pid3 == 66789
    assert method3 == "popen_detached"
    assert len(popen_calls_2) == 2
    assert (popen_calls_2[0] & getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)) != 0
    assert (popen_calls_2[1] & getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)) == 0


# ---------------------------------------------------------------------------
# V4.4.0 Tests: Tokenizer Bundler Fix, Hard Drive FUSE Gate, 5-min Incremental
# Sync, Dual-Layer 8m/10m Anti-45m Keepalive & Zombie Reclaimed Reconciliation
# ---------------------------------------------------------------------------


def test_v44_bundler_includes_tokenizer_assets_and_excludes_real_secrets(tmp_path: Path) -> None:
    import tarfile

    import colab_pilot_jobs as cpj

    root = _make_isolated_tmp_root(tmp_path)
    proj = root / "llm_proj"
    (proj / "arena").mkdir(parents=True)
    (proj / "data_cache").mkdir(parents=True)
    (proj / "train.py").write_text("print('train')\n", encoding="utf-8")
    # LLM tokenizer source & vocab MUST NOT be falsely excluded
    (proj / "arena" / "tokenizer_utils.py").write_text("def encode(x): return [1, 2]\n", encoding="utf-8")
    (proj / "arena" / "token_embed.py").write_text("EMBED = 512\n", encoding="utf-8")
    (proj / "data_cache" / "tokenizer_16k.json").write_text('{"vocab_size": 16384}\n', encoding="utf-8")

    # Real secrets/credentials MUST still be 100% excluded
    (proj / "neumann_github_sync.env").write_text("GH_TOKEN=abc\n", encoding="utf-8")
    (proj / "oauth_keyring.json").write_text('{"token": "' + "ya29." + 'fake_secret_token_value_123456"}\n', encoding="utf-8")
    (proj / "client_secret_prod.json").write_text('{"client_secret": "xyz"}\n', encoding="utf-8")
    (proj / "credentials.json").write_text('{"type": "authorized_user"}\n', encoding="utf-8")
    (proj / "my_secret.txt").write_text("top-secret\n", encoding="utf-8")
    (proj / "id_ed25519").write_text("keydata\n", encoding="utf-8")
    (proj / "server.pem").write_text("pemdata\n", encoding="utf-8")
    (proj / "leaked_note.md").write_text("oops " + "ghp_" + "abcdefghijklmnopqrstuvwxyz123456\n", encoding="utf-8")

    out_tar = root / "_runtime" / "tmp" / "bundle_v44_tok.tar.gz"
    manifest = cpj.create_code_bundle(proj, "train.py", out_tar)
    with tarfile.open(out_tar, "r:gz") as tf:
        names = set(tf.getnames())

    assert "train.py" in names
    assert "arena/tokenizer_utils.py" in names
    assert "arena/token_embed.py" in names
    assert "data_cache/tokenizer_16k.json" in names

    for secret_name in (
        "neumann_github_sync.env",
        "oauth_keyring.json",
        "client_secret_prod.json",
        "credentials.json",
        "my_secret.txt",
        "id_ed25519",
        "server.pem",
        "leaked_note.md",
    ):
        assert secret_name not in names, f"{secret_name} MUST be excluded from bundle"


def test_v44_job_submit_drive_fuse_auto_mount_hard_gate_and_no_drive_flag(tmp_path: Path) -> None:
    import colab_pilot_jobs as cpj

    root = _make_isolated_tmp_root(tmp_path)
    proj = root / "fuse_proj"
    proj.mkdir()
    (proj / "train.py").write_text("print('run')\n", encoding="utf-8")

    # Case 1: Initially unmounted -> auto-triggers colab drivemount -> re-check mounted=True -> succeeds
    calls_1: list[tuple[list[str], str | None, float | None]] = []
    ismount_checks_1 = [0]

    def runner_auto_mount(cmd, *, env, input_text=None, timeout=None):
        calls_1.append((list(cmd), input_text, timeout))
        sub = cmd[1]
        if sub == "drivemount":
            assert input_text == "\n"
            assert timeout == 60.0
            return cp.CmdResult(returncode=0, stdout="[colab] Credentials propagated. Mounted at /content/drive\n", stderr="")
        if sub == "exec" and input_text and "ismount" in input_text:
            ismount_checks_1[0] += 1
            if ismount_checks_1[0] == 1:
                return cp.CmdResult(returncode=0, stdout='{"mounted": false, "cleaned_empty": true}\n', stderr="")
            assert "_mount_verified.json" in input_text
            return cp.CmdResult(
                returncode=0,
                stdout='{"mounted": true, "verified": true, "probe_path": "/content/drive/MyDrive/Colab_Shared/fuse_proj/_mount_verified.json"}\n',
                stderr="",
            )
        if sub == "exec" and input_text and "detached_pid" in input_text:
            return cp.CmdResult(returncode=0, stdout='{"detached_pid": 7788, "job_id": "x"}\n', stderr="")
        return cp.CmdResult(returncode=0, stdout="READY\n", stderr="")

    jm1 = cpj.JobManager(root_dir=root, runner_fn=runner_auto_mount)
    rec1 = jm1.submit(code_dir=proj, entry="train.py", session="s-a100", drive_dir="Colab_Shared/fuse_proj", dry_run=False)
    assert rec1["state"] == "running"
    assert rec1["drive_mount_verified"] is True
    assert rec1["drive_mount_auto_triggered"] is True
    assert any(c[0][1] == "drivemount" for c in calls_1)

    # Case 2: Remains unmounted after drivemount -> hard gate MUST refuse launch (never launch daemon!)
    calls_2: list[list[str]] = []

    def runner_mount_failed(cmd, *, env, input_text=None, timeout=None):
        calls_2.append(list(cmd))
        sub = cmd[1]
        if sub == "drivemount":
            return cp.CmdResult(
                returncode=1,
                stdout="REQUIRED: Google Drive Authorization needed. https://accounts.google.com/o/oauth2/auth?client_id=test\n",
                stderr="",
            )
        if sub == "exec" and input_text and "ismount" in input_text:
            return cp.CmdResult(returncode=0, stdout='{"mounted": false, "verified": false}\n', stderr="")
        if sub == "exec" and input_text and "detached_pid" in input_text:
            raise AssertionError("MUST NOT launch detached daemon when Google Drive FUSE mount failed!")
        return cp.CmdResult(returncode=0, stdout="READY\n", stderr="")

    jm2 = cpj.JobManager(root_dir=root, runner_fn=runner_mount_failed)
    with pytest.raises(RuntimeError) as exc_info:
        jm2.submit(code_dir=proj, entry="train.py", session="s-a100", drive_dir="Colab_Shared/fuse_proj", dry_run=False)
    err_msg = str(exc_info.value)
    assert "ismount" in err_msg
    assert "--no-drive" in err_msg
    assert "https://accounts.google.com/o/oauth2/auth" in err_msg
    assert any(c[1] == "drivemount" for c in calls_2)
    latest_failed = jm2.list_jobs()[0]
    assert latest_failed["state"] == "submit_failed"
    assert latest_failed["drive_mount_verified"] is False

    # Case 3: Explicit --no-drive skips Drive FUSE gate and launches cleanly
    calls_3: list[list[str]] = []

    def runner_no_drive(cmd, *, env, input_text=None, timeout=None):
        calls_3.append(list(cmd))
        sub = cmd[1]
        if sub == "drivemount":
            raise AssertionError("--no-drive must skip drivemount")
        if sub == "exec" and input_text and "detached_pid" in input_text:
            return cp.CmdResult(returncode=0, stdout='{"detached_pid": 9901, "job_id": "x"}\n', stderr="")
        return cp.CmdResult(returncode=0, stdout="READY\n", stderr="")

    jm3 = cpj.JobManager(root_dir=root, runner_fn=runner_no_drive)
    rec3 = jm3.submit(code_dir=proj, entry="train.py", session="s-a100", no_drive=True, dry_run=False)
    assert rec3["state"] == "running"
    assert rec3["no_drive"] is True
    assert rec3["detached_pid"] == 9901


def test_v44_remote_daemon_script_syntax_incremental_sync_and_child_scoped_keepalive(tmp_path: Path) -> None:
    import threading

    import colab_pilot_jobs as cpj

    daemon_src = cpj.render_remote_daemon_script(
        job_id="job-v44-unit",
        entry_rel="train.py",
        drive_dir="Colab_Shared/v44_test",
        gh_repo="754717731/v44-sync",
        auto_stop=True,
        sync_interval_sec=300,
        kernel_keepalive_sec=480,
    )
    # Must compile with zero syntax errors
    compiled = compile(daemon_src, "pilot_daemon.py", "exec")
    assert 'os.path.ismount("/content/drive")' in daemon_src
    assert "_sync_incremental_to_drive" in daemon_src
    assert "_kernel_keepalive_loop" in daemon_src
    assert "proc.poll() is None" in daemon_src
    assert '"execute_request"' in daemon_src
    assert '"1+1"' in daemon_src
    assert "drive.mount(" not in daemon_src

    # Execute generated module in isolated namespace to verify real runtime behavior
    ns: dict[str, Any] = {"__name__": "pilot_daemon_unit_test"}
    exec(compiled, ns)

    root = _make_isolated_tmp_root(tmp_path)
    work_dir = root / "remote_job" / "work"
    job_dir = root / "remote_job"
    fake_drive = root / "fake_drive" / "MyDrive"
    work_dir.mkdir(parents=True)
    fake_drive.mkdir(parents=True)

    ns["JOB_DIR"] = job_dir
    ns["WORK_DIR"] = work_dir
    ns["LOG_PATH"] = job_dir / "train.log"
    ns["STATE_PATH"] = job_dir / "job_state.json"
    ns["LOG_PATH"].write_text("step 1 loss=2.3\n", encoding="utf-8")
    ns["STATE_PATH"].write_text('{"state": "running"}\n', encoding="utf-8")

    # Baseline code file uploaded initially
    (work_dir / "train.py").write_text("print('hi')\n", encoding="utf-8")
    (work_dir / "tokenizer_16k.json").write_text('{"v": 1}\n', encoding="utf-8")
    baseline = ns["_scan_work_snapshot"]()
    synced: dict[str, tuple[int, int]] = {}

    # 1. When Drive is NOT a real FUSE mount -> MUST skip without creating fake target dirs
    ns["_is_drive_fuse_mounted"] = lambda: False
    res_unmounted = ns["_sync_incremental_to_drive"]("periodic", baseline, synced)
    assert res_unmounted["synced"] is False
    assert res_unmounted["reason"] == "drive_not_mounted"
    assert not (fake_drive / "Colab_Shared" / "v44_test").exists()

    # 2. When Drive IS genuinely mounted -> mirrors new checkpoints & metrics atomically, skips .tmp / cache / .env
    target_dir = fake_drive / "Colab_Shared" / "v44_test"
    ns["_ensure_drive_target"] = lambda: (target_dir.mkdir(parents=True, exist_ok=True) or target_dir)
    (work_dir / "checkpoints").mkdir()
    (work_dir / "checkpoints" / "step_250.pt").write_bytes(b"WEIGHTS_250")
    (work_dir / "checkpoints" / "step_500.pt.tmp").write_bytes(b"WRITING_TMP")
    (work_dir / "metrics.json").write_text('{"loss": 1.23}\n', encoding="utf-8")
    (work_dir / "_hf_cache").mkdir()
    (work_dir / "_hf_cache" / "cached.json").write_text("{}\n", encoding="utf-8")
    (work_dir / "secret.env").write_text("KEY=1\n", encoding="utf-8")

    res_p1 = ns["_sync_incremental_to_drive"]("periodic", baseline, synced)
    assert res_p1["synced"] is True
    assert res_p1["copied"] == 2
    assert (target_dir / "checkpoints" / "step_250.pt").read_bytes() == b"WEIGHTS_250"
    assert (target_dir / "metrics.json").exists()
    assert (target_dir / "train.log").exists()
    assert not (target_dir / "checkpoints" / "step_500.pt.tmp").exists()
    assert not (target_dir / "_hf_cache").exists()
    assert not (target_dir / "secret.env").exists()

    # Re-running with no changes copies 0 files (true incremental!)
    res_p2 = ns["_sync_incremental_to_drive"]("periodic", baseline, synced)
    assert res_p2["copied"] == 0

    # 3. Kernel keepalive thread pings ONLY while child proc.poll() is None, stops immediately on exit
    class FakeChildProc:
        def __init__(self) -> None:
            self.rc: int | None = None

        def poll(self) -> int | None:
            return self.rc

    child = FakeChildProc()
    pings = [0]

    def fake_ping() -> dict[str, Any]:
        pings[0] += 1
        if pings[0] >= 2:
            child.rc = 0  # Training finishes!
        return {"ok": True, "mode": "ws_stdlib_execute", "at": "2026-12-27T00:00:00+00:00"}

    ns["KERNEL_KEEPALIVE_SEC"] = 0.05
    ns["_ping_local_jupyter_kernel"] = fake_ping
    stop_ev = threading.Event()
    st_obj: dict[str, Any] = {"state": "running"}
    t = threading.Thread(target=ns["_kernel_keepalive_loop"], args=(child, stop_ev, st_obj), daemon=True)
    t.start()
    t.join(timeout=3.0)
    assert not t.is_alive(), "Keepalive thread MUST exit immediately once child_proc.poll() is not None"
    assert pings[0] == 2
    time.sleep(0.15)
    assert pings[0] == 2, "Keepalive MUST make ZERO pings after training process exited"


def test_v44_monitor_active_job_stay_awake_10min_keepalive_and_reclaimed_reconcile(tmp_path: Path) -> None:
    import datetime

    import colab_pilot_jobs as cpj
    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)
    sessions_file = root / "_runtime" / "home" / ".config" / "colab-cli" / "sessions.json"
    sessions_file.parent.mkdir(parents=True, exist_ok=True)
    sessions_file.write_text(
        json.dumps({"host-a100-live": {"endpoint": "m-s-live001"}, "host-a100-gone": {"endpoint": "m-s-gone002"}}),
        encoding="utf-8",
    )

    probe_calls: list[str] = []
    refresh_calls: list[str] = []
    remote_finished = [False]

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        sub = cmd[1]
        if sub == "exec" and input_text and "_kernel_keepalive_ack" in input_text:
            sess_arg = cmd[cmd.index("-s") + 1]
            probe_calls.append(sess_arg)
            if remote_finished[0]:
                return cp.CmdResult(
                    returncode=0,
                    stdout='{"state": "succeeded", "finished": true, "returncode": 0, "_kernel_keepalive_ack": 2}\n',
                    stderr="",
                )
            return cp.CmdResult(
                returncode=0,
                stdout='{"state": "running", "finished": false, "returncode": null, "_kernel_keepalive_ack": 2}\n',
                stderr="",
            )
        return cp.CmdResult(returncode=0, stdout="OK\n", stderr="")

    jm = cpj.JobManager(root_dir=root, runner_fn=fake_runner)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    jm.update_job(
        {
            "job_id": "job-live-01",
            "session": "host-a100-live",
            "endpoint": "m-s-live001",
            "gpu": "A100",
            "entry": "train.py",
            "drive_dir": "Colab_Shared/live",
            "dry_run": False,
            "state": "running",
            "finished": False,
            "remote_job_dir": "/content/pilot_jobs/job-live-01",
            "created_at": now_iso,
            "updated_at": now_iso,
        }
    )
    jm.update_job(
        {
            "job_id": "job-zombie-02",
            "session": "host-a100-gone",
            "endpoint": "m-s-gone002",
            "gpu": "A100",
            "entry": "train.py",
            "drive_dir": "Colab_Shared/gone",
            "dry_run": False,
            "state": "running",
            "finished": False,
            "remote_job_dir": "/content/pilot_jobs/job-zombie-02",
            "created_at": now_iso,
            "updated_at": now_iso,
        }
    )

    # 1. Lazy Sleep Mode MUST report stay_awake_active=True while running/starting job exists
    dash = cpm.PilotDashboard(
        poller=None,
        sessions_path=str(sessions_file),
        history_dir=str(root / "_runtime" / "home" / ".config" / "colab-cli" / "history"),
        log_files=[],
        log_dirs=[],
        usage_log=None,
        auth=None,
        job_manager=jm,
        runner_fn=fake_runner,
        root_dir=root,
    )
    assert dash.should_stay_awake() is True

    fake_now = [1000.0]
    ctrl = cpm.ActiveJobKeepaliveController(
        job_manager=jm,
        sessions_path=sessions_file,
        refresh_proxy_token_fn=lambda s: refresh_calls.append(s),
        heartbeat_job_fn=jm.heartbeat_remote_job,
        heartbeat_interval_sec=600.0,
        reconcile_miss_threshold=2,
        clock=lambda: fake_now[0],
    )

    live_assignments = [{"endpoint": "m-s-live001", "accelerator": "A100"}]

    # 2. Transient API error must NOT falsely mark any job as reclaimed
    rec_err = ctrl.on_poll_sample(None, api_error="Network timeout", async_heartbeat=False)
    assert rec_err["reconciled"] == []
    assert jm.get_job("job-zombie-02")["state"] == "running"

    # 3. 1st clean poll missing m-s-gone002 -> miss count = 1, still running (needs 2 consecutive misses)
    r1 = ctrl.on_poll_sample(live_assignments, api_error=None, async_heartbeat=False)
    assert r1["reconciled"] == []
    assert jm.get_job("job-zombie-02")["state"] == "running"
    assert ctrl.snapshot()["missing_counts"]["job-zombie-02"] == 1
    assert probe_calls == []  # <600s elapsed since first seen

    # 4. 2nd consecutive clean poll missing m-s-gone002 -> automatically reconciled to reclaimed!
    fake_now[0] += 60.0
    r2 = ctrl.on_poll_sample(live_assignments, api_error=None, async_heartbeat=False)
    assert len(r2["reconciled"]) == 1
    assert r2["reconciled"][0]["job_id"] == "job-zombie-02"
    z_job = jm.get_job("job-zombie-02")
    assert z_job["state"] == "reclaimed"
    assert z_job["finished"] is True
    assert "云端实例已释放或被回收" in z_job["last_message"]

    # 5. Advance clock >= 600s (10 min) -> external tunnel kernel heartbeat fires for job-live-01
    fake_now[0] += 600.0
    r3 = ctrl.on_poll_sample(live_assignments, api_error=None, async_heartbeat=False)
    assert probe_calls == ["host-a100-live"]
    assert refresh_calls == ["host-a100-live"]
    assert jm.get_job("job-live-01")["keepalive_count"] == 1
    assert jm.get_job("job-live-01")["state"] == "running"

    # 6. Next 10-min probe sees remote_state.finished == True -> flips to succeeded & stops heartbeating!
    remote_finished[0] = True
    fake_now[0] += 605.0
    ctrl.on_poll_sample(live_assignments, api_error=None, async_heartbeat=False)
    live_done = jm.get_job("job-live-01")
    assert live_done["state"] == "succeeded"
    assert live_done["finished"] is True
    assert len(probe_calls) == 2

    # Subsequent polls make ZERO further probes and Lazy Sleep can sleep again!
    fake_now[0] += 1200.0
    ctrl.on_poll_sample(live_assignments, api_error=None, async_heartbeat=False)
    assert len(probe_calls) == 2
    assert jm.has_active_jobs() is False
    assert dash.should_stay_awake() is False


def test_v45_host_relay_fake_connect_auto_close_tab_then_fresh_acquire(tmp_path: Path) -> None:
    """V4.5: [假连接兜底] must immediately send `close_tab`, wait for host `idle` ack (or 35s grace)
    plus the 120~180s random backoff, and only then dispatch the next clean `acquire` (`fresh_tab=True`).
    Also verifies `clean_tab_first` pre-cleanup honors the 35s grace / immediate host `idle` ack gate.
    """
    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)
    sent_commands: list[dict] = []
    now_clock = [2000.0]

    remote_status = {
        "host_online": True,
        "extension_version": "4.2.0",
        "heartbeat_at": cp.now_iso(),
        "chrome_ua_short": "Chrome/159 Windows",
        "active_cmd_id": None,
        "state": "idle",
        "attempt": 0,
        "max_attempts": 10,
        "target_gpu": None,
        "next_wait_sec": None,
        "next_attempt_at": None,
        "last_message": "主机待命中",
        "events": [],
    }

    class FakeRelayClient:
        repo = "754717731/neumann-a100-sync"
        branch = "pilot-host-relay"

        def ensure_orphan_branch(self):
            return {"ok": True, "created": False}

        def write_command(self, action, **kwargs):
            cmd = {"cmd_id": f"cmd-v45-{len(sent_commands)+1}", "action": action, **kwargs}
            sent_commands.append(cmd)
            return cmd

        def read_host_status(self, *, use_etag=True):
            return dict(remote_status), False

    ctrl = cpm.HostRelayController(
        root_dir=root,
        relay_client=FakeRelayClient(),
        list_assignments_fn=lambda: [],
        adopt_fn=lambda **kw: {"session": "host-a100-real", "accelerator": "A100"},
        clock=lambda: now_clock[0],
        random_fn=lambda lo, hi: 135.0,
        fake_connect_timeout_sec=30.0,
        close_tab_wait_timeout_sec=35.0,
    )

    # 1. Start A100 acquire
    code, res = ctrl.acquire({"gpu": "A100", "high_mem": False, "max_attempts": 10})
    assert code == 200 and res["ok"] is True
    assert sent_commands[-1]["action"] == "acquire"
    assert sent_commands[-1]["fresh_tab"] is True
    cmd1 = res["cmd_id"]

    # 2. Host v4.2.0 falsely reports `connected` after 10s while Google backend has 0 assignments
    remote_status["active_cmd_id"] = cmd1
    remote_status["state"] = "connected"
    remote_status["attempt"] = 1
    snap_wait = ctrl.poll_once(force=True)
    assert snap_wait["state"] == "connected"
    assert len(sent_commands) == 1

    # 3. After 31s with 0 assignments -> [假连接兜底] triggers AND immediately sends `close_tab`!
    now_clock[0] += 31.0
    snap_fake = ctrl.poll_once(force=True)
    assert snap_fake["state"] == "waiting_random"
    assert "假连接" in snap_fake["last_message"]
    assert "close_tab" in snap_fake["last_message"]
    assert [c["action"] for c in sent_commands] == ["acquire", "close_tab"]
    close_cmd_id = sent_commands[-1]["cmd_id"]

    # 4. Host Chrome consumes `close_tab` within 25s and reports `idle` -> controller records ack cleanly
    now_clock[0] += 25.0
    remote_status["active_cmd_id"] = close_cmd_id
    remote_status["state"] = "idle"
    snap_acked = ctrl.poll_once(force=True)
    assert snap_acked["state"] == "waiting_random"  # Still honoring 135s anti-ban random wait
    assert any("已确认关闭旧 Colab 标签页" in ev.get("message", "") for ev in snap_acked["events"])
    assert [c["action"] for c in sent_commands] == ["acquire", "close_tab"]

    # 5. Random 135s wait elapses -> controller dispatches next clean `acquire` (`fresh_tab=True`, attempt_offset=1)
    now_clock[0] += 115.0
    snap_next = ctrl.poll_once(force=True)
    assert snap_next["state"] == "dispatched"
    assert [c["action"] for c in sent_commands] == ["acquire", "close_tab", "acquire"]
    assert sent_commands[-1]["fresh_tab"] is True
    assert sent_commands[-1]["attempt_offset"] == 1

    # 6. Verify `clean_tab_first=True` holds acquire until host acks `idle` OR 35s grace elapses!
    c_clean, r_clean = ctrl.acquire({"gpu": "A100", "high_mem": False, "clean_tab_first": True})
    assert c_clean == 200 and r_clean["ok"] is True and r_clean["cleaning_tab_first"] is True
    assert sent_commands[-1]["action"] == "close_tab"
    pre_close_id = sent_commands[-1]["cmd_id"]
    remote_status["active_cmd_id"] = "still-old-cmd"
    remote_status["state"] = "connected"

    # At +15s (<35s, unacked): MUST NOT overwrite `close_tab` yet!
    now_clock[0] += 15.0
    snap_hold = ctrl.poll_once(force=True)
    assert snap_hold["state"] == "cleaning_tab"
    assert sent_commands[-1]["action"] == "close_tab"

    # At +20s, host confirms `idle` for pre_close_id -> IMMEDIATELY dispatches fresh `acquire`!
    now_clock[0] += 5.0
    remote_status["active_cmd_id"] = pre_close_id
    remote_status["state"] = "idle"
    snap_go = ctrl.poll_once(force=True)
    assert snap_go["state"] == "dispatched"
    assert sent_commands[-1]["action"] == "acquire"
    assert sent_commands[-1]["fresh_tab"] is True
    assert sent_commands[-1]["attempt_offset"] == 0


def test_v46_pinned_notebook_relay_status_and_monitor_passthrough(tmp_path: Path) -> None:
    import datetime
    import colab_pilot_monitor as cpm
    import colab_pilot_relay as relay

    # 1. Canonical extraction & short display formatting
    raw_url = "https://colab.research.google.com/drive/1PinnedA100AutoMountID8899?usp=sharing#scrollTo=abc"
    canon = relay.sanitize_pinned_notebook_url(raw_url)
    assert canon == "https://colab.research.google.com/drive/1PinnedA100AutoMountID8899?hl=en"
    assert relay.format_pinned_notebook_short(raw_url) == "/drive/1Pinne...8899"
    assert relay.sanitize_pinned_notebook_url("https://colab.research.google.com/notebook?hl=en#create=true") is None
    assert relay.sanitize_pinned_notebook_url("https://colab.research.google.com/drive/tooshort") is None

    # 2. dom_config preserves absence by default (never wipes host-captured URL), supports explicit override & reset
    dom_default = relay.sanitize_dom_config({})
    assert "pinned_notebook_url" not in dom_default
    dom_override = relay.sanitize_dom_config({"pinned_notebook_url": raw_url})
    assert dom_override["pinned_notebook_url"] == canon
    dom_reset = relay.sanitize_dom_config({"pinned_notebook_url": ""})
    assert dom_reset["pinned_notebook_url"] == ""

    # 3. HostRelayController.poll_once() + snapshot() passes pinned_notebook_url & short ID cleanly to :8765 /api/state
    root = _make_isolated_tmp_root(tmp_path)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    class FakeRelayClient:
        repo = "754717731/neumann-a100-sync"
        branch = "pilot-host-relay"

        def ensure_orphan_branch(self):
            return {"ok": True, "created": False}

        def read_host_status(self, *, use_etag=True):
            return (
                {
                    "host_online": True,
                    "extension_version": "4.6.0",
                    "heartbeat_at": now_iso,
                    "chrome_ua_short": "Chrome/134 Windows",
                    "pinned_notebook_url": canon,
                    "pinned_notebook_short": relay.format_pinned_notebook_short(canon),
                    "active_cmd_id": None,
                    "state": "idle",
                    "attempt": 0,
                    "max_attempts": 30,
                    "target_gpu": None,
                    "last_message": "📌 已自动只读绑定永久自动挂盘启动本",
                    "events": [],
                },
                False,
            )

    ctrl = cpm.HostRelayController(
        root_dir=root,
        relay_client=FakeRelayClient(),
        list_assignments_fn=lambda: [],
    )
    snap = ctrl.poll_once(force=True)
    assert snap["host_online"] is True
    assert snap["extension_version"] == "4.6.0"
    assert snap["pinned_notebook_url"] == canon
    assert snap["pinned_notebook_short"] == "/drive/1Pinne...8899"


def test_v46_job_submit_native_auto_mount_wait_probe_skips_drivemount(tmp_path: Path) -> None:
    import io as _io
    import contextlib as _ctx
    import colab_pilot_jobs as cpj

    # Part A: Directly execute the generated remote wait probe script with simulated native auto-mount completing on check #3
    probe_src = cpj.build_drive_auto_mount_probe_script(wait_sec=5.0, poll_sec=0.5)
    assert "wait_max = 5.0" in probe_src
    assert "poll_iv = 0.5" in probe_src
    compile(probe_src, "drive_auto_mount_probe.py", "exec")

    fake_drive_root = tmp_path / "sim_drive"
    (fake_drive_root / "MyDrive").mkdir(parents=True)
    probe_src_local = probe_src.replace("'/content/drive'", repr(str(fake_drive_root)))

    sim_clock = [0.0]
    ismount_calls = [0]

    def fake_ismount(p: str) -> bool:
        ismount_calls[0] += 1
        return ismount_calls[0] >= 3  # Becomes mounted on 3rd check (~1s in simulated time)

    def fake_sleep(sec: float) -> None:
        sim_clock[0] += float(sec)

    import os as _os
    import time as _time

    orig_ismount = _os.path.ismount
    orig_monotonic = _time.monotonic
    orig_sleep = _time.sleep
    buf = _io.StringIO()
    try:
        _os.path.ismount = fake_ismount  # type: ignore[assignment]
        _time.monotonic = lambda: sim_clock[0]  # type: ignore[assignment]
        _time.sleep = fake_sleep  # type: ignore[assignment]
        with _ctx.redirect_stdout(buf):
            exec(compile(probe_src_local, "probe_sim.py", "exec"), {})
    finally:
        _os.path.ismount = orig_ismount  # type: ignore[assignment]
        _time.monotonic = orig_monotonic  # type: ignore[assignment]
        _time.sleep = orig_sleep  # type: ignore[assignment]

    res_auto = json.loads(buf.getvalue().strip().splitlines()[-1])
    assert res_auto["mounted"] is True
    assert res_auto["auto_mounted"] is True
    assert res_auto["checks"] == 3
    assert res_auto["cleaned_empty"] is False
    assert fake_drive_root.exists(), "In-progress mount directory MUST NOT be removed!"

    # Part B: End-to-end JobManager.submit() when native auto-mount completes within 20s -> NEVER calls `colab drivemount`!
    root = _make_isolated_tmp_root(tmp_path)
    proj = root / "pinned_auto_proj"
    proj.mkdir()
    (proj / "train.py").write_text("print('auto-mounted')\n", encoding="utf-8")

    calls: list[list[str]] = []

    def runner_native_auto(cmd, *, env, input_text=None, timeout=None):
        calls.append(list(cmd))
        sub = cmd[1]
        if sub == "drivemount":
            raise AssertionError("MUST NOT invoke colab drivemount when native pinned-notebook auto-mount succeeds within 20s!")
        if sub == "exec" and input_text and "wait_max = 20.0" in input_text and "poll_iv = 3.0" in input_text:
            return cp.CmdResult(
                returncode=0,
                stdout='{"mounted": true, "cleaned_empty": false, "waited_sec": 6.0, "checks": 3, "auto_mounted": true}\n',
                stderr="",
            )
        if sub == "exec" and input_text and "_mount_verified.json" in input_text:
            return cp.CmdResult(
                returncode=0,
                stdout='{"mounted": true, "verified": true, "probe_path": "/content/drive/MyDrive/Colab_Shared/pinned_auto_proj/_mount_verified.json"}\n',
                stderr="",
            )
        if sub == "exec" and input_text and "detached_pid" in input_text:
            return cp.CmdResult(returncode=0, stdout='{"detached_pid": 8842, "job_id": "x"}\n', stderr="")
        return cp.CmdResult(returncode=0, stdout="READY\n", stderr="")

    jm = cpj.JobManager(root_dir=root, runner_fn=runner_native_auto)
    rec = jm.submit(code_dir=proj, entry="train.py", session="host-a100-ggiu40", drive_dir="Colab_Shared/pinned_auto_proj", dry_run=False)
    assert rec["state"] == "running"
    assert rec["drive_mount_verified"] is True
    assert rec["drive_mount_auto_triggered"] is False
    assert rec["drive_mount_native_auto"] is True
    assert rec["drive_mount_wait_sec"] == 6.0
    assert not any(c[1] == "drivemount" for c in calls)


def test_v47_relay_mount_drive_command_and_monitor_endpoint(tmp_path: Path) -> None:
    import datetime
    import colab_pilot_monitor as cpm
    import colab_pilot_relay as relay

    root = _make_isolated_tmp_root(tmp_path)
    sent_cmds: list[dict] = []
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    remote_hs = {
        "host_online": True,
        "extension_version": "4.7.0",
        "heartbeat_at": now_iso,
        "chrome_ua_short": "Chrome/159 Windows",
        "pinned_notebook_url": "https://colab.research.google.com/drive/1307ReIbTsOV7P4rV5ivKv_oBW00AT1l5?hl=en",
        "pinned_notebook_short": "/drive/1307Re...T1l5",
        "active_cmd_id": None,
        "state": "idle",
        "attempt": 0,
        "max_attempts": 30,
        "target_gpu": "L4",
        "drive_mount_attempted": False,
        "drive_mounted_in_page": False,
        "drive_mount_reason": None,
        "drive_mount_saved": False,
        "last_message": "待命中",
        "events": [],
    }

    class FakeRelayClient:
        repo = "754717731/neumann-a100-sync"
        branch = "pilot-host-relay"
        relay_secret = "test_secret_v47_0123456789abcdef"

        def ensure_orphan_branch(self):
            return {"ok": True, "created": False}

        def read_host_status(self, *, use_etag=True):
            return dict(remote_hs), False

        def write_command(self, action, **kwargs):
            assert action == "mount_drive"
            cmd = {
                "cmd_id": f"cmd-md-{len(sent_cmds)+1}",
                "action": action,
                "gpu": kwargs.get("gpu", "L4"),
                "issued_at": now_iso,
            }
            cmd["sig"] = relay.sign_relay_command(cmd, self.relay_secret)
            sent_cmds.append(cmd)
            return cmd

    client = FakeRelayClient()
    req = relay.request_host_mount_drive(root_dir=root, relay_client=client, require_host_online=True)
    assert req["ok"] is True and req["dispatched"] is True and req["host_online"] is True
    assert len(sent_cmds) == 1
    assert relay.verify_relay_command(sent_cmds[0], client.relay_secret) is True

    # Offline host is skipped cleanly when require_host_online=True
    remote_hs["host_online"] = False
    req_off = relay.request_host_mount_drive(root_dir=root, relay_client=client, require_host_online=True)
    assert req_off["ok"] is False and req_off["dispatched"] is False and req_off["reason"] == "host_offline"

    # HostRelayController.mount_drive() + poll_once() surfaces drive_mounted_in_page & drive_mount_saved
    remote_hs["host_online"] = True
    ctrl = cpm.HostRelayController(root_dir=root, relay_client=client, list_assignments_fn=lambda: [])
    code, res = ctrl.mount_drive()
    assert code == 200 and res["ok"] is True
    assert sent_cmds[-1]["action"] == "mount_drive"

    remote_hs["active_cmd_id"] = res["cmd_id"]
    remote_hs["state"] = "drive_mounted"
    remote_hs["drive_mount_attempted"] = True
    remote_hs["drive_mounted_in_page"] = True
    remote_hs["drive_mount_saved"] = True
    remote_hs["drive_mount_reason"] = "drive_mounted"
    remote_hs["last_message"] = "🎉 已在主机 Colab 页内全自动挂载 Google Drive 并保存笔记！"

    snap = ctrl.poll_once(force=True)
    assert snap["state"] == "drive_mounted"
    assert snap["drive_mount_attempted"] is True
    assert snap["drive_mounted_in_page"] is True
    assert snap["drive_mount_saved"] is True
    assert snap["drive_mount_reason"] == "drive_mounted"


def test_v47_job_submit_auto_dispatches_host_mount_drive_and_skips_drivemount(tmp_path: Path) -> None:
    import colab_pilot_jobs as cpj

    root = _make_isolated_tmp_root(tmp_path)
    proj = root / "remote_mount_proj"
    proj.mkdir()
    (proj / "train.py").write_text("print('v47-host-remote-mounted')\n", encoding="utf-8")

    # Case 1: Initial probe unmounted -> host Chrome online -> dispatches action="mount_drive" ->
    # cloud os.path.ismount('/content/drive') flips True on 2nd 4s poll -> NEVER falls back to `colab drivemount`!
    sim_clock = [0.0]
    slept: list[float] = []
    host_mount_calls: list[int] = []
    quick_checks = [0]
    cmds_called: list[list[str]] = []

    def fake_host_mount():
        host_mount_calls.append(1)
        return {"ok": True, "dispatched": True, "host_online": True, "cmd_id": "cmd-md-auto-1"}

    def fake_sleep(sec: float):
        slept.append(float(sec))
        sim_clock[0] += float(sec)

    def runner_host_mount_ok(cmd, *, env, input_text=None, timeout=None):
        cmds_called.append(list(cmd))
        sub = cmd[1]
        if sub == "drivemount":
            raise AssertionError("MUST NOT fall back to colab drivemount when host remote mount_drive succeeds!")
        if sub == "exec" and input_text and "wait_max = 20.0" in input_text:
            return cp.CmdResult(
                returncode=0,
                stdout='{"mounted": false, "cleaned_empty": false, "waited_sec": 20.0, "checks": 7, "auto_mounted": false}\n',
                stderr="",
            )
        if sub == "exec" and input_text and "os.path.ismount(str(mp))" in input_text and "_mount_verified.json" not in input_text:
            quick_checks[0] += 1
            mounted_now = quick_checks[0] >= 2
            return cp.CmdResult(returncode=0, stdout=json.dumps({"mounted": mounted_now}) + "\n", stderr="")
        if sub == "exec" and input_text and "_mount_verified.json" in input_text:
            return cp.CmdResult(
                returncode=0,
                stdout='{"mounted": true, "verified": true, "probe_path": "/content/drive/MyDrive/Colab_Shared/remote_mount_proj/_mount_verified.json"}\n',
                stderr="",
            )
        if sub == "exec" and input_text and "detached_pid" in input_text:
            return cp.CmdResult(returncode=0, stdout='{"detached_pid": 9912, "job_id": "x"}\n', stderr="")
        return cp.CmdResult(returncode=0, stdout="READY\n", stderr="")

    jm = cpj.JobManager(
        root_dir=root,
        runner_fn=runner_host_mount_ok,
        host_mount_fn=fake_host_mount,
        sleep_fn=fake_sleep,
        clock_fn=lambda: sim_clock[0],
    )
    rec = jm.submit(
        code_dir=proj,
        entry="train.py",
        session="host-l4-vklxhj",
        drive_dir="Colab_Shared/remote_mount_proj",
        dry_run=False,
    )
    assert rec["state"] == "running"
    assert rec["drive_mount_verified"] is True
    assert rec["drive_mount_host_remote"] is True
    assert rec["drive_mount_host_cmd_id"] == "cmd-md-auto-1"
    assert rec["drive_mount_auto_triggered"] is False
    assert len(host_mount_calls) == 1
    assert quick_checks[0] == 2
    assert slept == [4.0, 4.0]
    assert not any(c[1] == "drivemount" for c in cmds_called)

    # Case 2: Host offline -> gracefully falls back to `colab drivemount`!
    fallback_cmds: list[list[str]] = []

    def runner_fallback(cmd, *, env, input_text=None, timeout=None):
        fallback_cmds.append(list(cmd))
        sub = cmd[1]
        if sub == "drivemount":
            return cp.CmdResult(returncode=0, stdout="Mounted at /content/drive\n", stderr="")
        if sub == "exec" and input_text and "wait_max = 20.0" in input_text:
            return cp.CmdResult(returncode=0, stdout='{"mounted": false, "cleaned_empty": false, "waited_sec": 20.0, "checks": 7, "auto_mounted": false}\n', stderr="")
        if sub == "exec" and input_text and "_mount_verified.json" in input_text:
            return cp.CmdResult(returncode=0, stdout='{"mounted": true, "verified": true, "probe_path": "/content/drive/MyDrive/Colab_Shared/remote_mount_proj/_mount_verified.json"}\n', stderr="")
        if sub == "exec" and input_text and "detached_pid" in input_text:
            return cp.CmdResult(returncode=0, stdout='{"detached_pid": 9913, "job_id": "x"}\n', stderr="")
        return cp.CmdResult(returncode=0, stdout="READY\n", stderr="")

    jm_off = cpj.JobManager(
        root_dir=root,
        runner_fn=runner_fallback,
        host_mount_fn=lambda: {"ok": False, "dispatched": False, "host_online": False, "reason": "host_offline"},
        sleep_fn=lambda s: None,
    )
    rec2 = jm_off.submit(
        code_dir=proj,
        entry="train.py",
        session="host-l4-vklxhj",
        drive_dir="Colab_Shared/remote_mount_proj",
        dry_run=False,
    )
    assert rec2["state"] == "running"
    assert rec2["drive_mount_verified"] is True
    assert rec2["drive_mount_host_remote"] is False
    assert rec2["drive_mount_auto_triggered"] is True
    assert any(c[1] == "drivemount" for c in fallback_cmds)


# ---------------------------------------------------------------------------
# V4.8.0 Tests: Fallback + High-Mem Guard, Lazy Sleep Refresh, LocalMonitorBridge
# CSRF, Multi-Window PID Lock, watch/acquire --channel auto --json & job submit
# ---------------------------------------------------------------------------


def test_v48_host_relay_fallback_after_high_mem_guard_and_acquired_fields(tmp_path: Path) -> None:
    import datetime as _dt
    from types import SimpleNamespace
    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)
    watch_status = root / "_runtime" / "logs" / "watch_status.json"
    watch_status.parent.mkdir(parents=True, exist_ok=True)
    sent_commands: list[dict] = []
    now_clock = [1000.0]

    remote_status: dict = {
        "host_online": True,
        "extension_version": "4.7.1",
        "heartbeat_at": cp.now_iso(),
        "chrome_ua_short": "Chrome/159 Windows",
        "active_cmd_id": None,
        "state": "idle",
        "attempt": 0,
        "max_attempts": 10,
        "target_gpu": None,
        "drive_mounted_in_page": False,
        "last_message": "主机待命中",
        "events": [],
    }

    class FakeRelayClient:
        repo = "754717731/neumann-a100-sync"
        branch = "pilot-host-relay"

        def ensure_orphan_branch(self):
            return {"ok": True, "created": False}

        def write_command(self, action, **kwargs):
            cmd = {"cmd_id": f"cmd-v48-{len(sent_commands) + 1}", "action": action, **kwargs}
            sent_commands.append(cmd)
            return cmd

        def read_host_status(self, *, use_etag=True):
            return dict(remote_status), False

    class FakeProxy:
        def __init__(self, tok: str, url: str) -> None:
            self.token = tok
            self.url = url

        def expires_at(self):
            return _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(seconds=3600)

    cloud_list: list[SimpleNamespace] = []

    ctrl = cpm.HostRelayController(
        root_dir=root,
        relay_client=FakeRelayClient(),
        list_assignments_fn=lambda: list(cloud_list),
        adopt_fn=lambda **kw: {
            "session": f"host-{str(kw.get('gpu', 'l4')).lower()}-abc123",
            "accelerator": kw.get("gpu", "L4"),
            "endpoint": kw.get("endpoint"),
        },
        probe_fn=lambda s: (
            200,
            {"ok": True, "probe": {"gpu_name": "NVIDIA L4", "memory_total_mib": 23034, "memory_used_mib": 120, "utilization_gpu": 0, "raw": "NVIDIA L4, 23034 MiB"}},
        ),
        watch_status_path=watch_status,
        clock=lambda: now_clock[0],
        random_fn=lambda lo, hi: 135.0,
    )

    # 1. Start A100 + high_mem=True + fallback=L4 + fallback_after=3
    code, res = ctrl.acquire(
        {
            "gpu": "A100",
            "fallback": "L4",
            "fallback_after": 3,
            "high_mem": True,
            "max_attempts": 10,
            "desktop_notify": False,
            "watch_run_id": "run-v48-fb",
        }
    )
    assert code == 200 and res["ok"] is True
    assert res["watch_run_id"] == "run-v48-fb"
    assert sent_commands[0]["action"] == "acquire"
    assert sent_commands[0]["gpu"] == "A100"
    assert sent_commands[0]["high_mem"] is True
    assert sent_commands[0]["max_attempts"] == 3  # Phase-1 capped to fallback_after
    cmd1 = sent_commands[0]["cmd_id"]

    # 2. Rounds 1 & 2 miss -> still A100
    remote_status.update({"active_cmd_id": cmd1, "state": "waiting_random", "attempt": 2, "target_gpu": "A100"})
    snap2 = ctrl.poll_once(force=True)
    assert snap2["current_target_gpu"] == "A100"
    assert snap2["fallback_switched"] is False
    assert snap2["high_mem"] is True

    # 3. Round 3 misses (host hits phase-1 exhausted or waiting_random at attempt=3) -> auto-switch to L4 & strip high_mem!
    now_clock[0] += 10.0
    remote_status.update({"active_cmd_id": cmd1, "state": "exhausted", "attempt": 3, "target_gpu": "A100"})
    snap3 = ctrl.poll_once(force=True)
    assert snap3["active"] is True
    assert snap3["state"] == "waiting_random"
    assert snap3["fallback_switched"] is True
    assert snap3["current_target_gpu"] == "L4"
    assert snap3["target_gpu"] == "L4"
    assert snap3["high_mem"] is False
    assert snap3["effective_high_mem"] is False
    assert snap3["high_mem_clamped"] is True
    assert "主目标 A100 连续缺卡 3 次，第 4 轮起自动切换备选卡 L4" in snap3["last_message"]
    assert 120.0 <= snap3["next_wait_sec"] <= 180.0

    # 4. Random 135s wait elapses -> dispatches acquire(gpu="L4", high_mem=False, max_attempts=10, attempt_offset=3)
    now_clock[0] += 140.0
    snap4 = ctrl.poll_once(force=True)
    assert snap4["state"] == "dispatched"
    assert sent_commands[-1]["action"] == "acquire"
    assert sent_commands[-1]["gpu"] == "L4"
    assert sent_commands[-1]["high_mem"] is False
    assert sent_commands[-1]["max_attempts"] == 10
    assert sent_commands[-1]["attempt_offset"] == 3
    cmd2 = sent_commands[-1]["cmd_id"]

    # 5. Host connects L4 + mounts Drive in-page -> adopted cleanly & written to host_relay + watch_status.json!
    now_clock[0] += 10.0
    remote_status.update(
        {
            "active_cmd_id": cmd2,
            "state": "connected",
            "attempt": 4,
            "target_gpu": "L4",
            "drive_mounted_in_page": True,
        }
    )
    cloud_list.append(
        SimpleNamespace(
            endpoint="gpu-l4-s-v48-abc123",
            accelerator=SimpleNamespace(name="L4", value="L4"),
            variant=SimpleNamespace(name="GPU", value=1),
            machine_shape=SimpleNamespace(name="STANDARD", value=0),
            runtime_proxy_info=FakeProxy("tok-l4-v48", "https://l4-v48.colab.example"),
        )
    )
    snap5 = ctrl.poll_once(force=True)
    assert snap5["active"] is False
    assert snap5["state"] == "gpu_acquired"
    assert snap5["acquired"] is True
    assert snap5["acquired_session"] == "host-l4-abc123"
    assert snap5["acquired_gpu"] == "L4"
    assert snap5["acquired_endpoint"] == "gpu-l4-s-v48-abc123"
    assert snap5["drive_mounted"] is True

    ws_disk = json.loads(watch_status.read_text(encoding="utf-8"))
    assert ws_disk["channel"] == "host_chrome"
    assert ws_disk["watch_run_id"] == "run-v48-fb"
    assert ws_disk["acquired_session"] == "host-l4-abc123"
    assert ws_disk["acquired_gpu"] == "L4"
    assert ws_disk["acquired_endpoint"] == "gpu-l4-s-v48-abc123"
    assert ws_disk["drive_mounted"] is True
    assert ws_disk["fallback_switched"] is True


def test_v48_lazy_sleep_wake_refresh_and_monitor_bridge_csrf_security(tmp_path: Path) -> None:
    import threading
    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)
    watch_status = root / "_runtime" / "logs" / "watch_status.json"
    sessions_file = root / "_runtime" / "home" / ".config" / "colab-cli" / "sessions.json"
    history_dir = root / "_runtime" / "home" / ".config" / "colab-cli" / "history"
    usage_log_file = root / "_runtime" / "home" / ".config" / "colab-monitor" / "usage.jsonl"
    for p in (watch_status.parent, sessions_file.parent, history_dir, usage_log_file.parent):
        p.mkdir(parents=True, exist_ok=True)

    now_clock = [100.0]
    read_calls = [0]
    remote_online = [False]
    sent_cmds: list[dict] = []

    class FakeRelayClient:
        repo = "754717731/neumann-a100-sync"
        branch = "pilot-host-relay"

        def ensure_orphan_branch(self):
            return {"ok": True, "created": False}

        def write_command(self, action, **kwargs):
            cmd = {"cmd_id": f"cmd-ls-{len(sent_cmds) + 1}", "action": action, **kwargs}
            sent_cmds.append(cmd)
            return cmd

        def read_host_status(self, *, use_etag=True):
            read_calls[0] += 1
            return {
                "host_online": remote_online[0],
                "extension_version": "4.7.1",
                "heartbeat_at": cp.now_iso() if remote_online[0] else None,
                "state": "idle",
                "events": [],
            }, False

    hr = cpm.HostRelayController(
        root_dir=root,
        relay_client=FakeRelayClient(),
        list_assignments_fn=lambda: [],
        watch_status_path=watch_status,
        clock=lambda: now_clock[0],
    )
    # Initial poll while host is offline at t=100
    snap0 = hr.poll_once(force=True)
    assert snap0["host_online"] is False
    assert read_calls[0] == 1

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
        host_relay=hr,
        root_dir=root,
    )

    port = _free_local_port()
    server = cpm.make_pilot_server(app, "127.0.0.1", port)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        bridge = cp.LocalMonitorBridge(port=port, root_dir=root, auto_start=False)

        # 1) GET /api/state exposes csrf_token with NO Access-Control-Allow-Origin header
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"{base}/api/state", timeout=5.0) as resp:
            assert resp.headers.get("Access-Control-Allow-Origin") is None
            st_data = json.loads(resp.read().decode("utf-8"))
        csrf = st_data["csrf_token"]
        assert csrf == app.csrf_token

        # 2) Strict CSRF: missing X-Colab-Pilot-CSRF or wrong token or evil Origin -> 403
        st_no_csrf, _ = _http_post_json(
            f"{base}/api/host/refresh",
            {},
            headers={"Origin": base, "X-Colab-Pilot-Request": "1"},
        )
        assert st_no_csrf == 403
        st_bad_csrf, _ = _http_post_json(
            f"{base}/api/host/refresh",
            {},
            headers={"Origin": base, "X-Colab-Pilot-Request": "1", "X-Colab-Pilot-CSRF": "wrong-token"},
        )
        assert st_bad_csrf == 403
        st_evil_org, _ = _http_post_json(
            f"{base}/api/host/refresh",
            {},
            headers={"Origin": "https://evil.test", "X-Colab-Pilot-Request": "1", "X-Colab-Pilot-CSRF": csrf},
        )
        assert st_evil_org == 403

        # 3) Simulate 180s Lazy Sleep gap where host came online while :8765 was sleeping!
        remote_online[0] = True
        now_clock[0] += 200.0  # > 25s stale!
        # Without refresh, in-memory snapshot was still False; calling POST /api/watch/start channel="auto"
        # MUST immediately synchronously refresh host_status.json and see host_online == True!
        c_start, d_start = bridge.start_watch(
            {
                "channel": "auto",
                "gpu": "A100",
                "fallback": "L4",
                "fallback_after": 3,
                "watch_run_id": "run-lazy-wake",
                "desktop_notify": False,
            }
        )
        assert c_start == 200, d_start
        assert d_start["ok"] is True
        assert d_start["channel"] == "host_chrome"
        assert read_calls[0] >= 2  # Synchronously refreshed!

        # 4) Bridge can legally call POST /api/host/mount-drive & POST /api/watch/stop with CSRF token
        c_md, d_md = bridge.mount_drive({})
        assert c_md == 200 and d_md["ok"] is True
        c_stop, d_stop = bridge.stop_watch(channel="host_chrome", watch_run_id="run-lazy-wake")
        assert c_stop == 200 and d_stop["ok"] is True
        assert hr.is_active() is False
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=3.0)


def test_v48_acquire_lock_zombie_self_heal_and_contention_wait(tmp_path: Path) -> None:
    import colab_pilot_jobs as cpj

    root = _make_isolated_tmp_root(tmp_path)
    alive_pids: set[int] = {os.getpid(), 424242}
    sim_clock = [0.0]
    logs: list[str] = []

    def fake_sleep(sec: float) -> None:
        sim_clock[0] += float(sec)
        # Release contention after 2nd sleep tick
        if sim_clock[0] >= 4.0:
            alive_pids.discard(424242)

    lm = cpj.AcquireLockManager(
        root_dir=root,
        pid_alive_fn=lambda pid: pid in alive_pids,
        sleep_fn=fake_sleep,
        clock_fn=lambda: sim_clock[0],
    )

    # 1) Plant a zombie lock with dead PID 999999 -> auto-cleaned and immediately taken over!
    cp.write_json_atomic(
        lm.lock_file,
        {
            "lock_id": "lock-zombie-1",
            "pid": 999999,
            "started_at": cp.now_iso(),
            "workspace": str(root),
            "project": "dead_proj",
            "target_gpu": "A100",
        },
    )
    r1 = lm.acquire(target_gpu="A100", project="win1", wait_queue=False, log_fn=logs.append)
    assert r1["acquired"] is True
    assert r1["cleared_stale"] is True
    assert r1["stale_holder"]["pid"] == 999999
    assert lm.release(r1["lock_id"]) is True
    assert not lm.lock_file.exists()

    # 2) Live holder PID 424242: wait_queue=False immediately returns busy!
    cp.write_json_atomic(
        lm.lock_file,
        {
            "lock_id": "lock-live-other",
            "pid": 424242,
            "started_at": cp.now_iso(),
            "workspace": str(root),
            "project": "other_window",
            "target_gpu": "H100",
        },
    )
    r_busy = lm.acquire(target_gpu="A100", project="win2", wait_queue=False)
    assert r_busy["acquired"] is False
    assert r_busy["reason"] == "acquire_lock_busy"
    assert r_busy["holder"]["pid"] == 424242

    # 3) Live holder with wait_queue=True waits politely and takes over once holder exits!
    r_wait = lm.acquire(
        target_gpu="A100",
        project="win2",
        wait_queue=True,
        poll_interval_sec=2.0,
        progress_interval_sec=0.0,
        log_fn=logs.append,
    )
    assert r_wait["acquired"] is True
    assert r_wait["cleared_stale"] is True
    assert any("排队等待抢卡锁" in ln for ln in logs)
    assert lm.release(r_wait["lock_id"]) is True


def test_v48_watch_acquire_channel_auto_host_chrome_closed_loop_and_ctrl_c_cleanup(tmp_path: Path) -> None:
    import datetime as _dt
    import threading
    from types import SimpleNamespace
    import colab_pilot_jobs as cpj
    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)
    watch_status = root / "_runtime" / "logs" / "watch_status.json"
    sessions_file = root / "_runtime" / "home" / ".config" / "colab-cli" / "sessions.json"
    history_dir = root / "_runtime" / "home" / ".config" / "colab-cli" / "history"
    usage_log_file = root / "_runtime" / "home" / ".config" / "colab-monitor" / "usage.jsonl"
    for p in (watch_status.parent, sessions_file.parent, history_dir, usage_log_file.parent):
        p.mkdir(parents=True, exist_ok=True)

    remote_status: dict = {
        "host_online": True,
        "extension_version": "4.7.1",
        "heartbeat_at": cp.now_iso(),
        "active_cmd_id": None,
        "state": "idle",
        "attempt": 0,
        "drive_mounted_in_page": True,
        "events": [],
    }
    sent_cmds: list[dict] = []

    class FakeRelayClient:
        repo = "754717731/neumann-a100-sync"
        branch = "pilot-host-relay"

        def ensure_orphan_branch(self):
            return {"ok": True, "created": False}

        def write_command(self, action, **kwargs):
            cmd = {"cmd_id": f"cmd-e2e-{len(sent_cmds) + 1}", "action": action, **kwargs}
            sent_cmds.append(cmd)
            return cmd

        def read_host_status(self, *, use_etag=True):
            return dict(remote_status), False

    class FakeProxy:
        token = "tok-a100-e2e"
        url = "https://a100-e2e.colab.example"

        def expires_at(self):
            return _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(seconds=3600)

    cloud_list: list[SimpleNamespace] = []
    hr = cpm.HostRelayController(
        root_dir=root,
        relay_client=FakeRelayClient(),
        list_assignments_fn=lambda: list(cloud_list),
        adopt_fn=lambda **kw: {"session": "host-a100-e2e999", "accelerator": "A100", "endpoint": kw.get("endpoint")},
        watch_status_path=watch_status,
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
        host_relay=hr,
        root_dir=root,
    )

    port = _free_local_port()
    server = cpm.make_pilot_server(app, "127.0.0.1", port)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        bridge = cp.LocalMonitorBridge(port=port, root_dir=root, auto_start=False)
        lm = cpj.AcquireLockManager(root_dir=root)
        poll_ticks = [0]

        def advance_sim(_sec: float) -> None:
            poll_ticks[0] += 1
            if poll_ticks[0] == 1:
                # Simulate host Chrome connecting A100 + mounting Drive, then :8765 poll adopts it
                remote_status.update(
                    {
                        "active_cmd_id": sent_cmds[-1]["cmd_id"],
                        "state": "connected",
                        "attempt": 1,
                        "target_gpu": "A100",
                        "drive_mounted_in_page": True,
                    }
                )
                cloud_list.append(
                    SimpleNamespace(
                        endpoint="gpu-a100-s-e2e999",
                        accelerator=SimpleNamespace(name="A100", value="A100"),
                        variant=SimpleNamespace(name="GPU", value=1),
                        machine_shape=SimpleNamespace(name="HIGH_RAM", value=1),
                        runtime_proxy_info=FakeProxy(),
                    )
                )
                hr.poll_once(force=True)

        logs: list[str] = []
        res = cp.acquire_gpu_via_channel(
            gpu="A100",
            fallback="L4",
            fallback_after=3,
            high_mem=True,
            channel="auto",
            desktop_notify=False,
            root_dir=root,
            bridge=bridge,
            lock_manager=lm,
            poll_interval_sec=0.05,
            sleep_fn=advance_sim,
            log_fn=logs.append,
        )
        assert res["ok"] is True, res
        assert res["channel"] == "host_chrome"
        assert res["session"] == "host-a100-e2e999"
        assert res["gpu"] == "A100"
        assert res["endpoint"] == "gpu-a100-s-e2e999"
        assert res["drive_mounted"] is True
        assert not lm.lock_file.exists(), "Acquire lock must be released after acquisition"

        # Case 2: Ctrl-C interrupt before acquisition -> auto-stops host_relay & releases lock!
        cloud_list.clear()
        remote_status.update({"active_cmd_id": None, "state": "idle", "attempt": 0})

        def raise_ctrl_c(_sec: float) -> None:
            raise KeyboardInterrupt()

        with pytest.raises(KeyboardInterrupt):
            cp.acquire_gpu_via_channel(
                gpu="A100",
                channel="host_chrome",
                desktop_notify=False,
                root_dir=root,
                bridge=bridge,
                lock_manager=lm,
                poll_interval_sec=0.05,
                sleep_fn=raise_ctrl_c,
                log_fn=logs.append,
            )
        assert hr.is_active() is False, "Ctrl-C must send /api/watch/stop to cancel in-flight host_chrome acquire"
        assert hr.snapshot()["state"] == "cancelled"
        assert not lm.lock_file.exists(), "Ctrl-C must release acquire_lock.json"
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=3.0)


def test_v48_job_submit_preflight_first_then_host_chrome_acquire_drive_and_launch(tmp_path: Path) -> None:
    import colab_pilot_jobs as cpj

    root = _make_isolated_tmp_root(tmp_path)
    proj = root / "v48_full_auto_proj"
    proj.mkdir()
    (proj / "train.py").write_text("print('v48-one-stop')\n", encoding="utf-8")

    acquire_calls: list[dict] = []

    def fake_acquire(**kwargs):
        acquire_calls.append(dict(kwargs))
        return {
            "ok": True,
            "channel": "host_chrome",
            "session": "host-a100-auto48",
            "gpu": "A100",
            "endpoint": "gpu-a100-s-auto48",
            "drive_mounted": True,
        }

    runner_cmds: list[list[str]] = []

    def fake_runner(cmd, *, env, input_text=None, timeout=None):
        runner_cmds.append(list(cmd))
        sub = cmd[1]
        if sub == "new":
            raise AssertionError("MUST NOT call colab new when host_chrome acquire succeeds!")
        if sub == "exec" and input_text and "wait_max = 20.0" in input_text:
            return cp.CmdResult(returncode=0, stdout='{"mounted": true, "cleaned_empty": false, "waited_sec": 0.1, "checks": 1, "auto_mounted": false}\n', stderr="")
        if sub == "exec" and input_text and "_mount_verified.json" in input_text:
            return cp.CmdResult(returncode=0, stdout='{"mounted": true, "verified": true, "probe_path": "/content/drive/MyDrive/Colab_Shared/v48_full_auto_proj/_mount_verified.json"}\n', stderr="")
        if sub == "exec" and input_text and "detached_pid" in input_text:
            return cp.CmdResult(returncode=0, stdout='{"detached_pid": 8848, "job_id": "x"}\n', stderr="")
        return cp.CmdResult(returncode=0, stdout="READY\n", stderr="")

    jm = cpj.JobManager(root_dir=root, runner_fn=fake_runner, acquire_fn=fake_acquire)

    # Case 1: Preflight fail-fast -> missing entry script fails IMMEDIATELY without ever acquiring a GPU!
    with pytest.raises(FileNotFoundError):
        jm.submit(
            code_dir=proj,
            entry="does_not_exist.py",
            gpu="A100",
            fallback="L4",
            channel="auto",
            dry_run=False,
        )
    assert len(acquire_calls) == 0, "Preflight MUST fail before attempting GPU acquisition!"
    assert len(runner_cmds) == 0

    # Case 2: Valid project, no --session -> preflight -> host_chrome acquire -> upload -> Drive gate -> detached daemon!
    rec = jm.submit(
        code_dir=proj,
        entry="train.py",
        gpu="A100",
        fallback="L4",
        fallback_after=4,
        high_mem=True,
        channel="auto",
        max_attempts=20,
        desktop_notify=False,
        auto_stop=True,
        dry_run=False,
    )
    assert len(acquire_calls) == 1
    assert acquire_calls[0]["gpu"] == "A100"
    assert acquire_calls[0]["fallback"] == "L4"
    assert acquire_calls[0]["fallback_after"] == 4
    assert acquire_calls[0]["channel"] == "auto"
    assert acquire_calls[0]["desktop_notify"] is False

    assert rec["state"] == "running"
    assert rec["session"] == "host-a100-auto48"
    assert rec["endpoint"] == "gpu-a100-s-auto48"
    assert rec["acquire_channel"] == "host_chrome"
    assert rec["host_drive_mounted_hint"] is True
    assert rec["drive_mount_verified"] is True
    assert rec["detached_pid"] == 8848
    assert rec["auto_stop"] is True
    assert any(c[1] == "upload" and "host-a100-auto48" in c for c in runner_cmds)


def test_v48_local_monitor_bridge_auto_starts_daemon_and_host_relay_downgrade_fallback(tmp_path: Path) -> None:
    import datetime as _dt
    import threading
    from types import SimpleNamespace
    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)
    watch_status = root / "_runtime" / "logs" / "watch_status.json"
    sessions_file = root / "_runtime" / "home" / ".config" / "colab-cli" / "sessions.json"
    history_dir = root / "_runtime" / "home" / ".config" / "colab-cli" / "history"
    usage_log_file = root / "_runtime" / "home" / ".config" / "colab-monitor" / "usage.jsonl"
    for p in (watch_status.parent, sessions_file.parent, history_dir, usage_log_file.parent):
        p.mkdir(parents=True, exist_ok=True)

    # Part 1: LocalMonitorBridge.ensure_online() auto-starts server via launch_daemon_fn when offline!
    port = _free_local_port()
    server_holder: list[Any] = []
    thread_holder: list[threading.Thread] = []
    launched_count = [0]

    def fake_launch(_host: str, _port: int, _paths: dict, _env: dict) -> None:
        launched_count[0] += 1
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
            root_dir=root,
        )
        srv = cpm.make_pilot_server(app, "127.0.0.1", _port)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        server_holder.append(srv)
        thread_holder.append(th)

    try:
        bridge = cp.LocalMonitorBridge(
            port=port,
            root_dir=root,
            auto_start=True,
            startup_timeout_sec=5.0,
            launch_daemon_fn=fake_launch,
        )
        st = bridge.ensure_online(timeout=5.0)
        assert launched_count[0] == 1
        assert isinstance(st.get("csrf_token"), str) and len(st["csrf_token"]) >= 24
        assert bridge._csrf_token == st["csrf_token"]
    finally:
        for srv in server_holder:
            srv.shutdown()
            srv.server_close()
        for th in thread_holder:
            th.join(timeout=3.0)

    # Part 2: HostRelayController downgrade stop-loss hitting fallback_after switches A100 -> L4 & strips high_mem!
    sent_cmds: list[dict] = []
    now_clock = [500.0]
    remote_status: dict = {
        "host_online": True,
        "extension_version": "4.7.1",
        "heartbeat_at": cp.now_iso(),
        "active_cmd_id": None,
        "state": "idle",
        "attempt": 0,
        "events": [],
    }

    class FakeRelayClient:
        repo = "754717731/neumann-a100-sync"
        branch = "pilot-host-relay"

        def ensure_orphan_branch(self):
            return {"ok": True, "created": False}

        def write_command(self, action, **kwargs):
            cmd = {"cmd_id": f"cmd-dg-{len(sent_cmds) + 1}", "action": action, **kwargs}
            sent_cmds.append(cmd)
            return cmd

        def read_host_status(self, *, use_etag=True):
            return dict(remote_status), False

    class FakeProxy:
        token = "tok-dg"
        url = "https://dg.colab.example"

        def expires_at(self):
            return _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(seconds=3600)

    cloud_list: list[SimpleNamespace] = []

    def fake_unassign(ep: str) -> dict:
        cloud_list[:] = [x for x in cloud_list if x.endpoint != ep]
        return {"ok": True, "endpoint": ep}

    ctrl = cpm.HostRelayController(
        root_dir=root,
        relay_client=FakeRelayClient(),
        list_assignments_fn=lambda: list(cloud_list),
        adopt_fn=lambda **kw: {"session": "host-l4-dgok", "accelerator": kw.get("gpu", "L4"), "endpoint": kw.get("endpoint")},
        unassign_fn=fake_unassign,
        watch_status_path=watch_status,
        clock=lambda: now_clock[0],
        random_fn=lambda lo, hi: 130.0,
    )
    code, res = ctrl.acquire({"gpu": "A100", "fallback": "L4", "fallback_after": 2, "high_mem": True, "max_attempts": 6})
    assert code == 200 and res["ok"] is True

    # Two consecutive CPU downgrades -> switches to L4 (high_mem=False) on 2nd miss!
    for idx in (1, 2):
        remote_status.update({"active_cmd_id": sent_cmds[-1]["cmd_id"], "state": "connected", "attempt": idx})
        cloud_list.append(
            SimpleNamespace(
                endpoint=f"m-s-cpu-{idx}",
                accelerator=SimpleNamespace(name="NONE", value="NONE"),
                variant=SimpleNamespace(name="DEFAULT", value=0),
                machine_shape=SimpleNamespace(name="STANDARD", value=0),
                runtime_proxy_info=FakeProxy(),
            )
        )
        snap = ctrl.poll_once(force=True)
        assert snap["state"] == "downgrade_rejected"
        if idx == 1:
            assert snap["fallback_switched"] is False
        else:
            assert snap["fallback_switched"] is True
            assert snap["current_target_gpu"] == "L4"
            assert snap["high_mem"] is False
            assert snap["high_mem_clamped"] is True
            assert "主目标 A100 连续缺卡 2 次，第 3 轮起自动切换备选卡 L4" in snap["last_message"]
        now_clock[0] += 135.0
        snap_next = ctrl.poll_once(force=True)
        assert snap_next["state"] == "dispatched"

    assert sent_cmds[-1]["action"] == "acquire"
    assert sent_cmds[-1]["gpu"] == "L4"
    assert sent_cmds[-1]["high_mem"] is False


# ---------------------------------------------------------------------------
# V4.8.1 Tests: IdleGuard Triple Physical Verification & Anti-Spam Throttling
# ---------------------------------------------------------------------------


def test_v481_idle_guard_active_offline_job_marks_running_and_zero_false_alerts(tmp_path: Path) -> None:
    import datetime as _dt
    from unittest.mock import patch

    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)
    watch_status = root / "_runtime" / "logs" / "watch_status.json"
    sessions_file = root / "_runtime" / "home" / ".config" / "colab-cli" / "sessions.json"
    history_dir = root / "_runtime" / "home" / ".config" / "colab-cli" / "history"
    usage_log_file = root / "_runtime" / "home" / ".config" / "colab-monitor" / "usage.jsonl"
    for p in (watch_status.parent, sessions_file.parent, history_dir, usage_log_file.parent):
        p.mkdir(parents=True, exist_ok=True)

    guard = cpm.IdleGuardManager(root_dir=root)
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
        guard_manager=guard,
        root_dir=root,
    )

    active_job = {
        "job_id": "job-pilot_stage_v4-5d2f15",
        "session": "host-l4-nhaki1",
        "endpoint": "gpu-l4-s-ass1a0-3iodg1mnhaki1",
        "entry": "neumann_net/v4/run_v4_qwen4b_l4_suite.py",
        "state": "running",
        "finished": False,
        "dry_run": False,
        "created_at": "2026-12-28T13:46:00+00:00",
        "updated_at": "2026-12-28T15:56:00+00:00",
        "remote_state": {"finished": False},
    }
    app.job_manager.update_job(active_job)

    # Stale 0% probe captured at initial card boot
    with app._probe_lock:
        app._probe_cache["host-l4-nhaki1"] = {
            "gpu_name": "NVIDIA L4",
            "memory_used_mib": 0,
            "memory_total_mib": 23034,
            "utilization_gpu": 0,
            "tone": "idle",
            "probed_at": "2026-12-28T13:45:27+00:00",
        }

    fake_upstream_state = {
        "version": "0.1.0",
        "api": {"enabled": True, "usage": {"balance": 500.0, "rate_per_hour": 2.73}, "error": None},
        "sessions": [
            {
                "name": "host-l4-nhaki1",
                "endpoint": "gpu-l4-s-ass1a0-3iodg1mnhaki1",
                "accelerator": "L4",
                "status": "idle",
                "running": None,
                "metrics": {"uptime_s": 7600, "idle_s": 7200, "rate": 2.73, "idle_cost": 5.4},
            }
        ],
        "logs": [],
        "log_dirs": [],
        "history": [],
        "config": {"interval": 60, "api_enabled": True, "sessions_paths": [], "history_dir": "", "usage_log": "", "log_dirs": []},
        "insights": {
            "attention": [
                {
                    "kind": "idle",
                    "severity": "warning",
                    "subject": "host-l4-nhaki1",
                    "endpoint": "gpu-l4-s-ass1a0-3iodg1mnhaki1",
                    "message": "idle",
                }
            ],
            "jobs": [],
            "runway": {},
        },
    }

    with patch.object(cpm.Dashboard, "_state", return_value=fake_upstream_state):
        enriched_state = app._state()

    sess_out = enriched_state["sessions"][0]
    assert sess_out["status"] == "running"
    assert sess_out["active_job_id"] == "job-pilot_stage_v4-5d2f15"
    assert sess_out["active_job_entry"] == "neumann_net/v4/run_v4_qwen4b_l4_suite.py"
    assert sess_out["metrics"]["idle_s"] is None
    assert enriched_state["insights"]["attention"] == []

    # Even over 120 minutes with upstream reporting status="idle", idle_guard MUST emit 0 alerts!
    notifies: list[tuple[str, str]] = []
    probe_calls: list[str] = []
    base_ts = 1_800_000_000.0
    for offset_min in (0, 20, 35, 60, 90, 120):
        sess_in = [
            {
                "name": "host-l4-nhaki1",
                "endpoint": "gpu-l4-s-ass1a0-3iodg1mnhaki1",
                "status": "idle",
                "metrics": {"idle_s": offset_min * 60 + 1200},
            }
        ]
        evs = guard.evaluate(
            usage={"balance": 500.0, "rate_per_hour": 2.73},
            sessions=sess_in,
            probes={"host-l4-nhaki1": {"utilization_gpu": 0, "memory_used_mib": 0}},
            jobs=[active_job],
            probe_session_fn=lambda k: (probe_calls.append(k) or (200, {"ok": True, "probe": {"utilization_gpu": 0, "memory_used_mib": 0}})),
            notify_fn=lambda t, b: notifies.append((t, b)),
            now_ts=base_ts + offset_min * 60.0,
        )
        assert evs == []
        assert sess_in[0]["status"] == "running"
    assert notifies == []
    assert probe_calls == []

    # Once job finishes at base_ts + 7200s, idle_since MUST start at job end time (never 120 min earlier!)
    end_ts = base_ts + 7200.0
    end_iso = _dt.datetime.fromtimestamp(end_ts, tz=_dt.timezone.utc).isoformat()
    finished_job = {
        **active_job,
        "state": "succeeded",
        "finished": True,
        "finished_at": end_iso,
        "updated_at": end_iso,
        "remote_state": {"finished": True, "finished_at": end_iso},
    }
    evs_post_10m = guard.evaluate(
        usage={"balance": 500.0, "rate_per_hour": 2.73},
        sessions=[
            {
                "name": "host-l4-nhaki1",
                "endpoint": "gpu-l4-s-ass1a0-3iodg1mnhaki1",
                "status": "idle",
                "metrics": {"idle_s": 7800},  # Stale upstream idle_s from boot
            }
        ],
        probes={"host-l4-nhaki1": {"utilization_gpu": 0, "memory_used_mib": 0}},
        jobs=[finished_job],
        probe_session_fn=lambda k: (probe_calls.append(k) or (200, {"ok": True, "probe": {"utilization_gpu": 0, "memory_used_mib": 0}})),
        notify_fn=lambda t, b: notifies.append((t, b)),
        now_ts=end_ts + 10 * 60.0,  # Only 10 min after job finished (< 20 min threshold)
    )
    assert evs_post_10m == []
    assert notifies == []
    assert probe_calls == []


def test_v481_idle_guard_nvidia_smi_physical_busy_gate_blocks_false_alert(tmp_path: Path) -> None:
    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)

    # Verify parser handles VRAM-only busy, util busy, and COMPUTE_APP PIDs!
    p_vram = cpm.parse_full_nvidia_smi_output("NVIDIA L4, 6200 MiB, 23034 MiB, 0 %, 55\n")
    assert p_vram["memory_used_mib"] == 6200
    assert p_vram["utilization_gpu"] == 0
    assert p_vram["physically_busy"] is True
    assert p_vram["tone"] == "busy"
    assert "6200 MiB" in p_vram["verdict_zh"]

    p_pid = cpm.parse_full_nvidia_smi_output(
        "NVIDIA L4, 180 MiB, 23034 MiB, 0 %, 48\nCOMPUTE_APP:42891, 180\n"
    )
    assert p_pid["compute_pids"] == [42891]
    assert p_pid["physically_busy"] is True
    assert p_pid["tone"] == "busy"

    p_idle = cpm.parse_full_nvidia_smi_output("NVIDIA L4, 0 MiB, 23034 MiB, 0 %, 42\n")
    assert p_idle["compute_pids"] == []
    assert p_idle["physically_busy"] is False
    assert p_idle["tone"] == "idle"

    # Subcases: (1) VRAM >= 350 MiB, (2) Util >= 3%, (3) Active compute PID -> ALL MUST block false alert!
    for label, smi_stdout in (
        ("vram_6200", "NVIDIA L4, 6200 MiB, 23034 MiB, 0 %, 58\n"),
        ("util_45", "NVIDIA L4, 200 MiB, 23034 MiB, 45 %, 61\n"),
        ("compute_pid", "NVIDIA L4, 120 MiB, 23034 MiB, 0 %, 50\nCOMPUTE_APP:9912, 120\n"),
    ):
        guard = cpm.IdleGuardManager(root_dir=root / label)
        notifies: list[tuple[str, str]] = []
        probe_calls: list[str] = []
        probes_store: dict[str, dict] = {
            "bare-exec-l4": {"utilization_gpu": 0, "memory_used_mib": 0, "probed_at": "2020-01-01T00:00:00+00:00"}
        }

        def fake_probe(sess_key: str, _raw=smi_stdout) -> tuple[int, dict]:
            probe_calls.append(sess_key)
            parsed = cpm.parse_full_nvidia_smi_output(_raw)
            probes_store[sess_key] = parsed
            return 200, {"ok": True, "session": sess_key, "probe": parsed}

        t0 = 1_800_100_000.0
        sess_list = [
            {
                "name": "bare-exec-l4",
                "endpoint": "gpu-l4-bare",
                "status": "idle",
                "metrics": {"idle_s": 25 * 60},  # 25 min seemingly idle!
            }
        ]
        evs = guard.evaluate(
            usage={"balance": 500.0, "rate_per_hour": 2.73},
            sessions=sess_list,
            probes=probes_store,
            jobs=[],
            probe_session_fn=fake_probe,
            notify_fn=lambda t, b: notifies.append((t, b)),
            now_ts=t0,
        )
        assert evs == [], f"{label} should NOT alert when nvidia-smi proves GPU busy"
        assert notifies == [], f"{label} should NOT popup"
        assert probe_calls == ["bare-exec-l4"]
        assert sess_list[0]["status"] == "running"
        assert probes_store["bare-exec-l4"]["tone"] == "busy"
        assert guard.is_physically_busy("bare-exec-l4", now_ts=t0 + 60.0) is True
        # Idle timer MUST have been reset to t0 (not 25 min ago!)
        assert guard._idle_since["bare-exec-l4"] == t0

        # 60 seconds later -> cooldown (< 5 min) & idle_elapsed == 60s (< 20 min) -> zero extra probes & 0 alerts!
        evs2 = guard.evaluate(
            usage={"balance": 500.0, "rate_per_hour": 2.73},
            sessions=[{"name": "bare-exec-l4", "endpoint": "gpu-l4-bare", "status": "idle", "metrics": {"idle_s": 26 * 60}}],
            probes=probes_store,
            jobs=[],
            probe_session_fn=fake_probe,
            notify_fn=lambda t, b: notifies.append((t, b)),
            now_ts=t0 + 60.0,
        )
        assert evs2 == []
        assert notifies == []
        assert len(probe_calls) == 1


def test_v481_idle_guard_genuine_idle_single_desktop_popup_and_cycle_reset(tmp_path: Path) -> None:
    import datetime as _dt

    import colab_pilot_monitor as cpm

    root = _make_isolated_tmp_root(tmp_path)
    guard = cpm.IdleGuardManager(root_dir=root)
    notifies: list[tuple[str, str]] = []
    probe_calls: list[str] = []
    probes_store: dict[str, dict] = {}

    def idle_probe(sess_key: str) -> tuple[int, dict]:
        probe_calls.append(sess_key)
        parsed = cpm.parse_full_nvidia_smi_output("NVIDIA L4, 0 MiB, 23034 MiB, 0 %, 44\n")
        probes_store[sess_key] = parsed
        return 200, {"ok": True, "session": sess_key, "probe": parsed}

    t0 = 1_800_200_000.0

    # 1) Genuine idle for 25 min -> triggers 1st idle_alert + 1 desktop popup!
    evs_25 = guard.evaluate(
        usage={"balance": 500.0, "rate_per_hour": 2.73},
        sessions=[{"name": "idle-l4", "endpoint": "gpu-l4-idle", "status": "idle", "metrics": {"idle_s": 25 * 60}}],
        probes=probes_store,
        jobs=[],
        probe_session_fn=idle_probe,
        notify_fn=lambda t, b: notifies.append((t, b)),
        now_ts=t0,
    )
    assert len(evs_25) == 1 and evs_25[0]["kind"] == "idle_alert"
    assert len(notifies) == 1
    assert len(probe_calls) == 1

    # 2) At 40 min (+15 min) -> NO 2nd desktop popup! Web idle_minutes updated to 40.
    evs_40 = guard.evaluate(
        usage={"balance": 500.0, "rate_per_hour": 2.73},
        sessions=[{"name": "idle-l4", "endpoint": "gpu-l4-idle", "status": "idle", "metrics": {"idle_s": 40 * 60}}],
        probes=probes_store,
        jobs=[],
        probe_session_fn=idle_probe,
        notify_fn=lambda t, b: notifies.append((t, b)),
        now_ts=t0 + 15 * 60.0,
    )
    assert evs_40 == []
    assert len(notifies) == 1
    snap_40 = guard.snapshot()
    assert snap_40["active_idle_warnings"]["idle-l4"]["idle_minutes"] == 40
    assert snap_40["recent_events"][-1]["idle_minutes"] == 40

    # 3) At 55 min (+30 min) -> STILL NO 3rd desktop popup!
    evs_55 = guard.evaluate(
        usage={"balance": 500.0, "rate_per_hour": 2.73},
        sessions=[{"name": "idle-l4", "endpoint": "gpu-l4-idle", "status": "idle", "metrics": {"idle_s": 55 * 60}}],
        probes=probes_store,
        jobs=[],
        probe_session_fn=idle_probe,
        notify_fn=lambda t, b: notifies.append((t, b)),
        now_ts=t0 + 30 * 60.0,
    )
    assert evs_55 == []
    assert len(notifies) == 1
    assert guard.snapshot()["active_idle_warnings"]["idle-l4"]["idle_minutes"] == 55

    # 4) A new offline job runs at +35 min -> resets the idle cycle completely!
    t_job_run = t0 + 35 * 60.0
    new_job_running = {
        "job_id": "job-cycle-reset-1",
        "session": "idle-l4",
        "endpoint": "gpu-l4-idle",
        "entry": "train.py",
        "state": "running",
        "finished": False,
        "dry_run": False,
        "updated_at": _dt.datetime.fromtimestamp(t_job_run, tz=_dt.timezone.utc).isoformat(),
    }
    evs_run = guard.evaluate(
        usage={"balance": 500.0, "rate_per_hour": 2.73},
        sessions=[{"name": "idle-l4", "endpoint": "gpu-l4-idle", "status": "idle", "metrics": {"idle_s": 60 * 60}}],
        probes=probes_store,
        jobs=[new_job_running],
        probe_session_fn=idle_probe,
        notify_fn=lambda t, b: notifies.append((t, b)),
        now_ts=t_job_run,
    )
    assert evs_run == []
    assert len(notifies) == 1
    assert "idle-l4" not in guard.snapshot()["active_idle_warnings"]

    # 5) Job finishes at +45 min; 10 min later (+55 min) still < 20 min -> 0 new alerts;
    #    25 min after job finishes (+70 min) -> triggers 1 fresh alert for the new idle cycle!
    t_job_end = t0 + 45 * 60.0
    end_iso = _dt.datetime.fromtimestamp(t_job_end, tz=_dt.timezone.utc).isoformat()
    new_job_done = {
        **new_job_running,
        "state": "succeeded",
        "finished": True,
        "finished_at": end_iso,
        "updated_at": end_iso,
    }
    evs_post_10 = guard.evaluate(
        usage={"balance": 500.0, "rate_per_hour": 2.73},
        sessions=[{"name": "idle-l4", "endpoint": "gpu-l4-idle", "status": "idle", "metrics": {"idle_s": 80 * 60}}],
        probes=probes_store,
        jobs=[new_job_done],
        probe_session_fn=idle_probe,
        notify_fn=lambda t, b: notifies.append((t, b)),
        now_ts=t_job_end + 10 * 60.0,
    )
    assert evs_post_10 == []
    assert len(notifies) == 1

    evs_post_25 = guard.evaluate(
        usage={"balance": 500.0, "rate_per_hour": 2.73},
        sessions=[{"name": "idle-l4", "endpoint": "gpu-l4-idle", "status": "idle", "metrics": {"idle_s": 95 * 60}}],
        probes=probes_store,
        jobs=[new_job_done],
        probe_session_fn=idle_probe,
        notify_fn=lambda t, b: notifies.append((t, b)),
        now_ts=t_job_end + 25 * 60.0,
    )
    assert len(evs_post_25) == 1 and evs_post_25[0]["kind"] == "idle_alert"
    assert len(notifies) == 2

    # And at +40 min after job end -> again throttled, stays at 2 total popups!
    evs_post_40 = guard.evaluate(
        usage={"balance": 500.0, "rate_per_hour": 2.73},
        sessions=[{"name": "idle-l4", "endpoint": "gpu-l4-idle", "status": "idle", "metrics": {"idle_s": 110 * 60}}],
        probes=probes_store,
        jobs=[new_job_done],
        probe_session_fn=idle_probe,
        notify_fn=lambda t, b: notifies.append((t, b)),
        now_ts=t_job_end + 40 * 60.0,
    )
    assert evs_post_40 == []
    assert len(notifies) == 2










