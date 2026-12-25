#!/usr/bin/env python3
"""Colab Local Pilot — Localized Chinese Monitor Server & Auto-Refresh OAuth Bridge.

Wraps upstream ``colab-monitor`` with:
  - 100% Chinese UI assets version-controlled under ``src/monitor_ui/``
  - Automatic silent ``refresh_token`` renewal & atomic write-back to ``_runtime/auth/oauth_keyring.json``
  - Hot-reload of ``oauth_keyring.json`` (no restart needed after ``colab-pilot login``)
  - Clear scope diagnostic when Google consent missed the ``colaboratory`` scope
  - Strict privacy redaction (masked email like ``yu***@gmail.com``, zero raw tokens)
  - Integration with local anti-ban GPU watcher status (``_runtime/logs/watch_status.json``)
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

SRC_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SRC_DIR.parent
MONITOR_UI_DIR = SRC_DIR / "monitor_ui"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from colab_monitor import __version__ as MONITOR_VERSION  # noqa: E402
from colab_monitor import metrics, sources  # noqa: E402
from colab_monitor.poller import MIN_INTERVAL, ApiPoller  # noqa: E402
from colab_monitor.server import (  # noqa: E402
    CONTENT_SECURITY_POLICY,
    DEFAULT_LOG_DIR,
    STATIC_FILES,
    Dashboard,
    _enum_name,
    _is_loopback,
    _static as upstream_static,
    add_data_options,
    add_threshold_options,
    finish_args,
    thresholds_from,
)
from colab_monitor.usage_log import RETENTION_SECONDS, UsageLog  # noqa: E402

from colab_pilot_keyring import (  # noqa: E402
    COLAB_SCOPE,
    ensure_fresh_credentials,
    inspect_auth_state,
    mask_email,
    resolve_keyring_file,
    save_credentials_to_keyring,
)


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _redact(text: str | None) -> str | None:
    if not text:
        return text
    try:
        from colab_pilot import redact_secrets

        return redact_secrets(text)
    except Exception:
        return text


def _redact_obj(obj: Any) -> Any:
    try:
        from colab_pilot import redact_obj

        return redact_obj(obj)
    except Exception:
        return obj


def _human_duration_zh(seconds: float) -> str:
    sec = max(0, int(seconds))
    if sec < 60:
        return f"{sec} 秒"
    if sec < 3600:
        return f"{sec // 60} 分钟"
    if sec < 2 * 86400:
        h, m = divmod(sec // 60, 60)
        return f"{h} 小时 {m} 分钟" if m else f"{h} 小时"
    return f"{sec // 86400} 天"


def _localize_attention_items(items: list[dict[str, Any]], sessions: list[dict[str, Any]], insights: dict[str, Any]) -> list[dict[str, Any]]:
    """Translate upstream English attention alerts into clear plain Chinese."""
    by_ep = {s.get("endpoint"): s for s in sessions}
    jobs_by_path = {j.get("path"): j for j in insights.get("jobs") or []}
    run_info = insights.get("runway") or {}
    localized: list[dict[str, Any]] = []

    for item in items:
        out = dict(item)
        kind = out.get("kind")
        subject = out.get("subject") or "未知对象"
        if kind == "orphan":
            out["message"] = (
                f"发现孤儿云端机器「{subject}」：Google 正在持续计费，但本机 CLI 没有它的记录，建议核实后释放止损。"
            )
        elif kind == "runway":
            hours = run_info.get("hours")
            span = _human_duration_zh(hours * 3600) if isinstance(hours, (int, float)) else "较短时间"
            out["message"] = f"剩余算力点偏低：按当前耗点速度，预计将在约 {span} 后耗尽。"
        elif kind == "idle":
            s = by_ep.get(out.get("endpoint"))
            m = (s or {}).get("metrics") or {}
            idle_s = m.get("idle_s")
            idle_cost = m.get("idle_cost")
            dur_txt = _human_duration_zh(idle_s) if isinstance(idle_s, (int, float)) else "较长时间"
            cost_txt = f"（空转已消耗约 {idle_cost:.2f} 算力点）" if idle_cost else ""
            out["message"] = f"机器「{subject}」已空闲 {dur_txt}{cost_txt}，仍在计费，不用时建议尽快停机退卡。"
        elif kind == "stalled":
            j = jobs_by_path.get(out.get("path"))
            silent_s = (j or {}).get("silent_s")
            dur_txt = _human_duration_zh(silent_s) if isinstance(silent_s, (int, float)) else "较长时间"
            sess = out.get("session") or "云端机器"
            out["message"] = f"任务日志「{subject}」已连续 {dur_txt} 无新输出，但「{sess}」仍在运行，请检查是否卡死。"
        elif kind == "failed":
            msg = str(out.get("message") or "")
            if ": " in msg:
                err_tail = msg.split(": ", 1)[1]
                out["message"] = f"任务「{subject}」运行出错退出：{err_tail}"
            else:
                out["message"] = f"任务「{subject}」近期运行失败，请点击查看日志或历史记录定位原因。"
        localized.append(out)
    return localized


class PilotAuthDiagnosticError(RuntimeError):
    """Structured auth diagnostic so the UI can show clear Chinese guidance."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


class AutoRefreshColabBridge:
    """Thread-safe Colab API bridge with silent refresh_token persistence & hot-reload."""

    def __init__(self, auth_dir: Path | None = None, *, min_ttl_seconds: int = 120) -> None:
        self.auth_dir = auth_dir
        self.min_ttl_seconds = min_ttl_seconds
        self._lock = threading.Lock()
        self._file_sig: tuple[int, int] | None = None
        self._creds: Any | None = None
        self._session: Any | None = None
        self._client: Any | None = None
        self._last_saved_token: str | None = None
        self._masked_email: str | None = None
        self._email_fetched_for_sig: tuple[int, int] | None = None
        self.auto_refresh_count: int = 0
        self.last_refresh_at: str | None = None
        self.last_refresh_error: str | None = None
        self.last_issue_kind: str | None = None

    def _keyring_file(self) -> Path:
        return resolve_keyring_file(self.auth_dir)

    def current_file_sig(self) -> tuple[int, int] | None:
        path = self._keyring_file()
        try:
            st = path.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def has_external_update(self) -> bool:
        with self._lock:
            sig = self.current_file_sig()
            return sig is not None and sig != self._file_sig

    def _fetch_masked_email_once(self, token: str | None, sig: tuple[int, int] | None) -> None:
        if not token or sig == self._email_fetched_for_sig:
            return
        self._email_fetched_for_sig = sig
        try:
            qs = urllib.parse.urlencode({"access_token": token})
            url = f"https://oauth2.googleapis.com/tokeninfo?{qs}"
            req = urllib.request.Request(url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            email = data.get("email")
            if isinstance(email, str) and email.strip():
                self._masked_email = mask_email(email)
        except Exception:
            # Non-fatal: dashboard continues cleanly even if tokeninfo is temporarily unreachable.
            pass

    def _ensure_ready(self) -> Any:
        from colab_cli.client import Client, Prod
        from google.auth.transport import requests as google_requests

        sig = self.current_file_sig()
        auth_state = inspect_auth_state(self.auth_dir)

        if not auth_state["bound"]:
            self.last_issue_kind = "not_bound"
            raise PilotAuthDiagnosticError(
                "not_bound",
                "尚未绑定 Colab 主号凭证，请在终端运行 colab-pilot login 完成一次性跨设备授权。",
            )

        # Always run silent refresh check if token is missing/expired/near-expiry,
        # and atomically persist the refreshed token back into oauth_keyring.json.
        need_reload = self._client is None or sig != self._file_sig
        creds, refreshed, refresh_err = ensure_fresh_credentials(
            self.auth_dir,
            min_ttl_seconds=self.min_ttl_seconds,
        )
        if refresh_err:
            self.last_refresh_error = _redact(refresh_err)
        else:
            self.last_refresh_error = None
        if refreshed:
            self.auto_refresh_count += 1
            self.last_refresh_at = _now_iso()
            need_reload = True
            sig = self.current_file_sig()
            auth_state = inspect_auth_state(self.auth_dir)

        if creds is not None:
            self._creds = creds
            self._last_saved_token = getattr(creds, "token", None)
            self._fetch_masked_email_once(self._last_saved_token, sig)
            self._file_sig = sig

        if not auth_state["has_colab_scope"]:
            self.last_issue_kind = "missing_scope"
            raise PilotAuthDiagnosticError(
                "missing_scope",
                "当前 Google 授权缺少 Colab 核心权限 (colaboratory)，因此 Google 返回 401 Unauthorized。"
                "请在终端运行 `colab-pilot login` 重新授权，并在 Google 权限页务必勾选【全选 (Select all)】后再点继续；"
                "完成后本面板会自动识别新凭证并实时恢复数据，无需重启。",
            )

        if creds is None:
            self.last_issue_kind = "auth_error"
            raise PilotAuthDiagnosticError(
                "auth_error",
                self.last_refresh_error or "无法加载本地 OAuth2 凭证，请运行 colab-pilot login 重新授权。",
            )

        if need_reload or self._client is None:
            self._session = google_requests.AuthorizedSession(creds)
            self._client = Client(Prod(), self._session)
            self._file_sig = self.current_file_sig()

        self.last_issue_kind = None
        return self._client

    def _persist_if_rotated(self) -> None:
        if self._creds is None:
            return
        tok = getattr(self._creds, "token", None)
        if tok and tok != self._last_saved_token:
            save_credentials_to_keyring(self._creds, self.auth_dir)
            self._last_saved_token = tok
            self._file_sig = self.current_file_sig()
            self.auto_refresh_count += 1
            self.last_refresh_at = _now_iso()
            self.last_refresh_error = None

    def fetch_usage(self) -> dict[str, Any]:
        with self._lock:
            client = self._ensure_ready()
            try:
                info = client.get_consumption_user_info()
            except Exception as exc:
                self._classify_runtime_error(exc)
                raise
            self._persist_if_rotated()
            return {
                "balance": info.paid_compute_units_balance,
                "rate_per_hour": info.consumption_rate_hourly,
                "assignments_count": info.assignments_count,
            }

    def fetch_assignments(self) -> list[dict[str, Any]]:
        with self._lock:
            client = self._ensure_ready()
            try:
                items = client.list_assignments()
            except Exception as exc:
                self._classify_runtime_error(exc)
                raise
            self._persist_if_rotated()
            return [
                {
                    "endpoint": a.endpoint,
                    "accelerator": _enum_name(a.accelerator),
                    "variant": _enum_name(a.variant),
                    "machine_shape": _enum_name(a.machine_shape),
                }
                for a in items
            ]

    def _classify_runtime_error(self, exc: Exception) -> None:
        msg = str(exc).lower()
        if "401" in msg or "unauthorized" in msg:
            self.last_issue_kind = "unauthorized"
        elif "403" in msg or "forbidden" in msg:
            self.last_issue_kind = "forbidden"
        else:
            self.last_issue_kind = "network"

    def status_snapshot(self) -> dict[str, Any]:
        with self._lock:
            auth_state = inspect_auth_state(self.auth_dir)
            return {
                **auth_state,
                "masked_email": self._masked_email or auth_state.get("account_masked"),
                "auto_refresh_enabled": bool(auth_state.get("has_refresh_token")),
                "auto_refresh_count": self.auto_refresh_count,
                "last_refresh_at": self.last_refresh_at,
                "last_refresh_error": self.last_refresh_error,
                "issue_kind": self.last_issue_kind
                or (
                    "not_bound"
                    if not auth_state.get("bound")
                    else ("missing_scope" if not auth_state.get("has_colab_scope") else None)
                ),
            }


class HotReloadApiPoller(ApiPoller):
    """ApiPoller that wakes immediately when ``oauth_keyring.json`` is updated."""

    def __init__(
        self,
        bridge: AutoRefreshColabBridge,
        interval: float = 60.0,
        max_interval: float = 600.0,
        on_sample=None,
    ) -> None:
        super().__init__(
            fetch_usage=bridge.fetch_usage,
            fetch_assignments=bridge.fetch_assignments,
            interval=interval,
            max_interval=max_interval,
            on_sample=on_sample,
        )
        self._bridge = bridge

    def poll_once(self) -> None:
        super().poll_once()
        # Ensure any stored error message is strictly scrubbed of token patterns.
        with self._lock:
            if self._error:
                self._error = _redact(self._error)

    def run(self, stop: threading.Event) -> None:
        """Poll on schedule, or immediately if the user re-authenticates via CLI."""
        while not stop.is_set():
            self.poll_once()
            with self._lock:
                wait = self._interval
            deadline = time.monotonic() + wait
            while not stop.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                if self._bridge.has_external_update():
                    with self._lock:
                        self._interval = self._base_interval
                    break
                stop.wait(min(3.0, remaining))


def _is_pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            SYNCHRONIZE = 0x00100000
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = ctypes.windll.kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                False,
                int(pid),
            )
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong()
                if ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return exit_code.value == 259  # STILL_ACTIVE
                return False
            finally:
                ctypes.windll.kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _terminate_pid_tree(pid: int) -> None:
    """Terminate ONLY the local watcher subprocess tree (never touches remote Colab runtimes)."""
    if pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                timeout=10.0,
            )
        except Exception:
            pass
    else:
        try:
            os.kill(pid, 15)
        except OSError:
            pass


_SAFE_SESSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")


class WatchProcessManager:
    """Thread-safe local subprocess manager for ``colab_pilot.py watch``."""

    def __init__(
        self,
        *,
        watch_status_path: Path | None = None,
        root_dir: Path | None = None,
        popen_fn: Callable[..., Any] | None = None,
        terminate_fn: Callable[[int], None] | None = None,
    ) -> None:
        from colab_pilot import is_c_drive_path, runtime_paths

        self.root_dir = (root_dir or PROJECT_ROOT).resolve()
        paths = runtime_paths(self.root_dir)
        self.watch_status_path = (watch_status_path or paths["watch_status"]).resolve()
        if is_c_drive_path(self.watch_status_path):
            raise RuntimeError(f"Zero-C-drive policy violation: watch_status_path={self.watch_status_path}")
        self.watch_log_path = self.watch_status_path.parent / "watch_runner.log"
        if is_c_drive_path(self.watch_log_path):
            raise RuntimeError(f"Zero-C-drive policy violation: watch_log_path={self.watch_log_path}")

        self._lock = threading.Lock()
        self._proc: Any | None = None
        self._pid: int | None = None
        self._log_fh: Any | None = None
        self._popen_fn = popen_fn or subprocess.Popen
        self._terminate_fn = terminate_fn or _terminate_pid_tree

    def _read_status_unlocked(self) -> dict[str, Any] | None:
        if not self.watch_status_path.exists():
            return None
        try:
            raw = json.loads(self.watch_status_path.read_text(encoding="utf-8"))
            return _redact_obj(raw) if isinstance(raw, dict) else None
        except Exception:
            return None

    def _close_log_unlocked(self) -> None:
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except Exception:
                pass
            self._log_fh = None

    def _reap_if_exited_unlocked(self) -> tuple[bool, int | None]:
        if self._proc is None:
            return False, None
        poll = getattr(self._proc, "poll", None)
        if callable(poll):
            rc = poll()
            if rc is not None:
                self._proc = None
                self._pid = None
                self._close_log_unlocked()
                return False, None
            return True, self._pid
        if self._pid and _is_pid_alive(self._pid):
            return True, self._pid
        self._proc = None
        self._pid = None
        self._close_log_unlocked()
        return False, None

    def is_running(self) -> tuple[bool, int | None]:
        with self._lock:
            return self._reap_if_exited_unlocked()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            running, pid = self._reap_if_exited_unlocked()
            status = self._read_status_unlocked() or {}

        next_attempt_at = status.get("next_attempt_at")
        next_in_sec: int | None = None
        if running and isinstance(next_attempt_at, str) and next_attempt_at:
            try:
                dt = datetime.datetime.fromisoformat(next_attempt_at.replace("Z", "+00:00"))
                diff = (dt - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
                next_in_sec = max(0, int(round(diff)))
            except Exception:
                next_in_sec = None

        raw_state = status.get("state")
        if running and raw_state in (None, "idle", "cancelled", "dry_run_ok", "completed", "max_attempts_reached"):
            effective_state = "initializing"
        else:
            effective_state = raw_state or "idle"

        return {
            "running": running,
            "pid": pid if running else None,
            "state": effective_state,
            "requested_gpu": status.get("requested_gpu"),
            "current_target_gpu": status.get("current_target_gpu") or status.get("requested_gpu"),
            "fallback_gpu": status.get("fallback_gpu"),
            "fallback_after": status.get("fallback_after", 3),
            "high_mem": bool(status.get("high_mem", False)),
            "interval_sec": status.get("interval_sec"),
            "interval_clamped": bool(status.get("interval_clamped", False)),
            "attempt": int(status.get("attempt") or 0),
            "max_attempts": int(status.get("max_attempts") or 30),
            "consecutive_capacity_errors": int(status.get("consecutive_capacity_errors") or 0),
            "assigned_gpu": status.get("assigned_gpu"),
            "nvidia_smi": status.get("nvidia_smi"),
            "session": status.get("session"),
            "last_message": status.get("last_message"),
            "last_error_kind": status.get("last_error_kind"),
            "next_wait_sec": status.get("next_wait_sec") if running else None,
            "next_attempt_at": next_attempt_at if running else None,
            "next_attempt_in_sec": next_in_sec,
            "started_at": status.get("started_at"),
            "updated_at": status.get("updated_at"),
            "desktop_notify": bool(status.get("desktop_notify", True)),
            "dry_run": bool(status.get("dry_run", False)),
            "acquired_event_id": status.get("acquired_event_id"),
            "acquired_at": status.get("acquired_at"),
            "events": (status.get("events") or [])[-12:],
        }

    def start(self, params: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        from colab_pilot import (
            DEFAULT_WATCH_INTERVAL_SEC,
            PILOT_VERSION,
            SUPPORTED_GPUS,
            build_isolated_env,
            clamp_watch_interval,
            runtime_paths,
            write_json_atomic,
        )

        if not isinstance(params, dict):
            return 400, {"ok": False, "error": "请求体必须为 JSON 对象。"}

        gpu = str(params.get("gpu") or "").strip().upper()
        if gpu not in SUPPORTED_GPUS:
            return 400, {
                "ok": False,
                "error": f"不支持的显卡型号「{gpu or '空'}」，仅支持：{', '.join(SUPPORTED_GPUS)}。",
            }

        raw_fb = params.get("fallback")
        fallback: str | None = None
        if raw_fb is not None and str(raw_fb).strip().lower() not in ("", "none", "null"):
            fallback = str(raw_fb).strip().upper()
            if fallback not in SUPPORTED_GPUS:
                return 400, {
                    "ok": False,
                    "error": f"不支持的备选降级卡型「{fallback}」，仅支持：{', '.join(SUPPORTED_GPUS)}。",
                }
            if fallback == gpu:
                fallback = None

        try:
            fallback_after = max(1, min(20, int(params.get("fallback_after", 3))))
        except (TypeError, ValueError):
            fallback_after = 3

        try:
            req_interval = int(params.get("interval_sec", DEFAULT_WATCH_INTERVAL_SEC))
        except (TypeError, ValueError):
            req_interval = DEFAULT_WATCH_INTERVAL_SEC
        safe_interval, interval_clamped = clamp_watch_interval(req_interval)

        try:
            max_attempts = max(1, min(200, int(params.get("max_attempts", 30))))
        except (TypeError, ValueError):
            max_attempts = 30

        high_mem = bool(params.get("high_mem", False))
        desktop_notify = bool(params.get("desktop_notify", True))
        dry_run = bool(params.get("dry_run", False))

        session_name: str | None = None
        if params.get("session"):
            cand = str(params["session"]).strip()
            if not _SAFE_SESSION_RE.match(cand):
                return 400, {"ok": False, "error": "自定义会话名称仅支持字母、数字、下划线和连字符（最长 48 字符）。"}
            session_name = cand

        with self._lock:
            running, active_pid = self._reap_if_exited_unlocked()
            if running:
                return 409, {
                    "ok": False,
                    "error": f"后台已有正在运行的蹲卡任务（PID={active_pid}），请先停止当前任务后再启动新任务。",
                    "watcher": self._snapshot_locked_unlocked_preview(running=True, pid=active_pid),
                }

            paths = runtime_paths(PROJECT_ROOT)
            venv_python = paths["venv_python"] if paths["venv_python"].exists() else Path(sys.executable)
            pilot_script = SRC_DIR / "colab_pilot.py"

            cmd = [
                str(venv_python),
                str(pilot_script),
                "watch",
                "--gpu",
                gpu,
                "--interval-sec",
                str(safe_interval),
                "--max-attempts",
                str(max_attempts),
                "--fallback-after",
                str(fallback_after),
                "--desktop-notify" if desktop_notify else "--no-desktop-notify",
            ]
            if fallback:
                cmd += ["--fallback", fallback]
            if high_mem:
                cmd.append("--high-mem")
            if session_name:
                cmd += ["-s", session_name]
            if dry_run:
                cmd.append("--dry-run")

            env = build_isolated_env(PROJECT_ROOT)
            env["COLAB_PILOT_WATCH_STATUS"] = str(self.watch_status_path)
            if interval_clamped:
                env["COLAB_PILOT_INTERVAL_CLAMPED"] = "1"
            else:
                env.pop("COLAB_PILOT_INTERVAL_CLAMPED", None)
            if not desktop_notify:
                env["COLAB_PILOT_NO_DESKTOP_NOTIFY"] = "1"
            else:
                env.pop("COLAB_PILOT_NO_DESKTOP_NOTIFY", None)

            now = _now_iso()
            init_msg = (
                f"正在启动安全蹲卡进程（目标 {gpu}，备选 {fallback or '无'}，防封号间隔 {safe_interval}s"
                f"{'，已从 ' + str(req_interval) + 's 自动抬升至安全红线' if interval_clamped else ''}）..."
            )
            write_json_atomic(
                self.watch_status_path,
                {
                    "version": PILOT_VERSION,
                    "pid": None,
                    "session": session_name,
                    "requested_gpu": gpu,
                    "current_target_gpu": gpu,
                    "fallback_gpu": fallback,
                    "fallback_after": fallback_after,
                    "high_mem": high_mem,
                    "interval_sec": safe_interval,
                    "interval_clamped": interval_clamped,
                    "max_attempts": max_attempts,
                    "auto_stop": False,
                    "desktop_notify": desktop_notify,
                    "dry_run": dry_run,
                    "exec_script": None,
                    "state": "initializing",
                    "attempt": 0,
                    "consecutive_capacity_errors": 0,
                    "assigned_gpu": None,
                    "nvidia_smi": None,
                    "last_error_kind": None,
                    "last_message": init_msg,
                    "next_wait_sec": None,
                    "next_attempt_at": None,
                    "acquired_event_id": None,
                    "acquired_at": None,
                    "started_at": now,
                    "updated_at": now,
                    "events": [{"at": now, "state": "initializing", "attempt": 0, "message": init_msg}],
                },
            )

            self.watch_log_path.parent.mkdir(parents=True, exist_ok=True)
            creationflags = 0
            if os.name == "nt":
                creationflags = (
                    getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
                    | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
                )
            log_fh = open(self.watch_log_path, "ab")
            try:
                proc = self._popen_fn(
                    cmd,
                    cwd=str(PROJECT_ROOT),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fh,
                    stderr=log_fh,
                    creationflags=creationflags,
                    close_fds=True,
                )
            except Exception as exc:
                log_fh.close()
                return 500, {"ok": False, "error": f"启动蹲卡子进程失败：{_redact(str(exc))}"}

            self._proc = proc
            self._pid = getattr(proc, "pid", None)
            self._log_fh = log_fh

        # If dry_run, give the lightweight self-check a short moment to complete cleanly
        if dry_run:
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                still, _ = self.is_running()
                if not still:
                    break
                time.sleep(0.1)

        snap = self.snapshot()
        return 200, {
            "ok": True,
            "pid": snap.get("pid") or self._pid,
            "interval_sec": safe_interval,
            "interval_clamped": interval_clamped,
            "dry_run": dry_run,
            "watcher": snap,
        }

    def _snapshot_locked_unlocked_preview(self, *, running: bool, pid: int | None) -> dict[str, Any]:
        status = self._read_status_unlocked() or {}
        return {
            "running": running,
            "pid": pid,
            "state": status.get("state") or ("watching" if running else "idle"),
            "requested_gpu": status.get("requested_gpu"),
            "current_target_gpu": status.get("current_target_gpu") or status.get("requested_gpu"),
            "fallback_gpu": status.get("fallback_gpu"),
            "attempt": int(status.get("attempt") or 0),
            "max_attempts": int(status.get("max_attempts") or 30),
            "interval_sec": status.get("interval_sec"),
            "last_message": status.get("last_message"),
        }

    def stop(self) -> tuple[int, dict[str, Any]]:
        from colab_pilot import PILOT_VERSION, write_json_atomic

        with self._lock:
            running, pid = self._reap_if_exited_unlocked()
            stopped_pid = pid if running else None
            proc = self._proc
            if running and pid:
                # ONLY terminate the local watch waiting-loop process; NEVER stop any cloud GPU!
                self._terminate_fn(pid)
                if proc is not None and callable(getattr(proc, "wait", None)):
                    try:
                        proc.wait(timeout=3.0)
                    except Exception:
                        pass
            self._proc = None
            self._pid = None
            self._close_log_unlocked()

            existing = self._read_status_unlocked() or {}
            now = _now_iso()
            msg = "已手动停止蹲卡（仅终止本机等待循环，现有在线云端显卡完全不受影响）。"
            events = list(existing.get("events") or [])
            events.append(
                {
                    "at": now,
                    "state": "cancelled",
                    "attempt": int(existing.get("attempt") or 0),
                    "message": msg,
                }
            )
            if len(events) > 100:
                events = events[-100:]
            updated = {
                **existing,
                "version": existing.get("version") or PILOT_VERSION,
                "state": "cancelled",
                "last_message": msg,
                "next_wait_sec": None,
                "next_attempt_at": None,
                "updated_at": now,
                "events": events,
            }
            write_json_atomic(self.watch_status_path, updated)

        return 200, {
            "ok": True,
            "stopped": bool(running),
            "pid": stopped_pid,
            "watcher": self.snapshot(),
        }


class PilotDashboard(Dashboard):
    """Localized Dashboard enriching ``/api/state`` with Pilot auth, watch & proxy telemetry."""

    def __init__(
        self,
        *args: Any,
        bridge: AutoRefreshColabBridge | None = None,
        watch_status_path: Path | None = None,
        auth_dir: Path | None = None,
        runtime_dir: Path | None = None,
        watch_manager: WatchProcessManager | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.bridge = bridge
        self.watch_status_path = watch_status_path
        self.auth_dir = auth_dir
        self.runtime_dir = runtime_dir
        self.watch_manager = watch_manager or WatchProcessManager(watch_status_path=watch_status_path)
        self._proxy_cache: tuple[float, dict[str, Any]] | None = None

    def _read_watch_status(self) -> dict[str, Any] | None:
        path = self.watch_status_path or self.watch_manager.watch_status_path
        if not path or not path.exists():
            return None
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            return _redact_obj(raw) if isinstance(raw, dict) else None
        except Exception:
            return None

    def _proxy_status(self) -> dict[str, Any]:
        now = time.monotonic()
        if self._proxy_cache and now - self._proxy_cache[0] < 15.0:
            return self._proxy_cache[1]
        from colab_pilot import DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT, check_tcp_port

        info = {
            "address": f"{DEFAULT_PROXY_HOST}:{DEFAULT_PROXY_PORT}",
            "reachable": check_tcp_port(DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT, timeout=0.25),
            "active_https_proxy": os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY"),
        }
        self._proxy_cache = (now, info)
        return info

    def handle_post(self, path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if path == "/api/watch/start":
            return self.watch_manager.start(payload)
        if path == "/api/watch/stop":
            return self.watch_manager.stop()
        return 404, {"ok": False, "error": f"未知接口路径：{path}"}

    def _state(self, thresholds: metrics.Thresholds | None = None) -> dict[str, Any]:
        payload = super()._state(thresholds)
        if payload.get("api", {}).get("error"):
            payload["api"]["error"] = _redact(payload["api"]["error"])

        insights = payload.get("insights") or {}
        if "attention" in insights:
            insights["attention"] = _localize_attention_items(
                insights["attention"],
                payload.get("sessions") or [],
                insights,
            )

        if self.bridge is not None:
            auth_snapshot = self.bridge.status_snapshot()
        else:
            auth_state = inspect_auth_state(self.auth_dir)
            auth_snapshot = {
                **auth_state,
                "masked_email": auth_state.get("account_masked"),
                "auto_refresh_enabled": bool(auth_state.get("has_refresh_token")),
                "auto_refresh_count": 0,
                "last_refresh_at": None,
                "last_refresh_error": None,
                "issue_kind": (
                    "not_bound"
                    if not auth_state.get("bound")
                    else ("missing_scope" if not auth_state.get("has_colab_scope") else None)
                ),
            }

        samples_count = len(self.usage_log.read()) if self.usage_log else 0
        watcher_snap = _redact_obj(self.watch_manager.snapshot())
        payload["watcher"] = watcher_snap
        payload["pilot"] = {
            "version": "0.2.0",
            "locale": "zh-CN",
            "auth": _redact_obj(auth_snapshot),
            "watch": self._read_watch_status(),
            "watcher": watcher_snap,
            "proxy": self._proxy_status(),
            "usage_log_samples": samples_count,
            "runtime_dir": str(self.runtime_dir) if self.runtime_dir else None,
        }
        return payload


def read_static_asset(name: str) -> bytes:
    """Serve localized Chinese asset from ``src/monitor_ui/`` when available, else upstream."""
    local_candidate = MONITOR_UI_DIR / name
    if local_candidate.is_file():
        return local_candidate.read_bytes()
    return upstream_static(name)


def _is_loopback_origin_url(url_value: str) -> bool:
    try:
        parsed = urlparse(url_value.strip())
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    hostname = (parsed.hostname or "").strip("[]")
    return _is_loopback(hostname)


def make_pilot_server(app: Dashboard, host: str, port: int) -> ThreadingHTTPServer:
    if not _is_loopback(host):
        raise ValueError(
            f"Security policy: colab-pilot monitor must bind to loopback only (127.0.0.1/localhost), got {host!r}"
        )

    class Handler(BaseHTTPRequestHandler):
        server_version = f"colab-monitor/{MONITOR_VERSION}"

        def _host_ok(self) -> bool:
            header = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
            return _is_loopback(header)

        def _csrf_ok(self) -> tuple[bool, str]:
            if not self._host_ok():
                return False, "forbidden host"
            origin = self.headers.get("Origin")
            if origin is not None and not _is_loopback_origin_url(origin):
                return False, "forbidden cross-origin request"
            referer = self.headers.get("Referer")
            if referer is not None and not _is_loopback_origin_url(referer):
                return False, "forbidden cross-origin referer"
            sec_fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if sec_fetch_site and sec_fetch_site not in ("same-origin", "same-site", "none"):
                return False, "forbidden cross-site fetch"
            req_hdr = (self.headers.get("X-Colab-Pilot-Request") or "").strip()
            if req_hdr != "1":
                return False, "missing required X-Colab-Pilot-Request header"
            return True, ""

        def _send(self, status: int, body: bytes, content_type: str, cache: str = "no-store") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if content_type.startswith("text/html"):
                self.send_header("Content-Security-Policy", CONTENT_SECURITY_POLICY)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                pass

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(_redact_obj(payload), ensure_ascii=False).encode("utf-8")
            self._send(status, body, "application/json; charset=utf-8")

        def do_GET(self) -> None:
            if not self._host_ok():
                self._send(403, b"forbidden host\n", "text/plain; charset=utf-8")
                return
            url = urlparse(self.path)
            if url.path in STATIC_FILES:
                name, content_type = STATIC_FILES[url.path]
                cache = "public, max-age=604800" if name.startswith("fonts/") else "no-store"
                self._send(200, read_static_asset(name), content_type, cache)
                return
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            status, payload = app.handle(url.path, query)
            self._send_json(status, payload)

        def do_POST(self) -> None:
            ok, reason = self._csrf_ok()
            if not ok:
                self._send_json(403, {"ok": False, "error": f"跨站安全拦截：{reason}"})
                return
            url = urlparse(self.path)
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._send_json(400, {"ok": False, "error": "无效的 Content-Length"})
                return
            if length < 0 or length > 65536:
                self._send_json(413, {"ok": False, "error": "请求体过大"})
                return
            raw_body = self.rfile.read(length) if length > 0 else b""
            if raw_body.strip():
                try:
                    data = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    self._send_json(400, {"ok": False, "error": "请求体不是合法 JSON"})
                    return
                if not isinstance(data, dict):
                    self._send_json(400, {"ok": False, "error": "请求体必须为 JSON 对象"})
                    return
            else:
                data = {}

            handler_fn = getattr(app, "handle_post", None)
            if not callable(handler_fn):
                self._send_json(405, {"ok": False, "error": "当前服务不支持 POST 操作"})
                return
            status, payload = handler_fn(url.path, data)
            self._send_json(status, payload)

        def do_OPTIONS(self) -> None:
            # Never grant cross-origin CORS preflight access to local control endpoints.
            self._send(403, b"cross-origin preflight forbidden\n", "text/plain; charset=utf-8")

        def log_message(self, format: str, *args: Any) -> None:
            pass

    return ThreadingHTTPServer((host, port), Handler)


def _err(message: str) -> None:
    print(f"[colab-monitor] {message}", file=sys.stderr, flush=True)


def _is_pilot_monitor(host: str, port: int) -> bool:
    probe = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://{probe}:{port}/api/state", timeout=2.0) as resp:
            return (resp.headers.get("Server") or "").startswith("colab-monitor/")
    except OSError:
        return False


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="colab-pilot-monitor",
        description="Colab Local Pilot 全中文可视化算力与显卡监控服务",
    )
    p.add_argument("subcmd", nargs="?", default="serve", choices=["serve", "status"])
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--interval", type=float, default=60.0)
    p.add_argument("--watch-status", default=None)
    p.add_argument("--auth-dir", default=None)
    p.add_argument("--runtime-dir", default=None)
    p.add_argument("--json", action="store_true", help="status 模式下输出 JSON")
    add_data_options(p)
    add_threshold_options(p)
    p.add_argument("--open", action="store_true")
    p.add_argument("--version", action="version", version=f"colab-monitor {MONITOR_VERSION}")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass

    p = _build_parser()
    args = p.parse_args(argv if argv is not None else sys.argv[1:])
    if args.interval < MIN_INTERVAL:
        p.error(f"--interval 最小为 {MIN_INTERVAL:.0f} 秒")
    if args.subcmd == "serve" and not _is_loopback(args.host):
        p.error(f"安全红线：监控服务仅允许绑定本机回环地址 (127.0.0.1 / localhost)，禁止绑定 {args.host}")
    args = finish_args(p, args)

    auth_dir = Path(args.auth_dir).resolve() if args.auth_dir else None
    watch_path = Path(args.watch_status).resolve() if args.watch_status else None
    runtime_dir = Path(args.runtime_dir).resolve() if args.runtime_dir else None

    usage_log = UsageLog(os.path.expanduser(args.usage_log))
    usage_log.prune(before=time.time() - RETENTION_SECONDS)

    bridge: AutoRefreshColabBridge | None = None
    poller: HotReloadApiPoller | None = None

    if args.subcmd == "status":
        if not args.no_api:
            bridge = AutoRefreshColabBridge(auth_dir=auth_dir)
            poller = HotReloadApiPoller(bridge, interval=args.interval, on_sample=usage_log.append)
            poller.poll_once()
        app = PilotDashboard(
            poller=poller,
            sessions_path=args.config,
            history_dir=args.history_dir,
            log_files=args.log,
            log_dirs=args.log_dir,
            usage_log=usage_log,
            auth=None if args.no_api else args.auth,
            thresholds=thresholds_from(args),
            bridge=bridge,
            watch_status_path=watch_path,
            auth_dir=auth_dir,
            runtime_dir=runtime_dir,
        )
        _, state = app.handle("/api/state", {})
        if args.json:
            print(json.dumps(state, indent=2, ensure_ascii=False))
        else:
            api = state["api"]
            pilot_auth = state["pilot"]["auth"]
            u = api.get("usage")
            print("=" * 60)
            print("  Colab 算力监控摘要 (全中文版)")
            print("=" * 60)
            if pilot_auth.get("masked_email"):
                print(f"  已绑定账号 : {pilot_auth['masked_email']} (自动静默续期={'已开启' if pilot_auth['auto_refresh_enabled'] else '未开启'})")
            if u:
                print(f"  剩余算力点 : {u['balance']:.2f}")
                print(f"  耗点速度   : {u['rate_per_hour']:.2f} 点/小时")
                print(f"  活跃云端卡 : {len([s for s in state['sessions'] if s['status'] in ('busy', 'idle', 'orphan', 'stopping')])} 台")
            elif api.get("error"):
                print(f"  连接状态   : 异常 — {api['error']}")
            else:
                print("  连接状态   : 本地只读模式 (--no-api)")
            print(f"  历史采样点 : {state['pilot']['usage_log_samples']} 条 (持久化于 {args.usage_log})")
            print("=" * 60)
        return 0

    app = PilotDashboard(
        poller=None,
        sessions_path=args.config,
        history_dir=args.history_dir,
        log_files=args.log,
        log_dirs=args.log_dir,
        usage_log=usage_log,
        auth=None if args.no_api else args.auth,
        thresholds=thresholds_from(args),
        bridge=None,
        watch_status_path=watch_path,
        auth_dir=auth_dir,
        runtime_dir=runtime_dir,
    )

    try:
        server = make_pilot_server(app, args.host, args.port)
    except OSError as exc:
        if exc.errno in (48, 98, 10048) and _is_pilot_monitor(args.host, args.port):
            url = f"http://{'127.0.0.1' if _is_loopback(args.host) else args.host}:{args.port}/"
            _err(f"中文监控面板已在运行：{url}")
            if args.open:
                webbrowser.open(url)
            return 0
        if exc.errno in (48, 98, 10048):
            _err(f"端口 {args.port} 已被其他程序占用，请改用 --port {args.port + 1} 或先运行 colab-pilot monitor --stop。")
        else:
            _err(f"无法监听 {args.host}:{args.port}：{exc.strerror or exc}")
        return 1

    stop = threading.Event()
    if not args.no_api:
        bridge = AutoRefreshColabBridge(auth_dir=auth_dir)
        poller = HotReloadApiPoller(bridge, interval=args.interval, on_sample=usage_log.append)
        app.bridge = bridge
        app.poller = poller
        poller.poll_once()
        snap = poller.snapshot()
        if snap["error"]:
            _err(f"首次连接 Colab 提示（将在后台自动重试并在重新授权后热加载）：{snap['error']}")
        threading.Thread(
            target=lambda: (stop.wait(min(3.0, args.interval)), poller.run(stop)),
            daemon=True,
        ).start()

    shown_host = "127.0.0.1" if _is_loopback(args.host) else args.host
    url = f"http://{shown_host}:{server.server_address[1]}/"
    _err(f"全中文算力监控面板已就绪：{url}  (按 Ctrl-C 停止)")
    if args.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        _err("监控服务已停止。")
    finally:
        stop.set()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
