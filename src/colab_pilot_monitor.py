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
import hmac
import json
import os
import random
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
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

from colab_pilot_fs import (  # noqa: E402
    read_bytes_with_retry,
    read_json_safe,
    write_bytes_atomic,
)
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

    def fetch_listed_assignments(self) -> list[Any]:
        """Return full ``ListedAssignment`` objects (including ``runtime_proxy_info``) for adoption & token refresh."""
        with self._lock:
            client = self._ensure_ready()
            try:
                items = list(client.list_assignments() or [])
            except Exception as exc:
                self._classify_runtime_error(exc)
                raise
            self._persist_if_rotated()
            return items

    def fetch_assignments(self) -> list[dict[str, Any]]:
        items = self.fetch_listed_assignments()
        return [
            {
                "endpoint": a.endpoint,
                "accelerator": _enum_name(a.accelerator),
                "variant": _enum_name(a.variant),
                "machine_shape": _enum_name(a.machine_shape),
            }
            for a in items
        ]

    def unassign_endpoint(self, endpoint: str) -> dict[str, Any]:
        """Directly unassign a Colab runtime endpoint via ``/tun/m/unassign/{endpoint}``."""
        ep = str(endpoint or "").strip()
        if not ep:
            raise ValueError("endpoint 不能为空")
        with self._lock:
            client = self._ensure_ready()
            try:
                client.unassign(ep)
            except Exception as exc:
                self._classify_runtime_error(exc)
                raise
            self._persist_if_rotated()
        return {"ok": True, "endpoint": ep}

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
    """ApiPoller with keyring hot-reload and 180s Lazy Sleep Mode (zero idle traffic)."""

    def __init__(
        self,
        bridge: AutoRefreshColabBridge,
        interval: float = 60.0,
        max_interval: float = 600.0,
        on_sample=None,
        *,
        idle_sleep_after_sec: float = 180.0,
        should_stay_awake_fn: Callable[[], bool] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__(
            fetch_usage=bridge.fetch_usage,
            fetch_assignments=bridge.fetch_assignments,
            interval=interval,
            max_interval=max_interval,
            clock=clock,
            on_sample=on_sample,
        )
        self._bridge = bridge
        self._idle_sleep_after_sec = max(1.0, float(idle_sleep_after_sec))
        self._should_stay_awake_fn = should_stay_awake_fn
        self._wake_event = threading.Event()
        self._last_client_seen_mono: float = self._clock()
        self._last_client_seen_iso: str = _now_iso()
        self._sleeping: bool = False
        self._sleep_since: str | None = None
        self._wake_count: int = 0
        self._poll_count: int = 0

    def touch_client(self, *, wake_if_sleeping: bool = True) -> bool:
        """Record active browser/client visit; returns True if this woke the poller from sleep."""
        now_m = self._clock()
        now_i = _now_iso()
        woke = False
        with self._lock:
            self._last_client_seen_mono = now_m
            self._last_client_seen_iso = now_i
            if self._sleeping and wake_if_sleeping:
                self._sleeping = False
                self._sleep_since = None
                self._wake_count += 1
                self._interval = self._base_interval
                woke = True
        if woke:
            self._wake_event.set()
        return woke

    def force_refresh_soon(self) -> None:
        """Trigger an immediate background poll cycle (e.g. after stopping a session)."""
        with self._lock:
            self._sleeping = False
            self._sleep_since = None
            self._interval = self._base_interval
        self._wake_event.set()

    def should_sleep(self) -> bool:
        """Return True iff idle > threshold AND no active watcher/guard/job requires polling."""
        with self._lock:
            idle_s = self._clock() - self._last_client_seen_mono
        if idle_s <= self._idle_sleep_after_sec:
            return False
        if self._should_stay_awake_fn is not None:
            try:
                if self._should_stay_awake_fn():
                    return False
            except Exception:
                return False
        return True

    def lazy_sleep_snapshot(self) -> dict[str, Any]:
        stay_awake = False
        if self._should_stay_awake_fn is not None:
            try:
                stay_awake = bool(self._should_stay_awake_fn())
            except Exception:
                stay_awake = False
        with self._lock:
            idle_s = max(0.0, self._clock() - self._last_client_seen_mono)
            return {
                "enabled": True,
                "sleeping": self._sleeping,
                "idle_threshold_sec": int(self._idle_sleep_after_sec),
                "idle_seconds": int(idle_s),
                "stay_awake_active": stay_awake,
                "wake_count": self._wake_count,
                "poll_count": self._poll_count,
                "sleep_since": self._sleep_since,
                "last_client_seen_at": self._last_client_seen_iso,
            }

    def poll_once(self) -> None:
        super().poll_once()
        # Ensure any stored error message is strictly scrubbed of token patterns.
        with self._lock:
            self._poll_count += 1
            if self._error:
                self._error = _redact(self._error)

    def run(self, stop: threading.Event) -> None:
        """Poll on schedule; enter zero-traffic sleep when idle >180s with no active tasks."""
        while not stop.is_set():
            if self.should_sleep():
                with self._lock:
                    if not self._sleeping:
                        self._sleeping = True
                        self._sleep_since = _now_iso()
                self._wake_event.clear()
                while not stop.is_set():
                    if self._wake_event.wait(timeout=1.0):
                        self._wake_event.clear()
                        break
                    if not self.should_sleep() or self._bridge.has_external_update():
                        with self._lock:
                            self._sleeping = False
                            self._sleep_since = None
                        break
                if stop.is_set():
                    break

            with self._lock:
                self._sleeping = False
                self._sleep_since = None
            self.poll_once()

            with self._lock:
                wait = self._interval
            deadline = self._clock() + wait
            while not stop.is_set():
                remaining = deadline - self._clock()
                if remaining <= 0:
                    break
                if self._bridge.has_external_update() or self._wake_event.is_set():
                    self._wake_event.clear()
                    with self._lock:
                        self._interval = self._base_interval
                    break
                if self.should_sleep():
                    break
                stop.wait(min(2.0, remaining))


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


_SAFE_SESSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

DEFAULT_GUARD_CONFIG: dict[str, Any] = {
    "low_balance_alert_enabled": True,
    "low_balance_threshold": 200.0,
    "idle_guard_enabled": True,
    "idle_minutes_threshold": 20,
    "idle_action": "alert_only",  # Safe default: alert_only (NEVER auto-stop on startup)
    "protect_orphan_sessions": True,  # Safe default: 100% protect unmanaged/overnight orphan GPUs
}

FULL_NVIDIA_SMI_PROBE_CODE = (
    "import subprocess, sys\n"
    "r = subprocess.run(\n"
    "    ['nvidia-smi', '--query-gpu=name,memory.used,memory.total,utilization.gpu,temperature.gpu', '--format=csv,noheader'],\n"
    "    capture_output=True, text=True\n"
    ")\n"
    "if r.stdout:\n"
    "    print(r.stdout.strip())\n"
    "p = subprocess.run(\n"
    "    ['nvidia-smi', '--query-compute-apps=pid,used_memory', '--format=csv,noheader,nounits'],\n"
    "    capture_output=True, text=True\n"
    ")\n"
    "if p.returncode == 0 and p.stdout and p.stdout.strip():\n"
    "    for ln in p.stdout.strip().splitlines():\n"
    "        ln = ln.strip()\n"
    "        if ln:\n"
    "            print('COMPUTE_APP:' + ln)\n"
    "if r.returncode != 0:\n"
    "    if r.stderr:\n"
    "        print(r.stderr.strip(), file=sys.stderr)\n"
    "    sys.exit(r.returncode)\n"
)

ACTIVE_PILOT_JOB_STATES: frozenset[str] = frozenset(
    {
        "running",
        "starting",
        "submitting",
        "unpacking",
        "uploading",
        "mounting_drive",
        "syncing",
        "acquiring",
    }
)
FINISHED_PILOT_JOB_STATES: frozenset[str] = frozenset(
    {"succeeded", "failed", "finished", "reclaimed", "submit_failed"}
)
PHYSICAL_GPU_BUSY_UTIL_PCT = 3
PHYSICAL_GPU_BUSY_VRAM_MIB = 350
IDLE_GUARD_PROBE_COOLDOWN_SEC = 300.0
PHYSICAL_BUSY_PROBE_FRESHNESS_SEC = 900.0


def _parse_iso_ts(val: Any) -> float | None:
    if isinstance(val, (int, float)):
        return float(val)
    if not isinstance(val, str) or not val.strip():
        return None
    try:
        dt = datetime.datetime.fromisoformat(val.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return float(dt.timestamp())
    except Exception:
        return None


def is_probe_physically_busy(probe: dict[str, Any] | None) -> bool:
    """Return True iff an ``nvidia-smi`` probe proves the GPU is physically busy.

    Any one of:
      - ``utilization_gpu >= 3`` (%)
      - ``memory_used_mib >= 350`` (MiB)
      - At least 1 active compute process PID from ``--query-compute-apps``
    """
    if not isinstance(probe, dict):
        return False
    util = probe.get("utilization_gpu")
    if isinstance(util, (int, float)) and util >= PHYSICAL_GPU_BUSY_UTIL_PCT:
        return True
    mem_used = probe.get("memory_used_mib")
    if isinstance(mem_used, (int, float)) and mem_used >= PHYSICAL_GPU_BUSY_VRAM_MIB:
        return True
    pids = probe.get("compute_pids")
    if isinstance(pids, list) and len(pids) > 0:
        return True
    apps = probe.get("compute_apps")
    if isinstance(apps, list) and len(apps) > 0:
        return True
    return False


def _job_matches_session(job: dict[str, Any], session: dict[str, Any]) -> bool:
    if not isinstance(job, dict) or not isinstance(session, dict):
        return False
    s_name = str(session.get("name") or "").strip()
    s_ep = str(session.get("endpoint") or "").strip()
    j_sess = str(job.get("session") or "").strip()
    j_ep = str(job.get("endpoint") or "").strip()
    if s_name and (j_sess == s_name or j_ep == s_name):
        return True
    if s_ep and (j_sess == s_ep or j_ep == s_ep):
        return True
    return False


def _is_pilot_job_active(job: dict[str, Any]) -> bool:
    if not isinstance(job, dict):
        return False
    if job.get("dry_run") or job.get("finished") is True:
        return False
    remote = job.get("remote_state")
    if isinstance(remote, dict) and remote.get("finished") is True:
        return False
    return str(job.get("state") or "").strip().lower() in ACTIVE_PILOT_JOB_STATES


def _extract_job_end_ts(job: dict[str, Any]) -> float | None:
    candidates: list[float] = []
    for k in ("finished_at", "updated_at"):
        ts = _parse_iso_ts(job.get(k))
        if ts is not None:
            candidates.append(ts)
    remote = job.get("remote_state")
    if isinstance(remote, dict):
        for k in ("finished_at", "updated_at"):
            ts = _parse_iso_ts(remote.get(k))
            if ts is not None:
                candidates.append(ts)
    return max(candidates) if candidates else None


def _find_active_job_for_session(session: dict[str, Any], jobs: list[dict[str, Any]] | None) -> dict[str, Any] | None:
    if not jobs:
        return None
    best: dict[str, Any] | None = None
    best_ts = -1.0
    for job in jobs:
        if not _is_pilot_job_active(job) or not _job_matches_session(job, session):
            continue
        ts = _parse_iso_ts(job.get("updated_at")) or _parse_iso_ts(job.get("created_at")) or 0.0
        if best is None or ts >= best_ts:
            best = job
            best_ts = ts
    return best


def _latest_finished_job_end_ts(session: dict[str, Any], jobs: list[dict[str, Any]] | None) -> float | None:
    if not jobs:
        return None
    latest: float | None = None
    for job in jobs:
        if not isinstance(job, dict) or job.get("dry_run"):
            continue
        if not _job_matches_session(job, session):
            continue
        if _is_pilot_job_active(job):
            continue
        state = str(job.get("state") or "").strip().lower()
        remote = job.get("remote_state")
        is_done = (
            job.get("finished") is True
            or (isinstance(remote, dict) and remote.get("finished") is True)
            or state in FINISHED_PILOT_JOB_STATES
        )
        if not is_done:
            continue
        end_ts = _extract_job_end_ts(job)
        if end_ts is not None and (latest is None or end_ts > latest):
            latest = end_ts
    return latest


def parse_full_nvidia_smi_output(output_text: str) -> dict[str, Any]:
    """Parse ``nvidia-smi`` GPU summary + optional ``COMPUTE_APP:<pid>,<used_mib>`` lines."""
    raw_lines = [ln.strip() for ln in (output_text or "").splitlines() if ln.strip()]
    gpu_lines: list[str] = []
    compute_apps: list[dict[str, Any]] = []
    compute_pids: list[int] = []

    for ln in raw_lines:
        if ln.startswith("COMPUTE_APP:"):
            tail = ln[len("COMPUTE_APP:") :].strip()
            if not tail or "no running" in tail.lower():
                continue
            app_parts = [p.strip() for p in tail.split(",")]
            pid_m = re.search(r"(\d+)", app_parts[0]) if app_parts else None
            if pid_m:
                pid_val = int(pid_m.group(1))
                mem_m = re.search(r"(\d+)", app_parts[1]) if len(app_parts) > 1 else None
                mem_val = int(mem_m.group(1)) if mem_m else None
                compute_apps.append({"pid": pid_val, "used_memory_mib": mem_val})
                if pid_val not in compute_pids:
                    compute_pids.append(pid_val)
        else:
            gpu_lines.append(ln)

    target = ""
    for ln in gpu_lines:
        if ln.count(",") >= 3:
            target = ln
            break
    if not target and gpu_lines:
        target = gpu_lines[-1]

    parts = [p.strip() for p in target.split(",")]
    gpu_name = parts[0] if parts else "UNKNOWN"

    def _num(idx: int) -> int | None:
        if idx >= len(parts):
            return None
        m = re.search(r"(\d+)", parts[idx])
        return int(m.group(1)) if m else None

    mem_used = _num(1)
    mem_total = _num(2)
    util_gpu = _num(3)
    temp_c = _num(4)

    mem_pct: float | None = None
    if isinstance(mem_used, int) and isinstance(mem_total, int) and mem_total > 0:
        mem_pct = round((mem_used / mem_total) * 100.0, 1)

    physically_busy = (
        (isinstance(util_gpu, int) and util_gpu >= PHYSICAL_GPU_BUSY_UTIL_PCT)
        or (isinstance(mem_used, int) and mem_used >= PHYSICAL_GPU_BUSY_VRAM_MIB)
        or len(compute_pids) > 0
    )

    if util_gpu is not None and util_gpu >= 50:
        verdict = f"满血训练中（GPU 利用率 {util_gpu}%）"
        tone = "busy"
    elif physically_busy:
        m_txt = f"{mem_used} MiB" if isinstance(mem_used, int) else "已占用"
        u_txt = f"{util_gpu}%" if isinstance(util_gpu, int) else "未知"
        pid_txt = f" · {len(compute_pids)} 个计算进程" if compute_pids else ""
        verdict = f"显存已占 {m_txt} · 利用率 {u_txt}（后台计算运行中{pid_txt}）"
        tone = "busy"
    elif util_gpu is None:
        verdict = "已读取显卡信息"
        tone = "unknown"
    elif util_gpu > 0:
        verdict = f"轻载运行中（GPU 利用率 {util_gpu}%）"
        tone = "busy"
    else:
        verdict = "0% 空转中（若未在加载数据请注意防空烧）"
        tone = "idle"

    return {
        "raw": target,
        "gpu_name": gpu_name,
        "memory_used_mib": mem_used,
        "memory_total_mib": mem_total,
        "memory_pct": mem_pct,
        "utilization_gpu": util_gpu,
        "temperature_c": temp_c,
        "compute_pids": compute_pids,
        "compute_apps": compute_apps,
        "physically_busy": physically_busy,
        "verdict_zh": verdict,
        "tone": tone,
        "probed_at": _now_iso(),
    }


class IdleGuardManager:
    """Persisted anti-idle burn & low-balance protection guard (V4.8.1 triple physical verification)."""

    def __init__(self, config_path: Path | None = None, *, root_dir: Path | None = None) -> None:
        from colab_pilot import is_c_drive_path, runtime_paths

        self.root_dir = (root_dir or PROJECT_ROOT).resolve()
        paths = runtime_paths(self.root_dir)
        self.config_path = (config_path or paths["guard_config"]).resolve()
        if is_c_drive_path(self.config_path):
            raise RuntimeError(f"Zero-C-drive policy violation: guard_config={self.config_path}")
        self._lock = threading.Lock()
        self._idle_since: dict[str, float] = {}
        self._last_notified: dict[str, float] = {}
        self._alert_count: dict[str, int] = {}
        self._last_probe_ts: dict[str, float] = {}
        self._physical_busy_sessions: dict[str, dict[str, Any]] = {}
        self._active_idle_warnings: dict[str, dict[str, Any]] = {}
        self._recent_events: list[dict[str, Any]] = []
        self._config = self._load_or_default()

    def _load_or_default(self) -> dict[str, Any]:
        base = dict(DEFAULT_GUARD_CONFIG)
        base["updated_at"] = None
        raw = read_json_safe(self.config_path, default=None)
        if isinstance(raw, dict):
            for k in DEFAULT_GUARD_CONFIG:
                if k in raw:
                    base[k] = raw[k]
            if raw.get("updated_at"):
                base["updated_at"] = raw["updated_at"]
        return base

    def get_config(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._config)

    def is_auto_stop_enabled(self) -> bool:
        with self._lock:
            return bool(
                self._config.get("idle_guard_enabled")
                and self._config.get("idle_action") == "auto_stop"
            )

    def is_physically_busy(
        self,
        session_key: str | None,
        *,
        endpoint: str | None = None,
        now_ts: float | None = None,
        max_age_sec: float = PHYSICAL_BUSY_PROBE_FRESHNESS_SEC,
    ) -> bool:
        now = time.time() if now_ts is None else float(now_ts)
        with self._lock:
            for k in (session_key, endpoint):
                if not k:
                    continue
                rec = self._physical_busy_sessions.get(k)
                if isinstance(rec, dict) and (now - float(rec.get("at", 0.0))) <= max_age_sec:
                    return True
        return False

    def update_config(self, params: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        from colab_pilot import write_json_atomic

        if not isinstance(params, dict):
            return 400, {"ok": False, "error": "配置参数必须为 JSON 对象。"}

        with self._lock:
            cfg = dict(self._config)
            if "low_balance_alert_enabled" in params:
                cfg["low_balance_alert_enabled"] = bool(params["low_balance_alert_enabled"])
            if "low_balance_threshold" in params:
                try:
                    val = float(params["low_balance_threshold"])
                    if val < 1 or val > 100000:
                        return 400, {"ok": False, "error": "低余额阈值需在 1 ~ 100000 点之间。"}
                    cfg["low_balance_threshold"] = round(val, 2)
                except (TypeError, ValueError):
                    return 400, {"ok": False, "error": "低余额阈值必须为有效数字。"}
            if "idle_guard_enabled" in params:
                cfg["idle_guard_enabled"] = bool(params["idle_guard_enabled"])
            if "idle_minutes_threshold" in params:
                try:
                    mins = int(params["idle_minutes_threshold"])
                    if mins < 1 or mins > 1440:
                        return 400, {"ok": False, "error": "闲置保护时长需在 1 ~ 1440 分钟之间。"}
                    cfg["idle_minutes_threshold"] = mins
                except (TypeError, ValueError):
                    return 400, {"ok": False, "error": "闲置保护时长必须为整数分钟。"}
            if "idle_action" in params:
                act = str(params["idle_action"]).strip()
                if act not in ("alert_only", "auto_stop"):
                    return 400, {"ok": False, "error": "闲置动作仅支持 alert_only 或 auto_stop。"}
                cfg["idle_action"] = act
            if "protect_orphan_sessions" in params:
                cfg["protect_orphan_sessions"] = bool(params["protect_orphan_sessions"])

            cfg["updated_at"] = _now_iso()
            self._config = cfg
            write_json_atomic(self.config_path, cfg)

        return 200, {"ok": True, "guard": self.snapshot()}

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                **self._config,
                "auto_stop_enabled": bool(
                    self._config.get("idle_guard_enabled")
                    and self._config.get("idle_action") == "auto_stop"
                ),
                "config_path": str(self.config_path),
                "active_idle_warnings": dict(self._active_idle_warnings),
                "recent_events": list(self._recent_events[-10:]),
            }

    def _clear_idle_cycle(self, key: str, endpoint: str | None = None) -> None:
        self._idle_since.pop(key, None)
        self._alert_count.pop(key, None)
        self._last_notified.pop(f"idle:{key}", None)
        self._active_idle_warnings.pop(key, None)
        if endpoint and endpoint != key:
            self._idle_since.pop(endpoint, None)
            self._alert_count.pop(endpoint, None)
            self._last_notified.pop(f"idle:{endpoint}", None)
            self._active_idle_warnings.pop(endpoint, None)

    def evaluate(
        self,
        *,
        usage: dict[str, Any] | None,
        sessions: list[dict[str, Any]],
        probes: dict[str, dict[str, Any]],
        jobs: list[dict[str, Any]] | None = None,
        probe_session_fn: Callable[[str], tuple[int, dict[str, Any]]] | None = None,
        probe_cooldown_sec: float = IDLE_GUARD_PROBE_COOLDOWN_SEC,
        stop_session_fn: Callable[[str], tuple[int, dict[str, Any]]] | None = None,
        notify_fn: Callable[[str, str], Any] | None = None,
        now_ts: float | None = None,
    ) -> list[dict[str, Any]]:
        """Evaluate low-balance and physical-verified GPU idle burn rules.

        V4.8.1 3-layer false-positive elimination:
          1. Active ``pilot.jobs`` immediately mark the session busy & reset idle/alert cycle;
             recently finished ``pilot.jobs`` clamp ``idle_since`` so idle time never predates job end.
          2. Before ANY ``idle_alert`` or ``auto_stop``, runs a cooldown-throttled (>=5 min)
             physical ``nvidia-smi`` check (GPU util >= 3% OR VRAM >= 350 MiB OR compute PID >= 1).
             If physically busy, resets ``idle_since = now``, refreshes ``probes``, marks ``status = "running"``,
             and emits zero alerts.
          3. On genuine idle in ``alert_only`` mode, triggers desktop popup at most ONCE per continuous
             idle cycle (updates web-side idle minutes without spamming ``MessageBoxW`` every 15 min).
        """
        now = time.time() if now_ts is None else float(now_ts)
        cooldown = max(0.0, float(probe_cooldown_sec))
        triggered: list[dict[str, Any]] = []
        with self._lock:
            cfg = dict(self._config)

        # 1. Low balance alert
        if cfg.get("low_balance_alert_enabled") and isinstance(usage, dict):
            bal = usage.get("balance")
            thresh = float(cfg.get("low_balance_threshold", 200.0))
            if isinstance(bal, (int, float)) and bal < thresh:
                last_t = self._last_notified.get("low_balance", 0.0)
                if now - last_t >= 1800.0:
                    self._last_notified["low_balance"] = now
                    msg = f"当前 Colab 剩余算力点仅剩 {bal:.2f} 点，已低于预警阈值 {thresh:.0f} 点，请注意续费或释放闲置显卡！"
                    ev = {"at": _now_iso(), "kind": "low_balance_alert", "message": msg}
                    triggered.append(ev)
                    if notify_fn:
                        notify_fn("⚠️ Colab 算力点余额偏低提醒", msg)

        # 2. Idle 0% GPU protection (V4.8.1)
        if cfg.get("idle_guard_enabled"):
            idle_sec_thresh = max(60.0, float(cfg.get("idle_minutes_threshold", 20)) * 60.0)
            protect_orphan = bool(cfg.get("protect_orphan_sessions", True))
            action = str(cfg.get("idle_action", "alert_only"))

            live_keys: set[str] = set()
            for s in sessions:
                status = s.get("status")
                if status not in ("busy", "running", "idle", "orphan"):
                    continue
                ep = str(s.get("endpoint") or "").strip() or None
                key = s.get("name") or ep
                if not key:
                    continue
                live_keys.add(key)
                if ep:
                    live_keys.add(ep)

                # Layer 1A: Active offline pilot.jobs -> definitely busy, reset idle & alert counters!
                active_job = _find_active_job_for_session(s, jobs)
                if active_job is not None:
                    s["status"] = "running"
                    s["active_job_id"] = active_job.get("job_id")
                    s["active_job_entry"] = active_job.get("entry")
                    self._clear_idle_cycle(key, ep)
                    continue

                probe = probes.get(key) or (probes.get(ep) if ep else None)
                probe_ts = _parse_iso_ts(probe.get("probed_at")) if isinstance(probe, dict) else None
                probe_is_fresh = (
                    isinstance(probe, dict)
                    and (probe_ts is None or (now - probe_ts) <= PHYSICAL_BUSY_PROBE_FRESHNESS_SEC)
                )

                # Already confirmed running or foreground Jupyter busy (unless contradicted by a fresh idle probe)
                if status == "running":
                    self._clear_idle_cycle(key, ep)
                    continue
                if status == "busy":
                    if not (probe_is_fresh and not is_probe_physically_busy(probe) and probe.get("utilization_gpu") == 0):
                        self._clear_idle_cycle(key, ep)
                        continue

                # If we already have a fresh physically-busy probe, treat as busy right away
                if probe_is_fresh and is_probe_physically_busy(probe):
                    with self._lock:
                        self._physical_busy_sessions[key] = {"at": now, "probe": dict(probe)}
                        if ep:
                            self._physical_busy_sessions[ep] = {"at": now, "probe": dict(probe)}
                    s["status"] = "running"
                    self._idle_since[key] = now
                    self._alert_count.pop(key, None)
                    self._last_notified.pop(f"idle:{key}", None)
                    self._active_idle_warnings.pop(key, None)
                    continue

                # Layer 1B: Recently finished pilot.jobs clamp idle_since so idle time NEVER predates job end!
                last_job_end_ts = _latest_finished_job_end_ts(s, jobs)
                if last_job_end_ts is not None and last_job_end_ts > now:
                    last_job_end_ts = now
                idle_s_metric = (s.get("metrics") or {}).get("idle_s")

                if key not in self._idle_since:
                    base_start = now - float(idle_s_metric or 0.0)
                    if last_job_end_ts is not None:
                        base_start = max(base_start, last_job_end_ts)
                    self._idle_since[key] = base_start
                elif last_job_end_ts is not None and last_job_end_ts > self._idle_since[key]:
                    # A job ran and finished after our previous idle start -> fresh idle cycle!
                    self._idle_since[key] = last_job_end_ts
                    self._alert_count.pop(key, None)
                    self._last_notified.pop(f"idle:{key}", None)
                    self._active_idle_warnings.pop(key, None)

                idle_elapsed = max(0.0, now - self._idle_since[key])
                if idle_elapsed < idle_sec_thresh:
                    continue

                # Layer 2: Mandatory physical nvidia-smi verification gate before ANY alert or action!
                live_probe_verified = probe_session_fn is None
                if probe_session_fn is not None:
                    last_p_ts = self._last_probe_ts.get(key)
                    if last_p_ts is None or (now - last_p_ts) >= cooldown:
                        self._last_probe_ts[key] = now
                        try:
                            p_code, p_res = probe_session_fn(key)
                            if p_code == 200 and isinstance(p_res, dict) and isinstance(p_res.get("probe"), dict):
                                probe = p_res["probe"]
                                probes[key] = probe
                                live_probe_verified = True
                        except Exception:
                            pass
                    elif isinstance(probe, dict):
                        live_probe_verified = True

                if is_probe_physically_busy(probe):
                    with self._lock:
                        self._physical_busy_sessions[key] = {"at": now, "probe": dict(probe)}
                        if ep:
                            self._physical_busy_sessions[ep] = {"at": now, "probe": dict(probe)}
                    s["status"] = "running"
                    if isinstance(s.get("metrics"), dict):
                        s["metrics"] = dict(s["metrics"])
                        s["metrics"]["idle_s"] = None
                    self._idle_since[key] = now
                    self._alert_count.pop(key, None)
                    self._last_notified.pop(f"idle:{key}", None)
                    self._active_idle_warnings.pop(key, None)
                    continue

                with self._lock:
                    self._physical_busy_sessions.pop(key, None)
                    if ep:
                        self._physical_busy_sessions.pop(ep, None)

                # CRITICAL SAFETY RULE: NEVER auto-stop protected orphan sessions!
                is_protected_orphan = (status == "orphan") and protect_orphan
                effective_action = "alert_only" if is_protected_orphan else action

                mins_elapsed = int(idle_elapsed // 60)
                if effective_action == "auto_stop" and stop_session_fn is not None:
                    if not live_probe_verified:
                        # Refuse blind auto_stop if live nvidia-smi verification could not succeed
                        continue
                    last_t = self._last_notified.get(f"idle:{key}", 0.0)
                    if now - last_t < 900.0:
                        continue
                    self._last_notified[f"idle:{key}"] = now
                    self._alert_count[key] = self._alert_count.get(key, 0) + 1
                    stop_session_fn(key)
                    msg = f"防空烧保护已自动退卡止损：会话「{key}」经 nvidia-smi 实测空转，已连续闲置 {mins_elapsed} 分钟（达到阈值 {int(idle_sec_thresh // 60)} 分钟）。"
                    ev = {"at": _now_iso(), "kind": "idle_auto_stopped", "session": key, "idle_minutes": mins_elapsed, "message": msg}
                    triggered.append(ev)
                    if notify_fn:
                        notify_fn("🛡️ Colab 防空烧已自动退卡", msg)
                else:
                    # Layer 3: Gentle reminder throttling — MAX 1 desktop popup per continuous idle cycle!
                    prot_note = "（孤儿机保护已开启，未自动关机）" if is_protected_orphan else "（当前为仅告警安全档，未自动关机）"
                    msg = f"防空烧预警：显卡「{key}」经实测确认空转，已连续闲置约 {mins_elapsed} 分钟{prot_note}，如已跑完请前往 :8765 面板安全退卡。"
                    alert_cnt = self._alert_count.get(key, 0)
                    now_iso = _now_iso()
                    with self._lock:
                        self._active_idle_warnings[key] = {
                            "session": key,
                            "idle_minutes": mins_elapsed,
                            "updated_at": now_iso,
                            "desktop_notified": True,
                            "message": msg,
                        }
                    if alert_cnt == 0:
                        self._alert_count[key] = 1
                        self._last_notified[f"idle:{key}"] = now
                        ev = {
                            "at": now_iso,
                            "kind": "idle_alert",
                            "session": key,
                            "idle_minutes": mins_elapsed,
                            "desktop_notified": True,
                            "message": msg,
                        }
                        triggered.append(ev)
                        if notify_fn:
                            notify_fn("⚠️ Colab 显卡空转预警", msg)
                    else:
                        # Already sent 1 desktop alert in this continuous idle cycle:
                        # update the latest web-side event record in-place without firing another desktop popup!
                        with self._lock:
                            for existing_ev in reversed(self._recent_events):
                                if existing_ev.get("kind") == "idle_alert" and existing_ev.get("session") == key:
                                    existing_ev["idle_minutes"] = mins_elapsed
                                    existing_ev["message"] = msg
                                    existing_ev["updated_at"] = now_iso
                                    break

            for stale in list(self._idle_since.keys()):
                if stale not in live_keys:
                    self._clear_idle_cycle(stale)
                    self._last_probe_ts.pop(stale, None)
                    with self._lock:
                        self._physical_busy_sessions.pop(stale, None)

        if triggered:
            with self._lock:
                self._recent_events.extend(triggered)
                self._recent_events = self._recent_events[-20:]
        return triggered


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
        raw = read_json_safe(self.watch_status_path, default=None)
        return _redact_obj(raw) if isinstance(raw, dict) else None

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
        if running and raw_state in (None, "idle", "cancelled", "dry_run_ok", "completed", "max_attempts_reached", "error"):
            effective_state = "initializing"
        elif not running and raw_state in ("initializing", "watching", "requesting", "verifying_gpu", "reconciling", "waiting_backoff", "rate_limited"):
            # Guard against stale in-progress state if a watcher exited unexpectedly.
            effective_state = "error"
        else:
            effective_state = raw_state or "idle"

        min_iv = status.get("min_interval_sec")
        max_iv = status.get("max_interval_sec")
        iv = status.get("interval_sec")
        if min_iv is None or max_iv is None:
            min_iv = 120
            max_iv = 180

        return {
            "running": running,
            "pid": pid if running else None,
            "channel": status.get("channel") or "cli",
            "watch_run_id": status.get("watch_run_id"),
            "state": effective_state,
            "requested_gpu": status.get("requested_gpu"),
            "current_target_gpu": status.get("current_target_gpu") or status.get("requested_gpu"),
            "fallback_gpu": status.get("fallback_gpu"),
            "fallback_after": status.get("fallback_after", 3),
            "fallback_switched": bool(status.get("fallback_switched", False)),
            "high_mem": bool(status.get("high_mem", False)),
            "effective_high_mem": bool(status.get("effective_high_mem", status.get("high_mem", False))),
            "high_mem_clamped": bool(status.get("high_mem_clamped", False)),
            "min_interval_sec": int(min_iv),
            "max_interval_sec": int(max_iv),
            "interval_sec": iv if iv is not None else int(round((int(min_iv) + int(max_iv)) / 2)),
            "interval_clamped": bool(status.get("interval_clamped", False)),
            "attempt": int(status.get("attempt") or 0),
            "max_attempts": int(status.get("max_attempts") or 30),
            "consecutive_capacity_errors": int(status.get("consecutive_capacity_errors") or 0),
            "assigned_gpu": status.get("assigned_gpu"),
            "nvidia_smi": status.get("nvidia_smi"),
            "session": status.get("session"),
            "acquired_session": status.get("acquired_session") or status.get("session") if effective_state in ("gpu_acquired", "acquired", "completed") else status.get("acquired_session"),
            "acquired_gpu": status.get("acquired_gpu") or status.get("assigned_gpu"),
            "acquired_endpoint": status.get("acquired_endpoint"),
            "drive_mounted": bool(status.get("drive_mounted", False)),
            "last_message": status.get("last_message"),
            "last_error_kind": status.get("last_error_kind"),
            "next_wait_sec": status.get("next_wait_sec") if running else None,
            "next_wait_window": status.get("next_wait_window") or [int(min_iv), int(max_iv)],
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
            PILOT_VERSION,
            SUPPORTED_GPUS,
            build_isolated_env,
            high_mem_guard_message,
            resolve_watch_interval_window,
            runtime_paths,
            supports_high_mem,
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

        raw_min = params.get("min_interval_sec")
        raw_max = params.get("max_interval_sec")
        raw_legacy = params.get("interval_sec")
        parsed_min: int | None = None
        parsed_max: int | None = None
        parsed_legacy: int | None = None
        if raw_min is not None and str(raw_min).strip() != "":
            try:
                parsed_min = int(raw_min)
            except (TypeError, ValueError):
                parsed_min = None
        if raw_max is not None and str(raw_max).strip() != "":
            try:
                parsed_max = int(raw_max)
            except (TypeError, ValueError):
                parsed_max = None
        if parsed_min is None and parsed_max is None and raw_legacy is not None and str(raw_legacy).strip() != "":
            try:
                parsed_legacy = int(raw_legacy)
            except (TypeError, ValueError):
                parsed_legacy = None

        safe_min, safe_max, interval_clamped = resolve_watch_interval_window(
            min_interval_sec=parsed_min,
            max_interval_sec=parsed_max,
            interval_sec=parsed_legacy,
        )
        safe_interval = int(round((safe_min + safe_max) / 2))

        try:
            max_attempts = max(1, min(200, int(params.get("max_attempts", 30))))
        except (TypeError, ValueError):
            max_attempts = 30

        requested_high_mem = bool(params.get("high_mem", False))
        high_mem_clamped = bool(requested_high_mem and not supports_high_mem(gpu))
        high_mem = bool(requested_high_mem and supports_high_mem(gpu))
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
                "--channel",
                "cli",
                "--no-wait-queue",
                "--gpu",
                gpu,
                "--min-interval-sec",
                str(safe_min),
                "--max-interval-sec",
                str(safe_max),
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
            env["PYTHONUNBUFFERED"] = "1"
            env["COLAB_PILOT_WATCH_STATUS"] = str(self.watch_status_path)
            if interval_clamped:
                env["COLAB_PILOT_INTERVAL_CLAMPED"] = "1"
            else:
                env.pop("COLAB_PILOT_INTERVAL_CLAMPED", None)
            if high_mem_clamped:
                env["COLAB_PILOT_HIGH_MEM_CLAMPED"] = "1"
            else:
                env.pop("COLAB_PILOT_HIGH_MEM_CLAMPED", None)
            if not desktop_notify:
                env["COLAB_PILOT_NO_DESKTOP_NOTIFY"] = "1"
            else:
                env.pop("COLAB_PILOT_NO_DESKTOP_NOTIFY", None)

            now = _now_iso()
            init_events: list[dict[str, Any]] = []
            if high_mem_clamped:
                init_events.append(
                    {
                        "at": now,
                        "state": "initializing",
                        "attempt": 0,
                        "message": high_mem_guard_message(gpu),
                    }
                )
            init_msg = (
                f"正在启动安全蹲卡进程（目标 {gpu}，备选 {fallback or '无'}，每轮严格在 {safe_min}～{safe_max} 秒内重新随机抽取等待时间"
                f"{'，已自动抬升至安全下限区间' if interval_clamped else ''}"
                f"{'，已自动关闭 ' + gpu + ' 不支持的高内存参数防 400 误报' if high_mem_clamped else ''}）..."
            )
            init_events.append({"at": now, "state": "initializing", "attempt": 0, "message": init_msg})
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
                    "effective_high_mem": high_mem,
                    "high_mem_clamped": high_mem_clamped,
                    "min_interval_sec": safe_min,
                    "max_interval_sec": safe_max,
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
                    "next_wait_window": [safe_min, safe_max],
                    "next_attempt_at": None,
                    "acquired_event_id": None,
                    "acquired_at": None,
                    "started_at": now,
                    "updated_at": now,
                    "events": init_events,
                },
            )

            self.watch_log_path.parent.mkdir(parents=True, exist_ok=True)
            # Archive previous watch_runner.log to _runtime/tmp/ so fresh runs show clean live logs
            # (never polluted by historical tracebacks from earlier sessions).
            if self.watch_log_path.exists() and self.watch_log_path.stat().st_size > 0:
                try:
                    prev_archive = paths["tmp"] / "watch_runner.prev.log"
                    write_bytes_atomic(prev_archive, read_bytes_with_retry(self.watch_log_path)[-65536:])
                except Exception:
                    pass
            creationflags = 0
            if os.name == "nt":
                creationflags = (
                    getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
                    | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
                )
            log_fh = open(self.watch_log_path, "wb")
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
            "min_interval_sec": safe_min,
            "max_interval_sec": safe_max,
            "interval_sec": safe_interval,
            "interval_clamped": interval_clamped,
            "high_mem": high_mem,
            "high_mem_clamped": high_mem_clamped,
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


class HostRelayController:
    """Thread-safe controller bridging local :8765 console <-> GitHub orphan relay <-> host Chrome.

    V4.5 authoritative verification, anti-downgrade & remote stale-tab self-healing loop:
      - Snapshots ``baseline_endpoints`` before task start so pre-existing cloud sessions are NEVER touched.
      - Verifies every brand-new assignment against ``target_gpu`` (and optional ``fallback_gpu``).
      - Matching real GPU -> auto-adopt + ``nvidia-smi`` probe + send ``idle`` ack to host + alert!
      - Wrong GPU / CPU (``NONE``) -> IMMEDIATELY ``unassign`` the new wrong instance (NEVER baseline!),
        immediately send ``close_tab`` to close the dirty Colab tab on host Chrome (works even on v4.2.0!),
        wait for host ``idle`` confirmation (or 35s grace) within the 120~180s random delay, then dispatch a
        clean ``acquire`` (``fresh_tab=True``).
      - Phantom connect (>30s ``connected`` with 0 new assignments) -> IMMEDIATELY send ``close_tab`` so
        host Chrome destroys the stale reclaimed-session tab and opens a brand-new notebook on next round!
    """

    def __init__(
        self,
        *,
        root_dir: Path | None = None,
        relay_client: Any | None = None,
        list_assignments_fn: Callable[[], list[Any]] | None = None,
        adopt_fn: Callable[..., dict[str, Any]] | None = None,
        unassign_fn: Callable[[str], Any] | None = None,
        probe_fn: Callable[[str], tuple[int, dict[str, Any]]] | None = None,
        notify_fn: Callable[[str, str], Any] | None = None,
        force_refresh_fn: Callable[[], None] | None = None,
        clock: Callable[[], float] | None = None,
        random_fn: Callable[[float, float], float] | None = None,
        watch_status_path: Path | None = None,
        fake_connect_timeout_sec: float = 30.0,
        close_tab_wait_timeout_sec: float = 35.0,
    ) -> None:
        self.root_dir = (root_dir or PROJECT_ROOT).resolve()
        self._lock = threading.Lock()
        self._relay_client = relay_client
        self._list_assignments_fn = list_assignments_fn
        self._adopt_fn = adopt_fn
        self._unassign_fn = unassign_fn
        self._probe_fn = probe_fn
        self._notify_fn = notify_fn
        self._force_refresh_fn = force_refresh_fn
        self._clock = clock or time.monotonic
        self._random_fn = random_fn or random.uniform
        self._watch_status_path = Path(watch_status_path).resolve() if watch_status_path else None
        self._fake_connect_timeout_sec = max(1.0, float(fake_connect_timeout_sec))
        self._close_tab_wait_timeout_sec = max(1.0, float(close_tab_wait_timeout_sec))
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_poll_mono: float = 0.0
        self._last_host_status_fetch_mono: float | None = None
        self._last_host_status_fetch_at: str | None = None
        self._total_max_attempts: int = 30
        self._primary_misses: int = 0
        self._requested_high_mem: bool = False
        self._baseline_endpoints: set[str] = set()
        self._pre_endpoints: set[str] = self._baseline_endpoints
        self._unassigned_bad_endpoints: set[str] = set()
        self._connected_since_mono: float | None = None
        self._retry_due_mono: float | None = None
        self._pending_close_tab_cmd_id: str | None = None
        self._close_tab_sent_mono: float | None = None
        self._close_tab_acked: bool = False
        self._dirty_tab_suspected: bool = False
        self._last_dom_config: dict[str, Any] | None = None
        self._notified_human_cmd_id: str | None = None

        self._state_data: dict[str, Any] = {
            "active": False,
            "watch_run_id": None,
            "active_cmd_id": None,
            "state": "idle",
            "attempt": 0,
            "max_attempts": 30,
            "requested_gpu": None,
            "current_target_gpu": None,
            "target_gpu": None,
            "fallback_gpu": None,
            "fallback_after": 3,
            "fallback_switched": False,
            "primary_misses": 0,
            "requested_high_mem": False,
            "high_mem": False,
            "effective_high_mem": False,
            "high_mem_clamped": False,
            "warm_t4_first": False,
            "min_interval_sec": 120,
            "max_interval_sec": 180,
            "next_wait_sec": None,
            "next_attempt_at": None,
            "host_online": False,
            "extension_version": None,
            "heartbeat_at": None,
            "last_host_status_fetch_at": None,
            "chrome_ua_short": None,
            "pinned_notebook_url": None,
            "pinned_notebook_short": None,
            "drive_mount_attempted": False,
            "drive_mounted_in_page": False,
            "drive_mounted": False,
            "drive_mount_reason": None,
            "drive_mount_saved": False,
            "drive_mount_at": None,
            "last_message": "等待主机 Chrome 助手上线心跳（闲时对 Google 零请求）。",
            "events": [],
            "acquired": False,
            "acquired_session": None,
            "acquired_gpu": None,
            "acquired_endpoint": None,
            "adopted_session": None,
            "adopted_endpoint": None,
            "nvidia_smi": None,
            "acquired_event_id": None,
            "acquired_at": None,
            "desktop_notify": True,
            "last_error": None,
        }

    def _get_client(self, *, auto_init: bool = False) -> Any | None:
        from colab_pilot_relay import GitHubRelayClient, load_or_init_relay_config, load_relay_config

        with self._lock:
            if self._relay_client is not None:
                return self._relay_client
        cfg = load_or_init_relay_config(root_dir=self.root_dir) if auto_init else load_relay_config(self.root_dir)
        if cfg is None:
            return None
        client = GitHubRelayClient.from_config(cfg)
        with self._lock:
            if self._relay_client is None:
                self._relay_client = client
            return self._relay_client

    def is_active(self) -> bool:
        with self._lock:
            return bool(self._state_data.get("active"))

    def current_run_id(self) -> str | None:
        with self._lock:
            val = self._state_data.get("watch_run_id")
            return str(val) if val else None

    def refresh_if_stale(self, *, max_age_sec: float = 25.0, force: bool = False) -> dict[str, Any]:
        """Synchronously fetch fresh ``host_status.json`` if stale (> max_age_sec, e.g. after Lazy Sleep)."""
        with self._lock:
            last_m = self._last_host_status_fetch_mono
        now_m = self._clock()
        if force or last_m is None or (now_m - last_m) > max(0.0, float(max_age_sec)):
            return self.poll_once(force=True)
        return self.snapshot()

    def _sync_watch_status_file(self) -> None:
        """Mirror host_chrome acquire state into ``watch_status.json`` for CLI & /api/state parity."""
        if self._watch_status_path is None:
            return
        from colab_pilot import PILOT_VERSION, is_c_drive_path, write_json_atomic

        if is_c_drive_path(self._watch_status_path):
            return
        with self._lock:
            st = dict(self._state_data)
        now = _now_iso()
        min_iv = int(st.get("min_interval_sec") or 120)
        max_iv = int(st.get("max_interval_sec") or 180)
        record = {
            "version": PILOT_VERSION,
            "channel": "host_chrome",
            "watch_run_id": st.get("watch_run_id"),
            "session": st.get("acquired_session") or st.get("adopted_session"),
            "requested_gpu": st.get("requested_gpu") or st.get("target_gpu"),
            "current_target_gpu": st.get("current_target_gpu") or st.get("target_gpu"),
            "fallback_gpu": st.get("fallback_gpu"),
            "fallback_after": int(st.get("fallback_after") or 3),
            "fallback_switched": bool(st.get("fallback_switched", False)),
            "high_mem": bool(st.get("effective_high_mem", st.get("high_mem", False))),
            "effective_high_mem": bool(st.get("effective_high_mem", st.get("high_mem", False))),
            "high_mem_clamped": bool(st.get("high_mem_clamped", False)),
            "min_interval_sec": min_iv,
            "max_interval_sec": max_iv,
            "interval_sec": int(round((min_iv + max_iv) / 2)),
            "max_attempts": int(st.get("max_attempts") or 30),
            "attempt": int(st.get("attempt") or 0),
            "consecutive_capacity_errors": int(st.get("primary_misses") or 0),
            "state": st.get("state") or "idle",
            "assigned_gpu": st.get("acquired_gpu") or st.get("assigned_gpu"),
            "acquired_session": st.get("acquired_session") or st.get("adopted_session"),
            "acquired_gpu": st.get("acquired_gpu") or st.get("assigned_gpu"),
            "acquired_endpoint": st.get("acquired_endpoint") or st.get("adopted_endpoint"),
            "drive_mounted": bool(st.get("drive_mounted") or st.get("drive_mounted_in_page", False)),
            "nvidia_smi": st.get("nvidia_smi"),
            "last_message": st.get("last_message"),
            "next_wait_sec": st.get("next_wait_sec"),
            "next_wait_window": [min_iv, max_iv],
            "next_attempt_at": st.get("next_attempt_at"),
            "acquired_event_id": st.get("acquired_event_id"),
            "acquired_at": st.get("acquired_at"),
            "desktop_notify": bool(st.get("desktop_notify", True)),
            "updated_at": now,
            "events": list(st.get("events") or [])[-20:],
        }
        try:
            write_json_atomic(self._watch_status_path, record)
        except Exception:
            pass

    def _maybe_switch_to_fallback_unlocked(self, miss_count: int) -> tuple[bool, str | None]:
        """Switch from primary GPU to ``fallback_gpu`` once consecutive misses reach ``fallback_after``."""
        from colab_pilot import high_mem_guard_message, supports_high_mem

        if self._state_data.get("fallback_switched"):
            return False, None
        fb = self._state_data.get("fallback_gpu")
        if not fb:
            return False, None
        fb_after = max(1, int(self._state_data.get("fallback_after") or 3))
        if int(miss_count) < fb_after:
            return False, None

        prev_gpu = str(self._state_data.get("requested_gpu") or self._state_data.get("target_gpu") or "A100").upper()
        fb_up = str(fb).upper()
        cur_attempt = max(int(miss_count), int(self._state_data.get("attempt") or 0))
        next_round = cur_attempt + 1
        fb_high_mem = bool(self._requested_high_mem and supports_high_mem(fb_up))
        clamped_now = bool(self._requested_high_mem and not fb_high_mem)

        self._state_data["target_gpu"] = fb_up
        self._state_data["current_target_gpu"] = fb_up
        self._state_data["fallback_switched"] = True
        self._state_data["high_mem"] = fb_high_mem
        self._state_data["effective_high_mem"] = fb_high_mem
        if clamped_now:
            self._state_data["high_mem_clamped"] = True

        note = f"主目标 {prev_gpu} 连续缺卡 {int(miss_count)} 次，第 {next_round} 轮起自动切换备选卡 {fb_up}"
        if clamped_now:
            note += f"（{high_mem_guard_message(fb_up)}）"
        evs = list(self._state_data.get("events") or [])[-14:]
        evs.append(
            {
                "at": _now_iso(),
                "state": "fallback_switched",
                "attempt": cur_attempt,
                "message": note,
            }
        )
        self._state_data["events"] = evs
        return True, note

    def start_background_thread(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            t = threading.Thread(target=self._run_loop, name="pilot-host-relay", daemon=True)
            self._thread = t
            t.start()

    def stop_background_thread(self) -> None:
        self._stop_event.set()
        self._wake_event.set()

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            active = self.is_active()
            interval = 6.0 if active else 30.0
            try:
                if self._get_client(auto_init=False) is not None:
                    self.poll_once()
            except Exception:
                pass
            self._wake_event.wait(timeout=interval)
            self._wake_event.clear()

    def _list_assignments_safe(self) -> list[Any]:
        if self._list_assignments_fn is not None:
            try:
                return list(self._list_assignments_fn() or [])
            except Exception:
                return []
        return []

    def acquire(self, params: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        from colab_pilot import (
            SUPPORTED_GPUS,
            resolve_watch_interval_window,
            supports_high_mem,
        )

        if not isinstance(params, dict):
            return 400, {"ok": False, "error": "请求体必须为 JSON 对象。"}

        gpu = str(params.get("gpu") or "").strip().upper()
        if gpu not in SUPPORTED_GPUS:
            return 400, {"ok": False, "error": f"不支持的目标显卡型号「{gpu or '空'}」。"}

        raw_fb = params.get("fallback") if "fallback" in params else params.get("fallback_gpu")
        fallback_gpu: str | None = None
        if raw_fb is not None and str(raw_fb).strip().lower() not in ("", "none", "null"):
            fb_cand = str(raw_fb).strip().upper()
            if fb_cand not in SUPPORTED_GPUS:
                return 400, {"ok": False, "error": f"不支持的备选降级卡型「{fb_cand}」。"}
            if fb_cand != gpu:
                fallback_gpu = fb_cand

        try:
            fallback_after = max(1, min(20, int(params.get("fallback_after", 3))))
        except (TypeError, ValueError):
            fallback_after = 3

        req_high_mem = bool(params.get("high_mem", gpu == "A100"))
        high_mem = bool(req_high_mem and supports_high_mem(gpu))
        high_mem_clamped = bool(req_high_mem and not high_mem)
        warm_t4_first = bool(params.get("warm_t4_first", False)) and gpu != "T4"
        desktop_notify = bool(params.get("desktop_notify", True))
        fresh_tab = bool(params.get("fresh_tab", True))
        clean_tab_first = bool(params.get("clean_tab_first", False))
        watch_run_id = str(params.get("watch_run_id") or "").strip() or f"hr-{uuid.uuid4().hex[:10]}"

        def _opt_int(val: Any) -> int | None:
            if val is None or str(val).strip() == "":
                return None
            try:
                return int(val)
            except (TypeError, ValueError):
                return None

        lo, hi, interval_clamped = resolve_watch_interval_window(
            min_interval_sec=_opt_int(params.get("min_interval_sec")),
            max_interval_sec=_opt_int(params.get("max_interval_sec")),
            interval_sec=_opt_int(params.get("interval_sec")),
        )
        try:
            max_attempts = max(1, min(200, int(params.get("max_attempts", 30))))
        except (TypeError, ValueError):
            max_attempts = 30

        try:
            client = self._get_client(auto_init=True)
            if client is None:
                return 400, {"ok": False, "error": "尚未初始化主机中继配置，请先运行 colab-pilot host-bundle --build。"}
            client.ensure_orphan_branch()
        except Exception as exc:
            return 502, {"ok": False, "error": f"连接私人加密中继分支失败：{_redact(str(exc))}"}

        # Snapshot pre-existing cloud endpoints so auto-adoption ONLY adopts brand-new GPUs
        pre_eps: set[str] = set()
        for item in self._list_assignments_safe():
            ep = item.get("endpoint") if isinstance(item, dict) else getattr(item, "endpoint", None)
            if ep:
                pre_eps.add(str(ep))

        from colab_pilot_relay import load_dom_config, sanitize_dom_config

        base_dom_cfg = load_dom_config(self.root_dir)
        override_dom_cfg = params.get("dom_config")
        if isinstance(override_dom_cfg, dict):
            eff_dom_cfg = sanitize_dom_config({**base_dom_cfg, **override_dom_cfg})
        else:
            eff_dom_cfg = base_dom_cfg

        with self._lock:
            need_pre_close = clean_tab_first or self._dirty_tab_suspected

        cmd_max_attempts = (
            min(max_attempts, fallback_after)
            if (fallback_gpu and max_attempts > fallback_after)
            else max_attempts
        )

        now = _now_iso()
        now_m = self._clock()
        if need_pre_close:
            try:
                close_cmd = client.write_command("close_tab", gpu=gpu)
            except Exception as exc:
                return 502, {"ok": False, "error": f"清理主机旧标签页失败：{_redact(str(exc))}"}
            msg = (
                f"检测到上一轮可能残留旧 Colab 标签页，已先下发 close_tab 远程关闭旧页"
                f"（等待主机确认待机或最多 {int(self._close_tab_wait_timeout_sec)} 秒后自动开启全新页面申请 {gpu}）..."
            )
            with self._lock:
                self._baseline_endpoints = set(pre_eps)
                self._pre_endpoints = self._baseline_endpoints
                self._unassigned_bad_endpoints = set()
                self._connected_since_mono = None
                self._pending_close_tab_cmd_id = close_cmd["cmd_id"]
                self._close_tab_sent_mono = now_m
                self._close_tab_acked = False
                self._retry_due_mono = now_m
                self._last_dom_config = dict(eff_dom_cfg)
                self._total_max_attempts = max_attempts
                self._primary_misses = 0
                self._requested_high_mem = req_high_mem
                self._state_data.update(
                    {
                        "active": True,
                        "watch_run_id": watch_run_id,
                        "active_cmd_id": close_cmd["cmd_id"],
                        "state": "cleaning_tab",
                        "attempt": 0,
                        "max_attempts": max_attempts,
                        "requested_gpu": gpu,
                        "current_target_gpu": gpu,
                        "target_gpu": gpu,
                        "fallback_gpu": fallback_gpu,
                        "fallback_after": fallback_after,
                        "fallback_switched": False,
                        "primary_misses": 0,
                        "requested_high_mem": req_high_mem,
                        "high_mem": high_mem,
                        "effective_high_mem": high_mem,
                        "high_mem_clamped": high_mem_clamped,
                        "warm_t4_first": warm_t4_first,
                        "fresh_tab": fresh_tab,
                        "min_interval_sec": lo,
                        "max_interval_sec": hi,
                        "next_wait_sec": None,
                        "next_attempt_at": None,
                        "last_message": msg,
                        "acquired": False,
                        "acquired_session": None,
                        "acquired_gpu": None,
                        "acquired_endpoint": None,
                        "drive_mounted": False,
                        "adopted_session": None,
                        "adopted_endpoint": None,
                        "nvidia_smi": None,
                        "desktop_notify": desktop_notify,
                        "last_error": None,
                        "events": [{"at": now, "state": "cleaning_tab", "attempt": 0, "message": msg}],
                    }
                )
            self._sync_watch_status_file()
            self._wake_event.set()
            return 200, {
                "ok": True,
                "cmd_id": close_cmd["cmd_id"],
                "watch_run_id": watch_run_id,
                "cleaning_tab_first": True,
                "gpu": gpu,
                "fallback_gpu": fallback_gpu,
                "fallback_after": fallback_after,
                "high_mem": high_mem,
                "high_mem_clamped": high_mem_clamped,
                "warm_t4_first": warm_t4_first,
                "fresh_tab": fresh_tab,
                "min_interval_sec": lo,
                "max_interval_sec": hi,
                "interval_clamped": interval_clamped,
                "host_relay": self.snapshot(),
            }

        try:
            cmd = client.write_command(
                "acquire",
                gpu=gpu,
                high_mem=high_mem,
                warm_t4_first=warm_t4_first,
                min_interval_sec=lo,
                max_interval_sec=hi,
                max_attempts=cmd_max_attempts,
                dom_config=eff_dom_cfg,
                fresh_tab=fresh_tab,
            )
        except Exception as exc:
            return 502, {"ok": False, "error": f"向主机 Chrome 下发开卡指令失败：{_redact(str(exc))}"}

        fb_note = f"（主卡连续缺卡 {fallback_after} 次后自动切备选 {fallback_gpu}）" if fallback_gpu else ""
        msg = (
            f"已通过私人加密信箱通知主机真 Chrome 代开 {gpu}"
            f"{'（高内存）' if high_mem else ''}"
            f"{'（先连 T4 暖机再热切）' if warm_t4_first else ''}{fb_note}，等待主机响应（最多 30 秒内接单）..."
        )
        with self._lock:
            self._baseline_endpoints = set(pre_eps)
            self._pre_endpoints = self._baseline_endpoints
            self._unassigned_bad_endpoints = set()
            self._connected_since_mono = None
            self._retry_due_mono = None
            self._pending_close_tab_cmd_id = None
            self._close_tab_sent_mono = None
            self._close_tab_acked = False
            self._dirty_tab_suspected = False
            self._last_dom_config = dict(eff_dom_cfg)
            self._total_max_attempts = max_attempts
            self._primary_misses = 0
            self._requested_high_mem = req_high_mem
            self._state_data.update(
                {
                    "active": True,
                    "watch_run_id": watch_run_id,
                    "active_cmd_id": cmd["cmd_id"],
                    "state": "dispatched",
                    "attempt": 0,
                    "max_attempts": max_attempts,
                    "requested_gpu": gpu,
                    "current_target_gpu": gpu,
                    "target_gpu": gpu,
                    "fallback_gpu": fallback_gpu,
                    "fallback_after": fallback_after,
                    "fallback_switched": False,
                    "primary_misses": 0,
                    "requested_high_mem": req_high_mem,
                    "high_mem": high_mem,
                    "effective_high_mem": high_mem,
                    "high_mem_clamped": high_mem_clamped,
                    "warm_t4_first": warm_t4_first,
                    "fresh_tab": fresh_tab,
                    "min_interval_sec": lo,
                    "max_interval_sec": hi,
                    "next_wait_sec": None,
                    "next_attempt_at": None,
                    "last_message": msg,
                    "acquired": False,
                    "acquired_session": None,
                    "acquired_gpu": None,
                    "acquired_endpoint": None,
                    "drive_mounted": False,
                    "adopted_session": None,
                    "adopted_endpoint": None,
                    "nvidia_smi": None,
                    "desktop_notify": desktop_notify,
                    "last_error": None,
                    "events": [{"at": now, "state": "dispatched", "attempt": 0, "message": msg}],
                }
            )
        self._sync_watch_status_file()
        self._wake_event.set()
        return 200, {
            "ok": True,
            "cmd_id": cmd["cmd_id"],
            "watch_run_id": watch_run_id,
            "gpu": gpu,
            "fallback_gpu": fallback_gpu,
            "fallback_after": fallback_after,
            "high_mem": high_mem,
            "high_mem_clamped": high_mem_clamped,
            "warm_t4_first": warm_t4_first,
            "fresh_tab": fresh_tab,
            "min_interval_sec": lo,
            "max_interval_sec": hi,
            "interval_clamped": interval_clamped,
            "host_relay": self.snapshot(),
        }

    def cancel(self, *, close_tab: bool = False, watch_run_id: str | None = None) -> tuple[int, dict[str, Any]]:
        if watch_run_id:
            with self._lock:
                cur_run = self._state_data.get("watch_run_id")
                cur_state = str(self._state_data.get("state") or "")
                cur_active = bool(self._state_data.get("active"))
            if cur_run and cur_run != watch_run_id:
                return 200, {
                    "ok": True,
                    "skipped": True,
                    "reason": "watch_run_id_mismatch",
                    "host_relay": self.snapshot(),
                }
            if cur_state == "gpu_acquired" and not cur_active:
                return 200, {
                    "ok": True,
                    "skipped": True,
                    "reason": "already_acquired",
                    "host_relay": self.snapshot(),
                }

        client = self._get_client(auto_init=False)
        action = "close_tab" if close_tab else "cancel"
        sent_cmd: dict[str, Any] | None = None
        if client is not None:
            try:
                sent_cmd = client.write_command(action, gpu=self._state_data.get("target_gpu") or "A100")
            except Exception as exc:
                return 502, {"ok": False, "error": f"发送取消指令失败：{_redact(str(exc))}"}

        now = _now_iso()
        now_m = self._clock()
        msg = (
            "已向主机 Chrome 发送远程关闭旧 Colab 标签页指令（close_tab），等待主机回到零请求待机状态（现有已开启的云端显卡完全不受影响）。"
            if close_tab
            else "已向主机 Chrome 发送停止/取消指令（已开启的云端显卡完全不受影响）。"
        )
        with self._lock:
            was_active = bool(self._state_data.get("active"))
            prev_state = str(self._state_data.get("state") or "")
            self._connected_since_mono = None
            self._retry_due_mono = None
            self._unassigned_bad_endpoints.clear()
            if close_tab:
                self._dirty_tab_suspected = False
                self._pending_close_tab_cmd_id = sent_cmd.get("cmd_id") if isinstance(sent_cmd, dict) else None
                self._close_tab_sent_mono = now_m
                self._close_tab_acked = False
                if isinstance(sent_cmd, dict) and sent_cmd.get("cmd_id"):
                    self._state_data["active_cmd_id"] = sent_cmd["cmd_id"]
            else:
                self._pending_close_tab_cmd_id = None
                self._close_tab_sent_mono = None
                self._close_tab_acked = False
                if was_active or prev_state in ("connected", "selecting_gpu", "opening_tab", "waiting_random", "downgrade_rejected"):
                    self._dirty_tab_suspected = True
            self._state_data["active"] = False
            self._state_data["state"] = "cancelled"
            self._state_data["next_wait_sec"] = None
            self._state_data["next_attempt_at"] = None
            self._state_data["last_message"] = msg
            evs = list(self._state_data.get("events") or [])[-14:]
            evs.append({"at": now, "state": "cancelled", "attempt": int(self._state_data.get("attempt") or 0), "message": msg})
            self._state_data["events"] = evs
        self._sync_watch_status_file()
        self._wake_event.set()
        return 200, {
            "ok": True,
            "action": action,
            "cmd_id": sent_cmd.get("cmd_id") if isinstance(sent_cmd, dict) else None,
            "host_relay": self.snapshot(),
        }

    def get_dom_config(self) -> tuple[int, dict[str, Any]]:
        from colab_pilot_relay import load_dom_config

        return 200, {"ok": True, "dom_config": load_dom_config(self.root_dir)}

    def update_dom_config(self, params: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        from colab_pilot_relay import load_dom_config, save_dom_config

        if not isinstance(params, dict):
            return 400, {"ok": False, "error": "dom_config 参数必须为 JSON 对象。"}
        merged = {**load_dom_config(self.root_dir), **params}
        saved = save_dom_config(merged, self.root_dir)
        return 200, {"ok": True, "dom_config": saved}

    def ping(self) -> tuple[int, dict[str, Any]]:
        client = self._get_client(auto_init=False)
        if client is None:
            return 400, {"ok": False, "error": "尚未初始化主机中继配置。"}
        try:
            cmd = client.write_command("ping", gpu=self._state_data.get("target_gpu") or "A100")
            self.poll_once(force=True)
            return 200, {"ok": True, "cmd_id": cmd["cmd_id"], "host_relay": self.snapshot()}
        except Exception as exc:
            return 502, {"ok": False, "error": f"发送心跳自检失败：{_redact(str(exc))}"}

    def mount_drive(self, params: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        """Dispatch remote ``action='mount_drive'`` to host Chrome's already-open Colab tab (zero tab disruption)."""
        from colab_pilot_relay import load_dom_config, sanitize_dom_config

        client = self._get_client(auto_init=False)
        if client is None:
            return 400, {"ok": False, "error": "尚未初始化主机中继配置。"}
        base_dom = load_dom_config(self.root_dir)
        override_dom = params.get("dom_config") if isinstance(params, dict) else None
        eff_dom = sanitize_dom_config({**base_dom, **override_dom}) if isinstance(override_dom, dict) else base_dom
        try:
            cmd = client.write_command(
                "mount_drive",
                gpu=self._state_data.get("target_gpu") or "A100",
                dom_config=eff_dom,
            )
        except Exception as exc:
            return 502, {"ok": False, "error": f"向主机 Chrome 发送远程挂盘指令失败：{_redact(str(exc))}"}

        now = _now_iso()
        msg = f"已向主机 Chrome 发送页内自动挂盘指令（mount_drive / {cmd['cmd_id']}），绝不重开标签页或影响在线显卡..."
        with self._lock:
            self._state_data["active_cmd_id"] = cmd["cmd_id"]
            self._state_data["drive_mount_attempted"] = True
            self._state_data["last_message"] = msg
            evs = list(self._state_data.get("events") or [])[-14:]
            evs.append({"at": now, "state": "mounting_drive", "attempt": int(self._state_data.get("attempt") or 0), "message": msg})
            self._state_data["events"] = evs
        self._wake_event.set()
        return 200, {"ok": True, "cmd_id": cmd["cmd_id"], "host_relay": self.snapshot()}

    def _unassign_bad_endpoint_safe(self, endpoint: str) -> tuple[bool, str | None]:
        """Unassign a newly allocated wrong/CPU endpoint ONLY (100% protects baseline_endpoints)."""
        ep = str(endpoint or "").strip()
        if not ep:
            return False, "empty_endpoint"
        with self._lock:
            if ep in self._baseline_endpoints:
                return False, "protected_baseline_endpoint"
        if self._unassign_fn is None:
            return False, "unassign_fn_unavailable"
        try:
            self._unassign_fn(ep)
            return True, None
        except Exception as exc:
            return False, _redact(str(exc))

    def _schedule_local_retry(
        self,
        *,
        client: Any,
        reason_prefix: str,
        state_name: str,
        now_m: float,
        close_dirty_tab: bool = True,
    ) -> None:
        now_iso_str = _now_iso()
        with self._lock:
            cur_attempt = max(1, int(self._state_data.get("attempt") or 1))
            max_attempts = max(1, int(self._total_max_attempts or self._state_data.get("max_attempts") or 30))
            lo = max(120, int(self._state_data.get("min_interval_sec") or 120))
            hi = max(lo + 10, int(self._state_data.get("max_interval_sec") or 180))
            target_gpu = str(self._state_data.get("target_gpu") or "A100").upper()
            if not self._state_data.get("fallback_switched"):
                self._primary_misses = max(self._primary_misses + 1, cur_attempt)
                self._state_data["primary_misses"] = self._primary_misses
                attempt = max(cur_attempt, self._primary_misses)
            else:
                attempt = cur_attempt

        # V4.5 remote self-healing: immediately send `close_tab` BEFORE scheduling the next acquire so even
        # a host running v4.2.0 destroys the stale reclaimed-session tab and opens a brand-new notebook!
        close_cmd_id: str | None = None
        close_err: str | None = None
        if close_dirty_tab and client is not None:
            try:
                close_cmd = client.write_command("close_tab", gpu=target_gpu)
                close_cmd_id = close_cmd.get("cmd_id") if isinstance(close_cmd, dict) else None
            except Exception as exc:
                close_err = _redact(str(exc))

        close_note = (
            "，已立即下发 close_tab 远程关闭主机旧标签页"
            if close_cmd_id
            else (f"，尝试下发 close_tab 异常（{close_err}）" if close_err else "")
        )

        with self._lock:
            self._connected_since_mono = None
            self._dirty_tab_suspected = True
            if close_cmd_id:
                self._pending_close_tab_cmd_id = close_cmd_id
                self._close_tab_sent_mono = now_m
                self._close_tab_acked = False
            else:
                self._pending_close_tab_cmd_id = None
                self._close_tab_sent_mono = None
                self._close_tab_acked = False

            if attempt >= max_attempts:
                msg = f"{reason_prefix}{close_note}；已达最大尝试次数 {max_attempts}，安全收工。"
                self._retry_due_mono = None
                self._state_data.update(
                    {
                        "active": False,
                        "state": "exhausted",
                        "attempt": attempt,
                        "next_wait_sec": None,
                        "next_attempt_at": None,
                        "last_message": msg,
                    }
                )
                evs = list(self._state_data.get("events") or [])[-14:]
                evs.append({"at": now_iso_str, "state": "exhausted", "attempt": attempt, "message": msg})
                self._state_data["events"] = evs
                exhausted = True
            else:
                switched, fb_note = self._maybe_switch_to_fallback_unlocked(self._primary_misses)
                next_gpu = str(self._state_data.get("target_gpu") or target_gpu).upper()
                raw_wait = float(self._random_fn(float(lo), float(hi)))
                wait_sec = round(max(float(lo), min(float(hi), raw_wait)), 1)
                self._retry_due_mono = now_m + wait_sec
                next_at = (
                    datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=wait_sec)
                ).isoformat()
                fb_tail = f"；{fb_note}" if (switched and fb_note) else ""
                msg = (
                    f"{reason_prefix}{close_note}{fb_tail}，随机等待 {wait_sec:.0f} 秒后以全新干净页面继续第 {attempt + 1}/{max_attempts} 轮申请 {next_gpu}..."
                )
                self._state_data.update(
                    {
                        "active": True,
                        "state": state_name,
                        "attempt": attempt,
                        "next_wait_sec": wait_sec,
                        "next_attempt_at": next_at,
                        "last_message": msg,
                    }
                )
                evs = list(self._state_data.get("events") or [])[-14:]
                evs.append({"at": now_iso_str, "state": state_name, "attempt": attempt, "message": msg})
                self._state_data["events"] = evs
                exhausted = False

        self._sync_watch_status_file()
        # Avoid overwriting the `close_tab` command we just wrote (close_tab already returns host to idle).
        if exhausted and client is not None and not close_cmd_id:
            try:
                client.write_command("idle", gpu=target_gpu)
            except Exception:
                pass

    def _dispatch_next_retry_command(self, client: Any) -> None:
        from colab_pilot import supports_high_mem

        with self._lock:
            target_gpu = str(self._state_data.get("target_gpu") or "A100").upper()
            high_mem = bool(self._state_data.get("high_mem", False)) and supports_high_mem(target_gpu)
            self._state_data["high_mem"] = high_mem
            self._state_data["effective_high_mem"] = high_mem
            warm_t4_first = bool(self._state_data.get("warm_t4_first", False)) and target_gpu != "T4"
            fresh_tab = bool(self._state_data.get("fresh_tab", True))
            lo = max(120, int(self._state_data.get("min_interval_sec") or 120))
            hi = max(lo + 10, int(self._state_data.get("max_interval_sec") or 180))
            total_max_attempts = max(1, int(self._total_max_attempts or self._state_data.get("max_attempts") or 30))
            fallback_gpu = self._state_data.get("fallback_gpu")
            fallback_after = max(1, int(self._state_data.get("fallback_after") or 3))
            fallback_switched = bool(self._state_data.get("fallback_switched", False))
            cmd_max_attempts = (
                min(total_max_attempts, fallback_after)
                if (fallback_gpu and not fallback_switched and total_max_attempts > fallback_after)
                else total_max_attempts
            )
            attempt = max(0, int(self._state_data.get("attempt") or 0))
            dom_cfg = dict(self._last_dom_config) if isinstance(self._last_dom_config, dict) else None

        try:
            cmd = client.write_command(
                "acquire",
                gpu=target_gpu,
                high_mem=high_mem,
                warm_t4_first=warm_t4_first,
                min_interval_sec=lo,
                max_interval_sec=hi,
                max_attempts=cmd_max_attempts,
                dom_config=dom_cfg,
                attempt_offset=attempt,
                fresh_tab=fresh_tab,
            )
        except Exception as exc:
            with self._lock:
                self._state_data["last_error"] = _redact(f"自动重派开卡指令失败：{exc}")
                # Retry dispatch on next poll tick instead of dropping the loop
                self._retry_due_mono = self._clock() + 10.0
            return

        now_iso_str = _now_iso()
        msg = (
            f"旧标签页清理完成，已向主机 Chrome 下发全新页面申请 {target_gpu} 指令（第 1/{total_max_attempts} 轮）..."
            if attempt == 0
            else f"随机等待结束，已向主机 Chrome 重新下发第 {attempt + 1}/{total_max_attempts} 轮申请 {target_gpu} 指令..."
        )
        with self._lock:
            self._retry_due_mono = None
            self._connected_since_mono = None
            self._pending_close_tab_cmd_id = None
            self._close_tab_sent_mono = None
            self._close_tab_acked = False
            self._dirty_tab_suspected = False
            self._state_data.update(
                {
                    "active": True,
                    "active_cmd_id": cmd["cmd_id"],
                    "state": "dispatched",
                    "next_wait_sec": None,
                    "next_attempt_at": None,
                    "last_message": msg,
                    "last_error": None,
                }
            )
            evs = list(self._state_data.get("events") or [])[-14:]
            evs.append({"at": now_iso_str, "state": "dispatched", "attempt": attempt, "message": msg})
            self._state_data["events"] = evs
        self._sync_watch_status_file()

    def _try_auto_adopt_new_gpu(
        self,
        target_gpu: str,
        *,
        host_reports_connected: bool,
        client: Any | None = None,
        hs_state: str = "",
        now_m: float | None = None,
    ) -> dict[str, Any] | None:
        from colab_pilot import _extract_assignment_meta

        now_val = self._clock() if now_m is None else float(now_m)
        assignments = self._list_assignments_safe()
        with self._lock:
            baseline_eps = set(self._baseline_endpoints)
            already_unassigned = set(self._unassigned_bad_endpoints)
            fallback_gpu = self._state_data.get("fallback_gpu")
            warm_t4_first = bool(self._state_data.get("warm_t4_first", False))

        allowed_accs: set[str] = {target_gpu.upper()}
        if fallback_gpu:
            allowed_accs.add(str(fallback_gpu).upper())
        allowed_accs.discard("NONE")
        allowed_accs.discard("CPU")

        new_candidates: list[dict[str, Any]] = []
        for item in assignments:
            meta = _extract_assignment_meta(item)
            ep = meta["endpoint"]
            if ep and ep not in baseline_eps and ep not in already_unassigned:
                new_candidates.append(meta)

        # Case 1: Match target GPU (or explicitly allowed fallback GPU) -> Adopt + nvidia-smi + ack host!
        chosen = None
        for meta in new_candidates:
            if meta["accelerator"] == target_gpu.upper():
                chosen = meta
                break
        if chosen is None and fallback_gpu:
            for meta in new_candidates:
                if meta["accelerator"] == str(fallback_gpu).upper():
                    chosen = meta
                    break

        if chosen is not None:
            ep = chosen["endpoint"]
            if self._adopt_fn is None:
                return None

            adopted = self._adopt_fn(endpoint=ep, gpu=chosen["accelerator"])
            sess_name = adopted.get("session")
            smi_info: dict[str, Any] | None = None
            if sess_name and self._probe_fn is not None:
                try:
                    code, probe_res = self._probe_fn(sess_name)
                    if code == 200 and isinstance(probe_res.get("probe"), dict):
                        p = probe_res["probe"]
                        smi_info = {
                            "gpu_name": p.get("gpu_name"),
                            "memory_mib": p.get("memory_total_mib"),
                            "memory_used_mib": p.get("memory_used_mib"),
                            "utilization_gpu": p.get("utilization_gpu"),
                            "raw": p.get("raw"),
                        }
                except Exception:
                    smi_info = None

            # Notify host Chrome cleanly to return to idle and clear any retry timers
            if client is not None:
                try:
                    client.write_command("idle", gpu=target_gpu)
                except Exception:
                    pass

            acq_id = f"host-acq-{int(time.time())}-{ep[-6:]}"
            acq_at = _now_iso()
            acc = adopted.get("accelerator") or target_gpu
            msg = f"🎉 已成功抢到并收编 {acc} 真卡！本机受控会话「{sess_name}」已就绪。"

            with self._lock:
                desktop_notify = bool(self._state_data.get("desktop_notify", True))
                drive_mounted_flag = bool(self._state_data.get("drive_mounted_in_page", False))
                self._connected_since_mono = None
                self._retry_due_mono = None
                self._pending_close_tab_cmd_id = None
                self._close_tab_sent_mono = None
                self._close_tab_acked = False
                self._dirty_tab_suspected = False
                self._state_data.update(
                    {
                        "active": False,
                        "state": "gpu_acquired",
                        "acquired": True,
                        "assigned_gpu": acc,
                        "acquired_session": sess_name,
                        "acquired_gpu": acc,
                        "acquired_endpoint": ep,
                        "drive_mounted": drive_mounted_flag,
                        "adopted_session": sess_name,
                        "adopted_endpoint": ep,
                        "nvidia_smi": smi_info,
                        "acquired_event_id": acq_id,
                        "acquired_at": acq_at,
                        "next_wait_sec": None,
                        "next_attempt_at": None,
                        "last_message": msg,
                    }
                )
                evs = list(self._state_data.get("events") or [])[-14:]
                evs.append({"at": acq_at, "state": "gpu_acquired", "attempt": int(self._state_data.get("attempt") or 1), "message": msg})
                self._state_data["events"] = evs
            self._sync_watch_status_file()

            if self._force_refresh_fn is not None:
                try:
                    self._force_refresh_fn()
                except Exception:
                    pass
            if desktop_notify and self._notify_fn is not None:
                gpu_label = (smi_info or {}).get("gpu_name") or acc
                try:
                    self._notify_fn(
                        f"🎉 已成功抢到并收编 {acc} 真卡！",
                        f"主机真 Chrome 已成功开出 {acc}（{gpu_label}），并已自动收编为本机受控会话：{sess_name}！\n"
                        "现在可以直接在 http://127.0.0.1:8765/ 测显存、投递脱机训练或安全退卡。",
                    )
                except Exception:
                    pass
            return adopted

        # Case 2: Wrong card / CPU / unallowed downgrade appeared -> auto-unassign immediately & schedule random retry!
        wrong_candidates: list[dict[str, Any]] = []
        for meta in new_candidates:
            acc = meta["accelerator"]
            if acc in allowed_accs:
                continue
            # Do NOT kill a temporary T4 while warm_t4_first is still actively warming up
            if warm_t4_first and acc == "T4" and hs_state == "warming_t4" and not host_reports_connected:
                continue
            wrong_candidates.append(meta)

        if wrong_candidates:
            killed_labels: list[str] = []
            unassign_errors: list[str] = []
            for bad in wrong_candidates:
                bad_ep = bad["endpoint"]
                bad_acc = bad["accelerator"]
                bad_label = "CPU" if bad_acc in ("NONE", "", "CPU") else bad_acc
                ok_un, err_un = self._unassign_bad_endpoint_safe(bad_ep)
                if ok_un:
                    with self._lock:
                        self._unassigned_bad_endpoints.add(bad_ep)
                    killed_labels.append(bad_label)
                else:
                    unassign_errors.append(f"{bad_label}({bad_ep}): {err_un}")

            if self._force_refresh_fn is not None:
                try:
                    self._force_refresh_fn()
                except Exception:
                    pass

            first_bad = wrong_candidates[0]["accelerator"]
            shown_label = "CPU" if first_bad in ("NONE", "", "CPU") else first_bad
            if killed_labels:
                reason_prefix = (
                    f"[防降级止损] 核验发现云端实际分配为 {shown_label}（非目标 {target_gpu}），"
                    f"已自动秒退该 {shown_label} 防止扣费"
                )
            else:
                err_tail = "; ".join(unassign_errors) or "退卡接口不可用"
                reason_prefix = (
                    f"[防降级止损] 核验发现云端实际分配为 {shown_label}（非目标 {target_gpu}），"
                    f"自动退卡遇到异常（{err_tail}），将继续下一轮"
                )
            self._schedule_local_retry(
                client=client,
                reason_prefix=reason_prefix,
                state_name="downgrade_rejected",
                now_m=now_val,
                close_dirty_tab=True,
            )
            return None

        # Case 3: Host reported `connected` for >30s with ZERO new assignments -> phantom connect, close dirty tab & auto-retry!
        if host_reports_connected:
            with self._lock:
                if self._connected_since_mono is None:
                    self._connected_since_mono = now_val
                elapsed = now_val - self._connected_since_mono
            if elapsed >= self._fake_connect_timeout_sec:
                self._schedule_local_retry(
                    client=client,
                    reason_prefix=(
                        f"[假连接兜底] 主机上报已连接超过 {int(self._fake_connect_timeout_sec)} 秒"
                        f"但 Google 后端始终无新实例，已判定为假连接"
                    ),
                    state_name="waiting_random",
                    now_m=now_val,
                    close_dirty_tab=True,
                )
        return None

    def poll_once(self, *, force: bool = False) -> dict[str, Any]:
        client = self._get_client(auto_init=False)
        if client is None:
            return self.snapshot()
        now_m = self._clock()
        if not force and (now_m - self._last_poll_mono) < 2.5:
            return self.snapshot()
        self._last_poll_mono = now_m

        # Check if a local anti-downgrade / fake-connect random wait (or pre-close_tab cleanup) is active
        with self._lock:
            pending_active = bool(self._state_data.get("active"))
            retry_due = self._retry_due_mono
            pending_close_id = self._pending_close_tab_cmd_id
            close_sent_mono = self._close_tab_sent_mono
            close_acked = self._close_tab_acked

        if pending_active and retry_due is not None:
            # Refresh host heartbeat metadata & check whether host Chrome has consumed `close_tab` -> `idle`
            if now_m < retry_due or (pending_close_id is not None and not close_acked):
                try:
                    hs_meta, _ = client.read_host_status(use_etag=not force)
                    fetch_iso = _now_iso()
                    with self._lock:
                        self._last_host_status_fetch_mono = now_m
                        self._last_host_status_fetch_at = fetch_iso
                        self._state_data["last_host_status_fetch_at"] = fetch_iso
                        self._state_data["host_online"] = bool(hs_meta.get("host_online"))
                        if hs_meta.get("extension_version"):
                            self._state_data["extension_version"] = hs_meta.get("extension_version")
                        self._state_data["heartbeat_at"] = hs_meta.get("heartbeat_at")
                        self._state_data["chrome_ua_short"] = hs_meta.get("chrome_ua_short")
                        if "pinned_notebook_url" in hs_meta:
                            self._state_data["pinned_notebook_url"] = hs_meta.get("pinned_notebook_url")
                            self._state_data["pinned_notebook_short"] = hs_meta.get("pinned_notebook_short")
                        self._state_data["last_error"] = None
                        if (
                            self._pending_close_tab_cmd_id
                            and not self._close_tab_acked
                            and hs_meta.get("active_cmd_id") == self._pending_close_tab_cmd_id
                            and str(hs_meta.get("state") or "") == "idle"
                        ):
                            self._close_tab_acked = True
                            self._dirty_tab_suspected = False
                            close_acked = True
                            ack_msg = "主机 Chrome 已确认关闭旧 Colab 标签页并回到待机态，将在倒计时结束后开启全新空白页申请。"
                            evs = list(self._state_data.get("events") or [])[-14:]
                            evs.append(
                                {
                                    "at": _now_iso(),
                                    "state": str(self._state_data.get("state") or "waiting_random"),
                                    "attempt": int(self._state_data.get("attempt") or 0),
                                    "message": ack_msg,
                                }
                            )
                            self._state_data["events"] = evs
                except Exception as exc:
                    with self._lock:
                        self._state_data["last_error"] = _redact(str(exc))

            if now_m >= retry_due:
                # Never overwrite `close_tab` in command.json until host confirms `idle` OR 35s grace passes
                waiting_for_close = (
                    pending_close_id is not None
                    and not close_acked
                    and close_sent_mono is not None
                    and (now_m - close_sent_mono) < self._close_tab_wait_timeout_sec
                )
                if not waiting_for_close:
                    self._dispatch_next_retry_command(client)
            return self.snapshot()

        try:
            hs, _ = client.read_host_status(use_etag=not force)
        except Exception as exc:
            with self._lock:
                self._state_data["last_error"] = _redact(str(exc))
            return self.snapshot()

        fetch_iso = _now_iso()
        cancel_primary_for_fallback_gpu: str | None = None
        sync_watch_now = False
        with self._lock:
            self._last_host_status_fetch_mono = now_m
            self._last_host_status_fetch_at = fetch_iso
            self._state_data["last_host_status_fetch_at"] = fetch_iso
            self._state_data["host_online"] = bool(hs.get("host_online"))
            if hs.get("extension_version"):
                self._state_data["extension_version"] = hs.get("extension_version")
            self._state_data["heartbeat_at"] = hs.get("heartbeat_at")
            self._state_data["chrome_ua_short"] = hs.get("chrome_ua_short")
            if "pinned_notebook_url" in hs:
                self._state_data["pinned_notebook_url"] = hs.get("pinned_notebook_url")
                self._state_data["pinned_notebook_short"] = hs.get("pinned_notebook_short")
            for dm_key in (
                "drive_mount_attempted",
                "drive_mounted_in_page",
                "drive_mount_reason",
                "drive_mount_saved",
                "drive_mount_at",
            ):
                if dm_key in hs:
                    self._state_data[dm_key] = hs.get(dm_key)
            self._state_data["drive_mounted"] = bool(self._state_data.get("drive_mounted_in_page", False))
            self._state_data["last_error"] = None

            active = bool(self._state_data.get("active"))
            active_cmd_id = self._state_data.get("active_cmd_id")
            target_gpu = str(self._state_data.get("target_gpu") or hs.get("target_gpu") or "A100").upper()
            hs_cmd_id = hs.get("active_cmd_id")
            hs_state = str(hs.get("state") or "idle")
            desktop_notify = bool(self._state_data.get("desktop_notify", True))

            if active and hs_cmd_id == active_cmd_id:
                self._state_data["state"] = hs_state
                cur_attempt = int(hs.get("attempt") or self._state_data.get("attempt") or 0)
                self._state_data["attempt"] = cur_attempt
                self._state_data["max_attempts"] = max(
                    int(self._total_max_attempts or 1),
                    int(hs.get("max_attempts") or 0),
                )
                self._state_data["next_wait_sec"] = hs.get("next_wait_sec")
                self._state_data["next_attempt_at"] = hs.get("next_attempt_at")
                if hs.get("last_message"):
                    self._state_data["last_message"] = hs["last_message"]
                if isinstance(hs.get("events"), list) and hs["events"]:
                    self._state_data["events"] = hs["events"][-15:]

                if hs_state == "connected":
                    if self._connected_since_mono is None:
                        self._connected_since_mono = now_m
                else:
                    self._connected_since_mono = None

                # V4.8.0: Automatic fallback_gpu switching after fallback_after consecutive primary misses
                switched_to_fb = False
                if (
                    hs_state in ("waiting_random", "exhausted")
                    and not self._state_data.get("fallback_switched")
                    and self._state_data.get("fallback_gpu")
                ):
                    self._primary_misses = max(self._primary_misses, cur_attempt)
                    self._state_data["primary_misses"] = self._primary_misses
                    fb_after = max(1, int(self._state_data.get("fallback_after") or 3))
                    total_max = max(1, int(self._total_max_attempts or self._state_data.get("max_attempts") or 30))
                    if self._primary_misses >= fb_after and cur_attempt < total_max:
                        prev_gpu_name = str(self._state_data.get("requested_gpu") or target_gpu).upper()
                        switched_to_fb, fb_note = self._maybe_switch_to_fallback_unlocked(self._primary_misses)
                        if switched_to_fb:
                            fb_gpu = str(self._state_data.get("target_gpu") or "").upper()
                            lo = max(120, int(self._state_data.get("min_interval_sec") or 120))
                            hi = max(lo + 10, int(self._state_data.get("max_interval_sec") or 180))
                            raw_wait = float(self._random_fn(float(lo), float(hi)))
                            wait_sec = round(max(float(lo), min(float(hi), raw_wait)), 1)
                            self._retry_due_mono = now_m + wait_sec
                            next_at = (
                                datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=wait_sec)
                            ).isoformat()
                            fb_msg = (
                                f"{fb_note}，随机等待 {wait_sec:.0f} 秒后开始第 {cur_attempt + 1}/{total_max} 轮申请 {fb_gpu}..."
                            )
                            self._state_data.update(
                                {
                                    "active": True,
                                    "state": "waiting_random",
                                    "next_wait_sec": wait_sec,
                                    "next_attempt_at": next_at,
                                    "last_message": fb_msg,
                                }
                            )
                            target_gpu = fb_gpu
                            sync_watch_now = True
                            if hs_state == "waiting_random":
                                cancel_primary_for_fallback_gpu = prev_gpu_name

                if not switched_to_fb and hs_state in ("needs_human_attention", "cancelled", "exhausted", "error"):
                    self._state_data["active"] = False
                    self._connected_since_mono = None
                    sync_watch_now = True
            elif not active:
                if hs_state in ("mounting_drive", "drive_mounted", "needs_drive_oauth_click"):
                    if hs.get("last_message"):
                        self._state_data["last_message"] = hs["last_message"]
                    if isinstance(hs.get("events"), list) and hs["events"]:
                        self._state_data["events"] = hs["events"][-15:]
                    if self._state_data.get("state") != "gpu_acquired":
                        self._state_data["state"] = hs_state
                elif hs_state in ("idle", "needs_human_attention") and self._state_data.get("state") != "gpu_acquired":
                    self._state_data["state"] = hs_state
                    if hs.get("last_message"):
                        self._state_data["last_message"] = hs["last_message"]

        if cancel_primary_for_fallback_gpu and client is not None:
            try:
                client.write_command("cancel", gpu=cancel_primary_for_fallback_gpu)
            except Exception:
                pass
        if sync_watch_now:
            self._sync_watch_status_file()

        # Alert user immediately if host Chrome hit login/CAPTCHA gate
        if active and hs_cmd_id == active_cmd_id and hs_state == "needs_human_attention":
            if self._notified_human_cmd_id != active_cmd_id:
                self._notified_human_cmd_id = active_cmd_id
                if desktop_notify and self._notify_fn is not None:
                    try:
                        self._notify_fn(
                            "⚠️ 主机 Chrome 助手已停机护号（需人工处理）",
                            str(hs.get("last_message") or "主机 Chrome 检测到未登录、人机验证或服务条款拦截，已立即停机护号，请登录主机查看！"),
                        )
                    except Exception:
                        pass

        # Authoritative cloud assignment verification: adopt target GPU, auto-unassign CPU/wrong GPU, or handle phantom connect!
        with self._lock:
            still_active = bool(self._state_data.get("active"))
        if still_active:
            host_connected = (hs_cmd_id == active_cmd_id and hs_state == "connected")
            try:
                self._try_auto_adopt_new_gpu(
                    target_gpu,
                    host_reports_connected=host_connected,
                    client=client,
                    hs_state=hs_state,
                    now_m=now_m,
                )
            except Exception as exc:
                with self._lock:
                    self._state_data["last_error"] = _redact(f"自动收编/核验新卡异常：{exc}")

        return self.snapshot()

    def publish_ota(self) -> tuple[int, dict[str, Any]]:
        from colab_pilot_relay import publish_host_extension_release

        try:
            pub = publish_host_extension_release(
                root_dir=self.root_dir,
                relay_client=self._relay_client,
            )
            return 200, {"ok": True, "ota_publish": _redact_obj(pub), "host_relay": self.snapshot()}
        except Exception as exc:
            return 502, {"ok": False, "error": f"云端 OTA 发布失败：{_redact(str(exc))}"}

    def snapshot(self) -> dict[str, Any]:
        from colab_pilot_relay import (
            DEFAULT_HOST_BUNDLE_DIR,
            DEFAULT_RELAY_BRANCH,
            format_pinned_notebook_short,
            get_local_extension_version,
            load_ota_release_meta,
            load_relay_config,
            sanitize_pinned_notebook_url,
        )

        cfg = load_relay_config(self.root_dir)
        ota_meta = load_ota_release_meta(self.root_dir)
        local_ver = get_local_extension_version(self.root_dir)
        bundle_dir = DEFAULT_HOST_BUNDLE_DIR.resolve()
        bundle_ready = (
            (bundle_dir / "chrome_extension" / "relay_config.json").is_file()
            and (bundle_dir / "一键安装主机代开卡助手.cmd").is_file()
        )
        ota_published_ver = ota_meta.get("version") if isinstance(ota_meta, dict) else None
        ota_published_at = ota_meta.get("published_at") if isinstance(ota_meta, dict) else None
        with self._lock:
            st = dict(self._state_data)
        host_ver = st.get("extension_version")
        pinned_url = sanitize_pinned_notebook_url(st.get("pinned_notebook_url"))
        pinned_short = format_pinned_notebook_short(pinned_url) or st.get("pinned_notebook_short")
        return _redact_obj(
            {
                **st,
                "pinned_notebook_url": pinned_url,
                "pinned_notebook_short": pinned_short,
                "configured": cfg is not None or self._relay_client is not None,
                "repo": (cfg["repo"] if cfg else getattr(self._relay_client, "repo", None)),
                "branch": (cfg["branch"] if cfg else getattr(self._relay_client, "branch", DEFAULT_RELAY_BRANCH)),
                "bundle_dir": str(bundle_dir),
                "bundle_ready": bundle_ready,
                "local_extension_version": local_ver,
                "ota_published_version": ota_published_ver,
                "ota_published_at": ota_published_at,
                "ota_up_to_date": bool(host_ver and local_ver and str(host_ver).strip() == str(local_ver).strip()),
            }
        )


class ActiveJobKeepaliveController:
    """Layer-2 local daemon keepalive (10-min external tunnel kernel probe) & VM reclamation reconciler.

    Responsibilities:
      1. Reconcile active ``running``/``starting`` jobs against live ``list_assignments()``:
         if a job's session/endpoint disappears from live cloud assignments for ``reconcile_miss_threshold``
         consecutive successful polls (default 2) and ``remote_state.finished != True``, automatically
         transition it to ``state = "reclaimed"`` (``finished = True``) so zombie ``running`` jobs
         are cleaned up immediately.
      2. Every ``heartbeat_interval_sec`` (default 600s / 10 min), refresh ``runtimeProxyInfo`` token
         and run a 1-second external tunnel kernel probe (``colab exec`` -> ``1+1`` + read ``job_state.json``)
         to reset Google Colab's 45-minute Idle Reaper countdown and sync ``remote_state``.
         If ``remote_state.finished == True``, immediately flip local job state to ``succeeded`` / ``failed``
         and stop heartbeating.
    """

    def __init__(
        self,
        *,
        job_manager: Any,
        sessions_path: Path | None = None,
        refresh_proxy_token_fn: Callable[[str], Any] | None = None,
        heartbeat_job_fn: Callable[[str], dict[str, Any]] | None = None,
        heartbeat_interval_sec: float = 600.0,
        reconcile_miss_threshold: int = 2,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._job_manager = job_manager
        self._sessions_path = Path(sessions_path) if sessions_path else None
        self._refresh_proxy_token_fn = refresh_proxy_token_fn
        self._heartbeat_job_fn = heartbeat_job_fn
        self._heartbeat_interval_sec = max(30.0, float(heartbeat_interval_sec))
        self._reconcile_miss_threshold = max(1, int(reconcile_miss_threshold))
        self._clock = clock
        self._lock = threading.Lock()
        self._hb_in_flight = False
        self._missing_counts: dict[str, int] = {}
        self._last_heartbeat_mono: dict[str, float] = {}
        self._heartbeat_total: int = 0
        self._last_heartbeat_at: str | None = None
        self._reconciled_total: int = 0
        self._last_reconciled_at: str | None = None

    def _load_session_endpoints(self) -> dict[str, str]:
        if not self._sessions_path:
            return {}
        raw = read_json_safe(self._sessions_path, default={})
        if not isinstance(raw, dict):
            return {}
        out: dict[str, str] = {}
        for name, val in raw.items():
            if isinstance(val, dict) and val.get("endpoint"):
                out[str(name)] = str(val["endpoint"])
        return out

    @staticmethod
    def _is_active_job(job: dict[str, Any]) -> bool:
        from colab_pilot_jobs import ACTIVE_JOB_STATES

        if not isinstance(job, dict):
            return False
        if job.get("dry_run") or job.get("finished"):
            return False
        remote = job.get("remote_state")
        if isinstance(remote, dict) and remote.get("finished") is True:
            return False
        return str(job.get("state") or "") in ACTIVE_JOB_STATES

    @staticmethod
    def _job_wall_age_sec(job: dict[str, Any]) -> float | None:
        ts_str = job.get("last_keepalive_at") or job.get("updated_at") or job.get("created_at")
        if not isinstance(ts_str, str) or not ts_str.strip():
            return None
        try:
            dt = datetime.datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            return max(0.0, (datetime.datetime.now(datetime.timezone.utc) - dt).total_seconds())
        except Exception:
            return None

    def reconcile_assignments(
        self,
        assignments: list[Any] | None,
        *,
        api_error: str | None = None,
    ) -> list[dict[str, Any]]:
        """Reconcile active jobs against a live, error-free cloud assignment list."""
        if api_error or assignments is None:
            return []

        live_endpoints: set[str] = set()
        for item in assignments:
            ep = item.get("endpoint") if isinstance(item, dict) else getattr(item, "endpoint", None)
            if ep:
                live_endpoints.add(str(ep).strip())

        session_eps = self._load_session_endpoints()
        jobs = list(self._job_manager.list_jobs())
        active_ids: set[str] = set()
        reconciled: list[dict[str, Any]] = []

        for job in jobs:
            if not self._is_active_job(job):
                continue
            job_id = str(job.get("job_id") or "").strip()
            if not job_id:
                continue
            active_ids.add(job_id)

            sess = str(job.get("session") or "").strip()
            ep = str(job.get("endpoint") or session_eps.get(sess) or "").strip()
            is_alive = (bool(sess) and sess in live_endpoints) or (bool(ep) and ep in live_endpoints)

            with self._lock:
                if is_alive:
                    self._missing_counts[job_id] = 0
                    continue
                miss_cnt = self._missing_counts.get(job_id, 0) + 1
                self._missing_counts[job_id] = miss_cnt

            if miss_cnt >= self._reconcile_miss_threshold:
                now_iso = _now_iso()
                updated = dict(job)
                updated["state"] = "reclaimed"
                updated["finished"] = True
                updated["finished_at"] = now_iso
                updated["updated_at"] = now_iso
                updated["last_message"] = (
                    f"云端实例已释放或被回收（连续 {miss_cnt} 次云端对账未检测到会话 {sess or ep or '未知'}）"
                )
                self._job_manager.update_job(updated)
                with self._lock:
                    self._missing_counts.pop(job_id, None)
                    self._last_heartbeat_mono.pop(job_id, None)
                    self._reconciled_total += 1
                    self._last_reconciled_at = now_iso
                reconciled.append(updated)

        with self._lock:
            for stale_id in list(self._missing_counts.keys()):
                if stale_id not in active_ids:
                    self._missing_counts.pop(stale_id, None)
            for stale_id in list(self._last_heartbeat_mono.keys()):
                if stale_id not in active_ids:
                    self._last_heartbeat_mono.pop(stale_id, None)

        return reconciled

    def heartbeat_due_jobs(self, *, force: bool = False) -> list[dict[str, Any]]:
        """Run 10-min external tunnel kernel keepalive probes for due active jobs."""
        with self._lock:
            if self._hb_in_flight:
                return []
            self._hb_in_flight = True

        results: list[dict[str, Any]] = []
        try:
            jobs = list(self._job_manager.list_jobs())
            now_m = self._clock()
            due_jobs: list[dict[str, Any]] = []
            for job in jobs:
                if not self._is_active_job(job):
                    continue
                job_id = str(job.get("job_id") or "").strip()
                if not job_id:
                    continue
                with self._lock:
                    if self._missing_counts.get(job_id, 0) > 0:
                        continue
                    last_m = self._last_heartbeat_mono.get(job_id)
                    if last_m is None:
                        wall_age = self._job_wall_age_sec(job)
                        if wall_age is not None and wall_age >= self._heartbeat_interval_sec:
                            last_m = now_m - self._heartbeat_interval_sec
                        else:
                            last_m = now_m
                        self._last_heartbeat_mono[job_id] = last_m
                    if force or (now_m - last_m >= self._heartbeat_interval_sec):
                        self._last_heartbeat_mono[job_id] = now_m
                        due_jobs.append(job)

            for job in due_jobs:
                job_id = str(job["job_id"])
                sess = str(job.get("session") or "").strip()
                if sess and self._refresh_proxy_token_fn is not None:
                    try:
                        self._refresh_proxy_token_fn(sess)
                    except Exception:
                        pass
                try:
                    if self._heartbeat_job_fn is not None:
                        updated = self._heartbeat_job_fn(job_id)
                    else:
                        updated = self._job_manager.heartbeat_remote_job(job_id)
                except Exception as exc:
                    results.append({"job_id": job_id, "ok": False, "error": _redact(str(exc))})
                    continue

                now_iso = _now_iso()
                with self._lock:
                    self._heartbeat_total += 1
                    self._last_heartbeat_at = now_iso
                    if not self._is_active_job(updated):
                        self._last_heartbeat_mono.pop(job_id, None)
                        self._missing_counts.pop(job_id, None)
                results.append(
                    {
                        "job_id": job_id,
                        "ok": True,
                        "state": updated.get("state"),
                        "finished": bool(updated.get("finished", False)),
                    }
                )
        finally:
            with self._lock:
                self._hb_in_flight = False
        return results

    def on_poll_sample(
        self,
        assignments: list[Any] | None,
        *,
        api_error: str | None = None,
        async_heartbeat: bool = True,
    ) -> dict[str, Any]:
        """Hook invoked after every successful ``ApiPoller.poll_once()`` cycle."""
        reconciled = self.reconcile_assignments(assignments, api_error=api_error)
        heartbeats: list[dict[str, Any]] = []
        if not api_error:
            if async_heartbeat:
                threading.Thread(
                    target=self.heartbeat_due_jobs,
                    name="pilot-job-keepalive",
                    daemon=True,
                ).start()
            else:
                heartbeats = self.heartbeat_due_jobs()
        return {"reconciled": reconciled, "heartbeats": heartbeats}

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": True,
                "heartbeat_interval_sec": int(self._heartbeat_interval_sec),
                "reconcile_miss_threshold": int(self._reconcile_miss_threshold),
                "heartbeat_total": self._heartbeat_total,
                "last_heartbeat_at": self._last_heartbeat_at,
                "reconciled_total": self._reconciled_total,
                "last_reconciled_at": self._last_reconciled_at,
                "missing_counts": dict(self._missing_counts),
            }


class PilotDashboard(Dashboard):
    """Localized Dashboard enriching ``/api/state`` with Pilot V4 host Chrome relay, orphan adoption, jobs, queue & guard."""

    def __init__(
        self,
        *args: Any,
        bridge: AutoRefreshColabBridge | None = None,
        watch_status_path: Path | None = None,
        auth_dir: Path | None = None,
        runtime_dir: Path | None = None,
        watch_manager: WatchProcessManager | None = None,
        guard_manager: IdleGuardManager | None = None,
        job_manager: Any | None = None,
        queue_manager: Any | None = None,
        host_relay: HostRelayController | None = None,
        runner_fn: Callable[..., Any] | None = None,
        root_dir: Path | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        from colab_pilot import default_subprocess_runner
        from colab_pilot_jobs import JobManager, QueueManager

        self.root_dir = (root_dir or PROJECT_ROOT).resolve()
        self.csrf_token = secrets.token_hex(24)
        self.bridge = bridge
        self.watch_status_path = watch_status_path
        self.auth_dir = auth_dir
        self.runtime_dir = runtime_dir
        self.runner_fn = runner_fn or default_subprocess_runner
        self.watch_manager = watch_manager or WatchProcessManager(
            watch_status_path=watch_status_path, root_dir=self.root_dir
        )
        self.guard_manager = guard_manager or IdleGuardManager(root_dir=self.root_dir)
        self.job_manager = job_manager or JobManager(root_dir=self.root_dir, runner_fn=self.runner_fn)
        self.queue_manager = queue_manager or QueueManager(root_dir=self.root_dir)
        self._proxy_cache: tuple[float, dict[str, Any]] | None = None
        self._probe_lock = threading.Lock()
        self._probe_cache: dict[str, dict[str, Any]] = {}
        self._last_seen_acquired_event_id: str | None = None
        self.host_relay = host_relay or HostRelayController(
            root_dir=self.root_dir,
            list_assignments_fn=self._list_live_assignments_for_adoption,
            adopt_fn=self._adopt_internal,
            unassign_fn=self._unassign_endpoint_internal,
            probe_fn=self.probe_session,
            notify_fn=self._desktop_notify_safe,
            force_refresh_fn=self._force_poller_refresh_safe,
            watch_status_path=self.watch_manager.watch_status_path,
        )
        from colab_pilot import runtime_paths

        eff_sessions_path = (
            Path(self.sessions_path)
            if getattr(self, "sessions_path", None)
            else runtime_paths(self.root_dir)["colab_sessions"]
        )
        self.job_keepalive = ActiveJobKeepaliveController(
            job_manager=self.job_manager,
            sessions_path=eff_sessions_path,
            refresh_proxy_token_fn=self._refresh_proxy_token_best_effort,
            heartbeat_job_fn=self._heartbeat_job_internal,
            heartbeat_interval_sec=600.0,
            reconcile_miss_threshold=2,
        )

    def _heartbeat_job_internal(self, job_id: str) -> dict[str, Any]:
        return self.job_manager.heartbeat_remote_job(job_id)

    def _desktop_notify_safe(self, title: str, body: str) -> None:
        if os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("COLAB_PILOT_NO_DESKTOP_NOTIFY"):
            return
        try:
            from colab_pilot import trigger_windows_topmost_alert

            trigger_windows_topmost_alert(title, body)
        except Exception:
            pass

    def _force_poller_refresh_safe(self) -> None:
        if self.poller is not None and hasattr(self.poller, "force_refresh_soon"):
            self.poller.force_refresh_soon()

    def _list_live_assignments_for_adoption(self) -> list[Any]:
        if self.bridge is not None:
            try:
                return self.bridge.fetch_listed_assignments()
            except Exception:
                pass
        from colab_pilot import _fetch_live_listed_assignments

        return _fetch_live_listed_assignments(root_dir=self.root_dir)

    def _unassign_endpoint_internal(self, endpoint: str) -> dict[str, Any]:
        ep = str(endpoint or "").strip()
        if not ep:
            raise ValueError("endpoint 不能为空")
        if self.bridge is not None:
            return self.bridge.unassign_endpoint(ep)
        from colab_pilot import build_isolated_env, ensure_runtime_dirs
        from colab_pilot_keyring import ensure_fresh_credentials

        paths = ensure_runtime_dirs(self.root_dir)
        iso_env = build_isolated_env(self.root_dir)
        saved = {k: os.environ.get(k) for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "COLAB_PILOT_AUTH_DIR")}
        try:
            for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "COLAB_PILOT_AUTH_DIR"):
                if k in iso_env:
                    os.environ[k] = iso_env[k]
            creds, _, err = ensure_fresh_credentials(paths["auth"], min_ttl_seconds=120)
            if creds is None:
                raise RuntimeError(_redact(err or "无法刷新 Google Colab OAuth2 凭证以执行退卡。"))
            from colab_cli.client import Client, Prod
            from google.auth.transport import requests as google_requests

            api_client = Client(Prod(), google_requests.AuthorizedSession(creds))
            api_client.unassign(ep)
            return {"ok": True, "endpoint": ep}
        finally:
            for k, prev in saved.items():
                if prev is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = prev

    def _adopt_internal(
        self,
        *,
        endpoint: str | None = None,
        gpu: str | None = None,
        session_name: str | None = None,
    ) -> dict[str, Any]:
        from colab_pilot import adopt_orphan_session

        return adopt_orphan_session(
            endpoint=endpoint,
            gpu=gpu,
            session_name=session_name,
            root_dir=self.root_dir,
            list_assignments_fn=self._list_live_assignments_for_adoption,
        )

    def _refresh_proxy_token_best_effort(self, target: str) -> None:
        from colab_pilot import default_subprocess_runner, refresh_session_proxy_token

        if self.runner_fn is not default_subprocess_runner and self.bridge is None:
            return
        try:
            refresh_session_proxy_token(
                target,
                root_dir=self.root_dir,
                list_assignments_fn=self._list_live_assignments_for_adoption,
            )
        except Exception:
            pass

    def adopt_session(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if not isinstance(payload, dict):
            return 400, {"ok": False, "error": "请求体必须为 JSON 对象。"}
        ep = str(payload.get("endpoint") or "").strip() or None
        gpu = str(payload.get("gpu") or "").strip().upper() or None
        name = str(payload.get("name") or payload.get("session") or "").strip() or None
        try:
            info = self._adopt_internal(endpoint=ep, gpu=gpu, session_name=name)
        except LookupError as exc:
            return 404, {"ok": False, "error": str(exc)}
        except ValueError as exc:
            return 400, {"ok": False, "error": str(exc)}
        except Exception as exc:
            return 502, {"ok": False, "error": f"收编孤儿实例失败：{_redact(str(exc))}"}
        self._force_poller_refresh_safe()
        return 200, {"ok": True, "adopted": info}

    def should_stay_awake(self) -> bool:
        """Used by Lazy Sleep Mode: stay awake only if watcher, host Chrome acquire, auto-stop guard, or offline job is active."""
        try:
            watching, _ = self.watch_manager.is_running()
            if watching:
                return True
        except Exception:
            pass
        try:
            if self.host_relay.is_active():
                return True
        except Exception:
            pass
        try:
            if self.guard_manager.is_auto_stop_enabled():
                return True
        except Exception:
            pass
        try:
            if self.job_manager.has_active_jobs():
                return True
        except Exception:
            pass
        return False

    def _read_watch_status(self) -> dict[str, Any] | None:
        path = self.watch_status_path or self.watch_manager.watch_status_path
        if not path:
            return None
        raw = read_json_safe(path, default=None)
        return _redact_obj(raw) if isinstance(raw, dict) else None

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

    def _validate_session_id(self, raw: Any) -> str | None:
        s = str(raw or "").strip()
        if not s or not _SAFE_SESSION_RE.match(s):
            return None
        return s

    def _colab_env_and_exe(self) -> tuple[str, dict[str, str]]:
        from colab_pilot import build_isolated_env, runtime_paths

        paths = runtime_paths(self.root_dir)
        env = build_isolated_env(self.root_dir)
        return str(paths["colab_exe"]), env

    def probe_session(self, session: str) -> tuple[int, dict[str, Any]]:
        """On-demand read-only ``nvidia-smi`` VRAM/utilization/temperature probe for one session."""
        target = self._validate_session_id(session)
        if not target:
            return 400, {"ok": False, "error": "无效的会话名称或 endpoint。"}
        self._refresh_proxy_token_best_effort(target)
        colab_exe, env = self._colab_env_and_exe()
        res = self.runner_fn(
            [colab_exe, "exec", "-s", target, "--timeout", "25"],
            env=env,
            input_text=FULL_NVIDIA_SMI_PROBE_CODE,
            timeout=45.0,
        )
        if res.returncode != 0:
            detail = _redact((res.stderr or res.stdout).strip()) or "探测失败"
            return 502, {
                "ok": False,
                "session": target,
                "error": f"探测显存与利用率失败（若该实例为浏览器直接创建的孤儿机，官方 CLI 可能无权 attach 内核）：{detail}",
            }
        parsed = parse_full_nvidia_smi_output(res.stdout)
        with self._probe_lock:
            self._probe_cache[target] = parsed
        return 200, {"ok": True, "session": target, "probe": parsed}

    def list_session_files(self, session: str, remote_path: str = "/content") -> tuple[int, dict[str, Any]]:
        """Read-only directory listing on the remote Colab VM."""
        target = self._validate_session_id(session)
        if not target:
            return 400, {"ok": False, "error": "无效的会话名称或 endpoint。"}
        clean_path = (remote_path or "/content").strip().replace("\\", "/")
        if not clean_path.startswith("/"):
            clean_path = "/" + clean_path
        if ".." in clean_path.split("/"):
            return 400, {"ok": False, "error": "路径不能包含 '..'。"}

        self._refresh_proxy_token_best_effort(target)
        colab_exe, env = self._colab_env_and_exe()
        code = (
            "import json, os, pathlib\n"
            f"root = pathlib.Path({clean_path!r})\n"
            "if not root.exists():\n"
            "    print(json.dumps({'ok': False, 'error': f'目录不存在: {root}', 'items': []}))\n"
            "else:\n"
            "    items = []\n"
            "    for entry in sorted(os.scandir(root), key=lambda e: (not e.is_dir(follow_symlinks=False), e.name.lower()))[:200]:\n"
            "        try:\n"
            "            st = entry.stat(follow_symlinks=False)\n"
            "            items.append({'name': entry.name, 'path': str(root / entry.name), 'is_dir': entry.is_dir(follow_symlinks=False), 'size_bytes': int(st.st_size), 'mtime': float(st.st_mtime)})\n"
            "        except OSError:\n"
            "            pass\n"
            "    print(json.dumps({'ok': True, 'path': str(root), 'items': items}))\n"
        )
        res = self.runner_fn(
            [colab_exe, "exec", "-s", target, "--timeout", "25"],
            env=env,
            input_text=code,
            timeout=45.0,
        )
        if res.returncode != 0:
            detail = _redact((res.stderr or res.stdout).strip()) or "读取云端目录失败"
            return 502, {
                "ok": False,
                "session": target,
                "path": clean_path,
                "error": f"列出云端文件失败（孤儿机可能需在原浏览器会话查看）：{detail}",
            }
        raw_lines = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
        for ln in reversed(raw_lines):
            if ln.startswith("{"):
                try:
                    data = json.loads(ln)
                    return 200, {
                        "ok": bool(data.get("ok", True)),
                        "session": target,
                        "path": data.get("path") or clean_path,
                        "items": data.get("items") or [],
                        "error": data.get("error"),
                    }
                except Exception:
                    pass
        return 200, {"ok": True, "session": target, "path": clean_path, "items": []}

    def transfer_to_shared_drive(
        self, session: str, remote_path: str, drive_dir: str | None = None
    ) -> tuple[int, dict[str, Any]]:
        """Transfer a remote file/directory on Colab directly to shared Google Drive (zero local disk)."""
        from colab_pilot_jobs import validate_drive_dir

        target = self._validate_session_id(session)
        if not target:
            return 400, {"ok": False, "error": "无效的会话名称或 endpoint。"}
        clean_remote = (remote_path or "").strip().replace("\\", "/")
        if not clean_remote or not clean_remote.startswith("/") or ".." in clean_remote.split("/"):
            return 400, {"ok": False, "error": "非法的云端文件路径。"}
        try:
            safe_drive = validate_drive_dir(drive_dir, Path(clean_remote).name or target)
        except ValueError as exc:
            return 400, {"ok": False, "error": str(exc)}

        self._refresh_proxy_token_best_effort(target)
        colab_exe, env = self._colab_env_and_exe()
        code = (
            "import json, os, pathlib, shutil, zipfile\n"
            f"src = pathlib.Path({clean_remote!r})\n"
            f"dst_dir = pathlib.Path('/content/drive/MyDrive') / {safe_drive!r}\n"
            "if not pathlib.Path('/content/drive/MyDrive').exists():\n"
            "    try:\n"
            "        from google.colab import drive\n"
            "        drive.mount('/content/drive', force_remount=False)\n"
            "    except Exception as e:\n"
            "        print(json.dumps({'ok': False, 'error': f'Google Drive 未挂载，请先执行 colab drivemount: {e}'}))\n"
            "        raise SystemExit(0)\n"
            "if not src.exists():\n"
            "    print(json.dumps({'ok': False, 'error': f'云端源文件不存在: {src}'}))\n"
            "    raise SystemExit(0)\n"
            "dst_dir.mkdir(parents=True, exist_ok=True)\n"
            "if src.is_dir():\n"
            "    out = dst_dir / (src.name + '.zip')\n"
            "    tmp = out.with_name(out.name + '.tmp')\n"
            "    with zipfile.ZipFile(tmp, 'w', compression=zipfile.ZIP_DEFLATED) as zf:\n"
            "        for r, _, fs in os.walk(src):\n"
            "            for f in fs:\n"
            "                fp = pathlib.Path(r) / f\n"
            "                zf.write(fp, arcname=str(fp.relative_to(src)))\n"
            "    os.replace(tmp, out)\n"
            "else:\n"
            "    out = dst_dir / src.name\n"
            "    tmp = out.with_name(out.name + '.tmp')\n"
            "    with open(src, 'rb') as rf, open(tmp, 'wb') as wf:\n"
            "        shutil.copyfileobj(rf, wf, length=1024*1024)\n"
            "        wf.flush()\n"
            "        os.fsync(wf.fileno())\n"
            "    os.replace(tmp, out)\n"
            "if hasattr(os, 'sync'): os.sync()\n"
            "print(json.dumps({'ok': True, 'saved_to': str(out), 'size_bytes': out.stat().st_size}))\n"
        )
        res = self.runner_fn(
            [colab_exe, "exec", "-s", target, "--timeout", "180"],
            env=env,
            input_text=code,
            timeout=200.0,
        )
        if res.returncode != 0:
            detail = _redact((res.stderr or res.stdout).strip()) or "转存失败"
            return 502, {"ok": False, "error": f"转存到共享 Google Drive 失败：{detail}"}
        for ln in reversed((res.stdout or "").splitlines()):
            ln = ln.strip()
            if ln.startswith("{"):
                try:
                    data = json.loads(ln)
                    if not data.get("ok"):
                        return 400, {"ok": False, "error": data.get("error") or "转存未成功"}
                    return 200, {
                        "ok": True,
                        "session": target,
                        "remote_path": clean_remote,
                        "drive_dir": safe_drive,
                        "saved_to": data.get("saved_to"),
                        "size_bytes": data.get("size_bytes"),
                    }
                except Exception:
                    pass
        return 200, {"ok": True, "session": target, "remote_path": clean_remote, "drive_dir": safe_drive}

    def stop_session_confirmed(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Stop a single Colab session ONLY when explicit secondary confirmation is provided."""
        target = self._validate_session_id(payload.get("session"))
        if not target:
            return 400, {"ok": False, "error": "必须提供合法的会话名称或 endpoint。"}
        confirmed = payload.get("confirm") is True
        confirm_target = str(payload.get("confirm_target") or "").strip()
        if not confirmed or confirm_target != target:
            return 400, {
                "ok": False,
                "error": "安全拦截：退卡操作必须经过二次确认（confirm=true 且 confirm_target 与目标会话一致）。",
            }
        colab_exe, env = self._colab_env_and_exe()
        res = self.runner_fn([colab_exe, "stop", "-s", target], env=env, timeout=60.0)
        if res.returncode != 0:
            detail = _redact((res.stderr or res.stdout).strip()) or "退卡命令返回错误"
            return 502, {"ok": False, "session": target, "error": f"退卡失败：{detail}"}
        with self._probe_lock:
            self._probe_cache.pop(target, None)
        if self.poller is not None and hasattr(self.poller, "force_refresh_soon"):
            self.poller.force_refresh_soon()
        return 200, {
            "ok": True,
            "stopped": target,
            "detail": _redact((res.stdout or "").strip()) or f"已安全释放云端显卡 {target}。",
        }

    def handle(self, path: str, query: dict) -> tuple[int, dict]:
        if path == "/api/state":
            if self.poller is not None and hasattr(self.poller, "touch_client"):
                self.poller.touch_client(wake_if_sleeping=True)
            return super().handle(path, query)
        if path == "/api/sessions/files":
            return self.list_session_files(query.get("session", ""), query.get("path", "/content"))
        if path == "/api/jobs":
            return 200, {"ok": True, "jobs": self.job_manager.list_jobs()}
        if path == "/api/jobs/logs":
            job_id = str(query.get("job_id") or "").strip()
            tail = int(query.get("tail") or 200)
            if not job_id:
                return 400, {"ok": False, "error": "缺少 job_id 参数。"}
            try:
                return 200, self.job_manager.fetch_remote_logs(job_id, tail=tail)
            except KeyError as exc:
                return 404, {"ok": False, "error": str(exc)}
        if path == "/api/guard":
            return 200, {"ok": True, "guard": self.guard_manager.snapshot()}
        if path == "/api/queue":
            return 200, {"ok": True, "queue": self.queue_manager.list_items(include_done=True)}
        if path == "/api/host/dom-config":
            return self.host_relay.get_dom_config()
        return super().handle(path, query)

    def _handle_watch_start(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if not isinstance(payload, dict):
            return 400, {"ok": False, "error": "请求体必须为 JSON 对象。"}
        channel = str(payload.get("channel") or "cli").strip().lower()
        if channel not in ("cli", "host_chrome", "auto"):
            return 400, {"ok": False, "error": f"不支持的抢卡通道「{channel}」，仅支持 auto / host_chrome / cli。"}

        if self.poller is not None and hasattr(self.poller, "touch_client"):
            self.poller.touch_client(wake_if_sleeping=True)

        if channel == "cli":
            code, res = self.watch_manager.start(payload)
            if isinstance(res, dict):
                res.setdefault("channel", "cli")
            return code, res

        # V4.8.0: Wake from Lazy Sleep & synchronously refresh host_status.json if >25s stale
        max_age = float(payload.get("refresh_max_age_sec", 25.0))
        hr_snap = self.host_relay.refresh_if_stale(max_age_sec=max_age)
        host_online = bool(hr_snap.get("host_online"))
        gpu = str(payload.get("gpu") or "").strip().upper()

        if channel == "host_chrome":
            if not host_online and not bool(payload.get("allow_offline", False)):
                return 503, {
                    "ok": False,
                    "channel": "host_chrome",
                    "reason": "host_offline",
                    "host_online": False,
                    "error": "主机真 Chrome 助手当前离线或心跳超时，无法通过 host_chrome 通道开卡。请确认主机 Chrome 已开启并登录主号。",
                    "host_relay": hr_snap,
                }
            if self.host_relay.is_active():
                return 409, {
                    "ok": False,
                    "channel": "host_chrome",
                    "reason": "host_relay_busy",
                    "error": "主机 Chrome 通道当前已有正在执行的抢卡任务，请等待其完成或先停止。",
                    "host_relay": hr_snap,
                }
            code, res = self.host_relay.acquire(payload)
            if isinstance(res, dict):
                res["channel"] = "host_chrome"
            return code, res

        # channel == "auto"
        if host_online:
            if self.host_relay.is_active():
                return 409, {
                    "ok": False,
                    "channel": "host_chrome",
                    "reason": "host_relay_busy",
                    "error": "主机 Chrome 通道当前已有正在执行的抢卡任务，请等待其完成或先停止。",
                    "host_relay": hr_snap,
                }
            code, res = self.host_relay.acquire(payload)
            if isinstance(res, dict):
                res["channel"] = "host_chrome"
            return code, res

        if gpu == "T4":
            code, res = self.watch_manager.start(payload)
            if isinstance(res, dict):
                res["channel"] = "cli"
                res["auto_fallback_from_host_offline"] = True
            return code, res

        return 503, {
            "ok": False,
            "channel": "auto",
            "reason": "host_offline",
            "host_online": False,
            "error": (
                f"主机真 Chrome 助手当前离线，付费显卡 {gpu or 'GPU'} 走本机直连 CLI 易受 Google #292 503 限制；"
                "请先确认主机 Chrome 在线（或显式传 --channel cli 强制直连）。"
            ),
            "host_relay": hr_snap,
        }

    def _handle_watch_stop(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        channel = str((payload or {}).get("channel") or "").strip().lower()
        watch_run_id = str((payload or {}).get("watch_run_id") or "").strip() or None
        close_tab = bool((payload or {}).get("close_tab", False))
        cli_running, _ = self.watch_manager.is_running()
        if (
            channel == "host_chrome"
            or (watch_run_id and self.host_relay.current_run_id() == watch_run_id)
            or (not channel and not watch_run_id and self.host_relay.is_active() and not cli_running)
        ):
            code, res = self.host_relay.cancel(close_tab=close_tab, watch_run_id=watch_run_id)
            if isinstance(res, dict):
                res["channel"] = "host_chrome"
            return code, res
        code, res = self.watch_manager.stop()
        if isinstance(res, dict):
            res["channel"] = "cli"
        return code, res

    def handle_post(self, path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if path == "/api/watch/start":
            return self._handle_watch_start(payload)
        if path == "/api/watch/stop":
            return self._handle_watch_stop(payload)
        if path == "/api/heartbeat":
            woke = False
            if self.poller is not None and hasattr(self.poller, "touch_client"):
                woke = self.poller.touch_client(wake_if_sleeping=True)
            return 200, {"ok": True, "woke": woke}
        if path == "/api/host/refresh":
            if self.poller is not None and hasattr(self.poller, "touch_client"):
                self.poller.touch_client(wake_if_sleeping=True)
            max_age = float(payload.get("max_age_sec", 25.0)) if isinstance(payload, dict) else 25.0
            force_flag = bool(payload.get("force", False)) if isinstance(payload, dict) else False
            snap = self.host_relay.refresh_if_stale(max_age_sec=max_age, force=force_flag)
            return 200, {
                "ok": True,
                "host_online": bool(snap.get("host_online")),
                "host_relay": snap,
            }
        if path == "/api/sessions/probe":
            return self.probe_session(str(payload.get("session") or ""))
        if path == "/api/sessions/adopt":
            return self.adopt_session(payload)
        if path == "/api/host/acquire":
            return self.host_relay.acquire(payload)
        if path == "/api/host/cancel":
            return self.host_relay.cancel(
                close_tab=bool(payload.get("close_tab", False)),
                watch_run_id=str(payload.get("watch_run_id") or "").strip() or None,
            )
        if path == "/api/host/ping":
            return self.host_relay.ping()
        if path == "/api/host/mount-drive":
            return self.host_relay.mount_drive(payload)
        if path == "/api/host/dom-config":
            return self.host_relay.update_dom_config(payload)
        if path == "/api/host/publish-ota":
            return self.host_relay.publish_ota()
        if path == "/api/sessions/transfer-drive":
            return self.transfer_to_shared_drive(
                str(payload.get("session") or ""),
                str(payload.get("remote_path") or ""),
                payload.get("drive_dir"),
            )
        if path == "/api/sessions/stop":
            return self.stop_session_confirmed(payload)
        if path == "/api/jobs/submit":
            try:
                rec = self.job_manager.submit(
                    code_dir=str(payload.get("code_dir") or ""),
                    entry=str(payload.get("entry") or ""),
                    gpu=str(payload.get("gpu") or "A100"),
                    fallback=payload.get("fallback"),
                    fallback_after=int(payload.get("fallback_after", 3)),
                    high_mem=bool(payload.get("high_mem", False)),
                    session=payload.get("session"),
                    channel=str(payload.get("channel") or "auto"),
                    max_attempts=int(payload.get("max_attempts", 30)),
                    desktop_notify=bool(payload.get("desktop_notify", False)),
                    drive_dir=payload.get("drive_dir"),
                    gh_repo=payload.get("gh_repo"),
                    gh_token_env=payload.get("gh_token_env"),
                    auto_stop=bool(payload.get("auto_stop", False)),
                    no_drive=bool(payload.get("no_drive", False)),
                    sync_interval_sec=int(payload.get("sync_interval_sec", 300)),
                    dry_run=bool(payload.get("dry_run", False)),
                )
                return 200, {"ok": True, "job": rec}
            except Exception as exc:
                return 400, {"ok": False, "error": _redact(str(exc)) or "投递失败"}
        if path == "/api/guard/config":
            return self.guard_manager.update_config(payload)
        if path == "/api/queue/add":
            try:
                item = self.queue_manager.add(
                    agent=str(payload.get("agent") or ""),
                    gpu=str(payload.get("gpu") or "A100"),
                    project=payload.get("project"),
                    code_dir=payload.get("code_dir"),
                    entry=payload.get("entry"),
                    priority=int(payload.get("priority", 5)),
                    note=payload.get("note"),
                )
                return 200, {"ok": True, "item": item}
            except Exception as exc:
                return 400, {"ok": False, "error": str(exc)}
        if path == "/api/queue/cancel":
            item = self.queue_manager.cancel(str(payload.get("id") or ""))
            if item is None:
                return 404, {"ok": False, "error": "未找到对应的排队记录。"}
            return 200, {"ok": True, "item": item}
        return 404, {"ok": False, "error": f"未知接口路径：{path}"}

    def _enrich_sessions_with_jobs_and_probes(
        self,
        sessions: list[dict[str, Any]],
        *,
        jobs: list[dict[str, Any]],
        probes: dict[str, dict[str, Any]],
        now_ts: float | None = None,
    ) -> None:
        """Correlate live sessions with active/finished ``pilot.jobs`` and fresh physical ``nvidia-smi`` probes."""
        now = time.time() if now_ts is None else float(now_ts)
        for s in sessions:
            if not isinstance(s, dict):
                continue
            status = s.get("status")
            if status not in ("busy", "running", "idle", "orphan"):
                continue
            name = str(s.get("name") or "").strip() or None
            ep = str(s.get("endpoint") or "").strip() or None
            key = name or ep

            active_job = _find_active_job_for_session(s, jobs)
            if active_job is not None:
                s["status"] = "running"
                s["active_job_id"] = active_job.get("job_id")
                s["active_job_entry"] = active_job.get("entry")
                if not s.get("running"):
                    s["running"] = active_job.get("entry") or active_job.get("job_id")
                if isinstance(s.get("metrics"), dict):
                    m = dict(s["metrics"])
                    m["idle_s"] = None
                    m["idle_cost"] = None
                    s["metrics"] = m
                continue

            probe = (probes.get(name) if name else None) or (probes.get(ep) if ep else None)
            probe_ts = _parse_iso_ts(probe.get("probed_at")) if isinstance(probe, dict) else None
            probe_is_fresh = (
                isinstance(probe, dict)
                and (probe_ts is None or (now - probe_ts) <= PHYSICAL_BUSY_PROBE_FRESHNESS_SEC)
            )
            if self.guard_manager.is_physically_busy(key, endpoint=ep, now_ts=now) or (
                probe_is_fresh and is_probe_physically_busy(probe)
            ):
                s["status"] = "running"
                s["physical_gpu_busy"] = True
                if isinstance(s.get("metrics"), dict):
                    m = dict(s["metrics"])
                    m["idle_s"] = None
                    m["idle_cost"] = None
                    s["metrics"] = m
                continue

            last_job_end_ts = _latest_finished_job_end_ts(s, jobs)
            if last_job_end_ts is not None and isinstance(s.get("metrics"), dict):
                idle_val = s["metrics"].get("idle_s")
                max_idle = max(0.0, now - last_job_end_ts)
                if isinstance(idle_val, (int, float)) and idle_val > max_idle:
                    m = dict(s["metrics"])
                    m["idle_s"] = round(max_idle, 1)
                    s["metrics"] = m

    def _state(self, thresholds: metrics.Thresholds | None = None) -> dict[str, Any]:
        payload = super()._state(thresholds)
        if payload.get("api", {}).get("error"):
            payload["api"]["error"] = _redact(payload["api"]["error"])

        all_jobs = self.job_manager.list_jobs()
        with self._probe_lock:
            probes_copy = dict(self._probe_cache)

        sessions = payload.get("sessions") or []
        self._enrich_sessions_with_jobs_and_probes(sessions, jobs=all_jobs, probes=probes_copy)

        insights = payload.get("insights") or {}
        if "attention" in insights:
            busy_eps = {
                s.get("endpoint")
                for s in sessions
                if isinstance(s, dict) and s.get("status") in ("busy", "running") and s.get("endpoint")
            }
            busy_names = {
                s.get("name")
                for s in sessions
                if isinstance(s, dict) and s.get("status") in ("busy", "running") and s.get("name")
            }
            raw_attention = [
                a
                for a in (insights.get("attention") or [])
                if not (
                    isinstance(a, dict)
                    and a.get("kind") == "idle"
                    and (
                        (a.get("endpoint") and a.get("endpoint") in busy_eps)
                        or (a.get("subject") and a.get("subject") in busy_names)
                    )
                )
            ]
            insights["attention"] = _localize_attention_items(
                raw_attention,
                sessions,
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

        from colab_pilot import AutostartManager, PILOT_VERSION

        samples_count = len(self.usage_log.read()) if self.usage_log else 0
        watcher_snap = _redact_obj(self.watch_manager.snapshot())
        acq_id = watcher_snap.get("acquired_event_id")
        if acq_id and acq_id != self._last_seen_acquired_event_id:
            self._last_seen_acquired_event_id = acq_id
            if self.poller is not None and hasattr(self.poller, "force_refresh_soon"):
                self.poller.force_refresh_soon()
        lazy_sleep = (
            self.poller.lazy_sleep_snapshot()
            if (self.poller is not None and hasattr(self.poller, "lazy_sleep_snapshot"))
            else {"enabled": True, "sleeping": False, "idle_threshold_sec": 180, "idle_seconds": 0, "wake_count": 0}
        )

        acquire_lock_snap = None
        try:
            from colab_pilot_jobs import AcquireLockManager

            acquire_lock_snap = AcquireLockManager(root_dir=self.root_dir).inspect()
        except Exception:
            acquire_lock_snap = None

        payload["watcher"] = watcher_snap
        payload["pilot"] = {
            "version": PILOT_VERSION,
            "locale": "zh-CN",
            "auth": _redact_obj(auth_snapshot),
            "watch": self._read_watch_status(),
            "watcher": watcher_snap,
            "proxy": self._proxy_status(),
            "usage_log_samples": samples_count,
            "runtime_dir": str(self.runtime_dir) if self.runtime_dir else None,
            "lazy_sleep": lazy_sleep,
            "autostart": AutostartManager(root_dir=self.root_dir).status(),
            "guard": self.guard_manager.snapshot(),
            "probes": probes_copy,
            "jobs": all_jobs[:20],
            "job_keepalive": self.job_keepalive.snapshot(),
            "queue": self.queue_manager.list_items(include_done=False)[:20],
            "acquire_lock": acquire_lock_snap,
            "host_relay": self.host_relay.snapshot(),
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

    server_csrf_token = str(getattr(app, "csrf_token", "") or "").strip()
    if not server_csrf_token:
        server_csrf_token = secrets.token_hex(24)
        try:
            setattr(app, "csrf_token", server_csrf_token)
        except Exception:
            pass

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
            csrf_hdr = (self.headers.get("X-Colab-Pilot-CSRF") or "").strip()
            if not csrf_hdr or not hmac.compare_digest(csrf_hdr, server_csrf_token):
                return False, "missing or invalid X-Colab-Pilot-CSRF header"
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

        def _send_json(self, status: int, payload: dict[str, Any], *, inject_csrf: bool = False) -> None:
            safe_payload = _redact_obj(payload)
            if inject_csrf and isinstance(safe_payload, dict):
                safe_payload["csrf_token"] = server_csrf_token
                if isinstance(safe_payload.get("pilot"), dict):
                    safe_payload["pilot"]["csrf_token"] = server_csrf_token
            body = json.dumps(safe_payload, ensure_ascii=False).encode("utf-8")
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
            self._send_json(status, payload, inject_csrf=(url.path == "/api/state" and status == 200))

        def do_POST(self) -> None:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = 0
            ok, reason = self._csrf_ok()
            if not ok:
                # Drain small request body before returning 403 so Windows TCP does not send RST (WinError 10054).
                if 0 < length <= 65536:
                    try:
                        self.rfile.read(length)
                    except OSError:
                        pass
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
    if sys.stderr is None:
        return
    try:
        print(f"[colab-monitor] {message}", file=sys.stderr, flush=True)
    except Exception:
        pass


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
        if stream is None:
            continue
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
                print(f"  活跃云端卡 : {len([s for s in state['sessions'] if s['status'] in ('busy', 'running', 'idle', 'orphan', 'stopping')])} 台")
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
        from colab_pilot import trigger_windows_topmost_alert

        def _on_usage_sample(sample: dict[str, Any]) -> None:
            usage_log.append(sample)
            try:
                # V4.4.0: Reconcile zombie running jobs against live assignments & run 10-min tunnel kernel heartbeat
                if app.poller is not None:
                    p_snap = app.poller.snapshot()
                    app.job_keepalive.on_poll_sample(
                        p_snap.get("assignments"),
                        api_error=p_snap.get("error"),
                        async_heartbeat=True,
                    )
            except Exception:
                pass
            try:
                # Evaluate guard rules safely (never auto-stops protected orphan sessions!)
                st_payload = app._state()
                with app._probe_lock:
                    probes_snap = dict(app._probe_cache)

                def _desktop_notify(title: str, body: str) -> None:
                    if os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("COLAB_PILOT_NO_DESKTOP_NOTIFY"):
                        return
                    trigger_windows_topmost_alert(title, body)

                def _guard_stop(session_key: str) -> tuple[int, dict[str, Any]]:
                    return app.stop_session_confirmed(
                        {"session": session_key, "confirm": True, "confirm_target": session_key}
                    )

                app.guard_manager.evaluate(
                    usage=st_payload.get("api", {}).get("usage"),
                    sessions=st_payload.get("sessions") or [],
                    probes=probes_snap,
                    jobs=app.job_manager.list_jobs(),
                    probe_session_fn=app.probe_session,
                    stop_session_fn=_guard_stop,
                    notify_fn=_desktop_notify,
                )
            except Exception:
                pass

        bridge = AutoRefreshColabBridge(auth_dir=auth_dir)
        poller = HotReloadApiPoller(
            bridge,
            interval=args.interval,
            on_sample=_on_usage_sample,
            idle_sleep_after_sec=180.0,
            should_stay_awake_fn=app.should_stay_awake,
        )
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
        app.host_relay.start_background_thread()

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
        app.host_relay.stop_background_thread()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
