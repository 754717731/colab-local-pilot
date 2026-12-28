#!/usr/bin/env python3
"""Colab Local Pilot: zero-C-drive local control plane, GPU monitor & anti-ban watcher.

Wraps Google's official ``google-colab-cli`` and community ``colab-monitor``
dashboard inside a 100% non-system-drive isolated runtime (``_runtime/``) with:
  - Cross-device remote OAuth2 copy-paste login (never uses local default browser)
  - Isolated file-backed keyring under ``_runtime/auth/`` (zero writes to C:\\)
  - Hard anti-ban rate limiting (120~180s per-round random interval on routine 503, 429 rate-limit backoff, 403 abort)
  - Zero hidden retries (COLAB_CLI_ASSIGN_RETRIES=0) + timeout server-side reconciliation
  - Physical GPU verification via ``nvidia-smi`` + anti-downgrade instant release
  - Auto-execution with log streaming into ``colab-monitor`` + ``--auto-stop`` guard
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import os
import random
import re
import socket
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

# Ensure src/ is importable regardless of working directory.
SRC_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SRC_DIR.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from colab_pilot_fs import (  # noqa: E402
    DEFAULT_READ_MAX_RETRIES,
    DEFAULT_READ_RETRY_DELAY_SEC,
    DEFAULT_REPLACE_MAX_RETRIES,
    is_c_drive_path,
    is_retryable_fs_error,
    make_atomic_temp_path,
    read_bytes_with_retry,
    read_json_safe,
    read_text_with_retry,
    replace_file_with_retry,
    write_bytes_atomic,
    write_json_atomic_raw,
    write_text_atomic,
)
from colab_pilot_keyring import (  # noqa: E402
    IsolatedFileKeyring,
    ensure_fresh_credentials,
    inspect_auth_state,
    resolve_keyring_file,
)

PILOT_VERSION = "4.8.0"
AUTOSTART_VALUE_NAME = "ColabLocalPilotMonitor"
AUTOSTART_REG_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"

# Hard anti-ban rate limit & random backoff constants
MIN_WATCH_INTERVAL_SEC = 120
DEFAULT_WATCH_MIN_INTERVAL_SEC = 120
DEFAULT_WATCH_MAX_INTERVAL_SEC = 180
DEFAULT_WATCH_INTERVAL_SEC = 150
MIN_RANDOM_WINDOW_SPAN_SEC = 10
# Rate-limit backoff window used ONLY when Google explicitly returns HTTP 429 Too Many Requests.
# Routine HTTP 503 capacity misses, timeouts, and transient network drops NEVER expand past
# the configured [min_interval_sec, max_interval_sec] random window (default 120~180s, i.e. 2~3 min).
RATE_LIMIT_BACKOFF_WINDOW: tuple[int, int] = (240, 300)
COLAB_ASSIGN_SUBPROCESS_TIMEOUT_SEC = 150.0
COLAB_ASSIGN_REQUEST_TIMEOUT_SEC = "75"
DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 7897
DEFAULT_MONITOR_PORT = 8765

SUPPORTED_GPUS = ("T4", "L4", "G4", "A100", "H100")

# Google Colab /tun/m/assign only accepts shape=hm (--high-mem) on T4 and A100.
# H100 / L4 / G4 already come with fixed large RAM and return HTTP 400 if --high-mem is passed.
HIGH_MEM_SUPPORTED_GPUS: frozenset[str] = frozenset({"T4", "A100"})


def supports_high_mem(gpu: str | None) -> bool:
    """Return True iff the given Colab GPU accelerator supports ``--high-mem`` (``shape=hm``)."""
    return str(gpu or "").strip().upper() in HIGH_MEM_SUPPORTED_GPUS


def high_mem_guard_message(gpu: str) -> str:
    """Return the standardized Chinese guard notice when ``--high-mem`` is stripped."""
    return (
        f"[防呆保护] {str(gpu).strip().upper()} 默认自带固定大内存规格（不支持额外 --high-mem 参数），"
        "已自动为您切换为标准规格申请，避免触发 Google 400 误报。"
    )

# Exit codes
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_RISK_ABORT = 43
EXIT_MAX_ATTEMPTS = 44

# All redirected environment directories relative to <root>/_runtime
ISOLATED_DIR_MAP = {
    "UV_CACHE_DIR": "uv_cache",
    "UV_PYTHON_INSTALL_DIR": "uv_python",
    "UV_TOOL_DIR": "uv_tools",
    "PIP_CACHE_DIR": "pip_cache",
    "NPM_CONFIG_CACHE": "npm_cache",
    "XDG_CONFIG_HOME": "xdg_config",
    "XDG_CACHE_HOME": "xdg_cache",
    "XDG_DATA_HOME": "xdg_data",
    "CLOUDSDK_CONFIG": "gcloud_config",
    "TMP": "tmp",
    "TEMP": "tmp",
    "TMPDIR": "tmp",
    "USERPROFILE": "home",
    "HOME": "home",
    "APPDATA": "appdata",
    "LOCALAPPDATA": "localappdata",
    "COLAB_PILOT_AUTH_DIR": "auth",
}

# Patterns that MUST be redacted before hitting terminal output or JSON logs.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"ya29\.[A-Za-z0-9._\-]{12,}"), "***TOKEN***"),
    (re.compile(r"1//[A-Za-z0-9._\-]{12,}"), "***TOKEN***"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b"), "***TOKEN***"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "***TOKEN***"),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]{12,}"), r"\1***TOKEN***"),
    (re.compile(r"(?i)(Basic\s+)[A-Za-z0-9+/=]{12,}"), r"\1***TOKEN***"),
    (
        re.compile(
            r'(?i)("?(?:access_token|refresh_token|id_token|client_secret|'
            r'runtime_proxy_token|oauth_token|token)"?\s*[:=]\s*"?)([A-Za-z0-9._\-+/=]{8,})("?)'
        ),
        r"\1***TOKEN***\3",
    ),
)

_RISK_CONTROL_PATTERNS = (
    re.compile(r"\b403\b"),
    re.compile(r"DENYLISTED", re.IGNORECASE),
    re.compile(r"PERMISSION_DENIED", re.IGNORECASE),
    re.compile(r"ACCOUNT_SUSPENDED", re.IGNORECASE),
    re.compile(r"CAPTCHA", re.IGNORECASE),
    re.compile(r"\bFORBIDDEN\b", re.IGNORECASE),
    re.compile(r"\bBANNED\b", re.IGNORECASE),
    re.compile(r"\bSUSPENDED\b", re.IGNORECASE),
    re.compile(r"ABUSE", re.IGNORECASE),
)

_RATE_LIMIT_PATTERNS = (
    re.compile(r"\b429\b"),
    re.compile(r"TOO MANY REQUESTS", re.IGNORECASE),
    re.compile(r"RATE[\s_-]*LIMIT", re.IGNORECASE),
)

_CAPACITY_PATTERNS = (
    re.compile(r"\b50[234]\b"),
    re.compile(r"UNAVAILABLE", re.IGNORECASE),
    re.compile(r"CAPACITY", re.IGNORECASE),
    re.compile(r"PRECONDITION FAILED", re.IGNORECASE),
    re.compile(r"TOO MANY", re.IGNORECASE),
    re.compile(r"TIMED OUT", re.IGNORECASE),
    re.compile(r"RESOURCE_EXHAUSTED", re.IGNORECASE),
)

_AUTH_ERROR_PATTERNS = (
    re.compile(r"\b401\b"),
    re.compile(r"UNAUTHENTICATED", re.IGNORECASE),
    re.compile(r"INVALID_GRANT", re.IGNORECASE),
    re.compile(r"TOKEN.*EXPIRED", re.IGNORECASE),
)

_ENTITLEMENT_PATTERNS = (
    re.compile(r"\b400\b"),
    re.compile(r"REJECTED ACCELERATOR", re.IGNORECASE),
    re.compile(r"ENTITLEMENT", re.IGNORECASE),
)

_NETWORK_ERROR_PATTERNS = (
    re.compile(r"SSLError", re.IGNORECASE),
    re.compile(r"UNEXPECTED_EOF", re.IGNORECASE),
    re.compile(r"ProxyError", re.IGNORECASE),
    re.compile(r"ConnectionError", re.IGNORECASE),
    re.compile(r"ConnectionResetError", re.IGNORECASE),
    re.compile(r"RemoteDisconnected", re.IGNORECASE),
    re.compile(r"MaxRetryError", re.IGNORECASE),
    re.compile(r"Failed to establish a new connection", re.IGNORECASE),
)

_GPU_FAMILY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("H100", re.compile(r"\bH100\b", re.IGNORECASE)),
    ("A100", re.compile(r"\bA100\b", re.IGNORECASE)),
    ("L4", re.compile(r"\bL4\b", re.IGNORECASE)),
    ("G4", re.compile(r"\bG4\b", re.IGNORECASE)),
    ("T4", re.compile(r"\bT4\b", re.IGNORECASE)),
    ("V100", re.compile(r"\bV100\b", re.IGNORECASE)),
    ("P100", re.compile(r"\bP100\b", re.IGNORECASE)),
)


def _configure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if stream is None:
            continue
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _redirect_quiet_stdio(log_file: Path) -> Any | None:
    """Redirect stdout/stderr to ``log_file`` (required for windowless ``pythonw.exe``)."""
    if is_c_drive_path(log_file):
        raise RuntimeError(f"Zero-C-drive policy violation: log_file={log_file}")
    log_file.parent.mkdir(parents=True, exist_ok=True)
    fh = open(log_file, "a", encoding="utf-8", errors="replace")
    sys.stdout = fh
    sys.stderr = fh
    return fh


def redact_secrets(text: str) -> str:
    """Mask any OAuth tokens, refresh tokens, PATs, or secrets as ``***TOKEN***``."""
    if not text:
        return text
    out = text
    for pattern, repl in _SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_obj(obj: Any) -> Any:
    """Recursively redact secrets across dicts, lists, and strings."""
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, dict):
        result = {}
        for k, v in obj.items():
            low = str(k).lower()
            if any(s in low for s in ("token", "secret", "password", "authorization")) and isinstance(v, str) and v:
                result[k] = "***TOKEN***"
            else:
                result[k] = redact_obj(v)
        return result
    return obj


def check_tcp_port(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def runtime_paths(root_dir: Path | None = None) -> dict[str, Path]:
    """Compute canonical isolated paths under ``<root>/_runtime``."""
    root = (root_dir or PROJECT_ROOT).resolve()
    rt = root / "_runtime"
    if is_c_drive_path(rt):
        raise RuntimeError(
            f"Zero-C-drive policy violation: runtime directory cannot be on C: ({rt})"
        )
    home = rt / "home"
    colab_cfg_dir = home / ".config" / "colab-cli"
    monitor_cfg_dir = home / ".config" / "colab-monitor"
    venv = rt / "venv"
    scripts_dir = venv / ("Scripts" if os.name == "nt" else "bin")
    exe_suffix = ".exe" if os.name == "nt" else ""
    return {
        "root": root,
        "src": root / "src",
        "runtime": rt,
        "venv": venv,
        "venv_python": scripts_dir / f"python{exe_suffix}",
        "venv_pythonw": scripts_dir / ("pythonw.exe" if os.name == "nt" else "python"),
        "colab_exe": scripts_dir / f"colab{exe_suffix}",
        "monitor_exe": scripts_dir / f"colab-monitor{exe_suffix}",
        "auth": rt / "auth",
        "logs": rt / "logs",
        "tmp": rt / "tmp",
        "jobs_dir": rt / "jobs",
        "queue_dir": rt / "queue",
        "home": home,
        "colab_runs": home / "colab-runs",
        "colab_sessions": colab_cfg_dir / "sessions.json",
        "colab_history": colab_cfg_dir / "history",
        "monitor_usage_log": monitor_cfg_dir / "usage.jsonl",
        "watch_status": rt / "logs" / "watch_status.json",
        "guard_config": rt / "logs" / "guard_config.json",
        "monitor_daemon": rt / "logs" / "monitor_daemon.json",
        "monitor_daemon_log": rt / "logs" / "monitor_daemon.txt",
    }


def ensure_runtime_dirs(root_dir: Path | None = None) -> dict[str, Path]:
    paths = runtime_paths(root_dir)
    rt = paths["runtime"]
    for rel in set(ISOLATED_DIR_MAP.values()):
        (rt / rel).mkdir(parents=True, exist_ok=True)
    for key in ("logs", "colab_runs", "jobs_dir", "queue_dir"):
        paths[key].mkdir(parents=True, exist_ok=True)
    paths["colab_sessions"].parent.mkdir(parents=True, exist_ok=True)
    paths["colab_history"].mkdir(parents=True, exist_ok=True)
    paths["monitor_usage_log"].parent.mkdir(parents=True, exist_ok=True)
    return paths


def build_isolated_env(
    root_dir: Path | None = None,
    base_env: dict[str, str] | None = None,
    *,
    auto_proxy: bool = True,
) -> dict[str, str]:
    """Construct an environment guaranteed to keep caches, home, and auth off C:\\."""
    paths = ensure_runtime_dirs(root_dir)
    rt = paths["runtime"]
    env = dict(os.environ if base_env is None else base_env)

    for var_name, rel_dir in ISOLATED_DIR_MAP.items():
        target = (rt / rel_dir).resolve()
        if is_c_drive_path(target):
            raise RuntimeError(f"Zero-C-drive policy violation for {var_name}={target}")
        env[var_name] = str(target)

    # Keep HOMEDRIVE/HOMEPATH aligned with USERPROFILE on Windows.
    home_path = paths["home"].resolve()
    if home_path.drive:
        env["HOMEDRIVE"] = home_path.drive
        env["HOMEPATH"] = str(home_path)[len(home_path.drive) :]

    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["COLAB_PILOT_ROOT"] = str(paths["root"])
    env["COLAB_PILOT_RUNTIME_DIR"] = str(rt)
    env["PYTHON_KEYRING_BACKEND"] = "colab_pilot_keyring.IsolatedFileKeyring"

    src_str = str(paths["src"].resolve())
    existing_pypath = env.get("PYTHONPATH", "")
    pypath_parts = [p for p in existing_pypath.split(os.pathsep) if p]
    if src_str not in pypath_parts:
        pypath_parts.insert(0, src_str)
    env["PYTHONPATH"] = os.pathsep.join(pypath_parts)

    # Prepend isolated venv Scripts to PATH so subprocesses find colab / colab-monitor.
    scripts_dir = str(paths["venv_python"].parent)
    existing_path = env.get("PATH", "")
    if scripts_dir.lower() not in existing_path.lower():
        env["PATH"] = f"{scripts_dir}{os.pathsep}{existing_path}" if existing_path else scripts_dir

    # Always bypass proxy for localhost / loopback (critical for colab-monitor HTTP checks).
    no_proxy_items = [x.strip() for x in env.get("NO_PROXY", "").split(",") if x.strip()]
    for loop in ("127.0.0.1", "localhost", "::1"):
        if loop not in no_proxy_items:
            no_proxy_items.append(loop)
    env["NO_PROXY"] = ",".join(no_proxy_items)
    env["no_proxy"] = env["NO_PROXY"]

    if auto_proxy and not env.get("COLAB_PILOT_NO_AUTO_PROXY"):
        if not env.get("HTTP_PROXY") and not env.get("HTTPS_PROXY"):
            if check_tcp_port(DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT):
                proxy_url = f"http://{DEFAULT_PROXY_HOST}:{DEFAULT_PROXY_PORT}"
                env["HTTP_PROXY"] = proxy_url
                env["HTTPS_PROXY"] = proxy_url

    return env


def write_json_atomic(
    path: Path,
    data: Any,
    *,
    max_retries: int = DEFAULT_REPLACE_MAX_RETRIES,
    sleep_fn: Callable[[float], None] | None = None,
) -> None:
    if is_c_drive_path(path):
        raise RuntimeError(f"Refusing to write JSON file on C: drive: {path}")
    safe_data = redact_obj(data)
    write_json_atomic_raw(
        path,
        safe_data,
        max_retries=max_retries,
        sleep_fn=sleep_fn,
    )


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Anti-ban math, error classification, and physical GPU parsing
# ---------------------------------------------------------------------------


def clamp_watch_interval(interval_sec: int) -> tuple[int, bool]:
    """Enforce >= 120s minimum polling floor to prevent Google Colab anti-abuse flags."""
    if interval_sec < MIN_WATCH_INTERVAL_SEC:
        return MIN_WATCH_INTERVAL_SEC, True
    return int(interval_sec), False


def resolve_watch_interval_window(
    min_interval_sec: int | None = None,
    max_interval_sec: int | None = None,
    interval_sec: int | None = None,
) -> tuple[int, int, bool]:
    """Resolve a true per-round random waiting window ``(min_sec, max_sec, clamped)``.

    Rules:
      - Default (no args or legacy default): ``[120, 180]`` (2~3 minutes, drawn fresh each round).
      - Explicit ``min_interval_sec`` / ``max_interval_sec``: enforces ``min >= 120`` and
        ``max >= min + 10`` so the interval is NEVER a fixed constant.
      - Legacy ``interval_sec=X``: maps to ``[max(120, X - 30), max(150, X + 30)]`` so even legacy
        callers always draw from a genuine random window.
    """
    if min_interval_sec is None and max_interval_sec is None:
        if interval_sec is None or int(interval_sec) == DEFAULT_WATCH_INTERVAL_SEC:
            return DEFAULT_WATCH_MIN_INTERVAL_SEC, DEFAULT_WATCH_MAX_INTERVAL_SEC, False
        x = int(interval_sec)
        clamped = x < MIN_WATCH_INTERVAL_SEC
        eff_min = max(MIN_WATCH_INTERVAL_SEC, x - 30)
        eff_max = max(150, x + 30)
        if eff_max < eff_min + MIN_RANDOM_WINDOW_SPAN_SEC:
            eff_max = eff_min + MIN_RANDOM_WINDOW_SPAN_SEC
        return eff_min, eff_max, clamped

    req_min = DEFAULT_WATCH_MIN_INTERVAL_SEC if min_interval_sec is None else int(min_interval_sec)
    clamped = req_min < MIN_WATCH_INTERVAL_SEC
    eff_min = max(MIN_WATCH_INTERVAL_SEC, req_min)

    if max_interval_sec is None:
        eff_max = (
            DEFAULT_WATCH_MAX_INTERVAL_SEC
            if eff_min <= DEFAULT_WATCH_MIN_INTERVAL_SEC
            else max(DEFAULT_WATCH_MAX_INTERVAL_SEC, eff_min + 60)
        )
    else:
        req_max = int(max_interval_sec)
        if req_max < eff_min + MIN_RANDOM_WINDOW_SPAN_SEC:
            eff_max = eff_min + MIN_RANDOM_WINDOW_SPAN_SEC
            clamped = True
        else:
            eff_max = req_max

    return eff_min, eff_max, clamped


def compute_random_wait_seconds(
    min_interval_sec: int,
    max_interval_sec: int,
    consecutive_capacity_errors: int = 0,
    *,
    rate_limited: bool = False,
    uniform_fn: Callable[[float, float], float] = random.uniform,
) -> tuple[int, int, float]:
    """Return ``(window_min, window_max, random_wait_sec)`` using fresh per-round random sampling.

    - Routine 503 capacity misses, timeouts, and transient network drops (whether 1st, 10th, or 20th
      consecutive miss): ALWAYS sample freshly and uniformly inside ``[min_interval_sec, max_interval_sec]``
      (default ``120~180s``, i.e. 2~3 minutes). ``consecutive_capacity_errors`` is kept solely for
      fallback switching and UI statistics, never to inflate routine 503 waits to 5+ minutes.
    - Genuine HTTP ``429 Too Many Requests`` (``rate_limited=True``): applies the dedicated rate-limit
      backoff window ``RATE_LIMIT_BACKOFF_WINDOW`` (default ``240~300s``).
    """
    _ = consecutive_capacity_errors
    base_min, base_max, _ = resolve_watch_interval_window(
        min_interval_sec=min_interval_sec, max_interval_sec=max_interval_sec
    )
    if rate_limited:
        rl_lo, rl_hi = RATE_LIMIT_BACKOFF_WINDOW
        win_lo = max(base_min, rl_lo)
        win_hi = max(base_max, rl_hi, win_lo + MIN_RANDOM_WINDOW_SPAN_SEC)
    else:
        win_lo, win_hi = base_min, base_max

    raw_wait = float(uniform_fn(float(win_lo), float(win_hi)))
    clamped_wait = max(float(win_lo), min(float(win_hi), raw_wait))
    return win_lo, win_hi, round(clamped_wait, 1)


def compute_backoff_seconds(
    base_interval_sec: int,
    consecutive_capacity_errors: int = 0,
    *,
    rate_limited: bool = False,
    uniform_fn: Callable[[float, float], float] = random.uniform,
) -> tuple[int, int, float]:
    """Legacy-compatible wrapper around ``compute_random_wait_seconds``."""
    lo, hi, _ = resolve_watch_interval_window(interval_sec=base_interval_sec)
    return compute_random_wait_seconds(
        lo,
        hi,
        consecutive_capacity_errors,
        rate_limited=rate_limited,
        uniform_fn=uniform_fn,
    )


_SESSION_LINE_RE = re.compile(
    r"^\[(?P<name>[^\]]+)\]\s+(?P<endpoint>\S+)\s*\|\s*Hardware:\s*(?P<hardware>[^|]+?)"
    r"(?:\s*\|\s*Shape:\s*(?P<shape>[^|]+?))?"
    r"(?:\s*\|\s*Variant:\s*(?P<variant>[^|]+?))?\s*$"
)


def parse_colab_sessions_output(stdout_text: str) -> list[dict[str, Any]]:
    """Parse stdout from ``colab sessions`` into structured assignment records."""
    items: list[dict[str, Any]] = []
    for raw_line in (stdout_text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = _SESSION_LINE_RE.match(line)
        if not m:
            continue
        name = m.group("name").strip()
        hw = m.group("hardware").strip().upper()
        shape = (m.group("shape") or "Standard").strip()
        variant = (m.group("variant") or "GPU").strip()
        items.append(
            {
                "name": None if name == "?" else name,
                "endpoint": m.group("endpoint").strip(),
                "accelerator": "NONE" if hw == "CPU" else hw,
                "machine_shape": "HIGH_RAM" if "high" in shape.lower() else "STANDARD",
                "variant": variant,
            }
        )
    return items


def classify_assign_error(stderr_text: str, stdout_text: str = "") -> str:
    """Classify ``colab new`` failure into risk_control / auth / rate_limit / network / capacity / entitlement / unknown."""
    combined = f"{stderr_text}\n{stdout_text}"
    for pat in _RISK_CONTROL_PATTERNS:
        if pat.search(combined):
            return "risk_control"
    for pat in _AUTH_ERROR_PATTERNS:
        if pat.search(combined):
            return "auth"
    for pat in _RATE_LIMIT_PATTERNS:
        if pat.search(combined):
            return "rate_limit"
    for pat in _NETWORK_ERROR_PATTERNS:
        if pat.search(combined):
            return "network"
    for pat in _CAPACITY_PATTERNS:
        if pat.search(combined):
            return "capacity"
    for pat in _ENTITLEMENT_PATTERNS:
        if pat.search(combined):
            return "entitlement"
    return "unknown"


def parse_nvidia_smi_output(output_text: str) -> dict[str, Any]:
    """Parse ``nvidia-smi --query-gpu=name,memory.total --format=csv,noheader`` output."""
    lines = [line.strip() for line in output_text.splitlines() if line.strip()]
    gpu_line = ""
    for line in lines:
        if "," in line and ("mib" in line.lower() or "nvidia" in line.lower() or "tesla" in line.lower()):
            gpu_line = line
            break
    if not gpu_line and lines:
        gpu_line = lines[-1]

    gpu_name = gpu_line
    memory_mib: int | None = None
    if "," in gpu_line:
        parts = [p.strip() for p in gpu_line.split(",", 1)]
        gpu_name = parts[0]
        mem_match = re.search(r"(\d+)", parts[1])
        if mem_match:
            memory_mib = int(mem_match.group(1))

    detected_family = "UNKNOWN"
    for family, pat in _GPU_FAMILY_PATTERNS:
        if pat.search(gpu_name):
            detected_family = family
            break

    return {
        "raw": gpu_line,
        "gpu_name": gpu_name,
        "memory_mib": memory_mib,
        "detected_family": detected_family,
    }


def gpu_matches_expected(detected_family: str, expected_gpu: str) -> bool:
    return detected_family.strip().upper() == expected_gpu.strip().upper()


# ---------------------------------------------------------------------------
# Subprocess runner abstraction (for clean mocking in tests)
# ---------------------------------------------------------------------------


@dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def _terminate_subprocess_tree(pid: int) -> None:
    """Force-terminate a timed-out local subprocess tree cleanly (zero orphan children)."""
    if pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                timeout=10.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )
        except Exception:
            pass
    else:
        try:
            os.kill(pid, 15)
        except OSError:
            pass


def default_subprocess_runner(
    cmd: Sequence[str],
    *,
    env: dict[str, str],
    input_text: str | None = None,
    timeout: float | None = None,
) -> CmdResult:
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
    proc = subprocess.Popen(
        list(cmd),
        stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        creationflags=creationflags,
    )
    try:
        stdout, stderr = proc.communicate(input=input_text, timeout=timeout)
        return CmdResult(
            returncode=proc.returncode,
            stdout=stdout or "",
            stderr=stderr or "",
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        _terminate_subprocess_tree(proc.pid)
        try:
            proc.kill()
        except Exception:
            pass
        try:
            tail_out, tail_err = proc.communicate(timeout=5.0)
        except Exception:
            tail_out, tail_err = "", ""
        raw_out = exc.output.decode("utf-8", errors="replace") if isinstance(exc.output, bytes) else (exc.output or "")
        raw_err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        out_str = tail_out or raw_out
        err_parts = [
            tail_err or raw_err,
            f"[colab-pilot] Subprocess timed out after {timeout}s and was terminated cleanly.",
        ]
        err_str = "\n".join(p.strip() for p in err_parts if p and p.strip())
        return CmdResult(returncode=124, stdout=out_str, stderr=err_str, timed_out=True)


# ---------------------------------------------------------------------------
# WatchRunner: safe anti-ban capacity watcher + GPU verifier + auto-stop guard
# ---------------------------------------------------------------------------

NVIDIA_SMI_PROBE_CODE = (
    "import subprocess, sys\n"
    "r = subprocess.run(\n"
    "    ['nvidia-smi', '--query-gpu=name,memory.total', '--format=csv,noheader'],\n"
    "    capture_output=True, text=True\n"
    ")\n"
    "if r.stdout:\n"
    "    print(r.stdout.strip())\n"
    "if r.returncode != 0:\n"
    "    if r.stderr:\n"
    "        print(r.stderr.strip(), file=sys.stderr)\n"
    "    sys.exit(r.returncode)\n"
)


def trigger_windows_topmost_alert(
    title: str,
    message: str,
    *,
    env: dict[str, str] | None = None,
    python_exe: str | None = None,
) -> bool:
    """Spawn a detached, non-blocking Windows topmost MessageBox alert (zero C: writes)."""
    if os.name != "nt":
        return False
    safe_title = redact_secrets(str(title))
    safe_message = redact_secrets(str(message))
    exe = python_exe or sys.executable
    # 0x00040040 = MB_TOPMOST (0x00040000) | MB_ICONINFORMATION (0x00000040)
    code = (
        "import ctypes, sys\n"
        "title = sys.argv[1]\n"
        "msg = sys.argv[2]\n"
        "ctypes.windll.user32.MessageBoxW(0, msg, title, 0x00040040)\n"
    )
    creationflags = (
        getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
        | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    )
    child_env = dict(env) if env is not None else dict(os.environ)
    child_env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        subprocess.Popen(
            [exe, "-c", code, safe_title, safe_message],
            env=child_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
            close_fds=True,
        )
        return True
    except Exception:
        return False


class WatchRunner:
    def __init__(
        self,
        *,
        gpu: str,
        fallback: str | None = None,
        fallback_after: int = 3,
        high_mem: bool = False,
        session_name: str | None = None,
        min_interval_sec: int | None = None,
        max_interval_sec: int | None = None,
        interval_sec: int | None = None,
        max_attempts: int = 30,
        exec_script: str | None = None,
        exec_timeout: float = 86400.0,
        downloads: Sequence[str] = (),
        auto_stop: bool = False,
        dry_run: bool = False,
        desktop_notify: bool = True,
        watch_status_path: Path | None = None,
        root_dir: Path | None = None,
        env: dict[str, str] | None = None,
        runner_fn: Callable[..., CmdResult] = default_subprocess_runner,
        sleep_fn: Callable[[float], None] = time.sleep,
        uniform_fn: Callable[[float, float], float] = random.uniform,
        jitter_fn: Callable[[int, int], int] | None = None,
        list_assignments_fn: Callable[[], list[dict[str, Any]]] | None = None,
        log_fn: Callable[[str], None] = print,
        desktop_notify_fn: Callable[[str, str], Any] | None = None,
    ) -> None:
        self.gpu = gpu.upper()
        self.fallback = fallback.upper() if fallback else None
        self.fallback_after = max(1, int(fallback_after))
        self.high_mem = bool(high_mem)
        self.effective_high_mem = bool(self.high_mem and supports_high_mem(self.gpu))
        self.high_mem_clamped = bool(self.high_mem and not supports_high_mem(self.gpu)) or (
            str((env or os.environ).get("COLAB_PILOT_HIGH_MEM_CLAMPED", "")).strip() == "1"
        )
        self.session_name = session_name or f"pilot-{self.gpu.lower()}-{uuid.uuid4().hex[:6]}"
        self.requested_min_interval_sec = min_interval_sec
        self.requested_max_interval_sec = max_interval_sec
        self.requested_interval_sec = interval_sec
        self.min_interval_sec, self.max_interval_sec, clamped_here = resolve_watch_interval_window(
            min_interval_sec=min_interval_sec,
            max_interval_sec=max_interval_sec,
            interval_sec=interval_sec,
        )
        self.interval_sec = int(round((self.min_interval_sec + self.max_interval_sec) / 2))
        self.interval_clamped = clamped_here or (
            str((env or os.environ).get("COLAB_PILOT_INTERVAL_CLAMPED", "")).strip() == "1"
        )
        self.max_attempts = max(1, int(max_attempts))
        self.exec_script = exec_script
        self.exec_timeout = float(exec_timeout)
        self.downloads = list(downloads)
        self.auto_stop = bool(auto_stop)
        self.dry_run = bool(dry_run)
        self.desktop_notify = bool(desktop_notify)

        self.paths = ensure_runtime_dirs(root_dir)
        self.env = env if env is not None else build_isolated_env(root_dir)
        self.runner_fn = runner_fn
        self.sleep_fn = sleep_fn
        self.uniform_fn = uniform_fn
        self.jitter_fn = jitter_fn
        self.list_assignments_fn = list_assignments_fn
        self.log_fn = log_fn
        self.desktop_notify_fn = desktop_notify_fn
        self._reconciled_endpoint: str | None = None

        override_status = watch_status_path
        if override_status is None:
            env_status = (self.env.get("COLAB_PILOT_WATCH_STATUS") or os.environ.get("COLAB_PILOT_WATCH_STATUS") or "").strip()
            if env_status:
                override_status = Path(env_status).resolve()
        if override_status is not None:
            if is_c_drive_path(override_status):
                raise RuntimeError(f"Zero-C-drive policy violation for watch_status_path={override_status}")
            self.status_file = override_status
        else:
            self.status_file = self.paths["watch_status"]

        self.status: dict[str, Any] = {
            "version": PILOT_VERSION,
            "pid": os.getpid(),
            "session": self.session_name,
            "requested_gpu": self.gpu,
            "current_target_gpu": self.gpu,
            "fallback_gpu": self.fallback,
            "fallback_after": self.fallback_after,
            "high_mem": self.effective_high_mem,
            "effective_high_mem": self.effective_high_mem,
            "high_mem_clamped": self.high_mem_clamped,
            "min_interval_sec": self.min_interval_sec,
            "max_interval_sec": self.max_interval_sec,
            "interval_sec": self.interval_sec,
            "interval_clamped": self.interval_clamped,
            "max_attempts": self.max_attempts,
            "auto_stop": self.auto_stop,
            "desktop_notify": self.desktop_notify,
            "dry_run": self.dry_run,
            "exec_script": self.exec_script,
            "state": "initializing",
            "attempt": 0,
            "consecutive_capacity_errors": 0,
            "assigned_gpu": None,
            "nvidia_smi": None,
            "last_error_kind": None,
            "last_message": None,
            "next_wait_sec": None,
            "next_wait_window": [self.min_interval_sec, self.max_interval_sec],
            "next_attempt_at": None,
            "acquired_event_id": None,
            "acquired_at": None,
            "started_at": now_iso(),
            "updated_at": now_iso(),
            "events": [],
        }

    def _notify_desktop_acquired(self, assigned_gpu: str, smi_info: dict[str, Any]) -> bool:
        if not self.desktop_notify:
            return False
        raw_gpu = smi_info.get("gpu_name") or smi_info.get("raw") or assigned_gpu
        mem_mib = smi_info.get("memory_mib")
        mem_txt = f"{mem_mib} MiB（约 {mem_mib / 1024:.1f} GB）" if isinstance(mem_mib, int) and mem_mib > 0 else "以云端为准"
        title = f"✅ Colab 抢卡成功提醒（{assigned_gpu}）"
        body = (
            f"已成功抢到真 {assigned_gpu} 显卡并通过物理核验！\n\n"
            f"物理型号：{raw_gpu}\n"
            f"显存容量：{mem_txt}\n"
            f"会话名称：{self.session_name}\n\n"
            "请返回 Colab 算力监控面板（http://127.0.0.1:8765/）或终端开始执行任务。"
        )
        if self.desktop_notify_fn is not None:
            try:
                self.desktop_notify_fn(title, body)
                return True
            except Exception:
                return False
        if os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("COLAB_PILOT_NO_DESKTOP_NOTIFY"):
            return False
        py_exe = str(self.paths["venv_python"]) if self.paths["venv_python"].exists() else sys.executable
        return trigger_windows_topmost_alert(title, body, env=self.env, python_exe=py_exe)

    def _emit(self, message: str) -> None:
        safe = redact_secrets(message)
        self.log_fn(safe)
        if self.log_fn is print and sys.stdout is not None:
            try:
                sys.stdout.flush()
            except Exception:
                pass

    def _update_status(self, state: str, message: str, **extra: Any) -> None:
        safe_msg = redact_secrets(message)
        self.status["state"] = state
        self.status["last_message"] = safe_msg
        self.status["updated_at"] = now_iso()
        for k, v in extra.items():
            self.status[k] = redact_obj(v)
        self.status["events"].append(
            {
                "at": self.status["updated_at"],
                "state": state,
                "attempt": self.status["attempt"],
                "message": safe_msg,
            }
        )
        # Keep status history compact.
        if len(self.status["events"]) > 100:
            self.status["events"] = self.status["events"][-100:]
        try:
            write_json_atomic(self.status_file, self.status)
        except OSError as exc:
            safe_err = redact_secrets(f"{type(exc).__name__}: {exc}")
            self._emit(
                f"[colab-pilot] 警告：状态文件 {self.status_file.name} 暂时被外部进程占用，"
                f"本轮跳过落盘并继续蹲卡（非致命）：{safe_err}"
            )

    def _colab_cmd(self, *args: str) -> list[str]:
        return [str(self.paths["colab_exe"]), *args]

    def _safe_run(
        self,
        cmd: Sequence[str],
        *,
        env: dict[str, str] | None = None,
        input_text: str | None = None,
        timeout: float | None = None,
    ) -> CmdResult:
        """Invoke ``self.runner_fn`` while guaranteeing ``TimeoutExpired`` never crashes WatchRunner."""
        try:
            return self.runner_fn(
                list(cmd),
                env=self.env if env is None else env,
                input_text=input_text,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            out_raw = exc.output.decode("utf-8", errors="replace") if isinstance(exc.output, bytes) else (exc.output or "")
            err_raw = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            msg = err_raw.strip() or f"Command timed out after {timeout}s"
            return CmdResult(returncode=124, stdout=out_raw, stderr=msg, timed_out=True)

    def _read_local_tracked_endpoints(self) -> set[str]:
        sess_file = self.paths["colab_sessions"]
        data = read_json_safe(sess_file, default=None)
        if isinstance(data, dict):
            return {
                str(v.get("endpoint")).strip()
                for v in data.values()
                if isinstance(v, dict) and v.get("endpoint")
            }
        return set()

    def _list_server_assignments_direct(self) -> list[dict[str, Any]] | None:
        """Query Google Colab active assignments directly with proxy credentials for adoption."""
        saved = {k: os.environ.get(k) for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "COLAB_PILOT_AUTH_DIR")}
        try:
            for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "COLAB_PILOT_AUTH_DIR"):
                if k in self.env:
                    os.environ[k] = self.env[k]
            creds, _, _ = ensure_fresh_credentials(self.paths["auth"], min_ttl_seconds=120)
            if creds is None:
                return None
            from colab_cli.client import Client, Prod
            from google.auth.transport import requests as google_requests

            session = google_requests.AuthorizedSession(creds)
            client = Client(Prod(), session)
            raw_items = client.list_assignments()
            local_by_ep: dict[str, str] = {}
            sess_file = self.paths["colab_sessions"]
            raw_local = read_json_safe(sess_file, default=None)
            if isinstance(raw_local, dict):
                for s_name, s_val in raw_local.items():
                    if isinstance(s_val, dict) and s_val.get("endpoint"):
                        local_by_ep[str(s_val["endpoint"])] = str(s_name)
            results: list[dict[str, Any]] = []
            for a in raw_items:
                acc = getattr(a.accelerator, "value", str(a.accelerator)).upper()
                var = getattr(a.variant, "name", str(a.variant))
                shp = getattr(a.machine_shape, "name", str(a.machine_shape))
                results.append(
                    {
                        "name": local_by_ep.get(a.endpoint),
                        "endpoint": a.endpoint,
                        "accelerator": acc,
                        "variant": var,
                        "machine_shape": shp,
                        "runtime_proxy_info": a.runtime_proxy_info,
                    }
                )
            return results
        except Exception:
            return None
        finally:
            for k, prev in saved.items():
                if prev is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = prev

    def _list_live_assignments(self) -> list[dict[str, Any]]:
        if self.list_assignments_fn is not None:
            try:
                return list(self.list_assignments_fn() or [])
            except Exception:
                return []
        if self.runner_fn is default_subprocess_runner:
            direct = self._list_server_assignments_direct()
            if direct is not None:
                return direct
        res = self._safe_run(self._colab_cmd("sessions"), env=self.env, timeout=30.0)
        if res.returncode != 0:
            return []
        return parse_colab_sessions_output(res.stdout)

    def _adopt_reconciled_assignment(self, item: dict[str, Any]) -> None:
        """Persist a server-side reconciled assignment into local ``sessions.json`` if proxy info exists."""
        self._reconciled_endpoint = str(item.get("endpoint") or "") or None
        proxy_info = item.get("runtime_proxy_info")
        if proxy_info is None:
            return
        try:
            from colab_cli.state import SessionState, StateStore

            store = StateStore(str(self.paths["colab_sessions"]))
            s_state = SessionState(
                name=self.session_name,
                token=proxy_info.token,
                url=proxy_info.url,
                endpoint=str(item["endpoint"]),
                token_expires_at=proxy_info.expires_at() if hasattr(proxy_info, "expires_at") else None,
                variant=str(item.get("variant") or "GPU"),
                accelerator=str(item.get("accelerator") or self.gpu),
                machine_shape=str(item.get("machine_shape") or "STANDARD"),
            )
            store.add(s_state)
        except Exception:
            pass

    def _reconcile_after_timeout(
        self, target_gpu: str, pre_endpoints: set[str]
    ) -> dict[str, Any] | None:
        """Check server assignments after a timed-out ``colab new`` to prevent missed/orphan GPUs."""
        self._update_status(
            "reconciling",
            f"单次申请 {target_gpu} 响应超时，正在核验 Google 服务端是否已分配新实例...",
            last_error_kind="timeout",
        )
        live = self._list_live_assignments()
        # 1. Exact session name match (in case colab.exe persisted sessions.json right before timeout)
        for item in live:
            if item.get("name") == self.session_name:
                self._adopt_reconciled_assignment(item)
                return item
        # 2. Brand-new untracked endpoint not present before this attempt
        candidates = [
            item
            for item in live
            if item.get("endpoint")
            and str(item["endpoint"]) not in pre_endpoints
            and not item.get("name")
        ]
        if not candidates:
            return None
        # Prefer one matching target_gpu if multiple appeared
        for item in candidates:
            if str(item.get("accelerator") or "").upper() == target_gpu.upper():
                self._adopt_reconciled_assignment(item)
                return item
        chosen = candidates[0]
        self._adopt_reconciled_assignment(chosen)
        return chosen

    def _stop_session(self, reason: str, target_override: str | None = None) -> CmdResult:
        stop_target = target_override or self.session_name
        self._emit(f"[colab-pilot] 正在立即释放实例 '{stop_target}'（原因：{reason}）...")
        res = self._safe_run(
            self._colab_cmd("stop", "-s", stop_target),
            env=self.env,
            timeout=60.0,
        )
        if res.returncode != 0 and self._reconciled_endpoint and stop_target != self._reconciled_endpoint:
            # Fallback to stopping by endpoint directly if session wasn't persisted locally
            res = self._safe_run(
                self._colab_cmd("stop", "-s", self._reconciled_endpoint),
                env=self.env,
                timeout=60.0,
            )
        if res.returncode == 0:
            self._emit(f"[colab-pilot] 实例 '{stop_target}' 已成功释放止损。")
        else:
            self._emit(
                f"[colab-pilot] 警告：释放实例返回退出码 {res.returncode}："
                f"{redact_secrets((res.stderr or res.stdout).strip())}"
            )
        return res

    def _verify_physical_gpu(self, expected_gpu: str) -> tuple[bool, dict[str, Any]]:
        self._update_status(
            "verifying_gpu",
            f"已申请到会话 {self.session_name}，正在通过 nvidia-smi 核验物理显卡型号（期望 {expected_gpu}）...",
        )
        res = self._safe_run(
            self._colab_cmd("exec", "-s", self.session_name, "--timeout", "45"),
            env=self.env,
            input_text=NVIDIA_SMI_PROBE_CODE,
            timeout=90.0,
        )
        if res.returncode != 0:
            detail = redact_secrets((res.stderr or res.stdout).strip())
            return False, {
                "raw": detail,
                "gpu_name": "PROBE_FAILED",
                "memory_mib": None,
                "detected_family": "UNKNOWN",
            }
        parsed = parse_nvidia_smi_output(res.stdout)
        matched = gpu_matches_expected(parsed["detected_family"], expected_gpu)
        return matched, parsed

    def _run_exec_and_collect(self) -> int:
        assert self.exec_script is not None
        script_path = Path(self.exec_script).resolve()
        if not script_path.exists():
            self._emit(f"[colab-pilot] 错误：脚本不存在：{script_path}")
            self._update_status("exec_failed", f"脚本不存在：{script_path}")
            return EXIT_ERROR

        exec_log_path = self.paths["logs"] / f"{self.session_name}_exec.log"
        self._update_status(
            "executing",
            f"开始在远端 {self.status['assigned_gpu']} 执行脚本 {script_path.name}...",
            exec_log=str(exec_log_path),
        )
        self._emit(
            f"[colab-pilot] 开始执行脚本 {script_path.name}（日志写入 {exec_log_path.name}，可在监控面板查看）..."
        )
        cmd = self._colab_cmd(
            "exec",
            "-s",
            self.session_name,
            "-f",
            str(script_path),
            "--timeout",
            str(self.exec_timeout),
        )
        res = self.runner_fn(cmd, env=self.env, timeout=None)
        combined = ""
        if res.stdout:
            combined += res.stdout
        if res.stderr:
            combined += ("\n" if combined and not combined.endswith("\n") else "") + res.stderr
        safe_log = redact_secrets(combined)
        write_text_atomic(exec_log_path, safe_log)
        if safe_log.strip():
            self._emit(safe_log.rstrip())

        for item in self.downloads:
            if ":" not in item:
                self._emit(f"[colab-pilot] 跳过格式错误的 --download 参数（需 REMOTE:LOCAL）：{item}")
                continue
            remote_path, local_path = item.split(":", 1)
            local_resolved = Path(local_path).resolve()
            if is_c_drive_path(local_resolved):
                self._emit(f"[colab-pilot] 零 C 盘红线拦截：拒绝下载产物到 C 盘路径 {local_resolved}")
                continue
            local_resolved.parent.mkdir(parents=True, exist_ok=True)
            self._emit(f"[colab-pilot] 正在取回远端产物 {remote_path} -> {local_resolved} ...")
            dl = self.runner_fn(
                self._colab_cmd("download", "-s", self.session_name, remote_path, str(local_resolved)),
                env=self.env,
                timeout=300.0,
            )
            if dl.returncode != 0:
                self._emit(
                    f"[colab-pilot] 警告：取回 {remote_path} 失败："
                    f"{redact_secrets((dl.stderr or dl.stdout).strip())}"
                )

        if res.returncode == 0:
            self._update_status("exec_succeeded", f"脚本 {script_path.name} 执行成功。")
        else:
            self._update_status(
                "exec_failed",
                f"脚本 {script_path.name} 返回非零退出码 {res.returncode}。",
                exec_returncode=res.returncode,
            )
        return res.returncode

    def run(self) -> int:
        try:
            return self._run_inner()
        except KeyboardInterrupt:
            self._emit("[colab-pilot] 收到中断信号，已安全停止蹲卡。")
            try:
                self._update_status(
                    "cancelled",
                    "已手动中断停止蹲卡（现有在线云端显卡不受影响）。",
                    next_wait_sec=None,
                    next_attempt_at=None,
                )
            except Exception:
                pass
            return EXIT_OK
        except Exception as exc:
            safe_err = redact_secrets(f"{type(exc).__name__}: {exc}")
            self._emit(f"[colab-pilot] 蹲卡进程遇到未预料异常并已安全退出：{safe_err}")
            try:
                self._update_status(
                    "error",
                    f"蹲卡进程遇到未预料异常已安全退出：{safe_err}",
                    last_error_kind="unexpected_error",
                    next_wait_sec=None,
                    next_attempt_at=None,
                )
            except Exception:
                pass
            return EXIT_ERROR

    def _run_inner(self) -> int:
        if self.interval_clamped:
            self._emit(
                f"[防封号保护] 你传入的轮询间隔低于安全红线或区间过窄，"
                f"已自动修正为每次 {self.min_interval_sec}~{self.max_interval_sec} 秒全随机等待！"
            )

        if self.high_mem_clamped and (self.dry_run or not self.high_mem):
            guard_msg = high_mem_guard_message(self.gpu)
            self._emit(guard_msg)
            self._update_status(
                "initializing",
                guard_msg,
                high_mem=False,
                effective_high_mem=False,
                high_mem_clamped=True,
            )

        if self.dry_run:
            rl_lo, rl_hi = RATE_LIMIT_BACKOFF_WINDOW
            self._update_status(
                "dry_run_ok",
                f"干跑自检通过：目标 {self.gpu}（备选 {self.fallback or '无'}），"
                f"每轮严格在 {self.min_interval_sec}～{self.max_interval_sec} 秒内重新随机抽取等待时间（常规 503 缺卡不拉长），"
                f"仅 HTTP 429 限流退避 {rl_lo}~{rl_hi}s，403 即刻熔断，COLAB_CLI_ASSIGN_RETRIES=0。",
            )
            self._emit(
                f"[colab-pilot] Dry-run 自检完成：目标 GPU={self.gpu}，备选={self.fallback or '无'}，"
                f"每轮严格随机等待区间={self.min_interval_sec}~{self.max_interval_sec}s（常规 503 不拉长），"
                f"仅 HTTP 429 限流退避={rl_lo}~{rl_hi}s，COLAB_CLI_ASSIGN_RETRIES=0。"
            )
            return EXIT_OK

        self._update_status(
            "watching",
            f"开始温和蹲卡：主目标 {self.gpu}，备选 {self.fallback or '无'}，"
            f"每次 {self.min_interval_sec}~{self.max_interval_sec}s 全随机间隔，最多 {self.max_attempts} 次。",
        )
        self._emit(
            f"[colab-pilot] 启动防封号温和蹲卡：主目标={self.gpu}，备选={self.fallback or '无'}，"
            f"会话名={self.session_name}，每次随机区间={self.min_interval_sec}~{self.max_interval_sec}s，"
            f"最大尝试={self.max_attempts}（已禁用 colab_cli 隐藏重试 COLAB_CLI_ASSIGN_RETRIES=0）。"
        )

        consecutive_capacity = 0
        primary_capacity_misses = 0

        for attempt in range(1, self.max_attempts + 1):
            round_rate_limited = False
            use_fallback = bool(self.fallback and primary_capacity_misses >= self.fallback_after)
            target_gpu = self.fallback if use_fallback and self.fallback else self.gpu

            self.status["attempt"] = attempt
            effective_high_mem = bool(self.high_mem and supports_high_mem(target_gpu))
            self.effective_high_mem = effective_high_mem
            if self.high_mem and not effective_high_mem:
                self.high_mem_clamped = True
                guard_msg = high_mem_guard_message(target_gpu)
                self._emit(guard_msg)
                self._update_status(
                    "requesting",
                    guard_msg,
                    current_target_gpu=target_gpu,
                    effective_high_mem=False,
                    high_mem_clamped=True,
                    next_wait_sec=None,
                    next_attempt_at=None,
                )
            self._update_status(
                "requesting",
                f"第 {attempt}/{self.max_attempts} 次尝试申请 {target_gpu}...",
                current_target_gpu=target_gpu,
                effective_high_mem=effective_high_mem,
                high_mem_clamped=self.high_mem_clamped,
                next_wait_sec=None,
                next_attempt_at=None,
            )
            self._emit(f"[colab-pilot] 第 {attempt}/{self.max_attempts} 次申请 {target_gpu}...")

            # Snapshot pre-existing endpoints so timeout reconciliation never adopts an existing orphan GPU.
            pre_endpoints = self._read_local_tracked_endpoints()
            if self.runner_fn is default_subprocess_runner and self.list_assignments_fn is None:
                direct_pre = self._list_server_assignments_direct()
                if direct_pre:
                    for item in direct_pre:
                        if item.get("endpoint"):
                            pre_endpoints.add(str(item["endpoint"]))

            cmd = self._colab_cmd("new", "-s", self.session_name, "--gpu", target_gpu)
            if effective_high_mem:
                cmd.append("--high-mem")

            # Disable hidden multi-retry bursts inside google-colab-cli (single clean attempt per round).
            assign_env = dict(self.env)
            assign_env["COLAB_CLI_ASSIGN_RETRIES"] = "0"
            assign_env["COLAB_CLI_REQUEST_TIMEOUT"] = COLAB_ASSIGN_REQUEST_TIMEOUT_SEC

            self._reconciled_endpoint = None
            res = self._safe_run(cmd, env=assign_env, timeout=COLAB_ASSIGN_SUBPROCESS_TIMEOUT_SEC)

            is_timeout = bool(
                res.timed_out
                or res.returncode == 124
                or (
                    res.returncode != 0
                    and re.search(r"timed out|readtimeout|read timed out", f"{res.stderr}\n{res.stdout}", re.IGNORECASE)
                )
            )
            is_network_drop = bool(
                not is_timeout
                and res.returncode != 0
                and classify_assign_error(res.stderr, res.stdout) == "network"
            )
            allocated = res.returncode == 0

            if not allocated and (is_timeout or is_network_drop):
                reconciled = self._reconcile_after_timeout(target_gpu, pre_endpoints)
                if reconciled is not None:
                    rec_ep = reconciled.get("endpoint") or self.session_name
                    rec_acc = reconciled.get("accelerator") or "UNKNOWN"
                    self._emit(
                        f"[超时对账成功] 单次请求虽{'超时' if is_timeout else '网络抖动断开'}，但服务端已分配新实例 {rec_ep}（{rec_acc}），"
                        "立即接管并进入 nvidia-smi 物理显卡核验！"
                    )
                    allocated = True
                else:
                    consecutive_capacity += 1
                    if target_gpu == self.gpu:
                        primary_capacity_misses += 1
                    if is_network_drop:
                        drop_msg = "[代理/网络抖动] 本机代理或 TLS 连接中途断开，核验服务端未产生新实例，平滑进入下一轮随机等待..."
                        self._emit(drop_msg)
                        self._update_status(
                            "timeout_retry",
                            drop_msg,
                            last_error_kind="network",
                            consecutive_capacity_errors=consecutive_capacity,
                        )
                    else:
                        timeout_msg = "[单次响应超时] Google 后端响应超时且核验未产生新实例，平滑进入下一轮随机等待..."
                        self._emit(timeout_msg)
                        self._update_status(
                            "timeout_retry",
                            timeout_msg,
                            last_error_kind="timeout",
                            consecutive_capacity_errors=consecutive_capacity,
                        )

            if allocated:
                matched, smi_info = self._verify_physical_gpu(target_gpu)
                if not matched:
                    detected = smi_info.get("detected_family", "UNKNOWN")
                    raw_gpu = smi_info.get("gpu_name", "UNKNOWN")
                    self._emit(
                        f"[防降级秒退] 要求 {target_gpu}，但远端物理卡实际为 '{raw_gpu}' ({detected})！"
                        " 立即退卡止损，防止白烧算力点。"
                    )
                    self._stop_session(f"gpu_downgrade_detected:{detected}!=expected:{target_gpu}")
                    consecutive_capacity += 1
                    if target_gpu == self.gpu:
                        primary_capacity_misses += 1
                    self._update_status(
                        "downgrade_rejected",
                        f"检测到降级卡 {raw_gpu}（要求 {target_gpu}），已自动秒退。",
                        nvidia_smi=smi_info,
                        consecutive_capacity_errors=consecutive_capacity,
                    )
                else:
                    assigned_gpu = smi_info.get("detected_family", target_gpu)
                    acquired_event_id = f"acq-{uuid.uuid4().hex[:10]}"
                    acquired_at = now_iso()
                    self._emit(
                        f"[colab-pilot] 成功拿到真卡！物理校验通过：{smi_info.get('raw') or target_gpu}"
                    )
                    self._update_status(
                        "gpu_acquired",
                        f"成功分配并核验物理显卡：{smi_info.get('raw') or target_gpu}",
                        assigned_gpu=assigned_gpu,
                        nvidia_smi=smi_info,
                        consecutive_capacity_errors=0,
                        next_wait_sec=None,
                        next_attempt_at=None,
                        acquired_event_id=acquired_event_id,
                        acquired_at=acquired_at,
                    )
                    self._notify_desktop_acquired(assigned_gpu, smi_info)
                    exit_code = EXIT_OK
                    try:
                        if self.exec_script:
                            exit_code = self._run_exec_and_collect()
                    finally:
                        if self.auto_stop:
                            self._update_status("stopping", "任务结束，触发 --auto-stop 自动退卡守卫...")
                            self._stop_session("auto_stop_after_completion")
                    final_state = "completed" if exit_code == 0 else "completed_with_error"
                    self._update_status(
                        final_state,
                        f"蹲卡流程结束（退出码 {exit_code}，auto_stop={self.auto_stop}）。",
                    )
                    return exit_code
            elif not (is_timeout or is_network_drop):
                kind = classify_assign_error(res.stderr, res.stdout)
                snippet = redact_secrets((res.stderr or res.stdout).strip())[:300]
                if kind == "risk_control":
                    self._emit(
                        f"[紧急风控熔断] 检测到权限拒绝/风控告警（{snippet}）！\n"
                        "为保护你的 Colab 主账号安全，已立即终止所有重试。请暂停一段时间并在主号端确认账号状态。"
                    )
                    self._update_status(
                        "risk_control_aborted",
                        f"触发风控熔断立即停机：{snippet}",
                        last_error_kind="risk_control",
                    )
                    return EXIT_RISK_ABORT

                if kind == "auth":
                    self._emit(
                        f"[鉴权失效] OAuth 登录态无效或已过期（{snippet}）。"
                        "请先运行 `colab-pilot.cmd login` 重新跨设备授权。"
                    )
                    self._update_status(
                        "auth_error",
                        f"登录态失效：{snippet}",
                        last_error_kind="auth",
                    )
                    return EXIT_ERROR

                if kind == "rate_limit":
                    round_rate_limited = True
                    consecutive_capacity += 1
                    rl_lo, rl_hi = RATE_LIMIT_BACKOFF_WINDOW
                    rl_msg = (
                        f"[频率限流 429] 收到 Google HTTP 429 频率限流响应（{snippet}），"
                        f"本轮将启用 {rl_lo}~{rl_hi} 秒限流退避保护账号安全..."
                    )
                    self._emit(f"[colab-pilot] {rl_msg}")
                    self._update_status(
                        "rate_limited",
                        rl_msg,
                        last_error_kind="rate_limit",
                        consecutive_capacity_errors=consecutive_capacity,
                    )
                elif kind == "entitlement":
                    self._emit(
                        f"[账号权限不足] 后端拒绝了 {target_gpu}（{snippet}）。"
                        "当前账号可能未开通该卡型权限。"
                    )
                    if self.fallback and target_gpu != self.fallback:
                        primary_capacity_misses = self.fallback_after
                        consecutive_capacity += 1
                        self._update_status(
                            "entitlement_fallback",
                            f"{target_gpu} 权限受限，下一轮将切换备选卡型 {self.fallback}。",
                            last_error_kind="entitlement",
                        )
                    else:
                        self._update_status(
                            "entitlement_aborted",
                            f"无该卡型权限：{snippet}",
                            last_error_kind="entitlement",
                        )
                        return EXIT_ERROR
                else:
                    consecutive_capacity += 1
                    if target_gpu == self.gpu:
                        primary_capacity_misses += 1
                    if kind == "capacity" and "503" in snippet:
                        friendly_cap = (
                            f"{target_gpu} 当前云端算力池暂满（Google 后端约 30s 返回 503，账号与授权正常，"
                            f"已连续缺卡 {consecutive_capacity} 次；可继续温和排队，或改选 L4/T4 备选卡）"
                        )
                    else:
                        friendly_cap = f"{target_gpu} 暂不可用（{kind}）：{snippet}"
                    self._emit(
                        f"[colab-pilot] {friendly_cap}"
                    )
                    self._update_status(
                        "capacity_unavailable",
                        friendly_cap,
                        last_error_kind=kind,
                        consecutive_capacity_errors=consecutive_capacity,
                    )

            if attempt >= self.max_attempts:
                break

            win_lo, win_hi, total_wait = compute_random_wait_seconds(
                self.min_interval_sec,
                self.max_interval_sec,
                consecutive_capacity,
                rate_limited=round_rate_limited,
                uniform_fn=self.uniform_fn,
            )
            next_at = (
                datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=total_wait)
            ).isoformat()
            if round_rate_limited:
                range_desc = f"HTTP 429 限流退避区间 · {win_lo}~{win_hi}s"
            elif win_lo == 120 and win_hi == 180:
                range_desc = "2～3 分钟随机区间 · 120~180s"
            elif win_lo % 60 == 0 and win_hi % 60 == 0:
                range_desc = f"{win_lo // 60}～{win_hi // 60} 分钟随机区间 · {win_lo}~{win_hi}s"
            else:
                range_desc = f"{win_lo}~{win_hi} 秒随机区间"
            wait_msg = (
                f"本轮随机等待 {total_wait:.1f} 秒（{range_desc}）后进行第 {attempt + 1}/{self.max_attempts} 次尝试"
            )
            self._update_status(
                "waiting_backoff",
                wait_msg,
                next_wait_sec=total_wait,
                next_wait_window=[win_lo, win_hi],
                next_attempt_at=next_at,
                consecutive_capacity_errors=consecutive_capacity,
            )
            self._emit(f"[colab-pilot] {wait_msg}...")
            self.sleep_fn(total_wait)

        self._update_status(
            "max_attempts_reached",
            f"已达到最大尝试次数 {self.max_attempts}，未分配到目标显卡，安全退出。",
            next_wait_sec=None,
            next_attempt_at=None,
        )
        self._emit(f"[colab-pilot] 已达最大尝试次数 {self.max_attempts}，安全停止蹲卡。")
        return EXIT_MAX_ATTEMPTS


# ---------------------------------------------------------------------------
# Windowless pythonw.exe HKCU Run Autostart Manager (zero UAC, zero C:\ writes)
# ---------------------------------------------------------------------------


def build_autostart_command(root_dir: Path | None = None, *, port: int = DEFAULT_MONITOR_PORT) -> str:
    """Build the exact windowless ``pythonw.exe`` command line registered under HKCU Run."""
    paths = runtime_paths(root_dir)
    pyw = paths["venv_pythonw"]
    pilot_py = paths["src"] / "colab_pilot.py"
    if is_c_drive_path(pyw) or is_c_drive_path(pilot_py):
        raise RuntimeError(f"Zero-C-drive policy violation in autostart paths: {pyw}, {pilot_py}")
    return f'"{pyw}" "{pilot_py}" monitor --foreground-quiet --port {int(port)}'


class _WinRegRunBackend:
    """Thin wrapper over Windows ``HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run``."""

    def get_value(self, name: str) -> str | None:
        if os.name != "nt":
            return None
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_REG_SUBKEY, 0, winreg.KEY_READ) as key:
                val, _ = winreg.QueryValueEx(key, name)
                return str(val)
        except FileNotFoundError:
            return None

    def set_value(self, name: str, value: str) -> None:
        if os.name != "nt":
            raise RuntimeError("Windows HKCU Run autostart is only supported on Windows.")
        import winreg

        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER, AUTOSTART_REG_SUBKEY, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)

    def delete_value(self, name: str) -> bool:
        if os.name != "nt":
            return False
        import winreg

        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, AUTOSTART_REG_SUBKEY, 0, winreg.KEY_SET_VALUE
            ) as key:
                winreg.DeleteValue(key, name)
                return True
        except FileNotFoundError:
            return False


class AutostartManager:
    """Manage zero-UAC, zero-black-window, zero-C:-file Windows HKCU Run autostart."""

    def __init__(
        self,
        *,
        root_dir: Path | None = None,
        backend: Any | None = None,
        value_name: str = AUTOSTART_VALUE_NAME,
    ) -> None:
        self.root_dir = (root_dir or PROJECT_ROOT).resolve()
        self.backend = backend or _WinRegRunBackend()
        self.value_name = value_name

    def status(self, *, port: int = DEFAULT_MONITOR_PORT) -> dict[str, Any]:
        expected = build_autostart_command(self.root_dir, port=port)
        current = self.backend.get_value(self.value_name)
        paths = runtime_paths(self.root_dir)
        pyw_exists = paths["venv_pythonw"].exists()
        enabled = bool(current)
        windowless = bool(current and "pythonw.exe" in current.lower())
        return {
            "enabled": enabled,
            "windowless": windowless,
            "mechanism": "HKCU_Run",
            "registry_path": f"HKCU\\{AUTOSTART_REG_SUBKEY}\\{self.value_name}",
            "value_name": self.value_name,
            "command": current,
            "expected_command": expected,
            "matches_expected": current == expected,
            "pythonw_path": str(paths["venv_pythonw"]),
            "pythonw_exists": pyw_exists,
            "zero_c_drive_files": True,
        }

    def enable(self, *, port: int = DEFAULT_MONITOR_PORT) -> dict[str, Any]:
        cmd = build_autostart_command(self.root_dir, port=port)
        self.backend.set_value(self.value_name, cmd)
        st = self.status(port=port)
        st["action"] = "enabled"
        return st

    def disable(self, *, port: int = DEFAULT_MONITOR_PORT) -> dict[str, Any]:
        removed = self.backend.delete_value(self.value_name)
        st = self.status(port=port)
        st["action"] = "disabled"
        st["removed"] = removed
        return st


def cmd_autostart(args: argparse.Namespace) -> int:
    mgr = AutostartManager()
    if args.enable:
        info = mgr.enable(port=args.port)
    elif args.disable:
        info = mgr.disable(port=args.port)
    else:
        info = mgr.status(port=args.port)

    if args.json:
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return EXIT_OK

    print("=" * 66)
    print("  Colab Local Pilot — 无黑框开机静默自启管理 (pythonw.exe)")
    print("=" * 66)
    print(f"  自启状态     : {'已开启（开机零黑框静默启动）' if info['enabled'] else '未开启'}")
    print(f"  注册表位置   : {info['registry_path']}（免管理员 UAC / 零 C 盘文件）")
    print(f"  无窗口解释器 : {info['pythonw_path']} ({'就绪' if info['pythonw_exists'] else '缺失'})")
    if info.get("command"):
        print(f"  当前启动命令 : {info['command']}")
    else:
        print(f"  启用后命令   : {info['expected_command']}")
    print("=" * 66)
    return EXIT_OK


def cmd_job(args: argparse.Namespace) -> int:
    from colab_pilot_jobs import JobManager

    paths = ensure_runtime_dirs()
    env = build_isolated_env()
    mgr = JobManager(root_dir=paths["root"])

    if args.job_cmd == "submit":
        if not args.dry_run:
            _silent_refresh_in_isolated_env(paths, env)
        json_mode = bool(getattr(args, "json", False))
        log_fn = (lambda msg: print(redact_secrets(msg), file=sys.stderr, flush=True)) if json_mode else (lambda msg: print(redact_secrets(msg), flush=True))
        try:
            rec = mgr.submit(
                code_dir=args.code_dir,
                entry=args.entry,
                gpu=args.gpu,
                fallback=args.fallback,
                fallback_after=int(getattr(args, "fallback_after", 3)),
                high_mem=args.high_mem,
                session=args.session,
                channel=str(getattr(args, "channel", "auto") or "auto"),
                max_attempts=int(getattr(args, "max_attempts", 30)),
                min_interval_sec=getattr(args, "min_interval_sec", None),
                max_interval_sec=getattr(args, "max_interval_sec", None),
                desktop_notify=bool(getattr(args, "desktop_notify", False)),
                wait_queue=bool(getattr(args, "wait_queue", True)),
                monitor_port=int(getattr(args, "monitor_port", DEFAULT_MONITOR_PORT)),
                drive_dir=args.drive_dir,
                gh_repo=args.gh_repo,
                gh_token_env=args.gh_token_env,
                auto_stop=args.auto_stop,
                no_drive=bool(getattr(args, "no_drive", False)),
                sync_interval_sec=int(getattr(args, "sync_interval_sec", 300)),
                dry_run=args.dry_run,
                env=env,
                log_fn=log_fn,
            )
        except Exception as exc:
            msg = redact_secrets(str(exc))
            if json_mode:
                print(json.dumps({"ok": False, "error": msg}, indent=2, ensure_ascii=False))
            else:
                print(f"[colab-pilot] 作业投递失败：{msg}", file=sys.stderr)
            return EXIT_ERROR

        if json_mode:
            print(json.dumps({"ok": True, "job": rec}, indent=2, ensure_ascii=False))
        else:
            print("=" * 66)
            print(f"  Colab 脱机作业{'干跑预检通过' if rec['dry_run'] else '已投递云端运行'}")
            print("=" * 66)
            print(f"  作业 ID      : {rec['job_id']}")
            print(f"  目标会话     : {rec['session']} ({rec['gpu']} | 通道={rec.get('acquire_channel') or rec.get('channel') or 'auto'})")
            print(f"  入口脚本     : {rec['entry']}")
            print(f"  打包代码量   : {rec['bundle']['file_count']} 个文件 ({rec['bundle']['bundle_size_bytes'] / 1024:.1f} KB，已自动过滤 {rec['bundle']['skipped_count']} 项缓存/密钥/大文件)")
            drive_txt = (
                "已禁用 (--no-drive，仅云端本地 SSD 运行)"
                if rec.get("no_drive")
                else f"MyDrive/{rec['drive_dir']}（子号共享目录，每 {rec.get('sync_interval_sec', 300)}s 自动增量原子同步，本机 0 占用）"
            )
            print(f"  重权重云盘   : {drive_txt}")
            print(f"  轻结果GitHub : {rec['gh_repo'] or '未配置（仅走共享 Google Drive）'}")
            print(f"  跑完自动退卡 : {'已开启' if rec['auto_stop'] else '未开启'}")
            print(f"  状态说明     : {rec.get('last_message') or rec['state']}")
            print("=" * 66)
        return EXIT_OK

    if args.job_cmd == "status":
        if args.job_id:
            try:
                _silent_refresh_in_isolated_env(paths, env)
                rec = mgr.fetch_remote_status(args.job_id, env=env)
            except KeyError as exc:
                print(f"[colab-pilot] {exc}", file=sys.stderr)
                return EXIT_ERROR
            if args.json:
                print(json.dumps(redact_obj(rec), indent=2, ensure_ascii=False))
            else:
                print(f"[{rec['job_id']}] state={rec['state']} | session={rec['session']} | drive=MyDrive/{rec['drive_dir']}")
                if rec.get("last_message"):
                    print(f"  {rec['last_message']}")
            return EXIT_OK
        jobs = mgr.list_jobs()
        if args.json:
            print(json.dumps(redact_obj(jobs), indent=2, ensure_ascii=False))
        else:
            if not jobs:
                print("[colab-pilot] 暂无云端脱机作业记录。")
            for j in jobs[:20]:
                print(f"  {j['job_id']} | {j['state']:12s} | {j['gpu']:4s} | {j['session']} | MyDrive/{j['drive_dir']}")
        return EXIT_OK

    if args.job_cmd == "logs":
        job_id = args.job_id
        if not job_id:
            jobs = mgr.list_jobs()
            if not jobs:
                print("[colab-pilot] 暂无云端脱机作业记录。", file=sys.stderr)
                return EXIT_ERROR
            job_id = jobs[0]["job_id"]
        _silent_refresh_in_isolated_env(paths, env)
        try:
            res = mgr.fetch_remote_logs(job_id, tail=args.tail, env=env)
        except KeyError as exc:
            print(f"[colab-pilot] {exc}", file=sys.stderr)
            return EXIT_ERROR
        for line in res.get("lines") or []:
            print(line)
        return EXIT_OK

    return EXIT_ERROR


def cmd_queue(args: argparse.Namespace) -> int:
    from colab_pilot_jobs import QueueManager

    paths = ensure_runtime_dirs()
    qm = QueueManager(root_dir=paths["root"])

    if args.queue_cmd == "add":
        try:
            item = qm.add(
                agent=args.agent,
                gpu=args.gpu,
                project=args.project,
                code_dir=args.code_dir,
                entry=args.entry,
                priority=args.priority,
                note=args.note,
            )
        except Exception as exc:
            print(f"[colab-pilot] 入队失败：{exc}", file=sys.stderr)
            return EXIT_ERROR
        if args.json:
            print(json.dumps(item, indent=2, ensure_ascii=False))
        else:
            print(f"[colab-pilot] 已加入多 Agent 借卡队列：{item['id']} | agent={item['agent']} | GPU={item['gpu']} | 优先级={item['priority']}")
        return EXIT_OK

    if args.queue_cmd == "list":
        items = qm.list_items(include_done=args.all_items)
        if args.json:
            print(json.dumps(items, indent=2, ensure_ascii=False))
        else:
            if not items:
                print("[colab-pilot] 当前多 Agent 借卡队列为空。")
            for it in items:
                print(
                    f"  {it['id']} | {it['status']:9s} | P{it['priority']} | {it['gpu']:4s} | "
                    f"agent={it['agent']} | project={it.get('project') or '-'}"
                )
        return EXIT_OK

    if args.queue_cmd == "cancel":
        res = qm.cancel(args.id)
        if res is None:
            print(f"[colab-pilot] 未找到队列项：{args.id}", file=sys.stderr)
            return EXIT_ERROR
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"[colab-pilot] 已取消队列项：{res['id']} (agent={res['agent']})")
        return EXIT_OK

    return EXIT_ERROR


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------


def cmd_doctor(args: argparse.Namespace) -> int:
    paths = ensure_runtime_dirs()
    env = build_isolated_env()

    env_checks: dict[str, dict[str, Any]] = {}
    all_non_c = True
    for var_name in ISOLATED_DIR_MAP:
        val = env.get(var_name, "")
        on_c = is_c_drive_path(val) or not bool(val)
        if on_c:
            all_non_c = False
        env_checks[var_name] = {"path": val, "isolated_non_c": not on_c}

    # Verify keyring isolation
    keyring_ok = False
    keyring_detail = ""
    try:
        kr = IsolatedFileKeyring(auth_dir=paths["auth"])
        store_path = kr.store_path
        keyring_ok = not is_c_drive_path(store_path) and str(paths["runtime"]) in str(store_path)
        keyring_detail = str(store_path)
    except Exception as exc:
        keyring_detail = str(exc)

    # Check proxy connectivity
    proxy_up = check_tcp_port(DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT)

    # Check google-colab-cli
    colab_exists = paths["colab_exe"].exists()
    colab_version = None
    oauth_bundled = False
    if colab_exists:
        ver_res = default_subprocess_runner([str(paths["colab_exe"]), "version"], env=env, timeout=20.0)
        if ver_res.returncode == 0:
            colab_version = ver_res.stdout.strip()
        bundle_res = default_subprocess_runner(
            [
                str(paths["venv_python"]),
                "-c",
                "import importlib.resources as r; print(r.files('colab_cli').joinpath('oauth_config.json').is_file())",
            ],
            env=env,
            timeout=15.0,
        )
        oauth_bundled = bundle_res.returncode == 0 and bundle_res.stdout.strip().lower() == "true"

    # Check colab-monitor
    monitor_exists = paths["monitor_exe"].exists()
    monitor_version = None
    if monitor_exists:
        m_res = default_subprocess_runner(
            [str(paths["monitor_exe"]), "status", "--version"], env=env, timeout=20.0
        )
        if m_res.returncode == 0:
            monitor_version = (m_res.stdout or m_res.stderr).strip()

    # Check OAuth token state (strictly masked!)
    auth_info = inspect_auth_state(paths["auth"])
    autostart_info = AutostartManager(root_dir=paths["root"]).status()

    report = {
        "pilot_version": PILOT_VERSION,
        "runtime_root": str(paths["runtime"]),
        "zero_c_drive_isolated": all_non_c and keyring_ok,
        "env_isolation": env_checks,
        "keyring": {
            "backend": env.get("PYTHON_KEYRING_BACKEND"),
            "store_path": keyring_detail,
            "isolated_ok": keyring_ok,
        },
        "proxy": {
            "address": f"{DEFAULT_PROXY_HOST}:{DEFAULT_PROXY_PORT}",
            "reachable": proxy_up,
            "active_https_proxy": env.get("HTTPS_PROXY"),
        },
        "google_colab_cli": {
            "executable": str(paths["colab_exe"]),
            "ready": colab_exists and bool(colab_version),
            "version": colab_version,
            "oauth_config_bundled": oauth_bundled,
        },
        "colab_monitor": {
            "executable": str(paths["monitor_exe"]),
            "ready": monitor_exists and bool(monitor_version),
            "version": monitor_version,
        },
        "autostart": autostart_info,
        "auth": auth_info,
    }

    healthy = (
        report["zero_c_drive_isolated"]
        and report["google_colab_cli"]["ready"]
        and report["colab_monitor"]["ready"]
    )

    if args.json:
        print(json.dumps(redact_obj(report), indent=2, ensure_ascii=False))
        return EXIT_OK if healthy else EXIT_ERROR

    print("=" * 66)
    print(f"  Colab Local Pilot v{PILOT_VERSION} — 环境与零 C 盘隔离体检 (doctor)")
    print("=" * 66)
    print(f"  [1] 隔离运行目录 : {paths['runtime']}")
    print(f"  [2] 零 C 盘隔离  : {'PASS (全部 17 项环境变量均指向非系统盘)' if all_non_c else 'FAIL'}")
    print(f"  [3] 凭证仓库隔离 : {'PASS' if keyring_ok else 'FAIL'} -> {keyring_detail}")
    print(
        f"  [4] 本机代理检查 : {DEFAULT_PROXY_HOST}:{DEFAULT_PROXY_PORT} -> "
        f"{'在线 (已自动接入)' if proxy_up else '未检测到监听（如需直连或自定义代理请设 HTTPS_PROXY）'}"
    )
    print(
        f"  [5] 官方 Colab CLI: {'PASS' if report['google_colab_cli']['ready'] else 'FAIL'} "
        f"({colab_version or '未安装'} | 内置 OAuth 客户端={oauth_bundled})"
    )
    print(
        f"  [6] 监控面板组件 : {'PASS' if report['colab_monitor']['ready'] else 'FAIL'} "
        f"({monitor_version or '未安装'})"
    )
    if auth_info["bound"]:
        if auth_info.get("has_colab_scope"):
            status_str = "已绑定 · Colab 核心权限完整（令牌已脱敏保护）"
        else:
            status_str = "已绑定但缺少 Colab 核心权限（授权页漏勾「全选」，请运行 colab-pilot login 重新勾选全选）"
        if auth_info.get("has_refresh_token"):
            status_str += " · 支持静默自动续期"
        if auth_info.get("expired") is True:
            status_str += " · 访问令牌待自动刷新"
    else:
        status_str = "尚未绑定主号（请运行 colab-pilot login 跨设备复制链接授权）"
    print(f"  [7] 主号授权状态 : {status_str}")
    print(
        f"  [8] 无黑框自启动 : {'已开启 (pythonw.exe 零黑框)' if autostart_info['enabled'] else '未开启（可运行 colab-pilot autostart --enable 开启）'}"
    )
    print("=" * 66)
    return EXIT_OK if healthy else EXIT_ERROR


def _silent_refresh_in_isolated_env(paths: dict[str, Path], env: dict[str, str]) -> tuple[bool, str | None]:
    """Ensure expired access_token is silently refreshed via refresh_token and persisted."""
    auth_info = inspect_auth_state(paths["auth"])
    if not auth_info.get("bound") or not auth_info.get("has_refresh_token"):
        return False, None
    saved = {k: os.environ.get(k) for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "COLAB_PILOT_AUTH_DIR")}
    try:
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "COLAB_PILOT_AUTH_DIR"):
            if k in env:
                os.environ[k] = env[k]
        _, refreshed, err = ensure_fresh_credentials(paths["auth"], min_ttl_seconds=120)
        return refreshed, redact_secrets(err) if err else None
    finally:
        for k, prev in saved.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev


def cmd_login(args: argparse.Namespace) -> int:
    paths = ensure_runtime_dirs()
    env = build_isolated_env()

    if args.logout:
        res = default_subprocess_runner([str(paths["colab_exe"]), "logout"], env=env, timeout=30.0)
        print(redact_secrets((res.stdout or "") + (res.stderr or "")).strip())
        return res.returncode

    if args.whoami:
        _silent_refresh_in_isolated_env(paths, env)
        res = default_subprocess_runner([str(paths["colab_exe"]), "whoami"], env=env, timeout=30.0)
        print(redact_secrets((res.stdout or "") + (res.stderr or "")).strip())
        return res.returncode

    existing = inspect_auth_state(paths["auth"])
    need_force_flow = bool(args.force) or (existing["bound"] and not existing["has_colab_scope"])

    print("=" * 68)
    print("  Colab Local Pilot — 跨设备免串号主号授权 (OAuth2 Remote Flow)")
    print("=" * 68)
    print("  [安全提示] 本流程绝对不会自动弹出你当前电脑的默认浏览器！")
    if existing["bound"] and not existing["has_colab_scope"]:
        print("  [自动检测] 当前已绑定凭证缺少 Colab 核心权限 (colaboratory)，将强制发起完整重新授权。")
    print("  [操作步骤]")
    print("    1. 复制下面即将打印出的 https://accounts.google.com/... 授权链接")
    print("    2. 在你的【主号手机浏览器】或【主号电脑浏览器】打开并登录主号")
    print("    3. ★ 关键必看 ★：在 Google 权限确认页，务必勾选【全选 (Select all)】")
    print("       （至少勾选 Google Colaboratory 与 Cloud Platform 复选框）再点「继续」！")
    print("       若漏勾复选框，Google 只发基础邮箱权限，监控面板将报 401 Unauthorized。")
    print("    4. 将页面展示的授权码（Authorization Code）粘贴回本终端并回车")
    print(f"  [落盘路径] 凭证将 100% 隔离保存至：{resolve_keyring_file(paths['auth'])}")
    print("=" * 68)

    if need_force_flow:
        helper_code = (
            "import json, importlib.resources as r\n"
            "from colab_cli.auth import _run_remote_flow, _save_token_to_keyring\n"
            "cfg = json.loads(r.files('colab_cli').joinpath('oauth_config.json').read_text(encoding='utf-8'))\n"
            "creds = _run_remote_flow(cfg)\n"
            "_save_token_to_keyring(creds.to_json())\n"
            "print('[colab-pilot] 新 OAuth2 凭证已原子写入隔离目录！')\n"
        )
    else:
        helper_code = (
            "from colab_cli.auth import AuthProvider, get_credentials\n"
            "get_credentials(provider=AuthProvider.OAUTH2)\n"
            "print('[colab-pilot] OAuth2 授权成功，凭证已安全写入隔离目录！')\n"
        )

    proc = subprocess.run([str(paths["venv_python"]), "-c", helper_code], env=env)
    if proc.returncode != 0:
        print("[colab-pilot] 授权未完成或已取消。", file=sys.stderr)
        return proc.returncode

    auth_info = inspect_auth_state(paths["auth"])
    if not auth_info["bound"]:
        print("[colab-pilot] 警告：未检测到已保存的 OAuth 凭证。", file=sys.stderr)
        return EXIT_ERROR

    if not auth_info["has_colab_scope"]:
        print("=" * 68, file=sys.stderr)
        print(
            "[colab-pilot] ⚠️ 权限不完整！本次授权仍缺少 Colab 核心权限 (colaboratory)。",
            file=sys.stderr,
        )
        print(
            "  原因：在 Google 权限页可能漏勾了【全选 (Select all)】复选框。",
            file=sys.stderr,
        )
        print(
            "  请再次运行 `colab-pilot login` 并在 Google 权限页勾选【全选】后再点击继续。",
            file=sys.stderr,
        )
        print("=" * 68, file=sys.stderr)
        return EXIT_ERROR

    print(
        f"[colab-pilot] 核验通过：凭证已保存在 {auth_info['store_path']} "
        f"（refresh_token={'有' if auth_info['has_refresh_token'] else '无'}，"
        f"Colab 核心权限=完整，已获 {auth_info['scopes_count']} 项权限，零 C 盘落盘）。"
    )
    print("[colab-pilot] 正在实测连接 Google Colab 算力接口...")
    u_res = default_subprocess_runner([str(paths["colab_exe"]), "usage"], env=env, timeout=25.0)
    if u_res.returncode == 0:
        print(redact_secrets(u_res.stdout).strip())
        print("[colab-pilot] 联调成功！后续每次开机或令牌过期将自动静默续期，无需重新登录。")
    else:
        print(
            f"[colab-pilot] 提示：算力接口实测返回非零退出码（{redact_secrets((u_res.stderr or u_res.stdout).strip())}），"
            "请确认代理 127.0.0.1:7897 已连通。"
        )
    return EXIT_OK


def cmd_status(args: argparse.Namespace) -> int:
    paths = ensure_runtime_dirs()
    env = build_isolated_env()
    auth_info = inspect_auth_state(paths["auth"])

    if not auth_info["bound"]:
        payload = {
            "bound": False,
            "message": "尚未绑定主号 OAuth 凭证，请先运行 colab-pilot login。",
            "watch_status_file": str(paths["watch_status"]) if paths["watch_status"].exists() else None,
        }
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print("[colab-pilot] 当前尚未绑定主号凭证，无法查询云端算力。")
            print("  -> 请先运行 `colab-pilot login` 完成一次性跨设备授权（并在 Google 页面勾选「全选」）。")
        return EXIT_OK

    _silent_refresh_in_isolated_env(paths, env)

    if args.json:
        cmd = [
            str(paths["venv_python"]),
            "-m",
            "colab_pilot_monitor",
            "status",
            "--json",
            "--config",
            str(paths["colab_sessions"]),
            "--history-dir",
            str(paths["colab_history"]),
            "--log-dir",
            str(paths["logs"]),
            "--log-dir",
            str(paths["colab_runs"]),
            "--usage-log",
            str(paths["monitor_usage_log"]),
            "--watch-status",
            str(paths["watch_status"]),
            "--auth-dir",
            str(paths["auth"]),
            "--runtime-dir",
            str(paths["runtime"]),
        ]
        res = default_subprocess_runner(cmd, env=env, timeout=45.0)
        output = redact_secrets(res.stdout)
        if output.strip():
            print(output.strip())
        else:
            print(redact_secrets(res.stderr).strip(), file=sys.stderr)
        return res.returncode

    if not auth_info["has_colab_scope"]:
        print("=" * 68)
        print("  [诊断结果] 主号已绑定，但缺少 Google Colab 核心权限 (colaboratory)")
        print("=" * 68)
        print("  原因：上次授权时在 Google 权限页漏勾了【全选 (Select all)】复选框，")
        print("       Google 仅颁发了基础邮箱权限，因此访问 Colab 算力接口会返回 401 Unauthorized。")
        print("  修复：运行 `colab-pilot login`（会自动触发完整重授权），在 Google 权限页勾选【全选】后继续即可。")
        print("=" * 68)
        return EXIT_ERROR

    print("=== [1] 云端活跃会话与显卡 (colab sessions) ===")
    s_res = default_subprocess_runner([str(paths["colab_exe"]), "sessions"], env=env, timeout=30.0)
    print(redact_secrets((s_res.stdout or s_res.stderr).strip()))

    print("\n=== [2] 本地跟踪状态 (colab status) ===")
    st_cmd = [str(paths["colab_exe"]), "status"]
    if args.session:
        st_cmd += ["-s", args.session]
    st_res = default_subprocess_runner(st_cmd, env=env, timeout=30.0)
    print(redact_secrets((st_res.stdout or st_res.stderr).strip()))

    print("\n=== [3] 算力点余额与消耗速率 (colab usage) ===")
    u_res = default_subprocess_runner([str(paths["colab_exe"]), "usage"], env=env, timeout=30.0)
    print(redact_secrets((u_res.stdout or u_res.stderr).strip()))

    ws = read_json_safe(paths["watch_status"], default=None)
    if isinstance(ws, dict):
        print("\n=== [4] 最近蹲卡状态 (watch_status.json) ===")
        print(
            f"  状态={ws.get('state')} | 目标={ws.get('requested_gpu')} | "
            f"已分配={ws.get('assigned_gpu') or '-'} | 更新={ws.get('updated_at')}"
        )
        if ws.get("last_message"):
            print(f"  摘要: {redact_secrets(str(ws['last_message']))}")
    return EXIT_OK if (s_res.returncode == 0 and u_res.returncode == 0) else EXIT_ERROR


# ---------------------------------------------------------------------------
# V4.8.0 Local :8765 Loopback Bridge & Unified Auto/Host-Chrome Acquisition
# ---------------------------------------------------------------------------


class LocalMonitorBridge:
    """Loopback-only HTTP client for local :8765 monitor (100% CSRF-compliant, zero proxy).

    - Auto-starts windowless ``monitor --daemon`` via WMI ``Win32_Process.Create`` if offline.
    - Reads ``csrf_token`` from loopback ``GET /api/state`` and attaches
      ``Origin: http://127.0.0.1:<port>`` + ``X-Colab-Pilot-Request: 1`` + ``X-Colab-Pilot-CSRF``
      to every state-mutating POST without ever weakening browser CSRF/CORS defenses.
    """

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = DEFAULT_MONITOR_PORT,
        root_dir: Path | None = None,
        auto_start: bool = True,
        startup_timeout_sec: float = 10.0,
        launch_daemon_fn: Callable[[str, int, dict[str, Path], dict[str, str]], Any] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        clean_host = "127.0.0.1" if host in ("0.0.0.0", "::", "localhost", "") else host
        if clean_host not in ("127.0.0.1", "::1"):
            raise ValueError(f"Security policy: LocalMonitorBridge only talks to loopback, got {host!r}")
        self.host = clean_host
        self.port = int(port)
        self.base_url = f"http://{self.host}:{self.port}"
        self.root_dir = (root_dir or PROJECT_ROOT).resolve()
        self.auto_start = bool(auto_start)
        self.startup_timeout_sec = max(1.0, float(startup_timeout_sec))
        self._launch_daemon_fn = launch_daemon_fn
        self._sleep_fn = sleep_fn
        self._clock_fn = clock_fn
        self._csrf_token: str = ""

    def _opener(self) -> Any:
        import urllib.request

        return urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def get_state(self, *, timeout: float = 5.0) -> dict[str, Any]:
        import urllib.request

        req = urllib.request.Request(
            f"{self.base_url}/api/state",
            headers={"Accept": "application/json", "Cache-Control": "no-store"},
            method="GET",
        )
        with self._opener().open(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise RuntimeError(f"GET /api/state 返回异常 HTTP {resp.status}")
            data = json.loads(resp.read().decode("utf-8"))
        if isinstance(data, dict):
            tok = data.get("csrf_token") or (data.get("pilot") or {}).get("csrf_token")
            if isinstance(tok, str) and tok.strip():
                self._csrf_token = tok.strip()
        return data

    def is_online(self, *, timeout: float = 1.5) -> bool:
        try:
            self.get_state(timeout=timeout)
            return True
        except Exception:
            return False

    def _default_launch_daemon(
        self, host: str, port: int, paths: dict[str, Path], env: dict[str, str]
    ) -> None:
        daemon_py = paths["venv_pythonw"] if (os.name == "nt" and paths["venv_pythonw"].exists()) else paths["venv_python"]
        if not daemon_py.exists():
            daemon_py = Path(sys.executable)
        daemon_target_argv = [
            str(daemon_py),
            "-B",
            str(paths["src"] / "colab_pilot.py"),
            "monitor",
            "--foreground-quiet",
            "--host",
            host,
            "--port",
            str(port),
            "--interval",
            "60",
        ]
        launch_detached_monitor_daemon(
            daemon_target_argv,
            cwd=paths["root"],
            env=env,
            log_file=paths["monitor_daemon_log"],
        )

    def ensure_online(self, *, timeout: float | None = None, log_fn: Callable[[str], None] | None = None) -> dict[str, Any]:
        try:
            return self.get_state(timeout=2.5)
        except Exception:
            pass

        if not self.auto_start:
            raise RuntimeError(f"本机监控面板 {self.base_url} 未运行，请先执行 colab-pilot monitor --daemon 启动。")

        emit = log_fn or (lambda _msg: None)
        emit(f"[colab-pilot] 检测到本机监控面板 {self.base_url} 未启动，正在通过 WMI 无窗口自动拉起...")
        paths = ensure_runtime_dirs(self.root_dir)
        env = build_isolated_env(self.root_dir)
        launcher = self._launch_daemon_fn or self._default_launch_daemon
        launcher(self.host, self.port, paths, env)

        wait_budget = self.startup_timeout_sec if timeout is None else max(0.5, float(timeout))
        deadline = self._clock_fn() + wait_budget
        last_err: Exception | None = None
        while self._clock_fn() < deadline:
            try:
                return self.get_state(timeout=2.0)
            except Exception as exc:
                last_err = exc
                self._sleep_fn(0.3)
        raise RuntimeError(
            f"自动拉起本机监控面板 {self.base_url} 超时（等待 {wait_budget:.0f}s 未就绪）：{redact_secrets(str(last_err or ''))}"
        )

    def post_json(
        self,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float = 30.0,
        _retried: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        import urllib.error
        import urllib.request

        if not self._csrf_token:
            self.get_state(timeout=min(5.0, timeout))

        body = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Origin": self.base_url,
            "X-Colab-Pilot-Request": "1",
            "X-Colab-Pilot-CSRF": self._csrf_token,
        }
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with self._opener().open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return int(resp.status), json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            raw = ""
            try:
                raw = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            if exc.code == 403 and not _retried:
                try:
                    self._csrf_token = ""
                    self.get_state(timeout=min(5.0, timeout))
                    if self._csrf_token:
                        return self.post_json(path, payload, timeout=timeout, _retried=True)
                except Exception:
                    pass
            try:
                data = json.loads(raw) if raw.strip() else {"ok": False, "error": f"HTTP {exc.code}"}
            except Exception:
                data = {"ok": False, "error": redact_secrets(raw) or f"HTTP {exc.code}"}
            return int(exc.code), data

    def refresh_host(self, *, max_age_sec: float = 25.0, force: bool = False) -> tuple[int, dict[str, Any]]:
        return self.post_json("/api/host/refresh", {"max_age_sec": max_age_sec, "force": force}, timeout=30.0)

    def start_watch(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return self.post_json("/api/watch/start", payload, timeout=35.0)

    def stop_watch(
        self,
        *,
        channel: str | None = None,
        watch_run_id: str | None = None,
        close_tab: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        body: dict[str, Any] = {"close_tab": bool(close_tab)}
        if channel:
            body["channel"] = channel
        if watch_run_id:
            body["watch_run_id"] = watch_run_id
        return self.post_json("/api/watch/stop", body, timeout=20.0)

    def mount_drive(self, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        return self.post_json("/api/host/mount-drive", payload or {}, timeout=30.0)


def acquire_gpu_via_channel(
    *,
    gpu: str,
    fallback: str | None = None,
    fallback_after: int = 3,
    high_mem: bool = False,
    session_name: str | None = None,
    channel: str = "auto",
    min_interval_sec: int | None = None,
    max_interval_sec: int | None = None,
    interval_sec: int | None = None,
    max_attempts: int = 30,
    exec_script: str | None = None,
    exec_timeout: float = 86400.0,
    downloads: Sequence[str] = (),
    auto_stop: bool = False,
    desktop_notify: bool = True,
    dry_run: bool = False,
    wait_queue: bool = True,
    monitor_port: int = DEFAULT_MONITOR_PORT,
    project: str | None = None,
    workspace: str | None = None,
    root_dir: Path | None = None,
    env: dict[str, str] | None = None,
    bridge: LocalMonitorBridge | None = None,
    lock_manager: Any | None = None,
    poll_interval_sec: float = 5.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    log_fn: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Unified V4.8.0 GPU acquisition supporting ``auto`` (host_chrome preferred), ``host_chrome``, and ``cli``."""
    from colab_pilot_jobs import AcquireLockManager

    emit = log_fn or (lambda msg: print(redact_secrets(msg), flush=True))
    gpu_up = str(gpu or "A100").strip().upper()
    if gpu_up not in SUPPORTED_GPUS:
        return {"ok": False, "exit_code": EXIT_ERROR, "error": f"不支持的目标显卡型号：{gpu_up}"}

    fb_up: str | None = None
    if fallback and str(fallback).strip().lower() not in ("", "none", "null"):
        fb_cand = str(fallback).strip().upper()
        if fb_cand not in SUPPORTED_GPUS:
            return {"ok": False, "exit_code": EXIT_ERROR, "error": f"不支持的备选显卡型号：{fb_cand}"}
        if fb_cand != gpu_up:
            fb_up = fb_cand

    req_channel = str(channel or "auto").strip().lower()
    if req_channel not in ("auto", "host_chrome", "cli"):
        return {"ok": False, "exit_code": EXIT_ERROR, "error": f"不支持的抢卡通道：{channel!r}"}

    eff_fb_after = max(1, min(20, int(fallback_after)))
    eff_max_attempts = max(1, min(200, int(max_attempts)))
    lo, hi, iv_clamped = resolve_watch_interval_window(
        min_interval_sec=min_interval_sec,
        max_interval_sec=max_interval_sec,
        interval_sec=interval_sec,
    )
    req_high_mem = bool(high_mem)
    eff_high_mem = bool(req_high_mem and supports_high_mem(gpu_up))
    high_mem_clamped = bool(req_high_mem and not eff_high_mem)

    eff_root = (root_dir or PROJECT_ROOT).resolve()
    paths = ensure_runtime_dirs(eff_root)
    run_env = env if env is not None else build_isolated_env(eff_root)

    if high_mem_clamped:
        emit(high_mem_guard_message(gpu_up))
    if iv_clamped:
        emit(f"[防封号保护] 轮询间隔已自动修正为每次 {lo}~{hi} 秒全随机抽取！")

    # Dry-run: zero GPU allocation, zero command writes, read-only :8765 probe only
    if dry_run:
        mon_online = False
        host_online = False
        eff_chan = req_channel
        if req_channel in ("auto", "host_chrome"):
            probe_bridge = bridge or LocalMonitorBridge(
                port=monitor_port, root_dir=eff_root, auto_start=False
            )
            try:
                st = probe_bridge.get_state(timeout=2.0)
                mon_online = True
                host_online = bool(((st.get("pilot") or {}).get("host_relay") or {}).get("host_online"))
            except Exception:
                mon_online = False
                host_online = False
            if req_channel == "auto":
                eff_chan = "host_chrome" if host_online else ("cli" if gpu_up == "T4" else "host_chrome")
        msg = (
            f"干跑预检通过：目标 {gpu_up}（备选 {fb_up or '无'}，连续缺卡 {eff_fb_after} 次切换），"
            f"请求通道={req_channel}，预计走 {eff_chan}（:8765={'在线' if mon_online else '离线'}，"
            f"主机 Chrome={'在线' if host_online else '离线'}），每轮 {lo}~{hi}s 随机等待，最多 {eff_max_attempts} 轮。"
        )
        emit(f"[colab-pilot] {msg}")
        return {
            "ok": True,
            "dry_run": True,
            "exit_code": EXIT_OK,
            "channel": eff_chan,
            "requested_channel": req_channel,
            "gpu": gpu_up,
            "fallback": fb_up,
            "fallback_after": eff_fb_after,
            "high_mem": eff_high_mem,
            "high_mem_clamped": high_mem_clamped,
            "min_interval_sec": lo,
            "max_interval_sec": hi,
            "interval_clamped": iv_clamped,
            "max_attempts": eff_max_attempts,
            "monitor_online": mon_online,
            "host_online": host_online,
            "session": None,
            "endpoint": None,
            "drive_mounted": False,
            "message": msg,
        }

    # Acquire cross-window PID-aware self-healing lock before contacting :8765 / Colab
    lm = lock_manager or AcquireLockManager(root_dir=eff_root)
    lock_res = lm.acquire(
        target_gpu=gpu_up,
        fallback_gpu=fb_up,
        workspace=workspace,
        project=project,
        channel=req_channel,
        wait_queue=wait_queue,
        log_fn=emit,
    )
    if not lock_res.get("acquired"):
        holder = lock_res.get("holder") or {}
        err_msg = (
            f"另一工作窗口正在抢卡（PID={holder.get('pid')}, 目标={holder.get('target_gpu')}, "
            f"项目={holder.get('project') or '-'}），且已指定 --no-wait-queue，本次立即返回。"
        )
        emit(f"[colab-pilot] {err_msg}")
        return {
            "ok": False,
            "exit_code": EXIT_ERROR,
            "reason": lock_res.get("reason") or "acquire_lock_busy",
            "holder": holder,
            "channel": req_channel,
            "error": err_msg,
        }

    lock_id = str(lock_res["lock_id"])
    watch_run_id = f"cli-{uuid.uuid4().hex[:10]}"
    watch_started_on_monitor = False
    acquired_ok = False
    mon_bridge: LocalMonitorBridge | None = None
    use_cli_channel = req_channel == "cli"

    try:
        if not use_cli_channel:
            mon_bridge = bridge or LocalMonitorBridge(
                port=monitor_port, root_dir=eff_root, auto_start=True, startup_timeout_sec=10.0
            )
            try:
                mon_bridge.ensure_online(timeout=10.0, log_fn=emit)
            except Exception as exc:
                if req_channel == "auto" and gpu_up == "T4":
                    emit(f"[colab-pilot] 本地 :8765 未就绪（{exc}），T4 自动回退 cli 通道...")
                    use_cli_channel = True
                else:
                    return {
                        "ok": False,
                        "exit_code": EXIT_ERROR,
                        "channel": req_channel,
                        "reason": "monitor_unavailable",
                        "error": redact_secrets(str(exc)),
                    }

        if not use_cli_channel and mon_bridge is not None:
            ref_code, ref_data = mon_bridge.refresh_host(max_age_sec=25.0)
            if ref_code != 200:
                err_txt = redact_secrets(str(ref_data.get("error") or f"刷新主机状态失败 HTTP {ref_code}"))
                if req_channel == "auto" and gpu_up == "T4":
                    emit(f"[colab-pilot] {err_txt}，T4 自动回退 cli 通道...")
                    use_cli_channel = True
                else:
                    return {
                        "ok": False,
                        "exit_code": EXIT_ERROR,
                        "channel": req_channel,
                        "reason": "host_refresh_failed",
                        "error": err_txt,
                    }
            else:
                host_online = bool(ref_data.get("host_online"))
                if not host_online:
                    if req_channel == "auto" and gpu_up == "T4":
                        emit("[colab-pilot] 主机真 Chrome 助手当前离线，T4 目标自动回退至本机 cli 通道...")
                        use_cli_channel = True
                    else:
                        err_msg = (
                            f"主机真 Chrome 助手当前离线或心跳超时，无法通过 host_chrome 零风控通道抢 {gpu_up}。"
                            "请确认主机 Chrome 已保持打开并登录主号后重试（若要强行直连请显式传 --channel cli）。"
                        )
                        emit(f"[colab-pilot] {err_msg}")
                        return {
                            "ok": False,
                            "exit_code": EXIT_ERROR,
                            "channel": req_channel,
                            "reason": "host_offline",
                            "host_online": False,
                            "error": err_msg,
                        }

        if not use_cli_channel and mon_bridge is not None:
            lm.update(lock_id, channel="host_chrome", watch_run_id=watch_run_id)
            start_payload: dict[str, Any] = {
                "channel": "host_chrome",
                "gpu": gpu_up,
                "fallback": fb_up,
                "fallback_after": eff_fb_after,
                "high_mem": req_high_mem,
                "min_interval_sec": lo,
                "max_interval_sec": hi,
                "max_attempts": eff_max_attempts,
                "desktop_notify": bool(desktop_notify),
                "watch_run_id": watch_run_id,
            }
            st_code, st_data = mon_bridge.start_watch(start_payload)
            if st_code != 200 or not st_data.get("ok"):
                err_msg = redact_secrets(str(st_data.get("error") or f"启动主机 Chrome 抢卡失败 HTTP {st_code}"))
                emit(f"[colab-pilot] {err_msg}")
                return {
                    "ok": False,
                    "exit_code": EXIT_ERROR,
                    "channel": "host_chrome",
                    "reason": st_data.get("reason") or "watch_start_failed",
                    "error": err_msg,
                }

            watch_started_on_monitor = True
            actual_run_id = str(st_data.get("watch_run_id") or watch_run_id)
            watch_run_id = actual_run_id
            lm.update(lock_id, watch_run_id=actual_run_id)
            emit(
                f"[colab-pilot] 已委托本机 :8765 主机 Chrome 零风控通道开始抢卡（目标={gpu_up}，备选={fb_up or '无'}/{eff_fb_after}轮切换，"
                f"随机间隔={lo}~{hi}s，最大={eff_max_attempts}轮，run_id={actual_run_id}）..."
            )

            seen_events: set[tuple[str, str, int, str]] = set()
            last_msg_printed: str | None = None
            while True:
                state_snap = mon_bridge.get_state(timeout=10.0)
                hr = ((state_snap.get("pilot") or {}).get("host_relay") or {})
                hr_run_id = hr.get("watch_run_id")
                if hr_run_id and hr_run_id != actual_run_id:
                    return {
                        "ok": False,
                        "exit_code": EXIT_ERROR,
                        "channel": "host_chrome",
                        "reason": "watch_preempted",
                        "error": f"抢卡任务被新任务接管（当前 run_id={hr_run_id} != {actual_run_id}）。",
                    }

                for ev in hr.get("events") or []:
                    if not isinstance(ev, dict):
                        continue
                    key = (
                        str(ev.get("at") or ""),
                        str(ev.get("state") or ""),
                        int(ev.get("attempt") or 0),
                        str(ev.get("message") or ""),
                    )
                    if key not in seen_events:
                        seen_events.add(key)
                        cur_gpu_lbl = hr.get("current_target_gpu") or hr.get("target_gpu") or gpu_up
                        emit(
                            f"[host_chrome | 第 {key[2]}/{hr.get('max_attempts') or eff_max_attempts} 轮 | "
                            f"目标 {cur_gpu_lbl} | {key[1]}] {key[3]}"
                        )
                        last_msg_printed = key[3]

                cur_state = str(hr.get("state") or "")
                cur_msg = str(hr.get("last_message") or "")
                if cur_msg and cur_msg != last_msg_printed and not (hr.get("events") or []):
                    emit(f"[host_chrome | {cur_state}] {cur_msg}")
                    last_msg_printed = cur_msg

                acq_sess = hr.get("acquired_session") or hr.get("adopted_session")
                if cur_state in ("gpu_acquired", "acquired") and acq_sess:
                    acquired_ok = True
                    acq_gpu = str(hr.get("acquired_gpu") or hr.get("assigned_gpu") or hr.get("target_gpu") or gpu_up).upper()
                    acq_ep = hr.get("acquired_endpoint") or hr.get("adopted_endpoint")
                    drive_mounted = bool(hr.get("drive_mounted") or hr.get("drive_mounted_in_page", False))
                    result = {
                        "ok": True,
                        "exit_code": EXIT_OK,
                        "channel": "host_chrome",
                        "watch_run_id": actual_run_id,
                        "session": str(acq_sess),
                        "gpu": acq_gpu,
                        "endpoint": acq_ep,
                        "drive_mounted": drive_mounted,
                        "fallback_switched": bool(hr.get("fallback_switched", False)),
                        "attempts": int(hr.get("attempt") or 1),
                        "nvidia_smi": hr.get("nvidia_smi"),
                        "message": cur_msg or f"已成功通过主机 Chrome 抢到并收编 {acq_gpu} 真卡（会话 {acq_sess}）。",
                    }
                    # Support optional post-acquire --exec / --download / --auto-stop on watch
                    if exec_script:
                        helper_runner = WatchRunner(
                            gpu=acq_gpu,
                            session_name=str(acq_sess),
                            exec_script=exec_script,
                            exec_timeout=exec_timeout,
                            downloads=downloads,
                            auto_stop=auto_stop,
                            desktop_notify=False,
                            root_dir=eff_root,
                            env=run_env,
                            log_fn=emit,
                        )
                        helper_runner.status["assigned_gpu"] = acq_gpu
                        try:
                            exec_rc = helper_runner._run_exec_and_collect()
                        finally:
                            if auto_stop:
                                helper_runner._stop_session("auto_stop_after_completion")
                        result["exec_returncode"] = exec_rc
                        result["exit_code"] = exec_rc
                        result["ok"] = exec_rc == 0
                    return result

                if cur_state in ("exhausted", "max_attempts_reached"):
                    return {
                        "ok": False,
                        "exit_code": EXIT_MAX_ATTEMPTS,
                        "channel": "host_chrome",
                        "watch_run_id": actual_run_id,
                        "reason": "exhausted",
                        "attempts": int(hr.get("attempt") or 0),
                        "error": cur_msg or f"已达最大尝试次数 {eff_max_attempts}，未能抢到显卡。",
                    }
                if cur_state in ("needs_human_attention", "risk_control_aborted"):
                    return {
                        "ok": False,
                        "exit_code": EXIT_RISK_ABORT,
                        "channel": "host_chrome",
                        "watch_run_id": actual_run_id,
                        "reason": "needs_human_attention",
                        "error": cur_msg or "主机 Chrome 检测到登录/人机验证拦截，已立即停机护号！",
                    }
                if cur_state in ("cancelled", "error") and not hr.get("active"):
                    return {
                        "ok": False,
                        "exit_code": EXIT_ERROR,
                        "channel": "host_chrome",
                        "watch_run_id": actual_run_id,
                        "reason": cur_state,
                        "error": cur_msg or f"抢卡已结束（状态={cur_state}）。",
                    }

                sleep_fn(max(0.05, float(poll_interval_sec)))

        # CLI channel fallback / explicit --channel cli
        lm.update(lock_id, channel="cli")
        runner = WatchRunner(
            gpu=gpu_up,
            fallback=fb_up,
            fallback_after=eff_fb_after,
            high_mem=req_high_mem,
            session_name=session_name,
            min_interval_sec=min_interval_sec,
            max_interval_sec=max_interval_sec,
            interval_sec=interval_sec,
            max_attempts=eff_max_attempts,
            exec_script=exec_script,
            exec_timeout=exec_timeout,
            downloads=downloads,
            auto_stop=auto_stop,
            dry_run=False,
            desktop_notify=desktop_notify,
            root_dir=eff_root,
            env=run_env,
            log_fn=emit,
        )
        rc = runner.run()
        st = runner.status
        sess_ep = None
        raw_sess = read_json_safe(paths["colab_sessions"], default={})
        if isinstance(raw_sess, dict) and isinstance(raw_sess.get(runner.session_name), dict):
            sess_ep = raw_sess[runner.session_name].get("endpoint")
        if rc == EXIT_OK:
            acquired_ok = True
            return {
                "ok": True,
                "exit_code": EXIT_OK,
                "channel": "cli",
                "session": runner.session_name,
                "gpu": str(st.get("assigned_gpu") or st.get("current_target_gpu") or gpu_up).upper(),
                "endpoint": sess_ep,
                "drive_mounted": False,
                "attempts": int(st.get("attempt") or 1),
                "nvidia_smi": st.get("nvidia_smi"),
                "message": st.get("last_message") or f"已通过 CLI 通道拿到 {st.get('assigned_gpu') or gpu_up} 真卡。",
            }
        return {
            "ok": False,
            "exit_code": rc,
            "channel": "cli",
            "reason": st.get("state") or "cli_watch_failed",
            "attempts": int(st.get("attempt") or 0),
            "error": st.get("last_message") or f"CLI 蹲卡失败（退出码 {rc}）。",
        }
    finally:
        if watch_started_on_monitor and not acquired_ok and mon_bridge is not None:
            try:
                mon_bridge.stop_watch(channel="host_chrome", watch_run_id=watch_run_id)
            except Exception:
                pass
        try:
            lm.release(lock_id)
        except Exception:
            pass


def cmd_watch(args: argparse.Namespace) -> int:
    paths = ensure_runtime_dirs()
    env = build_isolated_env()
    channel = str(getattr(args, "channel", "auto") or "auto").strip().lower()
    json_mode = bool(getattr(args, "json", False))
    wait_queue = bool(getattr(args, "wait_queue", True))
    monitor_port = int(getattr(args, "monitor_port", DEFAULT_MONITOR_PORT))

    if not args.dry_run:
        _silent_refresh_in_isolated_env(paths, env)

    # Preserve fast legacy path when explicitly called as internal WatchProcessManager CLI worker
    if channel == "cli" and not json_mode and not wait_queue:
        runner = WatchRunner(
            gpu=args.gpu,
            fallback=args.fallback,
            fallback_after=args.fallback_after,
            high_mem=args.high_mem,
            session_name=args.session,
            min_interval_sec=args.min_interval_sec,
            max_interval_sec=args.max_interval_sec,
            interval_sec=args.interval_sec,
            max_attempts=args.max_attempts,
            exec_script=args.exec_script,
            exec_timeout=args.exec_timeout,
            downloads=args.download or (),
            auto_stop=args.auto_stop,
            dry_run=args.dry_run,
            desktop_notify=args.desktop_notify,
            env=env,
        )
        return runner.run()

    log_fn = (
        (lambda msg: print(redact_secrets(msg), file=sys.stderr, flush=True))
        if json_mode
        else (lambda msg: print(redact_secrets(msg), flush=True))
    )
    try:
        res = acquire_gpu_via_channel(
            gpu=args.gpu,
            fallback=args.fallback,
            fallback_after=args.fallback_after,
            high_mem=args.high_mem,
            session_name=args.session,
            channel=channel,
            min_interval_sec=args.min_interval_sec,
            max_interval_sec=args.max_interval_sec,
            interval_sec=args.interval_sec,
            max_attempts=args.max_attempts,
            exec_script=getattr(args, "exec_script", None),
            exec_timeout=float(getattr(args, "exec_timeout", 86400.0)),
            downloads=getattr(args, "download", None) or (),
            auto_stop=bool(getattr(args, "auto_stop", False)),
            desktop_notify=bool(getattr(args, "desktop_notify", True)),
            dry_run=bool(getattr(args, "dry_run", False)),
            wait_queue=wait_queue,
            monitor_port=monitor_port,
            root_dir=paths["root"],
            env=env,
            log_fn=log_fn,
        )
    except KeyboardInterrupt:
        if json_mode:
            print(json.dumps({"ok": False, "reason": "cancelled", "error": "收到中断信号，已安全停止抢卡并释放抢卡锁。"}, indent=2, ensure_ascii=False))
        else:
            print("[colab-pilot] 收到中断信号，已安全停止抢卡并释放抢卡锁。")
        return EXIT_OK

    if json_mode:
        out_obj = {k: v for k, v in res.items() if k != "exit_code"}
        print(json.dumps(redact_obj(out_obj), indent=2, ensure_ascii=False))
    elif res.get("ok") and not res.get("dry_run"):
        print("=" * 66)
        print(f"  Colab Local Pilot V{PILOT_VERSION} — 抢卡并收编成功")
        print("=" * 66)
        print(f"  抢卡通道   : {res.get('channel')}")
        print(f"  受控会话   : {res.get('session')} ({res.get('gpu')})")
        print(f"  云端端点   : {res.get('endpoint') or '-'}")
        print(f"  页内云盘   : {'已自动挂载' if res.get('drive_mounted') else '待 job submit 自动挂盘门禁确认'}")
        print(f"  下一步建议 : colab-pilot job submit -s {res.get('session')} --code-dir <项目> --entry <脚本> --auto-stop")
        print("=" * 66)
    return int(res.get("exit_code", EXIT_OK if res.get("ok") else EXIT_ERROR))


def cmd_acquire(args: argparse.Namespace) -> int:
    """AI-friendly GPU acquisition shortcut (defaults to ``--channel auto --no-desktop-notify``)."""
    return cmd_watch(args)


def _probe_monitor_http(host: str, port: int, timeout: float = 1.5) -> bool:
    import urllib.request

    probe = "127.0.0.1" if host in ("0.0.0.0", "::", "localhost") else host
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://{probe}:{port}/api/state", timeout=timeout) as resp:
            return resp.status == 200 and (resp.headers.get("Server") or "").startswith("colab-monitor/")
    except Exception:
        return False


def _find_listening_pids_on_port(port: int) -> list[int]:
    """Return PIDs currently listening on ``port`` (Windows netstat helper)."""
    pids: list[int] = []
    try:
        res = subprocess.run(
            ["netstat", "-ano", "-p", "TCP"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10.0,
        )
        suffix = f":{port}"
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[3].upper() == "LISTENING" and parts[1].endswith(suffix):
                try:
                    pid = int(parts[4])
                    if pid > 0 and pid not in pids:
                        pids.append(pid)
                except ValueError:
                    pass
    except Exception:
        pass
    return pids


def _is_pid_alive_local(pid: int | None) -> bool:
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


def _monitor_daemon_meta_path(paths: dict[str, Path], port: int) -> Path:
    if int(port) == DEFAULT_MONITOR_PORT:
        return paths["monitor_daemon"]
    return paths["logs"] / f"monitor_daemon_{int(port)}.json"


def format_windows_command_line(argv: Sequence[str]) -> str:
    """Format an argument sequence into a Windows CreateProcess-safe command line."""
    return subprocess.list2cmdline([str(a) for a in argv])


def build_windows_wmi_breakaway_script(command_line: str, cwd: str) -> str:
    """Build PowerShell script invoking WMI ``Win32_Process.Create`` (100% outside caller Job Object)."""
    esc_cmd = str(command_line).replace("'", "''")
    esc_cwd = str(cwd).replace("'", "''")
    return (
        "$ErrorActionPreference = 'Stop'\n"
        "$res = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{\n"
        f"  CommandLine = '{esc_cmd}'\n"
        f"  CurrentDirectory = '{esc_cwd}'\n"
        "}\n"
        "Write-Output (\"{0}|{1}\" -f $res.ReturnValue, $res.ProcessId)\n"
    )


def build_windows_wmi_breakaway_ps_argv(target_argv: Sequence[str], cwd: Path | str) -> list[str]:
    """Build ``powershell.exe -EncodedCommand`` argv that spawns ``target_argv`` via ``WmiPrvSE.exe``."""
    cmd_line = format_windows_command_line(target_argv)
    script = build_windows_wmi_breakaway_script(cmd_line, str(cwd))
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-EncodedCommand",
        encoded,
    ]


def _parse_wmi_create_output(stdout_text: str) -> tuple[int, int] | None:
    for raw_line in reversed((stdout_text or "").splitlines()):
        line = raw_line.strip()
        if "|" in line:
            left, right = line.split("|", 1)
            try:
                return int(left.strip()), int(right.strip())
            except ValueError:
                continue
    return None


def launch_detached_monitor_daemon(
    target_argv: Sequence[str],
    *,
    cwd: Path,
    env: dict[str, str],
    log_file: Path,
    wmi_runner: Callable[..., CmdResult] | None = None,
    popen_fn: Callable[..., Any] | None = None,
    platform_name: str | None = None,
) -> tuple[int, str]:
    """Launch monitor daemon permanently detached from terminal/agent Windows Job Objects.

    On Windows:
      1. Primary: WMI ``Win32_Process.Create`` (spawned by system ``WmiPrvSE.exe``, completely
         outside any Orca/agent Job Object with ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``).
      2. Fallback: ``DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB``
         (retrying without ``CREATE_BREAKAWAY_FROM_JOB`` if the current job forbids breakaway).
    """
    eff_os = platform_name if platform_name is not None else os.name
    log_file.parent.mkdir(parents=True, exist_ok=True)

    if eff_os == "nt":
        ps_argv = build_windows_wmi_breakaway_ps_argv(target_argv, cwd)
        run_wmi = wmi_runner or default_subprocess_runner
        try:
            wmi_res = run_wmi(ps_argv, env=env, timeout=15.0)
            if wmi_res.returncode == 0:
                parsed = _parse_wmi_create_output(wmi_res.stdout)
                if parsed is not None and parsed[0] == 0 and parsed[1] > 0:
                    return parsed[1], "wmi_breakaway"
        except Exception:
            pass

        base_flags = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        )
        breakaway_flag = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)
        spawn = popen_fn or subprocess.Popen
        with open(log_file, "ab") as lf:
            try:
                proc = spawn(
                    list(target_argv),
                    cwd=str(cwd),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=lf,
                    stderr=lf,
                    creationflags=base_flags | breakaway_flag,
                    close_fds=True,
                )
                return int(proc.pid), "popen_breakaway"
            except OSError:
                proc = spawn(
                    list(target_argv),
                    cwd=str(cwd),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=lf,
                    stderr=lf,
                    creationflags=base_flags,
                    close_fds=True,
                )
                return int(proc.pid), "popen_detached"

    spawn = popen_fn or subprocess.Popen
    with open(log_file, "ab") as lf:
        proc = spawn(
            list(target_argv),
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=lf,
            stderr=lf,
            start_new_session=True,
            close_fds=True,
        )
    return int(proc.pid), "posix_setsid"


def _stop_monitor_daemon(paths: dict[str, Path], host: str, port: int) -> int:
    daemon_file = _monitor_daemon_meta_path(paths, port)
    killed: list[int] = []

    if daemon_file.exists():
        meta = read_json_safe(daemon_file, default=None)
        meta_port = int(meta.get("port", 0)) if isinstance(meta, dict) and meta.get("port") else 0
        if meta_port in (0, int(port)):
            for key in ("pid", "launcher_pid"):
                try:
                    pid = int(meta.get(key, 0)) if isinstance(meta, dict) and meta.get(key) else 0
                    if pid > 0 and pid not in killed:
                        subprocess.run(
                            ["taskkill", "/PID", str(pid), "/T", "/F"],
                            capture_output=True,
                            timeout=10.0,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0,
                        )
                        killed.append(pid)
                except Exception:
                    pass
            try:
                daemon_file.unlink()
            except OSError:
                pass

    # If the port is still held by a colab-monitor server (e.g. started manually or via trampoline), stop it too.
    if _probe_monitor_http(host, port, timeout=1.0):
        for pid in _find_listening_pids_on_port(port):
            if pid not in killed:
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/T", "/F"],
                    capture_output=True,
                    timeout=10.0,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0,
                )
                killed.append(pid)

    deadline = time.time() + 5.0
    while time.time() < deadline and check_tcp_port("127.0.0.1", port, timeout=0.25):
        time.sleep(0.2)

    if killed:
        print(f"[colab-pilot] 已停止后台中文监控面板（PID={','.join(str(p) for p in killed)}，端口 {port} 已释放）。")
    else:
        print(f"[colab-pilot] 端口 {port} 当前没有运行中的中文监控面板。")
    return EXIT_OK


def cmd_monitor(args: argparse.Namespace) -> int:
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"[colab-pilot] 安全拦截：监控面板仅允许绑定本机回环地址 (127.0.0.1 / localhost)，禁止绑定 {args.host}。",
            file=sys.stderr,
        )
        return EXIT_ERROR

    paths = ensure_runtime_dirs()
    env = build_isolated_env()

    if args.stop_daemon:
        return _stop_monitor_daemon(paths, args.host, args.port)

    auth_info = inspect_auth_state(paths["auth"])
    no_api = bool(args.no_api)
    if not no_api and not auth_info["bound"]:
        if not getattr(args, "foreground_quiet", False):
            print(
                "[colab-pilot] 提示：检测到尚未绑定主号 Token，已自动以 --no-api 本地只读模式启动中文监控面板；"
                "如需实时同步云端算力点与会话，请先运行 `colab-pilot login`。"
            )
        no_api = True

    subcmd = "status" if args.status_only else "serve"
    monitor_argv = [
        subcmd,
        "--host",
        args.host,
        "--port",
        str(args.port),
        "--config",
        str(paths["colab_sessions"]),
        "--history-dir",
        str(paths["colab_history"]),
        "--log-dir",
        str(paths["logs"]),
        "--log-dir",
        str(paths["colab_runs"]),
        "--usage-log",
        str(paths["monitor_usage_log"]),
        "--watch-status",
        str(paths["watch_status"]),
        "--auth-dir",
        str(paths["auth"]),
        "--runtime-dir",
        str(paths["runtime"]),
    ]
    if subcmd == "serve":
        monitor_argv += ["--interval", str(max(60, int(args.interval)))]
    if no_api:
        monitor_argv.append("--no-api")

    url = f"http://{args.host}:{args.port}/"

    # Windowless foreground mode used by HKCU Run autostart & WMI-breakaway daemon (pythonw.exe)
    if getattr(args, "foreground_quiet", False) and subcmd == "serve":
        os.environ.update(env)
        log_fh = _redirect_quiet_stdio(paths["monitor_daemon_log"])
        try:
            if _probe_monitor_http(args.host, args.port, timeout=1.0):
                return EXIT_OK
            write_json_atomic(
                _monitor_daemon_meta_path(paths, args.port),
                {
                    "pid": os.getpid(),
                    "host": args.host,
                    "port": args.port,
                    "url": url,
                    "no_api": no_api,
                    "windowless": "pythonw" in Path(sys.executable).name.lower(),
                    "executable": sys.executable,
                    "started_at": now_iso(),
                    "log_file": str(paths["monitor_daemon_log"]),
                },
            )
            import colab_pilot_monitor

            if args.open_browser:
                monitor_argv.append("--open")
            return int(colab_pilot_monitor.main(monitor_argv))
        finally:
            if log_fh is not None:
                try:
                    log_fh.close()
                except Exception:
                    pass

    daemon_py = paths["venv_pythonw"] if (os.name == "nt" and paths["venv_pythonw"].exists()) else paths["venv_python"]
    cmd = [
        str(paths["venv_python"]),
        "-m",
        "colab_pilot_monitor",
        *monitor_argv,
    ]

    if args.daemon and subcmd == "serve":
        if _probe_monitor_http(args.host, args.port, timeout=1.2):
            print(f"[colab-pilot] 全中文监控面板已在后台运行：{url}")
            if args.open_browser:
                import webbrowser

                webbrowser.open(url)
            return EXIT_OK

        log_file = paths["monitor_daemon_log"]
        daemon_target_argv = [
            str(daemon_py),
            "-B",
            str(paths["src"] / "colab_pilot.py"),
            "monitor",
            "--foreground-quiet",
            "--host",
            args.host,
            "--port",
            str(args.port),
            "--interval",
            str(max(60, int(args.interval))),
        ]
        if no_api:
            daemon_target_argv.append("--no-api")

        launcher_pid, launch_method = launch_detached_monitor_daemon(
            daemon_target_argv,
            cwd=paths["root"],
            env=env,
            log_file=log_file,
        )

        deadline = time.time() + 20.0
        ready = False
        while time.time() < deadline:
            if _probe_monitor_http(args.host, args.port, timeout=1.0):
                ready = True
                break
            time.sleep(0.35)

        if not ready:
            print(f"[colab-pilot] 警告：后台监控服务启动失败，请查看日志 {log_file}", file=sys.stderr)
            return EXIT_ERROR

        listening_pids = _find_listening_pids_on_port(args.port) if os.name == "nt" else []
        effective_pid = listening_pids[0] if listening_pids else launcher_pid
        write_json_atomic(
            _monitor_daemon_meta_path(paths, args.port),
            {
                "pid": effective_pid,
                "launcher_pid": launcher_pid,
                "launch_method": launch_method,
                "host": args.host,
                "port": args.port,
                "url": url,
                "no_api": no_api,
                "windowless": "pythonw" in daemon_py.name.lower(),
                "executable": str(daemon_py),
                "started_at": now_iso(),
                "log_file": str(log_file),
            },
        )
        mode_txt = "无窗口 pythonw.exe" if "pythonw" in daemon_py.name.lower() else daemon_py.name
        method_zh = {
            "wmi_breakaway": "WMI 独立脱离常驻（绝不随终端关闭掉线）",
            "popen_breakaway": "Job Breakaway 独立常驻",
            "popen_detached": "Detached 后台常驻",
            "posix_setsid": "setsid 后台常驻",
        }.get(launch_method, launch_method)
        print(f"[colab-pilot] 全中文监控面板已在后台常驻启动：{url}（PID={effective_pid}，模式={mode_txt}，方式={method_zh}）")
        print(f"[colab-pilot] 历史曲线持久化目录：{paths['monitor_usage_log']}")
        print(f"[colab-pilot] 如需停止后台面板，请运行：colab-pilot monitor --stop --port {args.port}")
        if args.open_browser:
            import webbrowser

            webbrowser.open(url)
        return EXIT_OK

    if subcmd == "serve" and args.open_browser:
        cmd.append("--open")

    if subcmd == "serve":
        print(f"[colab-pilot] 正在启动本地全中文显卡与算力监控面板：{url}")
        print(f"[colab-pilot] 数据与日志隔离目录：{paths['runtime']}（按 Ctrl-C 退出）")

    try:
        proc = subprocess.run(cmd, env=env)
        return proc.returncode
    except KeyboardInterrupt:
        return EXIT_OK


# ---------------------------------------------------------------------------
# V4 Orphan Session Adoption & Runtime Proxy Token Auto-Refresh
# ---------------------------------------------------------------------------


def _enum_name_str(val: Any, default: str = "") -> str:
    if val is None:
        return default
    name = getattr(val, "name", None)
    if isinstance(name, str) and name:
        return name.upper()
    v = getattr(val, "value", None)
    if isinstance(v, str) and v:
        return v.upper()
    return str(val).upper()


def _fetch_live_listed_assignments(
    *,
    root_dir: Path | None = None,
    client: Any | None = None,
    env: dict[str, str] | None = None,
) -> list[Any]:
    """Fetch live ``ListedAssignment`` objects from Google Colab (with isolated env & token refresh)."""
    if client is not None:
        return list(client.list_assignments() or [])

    paths = ensure_runtime_dirs(root_dir)
    iso_env = env if env is not None else build_isolated_env(root_dir)
    saved = {k: os.environ.get(k) for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "COLAB_PILOT_AUTH_DIR")}
    try:
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "COLAB_PILOT_AUTH_DIR"):
            if k in iso_env:
                os.environ[k] = iso_env[k]
        creds, _, err = ensure_fresh_credentials(paths["auth"], min_ttl_seconds=120)
        if creds is None:
            raise RuntimeError(redact_secrets(err or "尚未绑定或无法刷新 Google Colab OAuth2 凭证。"))
        from colab_cli.client import Client, Prod
        from google.auth.transport import requests as google_requests

        session = google_requests.AuthorizedSession(creds)
        api_client = Client(Prod(), session)
        return list(api_client.list_assignments() or [])
    finally:
        for k, prev in saved.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev


def _extract_proxy_fields(assignment: Any) -> tuple[str | None, str | None, datetime.datetime | None]:
    proxy_info = (
        assignment.get("runtime_proxy_info")
        if isinstance(assignment, dict)
        else getattr(assignment, "runtime_proxy_info", None)
    )
    if proxy_info is None:
        return None, None, None
    if isinstance(proxy_info, dict):
        tok = proxy_info.get("token")
        url = proxy_info.get("url")
        exp = proxy_info.get("token_expires_at")
        if isinstance(exp, str):
            try:
                exp = datetime.datetime.fromisoformat(exp.replace("Z", "+00:00"))
            except Exception:
                exp = None
        elif exp is None and isinstance(proxy_info.get("token_expires_in_seconds"), (int, float)):
            exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
                seconds=float(proxy_info["token_expires_in_seconds"])
            )
        return tok, url, exp

    tok = getattr(proxy_info, "token", None)
    url = getattr(proxy_info, "url", None)
    exp = None
    if hasattr(proxy_info, "expires_at") and callable(proxy_info.expires_at):
        try:
            exp = proxy_info.expires_at()
        except Exception:
            exp = None
    elif hasattr(proxy_info, "token_expires_at"):
        exp = getattr(proxy_info, "token_expires_at")
    return tok, url, exp


def _extract_assignment_meta(assignment: Any) -> dict[str, Any]:
    if isinstance(assignment, dict):
        return {
            "endpoint": str(assignment.get("endpoint") or "").strip(),
            "accelerator": _enum_name_str(assignment.get("accelerator"), "NONE"),
            "variant": _enum_name_str(assignment.get("variant"), "GPU"),
            "machine_shape": _enum_name_str(assignment.get("machine_shape"), "STANDARD"),
        }
    return {
        "endpoint": str(getattr(assignment, "endpoint", "") or "").strip(),
        "accelerator": _enum_name_str(getattr(assignment, "accelerator", None), "NONE"),
        "variant": _enum_name_str(getattr(assignment, "variant", None), "GPU"),
        "machine_shape": _enum_name_str(getattr(assignment, "machine_shape", None), "STANDARD"),
    }


def adopt_orphan_session(
    *,
    endpoint: str | None = None,
    gpu: str | None = None,
    session_name: str | None = None,
    root_dir: Path | None = None,
    client: Any | None = None,
    list_assignments_fn: Callable[[], list[Any]] | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Adopt a live cloud Colab assignment (orphan/browser-created GPU) into local ``sessions.json``.

    Once adopted, ``colab-pilot job submit``, ``probe``, ``files``, ``transfer-drive``,
    and ``stop`` all work seamlessly against this session as a first-class managed instance.
    """
    from colab_cli.state import SessionState, StateStore

    paths = ensure_runtime_dirs(root_dir)
    if is_c_drive_path(paths["colab_sessions"]):
        raise RuntimeError(f"Zero-C-drive policy violation: sessions.json={paths['colab_sessions']}")

    assignments = (
        list(list_assignments_fn() or [])
        if list_assignments_fn is not None
        else _fetch_live_listed_assignments(root_dir=root_dir, client=client, env=env)
    )
    if not assignments:
        raise LookupError("当前云端没有在线的 Colab 实例可供收编。")

    store = StateStore(str(paths["colab_sessions"]))
    existing_map = store.list()
    existing_by_ep = {st.endpoint: name for name, st in existing_map.items() if st.endpoint}

    req_ep = (endpoint or "").strip()
    req_gpu = (gpu or "").strip().upper()

    chosen_raw = None
    chosen_meta: dict[str, Any] | None = None

    if req_ep:
        for item in assignments:
            meta = _extract_assignment_meta(item)
            if meta["endpoint"] == req_ep:
                chosen_raw = item
                chosen_meta = meta
                break
        if chosen_raw is None:
            raise LookupError(f"未在云端在线实例中找到 endpoint={req_ep}。")
    else:
        # Prefer untracked orphan assignments first, matching requested GPU if specified
        untracked = []
        tracked = []
        for item in assignments:
            meta = _extract_assignment_meta(item)
            if not meta["endpoint"]:
                continue
            if req_gpu and meta["accelerator"] != req_gpu:
                continue
            if meta["endpoint"] in existing_by_ep:
                tracked.append((item, meta))
            else:
                untracked.append((item, meta))
        pool = untracked or tracked
        if not pool:
            hint = f"（筛选卡型 {req_gpu}）" if req_gpu else ""
            raise LookupError(f"未找到可收编的在线云端实例{hint}。")
        chosen_raw, chosen_meta = pool[0]

    assert chosen_raw is not None and chosen_meta is not None
    tok, url, exp = _extract_proxy_fields(chosen_raw)
    if not tok or not url:
        raise RuntimeError(
            f"实例 {chosen_meta['endpoint']} 缺少 runtimeProxyInfo 代理凭证，暂时无法收编接管。"
        )

    ep = chosen_meta["endpoint"]
    acc = chosen_meta["accelerator"]
    already_tracked = ep in existing_by_ep
    if session_name and session_name.strip():
        final_name = session_name.strip()
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", final_name):
            raise ValueError("自定义会话名称仅支持字母、数字、下划线和连字符（最长 64 字符）。")
    elif already_tracked:
        final_name = existing_by_ep[ep]
    else:
        acc_slug = "cpu" if acc == "NONE" else acc.lower()
        ep_clean = re.sub(r"[^A-Za-z0-9]", "", ep).lower()
        suffix = ep_clean[-6:] if len(ep_clean) >= 6 else uuid.uuid4().hex[:6]
        final_name = f"host-{acc_slug}-{suffix}"
        if final_name in existing_map and existing_map[final_name].endpoint != ep:
            final_name = f"host-{acc_slug}-{uuid.uuid4().hex[:6]}"

    prev = existing_map.get(final_name)
    state_obj = SessionState(
        name=final_name,
        token=tok,
        url=url,
        endpoint=ep,
        token_expires_at=exp,
        variant=chosen_meta["variant"],
        accelerator=acc,
        machine_shape=chosen_meta["machine_shape"],
        kernel_id=prev.kernel_id if (prev and prev.endpoint == ep) else None,
        session_id=prev.session_id if (prev and prev.endpoint == ep) else None,
        last_execution=prev.last_execution if (prev and prev.endpoint == ep) else None,
        running=prev.running if (prev and prev.endpoint == ep) else None,
    )
    store.add(state_obj)

    return {
        "ok": True,
        "already_tracked": already_tracked,
        "session": final_name,
        "endpoint": ep,
        "accelerator": acc,
        "variant": chosen_meta["variant"],
        "machine_shape": chosen_meta["machine_shape"],
        "token_expires_at": exp.isoformat() if isinstance(exp, datetime.datetime) else None,
    }


def refresh_session_proxy_token(
    session_or_endpoint: str,
    *,
    root_dir: Path | None = None,
    client: Any | None = None,
    list_assignments_fn: Callable[[], list[Any]] | None = None,
    env: dict[str, str] | None = None,
    min_ttl_seconds: int = 600,
) -> dict[str, Any]:
    """Refresh ``runtimeProxyInfo`` token & URL in ``sessions.json`` before executing remote commands.

    Prevents HTTP 401/403 proxy token expiry after ~1 hour on adopted/long-running sessions.
    """
    from colab_cli.state import StateStore

    target = (session_or_endpoint or "").strip()
    if not target:
        return {"refreshed": False, "reason": "empty_target"}

    paths = ensure_runtime_dirs(root_dir)
    store = StateStore(str(paths["colab_sessions"]))
    existing = store.list()

    matched_state = existing.get(target)
    if matched_state is None:
        for st in existing.values():
            if st.endpoint == target:
                matched_state = st
                break
    if matched_state is None:
        return {"refreshed": False, "reason": "session_not_tracked"}

    try:
        assignments = (
            list(list_assignments_fn() or [])
            if list_assignments_fn is not None
            else _fetch_live_listed_assignments(root_dir=root_dir, client=client, env=env)
        )
    except Exception as exc:
        return {"refreshed": False, "reason": "fetch_failed", "error": redact_secrets(str(exc))}

    for item in assignments:
        meta = _extract_assignment_meta(item)
        if meta["endpoint"] != matched_state.endpoint:
            continue
        tok, url, exp = _extract_proxy_fields(item)
        if not tok or not url:
            return {"refreshed": False, "reason": "missing_proxy_info", "session": matched_state.name}

        needs_update = (
            tok != matched_state.token
            or url != matched_state.url
            or matched_state.token_expires_at is None
        )
        if not needs_update and isinstance(matched_state.token_expires_at, datetime.datetime):
            now_utc = datetime.datetime.now(datetime.timezone.utc)
            exp_dt = matched_state.token_expires_at
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
            if (exp_dt - now_utc).total_seconds() <= float(min_ttl_seconds):
                needs_update = True

        if needs_update:
            updated = matched_state.model_copy(
                update={
                    "token": tok,
                    "url": url,
                    "token_expires_at": exp,
                    "accelerator": meta["accelerator"] or matched_state.accelerator,
                    "machine_shape": meta["machine_shape"] or matched_state.machine_shape,
                }
            )
            store.add(updated)
            return {
                "refreshed": True,
                "session": updated.name,
                "endpoint": updated.endpoint,
                "token_expires_at": exp.isoformat() if isinstance(exp, datetime.datetime) else None,
            }
        return {
            "refreshed": False,
            "reason": "still_fresh",
            "session": matched_state.name,
            "endpoint": matched_state.endpoint,
        }

    return {
        "refreshed": False,
        "reason": "endpoint_not_online",
        "session": matched_state.name,
        "endpoint": matched_state.endpoint,
    }


def cmd_adopt(args: argparse.Namespace) -> int:
    paths = ensure_runtime_dirs()
    env = build_isolated_env()
    _silent_refresh_in_isolated_env(paths, env)
    try:
        info = adopt_orphan_session(
            endpoint=args.endpoint,
            gpu=args.gpu,
            session_name=args.session,
            root_dir=paths["root"],
            env=env,
        )
    except Exception as exc:
        msg = redact_secrets(str(exc))
        if args.json:
            print(json.dumps({"ok": False, "error": msg}, indent=2, ensure_ascii=False))
        else:
            print(f"[colab-pilot] 收编孤儿实例失败：{msg}", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        print(json.dumps(redact_obj(info), indent=2, ensure_ascii=False))
    else:
        action_txt = "已刷新并同步" if info["already_tracked"] else "已成功收编接管"
        print("=" * 66)
        print(f"  Colab Local Pilot — 云端显卡{action_txt}")
        print("=" * 66)
        print(f"  本地会话名 : {info['session']}")
        print(f"  云端端点   : {info['endpoint']}")
        print(f"  显卡规格   : {info['accelerator']} ({info['machine_shape']})")
        print(f"  凭证过期于 : {info.get('token_expires_at') or '自动续鲜保护中'}")
        print("  后续可直接 : colab-pilot job submit -s " + info["session"] + " ...")
        print("=" * 66)
    return EXIT_OK


def cmd_host_bundle(args: argparse.Namespace) -> int:
    from colab_pilot_relay import (
        DEFAULT_HOST_BUNDLE_DIR,
        build_host_bundle,
        get_local_extension_version,
        load_ota_release_meta,
        load_relay_config,
        publish_host_extension_release,
    )

    paths = ensure_runtime_dirs()
    env = build_isolated_env()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
        if k in env:
            os.environ[k] = env[k]

    do_build = bool(getattr(args, "build", False))
    do_publish = bool(getattr(args, "publish", False))

    if do_build:
        try:
            res = build_host_bundle(
                root_dir=paths["root"],
                output_dir=args.output,
                init_github=not args.offline,
                publish_ota=(do_publish and not args.offline),
            )
        except Exception as exc:
            msg = redact_secrets(str(exc))
            if args.json:
                print(json.dumps({"ok": False, "error": msg}, indent=2, ensure_ascii=False))
            else:
                print(f"[colab-pilot] 生成主机代开卡一键安装包失败：{msg}", file=sys.stderr)
            return EXIT_ERROR

        if args.json:
            print(json.dumps(redact_obj(res), indent=2, ensure_ascii=False))
        else:
            print("=" * 68)
            print(f"  Colab Local Pilot V{res.get('version', '4.3.0')} — 主机真 Chrome 代开卡一键安装包已生成")
            print("=" * 68)
            print(f"  傻瓜包目录 : {res['output_dir']}")
            print(f"  一键安装   : {res['installer_cmd']}")
            print(f"  全自动OTA  : {res['enable_ota_cmd']}")
            print(f"  扩展目录   : {res['extension_dir']}")
            print(f"  私人中继仓 : {res['repo']} (孤儿分支: {res['branch']})")
            if res.get("github_branch"):
                gb = res["github_branch"]
                print(f"  分支初始化 : {'新建孤儿分支成功' if gb.get('created') else '孤儿分支已就绪'} (sha={str(gb.get('sha') or '')[:10]})")
            if res.get("ota_publish"):
                op = res["ota_publish"]
                print(
                    f"  云端OTA发布: v{op['version']} 已签名推送至 {op['path']} "
                    f"(sha={str(op.get('sha') or '')[:10]}, sig={op.get('sig_prefix')}...)"
                )
            print("  零泄漏确认 : 真实 Token 仅写入 _runtime/auth/ 与上述本地主机包，云端发布包与 Git 仓库零密钥！")
            print("=" * 68)
        return EXIT_OK

    if do_publish:
        if args.offline:
            err_msg = "--publish 需要联网推送至私有 pilot-host-relay 分支，不能与 --offline 同用。"
            if args.json:
                print(json.dumps({"ok": False, "error": err_msg}, indent=2, ensure_ascii=False))
            else:
                print(f"[colab-pilot] {err_msg}", file=sys.stderr)
            return EXIT_ERROR
        try:
            pub = publish_host_extension_release(root_dir=paths["root"])
        except Exception as exc:
            msg = redact_secrets(str(exc))
            if args.json:
                print(json.dumps({"ok": False, "error": msg}, indent=2, ensure_ascii=False))
            else:
                print(f"[colab-pilot] 云端 OTA 发布失败：{msg}", file=sys.stderr)
            return EXIT_ERROR

        if args.json:
            print(json.dumps(redact_obj(pub), indent=2, ensure_ascii=False))
        else:
            print("=" * 68)
            print(f"  Colab Local Pilot — 主机扩展云端 OTA v{pub['version']} 发布成功")
            print("=" * 68)
            print(f"  目标中继仓 : {pub['repo']} (孤儿分支: {pub['branch']})")
            print(f"  发布清单   : {pub['path']} ({len(pub['files'])} 个脱敏文件，绝不含 relay_config.json)")
            print(f"  HMAC 签名  : sha256:{pub['sig_prefix']}... (sha={str(pub.get('sha') or '')[:10]})")
            print("  自动升级   : 已开启主机 OTA 守护的电脑将在 1~2 分钟内自动写盘并无感热重载！")
            print("=" * 68)
        return EXIT_OK

    cfg = load_relay_config(paths["root"])
    ota_meta = load_ota_release_meta(paths["root"])
    out_dir = Path(args.output).resolve() if args.output else DEFAULT_HOST_BUNDLE_DIR.resolve()
    info = {
        "configured": cfg is not None,
        "local_extension_version": get_local_extension_version(paths["root"]),
        "ota_published_version": ota_meta.get("version") if isinstance(ota_meta, dict) else None,
        "ota_published_at": ota_meta.get("published_at") if isinstance(ota_meta, dict) else None,
        "repo": cfg["repo"] if cfg else None,
        "branch": cfg["branch"] if cfg else "pilot-host-relay",
        "bundle_dir": str(out_dir),
        "bundle_ready": (out_dir / "chrome_extension" / "relay_config.json").is_file()
        and (out_dir / "一键安装主机代开卡助手.cmd").is_file(),
        "ota_installer_ready": (out_dir / "一键开启主机全自动云端更新.cmd").is_file()
        and (out_dir / "ota" / "host_ota_updater.ps1").is_file(),
    }
    if args.json:
        print(json.dumps(redact_obj(info), indent=2, ensure_ascii=False))
    else:
        print(
            f"[colab-pilot] 主机中继配置={'已就绪' if info['configured'] else '未初始化'} | "
            f"本地扩展=v{info['local_extension_version']} | "
            f"云端OTA={('v' + str(info['ota_published_version'])) if info['ota_published_version'] else '未发布'} | "
            f"仓库={info['repo'] or '-'} ({info['branch']}) | "
            f"傻瓜包={'已生成' if info['bundle_ready'] else '未生成'} -> {info['bundle_dir']}"
        )
    return EXIT_OK


def cmd_mount_drive(args: argparse.Namespace) -> int:
    from colab_pilot_relay import GitHubRelayClient, load_relay_config, request_host_mount_drive

    paths = ensure_runtime_dirs()
    env = build_isolated_env()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
        if k in env:
            os.environ[k] = env[k]

    session_name = (getattr(args, "session", None) or "").strip() or None
    wait_sec = max(0.0, min(180.0, float(getattr(args, "wait_sec", 55.0))))
    no_wait = bool(getattr(args, "no_wait", False))
    force = bool(getattr(args, "force", False))

    cfg = load_relay_config(paths["root"])
    if cfg is None:
        err = {"ok": False, "error": "尚未初始化主机私人加密中继配置，请先运行 colab-pilot host-bundle --build。"}
        if args.json:
            print(json.dumps(err, indent=2, ensure_ascii=False))
        else:
            print(f"[colab-pilot] {err['error']}", file=sys.stderr)
        return EXIT_ERROR

    client = GitHubRelayClient.from_config(cfg)
    req = request_host_mount_drive(
        root_dir=paths["root"],
        relay_client=client,
        require_host_online=not force,
    )
    if not req.get("dispatched"):
        if args.json:
            print(json.dumps(redact_obj(req), indent=2, ensure_ascii=False))
        else:
            print(f"[colab-pilot] 无法下发远程挂盘指令：{req.get('message') or req.get('reason')}", file=sys.stderr)
        return EXIT_ERROR

    cmd_id = req["cmd_id"]
    if session_name:
        _silent_refresh_in_isolated_env(paths, env)
        try:
            refresh_session_proxy_token(session_name, root_dir=paths["root"], env=env)
        except Exception:
            pass

    def _check_cloud_ismount() -> bool | None:
        if not session_name:
            return None
        probe = (
            "import json, os, pathlib\n"
            "mp = pathlib.Path('/content/drive')\n"
            "print(json.dumps({'mounted': bool(os.path.ismount(str(mp)) and (mp / 'MyDrive').is_dir())}))\n"
        )
        res = default_subprocess_runner(
            [str(paths["colab_exe"]), "exec", "-s", session_name, "--timeout", "20"],
            env=env,
            input_text=probe,
            timeout=35.0,
        )
        if res.returncode != 0:
            return None
        for ln in reversed((res.stdout or "").splitlines()):
            ln = ln.strip()
            if ln.startswith("{") and ln.endswith("}"):
                try:
                    return bool(json.loads(ln).get("mounted"))
                except Exception:
                    continue
        return None

    host_state: dict[str, Any] = req.get("host_status") or {}
    cloud_mounted: bool | None = None
    settled = False

    if not no_wait and wait_sec > 0:
        deadline = time.monotonic() + wait_sec
        last_cloud_chk = 0.0
        while time.monotonic() < deadline:
            time.sleep(min(3.5, max(0.2, deadline - time.monotonic())))
            try:
                hs, _ = client.read_host_status(use_etag=False)
                host_state = hs
            except Exception:
                hs = host_state
            st_name = str(hs.get("state") or "")
            if hs.get("active_cmd_id") == cmd_id and st_name in (
                "drive_mounted",
                "needs_drive_oauth_click",
                "needs_human_attention",
                "error",
            ):
                settled = True
                if session_name:
                    cloud_mounted = _check_cloud_ismount()
                break
            if session_name and (time.monotonic() - last_cloud_chk) >= 4.0:
                last_cloud_chk = time.monotonic()
                cloud_mounted = _check_cloud_ismount()
                if cloud_mounted is True:
                    settled = True
                    break

    if session_name and cloud_mounted is None:
        cloud_mounted = _check_cloud_ismount()

    host_mounted = bool(
        host_state.get("active_cmd_id") == cmd_id
        and (host_state.get("state") == "drive_mounted" or host_state.get("drive_mounted_in_page"))
    )
    ok_final = bool(cloud_mounted is True or (session_name is None and host_mounted))
    report = {
        "ok": ok_final,
        "cmd_id": cmd_id,
        "session": session_name,
        "settled": settled,
        "cloud_ismount": cloud_mounted,
        "host_state": host_state.get("state"),
        "host_extension_version": host_state.get("extension_version"),
        "drive_mount_attempted": host_state.get("drive_mount_attempted"),
        "drive_mounted_in_page": host_state.get("drive_mounted_in_page"),
        "drive_mount_reason": host_state.get("drive_mount_reason"),
        "drive_mount_saved": host_state.get("drive_mount_saved"),
        "pinned_notebook_short": host_state.get("pinned_notebook_short"),
        "last_message": host_state.get("last_message"),
    }

    if args.json:
        print(json.dumps(redact_obj(report), indent=2, ensure_ascii=False))
    else:
        print("=" * 68)
        print("  Colab Local Pilot V4.7.0 — 远程主机页内自动挂云盘 (mount-drive)")
        print("=" * 68)
        print(f"  指令编号     : {cmd_id} (主机扩展 v{report['host_extension_version'] or '?'})")
        if session_name:
            print(f"  目标会话     : {session_name} (云端 ismount={cloud_mounted})")
        print(f"  主机回传状态 : {report['host_state']} (页内已挂={report['drive_mounted_in_page']}, 已保存笔记={report['drive_mount_saved']})")
        print(f"  状态说明     : {report['last_message'] or '-'}")
        print("=" * 68)
    return EXIT_OK if (ok_final or no_wait) else EXIT_ERROR


def cmd_stop(args: argparse.Namespace) -> int:
    paths = ensure_runtime_dirs()
    env = build_isolated_env()
    _silent_refresh_in_isolated_env(paths, env)

    if args.all_sessions and args.session:
        print("[colab-pilot] 错误：--all 与 --session 不能同时传入。", file=sys.stderr)
        return 2

    cmd = [str(paths["colab_exe"]), "stop"]
    if args.all_sessions:
        cmd.append("--all")
    elif args.session:
        cmd += ["-s", args.session]

    res = default_subprocess_runner(cmd, env=env, timeout=60.0)
    out = redact_secrets((res.stdout or "") + (res.stderr or "")).strip()
    if out:
        print(out)
    return res.returncode


def cmd_colab_passthrough(args: argparse.Namespace) -> int:
    paths = ensure_runtime_dirs()
    env = build_isolated_env()
    _silent_refresh_in_isolated_env(paths, env)
    forward = list(args.colab_args)
    if forward and forward[0] == "--":
        forward = forward[1:]
    proc = subprocess.run([str(paths["colab_exe"]), *forward], env=env)
    return proc.returncode


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="colab-pilot",
        description=(
            "Colab Local Pilot — 零 C 盘隔离的本机直连 Colab 控制台、"
            "显卡/算力监管面板与防封号温和蹲卡工具"
        ),
    )
    parser.add_argument("--version", action="version", version=f"colab-pilot {PILOT_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    # doctor
    p_doc = sub.add_parser("doctor", help="检查 _runtime 零 C 盘隔离、代理、官方 CLI、监控面板与登录态")
    p_doc.add_argument("--json", action="store_true", help="以 JSON 格式输出体检结果")
    p_doc.set_defaults(func=cmd_doctor)

    # login
    p_login = sub.add_parser("login", help="跨设备复制授权链接与授权码绑定主号（不弹本机默认浏览器）")
    p_login.add_argument("--logout", action="store_true", help="注销并清除隔离目录中的本地 OAuth 凭证")
    p_login.add_argument("--whoami", action="store_true", help="查看当前已绑定凭证对应的账号与权限范围")
    p_login.add_argument("--force", action="store_true", help="强制重新发起 OAuth2 授权（补全遗漏权限或切换主号）")
    p_login.set_defaults(func=cmd_login)

    # status
    p_status = sub.add_parser("status", help="一键查看当前活跃显卡会话、运行时状态与算力点余额")
    p_status.add_argument("-s", "--session", default=None, help="可选：指定会话名称")
    p_status.add_argument("--json", action="store_true", help="输出结构化 JSON 状态报告")
    p_status.set_defaults(func=cmd_status)

    # watch
    p_watch = sub.add_parser(
        "watch",
        help="防封号温和蹲卡 + nvidia-smi 物理显卡核验 + 防降级秒退 + 跑完自动退卡守卫",
    )
    p_watch.add_argument(
        "--gpu",
        required=True,
        choices=SUPPORTED_GPUS,
        type=str.upper,
        help=f"主目标 GPU 型号（支持：{', '.join(SUPPORTED_GPUS)}）",
    )
    p_watch.add_argument(
        "--fallback",
        default=None,
        choices=SUPPORTED_GPUS,
        type=str.upper,
        help="可选：主目标连续缺卡后的备选 GPU 型号（例如 --fallback L4）",
    )
    p_watch.add_argument(
        "--fallback-after",
        type=int,
        default=3,
        help="主目标连续缺卡多少次后切换尝试 --fallback（默认 3）",
    )
    p_watch.add_argument(
        "--high-mem",
        action="store_true",
        help="申请高内存机型（仅 A100 与 T4 支持；H100/L4/G4 自带固定大内存，传入时自动防呆切标准档）",
    )
    p_watch.add_argument("-s", "--session", default=None, help="自定义会话名称（默认自动生成）")
    p_watch.add_argument(
        "--min-interval-sec",
        type=int,
        default=None,
        help=f"每轮随机等待的最短秒数（防封号安全下限 >= {MIN_WATCH_INTERVAL_SEC}s，默认 {DEFAULT_WATCH_MIN_INTERVAL_SEC}s）",
    )
    p_watch.add_argument(
        "--max-interval-sec",
        type=int,
        default=None,
        help=f"每轮随机等待的最长秒数（默认 {DEFAULT_WATCH_MAX_INTERVAL_SEC}s，自动保证 >= 最短 + 10s）",
    )
    p_watch.add_argument(
        "--interval-sec",
        type=int,
        default=None,
        help="兼容旧参数：未指定时默认 120~180s 随机；传自定义值 X 时在 [max(120, X-30), max(150, X+30)] 随机浮动",
    )
    p_watch.add_argument("--max-attempts", type=int, default=30, help="最大尝试次数（默认 30）")
    p_watch.add_argument("--exec", dest="exec_script", default=None, help="抢到真卡后自动执行的本地 .py/.ipynb 脚本")
    p_watch.add_argument(
        "--exec-timeout",
        type=float,
        default=86400.0,
        help="执行脚本时的无输出超时秒数（默认 86400，0 表示无限制）",
    )
    p_watch.add_argument(
        "--download",
        action="append",
        default=[],
        metavar="REMOTE:LOCAL",
        help="任务结束后自动取回产物（可重复传入，LOCAL 严禁指向 C 盘）",
    )
    p_watch.add_argument("--auto-stop", action="store_true", help="脚本执行完毕后无论成功失败自动退卡释放实例")
    p_watch.add_argument(
        "--desktop-notify",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="抢到真卡通过物理核验后弹出 Windows 桌面置顶提醒（默认开启，可 --no-desktop-notify 关闭）",
    )
    p_watch.add_argument(
        "--channel",
        default="auto",
        choices=("auto", "host_chrome", "cli"),
        help="抢卡通道：auto（默认，主机 Chrome 在线优先走零风控 host_chrome，离线时仅 T4 自动回退 cli）/ host_chrome / cli",
    )
    p_watch.add_argument(
        "--wait-queue",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="多工作窗口并发抢卡时是否优雅排队等待抢卡锁（默认开启，可 --no-wait-queue 忙时立即返回）",
    )
    p_watch.add_argument(
        "--monitor-port",
        type=int,
        default=DEFAULT_MONITOR_PORT,
        help=f"本机监控面板端口（默认 {DEFAULT_MONITOR_PORT}）",
    )
    p_watch.add_argument("--json", action="store_true", help="结果输出干净 JSON 至 stdout（过程日志走 stderr，便于 AI 解析 session）")
    p_watch.add_argument("--dry-run", action="store_true", help="仅校验参数、限速保护并探测通道状态，不连云端")
    p_watch.set_defaults(func=cmd_watch)

    # acquire (V4.8.0 AI shortcut alias for watch with --channel auto --no-desktop-notify)
    p_acq = sub.add_parser(
        "acquire",
        help="AI 专用快捷抢卡命令（默认走主机真 Chrome 零风控通道 + 备选降级 + 多窗口排队锁 + 不弹置顶大窗）",
    )
    p_acq.add_argument("--gpu", required=True, choices=SUPPORTED_GPUS, type=str.upper, help=f"主目标 GPU 型号（{', '.join(SUPPORTED_GPUS)}）")
    p_acq.add_argument("--fallback", default=None, choices=SUPPORTED_GPUS, type=str.upper, help="可选：主目标连续缺卡后的备选 GPU 型号（如 L4）")
    p_acq.add_argument("--fallback-after", type=int, default=3, help="主目标连续缺卡多少次后切换备选 GPU（默认 3）")
    p_acq.add_argument("--high-mem", action="store_true", help="申请高内存机型（仅 A100 与 T4 支持；H100/L4/G4 自动防呆切标准档）")
    p_acq.add_argument("-s", "--session", default=None, help="可选：自定义会话名称（仅 cli 通道生效）")
    p_acq.add_argument("--channel", default="auto", choices=("auto", "host_chrome", "cli"), help="抢卡通道（默认 auto）")
    p_acq.add_argument("--min-interval-sec", type=int, default=None, help=f"每轮随机等待最短秒数（下限 >= {MIN_WATCH_INTERVAL_SEC}s）")
    p_acq.add_argument("--max-interval-sec", type=int, default=None, help=f"每轮随机等待最长秒数（默认 {DEFAULT_WATCH_MAX_INTERVAL_SEC}s）")
    p_acq.add_argument("--interval-sec", type=int, default=None, help="兼容旧间隔参数")
    p_acq.add_argument("--max-attempts", type=int, default=30, help="最大尝试次数（默认 30）")
    p_acq.add_argument("--desktop-notify", action=argparse.BooleanOptionalAction, default=False, help="抢到卡后是否弹桌面置顶窗（acquire 默认关闭）")
    p_acq.add_argument("--wait-queue", action=argparse.BooleanOptionalAction, default=True, help="多工作窗口并发抢卡时自动排队等待抢卡锁（默认开启）")
    p_acq.add_argument("--monitor-port", type=int, default=DEFAULT_MONITOR_PORT, help=f"本机监控面板端口（默认 {DEFAULT_MONITOR_PORT}）")
    p_acq.add_argument("--dry-run", action="store_true", help="仅干跑自检参数与主机在线态，不真开卡")
    p_acq.add_argument("--json", action="store_true", help="输出干净 JSON 至 stdout（过程日志走 stderr）")
    p_acq.set_defaults(func=cmd_acquire)

    # monitor
    p_mon = sub.add_parser("monitor", help="启动本地全中文可视化显卡与算力监管 Web 面板")
    p_mon.add_argument("--port", type=int, default=DEFAULT_MONITOR_PORT, help=f"监听端口（默认 {DEFAULT_MONITOR_PORT}）")
    p_mon.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1）")
    p_mon.add_argument("--interval", type=int, default=60, help="向 Colab 拉取算力指标的间隔秒数（最小 60）")
    p_mon.add_argument("--no-api", action="store_true", help="纯离线只读模式（仅读取本地会话与日志）")
    p_mon.add_argument("--open", dest="open_browser", action="store_true", help="启动后自动打开本机浏览器访问面板")
    p_mon.add_argument("--status", dest="status_only", action="store_true", help="仅在终端打印一次中文监控摘要并退出")
    p_mon.add_argument("--daemon", action="store_true", help="在后台以无黑框 pythonw.exe 常驻启动中文监控面板并立即返回")
    p_mon.add_argument("--foreground-quiet", action="store_true", help="静默前台模式（供 pythonw.exe 开机自启使用，日志写往 _runtime\\logs）")
    p_mon.add_argument("--stop", dest="stop_daemon", action="store_true", help="停止在指定端口运行的后台中文监控面板")
    p_mon.set_defaults(func=cmd_monitor)

    # autostart
    p_auto = sub.add_parser("autostart", help="管理 Windows 开机无黑框静默自启（HKCU Run + pythonw.exe，免 UAC 零 C 盘写入）")
    auto_grp = p_auto.add_mutually_exclusive_group()
    auto_grp.add_argument("--enable", action="store_true", help="启用开机无黑框静默自启")
    auto_grp.add_argument("--disable", action="store_true", help="关闭开机自启")
    auto_grp.add_argument("--status", action="store_true", help="查看当前开机自启状态（默认）")
    p_auto.add_argument("--port", type=int, default=DEFAULT_MONITOR_PORT, help=f"监控端口（默认 {DEFAULT_MONITOR_PORT}）")
    p_auto.add_argument("--json", action="store_true", help="以 JSON 格式输出状态")
    p_auto.set_defaults(func=cmd_autostart)

    # job (cloud offline training + dual storage split)
    p_job = sub.add_parser("job", help="本机代码打包直传 + 云端脱机守护训练 + 共享云盘/GitHub 双分流（本地 0 占用）")
    job_sub = p_job.add_subparsers(dest="job_cmd", required=True)

    p_jsub = job_sub.add_parser("submit", help="一条龙全自动抢卡（默认走主机 Chrome）+ 自动挂网盘 + 投递脱机训练（本机关机/断网照跑）")
    p_jsub.add_argument("--gpu", default="A100", choices=SUPPORTED_GPUS, type=str.upper, help="目标显卡型号（默认 A100）")
    p_jsub.add_argument("--fallback", default=None, choices=SUPPORTED_GPUS, type=str.upper, help="可选备选卡型（如 L4）")
    p_jsub.add_argument("--fallback-after", type=int, default=3, help="未传 --session 时，主卡连续缺卡多少轮切换备选卡（默认 3）")
    p_jsub.add_argument(
        "--high-mem",
        action="store_true",
        help="申请高内存机型（仅 A100 与 T4 支持；H100/L4/G4 自动防呆切标准档）",
    )
    p_jsub.add_argument("--session", "-s", default=None, help="可选：复用已有云端会话名（省略时自动走 --channel 抢卡+挂盘一条龙）")
    p_jsub.add_argument(
        "--channel",
        default="auto",
        choices=("auto", "host_chrome", "cli"),
        help="未传 --session 时的全自动抢卡通道（默认 auto，主机 Chrome 在线优先走零风控 host_chrome）",
    )
    p_jsub.add_argument("--max-attempts", type=int, default=30, help="未传 --session 时的最大抢卡尝试轮数（默认 30）")
    p_jsub.add_argument("--min-interval-sec", type=int, default=None, help=f"每轮随机等待最短秒数（默认 {DEFAULT_WATCH_MIN_INTERVAL_SEC}s）")
    p_jsub.add_argument("--max-interval-sec", type=int, default=None, help=f"每轮随机等待最长秒数（默认 {DEFAULT_WATCH_MAX_INTERVAL_SEC}s）")
    p_jsub.add_argument(
        "--desktop-notify",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="抢到卡时是否弹 Windows 置顶大窗提醒（AI 后台作业默认 --no-desktop-notify，:8765 网页仍有状态）",
    )
    p_jsub.add_argument(
        "--wait-queue",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="多工作窗口并发抢卡时是否优雅排队等待抢卡锁（默认开启）",
    )
    p_jsub.add_argument("--monitor-port", type=int, default=DEFAULT_MONITOR_PORT, help=f"本机监控面板端口（默认 {DEFAULT_MONITOR_PORT}）")
    p_jsub.add_argument("--code-dir", required=True, help="本地项目代码目录路径")
    p_jsub.add_argument("--entry", required=True, help="入口脚本相对路径（如 train.py）")
    p_jsub.add_argument("--drive-dir", default=None, help="重权重/结果包存放的共享 Google Drive 目录（默认 Colab_Shared/<项目名>）")
    p_jsub.add_argument(
        "--no-drive",
        action="store_true",
        help="显式跳过 Google Drive FUSE 自动挂载门禁与云盘同步（仅限纯无云盘短时测试）",
    )
    p_jsub.add_argument(
        "--sync-interval-sec",
        type=int,
        default=300,
        help="训练中途自动增量原子同步产出到共享 Google Drive 的周期秒数（默认 300 秒 / 5 分钟）",
    )
    p_jsub.add_argument("--gh-repo", default=None, help="可选：轻指标/日志同步的 GitHub 仓库（owner/repo）")
    p_jsub.add_argument("--gh-token-env", default=None, help="可选：保存 GitHub PAT 的环境变量名（绝不落盘 .git/config）")
    p_jsub.add_argument("--auto-stop", action="store_true", help="训练结束后双刷盘并自动云端退卡")
    p_jsub.add_argument("--dry-run", action="store_true", help="干跑预检：仅本地打包并校验过滤/脚本生成，不连云端")
    p_jsub.add_argument("--json", action="store_true", help="输出 JSON")
    p_jsub.set_defaults(func=cmd_job)

    p_jst = job_sub.add_parser("status", help="查看脱机作业列表或单个作业云端状态")
    p_jst.add_argument("--job-id", default=None, help="可选：指定作业 ID 拉取远端实时状态")
    p_jst.add_argument("--json", action="store_true", help="输出 JSON")
    p_jst.set_defaults(func=cmd_job)

    p_jlog = job_sub.add_parser("logs", help="拉取云端脱机作业最新训练日志")
    p_jlog.add_argument("--job-id", default=None, help="作业 ID（省略时取最近一个）")
    p_jlog.add_argument("--tail", type=int, default=200, help="查看末尾多少行（默认 200）")
    p_jlog.set_defaults(func=cmd_job)

    # queue (multi-agent GPU borrowing queue)
    p_q = sub.add_parser("queue", help="本地多 Agent 排队借卡队列（基于 _runtime\\queue\\ 文件锁，防止多工作区抢卡冲突）")
    q_sub = p_q.add_subparsers(dest="queue_cmd", required=True)

    p_qa = q_sub.add_parser("add", help="向多 Agent 借卡队列登记一条申请")
    p_qa.add_argument("--agent", required=True, help="发起方 Agent 名称或会话标识")
    p_qa.add_argument("--gpu", default="A100", choices=SUPPORTED_GPUS, type=str.upper, help="申请显卡型号（默认 A100）")
    p_qa.add_argument("--project", default=None, help="所属项目名")
    p_qa.add_argument("--code-dir", default=None, help="可选：关联代码目录")
    p_qa.add_argument("--entry", default=None, help="可选：关联入口脚本")
    p_qa.add_argument("--priority", type=int, default=5, help="优先级 1~10（越大越先排，默认 5）")
    p_qa.add_argument("--note", default=None, help="备注说明")
    p_qa.add_argument("--json", action="store_true", help="输出 JSON")
    p_qa.set_defaults(func=cmd_queue)

    p_ql = q_sub.add_parser("list", help="列出当前多 Agent 借卡队列")
    p_ql.add_argument("--all", dest="all_items", action="store_true", help="包含已取消/已完成项")
    p_ql.add_argument("--json", action="store_true", help="输出 JSON")
    p_ql.set_defaults(func=cmd_queue)

    p_qc = q_sub.add_parser("cancel", help="取消指定 ID 的借卡排队请求")
    p_qc.add_argument("--id", required=True, help="队列项 ID（如 q-xxxxxxxx）")
    p_qc.add_argument("--json", action="store_true", help="输出 JSON")
    p_qc.set_defaults(func=cmd_queue)

    # adopt (V4 orphan session adoption)
    p_adopt = sub.add_parser("adopt", help="将云端孤儿机/浏览器网页开启的显卡一键收编为本机完全受控会话")
    p_adopt.add_argument("--endpoint", default=None, help="可选：指定云端实例 endpoint（如 m-s-xxxx）")
    p_adopt.add_argument("--gpu", default=None, choices=SUPPORTED_GPUS, type=str.upper, help="可选：按卡型筛选待收编实例")
    p_adopt.add_argument("-s", "--session", default=None, help="可选：自定义收编后的本地会话名称")
    p_adopt.add_argument("--json", action="store_true", help="输出 JSON")
    p_adopt.set_defaults(func=cmd_adopt)

    # host-bundle (V4.3 host Chrome extension one-click package builder & cloud OTA publisher)
    p_hb = sub.add_parser("host-bundle", help="初始化 GitHub 孤儿中继分支、生成主机安装包或一键云端 OTA 发布主机插件")
    p_hb.add_argument("--build", action="store_true", help="初始化 pilot-host-relay 孤儿分支并生成主机一键安装包（含全自动 OTA 守护）")
    p_hb.add_argument("--publish", action="store_true", help="将脱敏扩展源码计算 HMAC-SHA256 签名后发布到 pilot-host-relay 私有分支（主机自动热更新）")
    p_hb.add_argument("--status", action="store_true", help="查看当前主机中继配置、本地扩展版本与云端 OTA 状态")
    p_hb.add_argument("--output", default=None, help="可选：自定义安装包输出目录（严禁指向 C 盘，默认 D:\\Orca-main\\主机代开卡一键安装包）")
    p_hb.add_argument("--offline", action="store_true", help="仅本地生成安装包，跳过联网检查/初始化 GitHub 孤儿分支")
    p_hb.add_argument("--json", action="store_true", help="输出 JSON")
    p_hb.set_defaults(func=cmd_host_bundle)

    # mount-drive (V4.7.0 remote host Chrome in-page Google Drive auto-mount & notebook save)
    p_md = sub.add_parser(
        "mount-drive",
        help="遥控在线主机 Chrome 在当前已打开 Colab 标签页内自动点击挂载云端硬盘并保存笔记（绝不重开标签页或断开在线显卡）",
    )
    p_md.add_argument("-s", "--session", default=None, help="可选：同步用云端 os.path.ismount('/content/drive') 验真的会话名")
    p_md.add_argument("--wait-sec", type=float, default=55.0, help="最多等待主机挂盘完成的秒数（默认 55s）")
    p_md.add_argument("--no-wait", action="store_true", help="仅发送指令立即返回，不等待完成")
    p_md.add_argument("--force", action="store_true", help="即使主机心跳超时也强行写入 mount_drive 指令")
    p_md.add_argument("--json", action="store_true", help="输出结构化 JSON 结果")
    p_md.set_defaults(func=cmd_mount_drive)

    # stop
    p_stop = sub.add_parser("stop", help="一键退卡止损，释放指定或全部活跃 Colab 实例")
    p_stop.add_argument("-s", "--session", default=None, help="指定要释放的会话名或 endpoint")
    p_stop.add_argument("--all", dest="all_sessions", action="store_true", help="释放当前账号下全部活跃会话")
    p_stop.set_defaults(func=cmd_stop)

    # colab passthrough
    p_raw = sub.add_parser("colab", help="在零 C 盘隔离环境中透传调用官方 google-colab-cli 任意子命令")
    p_raw.add_argument("colab_args", nargs=argparse.REMAINDER, help="透传给官方 colab CLI 的参数")
    p_raw.set_defaults(func=cmd_colab_passthrough)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
