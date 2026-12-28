#!/usr/bin/env python3
"""Colab Local Pilot — Cloud Offline Training Jobs, Dual-Split Storage & Multi-Agent Queue.

Provides:
  1. Smart local code bundler (``create_code_bundle``) that packs a local directory into
     ``_runtime/tmp/bundle_<job_id>.tar.gz`` while strictly excluding caches, virtualenvs,
     secrets/tokens/env files, and oversized weights (>50 MB).
  2. Self-contained cloud offline daemon generator (``render_remote_daemon_script``) that
     runs detached on the Colab VM (``start_new_session=True``) so training survives local
     network disconnects or PC shutdown, locks HF/PyTorch/TMP caches to ``/content/pilot_cache/``,
     splits heavy checkpoints/archives to shared Google Drive (atomic write + ``os.sync()``)
     and light metrics/logs (<=5 MB) to GitHub (via transient ``http.extraheader`` with zero
     plaintext token persistence), and optionally triggers cloud self-unassign on completion.
  3. Local job manager (``JobManager``) persisting redacted metadata under ``_runtime/jobs/``.
  4. File-locked multi-agent GPU borrowing queue (``QueueManager``) under ``_runtime/queue/``.
"""

from __future__ import annotations

import base64
import datetime
import fnmatch
import json
import os
import re
import tarfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from filelock import FileLock

from colab_pilot_fs import (
    make_atomic_temp_path,
    read_json_safe,
    replace_file_with_retry,
    write_text_atomic,
)

# Lazy imports from colab_pilot are avoided at module import time where circular,
# so we import helpers cleanly when needed or define lightweight constants here.
MAX_BUNDLE_FILE_BYTES = 50 * 1024 * 1024  # 50 MB cap for code upload
MAX_GITHUB_SYNC_BYTES = 5 * 1024 * 1024  # 5 MB cap for lightweight GitHub sync

EXCLUDED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        "_hf_cache",
        "_tmp_cache",
        "_runtime",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".ipynb_checkpoints",
        "dist",
        "build",
    }
)

EXCLUDED_DIR_PREFIXES: tuple[str, ...] = ("sync_repo_",)

EXCLUDED_ALWAYS_PATTERNS: tuple[str, ...] = (
    "*.env",
    ".env",
    ".env.*",
    "*.key",
    "*.pem",
    "*.p12",
    "id_rsa*",
    "id_ed25519*",
    "*.pyc",
    "*.pyo",
    "*.pt",
    "*.pth",
    "*.safetensors",
    "*.ckpt",
    "*.vhdx",
    "*.bin",
)

# Never applied to .py source files or tokenizer* assets (prevents false exclusion of
# arena/tokenizer_utils.py, data_cache/tokenizer_16k.json, token_embed.py, etc.).
EXCLUDED_SECRET_NON_PY_PATTERNS: tuple[str, ...] = (
    "oauth_keyring*.json",
    "*oauth*.json",
    "*secret*.json",
    "*secret*.env",
    "*secret*.txt",
    "*secret*.yaml",
    "*secret*.yml",
    "*secret*.ini",
    "*secret*.cfg",
    "*credentials*.json",
    "*credentials*.env",
    "*credentials*.txt",
    "*client_secret*.json",
    "*pat*.env",
    "*github_sync*.env",
    "*github_token*",
    "*access_token*",
    "*refresh_token*",
    "*api_token*",
    "*auth_token*",
    "*oauth_token*",
    "*_token.txt",
    "*_token.json",
    "token.txt",
    "tokens.txt",
)

EXCLUDED_FILE_PATTERNS: tuple[str, ...] = EXCLUDED_ALWAYS_PATTERNS + EXCLUDED_SECRET_NON_PY_PATTERNS

ACTIVE_JOB_STATES: frozenset[str] = frozenset({"starting", "submitting", "running", "unpacking"})
DEFAULT_DRIVE_SYNC_INTERVAL_SEC = 300
DEFAULT_KERNEL_KEEPALIVE_SEC = 480
DEFAULT_DRIVE_AUTO_MOUNT_WAIT_SEC = 20.0
DEFAULT_DRIVE_AUTO_MOUNT_POLL_SEC = 3.0
DEFAULT_HOST_REMOTE_MOUNT_WAIT_SEC = 55.0
DEFAULT_HOST_REMOTE_MOUNT_POLL_SEC = 4.0

_BINARY_SKIP_CONTENT_SCAN_EXTS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".docx",
        ".doc",
        ".xlsx",
        ".pptx",
        ".zip",
        ".rar",
        ".7z",
        ".gz",
        ".tar",
        ".bz2",
        ".xz",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp4",
        ".mp3",
        ".wav",
        ".parquet",
        ".onnx",
    }
)

_CONTENT_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("google_oauth_access", re.compile(r"ya29\.[A-Za-z0-9._\-]{20,}")),
    ("google_oauth_refresh", re.compile(r"1//[A-Za-z0-9._\-]{20,}")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |)PRIVATE KEY-----")),
)

LIGHT_RESULT_EXTENSIONS: tuple[str, ...] = (
    ".json",
    ".jsonl",
    ".md",
    ".csv",
    ".txt",
    ".png",
    ".log",
)

HEAVY_ARTIFACT_EXTENSIONS: tuple[str, ...] = (
    ".pt",
    ".pth",
    ".safetensors",
    ".ckpt",
    ".bin",
    ".zip",
    ".tar",
    ".gz",
    ".onnx",
    ".parquet",
)

_SAFE_DRIVE_DIR_RE = re.compile(r"^[A-Za-z0-9_\-./\u4e00-\u9fff]+$")
_SAFE_GH_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SAFE_JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _sanitize_slug(name: str, fallback: str = "project") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", name.strip()).strip("_.-")
    return cleaned[:48] or fallback


def validate_drive_dir(drive_dir: str | None, default_proj: str) -> str:
    raw = (drive_dir or "").strip().replace("\\", "/").strip("/")
    if not raw:
        raw = f"Colab_Shared/{_sanitize_slug(default_proj)}"
    if raw.startswith("MyDrive/"):
        raw = raw[len("MyDrive/") :]
    if ".." in raw.split("/") or not _SAFE_DRIVE_DIR_RE.match(raw):
        raise ValueError(f"非法的共享 Google Drive 目录路径：{drive_dir!r}（不能包含 '..' 或特殊字符）")
    return raw


def validate_gh_repo(gh_repo: str | None) -> str | None:
    if not gh_repo or not gh_repo.strip():
        return None
    cleaned = gh_repo.strip()
    if cleaned.startswith("https://github.com/"):
        cleaned = cleaned[len("https://github.com/") :]
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    cleaned = cleaned.strip("/")
    if not _SAFE_GH_REPO_RE.match(cleaned):
        raise ValueError(f"非法的 GitHub 仓库格式：{gh_repo!r}（请使用 owner/repo 格式，如 754717731/my-sync）")
    return cleaned


def _should_exclude_dir(dirname: str) -> str | None:
    low = dirname.lower()
    if dirname in EXCLUDED_DIR_NAMES or low in EXCLUDED_DIR_NAMES:
        return f"excluded_dir:{dirname}"
    for pref in EXCLUDED_DIR_PREFIXES:
        if low.startswith(pref):
            return f"excluded_dir_prefix:{pref}"
    return None


def _is_tokenizer_asset(low_name: str) -> bool:
    """Return True for LLM tokenizer code/vocab assets that must NEVER be mistaken for secret tokens."""
    return low_name.startswith("tokenizer") or "tokenizer" in low_name


def _scan_file_for_secret_content(full_path: Path, file_size: int) -> str | None:
    """Scan small text files (<=2 MB) for live secret tokens/private keys."""
    if file_size <= 0 or file_size > 2 * 1024 * 1024:
        return None
    if full_path.suffix.lower() in _BINARY_SKIP_CONTENT_SCAN_EXTS:
        return None
    try:
        raw = full_path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    text = raw.decode("utf-8", errors="ignore")
    for kind, pattern in _CONTENT_SECRET_PATTERNS:
        if pattern.search(text):
            return f"excluded_secret_content:{kind}"
    return None


def _should_exclude_file(
    rel_posix: str,
    file_size: int,
    max_bytes: int = MAX_BUNDLE_FILE_BYTES,
    *,
    full_path: Path | None = None,
) -> str | None:
    name = Path(rel_posix).name
    low_name = name.lower()
    for pat in EXCLUDED_ALWAYS_PATTERNS:
        if fnmatch.fnmatch(low_name, pat) or fnmatch.fnmatch(name, pat):
            return f"excluded_pattern:{pat}"
    # Never apply filename-based secret/token patterns to Python source code or tokenizer assets.
    if not low_name.endswith(".py") and not _is_tokenizer_asset(low_name):
        for pat in EXCLUDED_SECRET_NON_PY_PATTERNS:
            if fnmatch.fnmatch(low_name, pat) or fnmatch.fnmatch(name, pat):
                return f"excluded_pattern:{pat}"
    if file_size > max_bytes:
        return f"exceeds_max_bytes:{file_size}>{max_bytes}"
    if full_path is not None:
        secret_reason = _scan_file_for_secret_content(full_path, file_size)
        if secret_reason:
            return secret_reason
    return None


@dataclass
class BundleManifest:
    bundle_path: Path
    code_dir: Path
    entry_rel: str
    included_files: list[str]
    skipped_files: list[dict[str, str]]
    total_source_bytes: int
    bundle_size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_path": str(self.bundle_path),
            "code_dir": str(self.code_dir),
            "entry_rel": self.entry_rel,
            "file_count": len(self.included_files),
            "included_preview": self.included_files[:30],
            "skipped_count": len(self.skipped_files),
            "skipped_preview": self.skipped_files[:20],
            "total_source_bytes": self.total_source_bytes,
            "bundle_size_bytes": self.bundle_size_bytes,
        }


def create_code_bundle(
    code_dir: Path | str,
    entry_rel: str,
    output_tar_gz: Path,
    *,
    max_file_bytes: int = MAX_BUNDLE_FILE_BYTES,
) -> BundleManifest:
    """Pack ``code_dir`` into ``output_tar_gz`` excluding caches, secrets, and heavy weights."""
    from colab_pilot import is_c_drive_path

    if is_c_drive_path(output_tar_gz):
        raise RuntimeError(f"Zero-C-drive policy violation: bundle target cannot be on C: ({output_tar_gz})")

    src_root = Path(code_dir).resolve()
    if not src_root.is_dir():
        raise FileNotFoundError(f"本地代码目录不存在：{src_root}")

    entry_norm = entry_rel.strip().replace("\\", "/").lstrip("/")
    if not entry_norm or ".." in entry_norm.split("/"):
        raise ValueError(f"入口脚本路径非法：{entry_rel!r}")
    entry_abs = (src_root / entry_norm).resolve()
    try:
        entry_abs.relative_to(src_root)
    except ValueError as exc:
        raise ValueError(f"入口脚本必须位于代码目录内部：{entry_rel!r}") from exc
    if not entry_abs.is_file():
        raise FileNotFoundError(f"入口脚本不存在：{entry_abs}")

    included: list[str] = []
    skipped: list[dict[str, str]] = []
    total_source_bytes = 0

    output_tar_gz.parent.mkdir(parents=True, exist_ok=True)
    tmp_tar = make_atomic_temp_path(output_tar_gz)

    try:
        with tarfile.open(tmp_tar, "w:gz") as tf:
            for dirpath, dirnames, filenames in os.walk(src_root):
                kept_dirs: list[str] = []
                for d in sorted(dirnames):
                    reason = _should_exclude_dir(d)
                    if reason:
                        rel_d = (Path(dirpath) / d).relative_to(src_root).as_posix()
                        skipped.append({"path": rel_d + "/", "reason": reason})
                    else:
                        kept_dirs.append(d)
                dirnames[:] = kept_dirs

                for fname in sorted(filenames):
                    full_path = Path(dirpath) / fname
                    rel_posix = full_path.relative_to(src_root).as_posix()
                    try:
                        size = full_path.stat().st_size
                    except OSError as exc:
                        skipped.append({"path": rel_posix, "reason": f"stat_error:{type(exc).__name__}"})
                        continue

                    reason = _should_exclude_file(rel_posix, size, max_bytes=max_file_bytes, full_path=full_path)
                    if reason:
                        skipped.append({"path": rel_posix, "reason": reason})
                        continue

                    tf.add(full_path, arcname=rel_posix, recursive=False)
                    included.append(rel_posix)
                    total_source_bytes += size

        if entry_norm not in included:
            raise ValueError(f"入口脚本 {entry_norm!r} 被安全过滤规则排除或无法打包，请检查文件名与大小。")

        replace_file_with_retry(tmp_tar, output_tar_gz)
    finally:
        try:
            tmp_tar.unlink(missing_ok=True)
        except OSError:
            pass
    bundle_size = output_tar_gz.stat().st_size
    return BundleManifest(
        bundle_path=output_tar_gz,
        code_dir=src_root,
        entry_rel=entry_norm,
        included_files=included,
        skipped_files=skipped,
        total_source_bytes=total_source_bytes,
        bundle_size_bytes=bundle_size,
    )


def render_remote_daemon_script(
    *,
    job_id: str,
    entry_rel: str,
    drive_dir: str,
    gh_repo: str | None = None,
    gh_branch: str = "main",
    auto_stop: bool = False,
    no_drive: bool = False,
    sync_interval_sec: int = DEFAULT_DRIVE_SYNC_INTERVAL_SEC,
    kernel_keepalive_sec: int = DEFAULT_KERNEL_KEEPALIVE_SEC,
    remote_root: str = "/content/pilot_jobs",
) -> str:
    """Generate the self-contained Python offline daemon script executed on the Colab VM.

    Key guarantees (V4.4.0):
      - Locks HF/PyTorch/Pip/Triton/TMP caches to ``/content/pilot_cache/`` (fast local SSD).
      - Runs detached from ``colab exec`` so local VPN drop / PC shutdown never kills training.
      - Layer 1 internal Jupyter kernel keepalive thread: pings local Jupyter kernel every
        8 minutes (480s) ONLY while ``child_proc.poll() is None`` (immediately stops on exit
        so crashed/finished training NEVER burns compute units).
      - Periodic 5-minute (300s) incremental atomic mirror to shared Google Drive
        ``/content/drive/MyDrive/<drive_dir>/`` strictly gated by ``os.path.ismount('/content/drive')``
        (NEVER creates fake local ``/content/drive`` directories).
      - Dual-split storage (zero local disk usage):
          * Heavy weights/checkpoints/outputs -> ``/content/drive/MyDrive/<drive_dir>/``
            (``.tmp`` + ``fsync`` + ``os.replace`` + ``os.sync()``)
          * Light metrics/logs (<=5 MB) -> GitHub via transient ``http.https://github.com/.extraheader``
            with zero plaintext PAT in ``.git/config`` and full ``***TOKEN***`` redaction.
      - Writes ``job_state.json`` + ``.done`` sentinel, runs ``os.sync() -> sleep(10) -> os.sync()``,
        and invokes ``google.colab.runtime.unassign()`` when ``auto_stop=True``.
    """
    safe_sync_iv = max(30, min(3600, int(sync_interval_sec)))
    safe_ka_iv = max(60, min(1800, int(kernel_keepalive_sec)))
    cfg = {
        "job_id": job_id,
        "entry_rel": entry_rel,
        "drive_dir": drive_dir,
        "gh_repo": gh_repo,
        "gh_branch": gh_branch,
        "auto_stop": bool(auto_stop),
        "no_drive": bool(no_drive),
        "sync_interval_sec": safe_sync_iv,
        "kernel_keepalive_sec": safe_ka_iv,
        "remote_root": remote_root,
        "max_github_bytes": MAX_GITHUB_SYNC_BYTES,
        "light_exts": list(LIGHT_RESULT_EXTENSIONS),
        "heavy_exts": list(HEAVY_ARTIFACT_EXTENSIONS),
    }
    cfg_json = json.dumps(cfg, ensure_ascii=False, indent=2)

    return f'''#!/usr/bin/env python3
"""Colab Local Pilot V4.4.0 — Detached Cloud Offline Training Daemon (job={job_id})."""

from __future__ import annotations

import base64
import datetime
import fnmatch
import glob
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse
import urllib.request
import uuid
import zipfile
from pathlib import Path

CONFIG = json.loads({cfg_json!r})

JOB_ID = CONFIG["job_id"]
ENTRY_REL = CONFIG["entry_rel"]
DRIVE_DIR = CONFIG["drive_dir"]
GH_REPO = CONFIG["gh_repo"]
GH_BRANCH = CONFIG["gh_branch"]
AUTO_STOP = bool(CONFIG["auto_stop"])
NO_DRIVE = bool(CONFIG.get("no_drive", False))
SYNC_INTERVAL_SEC = max(30, int(CONFIG.get("sync_interval_sec", 300)))
KERNEL_KEEPALIVE_SEC = max(60, int(CONFIG.get("kernel_keepalive_sec", 480)))
REMOTE_ROOT = Path(CONFIG["remote_root"])
JOB_DIR = REMOTE_ROOT / JOB_ID
WORK_DIR = JOB_DIR / "work"
CACHE_DIR = Path("/content/pilot_cache")
BUNDLE_PATH = JOB_DIR / f"bundle_{{JOB_ID}}.tar.gz"
LOG_PATH = JOB_DIR / "train.log"
STATE_PATH = JOB_DIR / "job_state.json"
DONE_PATH = JOB_DIR / ".done"
MAX_GH_BYTES = int(CONFIG["max_github_bytes"])
LIGHT_EXTS = tuple(CONFIG["light_exts"])
HEAVY_EXTS = tuple(CONFIG["heavy_exts"])
INCREMENTAL_SYNC_EXTS = tuple(sorted(set(HEAVY_EXTS) | set(LIGHT_EXTS) | {{".yaml", ".yml"}}))
SKIP_SYNC_DIRS = {{
    ".git",
    "__pycache__",
    ".ipynb_checkpoints",
    "_hf_cache",
    "_tmp_cache",
    "pilot_cache",
    "node_modules",
    ".venv",
    "venv",
}}
SENSITIVE_ALWAYS_PATTERNS = (
    "*.env",
    ".env",
    ".env.*",
    "*.key",
    "*.pem",
    "*.p12",
    "id_rsa*",
    "id_ed25519*",
)
SENSITIVE_NON_PY_PATTERNS = (
    "oauth_keyring*.json",
    "*oauth*.json",
    "*secret*.json",
    "*secret*.env",
    "*secret*.txt",
    "*credentials*.json",
    "*credentials*.env",
    "*credentials*.txt",
    "*client_secret*.json",
    "*pat*.env",
    "*github_sync*.env",
    "*github_token*",
    "*access_token*",
    "*refresh_token*",
    "*api_token*",
    "*auth_token*",
    "*oauth_token*",
    "*_token.txt",
    "*_token.json",
    "token.txt",
    "tokens.txt",
)

_STOP_REQUESTED = False
_SECRET_TOKENS: list[str] = []
_STATE_LOCK = threading.Lock()


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _redact(text: str) -> str:
    out = text
    for tok in _SECRET_TOKENS:
        if tok:
            out = out.replace(tok, "***TOKEN***")
    out = re.sub(r"\\bgh[pousr]_[A-Za-z0-9_]{{16,}}\\b", "***TOKEN***", out)
    out = re.sub(r"\\bgithub_pat_[A-Za-z0-9_]{{20,}}\\b", "***TOKEN***", out)
    out = re.sub(r"ya29\\.[A-Za-z0-9._\\-]{{12,}}", "***TOKEN***", out)
    out = re.sub(r"(?i)(AUTHORIZATION:\\s*basic\\s+)[A-Za-z0-9+/=]+", r"\\1***TOKEN***", out)
    return out


def _is_sensitive_filename(fn: str) -> bool:
    low = fn.lower()
    for pat in SENSITIVE_ALWAYS_PATTERNS:
        if fnmatch.fnmatch(low, pat):
            return True
    if low.endswith(".py") or "tokenizer" in low:
        return False
    for pat in SENSITIVE_NON_PY_PATTERNS:
        if fnmatch.fnmatch(low, pat):
            return True
    return False


def _is_temp_writing_file(fn: str) -> bool:
    low = fn.lower()
    return low.endswith((".tmp", ".part", ".partial", ".lock")) or low.startswith(".tmp")


def _log(msg: str) -> None:
    line = f"[pilot-daemon {{_now_iso()}}] {{_redact(str(msg))}}\\n"
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(LOG_PATH, "a", encoding="utf-8", errors="replace") as fh:
        fh.write(line)
        fh.flush()


def _write_state(data: dict) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_PATH.with_suffix(".json.tmp")
    raw = _redact(json.dumps(data, indent=2, ensure_ascii=False))
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, STATE_PATH)


def _configure_ssd_caches() -> dict[str, str]:
    """Lock all HF/PyTorch/Pip/Triton/TMP caches strictly onto /content/pilot_cache SSD."""
    env = dict(os.environ)
    cache_map = {{
        "HF_HOME": CACHE_DIR / "hf",
        "HF_HUB_CACHE": CACHE_DIR / "hf" / "hub",
        "TRANSFORMERS_CACHE": CACHE_DIR / "hf" / "transformers",
        "HF_DATASETS_CACHE": CACHE_DIR / "hf" / "datasets",
        "TORCH_HOME": CACHE_DIR / "torch",
        "PIP_CACHE_DIR": CACHE_DIR / "pip",
        "TRITON_CACHE_DIR": CACHE_DIR / "triton",
        "XDG_CACHE_HOME": CACHE_DIR / "xdg",
        "TMP": CACHE_DIR / "tmp",
        "TEMP": CACHE_DIR / "tmp",
        "TMPDIR": CACHE_DIR / "tmp",
    }}
    for k, p in cache_map.items():
        p.mkdir(parents=True, exist_ok=True)
        env[k] = str(p)
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PILOT_JOB_ID"] = JOB_ID
    env["PILOT_JOB_DIR"] = str(JOB_DIR)
    env["PILOT_WORK_DIR"] = str(WORK_DIR)
    # Never expose GitHub sync token to user training scripts unnecessarily
    env.pop("PILOT_GH_TOKEN", None)
    return env


def _atomic_copy_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f"{{dst.name}}.{{os.getpid()}}.tmp")
    try:
        with open(src, "rb") as rf, open(tmp, "wb") as wf:
            shutil.copyfileobj(rf, wf, length=1024 * 1024)
            wf.flush()
            os.fsync(wf.fileno())
        os.replace(tmp, dst)
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def _is_drive_fuse_mounted() -> bool:
    """Strictly verify /content/drive is a real FUSE mount with MyDrive (NEVER fake local dir)."""
    return bool(os.path.ismount("/content/drive") and Path("/content/drive/MyDrive").is_dir())


def _ensure_drive_target() -> Path | None:
    if NO_DRIVE:
        return None
    if not _is_drive_fuse_mounted():
        return None
    target = Path("/content/drive/MyDrive") / DRIVE_DIR
    target.mkdir(parents=True, exist_ok=True)
    return target


def _scan_work_snapshot() -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {{}}
    if not WORK_DIR.exists():
        return snap
    for root, dirs, files in os.walk(WORK_DIR):
        dirs[:] = [d for d in dirs if d not in SKIP_SYNC_DIRS]
        for fn in files:
            if _is_temp_writing_file(fn) or _is_sensitive_filename(fn):
                continue
            src = Path(root) / fn
            try:
                st = src.stat()
            except OSError:
                continue
            rel = src.relative_to(WORK_DIR).as_posix()
            snap[rel] = (int(st.st_mtime_ns), int(st.st_size))
    return snap


def _sync_incremental_to_drive(
    stage: str,
    baseline_index: dict[str, tuple[int, int]],
    synced_index: dict[str, tuple[int, int]],
) -> dict:
    """Incrementally mirror new/changed artifacts to real FUSE Google Drive via .tmp + fsync + os.replace."""
    if NO_DRIVE:
        return {{"synced": False, "reason": "no_drive_flag", "ismount": False, "target": None}}
    target = _ensure_drive_target()
    if target is None:
        return {{"synced": False, "reason": "drive_not_mounted", "ismount": False, "target": None}}

    copied = 0
    errors = 0
    for root, dirs, files in os.walk(WORK_DIR):
        dirs[:] = [d for d in dirs if d not in SKIP_SYNC_DIRS]
        for fn in files:
            if _is_temp_writing_file(fn) or _is_sensitive_filename(fn):
                continue
            src = Path(root) / fn
            ext = src.suffix.lower()
            try:
                st = src.stat()
            except OSError:
                continue
            if ext not in INCREMENTAL_SYNC_EXTS and st.st_size <= MAX_GH_BYTES:
                continue
            rel = src.relative_to(WORK_DIR)
            rel_posix = rel.as_posix()
            sig = (int(st.st_mtime_ns), int(st.st_size))
            if baseline_index.get(rel_posix) == sig:
                continue
            if synced_index.get(rel_posix) == sig:
                continue
            try:
                _atomic_copy_file(src, target / rel)
                synced_index[rel_posix] = sig
                copied += 1
            except Exception as exc:
                errors += 1
                _log(f"云盘增量镜像单文件警告（{{rel_posix}}）：{{exc}}")

    # Always mirror latest train.log & job_state.json to shared Drive
    if LOG_PATH.exists():
        try:
            _atomic_copy_file(LOG_PATH, target / "train.log")
        except Exception:
            pass
    if STATE_PATH.exists():
        try:
            _atomic_copy_file(STATE_PATH, target / "job_state.json")
        except Exception:
            pass

    archive_rel = None
    if stage == "final":
        zip_tmp = JOB_DIR / f"results_{{JOB_ID}}.zip.tmp"
        zip_dst = target / f"results_{{JOB_ID}}.zip"
        try:
            with zipfile.ZipFile(zip_tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                if LOG_PATH.exists():
                    zf.write(LOG_PATH, arcname="train.log")
                if STATE_PATH.exists():
                    zf.write(STATE_PATH, arcname="job_state.json")
                for root, dirs, files in os.walk(WORK_DIR):
                    dirs[:] = [d for d in dirs if d not in SKIP_SYNC_DIRS]
                    for fn in files:
                        if _is_temp_writing_file(fn) or _is_sensitive_filename(fn):
                            continue
                        src = Path(root) / fn
                        rel = src.relative_to(WORK_DIR)
                        zf.write(src, arcname=f"work/{{rel.as_posix()}}")
            _atomic_copy_file(zip_tmp, zip_dst)
            archive_rel = str(zip_dst)
        finally:
            zip_tmp.unlink(missing_ok=True)

    if hasattr(os, "sync"):
        os.sync()
    _log(f"Google Drive FUSE 增量原子同步完成（stage={{stage}}, copied={{copied}}, tracked={{len(synced_index)}}, target={{target}}）")
    return {{
        "synced": True,
        "stage": stage,
        "ismount": True,
        "copied": copied,
        "errors": errors,
        "total_tracked": len(synced_index),
        "target": str(target),
        "archive": archive_rel,
        "synced_at": _now_iso(),
    }}


def _discover_local_jupyter_endpoints() -> list[tuple[str, str | None]]:
    """Discover local loopback Jupyter/Colab server URLs and tokens inside the VM container."""
    candidates: list[tuple[str, str | None]] = []
    seen: set[tuple[str, str | None]] = set()

    def _add(url: str, token: str | None) -> None:
        u = url.strip().rstrip("/")
        if not u:
            return
        tok = token.strip() if isinstance(token, str) and token.strip() else None
        key = (u, tok)
        if key not in seen:
            seen.add(key)
            candidates.append(key)

    env_tok = os.environ.get("JPY_API_TOKEN") or os.environ.get("JUPYTER_TOKEN") or os.environ.get("COLAB_JUPYTER_TOKEN")
    if os.environ.get("JUPYTER_SERVER_URL"):
        _add(os.environ["JUPYTER_SERVER_URL"], env_tok)
    c_ip = os.environ.get("COLAB_JUPYTER_IP") or "127.0.0.1"
    c_port = os.environ.get("COLAB_JUPYTER_PORT")
    if c_port and str(c_port).isdigit():
        _add(f"http://{{c_ip}}:{{c_port}}", env_tok)

    for pattern in (
        "/root/.local/share/jupyter/runtime/jpserver-*.json",
        "/root/.local/share/jupyter/runtime/nbserver-*.json",
        "/tmp/jupyter_runtime/*.json",
    ):
        for jp in glob.glob(pattern):
            try:
                info = json.loads(Path(jp).read_text(encoding="utf-8", errors="ignore"))
                if isinstance(info, dict):
                    url = info.get("url") or (f"http://127.0.0.1:{{info.get('port')}}" if info.get("port") else "")
                    _add(str(url), info.get("token") or env_tok)
            except Exception:
                continue

    for port in (8080, 8888, 9000):
        _add(f"http://127.0.0.1:{{port}}", env_tok)
    return candidates


def _send_ws_execute_request(base_url: str, kernel_id: str, token: str | None) -> tuple[bool, str]:
    """Send a lightweight silent ``1+1`` execute_request over loopback WebSocket to reset kernel idle timer."""
    parsed = urllib.parse.urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    ws_scheme = "wss" if parsed.scheme == "https" else "ws"
    session_id = uuid.uuid4().hex
    msg_id = uuid.uuid4().hex
    qs = f"?session_id={{session_id}}" + (f"&token={{urllib.parse.quote(token)}}" if token else "")
    ws_path = f"{{parsed.path.rstrip('/')}}/api/kernels/{{kernel_id}}/channels{{qs}}"
    ws_url = f"{{ws_scheme}}://{{host}}:{{port}}{{ws_path}}"

    payload = json.dumps(
        {{
            "header": {{
                "msg_id": msg_id,
                "username": "pilot_keepalive",
                "session": session_id,
                "date": _now_iso(),
                "msg_type": "execute_request",
                "version": "5.3",
            }},
            "parent_header": {{}},
            "metadata": {{}},
            "content": {{
                "code": "1+1",
                "silent": True,
                "store_history": False,
                "user_expressions": {{}},
                "allow_stdin": False,
                "stop_on_error": False,
            }},
            "channel": "shell",
        }}
    )

    # Prefer websocket-client if preinstalled in Colab runtime
    try:
        import websocket  # type: ignore

        headers = [f"Authorization: token {{token}}"] if token else []
        ws = websocket.create_connection(ws_url, header=headers, timeout=5, http_proxy_host=None)
        try:
            ws.send(payload)
            ws.settimeout(2.0)
            try:
                ws.recv()
            except Exception:
                pass
        finally:
            ws.close()
        return True, "ws_client_execute"
    except Exception:
        pass

    # Pure-stdlib RFC6455 loopback client fallback (zero extra dependencies)
    if ws_scheme != "ws":
        return False, "wss_requires_ws_client"
    sock = socket.create_connection((host, port), timeout=5.0)
    try:
        sock.settimeout(5.0)
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req_lines = [
            f"GET {{ws_path}} HTTP/1.1",
            f"Host: {{host}}:{{port}}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {{ws_key}}",
            "Sec-WebSocket-Version: 13",
        ]
        if token:
            req_lines.append(f"Authorization: token {{token}}")
        req_lines.append("")
        req_lines.append("")
        sock.sendall("\\r\\n".join(req_lines).encode("ascii"))
        resp_buf = b""
        while b"\\r\\n\\r\\n" not in resp_buf and len(resp_buf) < 8192:
            chunk = sock.recv(1024)
            if not chunk:
                break
            resp_buf += chunk
        if b" 101 " not in resp_buf.split(b"\\r\\n", 1)[0]:
            return False, "ws_handshake_rejected"

        data = payload.encode("utf-8")
        mask = os.urandom(4)
        length = len(data)
        frame = bytearray([0x81])  # FIN + text frame
        if length < 126:
            frame.append(0x80 | length)
        elif length < 65536:
            frame.append(0x80 | 126)
            frame.extend(struct.pack("!H", length))
        else:
            frame.append(0x80 | 127)
            frame.extend(struct.pack("!Q", length))
        frame.extend(mask)
        frame.extend(bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
        sock.sendall(bytes(frame))
        sock.settimeout(1.5)
        try:
            sock.recv(1024)
        except Exception:
            pass
        return True, "ws_stdlib_execute"
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _ping_local_jupyter_kernel() -> dict:
    """Layer-1 VM-local kernel keepalive ping (silently degrades if local API is auth-restricted)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({{}}))
    for base_url, token in _discover_local_jupyter_endpoints():
        headers = {{"Accept": "application/json"}}
        if token:
            headers["Authorization"] = f"token {{token}}"
        for api_path in ("/api/kernels", "/api/sessions"):
            url = f"{{base_url}}{{api_path}}"
            try:
                req = urllib.request.Request(url, headers=headers)
                with opener.open(req, timeout=4.0) as resp:
                    if getattr(resp, "status", 200) != 200:
                        continue
                    body = json.loads(resp.read().decode("utf-8", errors="ignore") or "[]")
            except Exception:
                continue

            kernel_id = None
            if isinstance(body, list):
                for item in body:
                    if not isinstance(item, dict):
                        continue
                    if api_path == "/api/kernels" and item.get("id"):
                        kernel_id = str(item["id"])
                        break
                    k_obj = item.get("kernel")
                    if isinstance(k_obj, dict) and k_obj.get("id"):
                        kernel_id = str(k_obj["id"])
                        break

            if kernel_id:
                try:
                    ws_ok, ws_mode = _send_ws_execute_request(base_url, kernel_id, token)
                    if ws_ok:
                        return {{"ok": True, "mode": ws_mode, "endpoint": base_url, "kernel_id": kernel_id, "at": _now_iso()}}
                except Exception:
                    pass
                return {{"ok": True, "mode": f"http_get_{{api_path.rsplit('/', 1)[-1]}}", "endpoint": base_url, "kernel_id": kernel_id, "at": _now_iso()}}
            return {{"ok": True, "mode": f"http_get_{{api_path.rsplit('/', 1)[-1]}}_empty", "endpoint": base_url, "at": _now_iso()}}

    return {{"ok": False, "mode": "degraded_noop", "at": _now_iso()}}


def _kernel_keepalive_loop(proc: subprocess.Popen, stop_event: threading.Event, state: dict) -> None:
    """Run every 8 min ONLY while training child process is alive (proc.poll() is None)."""
    while not stop_event.is_set() and proc.poll() is None:
        waited = 0.0
        while waited < KERNEL_KEEPALIVE_SEC and not stop_event.is_set() and proc.poll() is None:
            step = min(1.0, KERNEL_KEEPALIVE_SEC - waited)
            if stop_event.wait(timeout=step):
                break
            waited += step
        if stop_event.is_set() or proc.poll() is not None:
            break
        try:
            res = _ping_local_jupyter_kernel()
        except Exception:
            res = {{"ok": False, "mode": "degraded_error", "at": _now_iso()}}
        if stop_event.is_set() or proc.poll() is not None:
            break
        with _STATE_LOCK:
            ka = state.setdefault(
                "kernel_keepalive",
                {{"interval_sec": KERNEL_KEEPALIVE_SEC, "pings": 0, "ok_pings": 0, "last_ping_at": None, "mode": None}},
            )
            ka["pings"] = int(ka.get("pings") or 0) + 1
            if res.get("ok"):
                ka["ok_pings"] = int(ka.get("ok_pings") or 0) + 1
            ka["last_ping_at"] = res.get("at")
            ka["mode"] = res.get("mode")
            state["updated_at"] = _now_iso()
            _write_state(state)


def _periodic_sync_loop(
    proc: subprocess.Popen,
    stop_event: threading.Event,
    state: dict,
    baseline_index: dict[str, tuple[int, int]],
    synced_index: dict[str, tuple[int, int]],
) -> None:
    """Every SYNC_INTERVAL_SEC (default 5 min) mirror new/changed artifacts to real Google Drive & GitHub."""
    while not stop_event.is_set() and proc.poll() is None:
        waited = 0.0
        while waited < SYNC_INTERVAL_SEC and not stop_event.is_set() and proc.poll() is None:
            step = min(1.0, SYNC_INTERVAL_SEC - waited)
            if stop_event.wait(timeout=step):
                break
            waited += step
        if stop_event.is_set() or proc.poll() is not None:
            break
        try:
            drive_res = _sync_incremental_to_drive("periodic", baseline_index, synced_index)
        except Exception as exc:
            drive_res = {{"synced": False, "reason": str(exc)}}
        try:
            gh_res = _sync_light_to_github("periodic")
        except Exception as exc:
            gh_res = {{"synced": False, "reason": str(exc)}}
        with _STATE_LOCK:
            state["updated_at"] = _now_iso()
            state["drive_sync"] = drive_res
            state["github_sync"] = gh_res
            _write_state(state)


def _sync_light_to_github(stage: str) -> dict:
    """Push lightweight metrics/reports (<=5 MB) to GitHub via zero-disk extraheader auth."""
    if not GH_REPO:
        return {{"synced": False, "reason": "not_configured"}}
    token = (os.environ.get("PILOT_GH_TOKEN") or "").strip()
    if not token:
        return {{"synced": False, "reason": "no_token_env_graceful_skip"}}

    b64 = base64.b64encode(f"x-access-token:{{token}}".encode("utf-8")).decode("ascii")
    _SECRET_TOKENS.extend([token, b64])
    header_arg = f"http.https://github.com/.extraheader=AUTHORIZATION: basic {{b64}}"
    clean_url = f"https://github.com/{{GH_REPO}}.git"
    sync_dir = JOB_DIR / "_gh_sync"

    def _git(args: list[str], cwd: Path, with_auth: bool = False) -> subprocess.CompletedProcess:
        cmd = ["git"]
        if with_auth:
            cmd += ["-c", header_arg]
        cmd += args
        return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=90)

    try:
        if not (sync_dir / ".git").exists():
            sync_dir.mkdir(parents=True, exist_ok=True)
            cl = _git(["clone", "--depth", "1", clean_url, str(sync_dir)], JOB_DIR, with_auth=True)
            if cl.returncode != 0:
                _git(["init"], sync_dir)
                _git(["remote", "add", "origin", clean_url], sync_dir)
            _git(["config", "user.name", "Colab Local Pilot"], sync_dir)
            _git(["config", "user.email", "pilot-bot@users.noreply.github.com"], sync_dir)

        dest = sync_dir / "pilot_runs" / JOB_ID
        dest.mkdir(parents=True, exist_ok=True)
        pushed_files = 0
        for candidate in (LOG_PATH, STATE_PATH):
            if candidate.exists() and candidate.stat().st_size <= MAX_GH_BYTES:
                _atomic_copy_file(candidate, dest / candidate.name)
                pushed_files += 1

        for root, dirs, files in os.walk(WORK_DIR):
            dirs[:] = [d for d in dirs if d not in SKIP_SYNC_DIRS]
            for fn in files:
                if _is_temp_writing_file(fn) or _is_sensitive_filename(fn):
                    continue
                src = Path(root) / fn
                ext = src.suffix.lower()
                if ext not in LIGHT_EXTS:
                    continue
                if src.stat().st_size > MAX_GH_BYTES:
                    continue
                rel = src.relative_to(WORK_DIR)
                _atomic_copy_file(src, dest / "outputs" / rel)
                pushed_files += 1

        _git(["add", "."], sync_dir)
        st = _git(["status", "--porcelain"], sync_dir)
        if not st.stdout.strip():
            return {{"synced": True, "pushed_files": 0, "repo": GH_REPO}}
        _git(["commit", "-m", f"pilot({{JOB_ID}}): sync {{stage}} lightweight metrics"], sync_dir)
        push = _git(["push", "origin", f"HEAD:{{GH_BRANCH}}"], sync_dir, with_auth=True)
        if push.returncode != 0:
            _log(f"GitHub 轻结果推送警告：{{_redact(push.stderr or push.stdout)}}")
            return {{"synced": False, "reason": "git_push_failed", "repo": GH_REPO}}
        _log(f"GitHub 轻结果同步成功（repo={{GH_REPO}}, files={{pushed_files}}）")
        return {{"synced": True, "pushed_files": pushed_files, "repo": GH_REPO}}
    except Exception as exc:
        _log(f"GitHub 轻结果同步异常（已优雅降级仅走云盘）：{{_redact(str(exc))}}")
        return {{"synced": False, "reason": str(exc), "repo": GH_REPO}}


def _handle_sigterm(signum, frame) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True
    _log(f"收到终止信号 {{signum}}，准备原子存盘后退出...")


def main() -> int:
    signal.signal(signal.SIGTERM, _handle_sigterm)
    JOB_DIR.mkdir(parents=True, exist_ok=True)
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    state = {{
        "job_id": JOB_ID,
        "pid": os.getpid(),
        "entry": ENTRY_REL,
        "drive_dir": DRIVE_DIR,
        "no_drive": NO_DRIVE,
        "sync_interval_sec": SYNC_INTERVAL_SEC,
        "kernel_keepalive_sec": KERNEL_KEEPALIVE_SEC,
        "gh_repo": GH_REPO,
        "auto_stop": AUTO_STOP,
        "state": "unpacking",
        "finished": False,
        "returncode": None,
        "started_at": _now_iso(),
        "updated_at": _now_iso(),
        "drive_sync": None,
        "github_sync": None,
        "kernel_keepalive": {{"interval_sec": KERNEL_KEEPALIVE_SEC, "pings": 0, "ok_pings": 0, "last_ping_at": None, "mode": None}},
        "auto_stop_requested": False,
    }}
    _write_state(state)
    _log(
        f"脱机守护 V4.4.0 启动：job={{JOB_ID}}, entry={{ENTRY_REL}}, drive={{'DISABLED' if NO_DRIVE else DRIVE_DIR}}, "
        f"sync_iv={{SYNC_INTERVAL_SEC}}s, keepalive_iv={{KERNEL_KEEPALIVE_SEC}}s, auto_stop={{AUTO_STOP}}"
    )

    if BUNDLE_PATH.exists():
        with tarfile.open(BUNDLE_PATH, "r:gz") as tf:
            tf.extractall(WORK_DIR)
        _log(f"代码包已解压至 {{WORK_DIR}}")

    baseline_index = _scan_work_snapshot()
    synced_index: dict[str, tuple[int, int]] = {{}}

    child_env = _configure_ssd_caches()
    entry_path = WORK_DIR / ENTRY_REL
    if not entry_path.exists():
        state["state"] = "failed"
        state["finished"] = True
        state["returncode"] = 2
        state["updated_at"] = _now_iso()
        _log(f"错误：入口脚本不存在 {{entry_path}}")
        _write_state(state)
        return 2

    state["state"] = "running"
    state["updated_at"] = _now_iso()
    _write_state(state)

    rc = 1
    bg_stop = threading.Event()
    keepalive_thread: threading.Thread | None = None
    sync_thread: threading.Thread | None = None
    try:
        with open(LOG_PATH, "a", encoding="utf-8", errors="replace") as log_fh:
            proc = subprocess.Popen(
                [sys.executable, "-u", str(entry_path)],
                cwd=str(WORK_DIR),
                env=child_env,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
            )
            with _STATE_LOCK:
                state["child_pid"] = proc.pid
                _write_state(state)

            keepalive_thread = threading.Thread(
                target=_kernel_keepalive_loop,
                args=(proc, bg_stop, state),
                name="pilot-kernel-keepalive",
                daemon=True,
            )
            keepalive_thread.start()

            sync_thread = threading.Thread(
                target=_periodic_sync_loop,
                args=(proc, bg_stop, state, baseline_index, synced_index),
                name="pilot-incremental-sync",
                daemon=True,
            )
            sync_thread.start()

            while True:
                ret = proc.poll()
                if ret is not None:
                    rc = int(ret)
                    break
                if _STOP_REQUESTED:
                    proc.terminate()
                    try:
                        proc.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                    rc = 143
                    break
                time.sleep(1.0)
    except Exception as exc:
        _log(f"运行异常：{{exc}}")
        rc = 1
    finally:
        # IRON RULE: immediately terminate keepalive & periodic sync threads once child exits!
        bg_stop.set()
        if keepalive_thread is not None:
            keepalive_thread.join(timeout=5.0)
        if sync_thread is not None:
            sync_thread.join(timeout=30.0)

    with _STATE_LOCK:
        state["returncode"] = rc
        state["state"] = "succeeded" if rc == 0 else "failed"
        state["finished"] = True
        state["finished_at"] = _now_iso()
        state["updated_at"] = _now_iso()
        state["auto_stop_requested"] = AUTO_STOP
        _write_state(state)

    final_drive = _sync_incremental_to_drive("final", baseline_index, synced_index)
    final_gh = _sync_light_to_github("final")
    with _STATE_LOCK:
        state["drive_sync"] = final_drive
        state["github_sync"] = final_gh
        state["updated_at"] = _now_iso()
        _write_state(state)

    DONE_PATH.write_text(json.dumps({{"job_id": JOB_ID, "returncode": rc, "finished": True, "at": _now_iso()}}), encoding="utf-8")
    _log(f"任务结束（returncode={{rc}}），执行双刷盘确保 Google Drive FUSE 落盘...")
    if hasattr(os, "sync"):
        os.sync()
    time.sleep(10)
    if hasattr(os, "sync"):
        os.sync()

    if AUTO_STOP:
        _log("已开启 --auto-stop，尝试云端自释放 Colab 运行时防空烧...")
        try:
            from google.colab import runtime  # type: ignore

            runtime.unassign()
        except Exception as exc:
            _log(f"云端 runtime.unassign 调用提示（本机监控若在线将补发 colab stop）：{{exc}}")

    return rc


if __name__ == "__main__":
    sys.exit(main())
'''


def build_detached_launch_snippet(job_id: str, remote_root: str = "/content/pilot_jobs", gh_token: str | None = None) -> str:
    """Return a tiny Python snippet executed by ``colab exec`` to detach the remote daemon."""
    job_dir = f"{remote_root}/{job_id}"
    daemon_py = f"{job_dir}/_pilot_remote_daemon.py"
    boot_log = f"{job_dir}/boot.log"
    lines = [
        "import json, os, subprocess, sys",
        f"os.makedirs({job_dir!r}, exist_ok=True)",
        "env = dict(os.environ)",
        "env['PYTHONUNBUFFERED'] = '1'",
    ]
    if gh_token:
        # Inject only into detached process memory, never write into any file or .git/config
        b64_tok = base64.b64encode(gh_token.encode("utf-8")).decode("ascii")
        lines.append("import base64")
        lines.append(f"env['PILOT_GH_TOKEN'] = base64.b64decode({b64_tok!r}).decode('utf-8')")
    lines += [
        f"fh = open({boot_log!r}, 'ab')",
        f"p = subprocess.Popen([sys.executable, '-u', {daemon_py!r}], env=env, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True)",
        "print(json.dumps({'detached_pid': p.pid, 'job_id': " + repr(job_id) + ", 'daemon': " + repr(daemon_py) + "}))",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Local Job Registry & Orchestrator
# ---------------------------------------------------------------------------


def build_drive_auto_mount_probe_script(
    *,
    wait_sec: float = DEFAULT_DRIVE_AUTO_MOUNT_WAIT_SEC,
    poll_sec: float = DEFAULT_DRIVE_AUTO_MOUNT_POLL_SEC,
) -> str:
    """Build remote Python probe that waits up to ``wait_sec`` (polling every ``poll_sec``)
    for Colab's native pinned-notebook auto-mount of ``/content/drive`` before falling back to ``drivemount``.

    Only removes an empty local ``/content/drive`` placeholder AFTER the wait window expires
    so an in-progress native FUSE mount is never disrupted.
    """
    safe_wait = max(0.0, min(60.0, float(wait_sec)))
    safe_poll = max(0.1, min(10.0, float(poll_sec)))
    return (
        "import json, os, pathlib, time\n"
        "mp = pathlib.Path('/content/drive')\n"
        f"wait_max = {safe_wait!r}\n"
        f"poll_iv = {safe_poll!r}\n"
        "t0 = time.monotonic()\n"
        "checks = 1\n"
        "mounted = bool(os.path.ismount(str(mp)) and (mp / 'MyDrive').is_dir())\n"
        "while not mounted and (time.monotonic() - t0) < wait_max:\n"
        "    rem = wait_max - (time.monotonic() - t0)\n"
        "    if rem <= 0:\n"
        "        break\n"
        "    time.sleep(min(poll_iv, rem))\n"
        "    checks += 1\n"
        "    mounted = bool(os.path.ismount(str(mp)) and (mp / 'MyDrive').is_dir())\n"
        "waited_sec = round(time.monotonic() - t0, 2)\n"
        "cleaned_empty = False\n"
        "if not mounted and mp.exists() and mp.is_dir() and not os.path.ismount(str(mp)):\n"
        "    try:\n"
        "        if not any(mp.iterdir()):\n"
        "            mp.rmdir()\n"
        "            cleaned_empty = True\n"
        "    except OSError:\n"
        "        pass\n"
        "print(json.dumps({\n"
        "    'mounted': mounted,\n"
        "    'cleaned_empty': cleaned_empty,\n"
        "    'waited_sec': waited_sec,\n"
        "    'checks': checks,\n"
        "    'auto_mounted': bool(mounted and checks > 1),\n"
        "}))\n"
    )


class JobManager:
    """Manages local metadata and remote submission/status/logs for cloud offline jobs."""

    def __init__(
        self,
        *,
        root_dir: Path | None = None,
        runner_fn: Callable[..., Any] | None = None,
        host_mount_fn: Callable[[], dict[str, Any]] | None = None,
        acquire_fn: Callable[..., dict[str, Any]] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        from colab_pilot import PROJECT_ROOT, default_subprocess_runner, ensure_runtime_dirs, is_c_drive_path

        self.root_dir = (root_dir or PROJECT_ROOT).resolve()
        self.paths = ensure_runtime_dirs(self.root_dir)
        self.jobs_dir = self.paths["runtime"] / "jobs"
        if is_c_drive_path(self.jobs_dir):
            raise RuntimeError(f"Zero-C-drive policy violation: jobs_dir={self.jobs_dir}")
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self.store_path = self.jobs_dir / "jobs.json"
        self.lock_path = self.jobs_dir / "jobs.json.lock"
        self.runner_fn = runner_fn or default_subprocess_runner
        self.host_mount_fn = host_mount_fn
        self.acquire_fn = acquire_fn
        self.sleep_fn = sleep_fn or time.sleep
        self.clock_fn = clock_fn or time.monotonic

    def _load_unlocked(self) -> list[dict[str, Any]]:
        data = read_json_safe(self.store_path, default=[])
        return data if isinstance(data, list) else []

    def _save_unlocked(self, items: list[dict[str, Any]]) -> None:
        from colab_pilot import write_json_atomic

        write_json_atomic(self.store_path, items)

    def list_jobs(self) -> list[dict[str, Any]]:
        with FileLock(str(self.lock_path)):
            return list(self._load_unlocked())

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        for item in self.list_jobs():
            if item.get("job_id") == job_id:
                return item
        return None

    def has_active_jobs(self) -> bool:
        return any(
            (j.get("state") in ACTIVE_JOB_STATES)
            and not j.get("dry_run")
            and not j.get("finished")
            and not (isinstance(j.get("remote_state"), dict) and j["remote_state"].get("finished"))
            for j in self.list_jobs()
        )

    def update_job(self, record: dict[str, Any]) -> None:
        """Atomically persist an updated job record into ``_runtime/jobs/jobs.json``."""
        self._upsert_job(record)

    def _lookup_session_endpoint(self, session_name: str) -> str | None:
        raw = read_json_safe(self.paths["colab_sessions"], default={})
        if isinstance(raw, dict):
            entry = raw.get(session_name)
            if isinstance(entry, dict) and entry.get("endpoint"):
                return str(entry["endpoint"])
        return None

    def _trigger_host_remote_mount_drive(self) -> dict[str, Any]:
        if self.host_mount_fn is not None:
            try:
                res = self.host_mount_fn()
                return res if isinstance(res, dict) else {"ok": False, "dispatched": False, "host_online": False}
            except Exception as exc:
                return {"ok": False, "dispatched": False, "host_online": False, "reason": str(exc)}
        try:
            from colab_pilot_relay import request_host_mount_drive

            return request_host_mount_drive(root_dir=self.root_dir, require_host_online=True)
        except Exception as exc:
            return {"ok": False, "dispatched": False, "host_online": False, "reason": str(exc)}

    def _ensure_remote_drive_fuse_mounted(
        self,
        *,
        colab_exe: str,
        target_session: str,
        safe_drive_dir: str,
        job_id: str,
        run_env: dict[str, str],
        auto_mount_wait_sec: float = DEFAULT_DRIVE_AUTO_MOUNT_WAIT_SEC,
        auto_mount_poll_sec: float = DEFAULT_DRIVE_AUTO_MOUNT_POLL_SEC,
        host_mount_wait_sec: float = DEFAULT_HOST_REMOTE_MOUNT_WAIT_SEC,
        host_mount_poll_sec: float = DEFAULT_HOST_REMOTE_MOUNT_POLL_SEC,
    ) -> dict[str, Any]:
        """Step 1: wait up to 20s (polling every 3s) for Colab's native pinned-notebook auto-mount
        of ``/content/drive``; if mounted, pass immediately without calling ``colab.exe drivemount``.
        Step 2A (V4.7.0 Priority 1): if still unmounted and host Chrome is online, dispatch signed
        ``action='mount_drive'`` to host Chrome and poll cloud ``os.path.ismount('/content/drive')``
        every 4s for up to 55s so host Chrome clicks Files -> Mount Drive -> Connect -> Save hands-free!
        Step 2B (Fallback): only if host is offline or 55s expires still unmounted, fall back to ``colab drivemount``.
        Step 3: re-verify ismount('/content/drive') + atomic write ``_mount_verified.json``.
        Hard gate: raises RuntimeError if FUSE mount is not genuinely active!
        """
        from colab_pilot import redact_secrets

        def _parse_json_line(text: str) -> dict[str, Any]:
            for ln in reversed((text or "").splitlines()):
                ln = ln.strip()
                if ln.startswith("{") and ln.endswith("}"):
                    try:
                        obj = json.loads(ln)
                        if isinstance(obj, dict):
                            return obj
                    except Exception:
                        continue
            return {}

        check_code = build_drive_auto_mount_probe_script(
            wait_sec=auto_mount_wait_sec,
            poll_sec=auto_mount_poll_sec,
        )
        chk1 = self.runner_fn(
            [colab_exe, "exec", "-s", target_session, "--timeout", "45"],
            env=run_env,
            input_text=check_code,
            timeout=65.0,
        )
        info1 = _parse_json_line(chk1.stdout) if chk1.returncode == 0 else {}
        already_mounted = bool(info1.get("mounted"))

        mount_attempted = False
        host_remote_dispatched = False
        host_remote_mounted = False
        host_mount_cmd_id: str | None = None
        host_mount_note = ""
        auth_url_found: str | None = None
        mount_detail = ""

        # Step 2A (V4.7.0 Priority 1): Zero-touch remote host Chrome in-page auto-mount!
        if not already_mounted:
            host_req = self._trigger_host_remote_mount_drive()
            if host_req.get("dispatched") and host_req.get("host_online", True):
                host_remote_dispatched = True
                host_mount_cmd_id = host_req.get("cmd_id")
                quick_probe = (
                    "import json, os, pathlib\n"
                    "mp = pathlib.Path('/content/drive')\n"
                    "print(json.dumps({'mounted': bool(os.path.ismount(str(mp)) and (mp / 'MyDrive').is_dir())}))\n"
                )
                t0 = self.clock_fn()
                safe_wait = max(0.0, float(host_mount_wait_sec))
                safe_poll = max(0.1, float(host_mount_poll_sec))
                while True:
                    rem = safe_wait - (self.clock_fn() - t0)
                    if rem <= 0:
                        break
                    self.sleep_fn(min(safe_poll, rem))
                    probe_res = self.runner_fn(
                        [colab_exe, "exec", "-s", target_session, "--timeout", "20"],
                        env=run_env,
                        input_text=quick_probe,
                        timeout=35.0,
                    )
                    p_info = _parse_json_line(probe_res.stdout) if probe_res.returncode == 0 else {}
                    if p_info.get("mounted") is True:
                        already_mounted = True
                        host_remote_mounted = True
                        break
                if not host_remote_mounted:
                    host_mount_note = (
                        f" 已向在线主机 Chrome 发送远程挂盘指令 ({host_mount_cmd_id or 'mount_drive'}) "
                        f"并等待 {int(safe_wait)}s，云端仍未挂上（可能弹出外部 accounts.google.com 授权窗待人工确认）；"
                    )

        # Step 2B (Fallback): Only invoke `colab.exe drivemount` if host offline or 55s remote mount didn't complete
        if not already_mounted:
            mount_attempted = True
            drive_env = dict(run_env)
            # Prevent colab_cli from popping up the local default browser if Drive needs one-time consent
            drive_env["BROWSER"] = "cmd /c exit 0" if os.name == "nt" else "/bin/true"
            try:
                dm = self.runner_fn(
                    [colab_exe, "drivemount", "-s", target_session, "/content/drive"],
                    env=drive_env,
                    input_text="\n",
                    timeout=60.0,
                )
                combined = "\n".join(p for p in (dm.stdout or "", dm.stderr or "") if p).strip()
                m_url = re.search(r"https://(?:accounts\.google\.com|colab\.research\.google\.com)\S+", combined)
                if m_url:
                    auth_url_found = m_url.group(0).rstrip(".,)")
                mount_detail = redact_secrets(combined)[-400:]
            except Exception as exc:
                mount_detail = redact_secrets(str(exc))

        verify_code = (
            "import datetime, json, os, pathlib\n"
            "mp = pathlib.Path('/content/drive')\n"
            "mydrive = mp / 'MyDrive'\n"
            "mounted = bool(os.path.ismount(str(mp)) and mydrive.is_dir())\n"
            "if not mounted:\n"
            "    print(json.dumps({'mounted': False, 'verified': False}))\n"
            "else:\n"
            f"    target = mydrive / {safe_drive_dir!r}\n"
            "    target.mkdir(parents=True, exist_ok=True)\n"
            "    probe = target / '_mount_verified.json'\n"
            "    tmp = probe.with_name(f'_mount_verified.{os.getpid()}.tmp')\n"
            "    payload = {\n"
            f"        'job_id': {job_id!r},\n"
            f"        'session': {target_session!r},\n"
            f"        'drive_dir': {safe_drive_dir!r},\n"
            "        'ismount': True,\n"
            "        'verified_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),\n"
            "    }\n"
            "    raw = json.dumps(payload, indent=2, ensure_ascii=False).encode('utf-8')\n"
            "    with open(tmp, 'wb') as wf:\n"
            "        wf.write(raw)\n"
            "        wf.flush()\n"
            "        os.fsync(wf.fileno())\n"
            "    os.replace(tmp, probe)\n"
            "    if hasattr(os, 'sync'):\n"
            "        os.sync()\n"
            "    print(json.dumps({'mounted': True, 'verified': True, 'probe_path': str(probe)}))\n"
        )
        chk2 = self.runner_fn(
            [colab_exe, "exec", "-s", target_session, "--timeout", "30"],
            env=run_env,
            input_text=verify_code,
            timeout=50.0,
        )
        info2 = _parse_json_line(chk2.stdout) if chk2.returncode == 0 else {}
        if chk2.returncode == 0 and info2.get("mounted") is True and info2.get("verified") is True:
            return {
                "verified": True,
                "mount_attempted": mount_attempted,
                "native_auto_mounted": bool(already_mounted and not mount_attempted and not host_remote_mounted),
                "host_remote_dispatched": host_remote_dispatched,
                "host_remote_mounted": host_remote_mounted,
                "host_mount_cmd_id": host_mount_cmd_id,
                "waited_sec": info1.get("waited_sec"),
                "probe_checks": info1.get("checks"),
                "cleaned_empty": bool(info1.get("cleaned_empty")),
                "probe_path": info2.get("probe_path") or f"/content/drive/MyDrive/{safe_drive_dir}/_mount_verified.json",
            }

        auth_hint = (
            f" 检测到 Google Drive 首次授权链接（请在主号主机 Chrome 打开完成一次性授权，切勿在本机登录主号）：{auth_url_found}；"
            if auth_url_found
            else " 请确认主号已完成 Drive 授权（可在主机 Colab 网页端挂载一次 Drive 或手动运行 colab-pilot mount-drive -s "
            f"{target_session} 完成远程补挂）；"
        )
        err_tail = f" 挂载输出：{mount_detail}" if mount_detail else ""
        raise RuntimeError(
            f"Google Drive FUSE 硬门禁拦截：云端会话 {target_session} 未成功挂载真云盘"
            f"（os.path.ismount('/content/drive') == False），已中止提交并拒绝在无真云盘情况下裸跑长时训练！{host_mount_note}{auth_hint}"
            "如确需纯无云盘短时测试，请显式追加 --no-drive 参数跳过云盘门禁。" + err_tail
        )

    def _upsert_job(self, record: dict[str, Any]) -> None:
        with FileLock(str(self.lock_path)):
            items = self._load_unlocked()
            updated = False
            for idx, item in enumerate(items):
                if item.get("job_id") == record.get("job_id"):
                    items[idx] = record
                    updated = True
                    break
            if not updated:
                items.insert(0, record)
            if len(items) > 100:
                items = items[:100]
            self._save_unlocked(items)

    def submit(
        self,
        *,
        code_dir: str | Path,
        entry: str,
        gpu: str = "A100",
        fallback: str | None = None,
        fallback_after: int = 3,
        high_mem: bool = False,
        session: str | None = None,
        channel: str = "auto",
        max_attempts: int = 30,
        min_interval_sec: int | None = None,
        max_interval_sec: int | None = None,
        desktop_notify: bool = False,
        wait_queue: bool = True,
        monitor_port: int = 8765,
        drive_dir: str | None = None,
        gh_repo: str | None = None,
        gh_token_env: str | None = None,
        auto_stop: bool = False,
        no_drive: bool = False,
        sync_interval_sec: int = DEFAULT_DRIVE_SYNC_INTERVAL_SEC,
        kernel_keepalive_sec: int = DEFAULT_KERNEL_KEEPALIVE_SEC,
        dry_run: bool = False,
        env: dict[str, str] | None = None,
        log_fn: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        from colab_pilot import (
            SUPPORTED_GPUS,
            build_isolated_env,
            default_subprocess_runner,
            high_mem_guard_message,
            redact_secrets,
            supports_high_mem,
        )

        gpu_up = (gpu or "A100").strip().upper()
        if gpu_up not in SUPPORTED_GPUS:
            raise ValueError(f"不支持的 GPU 型号：{gpu_up}（仅支持 {', '.join(SUPPORTED_GPUS)}）")

        fb_up: str | None = None
        if fallback and str(fallback).strip().lower() not in ("", "none", "null"):
            fb_up = str(fallback).strip().upper()
            if fb_up not in SUPPORTED_GPUS:
                raise ValueError(f"不支持的备选 GPU 型号：{fb_up}")
            if fb_up == gpu_up:
                fb_up = None

        eff_channel = str(channel or "auto").strip().lower()
        if eff_channel not in ("auto", "host_chrome", "cli"):
            raise ValueError(f"不支持的抢卡通道：{channel!r}（仅支持 auto / host_chrome / cli）")
        safe_fb_after = max(1, min(20, int(fallback_after)))
        safe_max_attempts = max(1, min(200, int(max_attempts)))

        src_dir = Path(code_dir).resolve()
        proj_slug = _sanitize_slug(src_dir.name)
        safe_drive_dir = validate_drive_dir(drive_dir, proj_slug)
        safe_gh_repo = validate_gh_repo(gh_repo)
        safe_sync_iv = max(30, min(3600, int(sync_interval_sec)))
        safe_ka_iv = max(60, min(1800, int(kernel_keepalive_sec)))

        # Step 0 (Zero-cost preflight): ALWAYS validate & build clean code bundle BEFORE acquiring any GPU!
        job_id = f"job-{proj_slug[:18]}-{uuid.uuid4().hex[:6]}"
        bundle_path = self.paths["tmp"] / f"bundle_{job_id}.tar.gz"
        daemon_path = self.paths["tmp"] / f"daemon_{job_id}.py"

        manifest = create_code_bundle(src_dir, entry, bundle_path)
        daemon_src = render_remote_daemon_script(
            job_id=job_id,
            entry_rel=manifest.entry_rel,
            drive_dir=safe_drive_dir,
            gh_repo=safe_gh_repo,
            auto_stop=auto_stop,
            no_drive=no_drive,
            sync_interval_sec=safe_sync_iv,
            kernel_keepalive_sec=safe_ka_iv,
        )
        write_text_atomic(daemon_path, daemon_src)

        gh_token: str | None = None
        gh_token_present = False
        if gh_token_env and gh_token_env.strip():
            gh_token = os.environ.get(gh_token_env.strip())
            gh_token_present = bool(gh_token)

        target_session = (session or "").strip() or f"pilot-{gpu_up.lower()}-{job_id[-6:]}"
        requested_high_mem = bool(high_mem)
        primary_high_mem = bool(requested_high_mem and supports_high_mem(gpu_up))
        high_mem_clamped = bool(requested_high_mem and not primary_high_mem)

        record: dict[str, Any] = {
            "job_id": job_id,
            "session": target_session,
            "endpoint": self._lookup_session_endpoint(target_session),
            "reuse_session": bool(session and session.strip()),
            "channel": eff_channel,
            "acquire_channel": "existing_session" if (session and session.strip()) else None,
            "gpu": gpu_up,
            "fallback": fb_up,
            "fallback_after": safe_fb_after,
            "max_attempts": safe_max_attempts,
            "desktop_notify": bool(desktop_notify),
            "high_mem": primary_high_mem,
            "high_mem_clamped": high_mem_clamped,
            "code_dir": str(src_dir),
            "entry": manifest.entry_rel,
            "drive_dir": safe_drive_dir,
            "no_drive": bool(no_drive),
            "drive_mount_verified": False,
            "host_drive_mounted_hint": False,
            "sync_interval_sec": safe_sync_iv,
            "kernel_keepalive_sec": safe_ka_iv,
            "gh_repo": safe_gh_repo,
            "gh_token_env": gh_token_env.strip() if gh_token_env else None,
            "gh_token_present": gh_token_present,
            "auto_stop": bool(auto_stop),
            "dry_run": bool(dry_run),
            "state": "dry_run_ok" if dry_run else "submitting",
            "finished": False,
            "detached_pid": None,
            "remote_job_dir": f"/content/pilot_jobs/{job_id}",
            "bundle": manifest.to_dict(),
            "created_at": _now_iso(),
            "updated_at": _now_iso(),
            "last_message": None,
        }

        if dry_run:
            guard_note = f" {high_mem_guard_message(gpu_up)}" if high_mem_clamped else ""
            drive_note = (
                "已跳过云盘 (--no-drive)"
                if no_drive
                else f"重权重每 {safe_sync_iv}s 自动增量同步共享云盘 MyDrive/{safe_drive_dir}"
            )
            acq_note = (
                f"复用指定会话 {target_session}"
                if record["reuse_session"]
                else f"未传 --session，正式提交将走 {eff_channel} 通道自动抢卡（主目标 {gpu_up}，备选 {fb_up or '无'} / {safe_fb_after} 次切换，最多 {safe_max_attempts} 轮）"
            )
            record["last_message"] = (
                f"干跑预检通过：打包 {manifest.to_dict()['file_count']} 个代码文件"
                f"（{manifest.bundle_size_bytes / 1024:.1f} KB，已自动排除 {manifest.to_dict()['skipped_count']} 个缓存/密钥/大文件），"
                f"{acq_note}，{drive_note}，轻结果{'同步 ' + safe_gh_repo if safe_gh_repo else '仅走云盘'}。{guard_note}"
            )
            self._upsert_job(record)
            return record

        run_env = env if env is not None else build_isolated_env(self.root_dir)
        colab_exe = str(self.paths["colab_exe"])

        # Step 1: Allocate a new session if user did not specify an existing session
        if record["reuse_session"]:
            # Auto-refresh runtimeProxyInfo token for adopted/long-running sessions (prevents 1h expiry!)
            try:
                from colab_pilot import refresh_session_proxy_token

                if self.runner_fn is default_subprocess_runner:
                    refresh_session_proxy_token(target_session, root_dir=self.root_dir, env=run_env)
            except Exception:
                pass
        else:
            use_orchestrated_acquire = (
                self.acquire_fn is not None
                or (eff_channel == "host_chrome")
                or (eff_channel == "auto" and self.runner_fn is default_subprocess_runner)
            )
            if use_orchestrated_acquire:
                try:
                    if self.acquire_fn is not None:
                        acq = self.acquire_fn(
                            gpu=gpu_up,
                            fallback=fb_up,
                            fallback_after=safe_fb_after,
                            high_mem=requested_high_mem,
                            channel=eff_channel,
                            max_attempts=safe_max_attempts,
                            min_interval_sec=min_interval_sec,
                            max_interval_sec=max_interval_sec,
                            desktop_notify=bool(desktop_notify),
                            wait_queue=bool(wait_queue),
                            monitor_port=int(monitor_port),
                            project=proj_slug,
                            workspace=str(src_dir),
                            log_fn=log_fn,
                        )
                    else:
                        from colab_pilot import acquire_gpu_via_channel

                        acq = acquire_gpu_via_channel(
                            gpu=gpu_up,
                            fallback=fb_up,
                            fallback_after=safe_fb_after,
                            high_mem=requested_high_mem,
                            session_name=None,
                            channel=eff_channel,
                            min_interval_sec=min_interval_sec,
                            max_interval_sec=max_interval_sec,
                            max_attempts=safe_max_attempts,
                            desktop_notify=bool(desktop_notify),
                            wait_queue=bool(wait_queue),
                            monitor_port=int(monitor_port),
                            project=proj_slug,
                            workspace=str(src_dir),
                            root_dir=self.root_dir,
                            env=run_env,
                            log_fn=log_fn,
                        )
                except Exception as exc:
                    detail = redact_secrets(str(exc))
                    record["state"] = "submit_failed"
                    record["last_message"] = f"全自动抢卡失败：{detail}"
                    record["updated_at"] = _now_iso()
                    self._upsert_job(record)
                    raise RuntimeError(record["last_message"]) from exc

                if not isinstance(acq, dict) or not acq.get("ok") or not acq.get("session"):
                    err_msg = redact_secrets(str((acq or {}).get("error") or (acq or {}).get("message") or "未能成功抢到可用显卡"))
                    record["state"] = "submit_failed"
                    record["last_message"] = f"全自动抢卡失败：{err_msg}"
                    record["updated_at"] = _now_iso()
                    self._upsert_job(record)
                    raise RuntimeError(record["last_message"])

                target_session = str(acq["session"]).strip()
                acquired_gpu = str(acq.get("gpu") or gpu_up).strip().upper()
                record["session"] = target_session
                record["gpu"] = acquired_gpu
                record["endpoint"] = acq.get("endpoint") or self._lookup_session_endpoint(target_session)
                record["acquire_channel"] = acq.get("channel") or eff_channel
                record["host_drive_mounted_hint"] = bool(acq.get("drive_mounted", False))
                eff_hm = bool(requested_high_mem and supports_high_mem(acquired_gpu))
                record["high_mem"] = eff_hm
                record["high_mem_clamped"] = bool(requested_high_mem and not eff_hm)
            else:
                lock_mgr = AcquireLockManager(root_dir=self.root_dir)
                lock_res = lock_mgr.acquire(
                    target_gpu=gpu_up,
                    fallback_gpu=fb_up,
                    workspace=str(src_dir),
                    project=proj_slug,
                    channel="cli",
                    wait_queue=bool(wait_queue),
                    log_fn=log_fn,
                )
                if not lock_res.get("acquired"):
                    holder = lock_res.get("holder") or {}
                    record["state"] = "submit_failed"
                    record["last_message"] = (
                        f"抢卡锁正被另一工作窗口占用（PID={holder.get('pid')}, 目标={holder.get('target_gpu')}），已取消本次提交。"
                    )
                    record["updated_at"] = _now_iso()
                    self._upsert_job(record)
                    raise RuntimeError(record["last_message"])
                lock_id = str(lock_res["lock_id"])
                try:
                    assign_env = dict(run_env)
                    assign_env["COLAB_CLI_ASSIGN_RETRIES"] = "0"
                    assign_env["COLAB_CLI_REQUEST_TIMEOUT"] = "75"
                    new_cmd = [colab_exe, "new", "-s", target_session, "--gpu", gpu_up]
                    if primary_high_mem:
                        new_cmd.append("--high-mem")
                    res_new = self.runner_fn(new_cmd, env=assign_env, timeout=150.0)
                    if res_new.returncode != 0 and fb_up:
                        fb_high_mem = bool(requested_high_mem and supports_high_mem(fb_up))
                        if requested_high_mem and not fb_high_mem:
                            record["high_mem_clamped"] = True
                        new_cmd = [colab_exe, "new", "-s", target_session, "--gpu", fb_up]
                        if fb_high_mem:
                            new_cmd.append("--high-mem")
                        res_new = self.runner_fn(new_cmd, env=assign_env, timeout=150.0)
                        if res_new.returncode == 0:
                            record["gpu"] = fb_up
                            record["high_mem"] = fb_high_mem
                    if res_new.returncode != 0:
                        detail = redact_secrets((res_new.stderr or res_new.stdout).strip())
                        record["state"] = "submit_failed"
                        record["last_message"] = f"申请云端会话失败：{detail}"
                        record["updated_at"] = _now_iso()
                        self._upsert_job(record)
                        raise RuntimeError(record["last_message"])
                    record["acquire_channel"] = "cli"
                    record["endpoint"] = self._lookup_session_endpoint(target_session) or record.get("endpoint")
                finally:
                    lock_mgr.release(lock_id)

        # Step 2: Prepare remote directory and upload bundle + daemon script
        remote_job_dir = record["remote_job_dir"]
        mk_res = self.runner_fn(
            [colab_exe, "exec", "-s", target_session, "--timeout", "30"],
            env=run_env,
            input_text=f"import os; os.makedirs({remote_job_dir!r}, exist_ok=True); print('READY')\n",
            timeout=60.0,
        )
        if mk_res.returncode != 0:
            detail = redact_secrets((mk_res.stderr or mk_res.stdout).strip())
            record["state"] = "submit_failed"
            record["last_message"] = f"远端初始化作业目录失败：{detail}"
            record["updated_at"] = _now_iso()
            self._upsert_job(record)
            raise RuntimeError(record["last_message"])

        for local_f, remote_f in (
            (bundle_path, f"{remote_job_dir}/bundle_{job_id}.tar.gz"),
            (daemon_path, f"{remote_job_dir}/_pilot_remote_daemon.py"),
        ):
            up = self.runner_fn(
                [colab_exe, "upload", "-s", target_session, str(local_f), remote_f],
                env=run_env,
                timeout=300.0,
            )
            if up.returncode != 0:
                detail = redact_secrets((up.stderr or up.stdout).strip())
                record["state"] = "submit_failed"
                record["last_message"] = f"上传文件 {local_f.name} 失败：{detail}"
                record["updated_at"] = _now_iso()
                self._upsert_job(record)
                raise RuntimeError(record["last_message"])

        # Step 3: Mandatory Google Drive FUSE mount & hard os.path.ismount('/content/drive') verification
        if not no_drive:
            try:
                mount_info = self._ensure_remote_drive_fuse_mounted(
                    colab_exe=colab_exe,
                    target_session=target_session,
                    safe_drive_dir=safe_drive_dir,
                    job_id=job_id,
                    run_env=run_env,
                )
                record["drive_mount_verified"] = True
                record["drive_mount_probe_path"] = mount_info.get("probe_path")
                record["drive_mount_auto_triggered"] = bool(mount_info.get("mount_attempted"))
                record["drive_mount_native_auto"] = bool(mount_info.get("native_auto_mounted"))
                record["drive_mount_host_remote"] = bool(mount_info.get("host_remote_mounted"))
                record["drive_mount_host_cmd_id"] = mount_info.get("host_mount_cmd_id")
                record["drive_mount_wait_sec"] = mount_info.get("waited_sec")
            except Exception as exc:
                record["state"] = "submit_failed"
                record["drive_mount_verified"] = False
                record["last_message"] = redact_secrets(str(exc))
                record["updated_at"] = _now_iso()
                self._upsert_job(record)
                raise

        # Step 4: Launch detached daemon (survives local VPN drop / PC shutdown!)
        launch_code = build_detached_launch_snippet(job_id, gh_token=gh_token)
        launch_res = self.runner_fn(
            [colab_exe, "exec", "-s", target_session, "--timeout", "45"],
            env=run_env,
            input_text=launch_code,
            timeout=90.0,
        )
        if launch_res.returncode != 0:
            detail = redact_secrets((launch_res.stderr or launch_res.stdout).strip())
            record["state"] = "submit_failed"
            record["last_message"] = f"启动云端脱机守护失败：{detail}"
            record["updated_at"] = _now_iso()
            self._upsert_job(record)
            raise RuntimeError(record["last_message"])

        detached_pid = None
        for line in reversed((launch_res.stdout or "").splitlines()):
            line = line.strip()
            if line.startswith("{") and "detached_pid" in line:
                try:
                    detached_pid = json.loads(line).get("detached_pid")
                    break
                except Exception:
                    pass

        record["state"] = "running"
        record["detached_pid"] = detached_pid
        record["updated_at"] = _now_iso()
        if no_drive:
            record["last_message"] = (
                f"已成功投递至云端会话 {target_session}（脱机 PID={detached_pid or '?'}，已启用 --no-drive 纯无云盘模式，"
                f"内置 8min 云端+10min 本机双层防踢内核心跳）。"
            )
        else:
            record["last_message"] = (
                f"已成功投递至云端会话 {target_session}（脱机 PID={detached_pid or '?'}）：Google Drive FUSE 挂载已强校验通过，"
                f"每 {safe_sync_iv}s 自动增量原子镜像至 MyDrive/{safe_drive_dir}，并启用双层防 45 分钟误踢内核心跳。"
            )
        self._upsert_job(record)
        return record

    def heartbeat_remote_job(self, job_id: str, *, env: dict[str, str] | None = None) -> dict[str, Any]:
        """Run a 1-second external tunnel kernel probe (resets 45-min Idle Reaper + syncs remote job_state)."""
        return self.fetch_remote_status(job_id, env=env, record_keepalive=True)

    def fetch_remote_status(
        self,
        job_id: str,
        *,
        env: dict[str, str] | None = None,
        record_keepalive: bool = False,
    ) -> dict[str, Any]:
        from colab_pilot import build_isolated_env, redact_secrets

        job = self.get_job(job_id)
        if job is None:
            raise KeyError(f"未找到作业：{job_id}")
        if job.get("dry_run"):
            return job

        run_env = env if env is not None else build_isolated_env(self.root_dir)
        colab_exe = str(self.paths["colab_exe"])
        state_file = f"{job['remote_job_dir']}/job_state.json"
        probe = (
            "import json, pathlib, time\n"
            "_ka = 1 + 1\n"
            f"p = pathlib.Path({state_file!r})\n"
            "data = json.loads(p.read_text(encoding='utf-8')) if p.exists() else {'missing': True}\n"
            "if isinstance(data, dict):\n"
            "    data['_kernel_keepalive_ack'] = _ka\n"
            "    data['_probed_at_ts'] = time.time()\n"
            "print(json.dumps(data, ensure_ascii=False))\n"
        )
        res = self.runner_fn(
            [colab_exe, "exec", "-s", job["session"], "--timeout", "25"],
            env=run_env,
            input_text=probe,
            timeout=45.0,
        )
        if res.returncode == 0 and res.stdout.strip():
            raw_out = res.stdout.strip()
            remote = None
            for ln in reversed(raw_out.splitlines()):
                ln = ln.strip()
                if ln.startswith("{") and ln.endswith("}"):
                    try:
                        remote = json.loads(ln)
                        break
                    except Exception:
                        continue
            if remote is None:
                try:
                    remote = json.loads(raw_out)
                except Exception:
                    remote = None

            changed = False
            if record_keepalive:
                job["last_keepalive_at"] = _now_iso()
                job["keepalive_count"] = int(job.get("keepalive_count") or 0) + 1
                job.pop("remote_sync_error", None)
                changed = True

            if isinstance(remote, dict) and not remote.get("missing"):
                clean_remote = {k: v for k, v in remote.items() if not str(k).startswith("_")}
                job["remote_state"] = clean_remote
                if clean_remote.get("finished") is True:
                    rc = clean_remote.get("returncode")
                    if rc == 0 or (rc is None and clean_remote.get("state") in ("finished", "succeeded")):
                        job["state"] = "succeeded"
                    else:
                        job["state"] = "failed"
                    job["finished"] = True
                    job["returncode"] = rc
                    job["finished_at"] = clean_remote.get("finished_at") or _now_iso()
                    job["last_message"] = (
                        f"云端脱机作业已结束（state={job['state']}, returncode={rc}），已停止内核心跳。"
                    )
                elif clean_remote.get("state"):
                    job["state"] = clean_remote["state"]
                    job["finished"] = False
                job["updated_at"] = _now_iso()
                changed = True

            if changed:
                self._upsert_job(job)
        else:
            job["remote_sync_error"] = redact_secrets((res.stderr or res.stdout).strip())[:200]
        return job

    def fetch_remote_logs(self, job_id: str, *, tail: int = 200, env: dict[str, str] | None = None) -> dict[str, Any]:
        from colab_pilot import build_isolated_env, redact_secrets

        job = self.get_job(job_id)
        if job is None:
            raise KeyError(f"未找到作业：{job_id}")
        if job.get("dry_run"):
            return {"job_id": job_id, "lines": [f"[dry-run] {job.get('last_message') or '干跑作业无远端日志。'}"], "source": "dry_run"}

        run_env = env if env is not None else build_isolated_env(self.root_dir)
        colab_exe = str(self.paths["colab_exe"])
        log_file = f"{job['remote_job_dir']}/train.log"
        n = max(1, min(2000, int(tail)))
        code = (
            "import pathlib\n"
            f"p = pathlib.Path({log_file!r})\n"
            "if p.exists():\n"
            f"    lines = p.read_text(encoding='utf-8', errors='replace').splitlines()[-{n}:]\n"
            "    print('\\n'.join(lines))\n"
            "else:\n"
            "    print('[pilot-daemon] 云端日志文件尚未生成，请稍候刷新...')\n"
        )
        res = self.runner_fn(
            [colab_exe, "exec", "-s", job["session"], "--timeout", "25"],
            env=run_env,
            input_text=code,
            timeout=45.0,
        )
        text = redact_secrets(res.stdout if res.returncode == 0 else (res.stderr or res.stdout))
        lines = text.splitlines()
        # Also mirror lightweight tail to _runtime/logs/<job_id>.log so monitor Logs page shows it!
        mirror_log = self.paths["logs"] / f"{job_id}.log"
        try:
            write_text_atomic(mirror_log, "\n".join(lines) + "\n")
        except Exception:
            pass
        return {
            "job_id": job_id,
            "session": job["session"],
            "lines": lines,
            "ok": res.returncode == 0,
            "mirror_log": str(mirror_log),
        }


# ---------------------------------------------------------------------------
# Multi-Agent GPU Borrowing Queue (File-Locked under _runtime/queue/)
# ---------------------------------------------------------------------------


class QueueManager:
    """File-locked local GPU borrowing queue for concurrent multi-agent workspaces."""

    def __init__(self, *, root_dir: Path | None = None) -> None:
        from colab_pilot import PROJECT_ROOT, ensure_runtime_dirs, is_c_drive_path

        self.root_dir = (root_dir or PROJECT_ROOT).resolve()
        self.paths = ensure_runtime_dirs(self.root_dir)
        self.queue_dir = self.paths["runtime"] / "queue"
        if is_c_drive_path(self.queue_dir):
            raise RuntimeError(f"Zero-C-drive policy violation: queue_dir={self.queue_dir}")
        self.queue_dir.mkdir(parents=True, exist_ok=True)
        self.store_path = self.queue_dir / "queue.json"
        self.lock_path = self.queue_dir / "queue.lock"

    def _read_unlocked(self) -> list[dict[str, Any]]:
        data = read_json_safe(self.store_path, default=[])
        return data if isinstance(data, list) else []

    def _write_unlocked(self, items: list[dict[str, Any]]) -> None:
        from colab_pilot import write_json_atomic

        write_json_atomic(self.store_path, items)

    def add(
        self,
        *,
        agent: str,
        gpu: str = "A100",
        project: str | None = None,
        code_dir: str | None = None,
        entry: str | None = None,
        priority: int = 5,
        note: str | None = None,
    ) -> dict[str, Any]:
        from colab_pilot import SUPPORTED_GPUS

        gpu_up = (gpu or "A100").strip().upper()
        if gpu_up not in SUPPORTED_GPUS:
            raise ValueError(f"不支持的显卡型号：{gpu_up}")
        agent_clean = (agent or "").strip()
        if not agent_clean:
            raise ValueError("必须提供调用方 agent 名称（--agent）")

        entry_item = {
            "id": f"q-{uuid.uuid4().hex[:8]}",
            "agent": agent_clean[:64],
            "gpu": gpu_up,
            "project": (project or "").strip()[:64] or None,
            "code_dir": str(Path(code_dir).resolve()) if code_dir else None,
            "entry": entry.strip() if entry else None,
            "priority": max(1, min(10, int(priority))),
            "note": (note or "").strip()[:240] or None,
            "status": "queued",
            "created_at": _now_iso(),
            "updated_at": _now_iso(),
        }
        with FileLock(str(self.lock_path), timeout=10.0):
            items = self._read_unlocked()
            items.append(entry_item)
            # Keep active items sorted by priority desc then FIFO created_at asc
            items.sort(
                key=lambda x: (
                    0 if x.get("status") in ("running", "queued") else 1,
                    -int(x.get("priority", 5)),
                    str(x.get("created_at", "")),
                )
            )
            self._write_unlocked(items)
        return entry_item

    def list_items(self, *, include_done: bool = True) -> list[dict[str, Any]]:
        with FileLock(str(self.lock_path), timeout=10.0):
            items = self._read_unlocked()
        if include_done:
            return items
        return [i for i in items if i.get("status") in ("queued", "running")]

    def cancel(self, queue_id: str) -> dict[str, Any] | None:
        qid = (queue_id or "").strip()
        with FileLock(str(self.lock_path), timeout=10.0):
            items = self._read_unlocked()
            found: dict[str, Any] | None = None
            for item in items:
                if item.get("id") == qid:
                    item["status"] = "cancelled"
                    item["updated_at"] = _now_iso()
                    found = dict(item)
                    break
            if found is not None:
                self._write_unlocked(items)
            return found

    def claim_next(self, *, gpu: str | None = None) -> dict[str, Any] | None:
        """Atomically claim the highest-priority queued request (optional GPU filter)."""
        gpu_up = gpu.strip().upper() if gpu else None
        with FileLock(str(self.lock_path), timeout=10.0):
            items = self._read_unlocked()
            for item in items:
                if item.get("status") != "queued":
                    continue
                if gpu_up and item.get("gpu") != gpu_up:
                    continue
                item["status"] = "running"
                item["claimed_at"] = _now_iso()
                item["updated_at"] = _now_iso()
                self._write_unlocked(items)
                return dict(item)
            return None


# ---------------------------------------------------------------------------
# V4.8.0 Cross-Window PID-Aware Self-Healing Acquire Lock
# ---------------------------------------------------------------------------


def is_pilot_pid_alive(pid: int | None) -> bool:
    """Return True iff ``pid`` is currently alive AND (on Windows) is a python/colab-pilot process.

    Guards against zombie locks left by killed/crashed terminals AND Windows PID reuse.
    """
    if not pid or int(pid) <= 0:
        return False
    pid_int = int(pid)
    if os.name == "nt":
        try:
            import ctypes

            SYNCHRONIZE = 0x00100000
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                False,
                pid_int,
            )
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return False
                if exit_code.value != 259:  # STILL_ACTIVE
                    return False
                buf = ctypes.create_unicode_buffer(1024)
                size = ctypes.c_ulong(len(buf))
                if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                    exe_name = Path(buf.value).name.lower()
                    if any(tok in exe_name for tok in ("python", "colab", "pytest")):
                        return True
                    return False
                return True
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid_int, 0)
        return True
    except OSError:
        return False


class AcquireLockManager:
    """Cross-window PID-aware self-healing acquire lock under ``_runtime/queue/acquire_lock.json``.

    Prevents concurrent AI workspaces from sending conflicting acquire commands to host Chrome
    at the same time, while automatically cleaning up zombie locks left by crashed processes.
    """

    def __init__(
        self,
        *,
        root_dir: Path | None = None,
        pid_alive_fn: Callable[[int], bool] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        from colab_pilot import PROJECT_ROOT, ensure_runtime_dirs, is_c_drive_path

        self.root_dir = (root_dir or PROJECT_ROOT).resolve()
        self.paths = ensure_runtime_dirs(self.root_dir)
        self.queue_dir = self.paths["queue_dir"]
        if is_c_drive_path(self.queue_dir):
            raise RuntimeError(f"Zero-C-drive policy violation: queue_dir={self.queue_dir}")
        self.queue_dir.mkdir(parents=True, exist_ok=True)
        self.lock_file = self.queue_dir / "acquire_lock.json"
        self.mutex_file = self.queue_dir / "acquire_lock.json.lock"
        self.pid_alive_fn = pid_alive_fn or is_pilot_pid_alive
        self.sleep_fn = sleep_fn or time.sleep
        self.clock_fn = clock_fn or time.monotonic

    def _read_holder_unlocked(self) -> dict[str, Any] | None:
        raw = read_json_safe(self.lock_file, default=None)
        return raw if isinstance(raw, dict) else None

    def inspect(self) -> dict[str, Any] | None:
        with FileLock(str(self.mutex_file), timeout=10.0):
            holder = self._read_holder_unlocked()
        if not holder:
            return None
        pid = holder.get("pid")
        alive = bool(self.pid_alive_fn(int(pid))) if isinstance(pid, int) else False
        return {**holder, "pid_alive": alive, "stale": not alive}

    def acquire(
        self,
        *,
        target_gpu: str,
        fallback_gpu: str | None = None,
        workspace: str | None = None,
        project: str | None = None,
        channel: str = "auto",
        wait_queue: bool = True,
        poll_interval_sec: float = 2.0,
        progress_interval_sec: float = 30.0,
        max_wait_sec: float | None = None,
        log_fn: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        from colab_pilot import write_json_atomic

        emit = log_fn or (lambda _msg: None)
        t0 = self.clock_fn()
        last_progress_t = -1e9
        lock_id = f"lock-{uuid.uuid4().hex[:10]}"
        my_pid = os.getpid()
        proc_name = Path(os.sys.executable).name if hasattr(os, "sys") else "python.exe"
        try:
            import sys as _sys

            proc_name = Path(_sys.executable).name
        except Exception:
            pass

        while True:
            holder_busy: dict[str, Any] | None = None
            with FileLock(str(self.mutex_file), timeout=10.0):
                holder = self._read_holder_unlocked()
                cleared_stale = False
                stale_holder: dict[str, Any] | None = None
                if holder is not None:
                    h_pid = holder.get("pid")
                    alive = bool(self.pid_alive_fn(int(h_pid))) if isinstance(h_pid, int) else False
                    if not alive:
                        cleared_stale = True
                        stale_holder = dict(holder)
                        emit(
                            f"[colab-pilot] 检测到僵尸抢卡锁（持锁 PID={h_pid} 已退出，原目标={holder.get('target_gpu')}），"
                            "已自动清理并接管！"
                        )
                        holder = None
                    else:
                        holder_busy = dict(holder)

                if holder is None:
                    record = {
                        "lock_id": lock_id,
                        "pid": my_pid,
                        "process_name": proc_name,
                        "started_at": _now_iso(),
                        "workspace": str(Path(workspace).resolve()) if workspace else str(Path.cwd()),
                        "project": (project or Path(workspace).name if workspace else Path.cwd().name),
                        "target_gpu": str(target_gpu or "A100").upper(),
                        "fallback_gpu": str(fallback_gpu).upper() if fallback_gpu else None,
                        "channel": str(channel or "auto").lower(),
                        "watch_run_id": None,
                    }
                    write_json_atomic(self.lock_file, record)
                    return {
                        "acquired": True,
                        "lock_id": lock_id,
                        "record": record,
                        "cleared_stale": cleared_stale,
                        "stale_holder": stale_holder,
                    }

            assert holder_busy is not None
            if not wait_queue:
                return {
                    "acquired": False,
                    "reason": "acquire_lock_busy",
                    "holder": holder_busy,
                }

            now_t = self.clock_fn()
            elapsed = max(0.0, now_t - t0)
            if max_wait_sec is not None and elapsed >= float(max_wait_sec):
                return {
                    "acquired": False,
                    "reason": "acquire_lock_timeout",
                    "holder": holder_busy,
                    "waited_sec": round(elapsed, 1),
                }

            if (now_t - last_progress_t) >= max(0.0, float(progress_interval_sec)):
                last_progress_t = now_t
                emit(
                    f"[colab-pilot] 正在优雅排队等待抢卡锁：另一工作窗口正在抢卡"
                    f"（PID={holder_busy.get('pid')}, 目标={holder_busy.get('target_gpu')}, "
                    f"项目={holder_busy.get('project') or '-'}, 开始于 {holder_busy.get('started_at')}），"
                    f"已等待 {int(elapsed)} 秒..."
                )

            self.sleep_fn(max(0.01, float(poll_interval_sec)))

    def update(self, lock_id: str, **fields: Any) -> bool:
        from colab_pilot import write_json_atomic

        with FileLock(str(self.mutex_file), timeout=10.0):
            holder = self._read_holder_unlocked()
            if not holder or holder.get("lock_id") != lock_id:
                return False
            holder.update(fields)
            holder["updated_at"] = _now_iso()
            write_json_atomic(self.lock_file, holder)
            return True

    def release(self, lock_id: str) -> bool:
        with FileLock(str(self.mutex_file), timeout=10.0):
            holder = self._read_holder_unlocked()
            if not holder or holder.get("lock_id") != lock_id:
                return False
            try:
                self.lock_file.unlink(missing_ok=True)
            except OSError:
                pass
            return True
