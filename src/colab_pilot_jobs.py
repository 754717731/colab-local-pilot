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

EXCLUDED_FILE_PATTERNS: tuple[str, ...] = (
    "*.env",
    ".env",
    ".env.*",
    "*token*",
    "*secret*",
    "*credentials*",
    "*oauth*.json",
    "*.key",
    "*.pem",
    "*.p12",
    "*.pyc",
    "*.pyo",
    "*.pt",
    "*.pth",
    "*.safetensors",
    "*.ckpt",
    "*.vhdx",
    "*.bin",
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


def _should_exclude_file(rel_posix: str, file_size: int, max_bytes: int = MAX_BUNDLE_FILE_BYTES) -> str | None:
    name = Path(rel_posix).name
    low_name = name.lower()
    for pat in EXCLUDED_FILE_PATTERNS:
        if fnmatch.fnmatch(low_name, pat) or fnmatch.fnmatch(name, pat):
            return f"excluded_pattern:{pat}"
    if file_size > max_bytes:
        return f"exceeds_max_bytes:{file_size}>{max_bytes}"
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

                    reason = _should_exclude_file(rel_posix, size, max_bytes=max_file_bytes)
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
    remote_root: str = "/content/pilot_jobs",
) -> str:
    """Generate the self-contained Python offline daemon script executed on the Colab VM.

    Key guarantees:
      - Locks HF/PyTorch/Pip/Triton/TMP caches to ``/content/pilot_cache/`` (fast local SSD).
      - Runs detached from ``colab exec`` so local VPN drop / PC shutdown never kills training.
      - Dual-split storage (zero local disk usage):
          * Heavy weights/archives -> ``/content/drive/MyDrive/<drive_dir>/`` (atomic replace + fsync + os.sync)
          * Light metrics/logs (<=5 MB) -> GitHub via transient ``http.https://github.com/.extraheader``
            with zero plaintext PAT in ``.git/config`` and full ``***TOKEN***`` redaction.
      - Writes ``job_state.json`` + ``.done`` sentinel, runs ``os.sync() -> sleep(10) -> os.sync()``,
        and invokes ``google.colab.runtime.unassign()`` when ``auto_stop=True``.
    """
    cfg = {
        "job_id": job_id,
        "entry_rel": entry_rel,
        "drive_dir": drive_dir,
        "gh_repo": gh_repo,
        "gh_branch": gh_branch,
        "auto_stop": bool(auto_stop),
        "remote_root": remote_root,
        "max_github_bytes": MAX_GITHUB_SYNC_BYTES,
        "light_exts": list(LIGHT_RESULT_EXTENSIONS),
        "heavy_exts": list(HEAVY_ARTIFACT_EXTENSIONS),
    }
    cfg_json = json.dumps(cfg, ensure_ascii=False, indent=2)

    return f'''#!/usr/bin/env python3
"""Colab Local Pilot — Detached Cloud Offline Training Daemon (job={job_id})."""

from __future__ import annotations

import base64
import datetime
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path

CONFIG = json.loads({cfg_json!r})

JOB_ID = CONFIG["job_id"]
ENTRY_REL = CONFIG["entry_rel"]
DRIVE_DIR = CONFIG["drive_dir"]
GH_REPO = CONFIG["gh_repo"]
GH_BRANCH = CONFIG["gh_branch"]
AUTO_STOP = bool(CONFIG["auto_stop"])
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

_STOP_REQUESTED = False
_SECRET_TOKENS: list[str] = []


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
    tmp = dst.with_name(dst.name + ".tmp")
    with open(src, "rb") as rf, open(tmp, "wb") as wf:
        shutil.copyfileobj(rf, wf, length=1024 * 1024)
        wf.flush()
        os.fsync(wf.fileno())
    os.replace(tmp, dst)


def _ensure_drive_target() -> Path | None:
    mydrive = Path("/content/drive/MyDrive")
    if not mydrive.exists():
        try:
            from google.colab import drive  # type: ignore

            drive.mount("/content/drive", force_remount=False)
        except Exception as exc:
            _log(f"Google Drive 尚未挂载（跳过云盘直传，可通过 colab drivemount 挂载）：{{exc}}")
            return None
    if not mydrive.exists():
        return None
    target = mydrive / DRIVE_DIR
    target.mkdir(parents=True, exist_ok=True)
    return target


def _sync_heavy_to_drive(stage: str) -> dict:
    """Sync checkpoints, heavy artifacts, and full results archive to shared Google Drive."""
    target = _ensure_drive_target()
    if target is None:
        return {{"synced": False, "reason": "drive_not_mounted", "target": None}}

    copied = 0
    for root, dirs, files in os.walk(WORK_DIR):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".ipynb_checkpoints")]
        for fn in files:
            src = Path(root) / fn
            ext = src.suffix.lower()
            is_heavy = ext in HEAVY_EXTS or src.stat().st_size > MAX_GH_BYTES
            if is_heavy or stage == "final":
                rel = src.relative_to(WORK_DIR)
                if ext in HEAVY_EXTS or "output" in rel.parts or "outputs" in rel.parts or "checkpoint" in str(rel).lower():
                    _atomic_copy_file(src, target / "artifacts" / rel)
                    copied += 1

    # Always copy latest train.log & job_state.json to shared Drive
    if LOG_PATH.exists():
        _atomic_copy_file(LOG_PATH, target / "train.log")
    if STATE_PATH.exists():
        _atomic_copy_file(STATE_PATH, target / "job_state.json")

    archive_rel = None
    if stage == "final":
        zip_tmp = JOB_DIR / f"results_{{JOB_ID}}.zip.tmp"
        zip_dst = target / f"results_{{JOB_ID}}.zip"
        with zipfile.ZipFile(zip_tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            if LOG_PATH.exists():
                zf.write(LOG_PATH, arcname="train.log")
            if STATE_PATH.exists():
                zf.write(STATE_PATH, arcname="job_state.json")
            for root, dirs, files in os.walk(WORK_DIR):
                dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".ipynb_checkpoints")]
                for fn in files:
                    src = Path(root) / fn
                    rel = src.relative_to(WORK_DIR)
                    if any(s in fn.lower() for s in (".env", "secret", "token")):
                        continue
                    zf.write(src, arcname=f"work/{{rel.as_posix()}}")
        _atomic_copy_file(zip_tmp, zip_dst)
        zip_tmp.unlink(missing_ok=True)
        archive_rel = str(zip_dst)

    if hasattr(os, "sync"):
        os.sync()
    _log(f"Google Drive 共享目录同步完成（stage={{stage}}, copied={{copied}}, target={{target}}）")
    return {{"synced": True, "stage": stage, "copied": copied, "target": str(target), "archive": archive_rel}}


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
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".ipynb_checkpoints")]
            for fn in files:
                src = Path(root) / fn
                ext = src.suffix.lower()
                if ext not in LIGHT_EXTS:
                    continue
                if any(s in fn.lower() for s in (".env", "secret", "token", "credential")):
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
        "gh_repo": GH_REPO,
        "auto_stop": AUTO_STOP,
        "state": "unpacking",
        "finished": False,
        "returncode": None,
        "started_at": _now_iso(),
        "updated_at": _now_iso(),
        "drive_sync": None,
        "github_sync": None,
        "auto_stop_requested": False,
    }}
    _write_state(state)
    _log(f"脱机守护启动：job={{JOB_ID}}, entry={{ENTRY_REL}}, drive={{DRIVE_DIR}}, auto_stop={{AUTO_STOP}}")

    if BUNDLE_PATH.exists():
        with tarfile.open(BUNDLE_PATH, "r:gz") as tf:
            tf.extractall(WORK_DIR)
        _log(f"代码包已解压至 {{WORK_DIR}}")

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
    last_periodic = time.monotonic()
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
            state["child_pid"] = proc.pid
            _write_state(state)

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
                if time.monotonic() - last_periodic >= 300:
                    last_periodic = time.monotonic()
                    state["updated_at"] = _now_iso()
                    state["drive_sync"] = _sync_heavy_to_drive("periodic")
                    state["github_sync"] = _sync_light_to_github("periodic")
                    _write_state(state)
                time.sleep(2.0)
    except Exception as exc:
        _log(f"运行异常：{{exc}}")
        rc = 1

    state["returncode"] = rc
    state["state"] = "finished" if rc == 0 else "failed"
    state["finished"] = True
    state["finished_at"] = _now_iso()
    state["updated_at"] = _now_iso()
    state["auto_stop_requested"] = AUTO_STOP
    _write_state(state)

    state["drive_sync"] = _sync_heavy_to_drive("final")
    state["github_sync"] = _sync_light_to_github("final")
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


class JobManager:
    """Manages local metadata and remote submission/status/logs for cloud offline jobs."""

    def __init__(
        self,
        *,
        root_dir: Path | None = None,
        runner_fn: Callable[..., Any] | None = None,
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
        return any(j.get("state") in ("submitting", "running", "unpacking") for j in self.list_jobs())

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
        high_mem: bool = False,
        session: str | None = None,
        drive_dir: str | None = None,
        gh_repo: str | None = None,
        gh_token_env: str | None = None,
        auto_stop: bool = False,
        dry_run: bool = False,
        env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        from colab_pilot import (
            SUPPORTED_GPUS,
            build_isolated_env,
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

        src_dir = Path(code_dir).resolve()
        proj_slug = _sanitize_slug(src_dir.name)
        safe_drive_dir = validate_drive_dir(drive_dir, proj_slug)
        safe_gh_repo = validate_gh_repo(gh_repo)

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
            "reuse_session": bool(session and session.strip()),
            "gpu": gpu_up,
            "fallback": fb_up,
            "high_mem": primary_high_mem,
            "high_mem_clamped": high_mem_clamped,
            "code_dir": str(src_dir),
            "entry": manifest.entry_rel,
            "drive_dir": safe_drive_dir,
            "gh_repo": safe_gh_repo,
            "gh_token_env": gh_token_env.strip() if gh_token_env else None,
            "gh_token_present": gh_token_present,
            "auto_stop": bool(auto_stop),
            "dry_run": bool(dry_run),
            "state": "dry_run_ok" if dry_run else "submitting",
            "detached_pid": None,
            "remote_job_dir": f"/content/pilot_jobs/{job_id}",
            "bundle": manifest.to_dict(),
            "created_at": _now_iso(),
            "updated_at": _now_iso(),
            "last_message": None,
        }

        if dry_run:
            guard_note = f" {high_mem_guard_message(gpu_up)}" if high_mem_clamped else ""
            record["last_message"] = (
                f"干跑预检通过：打包 {manifest.to_dict()['file_count']} 个代码文件"
                f"（{manifest.bundle_size_bytes / 1024:.1f} KB，已自动排除 {manifest.to_dict()['skipped_count']} 个缓存/密钥/大文件），"
                f"重权重存共享云盘 MyDrive/{safe_drive_dir}，轻结果{'同步 ' + safe_gh_repo if safe_gh_repo else '仅走云盘'}。{guard_note}"
            )
            self._upsert_job(record)
            return record

        run_env = env if env is not None else build_isolated_env(self.root_dir)
        colab_exe = str(self.paths["colab_exe"])

        # Step 1: Allocate a new session if user did not specify an existing session
        if record["reuse_session"]:
            # Auto-refresh runtimeProxyInfo token for adopted/long-running sessions (prevents 1h expiry!)
            try:
                from colab_pilot import default_subprocess_runner, refresh_session_proxy_token

                if self.runner_fn is default_subprocess_runner:
                    refresh_session_proxy_token(target_session, root_dir=self.root_dir, env=run_env)
            except Exception:
                pass
        else:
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

        # Step 3: Best-effort non-fatal Google Drive mount (if supported/already authorized)
        try:
            self.runner_fn(
                [colab_exe, "drivemount", "-s", target_session, "/content/drive"],
                env=run_env,
                timeout=25.0,
            )
        except Exception:
            pass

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
        record["last_message"] = (
            f"已成功投递至云端会话 {target_session}（脱机 PID={detached_pid or '?'}）："
            f"本机断网或关机后云端继续跑完，重结果自动存共享云盘 MyDrive/{safe_drive_dir}。"
        )
        self._upsert_job(record)
        return record

    def fetch_remote_status(self, job_id: str, *, env: dict[str, str] | None = None) -> dict[str, Any]:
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
            "import json, pathlib\n"
            f"p = pathlib.Path({state_file!r})\n"
            "print(p.read_text(encoding='utf-8') if p.exists() else json.dumps({'missing': True}))\n"
        )
        res = self.runner_fn(
            [colab_exe, "exec", "-s", job["session"], "--timeout", "25"],
            env=run_env,
            input_text=probe,
            timeout=45.0,
        )
        if res.returncode == 0 and res.stdout.strip():
            try:
                remote = json.loads(res.stdout.strip().splitlines()[-1] if "\n" not in res.stdout.strip() else res.stdout.strip())
                if isinstance(remote, dict) and not remote.get("missing"):
                    job["remote_state"] = remote
                    if remote.get("state"):
                        job["state"] = remote["state"]
                    job["finished"] = bool(remote.get("finished", False))
                    job["updated_at"] = _now_iso()
                    self._upsert_job(job)
            except Exception:
                pass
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
