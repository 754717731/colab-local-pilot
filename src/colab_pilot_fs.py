"""Windows NTFS-safe atomic file I/O primitives for Colab Local Pilot.

Eliminates cross-process ``PermissionError: [WinError 5]`` / ``[WinError 32]``
collisions between the background GPU watcher, the ``:8765`` web monitor,
CLI commands, keyring refresh, and Windows Defender real-time scanning via:
  1. PID + random UUID unique temporary filenames (zero shared ``.tmp`` contention)
     with ``finally`` orphan cleanup.
  2. Micro-backoff retries (default 15 attempts, ~1.8s budget) around ``os.replace``
     for transient Windows/POSIX sharing or permission errors.
  3. Ultra-short handle reads via ``Path.read_bytes()`` with transient read retries
     (default 5 attempts x 10ms) and strict zero-C-drive write guards.
"""

from __future__ import annotations

import errno
import json
import os
import random
import threading
import time
import uuid
import weakref
from pathlib import Path
from typing import Any, Callable

DEFAULT_REPLACE_MAX_RETRIES = 15
DEFAULT_READ_MAX_RETRIES = 5
DEFAULT_READ_RETRY_DELAY_SEC = 0.01

_RETRYABLE_WINERRORS = frozenset({5, 32})
_RETRYABLE_ERRNOS = frozenset(
    {
        errno.EACCES,
        errno.EPERM,
        errno.EBUSY,
    }
)


class _PathLockBox:
    """Weak-referenceable container holding a per-path reentrant lock."""

    __slots__ = ("lock", "__weakref__")

    def __init__(self) -> None:
        self.lock = threading.RLock()


_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: weakref.WeakValueDictionary[str, _PathLockBox] = weakref.WeakValueDictionary()


def _get_path_lock(path: Path) -> _PathLockBox:
    """Return a weakly-cached per-path lock to serialize leaf NTFS syscalls within this process."""
    try:
        key = os.path.normcase(str(path.resolve()))
    except OSError:
        key = os.path.normcase(str(path))
    with _PATH_LOCKS_GUARD:
        box = _PATH_LOCKS.get(key)
        if box is None:
            box = _PathLockBox()
            _PATH_LOCKS[key] = box
        return box


def is_c_drive_path(path_value: str | Path) -> bool:
    """Return True if ``path_value`` points to the Windows C: drive."""
    text = str(path_value).strip().replace("\\", "/")
    if len(text) >= 2 and text[1] == ":" and text[0].upper() == "C":
        return True
    try:
        resolved = str(Path(path_value).resolve()).replace("\\", "/")
        return len(resolved) >= 2 and resolved[1] == ":" and resolved[0].upper() == "C"
    except OSError:
        return False


def is_retryable_fs_error(exc: BaseException) -> bool:
    """Return True if ``exc`` is a transient Windows/POSIX lock or access collision."""
    if isinstance(exc, PermissionError):
        return True
    if isinstance(exc, OSError):
        winerr = getattr(exc, "winerror", None)
        if winerr in _RETRYABLE_WINERRORS:
            return True
        if exc.errno in _RETRYABLE_ERRNOS:
            return True
    return False


def make_atomic_temp_path(dst_path: Path) -> Path:
    """Build a collision-free sibling temp path: ``<dst>.<pid>.<rand8>.tmp``."""
    return Path(f"{dst_path}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")


def replace_file_with_retry(
    tmp_path: Path,
    dst_path: Path,
    *,
    max_retries: int = DEFAULT_REPLACE_MAX_RETRIES,
    sleep_fn: Callable[[float], None] | None = None,
) -> None:
    """Atomically replace ``dst_path`` with ``tmp_path``, retrying transient WinError 5/32 locks."""
    retries = max(0, int(max_retries))
    sleeper = sleep_fn if sleep_fn is not None else time.sleep
    lock_box = _get_path_lock(dst_path)
    for attempt in range(retries + 1):
        try:
            with lock_box.lock:
                os.replace(tmp_path, dst_path)
            return
        except OSError as exc:
            if not is_retryable_fs_error(exc) or attempt >= retries:
                raise
            delay = (0.015 * (attempt + 1)) + random.uniform(0.0, 0.01)
            sleeper(delay)


def write_bytes_atomic(
    path: Path,
    payload: bytes,
    *,
    max_retries: int = DEFAULT_REPLACE_MAX_RETRIES,
    sleep_fn: Callable[[float], None] | None = None,
) -> None:
    """Write ``payload`` to a unique temp file, replace with retry, and always clean up temp file."""
    if is_c_drive_path(path):
        raise RuntimeError(f"Refusing to write file on C: drive: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = make_atomic_temp_path(path)
    try:
        with open(tmp_path, "wb") as fh:
            fh.write(payload)
            fh.flush()
        replace_file_with_retry(
            tmp_path,
            path,
            max_retries=max_retries,
            sleep_fn=sleep_fn,
        )
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def write_text_atomic(
    path: Path,
    text: str,
    *,
    encoding: str = "utf-8",
    max_retries: int = DEFAULT_REPLACE_MAX_RETRIES,
    sleep_fn: Callable[[float], None] | None = None,
) -> None:
    """Atomically write UTF-8 text using unique temp file + Windows lock retry."""
    write_bytes_atomic(
        path,
        text.encode(encoding),
        max_retries=max_retries,
        sleep_fn=sleep_fn,
    )


def write_json_atomic_raw(
    path: Path,
    data: Any,
    *,
    max_retries: int = DEFAULT_REPLACE_MAX_RETRIES,
    sleep_fn: Callable[[float], None] | None = None,
) -> None:
    """Atomically write JSON without redaction (for credential stores & pre-redacted data)."""
    if is_c_drive_path(path):
        raise RuntimeError(f"Refusing to write JSON file on C: drive: {path}")
    payload = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
    write_bytes_atomic(
        path,
        payload,
        max_retries=max_retries,
        sleep_fn=sleep_fn,
    )


def read_bytes_with_retry(
    path: Path,
    *,
    max_retries: int = DEFAULT_READ_MAX_RETRIES,
    retry_delay_sec: float = DEFAULT_READ_RETRY_DELAY_SEC,
    sleep_fn: Callable[[float], None] | None = None,
) -> bytes:
    """Read file bytes in one short handle (<0.1ms) with micro-retries on transient lock errors."""
    retries = max(0, int(max_retries))
    sleeper = sleep_fn if sleep_fn is not None else time.sleep
    lock_box = _get_path_lock(path)
    for attempt in range(retries + 1):
        try:
            with lock_box.lock:
                return path.read_bytes()
        except FileNotFoundError:
            raise
        except OSError as exc:
            if not is_retryable_fs_error(exc) or attempt >= retries:
                raise
            sleeper(retry_delay_sec)
    raise AssertionError("unreachable")


def read_text_with_retry(
    path: Path,
    *,
    encoding: str = "utf-8",
    errors: str = "strict",
    max_retries: int = DEFAULT_READ_MAX_RETRIES,
    retry_delay_sec: float = DEFAULT_READ_RETRY_DELAY_SEC,
    sleep_fn: Callable[[float], None] | None = None,
) -> str:
    """Read file text via ``read_bytes_with_retry`` to minimize Windows handle lock duration."""
    raw = read_bytes_with_retry(
        path,
        max_retries=max_retries,
        retry_delay_sec=retry_delay_sec,
        sleep_fn=sleep_fn,
    )
    return raw.decode(encoding, errors=errors)


def read_json_safe(
    path: Path,
    *,
    default: Any = None,
    max_retries: int = DEFAULT_READ_MAX_RETRIES,
    retry_delay_sec: float = DEFAULT_READ_RETRY_DELAY_SEC,
    sleep_fn: Callable[[float], None] | None = None,
) -> Any:
    """Read & parse JSON with ultra-short ``read_bytes()`` handle + 5x 10ms retry on lock/decode races."""
    if not path.exists():
        return default
    retries = max(0, int(max_retries))
    sleeper = sleep_fn if sleep_fn is not None else time.sleep
    lock_box = _get_path_lock(path)
    for attempt in range(retries + 1):
        try:
            with lock_box.lock:
                raw = path.read_bytes()
            if not raw.strip():
                return default
            return json.loads(raw.decode("utf-8"))
        except FileNotFoundError:
            return default
        except (json.JSONDecodeError, UnicodeDecodeError):
            if attempt >= retries:
                return default
            sleeper(retry_delay_sec)
        except OSError as exc:
            if not is_retryable_fs_error(exc) or attempt >= retries:
                return default
            sleeper(retry_delay_sec)
    return default
