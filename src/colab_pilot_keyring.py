"""Zero-C-drive isolated file-backed keyring for Google Colab CLI & Colab Monitor.

Both ``google-colab-cli`` (>=0.8.0) and ``colab-monitor`` store and read the
Colab OAuth2 token JSON via Python's ``keyring`` library under:
    service = "google-colab-cli"
    username = "oauth_token"

On Windows, ``keyring`` defaults to Windows Credential Manager (WinVault), which
writes credentials into the OS profile on ``C:\\``. By activating this backend
via ``PYTHON_KEYRING_BACKEND=colab_pilot_keyring.IsolatedFileKeyring`` and
setting ``COLAB_PILOT_AUTH_DIR=<project>\\_runtime\\auth``, both upstream tools
transparently share a single isolated JSON credential store strictly under
``_runtime\\auth\\oauth_keyring.json`` with zero writes to ``C:\\``.
"""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
from typing import Any

from filelock import FileLock
from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError

KEYRING_SERVICE_NAME = "google-colab-cli"
KEYRING_USERNAME = "oauth_token"
KEYRING_FILENAME = "oauth_keyring.json"


def _is_c_drive(path: Path) -> bool:
    drive = path.drive.upper()
    if drive == "C:":
        return True
    norm = str(path).replace("\\", "/").upper()
    return norm.startswith("C:/")


def resolve_auth_dir() -> Path:
    """Resolve the isolated auth directory strictly outside C:\\."""
    env_dir = os.environ.get("COLAB_PILOT_AUTH_DIR")
    if env_dir:
        auth_dir = Path(env_dir).resolve()
    else:
        project_root = Path(__file__).resolve().parent.parent
        auth_dir = (project_root / "_runtime" / "auth").resolve()

    if _is_c_drive(auth_dir):
        raise RuntimeError(
            f"Refusing to store Colab credentials on C: drive ({auth_dir}). "
            "Set COLAB_PILOT_AUTH_DIR to a non-system drive directory."
        )
    auth_dir.mkdir(parents=True, exist_ok=True)
    return auth_dir


def resolve_keyring_file(auth_dir: Path | None = None) -> Path:
    base = auth_dir if auth_dir is not None else resolve_auth_dir()
    if _is_c_drive(base):
        raise RuntimeError(f"Refusing to use C: drive keyring path: {base}")
    base.mkdir(parents=True, exist_ok=True)
    return base / KEYRING_FILENAME


class IsolatedFileKeyring(KeyringBackend):
    """File-backed keyring restricted to ``_runtime/auth/oauth_keyring.json``."""

    priority = 10  # Higher than WinVaultKeyring so it always wins when loaded.

    def __init__(self, auth_dir: Path | None = None) -> None:
        super().__init__()
        self._explicit_auth_dir = auth_dir

    @property
    def store_path(self) -> Path:
        return resolve_keyring_file(self._explicit_auth_dir)

    @property
    def lock_path(self) -> Path:
        return self.store_path.with_suffix(".json.lock")

    def _read_store(self) -> dict[str, dict[str, str]]:
        path = self.store_path
        if not path.exists():
            return {}
        try:
            raw = path.read_text(encoding="utf-8")
            if not raw.strip():
                return {}
            data = json.loads(raw)
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _write_store(self, data: dict[str, dict[str, str]]) -> None:
        path = self.store_path
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = path.with_suffix(".json.tmp")
        payload = json.dumps(data, indent=2, ensure_ascii=False)
        tmp_path.write_text(payload, encoding="utf-8")
        os.replace(tmp_path, path)

    def get_password(self, service: str, username: str) -> str | None:
        with FileLock(str(self.lock_path)):
            data = self._read_store()
            svc = data.get(service)
            if isinstance(svc, dict):
                val = svc.get(username)
                return str(val) if val is not None else None
            return None

    def set_password(self, service: str, username: str, password: str) -> None:
        with FileLock(str(self.lock_path)):
            data = self._read_store()
            svc = data.get(service)
            if not isinstance(svc, dict):
                svc = {}
            svc[username] = password
            data[service] = svc
            self._write_store(data)

    def delete_password(self, service: str, username: str) -> None:
        with FileLock(str(self.lock_path)):
            data = self._read_store()
            svc = data.get(service)
            if not isinstance(svc, dict) or username not in svc:
                raise PasswordDeleteError(f"Credential not found for {service}/{username}")
            del svc[username]
            if not svc:
                del data[service]
            self._write_store(data)


def inspect_auth_state(auth_dir: Path | None = None) -> dict[str, Any]:
    """Return masked OAuth token status without ever exposing raw token values."""
    store_file = resolve_keyring_file(auth_dir)
    info: dict[str, Any] = {
        "store_path": str(store_file),
        "store_exists": store_file.exists(),
        "bound": False,
        "has_refresh_token": False,
        "has_access_token": False,
        "scopes_count": 0,
        "expiry": None,
        "expired": None,
        "client_id_masked": None,
    }
    if not store_file.exists():
        return info

    kr = IsolatedFileKeyring(auth_dir=store_file.parent)
    raw = kr.get_password(KEYRING_SERVICE_NAME, KEYRING_USERNAME)
    if not raw:
        return info

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        info["bound"] = True
        info["parse_error"] = "stored_token_not_valid_json"
        return info

    if not isinstance(parsed, dict):
        return info

    access_tok = parsed.get("token")
    refresh_tok = parsed.get("refresh_token")
    client_id = parsed.get("client_id")
    scopes = parsed.get("scopes") or []
    expiry_raw = parsed.get("expiry")

    info["bound"] = bool(refresh_tok or access_tok)
    info["has_refresh_token"] = bool(refresh_tok)
    info["has_access_token"] = bool(access_tok)
    info["scopes_count"] = len(scopes) if isinstance(scopes, list) else 0
    if isinstance(client_id, str) and len(client_id) > 8:
        info["client_id_masked"] = f"{client_id[:6]}...{client_id[-6:]}"
    if isinstance(expiry_raw, str) and expiry_raw:
        info["expiry"] = expiry_raw
        try:
            exp_dt = datetime.datetime.fromisoformat(expiry_raw.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
            info["expired"] = exp_dt <= datetime.datetime.now(datetime.timezone.utc)
        except ValueError:
            info["expired"] = None
    return info
