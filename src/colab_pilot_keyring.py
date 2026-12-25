"""Zero-C-drive isolated file-backed keyring & silent OAuth2 refresh persistence.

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

COLAB_SCOPE = "https://www.googleapis.com/auth/colaboratory"
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
REQUIRED_COLAB_SCOPES: tuple[str, ...] = (COLAB_SCOPE,)
RECOMMENDED_COLAB_SCOPES: tuple[str, ...] = (COLAB_SCOPE, CLOUD_PLATFORM_SCOPE)


def _is_c_drive(path: Path) -> bool:
    drive = path.drive.upper()
    if drive == "C:":
        return True
    norm = str(path).replace("\\", "/").upper()
    return norm.startswith("C:/")


def mask_email(email: str | None) -> str | None:
    """Mask private email addresses for safe UI/log display (e.g. ``yu***@gmail.com``)."""
    if not email or not isinstance(email, str):
        return None
    cleaned = email.strip()
    if "@" not in cleaned:
        if len(cleaned) <= 2:
            return "***"
        return f"{cleaned[:2]}***"
    local, domain = cleaned.split("@", 1)
    if len(local) <= 1:
        masked_local = "*"
    elif len(local) == 2:
        masked_local = f"{local[0]}***"
    else:
        masked_local = f"{local[:2]}***"
    return f"{masked_local}@{domain}"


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


def _normalize_scopes(raw_scopes: Any) -> list[str]:
    if isinstance(raw_scopes, str):
        return [s for s in raw_scopes.split() if s]
    if isinstance(raw_scopes, (list, tuple, set)):
        return [str(s) for s in raw_scopes if str(s).strip()]
    return []


def parse_expiry_utc(expiry_raw: str | None) -> datetime.datetime | None:
    if not expiry_raw or not isinstance(expiry_raw, str):
        return None
    try:
        exp_dt = datetime.datetime.fromisoformat(expiry_raw.replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
        return exp_dt.astimezone(datetime.timezone.utc)
    except ValueError:
        return None


def inspect_auth_state(auth_dir: Path | None = None) -> dict[str, Any]:
    """Return masked OAuth token status without ever exposing raw token values."""
    store_file = resolve_keyring_file(auth_dir)
    info: dict[str, Any] = {
        "store_path": str(store_file),
        "store_exists": store_file.exists(),
        "bound": False,
        "has_refresh_token": False,
        "has_access_token": False,
        "scopes": [],
        "scopes_count": 0,
        "has_colab_scope": False,
        "missing_required_scopes": list(REQUIRED_COLAB_SCOPES),
        "scopes_complete": False,
        "expiry": None,
        "expired": None,
        "client_id_masked": None,
        "account_masked": None,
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
    account = parsed.get("account")
    scopes = _normalize_scopes(parsed.get("scopes"))
    scope_set = set(scopes)
    missing_req = [s for s in REQUIRED_COLAB_SCOPES if s not in scope_set]
    expiry_raw = parsed.get("expiry")

    info["bound"] = bool(refresh_tok or access_tok)
    info["has_refresh_token"] = bool(refresh_tok)
    info["has_access_token"] = bool(access_tok)
    info["scopes"] = sorted(scope_set)
    info["scopes_count"] = len(scope_set)
    info["has_colab_scope"] = COLAB_SCOPE in scope_set
    info["missing_required_scopes"] = missing_req
    info["scopes_complete"] = bool(info["bound"] and not missing_req)
    if isinstance(client_id, str) and len(client_id) > 8:
        info["client_id_masked"] = f"{client_id[:6]}...{client_id[-6:]}"
    if isinstance(account, str) and account.strip():
        info["account_masked"] = mask_email(account)
    if isinstance(expiry_raw, str) and expiry_raw:
        info["expiry"] = expiry_raw
        exp_dt = parse_expiry_utc(expiry_raw)
        if exp_dt is not None:
            info["expired"] = exp_dt <= datetime.datetime.now(datetime.timezone.utc)
    return info


def save_credentials_to_keyring(creds: Any, auth_dir: Path | None = None) -> None:
    """Atomically persist Google OAuth2 Credentials JSON into the isolated keyring."""
    kr = IsolatedFileKeyring(auth_dir=auth_dir)
    kr.set_password(KEYRING_SERVICE_NAME, KEYRING_USERNAME, creds.to_json())


def load_credentials_from_keyring(auth_dir: Path | None = None) -> Any | None:
    """Load ``google.oauth2.credentials.Credentials`` from the isolated keyring."""
    from google.oauth2.credentials import Credentials

    kr = IsolatedFileKeyring(auth_dir=auth_dir)
    raw = kr.get_password(KEYRING_SERVICE_NAME, KEYRING_USERNAME)
    if not raw:
        return None
    data = json.loads(raw)
    if not isinstance(data, dict):
        return None
    return Credentials.from_authorized_user_info(data)


def credentials_need_refresh(creds: Any, *, min_ttl_seconds: int = 120) -> bool:
    """Return True if ``creds`` has no valid token or expires within ``min_ttl_seconds``."""
    if creds is None:
        return False
    if not getattr(creds, "token", None):
        return True
    if getattr(creds, "expired", False):
        return True
    expiry = getattr(creds, "expiry", None)
    if expiry is None:
        return False
    if expiry.tzinfo is None:
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    else:
        now = datetime.datetime.now(datetime.timezone.utc)
    return (expiry - now).total_seconds() <= max(0, int(min_ttl_seconds))


def ensure_fresh_credentials(
    auth_dir: Path | None = None,
    *,
    min_ttl_seconds: int = 120,
    force_refresh: bool = False,
    request_factory: Any | None = None,
) -> tuple[Any | None, bool, str | None]:
    """Load OAuth2 credentials and silently refresh via ``refresh_token`` if expiring.

    When refreshed, atomically persists the updated ``access_token`` and ``expiry``
    back into ``_runtime/auth/oauth_keyring.json`` so subsequent CLI/monitor runs
    after shutdown or reboot seamlessly reuse the fresh credential.

    Returns ``(creds, refreshed, error_message)``.
    """
    try:
        creds = load_credentials_from_keyring(auth_dir)
    except Exception as exc:
        return None, False, f"读取隔离凭证失败：{type(exc).__name__}"

    if creds is None:
        return None, False, None

    if not force_refresh and not credentials_need_refresh(creds, min_ttl_seconds=min_ttl_seconds):
        return creds, False, None

    if not getattr(creds, "refresh_token", None):
        return creds, False, "本地凭证缺少 refresh_token，无法静默续期，请运行 colab-pilot login 重新授权。"

    try:
        if request_factory is None:
            from google.auth.transport.requests import Request

            req = Request()
        else:
            req = request_factory()
        creds.refresh(req)
        save_credentials_to_keyring(creds, auth_dir=auth_dir)
        return creds, True, None
    except Exception as exc:
        return creds, False, f"静默刷新访问令牌失败：{type(exc).__name__}: {exc}"
