#!/usr/bin/env python3
"""Colab Local Pilot V4 — GitHub Private Orphan-Branch Relay & Host Bundle Builder.

Provides:
  1. Auto-discovery of existing private GitHub sync repo + Fine-grained PAT from
     local ``*.env`` files, persisted exclusively inside gitignored
     ``_runtime/auth/host_relay_config.json`` (zero writes to C:\\, zero Git leaks).
  2. ``GitHubRelayClient`` operating strictly on an isolated orphan branch
     (``pilot-host-relay``) without ever touching ``main`` or ``master``.
     - ``If-None-Match`` ETag caching (HTTP 304 consumes zero GitHub API quota).
     - Optimistic ``sha`` concurrency control with automatic HTTP 409 Conflict retry.
     - HMAC-SHA256 command signing via local ``relay_secret``.
     - Strict ``***TOKEN***`` redaction across all errors, logs, and status outputs.
  3. ``build_host_bundle`` generating the ready-to-copy Windows host Chrome MV3
     extension + one-click installer package (default: ``D:\\Orca-main\\主机代开卡一键安装包``).
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from colab_pilot_fs import (
    is_c_drive_path,
    read_json_safe,
    write_json_atomic_raw,
    write_text_atomic,
)

DEFAULT_RELAY_BRANCH = "pilot-host-relay"
DEFAULT_COMMAND_PATH = "command.json"
DEFAULT_STATUS_PATH = "host_status.json"
DEFAULT_EXTENSION_RELEASE_PATH = "extension_release.json"
HOST_OTA_META_FILENAME = "host_ota_release_meta.json"
HOST_HEARTBEAT_TTL_SEC = 420.0  # 7 min grace over 3-min heartbeat interval

# Strictly whitelisted, clean, UTF-8 extension source files eligible for cloud OTA release.
# CRITICAL: `relay_config.json` is NEVER included here (host keeps its local credentials intact).
EXTENSION_RELEASE_FILES: tuple[str, ...] = (
    "manifest.json",
    "background.js",
    "colab_content.js",
    "popup.html",
    "popup.js",
)
_SAFE_OTA_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_OTA_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[.-][A-Za-z0-9]+)?$")
_OTA_FORBIDDEN_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bya29\.[A-Za-z0-9._\-]{12,}\b"),
    re.compile(r"\b1//[A-Za-z0-9._\-]{12,}\b"),
)

DEFAULT_HOST_DOM_CONFIG: dict[str, Any] = {
    "ready_timeout_ms": 30000,
    "dialog_open_timeout_ms": 5000,
    "menu_open_timeout_ms": 3000,
    "connect_timeout_ms": 75000,
    "drive_mount_timeout_ms": 25000,
    "files_pane_open_timeout_ms": 5000,
    "human_delay_min_ms": 1800,
    "human_delay_max_ms": 3500,
    "runtime_menu_selectors": ["#runtime-menu-button"],
    "change_runtime_item_selectors": [
        '#runtime-menu [command="change-runtime-type"]',
        '[role="menuitem"][command="change-runtime-type"]',
    ],
    "file_menu_selectors": ["#file-menu-button"],
    "save_menu_item_selectors": [
        '#file-menu [command="save"]',
        '[role="menuitem"][command="save"]',
    ],
    "files_sidebar_selectors": [
        'colab-left-pane md-icon-button[command="show-files"]',
        'md-icon-button[command="show-files"]',
        '[command="show-files"]',
    ],
    "mount_drive_button_selectors": [
        "md-icon-button.mount-drive-button",
        ".mount-drive-button",
    ],
    "connect_dropdown_selectors": [
        "#connect-dropdown",
        '[aria-label*="Additional connection options"]',
    ],
    "connect_button_selectors": ["colab-connect-button", "#connect"],
    "save_button_selectors": ['md-filled-button[value="ok"]'],
    "ignore_safety_selectors": [],
    "extra_safety_selectors": [],
}

_DOM_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "ready_timeout_ms": (500, 90000),
    "dialog_open_timeout_ms": (300, 20000),
    "menu_open_timeout_ms": (200, 10000),
    "connect_timeout_ms": (5000, 180000),
    "drive_mount_timeout_ms": (1000, 60000),
    "files_pane_open_timeout_ms": (500, 20000),
    "human_delay_min_ms": (0, 10000),
    "human_delay_max_ms": (0, 15000),
}

_DOM_SELECTOR_KEYS: tuple[str, ...] = (
    "runtime_menu_selectors",
    "change_runtime_item_selectors",
    "file_menu_selectors",
    "save_menu_item_selectors",
    "files_sidebar_selectors",
    "mount_drive_button_selectors",
    "connect_dropdown_selectors",
    "connect_button_selectors",
    "save_button_selectors",
    "ignore_safety_selectors",
    "extra_safety_selectors",
)

_CANONICAL_DRIVE_NOTEBOOK_RE = re.compile(
    r"^https://colab\.research\.google\.com/drive/([A-Za-z0-9_-]{15,})(?:[/?#]|$)",
    re.IGNORECASE,
)


def sanitize_pinned_notebook_url(raw: Any) -> str | None:
    """Extract canonical ``https://colab.research.google.com/drive/<ID>?hl=en`` (never ``#create=true``)."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    m = _CANONICAL_DRIVE_NOTEBOOK_RE.match(s)
    if not m:
        return None
    return f"https://colab.research.google.com/drive/{m.group(1)}?hl=en"


def format_pinned_notebook_short(raw: Any) -> str | None:
    """Format a compact UI label like ``/drive/1AbCdE...xYz9`` without exposing full URL clutter."""
    canon = sanitize_pinned_notebook_url(raw)
    if not canon:
        return None
    m = _CANONICAL_DRIVE_NOTEBOOK_RE.match(canon)
    if not m:
        return None
    nid = m.group(1)
    if len(nid) <= 12:
        return f"/drive/{nid}"
    return f"/drive/{nid[:6]}...{nid[-4:]}"


def sanitize_dom_config(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Validate pure-JSON remote selector & timing config (100% MV3 CSP safe, zero eval)."""
    out: dict[str, Any] = {
        k: (list(v) if isinstance(v, list) else v) for k, v in DEFAULT_HOST_DOM_CONFIG.items()
    }
    if not isinstance(raw, dict):
        return out
    for key, (lo, hi) in _DOM_INT_BOUNDS.items():
        if key in raw and raw[key] is not None:
            try:
                val = int(raw[key])
                out[key] = max(lo, min(hi, val))
            except (TypeError, ValueError):
                pass
    for key in _DOM_SELECTOR_KEYS:
        if key in raw and isinstance(raw[key], list):
            cleaned: list[str] = []
            for item in raw[key]:
                if isinstance(item, str):
                    s = item.strip()
                    if s and len(s) <= 240:
                        cleaned.append(s)
            if cleaned or key in ("ignore_safety_selectors", "extra_safety_selectors"):
                out[key] = cleaned
    if "pinned_notebook_url" in raw:
        raw_pin = raw["pinned_notebook_url"]
        if raw_pin is None or (isinstance(raw_pin, str) and raw_pin.strip().lower() in ("", "reset", "clear", "none")):
            out["pinned_notebook_url"] = ""
        else:
            canon_pin = sanitize_pinned_notebook_url(raw_pin)
            if canon_pin:
                out["pinned_notebook_url"] = canon_pin
    return out


def resolve_dom_config_path(root_dir: Path | None = None) -> Path:
    from colab_pilot import ensure_runtime_dirs

    paths = ensure_runtime_dirs(root_dir)
    p = paths["auth"] / "host_dom_config.json"
    if is_c_drive_path(p):
        raise RuntimeError(f"Zero-C-drive policy violation: dom_config cannot be on C: ({p})")
    return p


def load_dom_config(root_dir: Path | None = None) -> dict[str, Any]:
    raw = read_json_safe(resolve_dom_config_path(root_dir), default=None)
    return sanitize_dom_config(raw if isinstance(raw, dict) else None)


def save_dom_config(raw: dict[str, Any], root_dir: Path | None = None) -> dict[str, Any]:
    clean = sanitize_dom_config(raw)
    write_json_atomic_raw(resolve_dom_config_path(root_dir), clean)
    return clean

DEFAULT_ENV_CANDIDATES: tuple[Path, ...] = (
    Path(r"D:\Orca-main\wsp_arch_arena\neumann_github_sync.env"),
    Path(r"D:\Orca-main\wsp_brain_map\wsp_github_sync.env"),
)

DEFAULT_HOST_BUNDLE_DIR = Path(r"D:\Orca-main\主机代开卡一键安装包")

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_PLACEHOLDER_MARKERS = ("REPLACE_BY_", "YOUR_TOKEN", "OWNER/PRIVATE_REPO", "***TOKEN***")


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _redact(text: str) -> str:
    if not text:
        return text
    try:
        from colab_pilot import redact_secrets

        return redact_secrets(text)
    except Exception:
        out = re.sub(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b", "***TOKEN***", text)
        out = re.sub(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b", "***TOKEN***", out)
        out = re.sub(r"(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]{12,}", r"\1***TOKEN***", out)
        return out


def _redact_obj(obj: Any) -> Any:
    try:
        from colab_pilot import redact_obj

        return redact_obj(obj)
    except Exception:
        return obj


def sign_relay_command(cmd: dict[str, Any], relay_secret: str) -> str:
    """Compute HMAC-SHA256 signature for ``command.json`` integrity verification."""
    canonical = "|".join(
        [
            str(cmd.get("cmd_id") or ""),
            str(cmd.get("action") or ""),
            str(cmd.get("gpu") or ""),
            str(cmd.get("issued_at") or ""),
        ]
    )
    return hmac.new(
        relay_secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_relay_command(cmd: dict[str, Any], relay_secret: str) -> bool:
    """Constant-time verify HMAC-SHA256 signature on a relay command."""
    sig = str(cmd.get("sig") or "").strip()
    if not sig or not relay_secret:
        return False
    expected = sign_relay_command(cmd, relay_secret)
    return hmac.compare_digest(sig.lower(), expected.lower())


def get_local_extension_version(root_dir: Path | None = None) -> str:
    """Read current extension version from git-tracked ``host_chrome_extension/manifest.json``."""
    from colab_pilot import PROJECT_ROOT

    project_root = (root_dir or PROJECT_ROOT).resolve()
    manifest_path = project_root / "host_chrome_extension" / "manifest.json"
    data = read_json_safe(manifest_path, default=None)
    if isinstance(data, dict) and data.get("version"):
        return str(data["version"]).strip()
    return "4.7.1"


def _sha256_utf8_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_extension_release_string(payload: dict[str, Any]) -> str:
    """Deterministic cross-platform (Python 3 / PowerShell 5.1) canonical string for OTA HMAC-SHA256."""
    version = str(payload.get("version") or "").strip()
    published_at = str(payload.get("published_at") or "").strip()
    files = payload.get("files")
    if not isinstance(files, dict) or not files:
        raise RelayError("扩展发布包缺少 files 字段，无法计算签名。")
    parts: list[str] = []
    for rel_name in sorted(files.keys()):
        content = files[rel_name]
        if not isinstance(content, str):
            raise RelayError(f"扩展发布包文件 {rel_name} 内容必须为 UTF-8 字符串。")
        parts.append(f"{rel_name}={_sha256_utf8_hex(content)}")
    return f"v1|{version}|{published_at}|" + ";".join(parts)


def sign_extension_release(payload: dict[str, Any], relay_secret: str) -> str:
    """Compute HMAC-SHA256 hex signature over the entire extension release bundle."""
    if not relay_secret or not relay_secret.strip():
        raise RelayError("缺少 relay_secret，无法为扩展发布包计算 HMAC-SHA256 签名。")
    canonical = canonical_extension_release_string(payload)
    return hmac.new(
        relay_secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_extension_release(payload: dict[str, Any], relay_secret: str) -> tuple[bool, str]:
    """Validate structure, anti-tamper filename guards, manifest version match, and HMAC-SHA256 signature."""
    if not isinstance(payload, dict):
        return False, "invalid_payload_type"
    if not relay_secret or not relay_secret.strip():
        return False, "missing_relay_secret"

    version = str(payload.get("version") or "").strip()
    if not _OTA_VERSION_RE.match(version):
        return False, "invalid_version"

    files = payload.get("files")
    if not isinstance(files, dict) or "manifest.json" not in files:
        return False, "missing_manifest"

    for rel_name, content in files.items():
        if not isinstance(rel_name, str) or not _SAFE_OTA_FILENAME_RE.match(rel_name) or ".." in rel_name:
            return False, f"unsafe_filename:{rel_name}"
        if rel_name.lower() == "relay_config.json":
            return False, "forbidden_relay_config_in_release"
        if not isinstance(content, str):
            return False, f"non_string_content:{rel_name}"

    try:
        manifest_obj = json.loads(files["manifest.json"])
    except Exception:
        return False, "invalid_manifest_json"
    if str(manifest_obj.get("version") or "").strip() != version:
        return False, "manifest_version_mismatch"

    sig = str(payload.get("sig") or "").strip().lower()
    if not sig:
        return False, "missing_signature"
    try:
        expected = sign_extension_release(payload, relay_secret).lower()
    except Exception:
        return False, "sign_computation_failed"
    if not hmac.compare_digest(sig, expected):
        return False, "signature_mismatch"
    return True, "ok"


def build_extension_release_payload(
    template_dir: Path,
    relay_secret: str,
    *,
    published_at: str | None = None,
    forbidden_secrets: tuple[str, ...] | list[str] = (),
) -> dict[str, Any]:
    """Package clean ``host_chrome_extension/`` files into a signed OTA release payload (ZERO secrets)."""
    tpl = Path(template_dir).resolve()
    manifest_file = tpl / "manifest.json"
    if not manifest_file.is_file():
        raise FileNotFoundError(f"未找到扩展源码模板 manifest.json：{manifest_file}")

    files: dict[str, str] = {}
    file_hashes: dict[str, str] = {}
    secret_needles = [s for s in (relay_secret, *forbidden_secrets) if isinstance(s, str) and len(s.strip()) >= 12]

    for rel_name in EXTENSION_RELEASE_FILES:
        if rel_name.lower() == "relay_config.json":
            raise RelayError("安全红线：禁止将 relay_config.json 打包进云端扩展发布包！")
        src = tpl / rel_name
        if not src.is_file():
            raise FileNotFoundError(f"扩展发布包缺少必要文件：{src}")
        raw_text = src.read_text(encoding="utf-8")
        # Normalize CRLF -> LF for deterministic cross-platform SHA-256 & HMAC calculation
        norm_text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
        for pat in _OTA_FORBIDDEN_SECRET_PATTERNS:
            if pat.search(norm_text):
                raise RelayError(f"安全红线拦截：扩展文件 {rel_name} 中检测到疑似真实密钥/Token，拒绝发布！")
        for needle in secret_needles:
            if needle in norm_text:
                raise RelayError(f"安全红线拦截：扩展文件 {rel_name} 中检测到本地密钥字面量，拒绝发布！")
        files[rel_name] = norm_text
        file_hashes[rel_name] = _sha256_utf8_hex(norm_text)

    manifest_obj = json.loads(files["manifest.json"])
    version = str(manifest_obj.get("version") or "").strip()
    if not _OTA_VERSION_RE.match(version):
        raise RelayError(f"manifest.json 版本号格式非法：{version!r}")

    pub_at = published_at or _now_iso()
    payload: dict[str, Any] = {
        "schema": 1,
        "version": version,
        "published_at": pub_at,
        "sig_alg": "hmac-sha256-v1",
        "files": files,
        "file_hashes": file_hashes,
    }
    payload["sig"] = sign_extension_release(payload, relay_secret)
    ok, reason = verify_extension_release(payload, relay_secret)
    if not ok:
        raise RelayError(f"内部自检失败：扩展发布包签名校验未通过 ({reason})")
    return payload


def resolve_ota_meta_path(root_dir: Path | None = None) -> Path:
    from colab_pilot import ensure_runtime_dirs

    paths = ensure_runtime_dirs(root_dir)
    p = paths["auth"] / HOST_OTA_META_FILENAME
    if is_c_drive_path(p):
        raise RuntimeError(f"Zero-C-drive policy violation: ota meta cannot be on C: ({p})")
    return p


def load_ota_release_meta(root_dir: Path | None = None) -> dict[str, Any] | None:
    raw = read_json_safe(resolve_ota_meta_path(root_dir), default=None)
    return raw if isinstance(raw, dict) else None


def parse_github_sync_env(env_path: Path) -> tuple[str, str] | None:
    """Extract ``(owner/repo, pat)`` from a local ``*_github_sync.env`` file."""
    if not env_path.is_file():
        return None
    try:
        raw = env_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    kv: dict[str, str] = {}
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        key = k.strip()
        val = v.strip().strip('"').strip("'").strip()
        if key and val:
            kv[key] = val

    repo: str | None = None
    token: str | None = None
    for k, v in kv.items():
        ku = k.upper()
        if repo is None and (ku.endswith("_GH_REPO") or ku in ("GH_REPO", "GITHUB_REPO", "REPO")):
            cand = v.strip()
            if cand.startswith("https://github.com/"):
                cand = cand[len("https://github.com/") :]
            if cand.endswith(".git"):
                cand = cand[:-4]
            cand = cand.strip("/")
            if _REPO_SLUG_RE.match(cand):
                repo = cand
        if token is None and (
            ku.endswith("_GH_TOKEN")
            or ku in ("GH_TOKEN", "GITHUB_TOKEN", "GITHUB_PAT", "PAT")
            or ku.endswith("_PAT")
        ):
            if not any(m in v for m in _PLACEHOLDER_MARKERS):
                token = v

    if repo and token:
        return repo, token
    return None


def resolve_relay_config_path(root_dir: Path | None = None) -> Path:
    from colab_pilot import ensure_runtime_dirs

    paths = ensure_runtime_dirs(root_dir)
    cfg_path = paths["auth"] / "host_relay_config.json"
    if is_c_drive_path(cfg_path):
        raise RuntimeError(f"Zero-C-drive policy violation: relay config cannot be on C: ({cfg_path})")
    return cfg_path


def load_relay_config(root_dir: Path | None = None) -> dict[str, Any] | None:
    """Load existing ``_runtime/auth/host_relay_config.json`` if valid."""
    cfg_path = resolve_relay_config_path(root_dir)
    raw = read_json_safe(cfg_path, default=None)
    if not isinstance(raw, dict):
        return None
    repo = str(raw.get("repo") or "").strip()
    token = str(raw.get("token") or "").strip()
    secret = str(raw.get("relay_secret") or "").strip()
    branch = str(raw.get("branch") or DEFAULT_RELAY_BRANCH).strip() or DEFAULT_RELAY_BRANCH
    if not (_REPO_SLUG_RE.match(repo) and token and secret):
        return None
    if any(m in token for m in _PLACEHOLDER_MARKERS) or any(m in secret for m in _PLACEHOLDER_MARKERS):
        return None
    return {
        "repo": repo,
        "branch": branch,
        "token": token,
        "relay_secret": secret,
        "source_env": raw.get("source_env"),
        "created_at": raw.get("created_at"),
        "updated_at": raw.get("updated_at"),
        "config_path": str(cfg_path),
    }


def load_or_init_relay_config(
    *,
    root_dir: Path | None = None,
    env_candidates: tuple[Path, ...] | list[Path] | None = None,
    branch: str = DEFAULT_RELAY_BRANCH,
    force_reimport: bool = False,
) -> dict[str, Any]:
    """Load or auto-initialize ``_runtime/auth/host_relay_config.json`` from local sync env files."""
    cfg_path = resolve_relay_config_path(root_dir)
    existing = None if force_reimport else load_relay_config(root_dir)
    if existing is not None:
        return existing

    candidates = tuple(env_candidates) if env_candidates is not None else DEFAULT_ENV_CANDIDATES
    chosen_repo: str | None = None
    chosen_token: str | None = None
    chosen_src: str | None = None

    for cand in candidates:
        parsed = parse_github_sync_env(Path(cand))
        if parsed is not None:
            chosen_repo, chosen_token = parsed
            chosen_src = str(Path(cand))
            break

    if not chosen_repo or not chosen_token:
        searched = ", ".join(str(p) for p in candidates)
        raise FileNotFoundError(
            f"未能在本地同步配置文件中找到有效的 GitHub 私有仓库与 Token（已检查：{searched}）。"
        )

    old_raw = read_json_safe(cfg_path, default=None)
    relay_secret = ""
    if isinstance(old_raw, dict):
        old_sec = str(old_raw.get("relay_secret") or "").strip()
        if len(old_sec) >= 24 and not any(m in old_sec for m in _PLACEHOLDER_MARKERS):
            relay_secret = old_sec
    if not relay_secret:
        relay_secret = secrets.token_hex(24)

    now = _now_iso()
    record = {
        "repo": chosen_repo,
        "branch": branch or DEFAULT_RELAY_BRANCH,
        "token": chosen_token,
        "relay_secret": relay_secret,
        "source_env": chosen_src,
        "created_at": (old_raw.get("created_at") if isinstance(old_raw, dict) else None) or now,
        "updated_at": now,
    }
    # MUST use raw atomic writer (never redact_obj) so auth file keeps usable credentials in gitignored _runtime/auth/.
    write_json_atomic_raw(cfg_path, record)
    try:
        os.chmod(cfg_path, 0o600)
    except OSError:
        pass
    return {**record, "config_path": str(cfg_path)}


# ---------------------------------------------------------------------------
# GitHub Private Orphan-Branch Relay Client (ETag 304 + 409 SHA Retry)
# ---------------------------------------------------------------------------


@dataclass
class RelayHttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes

    def json_body(self) -> Any:
        if not self.body:
            return None
        return json.loads(self.body.decode("utf-8"))


class RelayError(RuntimeError):
    """Redacted error raised by ``GitHubRelayClient``."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(_redact(message))
        self.status = status


def _resolve_proxy_url(proxy_url: str | None = None) -> str | None:
    if proxy_url is not None:
        return proxy_url.strip() or None
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        v = (os.environ.get(k) or "").strip()
        if v:
            return v
    try:
        from colab_pilot import DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT, check_tcp_port

        if check_tcp_port(DEFAULT_PROXY_HOST, DEFAULT_PROXY_PORT, timeout=0.35):
            return f"http://{DEFAULT_PROXY_HOST}:{DEFAULT_PROXY_PORT}"
    except Exception:
        pass
    return None


def default_github_request(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None = None,
    *,
    timeout: float = 20.0,
    proxy_url: str | None = None,
) -> RelayHttpResponse:
    eff_proxy = _resolve_proxy_url(proxy_url)
    handlers: list[Any] = []
    if eff_proxy:
        handlers.append(urllib.request.ProxyHandler({"http": eff_proxy, "https": eff_proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
    try:
        with opener.open(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return RelayHttpResponse(status=int(resp.status), headers=hdrs, body=resp.read())
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        err_body = b""
        try:
            err_body = exc.read()
        except Exception:
            pass
        return RelayHttpResponse(status=int(exc.code), headers=hdrs, body=err_body)
    except Exception as exc:
        raise RelayError(f"GitHub 中继网络请求失败（{type(exc).__name__}）：{exc}") from exc


def initial_command_payload(relay_secret: str) -> dict[str, Any]:
    now = _now_iso()
    cmd = {
        "cmd_id": "cmd-init",
        "action": "idle",
        "gpu": "A100",
        "high_mem": True,
        "warm_t4_first": False,
        "min_interval_sec": 120,
        "max_interval_sec": 180,
        "max_attempts": 30,
        "issued_at": now,
    }
    cmd["sig"] = sign_relay_command(cmd, relay_secret)
    return cmd


def initial_host_status_payload() -> dict[str, Any]:
    return {
        "host_online": False,
        "heartbeat_at": None,
        "chrome_ua_short": None,
        "pinned_notebook_url": None,
        "pinned_notebook_short": None,
        "drive_mount_attempted": False,
        "drive_mounted_in_page": False,
        "drive_mount_reason": None,
        "drive_mount_saved": False,
        "drive_mount_at": None,
        "active_cmd_id": None,
        "state": "idle",
        "attempt": 0,
        "max_attempts": 30,
        "target_gpu": None,
        "next_wait_sec": None,
        "next_attempt_at": None,
        "last_message": "等待主机真 Chrome 扩展装载并发送首次心跳（闲时对 Google 零请求）。",
        "events": [],
    }


def is_heartbeat_fresh(heartbeat_at: str | None, *, ttl_sec: float = HOST_HEARTBEAT_TTL_SEC, now_dt: datetime.datetime | None = None) -> bool:
    if not heartbeat_at or not isinstance(heartbeat_at, str):
        return False
    try:
        dt = datetime.datetime.fromisoformat(heartbeat_at.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        now = now_dt or datetime.datetime.now(datetime.timezone.utc)
        diff = (now - dt).total_seconds()
        return -60.0 <= diff <= float(ttl_sec)
    except Exception:
        return False


class GitHubRelayClient:
    """ETag-cached, conflict-safe client for the isolated ``pilot-host-relay`` orphan branch."""

    API_BASE = "https://api.github.com"

    def __init__(
        self,
        repo: str,
        token: str,
        relay_secret: str,
        *,
        branch: str = DEFAULT_RELAY_BRANCH,
        proxy_url: str | None = None,
        request_fn: Callable[..., RelayHttpResponse] | None = None,
    ) -> None:
        if not _REPO_SLUG_RE.match(repo.strip()):
            raise RelayError(f"非法 GitHub 仓库名：{repo!r}")
        if not token.strip():
            raise RelayError("缺少 GitHub PAT，无法连接私人中继分支。")
        self.repo = repo.strip()
        self.token = token.strip()
        self.relay_secret = relay_secret.strip()
        self.branch = (branch or DEFAULT_RELAY_BRANCH).strip()
        self.proxy_url = proxy_url
        self._request_fn = request_fn or default_github_request
        # Per-path ETag + SHA + parsed JSON cache
        self._cache: dict[str, dict[str, Any]] = {}

    @classmethod
    def from_config(
        cls,
        cfg: dict[str, Any],
        *,
        proxy_url: str | None = None,
        request_fn: Callable[..., RelayHttpResponse] | None = None,
    ) -> "GitHubRelayClient":
        return cls(
            repo=str(cfg["repo"]),
            token=str(cfg["token"]),
            relay_secret=str(cfg["relay_secret"]),
            branch=str(cfg.get("branch") or DEFAULT_RELAY_BRANCH),
            proxy_url=proxy_url,
            request_fn=request_fn,
        )

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        hdrs = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "colab-local-pilot-v4",
        }
        if extra:
            hdrs.update(extra)
        return hdrs

    def _api(
        self,
        method: str,
        endpoint: str,
        *,
        json_payload: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: float = 20.0,
    ) -> RelayHttpResponse:
        url = f"{self.API_BASE}{endpoint}"
        headers = self._headers(extra_headers)
        body: bytes | None = None
        if json_payload is not None:
            body = json.dumps(json_payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        resp = self._request_fn(
            method,
            url,
            headers,
            body,
            timeout=timeout,
            proxy_url=self.proxy_url,
        )
        return resp

    def _extract_error(self, resp: RelayHttpResponse) -> str:
        try:
            data = resp.json_body()
            if isinstance(data, dict) and data.get("message"):
                return _redact(f"HTTP {resp.status}: {data['message']}")
        except Exception:
            pass
        snippet = resp.body.decode("utf-8", errors="replace")[:240].strip()
        return _redact(f"HTTP {resp.status}: {snippet or 'request failed'}")

    def ensure_orphan_branch(self) -> dict[str, Any]:
        """Ensure isolated orphan branch ``pilot-host-relay`` exists (NEVER touches main/master)."""
        ref_path = f"/repos/{self.repo}/git/ref/heads/{urllib.parse.quote(self.branch, safe='')}"
        check = self._api("GET", ref_path)
        if check.status == 200:
            data = check.json_body() or {}
            sha = (data.get("object") or {}).get("sha")
            return {"ok": True, "created": False, "repo": self.repo, "branch": self.branch, "sha": sha}
        if check.status != 404:
            raise RelayError(f"检查中继分支 {self.branch} 失败：{self._extract_error(check)}", status=check.status)

        # Create completely standalone orphan blobs -> tree (no base_tree) -> commit (parents=[]) -> ref
        init_files = {
            DEFAULT_COMMAND_PATH: json.dumps(initial_command_payload(self.relay_secret), indent=2, ensure_ascii=False) + "\n",
            DEFAULT_STATUS_PATH: json.dumps(initial_host_status_payload(), indent=2, ensure_ascii=False) + "\n",
        }
        tree_entries: list[dict[str, str]] = []
        for path, content_text in init_files.items():
            blob_resp = self._api(
                "POST",
                f"/repos/{self.repo}/git/blobs",
                json_payload={"content": content_text, "encoding": "utf-8"},
            )
            if blob_resp.status not in (200, 201):
                raise RelayError(f"创建中继初始 Blob ({path}) 失败：{self._extract_error(blob_resp)}", status=blob_resp.status)
            blob_sha = (blob_resp.json_body() or {}).get("sha")
            tree_entries.append({"path": path, "mode": "100644", "type": "blob", "sha": blob_sha})

        tree_resp = self._api(
            "POST",
            f"/repos/{self.repo}/git/trees",
            json_payload={"tree": tree_entries},
        )
        if tree_resp.status not in (200, 201):
            raise RelayError(f"创建孤儿分支树失败：{self._extract_error(tree_resp)}", status=tree_resp.status)
        tree_sha = (tree_resp.json_body() or {}).get("sha")

        commit_resp = self._api(
            "POST",
            f"/repos/{self.repo}/git/commits",
            json_payload={
                "message": "init: standalone pilot-host-relay orphan branch",
                "tree": tree_sha,
                "parents": [],
            },
        )
        if commit_resp.status not in (200, 201):
            raise RelayError(f"创建孤儿提交失败：{self._extract_error(commit_resp)}", status=commit_resp.status)
        commit_sha = (commit_resp.json_body() or {}).get("sha")

        create_ref = self._api(
            "POST",
            f"/repos/{self.repo}/git/refs",
            json_payload={"ref": f"refs/heads/{self.branch}", "sha": commit_sha},
        )
        if create_ref.status not in (200, 201):
            # Handle race condition if another process just created the branch
            if create_ref.status == 422:
                recheck = self._api("GET", ref_path)
                if recheck.status == 200:
                    sha = ((recheck.json_body() or {}).get("object") or {}).get("sha")
                    return {"ok": True, "created": False, "repo": self.repo, "branch": self.branch, "sha": sha}
            raise RelayError(f"创建孤儿分支引用失败：{self._extract_error(create_ref)}", status=create_ref.status)

        return {"ok": True, "created": True, "repo": self.repo, "branch": self.branch, "sha": commit_sha}

    def read_json_file(self, path: str, *, use_etag: bool = True) -> tuple[dict[str, Any] | None, str | None, bool]:
        """Read JSON file from orphan branch with ETag ``If-None-Match`` caching.

        Returns ``(parsed_dict_or_none, sha_or_none, not_modified_bool)``.
        When GitHub returns HTTP 304, returns the cached data with ``not_modified=True``
        and consumes zero GitHub API rate-limit quota.
        """
        clean_path = path.lstrip("/")
        endpoint = f"/repos/{self.repo}/contents/{urllib.parse.quote(clean_path, safe='/')}?ref={urllib.parse.quote(self.branch, safe='')}"
        cached = self._cache.get(clean_path)
        extra: dict[str, str] = {}
        if use_etag and cached and cached.get("etag"):
            extra["If-None-Match"] = str(cached["etag"])

        resp = self._api("GET", endpoint, extra_headers=extra)
        if resp.status == 304 and cached is not None:
            return dict(cached["data"]), cached.get("sha"), True
        if resp.status == 404:
            self._cache.pop(clean_path, None)
            return None, None, False
        if resp.status != 200:
            raise RelayError(f"读取中继文件 {clean_path} 失败：{self._extract_error(resp)}", status=resp.status)

        payload = resp.json_body() or {}
        sha = payload.get("sha")
        raw_b64 = str(payload.get("content") or "").replace("\n", "").replace("\r", "")
        decoded = base64.b64decode(raw_b64).decode("utf-8", errors="replace") if raw_b64 else "{}"
        parsed = json.loads(decoded)
        if not isinstance(parsed, dict):
            parsed = {"value": parsed}

        etag = resp.headers.get("etag")
        self._cache[clean_path] = {"etag": etag, "sha": sha, "data": dict(parsed)}
        return parsed, sha, False

    def write_json_file(
        self,
        path: str,
        data: dict[str, Any],
        message: str,
        *,
        max_retries: int = 3,
        redact: bool = True,
    ) -> dict[str, Any]:
        """Write JSON file to orphan branch with automatic HTTP 409 SHA conflict retry."""
        clean_path = path.lstrip("/")
        endpoint = f"/repos/{self.repo}/contents/{urllib.parse.quote(clean_path, safe='/')}"
        safe_data = _redact_obj(data) if redact else data
        encoded = base64.b64encode((json.dumps(safe_data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")).decode("ascii")

        attempts = max(1, int(max_retries))
        last_err = ""
        for attempt in range(1, attempts + 1):
            cached = self._cache.get(clean_path)
            sha = cached.get("sha") if cached else None
            if sha is None:
                _, sha, _ = self.read_json_file(clean_path, use_etag=False)

            body: dict[str, Any] = {
                "message": _redact(message),
                "content": encoded,
                "branch": self.branch,
            }
            if sha:
                body["sha"] = sha

            resp = self._api("PUT", endpoint, json_payload=body)
            if resp.status in (200, 201):
                res_json = resp.json_body() or {}
                new_sha = ((res_json.get("content") or {}).get("sha")) or sha
                self._cache[clean_path] = {
                    "etag": resp.headers.get("etag"),
                    "sha": new_sha,
                    "data": dict(safe_data),
                }
                return {"ok": True, "path": clean_path, "sha": new_sha, "attempts": attempt}

            last_err = self._extract_error(resp)
            if resp.status in (409, 422) and attempt < attempts:
                # Optimistic lock conflict: drop cached sha/etag and re-read latest sha on next iteration
                self._cache.pop(clean_path, None)
                continue
            raise RelayError(f"写入中继文件 {clean_path} 失败：{last_err}", status=resp.status)

        raise RelayError(f"写入中继文件 {clean_path} 在 {attempts} 次冲突重试后仍失败：{last_err}", status=409)

    def write_command(
        self,
        action: str,
        *,
        gpu: str = "A100",
        high_mem: bool = False,
        warm_t4_first: bool = False,
        min_interval_sec: int = 120,
        max_interval_sec: int = 180,
        max_attempts: int = 30,
        cmd_id: str | None = None,
        dom_config: dict[str, Any] | None = None,
        attempt_offset: int | None = None,
        fresh_tab: bool | None = None,
    ) -> dict[str, Any]:
        from colab_pilot import SUPPORTED_GPUS, resolve_watch_interval_window, supports_high_mem

        act = str(action or "").strip().lower()
        if act not in ("acquire", "cancel", "ping", "close_tab", "idle", "ack", "mount_drive"):
            raise RelayError(f"不支持的中继动作：{action!r}")

        norm_gpu = str(gpu or "A100").strip().upper()
        if norm_gpu not in SUPPORTED_GPUS:
            raise RelayError(f"不支持的目标显卡型号：{gpu!r}")

        eff_high_mem = bool(high_mem and supports_high_mem(norm_gpu))
        lo, hi, _ = resolve_watch_interval_window(
            min_interval_sec=min_interval_sec,
            max_interval_sec=max_interval_sec,
        )
        safe_attempts = max(1, min(200, int(max_attempts)))

        cmd: dict[str, Any] = {
            "cmd_id": cmd_id or f"cmd-{uuid.uuid4().hex[:10]}",
            "action": act,
            "gpu": norm_gpu,
            "high_mem": eff_high_mem,
            "warm_t4_first": bool(warm_t4_first and norm_gpu != "T4"),
            "min_interval_sec": lo,
            "max_interval_sec": hi,
            "max_attempts": safe_attempts,
            "issued_at": _now_iso(),
        }
        if fresh_tab is not None:
            cmd["fresh_tab"] = bool(fresh_tab)
        if attempt_offset is not None:
            cmd["attempt_offset"] = max(0, int(attempt_offset))
        if isinstance(dom_config, dict):
            cmd["dom_config"] = sanitize_dom_config(dom_config)
        cmd["sig"] = sign_relay_command(cmd, self.relay_secret)
        self.write_json_file(
            DEFAULT_COMMAND_PATH,
            cmd,
            f"pilot-cmd: {act} {norm_gpu} ({cmd['cmd_id']})",
        )
        return cmd

    def read_command(self, *, use_etag: bool = True) -> tuple[dict[str, Any] | None, bool]:
        data, _, not_mod = self.read_json_file(DEFAULT_COMMAND_PATH, use_etag=use_etag)
        return data, not_mod

    def read_host_status(self, *, use_etag: bool = True) -> tuple[dict[str, Any], bool]:
        data, _, not_mod = self.read_json_file(DEFAULT_STATUS_PATH, use_etag=use_etag)
        base = initial_host_status_payload()
        if isinstance(data, dict):
            base.update(data)
        pinned_url = sanitize_pinned_notebook_url(base.get("pinned_notebook_url"))
        base["pinned_notebook_url"] = pinned_url
        base["pinned_notebook_short"] = format_pinned_notebook_short(pinned_url)
        base["host_online"] = bool(is_heartbeat_fresh(base.get("heartbeat_at")))
        return base, not_mod

    def read_extension_release(self, *, use_etag: bool = True) -> tuple[dict[str, Any] | None, bool]:
        data, _, not_mod = self.read_json_file(DEFAULT_EXTENSION_RELEASE_PATH, use_etag=use_etag)
        return data, not_mod

    def publish_extension_release(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Publish a verified, zero-secret, HMAC-SHA256 signed ``extension_release.json`` to orphan branch."""
        ok, reason = verify_extension_release(payload, self.relay_secret)
        if not ok:
            raise RelayError(f"拒绝发布未通过签名或安全校验的扩展包：{reason}")
        version = str(payload["version"])
        res = self.write_json_file(
            DEFAULT_EXTENSION_RELEASE_PATH,
            payload,
            f"ota-release: host-extension v{version}",
            redact=False,
        )
        return {
            "ok": True,
            "path": DEFAULT_EXTENSION_RELEASE_PATH,
            "version": version,
            "published_at": payload.get("published_at"),
            "sha": res.get("sha"),
            "files": sorted((payload.get("files") or {}).keys()),
            "sig_prefix": str(payload.get("sig") or "")[:12],
        }


def request_host_mount_drive(
    *,
    root_dir: Path | None = None,
    relay_client: GitHubRelayClient | None = None,
    require_host_online: bool = True,
    dom_config: dict[str, Any] | None = None,
    gpu_hint: str = "A100",
) -> dict[str, Any]:
    """Dispatch a signed ``action='mount_drive'`` command to host Chrome via private orphan relay.

    Strictly operates on the already-open Colab tab (NEVER opens/reloads/closes tabs or interrupts GPUs).
    """
    client = relay_client
    if client is None:
        cfg = load_relay_config(root_dir)
        if cfg is None:
            return {
                "ok": False,
                "dispatched": False,
                "host_online": False,
                "reason": "relay_not_configured",
                "cmd_id": None,
                "message": "尚未配置主机私人加密中继（_runtime/auth/host_relay_config.json）。",
            }
        client = GitHubRelayClient.from_config(cfg)

    try:
        hs, _ = client.read_host_status(use_etag=False)
    except Exception as exc:
        return {
            "ok": False,
            "dispatched": False,
            "host_online": False,
            "reason": "relay_read_error",
            "cmd_id": None,
            "message": f"读取主机心跳状态失败：{_redact(str(exc))}",
        }

    host_online = bool(hs.get("host_online"))
    ext_ver = hs.get("extension_version")
    if require_host_online and not host_online:
        return {
            "ok": False,
            "dispatched": False,
            "host_online": False,
            "extension_version": ext_ver,
            "reason": "host_offline",
            "cmd_id": None,
            "host_status": hs,
            "message": "主机 Chrome 助手当前离线或心跳超时，跳过远程页内挂盘。",
        }

    base_dom = load_dom_config(root_dir) if root_dir is not None or relay_client is None else dict(DEFAULT_HOST_DOM_CONFIG)
    eff_dom = sanitize_dom_config({**base_dom, **dom_config}) if isinstance(dom_config, dict) else base_dom
    target_gpu = str(hs.get("target_gpu") or gpu_hint or "A100").strip().upper()
    from colab_pilot import SUPPORTED_GPUS

    if target_gpu not in SUPPORTED_GPUS:
        target_gpu = "A100"

    cmd = client.write_command("mount_drive", gpu=target_gpu, dom_config=eff_dom)
    return {
        "ok": True,
        "dispatched": True,
        "host_online": host_online,
        "extension_version": ext_ver,
        "pinned_notebook_short": hs.get("pinned_notebook_short"),
        "cmd_id": cmd["cmd_id"],
        "cmd": cmd,
        "host_status": hs,
        "message": f"已向在线主机 Chrome (v{ext_ver or '?'}) 下发页内自动挂盘指令 ({cmd['cmd_id']})。",
    }


def publish_host_extension_release(
    *,
    root_dir: Path | None = None,
    env_candidates: tuple[Path, ...] | list[Path] | None = None,
    relay_client: GitHubRelayClient | None = None,
) -> dict[str, Any]:
    """Package clean ``host_chrome_extension/``, sign with HMAC-SHA256, and push ``extension_release.json``."""
    from colab_pilot import PROJECT_ROOT

    project_root = (root_dir or PROJECT_ROOT).resolve()
    template_dir = project_root / "host_chrome_extension"
    cfg = load_or_init_relay_config(root_dir=project_root, env_candidates=env_candidates)
    client = relay_client or GitHubRelayClient.from_config(cfg)
    branch_info = client.ensure_orphan_branch()

    payload = build_extension_release_payload(
        template_dir,
        cfg["relay_secret"],
        forbidden_secrets=(cfg["token"], cfg["relay_secret"]),
    )
    pub_res = client.publish_extension_release(payload)
    meta = {
        "version": pub_res["version"],
        "published_at": pub_res["published_at"],
        "sha": pub_res.get("sha"),
        "files": pub_res["files"],
        "repo": cfg["repo"],
        "branch": cfg["branch"],
        "sig_prefix": pub_res["sig_prefix"],
        "updated_at": _now_iso(),
    }
    write_json_atomic_raw(resolve_ota_meta_path(project_root), meta)
    return {
        **pub_res,
        "repo": cfg["repo"],
        "branch": cfg["branch"],
        "github_branch": branch_info,
    }


# ---------------------------------------------------------------------------
# One-Click Host Chrome Bundle Builder (D:\Orca-main\主机代开卡一键安装包)
# ---------------------------------------------------------------------------


def _render_host_ota_updater_ps1() -> str:
    """Generate pure Windows PowerShell 5.1 silent cloud OTA updater daemon for the host PC."""
    return r"""param(
    [string]$ExtDir = "",
    [int]$IntervalSec = 90,
    [switch]$RunOnce,
    [string]$ReleaseJsonPath = ""
)

$ErrorActionPreference = "Stop"
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($ExtDir)) {
    $ParentDir = Split-Path -Parent $ScriptDir
    $ExtDir = Join-Path $ParentDir "chrome_extension"
}
$ExtDir = [System.IO.Path]::GetFullPath($ExtDir)
$OtaDir = if (Test-Path -LiteralPath $ScriptDir) { $ScriptDir } else { Join-Path (Split-Path -Parent $ExtDir) "ota" }
if (-not (Test-Path -LiteralPath $OtaDir)) {
    New-Item -ItemType Directory -Path $OtaDir -Force | Out-Null
}

$LogPath = Join-Path $OtaDir "ota_updater.log"
$StatePath = Join-Path $OtaDir "ota_state.json"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Redact-OtaText {
    param([string]$Text, [string]$Token = "", [string]$Secret = "")
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    $out = $Text
    if (-not [string]::IsNullOrEmpty($Token)) { $out = $out.Replace($Token, "***TOKEN***") }
    if (-not [string]::IsNullOrEmpty($Secret)) { $out = $out.Replace($Secret, "***TOKEN***") }
    $out = [regex]::Replace($out, "\bgh[pousr]_[A-Za-z0-9_]{16,}\b", "***TOKEN***")
    $out = [regex]::Replace($out, "\bgithub_pat_[A-Za-z0-9_]{20,}\b", "***TOKEN***")
    $out = [regex]::Replace($out, "(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]{12,}", '$1***TOKEN***')
    return $out
}

function Write-OtaLog {
    param([string]$Message, [string]$Token = "", [string]$Secret = "")
    try {
        if ((Test-Path -LiteralPath $LogPath) -and ((Get-Item -LiteralPath $LogPath).Length -gt 524288)) {
            $oldLines = Get-Content -LiteralPath $LogPath -Tail 200 -Encoding UTF8 -ErrorAction SilentlyContinue
            [System.IO.File]::WriteAllLines($LogPath, @($oldLines), $Utf8NoBom)
        }
        $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        $safe = Redact-OtaText -Text $Message -Token $Token -Secret $Secret
        [System.IO.File]::AppendAllText($LogPath, "[$ts] $safe`r`n", $Utf8NoBom)
    } catch {
        # Best-effort logging only
    }
}

function Get-Sha256HexUtf8 {
    param([string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $Utf8NoBom.GetBytes($Text)
        $hash = $sha.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($hash).Replace("-", "").ToLowerInvariant())
    } finally {
        $sha.Dispose()
    }
}

function Get-HmacSha256HexUtf8 {
    param([string]$Secret, [string]$Message)
    $keyBytes = $Utf8NoBom.GetBytes($Secret)
    $msgBytes = $Utf8NoBom.GetBytes($Message)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256 (,$keyBytes)
    try {
        $mac = $hmac.ComputeHash($msgBytes)
        return ([System.BitConverter]::ToString($mac).Replace("-", "").ToLowerInvariant())
    } finally {
        $hmac.Dispose()
    }
}

function Compare-ConstantTimeHex {
    param([string]$A, [string]$B)
    if ([string]::IsNullOrEmpty($A) -or [string]::IsNullOrEmpty($B)) { return $false }
    $x = $A.Trim().ToLowerInvariant()
    $y = $B.Trim().ToLowerInvariant()
    if ($x.Length -ne $y.Length) { return $false }
    $diff = 0
    for ($i = 0; $i -lt $x.Length; $i++) {
        $diff = $diff -bor ([int][char]$x[$i] -bxor [int][char]$y[$i])
    }
    return ($diff -eq 0)
}

function Read-JsonFileUtf8 {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
    return ($raw | ConvertFrom-Json)
}

function Write-TextFileAtomic {
    param([string]$TargetPath, [string]$Content)
    $dir = Split-Path -Parent $TargetPath
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $tmpPath = "$TargetPath.ota.$([System.Guid]::NewGuid().ToString('N').Substring(0,8)).tmp"
    [System.IO.File]::WriteAllText($tmpPath, $Content, $Utf8NoBom)
    $replaced = $false
    for ($i = 0; $i -lt 5; $i++) {
        try {
            if (Test-Path -LiteralPath $TargetPath) {
                [System.IO.File]::Copy($tmpPath, $TargetPath, $true)
                Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
            } else {
                [System.IO.File]::Move($tmpPath, $TargetPath)
            }
            $replaced = $true
            break
        } catch {
            Start-Sleep -Milliseconds (120 * ($i + 1))
        }
    }
    if (-not $replaced) {
        Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        throw "Failed to atomically write $TargetPath"
    }
}

function Test-LocalPortOpen {
    param([string]$HostName, [int]$Port, [int]$TimeoutMs = 250)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostName, $Port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if ($ok -and $client.Connected) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Invoke-GitHubContentsGet {
    param(
        [string]$Url,
        [string]$Token,
        [string]$Etag = "",
        [string]$ProxyUrl = ""
    )
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.Method = "GET"
    $req.Timeout = 20000
    $req.ReadWriteTimeout = 20000
    $req.UserAgent = "colab-pilot-host-ota-v4.3"
    $req.Accept = "application/vnd.github+json"
    $req.Headers["Authorization"] = "Bearer $Token"
    $req.Headers["X-GitHub-Api-Version"] = "2022-11-28"
    if (-not [string]::IsNullOrWhiteSpace($Etag)) {
        $req.Headers["If-None-Match"] = $Etag
    }
    if (-not [string]::IsNullOrWhiteSpace($ProxyUrl)) {
        $req.Proxy = New-Object System.Net.WebProxy($ProxyUrl, $true)
    } else {
        $sysProxy = [System.Net.WebRequest]::GetSystemWebProxy()
        if ($null -ne $sysProxy) {
            $sysProxy.Credentials = [System.Net.CredentialCache]::DefaultCredentials
            $req.Proxy = $sysProxy
        }
    }

    try {
        $resp = [System.Net.HttpWebResponse]$req.GetResponse()
        try {
            $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
            try {
                $body = $sr.ReadToEnd()
            } finally {
                $sr.Dispose()
            }
            return @{
                Status = [int]$resp.StatusCode
                Etag = [string]$resp.Headers["ETag"]
                Body = $body
                NotModified = $false
            }
        } finally {
            $resp.Close()
        }
    } catch [System.Net.WebException] {
        $wresp = $_.Exception.Response
        if ($null -ne $wresp) {
            $httpResp = [System.Net.HttpWebResponse]$wresp
            $code = [int]$httpResp.StatusCode
            $newEtag = [string]$httpResp.Headers["ETag"]
            $httpResp.Close()
            if ($code -eq 304) {
                return @{
                    Status = 304
                    Etag = if ([string]::IsNullOrWhiteSpace($newEtag)) { $Etag } else { $newEtag }
                    Body = ""
                    NotModified = $true
                }
            }
            return @{
                Status = $code
                Etag = $Etag
                Body = ""
                NotModified = $false
            }
        }
        throw
    }
}

function Fetch-ReleasePayloadWithProxyFallback {
    param([object]$Cfg, [string]$Etag)
    $repo = [string]$Cfg.repo
    $branch = if ([string]::IsNullOrWhiteSpace([string]$Cfg.branch)) { "pilot-host-relay" } else { [string]$Cfg.branch }
    $url = "https://api.github.com/repos/$repo/contents/extension_release.json?ref=$([System.Uri]::EscapeDataString($branch))"

    $envProxy = if (-not [string]::IsNullOrWhiteSpace($env:HTTPS_PROXY)) { $env:HTTPS_PROXY } elseif (-not [string]::IsNullOrWhiteSpace($env:HTTP_PROXY)) { $env:HTTP_PROXY } else { "" }
    try {
        return (Invoke-GitHubContentsGet -Url $url -Token ([string]$Cfg.token) -Etag $Etag -ProxyUrl $envProxy)
    } catch {
        # Fallback: probe common local desktop proxy ports if WinINET system proxy did not reach GitHub
        foreach ($port in @(7897, 7890, 7891, 10809, 10808, 1080)) {
            if (Test-LocalPortOpen -HostName "127.0.0.1" -Port $port) {
                try {
                    return (Invoke-GitHubContentsGet -Url $url -Token ([string]$Cfg.token) -Etag $Etag -ProxyUrl "http://127.0.0.1:$port")
                } catch {
                    # Try next proxy candidate
                }
            }
        }
        throw
    }
}

function Test-ReleasePayloadSecurity {
    param([object]$Release, [string]$RelaySecret)
    if ($null -eq $Release) { return @{ Ok = $false; Reason = "null_release" } }
    $version = [string]$Release.version
    if ($version -notmatch '^\d+\.\d+\.\d+([.-][A-Za-z0-9]+)?$') {
        return @{ Ok = $false; Reason = "invalid_version" }
    }
    $publishedAt = [string]$Release.published_at
    $filesObj = $Release.files
    if ($null -eq $filesObj) {
        return @{ Ok = $false; Reason = "missing_files" }
    }

    $names = @($filesObj.PSObject.Properties.Name | Sort-Object)
    if ($names.Count -eq 0 -or ($names -notcontains "manifest.json")) {
        return @{ Ok = $false; Reason = "missing_manifest" }
    }

    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($name in $names) {
        if ($name -notmatch '^[A-Za-z0-9._-]+$' -or $name.Contains("..")) {
            return @{ Ok = $false; Reason = "unsafe_filename:$name" }
        }
        if ($name.ToLowerInvariant() -eq "relay_config.json") {
            return @{ Ok = $false; Reason = "forbidden_relay_config" }
        }
        $val = $filesObj.$name
        if ($null -eq $val -or ($val -isnot [string])) {
            return @{ Ok = $false; Reason = "non_string_file:$name" }
        }
        $norm = ([string]$val).Replace("`r`n", "`n").Replace("`r", "`n")
        $h = Get-Sha256HexUtf8 -Text $norm
        $parts.Add("$name=$h")
    }

    try {
        $manifestParsed = ([string]$filesObj.'manifest.json') | ConvertFrom-Json
    } catch {
        return @{ Ok = $false; Reason = "invalid_manifest_json" }
    }
    if ([string]$manifestParsed.version -ne $version) {
        return @{ Ok = $false; Reason = "manifest_version_mismatch" }
    }

    $sig = [string]$Release.sig
    if ([string]::IsNullOrWhiteSpace($sig)) {
        return @{ Ok = $false; Reason = "missing_signature" }
    }
    $canonical = "v1|$version|$publishedAt|" + ($parts -join ";")
    $expectedSig = Get-HmacSha256HexUtf8 -Secret $RelaySecret -Message $canonical
    if (-not (Compare-ConstantTimeHex -A $sig -B $expectedSig)) {
        return @{ Ok = $false; Reason = "hmac_signature_mismatch" }
    }
    return @{ Ok = $true; Reason = "ok"; Version = $version; Names = $names }
}

function Invoke-OtaSyncOnce {
    $cfgPath = Join-Path $ExtDir "relay_config.json"
    $cfg = Read-JsonFileUtf8 -Path $cfgPath
    if ($null -eq $cfg -or [string]::IsNullOrWhiteSpace([string]$cfg.relay_secret)) {
        Write-OtaLog "Skip: relay_config.json missing or incomplete in $ExtDir"
        return 2
    }
    $token = [string]$cfg.token
    $secret = [string]$cfg.relay_secret

    $state = Read-JsonFileUtf8 -Path $StatePath
    $lastEtag = if ($null -ne $state -and $state.etag) { [string]$state.etag } else { "" }

    $release = $null
    $newEtag = $lastEtag
    if (-not [string]::IsNullOrWhiteSpace($ReleaseJsonPath)) {
        $rawRel = [System.IO.File]::ReadAllText($ReleaseJsonPath, [System.Text.Encoding]::UTF8)
        $release = $rawRel | ConvertFrom-Json
    } else {
        if ([string]::IsNullOrWhiteSpace([string]$cfg.repo) -or [string]::IsNullOrWhiteSpace($token)) {
            Write-OtaLog "Skip: repo or token missing in relay_config.json"
            return 2
        }
        $http = Fetch-ReleasePayloadWithProxyFallback -Cfg $cfg -Etag $lastEtag
        if ($http.NotModified) {
            return 0
        }
        if ($http.Status -eq 404) {
            return 0
        }
        if ($http.Status -ne 200) {
            Write-OtaLog "GitHub API returned HTTP $($http.Status) checking extension_release.json" -Token $token -Secret $secret
            return 1
        }
        $newEtag = [string]$http.Etag
        $ghObj = $http.Body | ConvertFrom-Json
        $cleanB64 = ([string]$ghObj.content) -replace '\s+', ''
        $decodedJson = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($cleanB64))
        $release = $decodedJson | ConvertFrom-Json
    }

    $verify = Test-ReleasePayloadSecurity -Release $release -RelaySecret $secret
    if (-not $verify.Ok) {
        Write-OtaLog "SECURITY REJECTED extension_release.json ($($verify.Reason)); disk untouched!" -Token $token -Secret $secret
        return 3
    }

    $targetVer = [string]$verify.Version
    $diskManifestPath = Join-Path $ExtDir "manifest.json"
    $diskVer = ""
    try {
        $dm = Read-JsonFileUtf8 -Path $diskManifestPath
        if ($null -ne $dm -and $dm.version) { $diskVer = [string]$dm.version }
    } catch {}

    if ($diskVer -ne $targetVer) {
        # Write all JS/HTML files FIRST, and manifest.json VERY LAST so Chrome sees a complete tree before auto-reload!
        $orderedNames = @($verify.Names | Where-Object { $_ -ne "manifest.json" }) + @("manifest.json")
        foreach ($fname in $orderedNames) {
            if ($fname.ToLowerInvariant() -eq "relay_config.json") { continue }
            $dst = Join-Path $ExtDir $fname
            $content = ([string]$release.files.$fname).Replace("`r`n", "`n").Replace("`r", "`n")
            Write-TextFileAtomic -TargetPath $dst -Content $content
        }
        Write-OtaLog "OTA APPLIED: upgraded host extension on disk from v$diskVer -> v$targetVer ($($orderedNames.Count) files; relay_config.json preserved)." -Token $token -Secret $secret
    }

    $nextState = @{
        etag = $newEtag
        last_version = $targetVer
        checked_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    } | ConvertTo-Json -Depth 4
    Write-TextFileAtomic -TargetPath $StatePath -Content ($nextState + "`n")
    return 0
}

if ($RunOnce) {
    $rc = Invoke-OtaSyncOnce
    exit $rc
}

# Single-instance named mutex so repeated installer runs never spawn duplicate daemons
$mutexHash = (Get-Sha256HexUtf8 -Text $ExtDir.ToLowerInvariant()).Substring(0, 12)
$mutexName = "Local\ColabPilotHostOTA_$mutexHash"
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, $mutexName, [ref]$createdNew)
if (-not $createdNew) {
    exit 0
}

try {
    Write-OtaLog "Host OTA daemon started (ExtDir=$ExtDir, IntervalSec=$IntervalSec)."
    $safeInterval = if ($IntervalSec -lt 30) { 30 } else { $IntervalSec }
    while ($true) {
        try {
            [void](Invoke-OtaSyncOnce)
        } catch {
            Write-OtaLog "OTA check error: $($_.Exception.Message)"
        }
        Start-Sleep -Seconds $safeInterval
    }
} finally {
    try { $mutex.ReleaseMutex() } catch {}
    $mutex.Dispose()
}
"""


def _render_host_ota_launcher_vbs() -> str:
    """Generate zero-window VBScript launcher for ``host_ota_updater.ps1`` (no console flash)."""
    return (
        'Set fso = CreateObject("Scripting.FileSystemObject")\n'
        'Set sh = CreateObject("WScript.Shell")\n'
        'scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)\n'
        'ps1Path = scriptDir & "\\host_ota_updater.ps1"\n'
        'cmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & ps1Path & """"\n'
        'sh.Run cmd, 0, False\n'
    )


def _render_host_enable_ota_cmd() -> str:
    """Generate standalone one-click CMD to activate full-auto cloud OTA updates on the host PC."""
    return r"""@echo off
chcp 65001 >nul
setlocal EnableExtensions

title Colab Pilot V4.7.0 - 一键开启主机全自动云端更新（以后永免传文件、免点刷新）

echo ============================================================================
echo   Colab Pilot V4.7.0 — 一键开启主机全自动云端更新（OTA 闭环）
echo ============================================================================
echo.
echo   [开启后你将彻底告别手动更新！]
echo     1. 后台无黑框守护每 90 秒零额度（ETag 304）检查你的私人中继分支
echo     2. 发现新版先用本地 relay_secret 校验 HMAC-SHA256 防篡改签名再写盘
echo     3. Chrome 扩展在空闲态自动调用 chrome.runtime.reload() 无感热重载生效
echo     4. 以后在笔记本跑一句 colab-pilot host-bundle --publish，主机 1~2 分钟自动升级！
echo.

set "SRC_EXT=%~dp0chrome_extension"
set "SRC_OTA=%~dp0ota"
if not exist "%SRC_EXT%\manifest.json" (
    echo [错误] 未找到 chrome_extension\manifest.json，请确保完整复制了整个安装包文件夹！
    pause
    exit /b 1
)
if not exist "%SRC_OTA%\host_ota_updater.ps1" (
    echo [错误] 未找到 ota\host_ota_updater.ps1，请使用 V4.7.0+ 重新生成的安装包！
    pause
    exit /b 1
)

set "BASE_DIR=%LOCALAPPDATA%\ColabPilotHost"
if exist "D:\" (
    set "BASE_DIR=D:\ColabPilotHost"
)
set "TARGET_EXT=%BASE_DIR%\chrome_extension"
set "TARGET_OTA=%BASE_DIR%\ota"

echo [步骤 1/3] 正在升级主机扩展到 V4.7.0 并安装云端自更新守护脚本...
if not exist "%TARGET_EXT%" mkdir "%TARGET_EXT%"
if not exist "%TARGET_OTA%" mkdir "%TARGET_OTA%"
xcopy /E /I /Y /Q "%SRC_EXT%\*" "%TARGET_EXT%\" >nul
if errorlevel 1 (
    echo [错误] 写入 %TARGET_EXT% 失败，请检查权限！
    pause
    exit /b 1
)
xcopy /E /I /Y /Q "%SRC_OTA%\*" "%TARGET_OTA%\" >nul
if errorlevel 1 (
    echo [错误] 写入 %TARGET_OTA% 失败，请检查权限！
    pause
    exit /b 1
)
echo   [完成] 扩展目录: %TARGET_EXT%
echo   [完成] 更新守护: %TARGET_OTA%
echo.

echo [步骤 2/3] 正在注册 Windows 开机无黑框自动启动并立即拉起后台守护...
set "OTA_VBS=%TARGET_OTA%\host_ota_launcher.vbs"
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "ColabPilotHostOTA" /t REG_SZ /d "wscript.exe //B //Nologo \"%OTA_VBS%\"" /f >nul
start "" wscript.exe //B //Nologo "%OTA_VBS%"
echo   [完成] 已注册开机无黑框自启（HKCU\...\Run\ColabPilotHostOTA）并已在后台静默启动！
echo.

echo [步骤 3/3] 正在打开 Chrome 扩展管理页完成最后一次手工刷新升至 v4.7.0...
set "CHROME_EXE="
if exist "%ProgramFiles%\Google\Chrome\Application\chrome.exe" set "CHROME_EXE=%ProgramFiles%\Google\Chrome\Application\chrome.exe"
if not defined CHROME_EXE if exist "%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe" set "CHROME_EXE=%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"
if not defined CHROME_EXE if exist "%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe" set "CHROME_EXE=%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"
if defined CHROME_EXE (
    start "" "%CHROME_EXE%" "chrome://extensions/"
)

echo.
echo ============================================================================
echo   【最后一次动手：只需点一下刷新小圆圈升到 v4.7.0！】
echo ============================================================================
echo.
echo   在 Chrome 扩展页找到「Colab Pilot 主机代开卡助手」，点右下角【刷新】小圆圈：
echo     - 确认版本号变为  4.7.0  后即可关闭远程桌面！
echo     - 从此以后，你永远不用再向主机传任何文件、也永远不用再点刷新按钮！
echo.
echo ============================================================================
pause
endlocal
"""


def _render_host_installer_cmd() -> str:
    """Generate pure-Windows zero-dependency one-click installer CMD for the host PC (V4.7.0 + Auto OTA)."""
    return r"""@echo off
chcp 65001 >nul
setlocal EnableExtensions

title Colab Pilot V4.7 - 主机真 Chrome 代开卡助手一键安装（只需做一次，内置页内自动挂盘、自动保存笔记与全自动云端更新）

echo ============================================================================
echo   Colab Pilot V4.7.0 — 主机真 Chrome 代开卡助手 · 一键傻瓜安装工具
echo ============================================================================
echo.
echo   [特点]
echo     - 全程使用你这台电脑的原装已登录 Chrome，0 换 IP、0 重新登录、0 爬虫指纹
echo     - 闲时对 Google 零请求；收到你笔记本 :8765 指令才按真人节奏温和开卡
echo     - V4.7.0 内置「开卡后与远程按需页内全自动挂载云端硬盘 + 自动保存笔记固化标记 + 全自动云端热更新 (OTA)」
echo     - 只需在主机安装这一次，今后在笔记本发布新版，主机 1~2 分钟自动升级！
echo.

set "SRC_EXT=%~dp0chrome_extension"
set "SRC_OTA=%~dp0ota"
if not exist "%SRC_EXT%\manifest.json" (
    echo [错误] 未找到 chrome_extension\manifest.json，请确保完整解压/复制了整个安装包文件夹！
    pause
    exit /b 1
)

rem 1. 优先安装到主机 D:\ColabPilotHost，若无 D 盘则回退到 LOCALAPPDATA
set "BASE_DIR=%LOCALAPPDATA%\ColabPilotHost"
if exist "D:\" (
    set "BASE_DIR=D:\ColabPilotHost"
)
set "TARGET_DIR=%BASE_DIR%\chrome_extension"
set "TARGET_OTA=%BASE_DIR%\ota"

echo [步骤 1/5] 正在将 V4.7.0 扩展固定保存到安全目录（避免以后误删桌面安装包导致扩展失效）...
echo   目标目录: %TARGET_DIR%
if not exist "%TARGET_DIR%" mkdir "%TARGET_DIR%"
xcopy /E /I /Y /Q "%SRC_EXT%\*" "%TARGET_DIR%\" >nul
if errorlevel 1 (
    echo [错误] 复制扩展文件失败，请检查目标目录写入权限。
    pause
    exit /b 1
)
echo   [完成] V4.7.0 扩展与私人加密信箱配置已自动就位（无需填任何 Token 或端口）。
echo.

echo [步骤 2/5] 正在安装无黑框全自动云端热更新守护（ColabPilotHostOTA）...
if exist "%SRC_OTA%\host_ota_updater.ps1" (
    if not exist "%TARGET_OTA%" mkdir "%TARGET_OTA%"
    xcopy /E /I /Y /Q "%SRC_OTA%\*" "%TARGET_OTA%\" >nul
    set "OTA_VBS=%TARGET_OTA%\host_ota_launcher.vbs"
    reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "ColabPilotHostOTA" /t REG_SZ /d "wscript.exe //B //Nologo \"%OTA_VBS%\"" /f >nul
    start "" wscript.exe //B //Nologo "%OTA_VBS%"
    echo   [完成] 已开启全自动云端热更新守护（开机无黑框自启，以后永免重传文件与手工刷新）。
) else (
    echo   [提示] 未发现 ota 目录，跳过自动更新守护安装。
)
echo.

echo [步骤 3/5] 正在设置插电不自动休眠断网（不影响正常息屏省电）...
powercfg /change standby-timeout-ac 0 >nul 2>&1
echo   [完成] 已防止主机插电待机断网。
echo.

echo [步骤 4/5] 正在定位本机 Chrome 并配置开机后台托盘静默保活...
set "CHROME_EXE="
if exist "%ProgramFiles%\Google\Chrome\Application\chrome.exe" set "CHROME_EXE=%ProgramFiles%\Google\Chrome\Application\chrome.exe"
if not defined CHROME_EXE if exist "%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe" set "CHROME_EXE=%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"
if not defined CHROME_EXE if exist "%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe" set "CHROME_EXE=%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"
if not defined CHROME_EXE (
    for /f "tokens=2*" %%A in ('reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe" /ve 2^>nul') do set "CHROME_EXE=%%B"
)
if not defined CHROME_EXE (
    for /f "tokens=2*" %%A in ('reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe" /ve 2^>nul') do set "CHROME_EXE=%%B"
)

if defined CHROME_EXE (
    reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "ColabPilotHostChrome" /t REG_SZ /d "\"%CHROME_EXE%\" --no-startup-window --disable-background-timer-throttling" /f >nul
    echo   [完成] 已写入开机静默后台驻留启动项：%CHROME_EXE%
) else (
    echo   [提示] 未在默认位置自动检测到 Chrome，请稍后手动打开 Chrome 继续操作。
)
echo.

echo [步骤 5/5] 正在将扩展路径复制到剪贴板，并自动打开 Chrome 扩展管理页...
powershell -NoProfile -Command "Set-Clipboard -Value '%TARGET_DIR%'" >nul 2>&1
if errorlevel 1 (
    <nul set /p="%TARGET_DIR%" | clip
)

if defined CHROME_EXE (
    start "" "%CHROME_EXE%" "chrome://extensions/"
)

echo.
echo ============================================================================
echo   【最后 3 步，总共只需 10 秒，做完一劳永逸（以后自动更新！）】
echo ============================================================================
echo.
echo   扩展文件夹路径已自动复制到你的剪贴板：
echo     %TARGET_DIR%
echo.
echo   请在刚刚打开的 Chrome 窗口中依次操作：
echo     1. 打开页面右上角的【开发者模式】开关
echo     2. 点击左上角【加载已解压的扩展程序】，在弹窗顶部地址栏直接按 Ctrl+V 回车，然后点【选择文件夹】
echo        （若以前已装过旧版，直接点插件卡片右下角的刷新小圆圈即可升到 4.7.0！）
echo     3. 点一下 Chrome 右上角的「Colab Pilot 主机代开卡助手」图标，确认版本为 v4.7.0 且看到绿灯「已连接私人加密信箱」
echo        （以后升级将由后台自动拉取并热重载，永远不用再手动传文件和点刷新！）
echo.
echo ============================================================================
pause
endlocal
"""


def _render_host_hot_update_cmd() -> str:
    """Generate a 5-second one-click in-place hot-update CMD that also activates full-auto OTA (V4.7.0)."""
    return r"""@echo off
chcp 65001 >nul
setlocal EnableExtensions

title Colab Pilot V4.7.0 - 一键热更新已装插件并开启全自动云端更新

echo ============================================================================
echo   Colab Pilot V4.7.0 — 一键覆盖热更新已装主机 Chrome 插件 + 开启自动 OTA
echo ============================================================================
echo.

set "SRC_EXT=%~dp0chrome_extension"
set "SRC_OTA=%~dp0ota"
if not exist "%SRC_EXT%\manifest.json" (
    echo [错误] 未找到 chrome_extension\manifest.json，请确保完整复制了整个安装包文件夹！
    pause
    exit /b 1
)

set "UPDATED_ANY=0"
set "PRIMARY_BASE=%LOCALAPPDATA%\ColabPilotHost"

if exist "D:\" (
    set "PRIMARY_BASE=D:\ColabPilotHost"
    if not exist "D:\ColabPilotHost\chrome_extension" mkdir "D:\ColabPilotHost\chrome_extension"
    echo [同步 1] 正在覆盖更新到: D:\ColabPilotHost\chrome_extension
    xcopy /E /I /Y /Q "%SRC_EXT%\*" "D:\ColabPilotHost\chrome_extension\" >nul
    if not errorlevel 1 (
        echo   [完成] D:\ColabPilotHost\chrome_extension 已更新至 V4.7.0！
        set "UPDATED_ANY=1"
    )
)

set "DST_L=%LOCALAPPDATA%\ColabPilotHost\chrome_extension"
if exist "%DST_L%" (
    echo [同步 2] 检测到备选目录，同时覆盖更新到: %DST_L%
    xcopy /E /I /Y /Q "%SRC_EXT%\*" "%DST_L%\" >nul
    if not errorlevel 1 (
        echo   [完成] %DST_L% 已更新至 V4.7.0！
        set "UPDATED_ANY=1"
    )
) else if "%UPDATED_ANY%"=="0" (
    mkdir "%DST_L%"
    echo [同步 1] 正在覆盖更新到: %DST_L%
    xcopy /E /I /Y /Q "%SRC_EXT%\*" "%DST_L%\" >nul
    if not errorlevel 1 (
        echo   [完成] %DST_L% 已更新至 V4.7.0！
        set "UPDATED_ANY=1"
    )
)

if "%UPDATED_ANY%"=="0" (
    echo [错误] 未能写入任何目标目录，请右键「以管理员身份运行」或检查目录权限。
    pause
    exit /b 1
)

if exist "%SRC_OTA%\host_ota_updater.ps1" (
    set "TARGET_OTA=%PRIMARY_BASE%\ota"
    if not exist "%TARGET_OTA%" mkdir "%TARGET_OTA%"
    xcopy /E /I /Y /Q "%SRC_OTA%\*" "%TARGET_OTA%\" >nul
    reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "ColabPilotHostOTA" /t REG_SZ /d "wscript.exe //B //Nologo \"%TARGET_OTA%\host_ota_launcher.vbs\"" /f >nul
    start "" wscript.exe //B //Nologo "%TARGET_OTA%\host_ota_launcher.vbs"
    echo [完成] 已同步开启全自动云端热更新守护（ColabPilotHostOTA），以后永远免传文件、免点刷新！
)

set "CHROME_EXE="
if exist "%ProgramFiles%\Google\Chrome\Application\chrome.exe" set "CHROME_EXE=%ProgramFiles%\Google\Chrome\Application\chrome.exe"
if not defined CHROME_EXE if exist "%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe" set "CHROME_EXE=%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"
if not defined CHROME_EXE if exist "%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe" set "CHROME_EXE=%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"
if defined CHROME_EXE (
    start "" "%CHROME_EXE%" "chrome://extensions/"
)

echo.
echo ============================================================================
echo   【最后只需点这最后 1 次刷新，以后全自动云端更新！】
echo ============================================================================
echo.
echo   在 Chrome 扩展页 (chrome://extensions/) 找到：
echo     「Colab Pilot 主机代开卡助手」
echo.
echo   点一下卡片右下角那个小圆圈【刷新】图标，
echo   确认版本号变成  4.7.0  即可立刻关闭远程桌面！
echo   （今后你在笔记本跑 colab-pilot host-bundle --publish，主机将自动无感升级！）
echo.
echo ============================================================================
pause
endlocal
"""


def _render_host_readme_txt(repo: str, branch: str) -> str:
    return (
        "====================================================================\n"
        "  Colab Pilot V4.7.0 — 主机真 Chrome 代开卡助手使用说明（页内自动挂盘 + OTA 版）\n"
        "====================================================================\n\n"
        "【这套工具做什么？】\n"
        "  你在自己的工作电脑（http://127.0.0.1:8765/）点「申请 A100/H100/L4」后，\n"
        "  会通过你私人的加密 GitHub 孤儿信箱通知主机原装已登录的 Chrome，\n"
        "  以真人节奏帮你点开 Colab 显卡；抢到后你的工作电脑会自动收编接管！\n\n"
        "【V4.7.0 重磅升级：页内自动挂盘 + 自动保存笔记 + 远程按需补挂 (mount_drive)！】\n"
        "  1. 开卡连上显卡后自动在 Colab 页内点击「左侧文件栏 → 挂载云端硬盘 → 连接到云端硬盘 → File -> Save」，\n"
        "     把自动挂盘元数据永久保存进固定启动本，严格绝不触碰 accounts.google.com 外部弹窗。\n"
        "  2. 支持本机随时下发 action=mount_drive（或 job submit 发现未挂盘时自动遥控主机补挂），\n"
        "     绝不重开标签页、绝不干扰当前在线 GPU！\n"
        "  3. 固定启动本自动锁定（pinned_notebook_url）+ 404 自愈 + 全自动云端 OTA 热更新。\n\n"
        "【已装过旧版 → 开启全自动更新（最后一次动手！）】\n"
        "  1. 把本文件夹覆盖复制到主机后，双击「一键开启主机全自动云端更新.cmd」。\n"
        "  2. 在弹出的 chrome://extensions 页面点这最后一次刷新小圆圈升到 4.7.0。\n"
        "  3. 以后你在工作电脑跑 colab-pilot host-bundle --publish，主机 1~2 分钟全自动升级！\n\n"
        "【首次全新安装（只需 10 秒）】\n"
        "  1. 双击运行「一键安装主机代开卡助手.cmd」（自动安装扩展并开启全自动云端更新）。\n"
        "  2. 按窗口里的 3 行中文提示，在弹出的 Chrome 扩展页按 Ctrl+V 加载扩展。\n"
        "  3. 点一下右上角扩展图标，看到 v4.7.0 与绿灯「已连接私人加密信箱」，即可关闭远控！\n\n"
        f"【私人加密中继】仓库：{repo}（独立孤儿分支：{branch}，绝不触碰 main/master）\n"
        "【安全提示】请勿将本安装包文件夹分享给他人或上传到公开网盘/仓库。\n"
    )


def build_host_bundle(
    *,
    root_dir: Path | None = None,
    output_dir: Path | str | None = None,
    init_github: bool = True,
    publish_ota: bool = False,
    env_candidates: tuple[Path, ...] | list[Path] | None = None,
    relay_client: GitHubRelayClient | None = None,
) -> dict[str, Any]:
    """Build the ready-to-copy host installer package (with auto OTA daemon) and optionally publish cloud OTA."""
    from colab_pilot import PROJECT_ROOT

    project_root = (root_dir or PROJECT_ROOT).resolve()
    template_dir = project_root / "host_chrome_extension"
    if not (template_dir / "manifest.json").is_file():
        raise FileNotFoundError(f"未找到扩展源码模板目录：{template_dir}")

    out_dir = Path(output_dir).resolve() if output_dir else DEFAULT_HOST_BUNDLE_DIR.resolve()
    if is_c_drive_path(out_dir):
        raise RuntimeError(f"Zero-C-drive policy violation: host bundle cannot be written to C: ({out_dir})")

    # Safety guard: NEVER inject real relay_config.json into the git-tracked template directory!
    if out_dir == template_dir or template_dir in out_dir.parents:
        raise RuntimeError(f"安全红线：禁止将含真实中继凭证的主机安装包生成在 Git 跟踪源码目录内 ({out_dir})")

    cfg = load_or_init_relay_config(root_dir=project_root, env_candidates=env_candidates)

    branch_info: dict[str, Any] | None = None
    ota_publish_info: dict[str, Any] | None = None
    client: GitHubRelayClient | None = None
    if init_github or publish_ota:
        client = relay_client or GitHubRelayClient.from_config(cfg)
        branch_info = client.ensure_orphan_branch()

    ext_out = out_dir / "chrome_extension"
    ext_out.mkdir(parents=True, exist_ok=True)
    ota_out = out_dir / "ota"
    ota_out.mkdir(parents=True, exist_ok=True)

    # Copy all clean extension template files
    copied_files: list[str] = []
    for src_item in sorted(template_dir.iterdir()):
        if src_item.name.startswith(".") or src_item.name == "__pycache__":
            continue
        dst_item = ext_out / src_item.name
        if src_item.is_dir():
            if dst_item.exists():
                shutil.rmtree(dst_item)
            shutil.copytree(src_item, dst_item)
            copied_files.append(src_item.name + "/")
        else:
            shutil.copy2(src_item, dst_item)
            copied_files.append(src_item.name)

    # Inject real relay_config.json ONLY into the generated host bundle copy (outside Git repo)
    bundle_relay_cfg = {
        "repo": cfg["repo"],
        "branch": cfg["branch"],
        "token": cfg["token"],
        "relay_secret": cfg["relay_secret"],
        "generated_at": _now_iso(),
    }
    write_json_atomic_raw(ext_out / "relay_config.json", bundle_relay_cfg)

    # Generate zero-dependency Windows silent OTA daemon scripts
    ota_ps1_path = ota_out / "host_ota_updater.ps1"
    ota_vbs_path = ota_out / "host_ota_launcher.vbs"
    write_text_atomic(ota_ps1_path, _render_host_ota_updater_ps1().replace("\n", "\r\n"))
    write_text_atomic(ota_vbs_path, _render_host_ota_launcher_vbs().replace("\n", "\r\n"))

    cmd_path = out_dir / "一键安装主机代开卡助手.cmd"
    hot_update_path = out_dir / "一键热更新已装插件.cmd"
    enable_ota_path = out_dir / "一键开启主机全自动云端更新.cmd"
    readme_path = out_dir / "使用说明_只需做一次.txt"
    write_text_atomic(cmd_path, _render_host_installer_cmd().replace("\n", "\r\n"))
    write_text_atomic(hot_update_path, _render_host_hot_update_cmd().replace("\n", "\r\n"))
    write_text_atomic(enable_ota_path, _render_host_enable_ota_cmd().replace("\n", "\r\n"))
    write_text_atomic(readme_path, _render_host_readme_txt(cfg["repo"], cfg["branch"]).replace("\n", "\r\n"))

    if publish_ota:
        ota_publish_info = publish_host_extension_release(
            root_dir=project_root,
            env_candidates=env_candidates,
            relay_client=client,
        )

    return {
        "ok": True,
        "version": get_local_extension_version(project_root),
        "output_dir": str(out_dir),
        "extension_dir": str(ext_out),
        "ota_dir": str(ota_out),
        "ota_ps1": str(ota_ps1_path),
        "ota_vbs": str(ota_vbs_path),
        "installer_cmd": str(cmd_path),
        "hot_update_cmd": str(hot_update_path),
        "enable_ota_cmd": str(enable_ota_path),
        "readme_txt": str(readme_path),
        "repo": cfg["repo"],
        "branch": cfg["branch"],
        "config_path": cfg["config_path"],
        "copied_files": copied_files,
        "github_branch": branch_info,
        "ota_publish": ota_publish_info,
    }
