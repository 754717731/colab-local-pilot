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
HOST_HEARTBEAT_TTL_SEC = 420.0  # 7 min grace over 3-min heartbeat interval

DEFAULT_HOST_DOM_CONFIG: dict[str, Any] = {
    "ready_timeout_ms": 30000,
    "dialog_open_timeout_ms": 5000,
    "menu_open_timeout_ms": 3000,
    "connect_timeout_ms": 75000,
    "human_delay_min_ms": 1800,
    "human_delay_max_ms": 3500,
    "runtime_menu_selectors": ["#runtime-menu-button"],
    "change_runtime_item_selectors": [
        '#runtime-menu [command="change-runtime-type"]',
        '[role="menuitem"][command="change-runtime-type"]',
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
    "human_delay_min_ms": (0, 10000),
    "human_delay_max_ms": (0, 15000),
}

_DOM_SELECTOR_KEYS: tuple[str, ...] = (
    "runtime_menu_selectors",
    "change_runtime_item_selectors",
    "connect_dropdown_selectors",
    "connect_button_selectors",
    "save_button_selectors",
    "ignore_safety_selectors",
    "extra_safety_selectors",
)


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
    ) -> dict[str, Any]:
        """Write JSON file to orphan branch with automatic HTTP 409 SHA conflict retry."""
        clean_path = path.lstrip("/")
        endpoint = f"/repos/{self.repo}/contents/{urllib.parse.quote(clean_path, safe='/')}"
        safe_data = _redact_obj(data)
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
    ) -> dict[str, Any]:
        from colab_pilot import SUPPORTED_GPUS, resolve_watch_interval_window, supports_high_mem

        act = str(action or "").strip().lower()
        if act not in ("acquire", "cancel", "ping", "close_tab", "idle", "ack"):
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
        base["host_online"] = bool(is_heartbeat_fresh(base.get("heartbeat_at")))
        return base, not_mod


# ---------------------------------------------------------------------------
# One-Click Host Chrome Bundle Builder (D:\Orca-main\主机代开卡一键安装包)
# ---------------------------------------------------------------------------


def _render_host_installer_cmd() -> str:
    """Generate pure-Windows zero-dependency one-click installer CMD for the host PC."""
    return r"""@echo off
chcp 65001 >nul
setlocal EnableExtensions

title Colab Pilot V4.2 - 主机真 Chrome 代开卡助手一键安装（只需做一次）

echo ============================================================================
echo   Colab Pilot V4.2.0 — 主机真 Chrome 代开卡助手 · 一键傻瓜安装工具
echo ============================================================================
echo.
echo   [特点]
echo     - 全程使用你这台电脑的原装已登录 Chrome，0 换 IP、0 重新登录、0 爬虫指纹
echo     - 闲时对 Google 零请求；收到你笔记本 :8765 指令才按真人节奏温和开卡
echo     - V4.2.0 深度修复 MWC/Shadow DOM 选卡回读核验（绝不误开 CPU），并带硬件选项 X-Ray 诊断
echo     - 支持远程热调优选择器（dom_config），今后无需反复折腾主机重装插件
echo.

set "SRC_EXT=%~dp0chrome_extension"
if not exist "%SRC_EXT%\manifest.json" (
    echo [错误] 未找到 chrome_extension\manifest.json，请确保完整解压/复制了整个安装包文件夹！
    pause
    exit /b 1
)

rem 1. 优先安装到主机 D:\ColabPilotHost\chrome_extension，若无 D 盘则回退到 LOCALAPPDATA
set "TARGET_DIR=%LOCALAPPDATA%\ColabPilotHost\chrome_extension"
if exist "D:\" (
    set "TARGET_DIR=D:\ColabPilotHost\chrome_extension"
)

echo [步骤 1/4] 正在将 V4.2.0 扩展固定保存到安全目录（避免以后误删桌面安装包导致扩展失效）...
echo   目标目录: %TARGET_DIR%
if not exist "%TARGET_DIR%" mkdir "%TARGET_DIR%"
xcopy /E /I /Y /Q "%SRC_EXT%\*" "%TARGET_DIR%\" >nul
if errorlevel 1 (
    echo [错误] 复制扩展文件失败，请检查目标目录写入权限。
    pause
    exit /b 1
)
echo   [完成] V4.2.0 扩展与私人加密信箱配置已自动就位（无需填任何 Token 或端口）。
echo.

echo [步骤 2/4] 正在设置插电不自动休眠断网（不影响正常息屏省电）...
powercfg /change standby-timeout-ac 0 >nul 2>&1
echo   [完成] 已防止主机插电待机断网。
echo.

echo [步骤 3/4] 正在定位本机 Chrome 并配置开机后台托盘静默保活...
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

echo [步骤 4/4] 正在将扩展路径复制到剪贴板，并自动打开 Chrome 扩展管理页...
powershell -NoProfile -Command "Set-Clipboard -Value '%TARGET_DIR%'" >nul 2>&1
if errorlevel 1 (
    <nul set /p="%TARGET_DIR%" | clip
)

if defined CHROME_EXE (
    start "" "%CHROME_EXE%" "chrome://extensions/"
)

echo.
echo ============================================================================
echo   【最后 3 步，总共只需 10 秒，做完一劳永逸】
echo ============================================================================
echo.
echo   扩展文件夹路径已自动复制到你的剪贴板：
echo     %TARGET_DIR%
echo.
echo   请在刚刚打开的 Chrome 窗口中依次操作：
echo     1. 打开页面右上角的【开发者模式】开关
echo     2. 点击左上角【加载已解压的扩展程序】，在弹窗顶部地址栏直接按 Ctrl+V 回车，然后点【选择文件夹】
echo        （若以前已装过旧版，直接点插件卡片右下角的刷新小圆圈即可升到 4.2.0！）
echo     3. 点一下 Chrome 右上角的「Colab Pilot 主机代开卡助手」图标，确认版本为 v4.2.0 且看到绿灯「已连接私人加密信箱」
echo        （如已看到绿灯，直接关闭远程桌面即可，以后全程在自己电脑 :8765 一键遥控！）
echo.
echo ============================================================================
pause
endlocal
"""


def _render_host_hot_update_cmd() -> str:
    """Generate a 5-second one-click in-place hot-update CMD for already-installed host extensions."""
    return r"""@echo off
chcp 65001 >nul
setlocal EnableExtensions

title Colab Pilot V4.2.0 - 一键热更新已装插件（5 秒搞定，免重选文件夹）

echo ============================================================================
echo   Colab Pilot V4.2.0 — 一键覆盖热更新已装主机 Chrome 插件
echo ============================================================================
echo.

set "SRC_EXT=%~dp0chrome_extension"
if not exist "%SRC_EXT%\manifest.json" (
    echo [错误] 未找到 chrome_extension\manifest.json，请确保完整复制了整个安装包文件夹！
    pause
    exit /b 1
)

set "UPDATED_ANY=0"

if exist "D:\" (
    set "DST_D=D:\ColabPilotHost\chrome_extension"
    if not exist "D:\ColabPilotHost\chrome_extension" mkdir "D:\ColabPilotHost\chrome_extension"
    echo [同步 1] 正在覆盖更新到: D:\ColabPilotHost\chrome_extension
    xcopy /E /I /Y /Q "%SRC_EXT%\*" "D:\ColabPilotHost\chrome_extension\" >nul
    if not errorlevel 1 (
        echo   [完成] D:\ColabPilotHost\chrome_extension 已更新至 V4.2.0！
        set "UPDATED_ANY=1"
    )
)

set "DST_L=%LOCALAPPDATA%\ColabPilotHost\chrome_extension"
if exist "%DST_L%" (
    echo [同步 2] 检测到备选目录，同时覆盖更新到: %DST_L%
    xcopy /E /I /Y /Q "%SRC_EXT%\*" "%DST_L%\" >nul
    if not errorlevel 1 (
        echo   [完成] %DST_L% 已更新至 V4.2.0！
        set "UPDATED_ANY=1"
    )
) else if "%UPDATED_ANY%"=="0" (
    mkdir "%DST_L%"
    echo [同步 1] 正在覆盖更新到: %DST_L%
    xcopy /E /I /Y /Q "%SRC_EXT%\*" "%DST_L%\" >nul
    if not errorlevel 1 (
        echo   [完成] %DST_L% 已更新至 V4.2.0！
        set "UPDATED_ANY=1"
    )
)

if "%UPDATED_ANY%"=="0" (
    echo [错误] 未能写入任何目标目录，请右键「以管理员身份运行」或检查目录权限。
    pause
    exit /b 1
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
echo   【最后只需 1 步（5 秒搞定，无需重新选文件夹！）】
echo ============================================================================
echo.
echo   在 Chrome 扩展页 (chrome://extensions/) 找到：
echo     「Colab Pilot 主机代开卡助手」
echo.
echo   点一下卡片右下角那个小圆圈【刷新】图标，
echo   确认版本号变成  4.2.0  即可立刻关闭远程桌面！
echo.
echo ============================================================================
pause
endlocal
"""


def _render_host_readme_txt(repo: str, branch: str) -> str:
    return (
        "====================================================================\n"
        "  Colab Pilot V4.2.0 — 主机真 Chrome 代开卡助手使用说明\n"
        "====================================================================\n\n"
        "【这套工具做什么？】\n"
        "  你在自己的工作电脑（http://127.0.0.1:8765/）点「申请 A100/H100/L4」后，\n"
        "  会通过你私人的加密 GitHub 孤儿信箱通知主机原装已登录的 Chrome，\n"
        "  以真人节奏帮你点开 Colab 显卡；抢到后你的工作电脑会自动收编接管！\n\n"
        "【V4.2.0 核心升级】\n"
        "  1. 穿透 MWC/MD 单选框 Shadow DOM 精准点击原生 <input type=\"radio\"> 并保存前强回读断言，\n"
        "     若目标卡不可选中绝不点保存误开 CPU，并在日志中回传弹窗真实硬件选项 X-Ray 快照。\n"
        "  2. 缺卡/降级弹窗绝不点击主按钮或无 GPU 连接，仅安全取消或 Escape 关闭。\n"
        "  3. 本机 :8765 新增权威验卡 + 误开 CPU/降级卡秒退止损 + 120~180s 随机自动重试闭环，\n"
        "     绝不卡在「正在自动收编」，且严格保护任务前原有在线显卡绝不误碰。\n\n"
        "【已装过旧版 → 5 秒热更新（推荐）】\n"
        "  1. 把本文件夹覆盖复制到主机后，双击「一键热更新已装插件.cmd」。\n"
        "  2. 在 chrome://extensions 页面点一下插件卡片右下角的刷新小圆圈图标，看到版本变成 4.2.0 即完成！\n\n"
        "【首次全新安装（只需 10 秒）】\n"
        "  1. 双击运行「一键安装主机代开卡助手.cmd」。\n"
        "  2. 按窗口里的 3 行中文提示，在弹出的 Chrome 扩展页按 Ctrl+V 加载扩展。\n"
        "  3. 点一下右上角扩展图标，看到 v4.2.0 与绿灯「已连接私人加密信箱」，即可关闭远控！\n\n"
        f"【私人加密中继】仓库：{repo}（独立孤儿分支：{branch}，绝不触碰 main/master）\n"
        "【安全提示】请勿将本安装包文件夹分享给他人或上传到公开网盘/仓库。\n"
    )


def build_host_bundle(
    *,
    root_dir: Path | None = None,
    output_dir: Path | str | None = None,
    init_github: bool = True,
    env_candidates: tuple[Path, ...] | list[Path] | None = None,
    relay_client: GitHubRelayClient | None = None,
) -> dict[str, Any]:
    """Build the ready-to-copy host installer package and optionally initialize orphan branch."""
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
    if init_github:
        client = relay_client or GitHubRelayClient.from_config(cfg)
        branch_info = client.ensure_orphan_branch()

    ext_out = out_dir / "chrome_extension"
    ext_out.mkdir(parents=True, exist_ok=True)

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

    cmd_path = out_dir / "一键安装主机代开卡助手.cmd"
    hot_update_path = out_dir / "一键热更新已装插件.cmd"
    readme_path = out_dir / "使用说明_只需做一次.txt"
    write_text_atomic(cmd_path, _render_host_installer_cmd().replace("\n", "\r\n"))
    write_text_atomic(hot_update_path, _render_host_hot_update_cmd().replace("\n", "\r\n"))
    write_text_atomic(readme_path, _render_host_readme_txt(cfg["repo"], cfg["branch"]).replace("\n", "\r\n"))

    return {
        "ok": True,
        "output_dir": str(out_dir),
        "extension_dir": str(ext_out),
        "installer_cmd": str(cmd_path),
        "hot_update_cmd": str(hot_update_path),
        "readme_txt": str(readme_path),
        "repo": cfg["repo"],
        "branch": cfg["branch"],
        "config_path": cfg["config_path"],
        "copied_files": copied_files,
        "github_branch": branch_info,
    }
