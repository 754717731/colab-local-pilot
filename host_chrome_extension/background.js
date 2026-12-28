"use strict";

/**
 * Colab Pilot V4 — Host Chrome MV3 Service Worker (background.js)
 *
 * Six Anti-Ban Iron Laws hardcoded:
 *  1. Zero requests to Google when idle (no active acquire command => never open/poll Colab).
 *  2. Poll GitHub private orphan branch command.json via If-None-Match ETag (HTTP 304 = 0 quota).
 *  3. Refresh host_status.json heartbeat every 3 minutes (or immediately on state transitions) with 409 SHA retry.
 *  4. Zero automation fingerprints: no chrome.debugger, no CDP, no webdriver hacks; single reused controlled tab.
 *  5. Genuine random 120~180s retry intervals via chrome.alarms; strictly bounded by max_attempts.
 *  6. Immediate circuit-breaker halt (needs_human_attention) on login redirect / CAPTCHA / terms gate.
 */

const STORAGE_KEY = "colab_pilot_host_state_v4";
const ALARM_POLL = "pilot_poll";
const ALARM_RETRY = "pilot_retry";
const ALARM_T4_WARM = "pilot_t4_warm";

const HEARTBEAT_INTERVAL_MS = 180 * 1000;
const MIN_RETRY_FLOOR_SEC = 120;
const MIN_RETRY_SPAN_SEC = 10;
const HIGH_MEM_GPUS = new Set(["A100", "T4"]);
const SUPPORTED_GPUS = new Set(["A100", "H100", "L4", "T4", "G4"]);
const COLAB_CREATE_URL = "https://colab.research.google.com/notebook?hl=en#create=true";
const CANONICAL_DRIVE_NOTEBOOK_RE = /^https:\/\/colab\.research\.google\.com\/drive\/([A-Za-z0-9_-]{15,})(?:[/?#]|$)/i;
const EXTENSION_VERSION =
  (typeof chrome !== "undefined" && chrome.runtime && typeof chrome.runtime.getManifest === "function"
    ? chrome.runtime.getManifest()?.version
    : null) || "4.7.1";
const PLACEHOLDER_MARKERS = ["REPLACE_BY_", "OWNER/PRIVATE_REPO", "YOUR_TOKEN", "***TOKEN***"];
const SAFE_RELOAD_STATES = new Set([
  "idle",
  "cancelled",
  "exhausted",
  "error",
  "needs_human_attention",
  "drive_mounted",
  "needs_drive_oauth_click",
]);

let _cfgCache = null;
let _opChain = Promise.resolve();
let _isExecutingStep = false;

function serialize(fn) {
  const next = _opChain.then(fn, fn);
  _opChain = next.catch(() => {});
  return next;
}

function nowIso() {
  return new Date().toISOString();
}

function shortChromeUa() {
  const ua = (typeof navigator !== "undefined" && navigator.userAgent) ? navigator.userAgent : "";
  const m = ua.match(/Chrome\/([\d.]+)/);
  const ver = m ? `Chrome/${m[1].split(".")[0]}` : "Chrome";
  const plat = /Windows/i.test(ua) ? "Windows" : (/Mac/i.test(ua) ? "macOS" : "Desktop");
  return `${ver} ${plat}`;
}

function redactSecrets(text, cfg) {
  let out = String(text ?? "");
  if (cfg?.token) out = out.split(cfg.token).join("***TOKEN***");
  if (cfg?.relay_secret) out = out.split(cfg.relay_secret).join("***TOKEN***");
  out = out.replace(/\bgh[pousr]_[A-Za-z0-9_]{16,}\b/g, "***TOKEN***");
  out = out.replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, "***TOKEN***");
  out = out.replace(/(Bearer\s+)[A-Za-z0-9._\-+/=]{12,}/gi, "$1***TOKEN***");
  return out;
}

function defaultState() {
  return {
    relayOk: false,
    relayError: null,
    paused: false,
    cmdEtag: null,
    statusSha: null,
    lastHeartbeatMs: 0,
    lastHandledCmdId: null,
    activeCmd: null,
    controlledTabId: null,
    pinnedNotebookUrl: null,
    driveMountAttempted: false,
    driveMountedInPage: false,
    driveMountReason: null,
    driveMountSaved: false,
    driveMountAt: null,
    t4Warmed: false,
    state: "idle",
    attempt: 0,
    maxAttempts: 30,
    targetGpu: null,
    nextWaitSec: null,
    nextAttemptAt: null,
    pendingOtaVersion: null,
    lastMessage: "主机 Chrome 助手已就绪（闲时对 Google 零请求）",
    events: [],
  };
}

function getRunningExtensionVersion() {
  try {
    const ver =
      typeof chrome !== "undefined" && chrome.runtime && typeof chrome.runtime.getManifest === "function"
        ? chrome.runtime.getManifest()?.version
        : null;
    if (ver) return String(ver).trim();
  } catch {}
  return EXTENSION_VERSION;
}

function canAutoReloadNow(st) {
  if (_isExecutingStep) return false;
  const stateName = String(st?.state || "idle");
  return SAFE_RELOAD_STATES.has(stateName);
}

async function checkDiskManifestForHotReload(cfg, st) {
  if (typeof chrome === "undefined" || !chrome.runtime || typeof chrome.runtime.getURL !== "function") {
    return { updated: false, reloaded: false, deferred: false };
  }
  let diskVersion = null;
  try {
    const manifestUrl = chrome.runtime.getURL("manifest.json");
    const resp = await fetch(manifestUrl, { cache: "no-store" });
    if (!resp.ok) {
      return { updated: false, reloaded: false, deferred: false };
    }
    const diskManifest = await resp.json();
    diskVersion = String(diskManifest?.version || "").trim() || null;
  } catch {
    return { updated: false, reloaded: false, deferred: false };
  }

  const runningVersion = getRunningExtensionVersion();
  if (!diskVersion || diskVersion === runningVersion) {
    if (st.pendingOtaVersion) {
      st.pendingOtaVersion = null;
      await saveState(st);
    }
    return { updated: false, reloaded: false, deferred: false, runningVersion, diskVersion };
  }

  if (!canAutoReloadNow(st)) {
    if (st.pendingOtaVersion !== diskVersion) {
      st.pendingOtaVersion = diskVersion;
      pushEvent(
        st,
        st.state || "selecting_gpu",
        `检测到新版本 v${diskVersion} 已自动同步至主机磁盘，当前正忙（${st.state}），将在空闲后自动无感热重载。`,
        cfg
      );
      await saveState(st);
    }
    return { updated: true, reloaded: false, deferred: true, runningVersion, diskVersion };
  }

  st.pendingOtaVersion = null;
  pushEvent(
    st,
    st.state || "idle",
    `检测到新版本 v${diskVersion} 已自动同步至主机磁盘，Chrome 扩展正在自动无感热重载...`,
    cfg
  );
  await saveState(st);
  if (cfg) {
    try {
      await pushHostStatus(cfg, st, "ota_reloading");
      await saveState(st);
    } catch {}
  }
  if (typeof chrome.runtime.reload === "function") {
    chrome.runtime.reload();
  }
  return { updated: true, reloaded: true, deferred: false, runningVersion, diskVersion };
}

async function loadState() {
  const raw = await chrome.storage.local.get(STORAGE_KEY);
  return { ...defaultState(), ...(raw?.[STORAGE_KEY] || {}) };
}

async function saveState(st) {
  await chrome.storage.local.set({ [STORAGE_KEY]: st });
}

function pushEvent(st, stateName, message, cfg) {
  const safeMsg = redactSecrets(message, cfg);
  st.state = stateName;
  st.lastMessage = safeMsg;
  const evs = Array.isArray(st.events) ? st.events.slice(-14) : [];
  evs.push({
    at: nowIso(),
    state: stateName,
    attempt: Number(st.attempt || 0),
    message: safeMsg,
  });
  st.events = evs;
}

async function loadRelayConfig() {
  if (_cfgCache) return _cfgCache;
  try {
    const url = chrome.runtime.getURL("relay_config.json");
    const resp = await fetch(url, { cache: "no-store" });
    if (!resp.ok) return null;
    const cfg = await resp.json();
    const repo = String(cfg?.repo || "").trim();
    const branch = String(cfg?.branch || "pilot-host-relay").trim() || "pilot-host-relay";
    const token = String(cfg?.token || "").trim();
    const relaySecret = String(cfg?.relay_secret || "").trim();
    const bad = (v) => !v || PLACEHOLDER_MARKERS.some((m) => v.includes(m));
    if (bad(repo) || bad(token) || bad(relaySecret)) {
      return null;
    }
    _cfgCache = { repo, branch, token, relay_secret: relaySecret };
    return _cfgCache;
  } catch {
    return null;
  }
}

function utf8ToBase64(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToUtf8(b64) {
  const bin = atob(String(b64 || "").replace(/\s+/g, ""));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return new TextDecoder("utf-8").decode(bytes);
}

async function verifyCommandSignature(cmd, relaySecret) {
  if (!relaySecret) return true;
  const sig = String(cmd?.sig || "").trim().toLowerCase();
  if (!sig) return false;
  try {
    const canonical = [
      String(cmd?.cmd_id || ""),
      String(cmd?.action || ""),
      String(cmd?.gpu || ""),
      String(cmd?.issued_at || ""),
    ].join("|");
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(relaySecret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(canonical));
    const hex = Array.from(new Uint8Array(mac)).map((b) => b.toString(16).padStart(2, "0")).join("");
    if (hex.length !== sig.length) return false;
    let diff = 0;
    for (let i = 0; i < hex.length; i++) {
      diff |= hex.charCodeAt(i) ^ sig.charCodeAt(i);
    }
    return diff === 0;
  } catch {
    return false;
  }
}

function ghHeaders(cfg, extra = {}) {
  return {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${cfg.token}`,
    "X-GitHub-Api-Version": "2022-11-28",
    ...extra,
  };
}

async function fetchCommandWithEtag(cfg, etag) {
  const url = `https://api.github.com/repos/${cfg.repo}/contents/command.json?ref=${encodeURIComponent(cfg.branch)}`;
  const extra = {};
  if (etag) extra["If-None-Match"] = etag;
  const resp = await fetch(url, { method: "GET", headers: ghHeaders(cfg, extra), cache: "no-store" });
  if (resp.status === 304) {
    return { notModified: true, etag, data: null };
  }
  if (resp.status === 404) {
    return { notModified: false, etag: null, data: null };
  }
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status} reading command.json`);
  }
  const payload = await resp.json();
  const parsed = JSON.parse(base64ToUtf8(payload.content || ""));
  const newEtag = resp.headers.get("etag") || etag || null;
  return { notModified: false, etag: newEtag, data: parsed };
}

async function fetchFileSha(cfg, path) {
  const url = `https://api.github.com/repos/${cfg.repo}/contents/${path}?ref=${encodeURIComponent(cfg.branch)}`;
  const resp = await fetch(url, { method: "GET", headers: ghHeaders(cfg), cache: "no-store" });
  if (resp.status === 404) return null;
  if (!resp.ok) throw new Error(`HTTP ${resp.status} reading ${path} sha`);
  const payload = await resp.json();
  return payload.sha || null;
}

function extractCanonicalDriveNotebookUrl(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) return null;
  const m = s.match(CANONICAL_DRIVE_NOTEBOOK_RE);
  if (!m || !m[1]) return null;
  return `https://colab.research.google.com/drive/${m[1]}?hl=en`;
}

function formatPinnedNotebookShort(rawUrl) {
  const canon = extractCanonicalDriveNotebookUrl(rawUrl);
  if (!canon) return null;
  const m = canon.match(CANONICAL_DRIVE_NOTEBOOK_RE);
  const id = m ? m[1] : "";
  if (id.length <= 12) return `/drive/${id}`;
  return `/drive/${id.slice(0, 6)}...${id.slice(-4)}`;
}

function resolveAcquireTargetUrl(st) {
  const pinned = extractCanonicalDriveNotebookUrl(st?.pinnedNotebookUrl);
  return pinned || COLAB_CREATE_URL;
}

/**
 * V4.6.0 strictly read-only tab scan:
 *  - Only reads `tab.url` via `chrome.tabs.query` when `pinnedNotebookUrl` is not yet bound.
 *  - ABSOLUTELY NEVER closes, reloads, activates, or mutates any open Colab tab!
 */
async function capturePinnedNotebookFromOpenTabs(st, cfg = null) {
  const existing = extractCanonicalDriveNotebookUrl(st?.pinnedNotebookUrl);
  if (existing) {
    if (st.pinnedNotebookUrl !== existing) {
      st.pinnedNotebookUrl = existing;
      await saveState(st);
    }
    return { captured: false, url: existing };
  }
  if (typeof chrome === "undefined" || !chrome.tabs || typeof chrome.tabs.query !== "function") {
    return { captured: false, url: null };
  }
  let tabs = [];
  try {
    tabs = await chrome.tabs.query({ url: "https://colab.research.google.com/*" });
  } catch {
    return { captured: false, url: null };
  }
  if (!Array.isArray(tabs) || !tabs.length) {
    return { captured: false, url: null };
  }

  let chosen = null;
  for (const t of tabs) {
    const canon = extractCanonicalDriveNotebookUrl(t?.url);
    if (!canon) continue;
    if (t.active || (typeof st.controlledTabId === "number" && t.id === st.controlledTabId)) {
      chosen = canon;
      break;
    }
    if (!chosen) chosen = canon;
  }
  if (!chosen) {
    return { captured: false, url: null };
  }

  st.pinnedNotebookUrl = chosen;
  pushEvent(
    st,
    st.state || "idle",
    `📌 已自动只读绑定永久自动挂盘启动本：${formatPinnedNotebookShort(chosen)}（未干扰任何运行中的 Colab 标签页）`,
    cfg
  );
  await saveState(st);
  return { captured: true, url: chosen };
}

function applyRemotePinnedNotebookConfig(st, cmd, cfg = null) {
  if (!cmd || typeof cmd !== "object") return { changed: false, url: st?.pinnedNotebookUrl || null };
  let hasField = false;
  let rawVal;
  if (Object.prototype.hasOwnProperty.call(cmd, "pinned_notebook_url")) {
    hasField = true;
    rawVal = cmd.pinned_notebook_url;
  } else if (
    cmd.dom_config &&
    typeof cmd.dom_config === "object" &&
    Object.prototype.hasOwnProperty.call(cmd.dom_config, "pinned_notebook_url")
  ) {
    hasField = true;
    rawVal = cmd.dom_config.pinned_notebook_url;
  }
  if (!hasField) {
    return { changed: false, url: st?.pinnedNotebookUrl || null };
  }

  const trimmed = rawVal === null || rawVal === undefined ? "" : String(rawVal).trim();
  if (!trimmed || /^(reset|clear|none)$/i.test(trimmed)) {
    const hadOld = Boolean(st.pinnedNotebookUrl);
    st.pinnedNotebookUrl = null;
    if (hadOld) {
      pushEvent(
        st,
        st.state || "idle",
        "已按远程配置清空固定自动挂盘启动本（pinned_notebook_url），下轮将回退 #create=true 并自动重新捕获。",
        cfg
      );
      return { changed: true, url: null };
    }
    return { changed: false, url: null };
  }

  const canon = extractCanonicalDriveNotebookUrl(trimmed);
  if (canon && canon !== st.pinnedNotebookUrl) {
    st.pinnedNotebookUrl = canon;
    pushEvent(
      st,
      st.state || "idle",
      `📌 已按远程配置锁定自动挂盘启动本：${formatPinnedNotebookShort(canon)}`,
      cfg
    );
    return { changed: true, url: canon };
  }
  return { changed: false, url: st?.pinnedNotebookUrl || null };
}

function buildStatusPayload(st, cfg) {
  const pinnedUrl = extractCanonicalDriveNotebookUrl(st.pinnedNotebookUrl);
  return {
    host_online: true,
    extension_version: getRunningExtensionVersion(),
    heartbeat_at: nowIso(),
    chrome_ua_short: shortChromeUa(),
    pinned_notebook_url: pinnedUrl,
    pinned_notebook_short: formatPinnedNotebookShort(pinnedUrl),
    drive_mount_attempted: Boolean(st.driveMountAttempted),
    drive_mounted_in_page: Boolean(st.driveMountedInPage),
    drive_mount_reason: st.driveMountReason || null,
    drive_mount_saved: Boolean(st.driveMountSaved),
    drive_mount_at: st.driveMountAt || null,
    active_cmd_id: st.activeCmd?.cmd_id || st.lastHandledCmdId || null,
    state: st.paused ? "cancelled" : (st.state || "idle"),
    attempt: Number(st.attempt || 0),
    max_attempts: Number(st.maxAttempts || 30),
    target_gpu: st.targetGpu || null,
    next_wait_sec: st.nextWaitSec ?? null,
    next_attempt_at: st.nextAttemptAt || null,
    last_message: redactSecrets(st.lastMessage || "", cfg),
    events: (st.events || []).slice(-15).map((ev) => ({
      ...ev,
      message: redactSecrets(ev.message || "", cfg),
    })),
  };
}

async function pushHostStatus(cfg, st, reason = "heartbeat") {
  const url = `https://api.github.com/repos/${cfg.repo}/contents/host_status.json`;
  const payload = buildStatusPayload(st, cfg);
  const contentB64 = utf8ToBase64(JSON.stringify(payload, null, 2) + "\n");

  for (let tries = 0; tries < 3; tries++) {
    let sha = st.statusSha;
    if (!sha) {
      sha = await fetchFileSha(cfg, "host_status.json");
    }
    const body = {
      message: `host-status: ${payload.state} (${reason})`,
      content: contentB64,
      branch: cfg.branch,
    };
    if (sha) body.sha = sha;

    const resp = await fetch(url, {
      method: "PUT",
      headers: ghHeaders(cfg, { "Content-Type": "application/json; charset=utf-8" }),
      body: JSON.stringify(body),
      cache: "no-store",
    });
    if (resp.ok) {
      const resJson = await resp.json();
      st.statusSha = resJson?.content?.sha || sha;
      st.lastHeartbeatMs = Date.now();
      st.relayOk = true;
      st.relayError = null;
      return true;
    }
    if ((resp.status === 409 || resp.status === 422) && tries < 2) {
      st.statusSha = null;
      continue;
    }
    throw new Error(`HTTP ${resp.status} writing host_status.json`);
  }
  return false;
}

async function clearTaskAlarms() {
  await Promise.all([
    chrome.alarms.clear(ALARM_RETRY),
    chrome.alarms.clear(ALARM_T4_WARM),
  ]);
}

function drawRandomWaitSec(cmd) {
  const minSec = Math.max(MIN_RETRY_FLOOR_SEC, Number(cmd?.min_interval_sec) || MIN_RETRY_FLOOR_SEC);
  const maxSec = Math.max(minSec + MIN_RETRY_SPAN_SEC, Number(cmd?.max_interval_sec) || 180);
  const wait = minSec + Math.random() * (maxSec - minSec);
  return { minSec, maxSec, waitSec: Math.round(wait * 10) / 10 };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForTabComplete(tabId, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const tab = await chrome.tabs.get(tabId);
      if (tab?.url && (tab.url.includes("accounts.google.com") || tab.url.includes("google.com/sorry"))) {
        return { tab, needsHuman: true };
      }
      if (tab?.status === "complete") {
        return { tab, needsHuman: false };
      }
    } catch {
      return { tab: null, needsHuman: false };
    }
    await sleep(600);
  }
  try {
    const tab = await chrome.tabs.get(tabId);
    return {
      tab,
      needsHuman: Boolean(tab?.url && (tab.url.includes("accounts.google.com") || tab.url.includes("google.com/sorry"))),
    };
  } catch {
    return { tab: null, needsHuman: false };
  }
}

async function ensureControlledColabTab(st, { forceFresh = false } = {}) {
  // V4.6: Prefer `pinnedNotebookUrl` (permanently auto-mounted Google Drive notebook) over `#create=true`
  // so every future acquired VM auto-mounts `/content/drive` natively with 0 manual clicks.
  // When `forceFresh` is true (new acquire / failed retry outside warm_t4_first hot-switch),
  // ALWAYS open the clean target tab FIRST and then close the stale controlled tab so residual Shadow DOM
  // from reclaimed VMs can NEVER poison the next round (and Chrome never closes).
  const targetUrl = resolveAcquireTargetUrl(st);
  const usedPinnedUrl = targetUrl !== COLAB_CREATE_URL;

  if (forceFresh) {
    const oldTabId = typeof st.controlledTabId === "number" ? st.controlledTabId : null;
    const created = await chrome.tabs.create({ url: targetUrl, active: true });
    st.controlledTabId = created.id;
    await saveState(st);
    if (oldTabId !== null && oldTabId !== created.id) {
      try {
        await chrome.tabs.remove(oldTabId);
      } catch {}
    }
    const loaded = await waitForTabComplete(created.id);
    return {
      tabId: created.id,
      needsHuman: loaded.needsHuman,
      usedPinnedUrl,
      targetUrl,
      tabUrl: loaded.tab?.url || targetUrl,
    };
  }

  // Reuse existing single controlled tab (e.g., during warm_t4_first hot-switch)
  if (typeof st.controlledTabId === "number") {
    try {
      const existing = await chrome.tabs.get(st.controlledTabId);
      if (existing && existing.id != null) {
        if (existing.url && (existing.url.includes("accounts.google.com") || existing.url.includes("google.com/sorry"))) {
          return { tabId: existing.id, needsHuman: true, usedPinnedUrl, targetUrl, tabUrl: existing.url };
        }
        if (
          existing.url &&
          existing.url.startsWith("https://colab.research.google.com/") &&
          !/^https:\/\/colab\.research\.google\.com\/(\?[^#]*)?$/i.test(existing.url)
        ) {
          await chrome.tabs.update(existing.id, { active: true });
          return { tabId: existing.id, needsHuman: false, usedPinnedUrl, targetUrl, tabUrl: existing.url };
        }
        await chrome.tabs.update(existing.id, { url: targetUrl, active: true });
        const loaded = await waitForTabComplete(existing.id);
        return {
          tabId: existing.id,
          needsHuman: loaded.needsHuman,
          usedPinnedUrl,
          targetUrl,
          tabUrl: loaded.tab?.url || targetUrl,
        };
      }
    } catch {
      st.controlledTabId = null;
    }
  }

  const created = await chrome.tabs.create({ url: targetUrl, active: true });
  st.controlledTabId = created.id;
  await saveState(st);
  const loaded = await waitForTabComplete(created.id);
  return {
    tabId: created.id,
    needsHuman: loaded.needsHuman,
    usedPinnedUrl,
    targetUrl,
    tabUrl: loaded.tab?.url || targetUrl,
  };
}

async function sendMessageWithInjectFallback(tabId, message) {
  try {
    return await chrome.tabs.sendMessage(tabId, message);
  } catch {
    // Content script may not have attached yet on freshly created tab; inject once safely.
    await chrome.scripting.executeScript({
      target: { tabId },
      files: ["colab_content.js"],
    });
    await sleep(800);
    return await chrome.tabs.sendMessage(tabId, message);
  }
}

async function scheduleRandomRetry(cfg, st, reasonMsg) {
  const cmd = st.activeCmd;
  if (!cmd) return;
  if (st.attempt >= st.maxAttempts) {
    await clearTaskAlarms();
    st.nextWaitSec = null;
    st.nextAttemptAt = null;
    pushEvent(st, "exhausted", `已达最大尝试次数 ${st.maxAttempts}，未抢到 ${st.targetGpu}，安全收工。`, cfg);
    await saveState(st);
    await pushHostStatus(cfg, st, "exhausted");
    return;
  }

  const { minSec, maxSec, waitSec } = drawRandomWaitSec(cmd);
  const whenMs = Date.now() + Math.round(waitSec * 1000);
  st.nextWaitSec = waitSec;
  st.nextAttemptAt = new Date(whenMs).toISOString();
  pushEvent(
    st,
    "waiting_random",
    `${reasonMsg}；本轮随机等待 ${waitSec} 秒（${minSec}~${maxSec}s 区间）后进行第 ${st.attempt + 1}/${st.maxAttempts} 轮尝试`,
    cfg
  );
  await saveState(st);
  await chrome.alarms.create(ALARM_RETRY, { when: whenMs });
  await pushHostStatus(cfg, st, "waiting_random");
}

async function executeAcquireStep(cfg, st, { fromWarmAlarm = false } = {}) {
  const cmd = st.activeCmd;
  if (!cmd || cmd.action !== "acquire" || st.paused) {
    return;
  }
  if (st.state === "needs_human_attention" || st.state === "connected" || st.state === "cancelled" || st.state === "exhausted") {
    return;
  }
  _isExecutingStep = true;
  try {
    await _executeAcquireStepInner(cfg, st, { fromWarmAlarm });
  } finally {
    _isExecutingStep = false;
  }
}

async function _executeAcquireStepInner(cfg, st, { fromWarmAlarm = false, _retriedFrom404 = false } = {}) {
  const cmd = st.activeCmd;

  async function maybeCapturePinnedFromTab(tabId, hintUrl = null) {
    if (extractCanonicalDriveNotebookUrl(st.pinnedNotebookUrl)) return;
    let canon = extractCanonicalDriveNotebookUrl(hintUrl);
    if (!canon && typeof tabId === "number" && chrome?.tabs?.get) {
      try {
        const t = await chrome.tabs.get(tabId);
        canon = extractCanonicalDriveNotebookUrl(t?.url);
      } catch {}
    }
    if (canon) {
      st.pinnedNotebookUrl = canon;
    }
  }

  const targetGpu = SUPPORTED_GPUS.has(String(cmd.gpu || "").toUpperCase())
    ? String(cmd.gpu).toUpperCase()
    : "A100";
  const effectiveHighMem = HIGH_MEM_GPUS.has(targetGpu) && Boolean(cmd.high_mem);
  const wantWarmT4 = Boolean(cmd.warm_t4_first) && targetGpu !== "T4";

  st.targetGpu = targetGpu;
  st.maxAttempts = Math.max(1, Math.min(200, Number(cmd.max_attempts) || 30));
  st.nextWaitSec = null;
  st.nextAttemptAt = null;

  if (!fromWarmAlarm && !_retriedFrom404) {
    st.attempt = Number(st.attempt || 0) + 1;
  }

  const pinnedShort = formatPinnedNotebookShort(st.pinnedNotebookUrl);
  pushEvent(
    st,
    "opening_tab",
    fromWarmAlarm
      ? `T4 暖机完成，准备在原标签页热切至 ${targetGpu}${effectiveHighMem ? "（高内存）" : ""}...`
      : `主机 Chrome 正在第 ${st.attempt}/${st.maxAttempts} 轮准备申请 ${targetGpu}${effectiveHighMem ? "（高内存）" : ""}${pinnedShort ? `（复用自动挂盘启动本 ${pinnedShort}）` : ""}...`,
    cfg
  );
  await saveState(st);
  await pushHostStatus(cfg, st, "opening_tab");

  const forceFreshTab = _retriedFrom404 || (!fromWarmAlarm && !st.t4Warmed && cmd.fresh_tab !== false);
  const tabInfo = await ensureControlledColabTab(st, { forceFresh: forceFreshTab });
  if (tabInfo.needsHuman) {
    await clearTaskAlarms();
    pushEvent(
      st,
      "needs_human_attention",
      "检测到 Colab 跳转至 Google 登录页（accounts.google.com），已立即停机护号，请人工登录主机 Chrome 后重试！",
      cfg
    );
    await saveState(st);
    await pushHostStatus(cfg, st, "needs_human_attention");
    return;
  }

  // Wait briefly for Colab shell & Shadow DOM components to settle naturally
  await sleep(2200 + Math.floor(Math.random() * 1400));

  const domConfig = cmd.dom_config && typeof cmd.dom_config === "object" ? cmd.dom_config : null;

  // Optional Step 1: Warm T4 first, then hot-switch to target GPU after 35~50s random delay
  if (wantWarmT4 && !st.t4Warmed && !fromWarmAlarm) {
    pushEvent(st, "warming_t4", `第 ${st.attempt}/${st.maxAttempts} 轮：先连接 T4 暖机以提升热切 ${targetGpu} 命中率...`, cfg);
    await saveState(st);
    await pushHostStatus(cfg, st, "warming_t4");

    let warmRes = null;
    try {
      warmRes = await sendMessageWithInjectFallback(tabInfo.tabId, {
        type: "PILOT_SELECT_AND_CONNECT",
        gpu: "T4",
        highMem: false,
        isWarmT4: true,
        isHotSwitch: false,
        dom_config: domConfig,
      });
    } catch (err) {
      warmRes = { ok: false, reason: "script_error", message: String(err?.message || err) };
    }

    if (warmRes?.reason === "needs_human_attention") {
      await clearTaskAlarms();
      pushEvent(st, "needs_human_attention", warmRes.message || "检测到验证或服务条款拦截，已立即停机护号！", cfg);
      await saveState(st);
      await pushHostStatus(cfg, st, "needs_human_attention");
      return;
    }

    if (warmRes?.reason === "notebook_not_found" && tabInfo.usedPinnedUrl && !_retriedFrom404) {
      st.pinnedNotebookUrl = null;
      pushEvent(
        st,
        "opening_tab",
        "检测到固定启动本报 404 / Notebook not found，已自动清空 pinned_notebook_url 并回退 #create=true 自愈建新本！",
        cfg
      );
      await saveState(st);
      await pushHostStatus(cfg, st, "pinned_notebook_404_fallback");
      await _executeAcquireStepInner(cfg, st, { fromWarmAlarm: false, _retriedFrom404: true });
      return;
    }

    if (warmRes?.ok) {
      await maybeCapturePinnedFromTab(tabInfo.tabId, warmRes.notebookUrl);
      st.t4Warmed = true;
      const warmWaitSec = Math.round((35 + Math.random() * 15) * 10) / 10;
      const whenMs = Date.now() + Math.round(warmWaitSec * 1000);
      st.nextWaitSec = warmWaitSec;
      st.nextAttemptAt = new Date(whenMs).toISOString();
      pushEvent(st, "warming_t4", `已成功连上 T4 暖机，自然等待 ${warmWaitSec} 秒后热切至 ${targetGpu}...`, cfg);
      await saveState(st);
      await chrome.alarms.create(ALARM_T4_WARM, { when: whenMs });
      await pushHostStatus(cfg, st, "warming_t4");
      return;
    }
    // If T4 itself was unavailable, fall through and try target GPU directly in this round
  }

  pushEvent(
    st,
    "selecting_gpu",
    `第 ${st.attempt}/${st.maxAttempts} 轮：正在选择 ${targetGpu}${effectiveHighMem ? " + High-RAM" : ""} 并点击连接...`,
    cfg
  );
  await saveState(st);
  await pushHostStatus(cfg, st, "selecting_gpu");

  let res = null;
  try {
    res = await sendMessageWithInjectFallback(tabInfo.tabId, {
      type: "PILOT_SELECT_AND_CONNECT",
      gpu: targetGpu,
      highMem: effectiveHighMem,
      isWarmT4: false,
      isHotSwitch: Boolean(st.t4Warmed),
      dom_config: domConfig,
    });
  } catch (err) {
    res = { ok: false, reason: "script_error", message: String(err?.message || err) };
  }

  if (res?.reason === "needs_human_attention") {
    await clearTaskAlarms();
    pushEvent(st, "needs_human_attention", res.message || "检测到验证/未登录/服务条款拦截，已立即停机护号！", cfg);
    await saveState(st);
    await pushHostStatus(cfg, st, "needs_human_attention");
    return;
  }

  if (res?.reason === "notebook_not_found" && tabInfo.usedPinnedUrl && !_retriedFrom404) {
    st.pinnedNotebookUrl = null;
    pushEvent(
      st,
      "opening_tab",
      "检测到固定启动本报 404 / Notebook not found，已自动清空 pinned_notebook_url 并回退 #create=true 自愈建新本！",
      cfg
    );
    await saveState(st);
    await pushHostStatus(cfg, st, "pinned_notebook_404_fallback");
    await _executeAcquireStepInner(cfg, st, { fromWarmAlarm: false, _retriedFrom404: true });
    return;
  }

  const hwSnapNote = res?.hardwareSnapshot ? ` [弹窗选项: ${res.hardwareSnapshot}]` : "";

  if (res?.ok) {
    await clearTaskAlarms();
    await maybeCapturePinnedFromTab(tabInfo.tabId, res.notebookUrl);
    st.nextWaitSec = null;
    st.nextAttemptAt = null;
    st.t4Warmed = false;

    // V4.7.0 Trigger 1: Immediately auto-mount Google Drive & save notebook inside Colab page after GPU connects!
    let driveNote = "";
    st.driveMountAttempted = true;
    st.driveMountedInPage = false;
    st.driveMountReason = null;
    st.driveMountSaved = false;
    st.driveMountAt = nowIso();
    try {
      await sleep(1200);
      const mountRes = await sendMessageWithInjectFallback(tabInfo.tabId, {
        type: "PILOT_MOUNT_DRIVE",
        dom_config: domConfig,
      });
      st.driveMountedInPage = Boolean(mountRes?.mounted);
      st.driveMountReason = mountRes?.reason || null;
      st.driveMountSaved = Boolean(mountRes?.saved);
      st.driveMountAt = nowIso();
      if (mountRes?.mounted) {
        driveNote = mountRes.saved ? " [云盘: 已自动挂载并保存笔记]" : " [云盘: 已自动挂载]";
      } else if (mountRes?.reason === "needs_drive_oauth_click") {
        driveNote = " [云盘: 待人工点外部授权窗]";
      } else if (mountRes?.reason) {
        driveNote = ` [云盘: ${mountRes.reason}]`;
      }
    } catch (err) {
      st.driveMountedInPage = false;
      st.driveMountReason = "mount_script_error";
      driveNote = ` [云盘: 挂盘异常(${redactSecrets(err?.message || String(err), cfg).slice(0, 48)})]`;
    }

    const boundShort = formatPinnedNotebookShort(st.pinnedNotebookUrl);
    const pinNote = boundShort ? ` [固定挂盘本: ${boundShort}]` : "";
    pushEvent(
      st,
      "connected",
      `🎉 主机 Chrome 已完成连接（目标 ${targetGpu}）${hwSnapNote}${pinNote}${driveNote}！等待本机 :8765 权威核验真卡并自动收编。`,
      cfg
    );
    await saveState(st);
    await pushHostStatus(cfg, st, "connected");
    return;
  }

  const reason = res?.reason || "capacity_unavailable";
  if (reason === "radio_not_selectable") {
    await scheduleRandomRetry(cfg, st, res?.detail || res?.message || `弹窗中 ${targetGpu} 选项当前不可选中/置灰${hwSnapNote}`);
    return;
  }
  if (reason === "capacity_disabled_in_dialog") {
    await scheduleRandomRetry(cfg, st, res?.detail || res?.message || `${targetGpu} 在运行时弹窗中暂不可选（置灰缺卡）${hwSnapNote}`);
    return;
  }
  if (reason === "capacity_unavailable" || reason === "connect_timeout") {
    await scheduleRandomRetry(cfg, st, `${res?.message || `${targetGpu} 当前云端缺卡（已点取消，绝未连无卡模式）`}${hwSnapNote}`);
    return;
  }

  // Non-fatal UI/network glitch -> retry safely within random 120~180s window
  await scheduleRandomRetry(cfg, st, `本轮操作未完成（${res?.detail || res?.message || reason}）${hwSnapNote}，将按安全随机节奏重试`);
}

async function findOpenColabTabForDriveMount(st) {
  // CRITICAL LIVE-SESSION PROTECTION: NEVER creates, reloads, or closes any tab!
  // Only locates an already-open Colab tab (preferring controlledTabId, then pinnedNotebookUrl, then active /drive/ tab).
  if (typeof chrome === "undefined" || !chrome.tabs) return null;

  if (typeof st?.controlledTabId === "number" && typeof chrome.tabs.get === "function") {
    try {
      const t = await chrome.tabs.get(st.controlledTabId);
      if (t && t.id != null && typeof t.url === "string" && t.url.startsWith("https://colab.research.google.com/")) {
        return t;
      }
    } catch {}
  }

  if (typeof chrome.tabs.query !== "function") return null;
  let tabs = [];
  try {
    tabs = await chrome.tabs.query({ url: "https://colab.research.google.com/*" });
  } catch {
    return null;
  }
  if (!Array.isArray(tabs) || !tabs.length) return null;

  const pinnedCanon = extractCanonicalDriveNotebookUrl(st?.pinnedNotebookUrl);
  if (pinnedCanon) {
    const pinnedMatch = tabs.find((t) => extractCanonicalDriveNotebookUrl(t?.url) === pinnedCanon);
    if (pinnedMatch) return pinnedMatch;
  }

  const activeDrive = tabs.find((t) => t.active && extractCanonicalDriveNotebookUrl(t?.url));
  if (activeDrive) return activeDrive;

  const anyDrive = tabs.find((t) => extractCanonicalDriveNotebookUrl(t?.url));
  if (anyDrive) return anyDrive;

  const activeAny = tabs.find((t) => t.active);
  return activeAny || tabs[0] || null;
}

/**
 * V4.7.0 Trigger 2: Standalone remote `action === "mount_drive"` command.
 * STRICTLY operates on the existing open Colab tab (NEVER opens/reloads/closes tabs or disconnects GPU!).
 */
async function executeMountDriveOnOpenTab(cfg, st, cmd) {
  _isExecutingStep = true;
  try {
    st.activeCmd = cmd;
    st.driveMountAttempted = true;
    st.driveMountedInPage = false;
    st.driveMountReason = null;
    st.driveMountSaved = false;
    st.driveMountAt = nowIso();

    const targetTab = await findOpenColabTabForDriveMount(st);
    if (!targetTab || targetTab.id == null) {
      st.driveMountReason = "no_open_colab_tab";
      pushEvent(
        st,
        "error",
        "收到远程挂盘指令（mount_drive），但主机 Chrome 当前未找到已打开的 Colab 标签页（为保护现有连接未新建标签页）。",
        cfg
      );
      await saveState(st);
      await pushHostStatus(cfg, st, "mount_drive_no_tab");
      return { ok: false, mounted: false, reason: "no_open_colab_tab" };
    }

    // Remember this tab as controlledTabId & capture canonical pinned URL if not yet set
    st.controlledTabId = targetTab.id;
    const tabCanon = extractCanonicalDriveNotebookUrl(targetTab.url);
    if (!extractCanonicalDriveNotebookUrl(st.pinnedNotebookUrl) && tabCanon) {
      st.pinnedNotebookUrl = tabCanon;
    }

    // Activate tab gently (NEVER reload or change URL!) so background-tab throttling doesn't stall UI rendering
    if (typeof chrome.tabs.update === "function") {
      try {
        await chrome.tabs.update(targetTab.id, { active: true });
      } catch {}
    }

    pushEvent(
      st,
      "mounting_drive",
      `收到远程挂盘指令，正在当前已打开的 Colab 标签页（${formatPinnedNotebookShort(targetTab.url) || "现有页"}）页内自动挂载云端硬盘并保存笔记...`,
      cfg
    );
    await saveState(st);
    await pushHostStatus(cfg, st, "mounting_drive");

    const domConfig = cmd?.dom_config && typeof cmd.dom_config === "object" ? cmd.dom_config : null;
    let mountRes = null;
    try {
      mountRes = await sendMessageWithInjectFallback(targetTab.id, {
        type: "PILOT_MOUNT_DRIVE",
        dom_config: domConfig,
      });
    } catch (err) {
      mountRes = {
        ok: false,
        mounted: false,
        reason: "script_error",
        message: redactSecrets(err?.message || String(err), cfg),
      };
    }

    st.driveMountedInPage = Boolean(mountRes?.mounted);
    st.driveMountReason = mountRes?.reason || (mountRes?.mounted ? "drive_mounted" : "mount_failed");
    st.driveMountSaved = Boolean(mountRes?.saved);
    st.driveMountAt = nowIso();

    if (mountRes?.mounted) {
      pushEvent(
        st,
        "drive_mounted",
        mountRes.message || "🎉 已在主机 Colab 页内全自动挂载 Google Drive 并保存笔记！",
        cfg
      );
      await saveState(st);
      await pushHostStatus(cfg, st, "drive_mounted");
      return mountRes;
    }

    if (mountRes?.reason === "needs_human_attention") {
      pushEvent(
        st,
        "needs_human_attention",
        mountRes.message || "挂盘前检测到登录/安全验证门禁，已立即停机护号！",
        cfg
      );
      await saveState(st);
      await pushHostStatus(cfg, st, "needs_human_attention");
      return mountRes;
    }

    if (mountRes?.reason === "needs_drive_oauth_click") {
      pushEvent(
        st,
        "needs_drive_oauth_click",
        mountRes.message ||
          "已在 Colab 页内点击挂载云端硬盘，但 25 秒内未自动完成（可能弹出 Google 外部授权窗，按合规红线未触碰，请人工点一下允许）。",
        cfg
      );
      await saveState(st);
      await pushHostStatus(cfg, st, "needs_drive_oauth_click");
      return mountRes;
    }

    pushEvent(
      st,
      "error",
      mountRes?.message || `页内自动挂盘未完成（${st.driveMountReason}），未影响正在运行的 GPU 实例。`,
      cfg
    );
    await saveState(st);
    await pushHostStatus(cfg, st, "mount_drive_failed");
    return mountRes;
  } finally {
    _isExecutingStep = false;
  }
}

async function handleIncomingCommand(cfg, st, cmd) {
  if (!cmd || !cmd.cmd_id) return;
  if (cmd.cmd_id === st.lastHandledCmdId) return;

  const validSig = await verifyCommandSignature(cmd, cfg.relay_secret);
  if (!validSig) {
    pushEvent(st, st.state || "idle", `安全拦截：忽略签名校验未通过的指令 (${cmd.cmd_id})`, cfg);
    st.lastHandledCmdId = cmd.cmd_id;
    await saveState(st);
    await pushHostStatus(cfg, st, "sig_rejected");
    return;
  }

  st.lastHandledCmdId = cmd.cmd_id;
  const pinRemote = applyRemotePinnedNotebookConfig(st, cmd, cfg);
  if (pinRemote.changed) {
    await saveState(st);
  }
  const action = String(cmd.action || "idle").toLowerCase();

  if (action === "idle" || action === "ack") {
    await clearTaskAlarms();
    st.activeCmd = null;
    st.t4Warmed = false;
    st.nextWaitSec = null;
    st.nextAttemptAt = null;
    pushEvent(st, "idle", "本机 :8765 已确认收编或重置任务，主机回到零请求待机状态。", cfg);
    await saveState(st);
    await pushHostStatus(cfg, st, action);
    return;
  }

  if (action === "ping") {
    pushEvent(st, st.state || "idle", "收到本机 :8765 心跳自检指令，主机真 Chrome 在线正常。", cfg);
    await saveState(st);
    await pushHostStatus(cfg, st, "ping");
    return;
  }

  if (action === "cancel") {
    await clearTaskAlarms();
    st.activeCmd = null;
    st.t4Warmed = false;
    st.nextWaitSec = null;
    st.nextAttemptAt = null;
    pushEvent(st, "cancelled", "已收到取消指令，停止所有重试定时器（现有已连上的显卡不受影响）。", cfg);
    await saveState(st);
    await pushHostStatus(cfg, st, "cancelled");
    return;
  }

  if (action === "close_tab") {
    await clearTaskAlarms();
    st.activeCmd = null;
    st.t4Warmed = false;
    st.nextWaitSec = null;
    st.nextAttemptAt = null;
    if (typeof st.controlledTabId === "number") {
      try {
        await chrome.tabs.remove(st.controlledTabId);
      } catch {}
      st.controlledTabId = null;
    }
    pushEvent(st, "idle", "已关闭受控空白 Colab 标签页，主机回到零请求待机状态。", cfg);
    await saveState(st);
    await pushHostStatus(cfg, st, "close_tab");
    return;
  }

  if (action === "mount_drive") {
    await executeMountDriveOnOpenTab(cfg, st, cmd);
    return;
  }

  if (action === "acquire") {
    await clearTaskAlarms();
    st.paused = false;
    st.activeCmd = cmd;
    st.attempt = Math.max(0, Number(cmd.attempt_offset) || 0);
    st.t4Warmed = false;
    st.targetGpu = String(cmd.gpu || "A100").toUpperCase();
    st.maxAttempts = Math.max(1, Math.min(200, Number(cmd.max_attempts) || 30));
    st.state = "opening_tab";
    await saveState(st);
    await executeAcquireStep(cfg, st, { fromWarmAlarm: false });
  }
}

async function pollRelayOnce({ forceHeartbeat = false } = {}) {
  const cfg = await loadRelayConfig();
  const st = await loadState();
  if (!cfg) {
    st.relayOk = false;
    st.relayError = "尚未注入有效 relay_config.json（请使用一键安装包生成）";
    await saveState(st);
    await checkDiskManifestForHotReload(null, st);
    return st;
  }

  // Check for disk-level OTA update first when idle so new code takes effect automatically without manual clicks.
  const otaBefore = await checkDiskManifestForHotReload(cfg, st);
  if (otaBefore.reloaded) {
    return st;
  }

  // V4.6.0: Read-only scan of open Colab tabs to auto-bind pinned_notebook_url (NEVER reloads/closes/activates tabs!).
  const pinCap = await capturePinnedNotebookFromOpenTabs(st, cfg);

  try {
    const res = await fetchCommandWithEtag(cfg, st.cmdEtag);
    st.relayOk = true;
    st.relayError = null;
    st.cmdEtag = res.etag;
    await saveState(st);

    if (!res.notModified && res.data) {
      await handleIncomingCommand(cfg, st, res.data);
    }

    const otaAfter = await checkDiskManifestForHotReload(cfg, st);
    if (otaAfter.reloaded) {
      return st;
    }

    const elapsed = Date.now() - Number(st.lastHeartbeatMs || 0);
    if (forceHeartbeat || pinCap.captured || elapsed >= HEARTBEAT_INTERVAL_MS) {
      const reason = forceHeartbeat ? "manual_ping" : (pinCap.captured ? "pinned_notebook_captured" : "heartbeat");
      await pushHostStatus(cfg, st, reason);
      await saveState(st);
    }
  } catch (err) {
    st.relayOk = false;
    st.relayError = redactSecrets(err?.message || String(err), cfg);
    await saveState(st);
  }
  return st;
}

async function ensurePollAlarm() {
  const existing = await chrome.alarms.get(ALARM_POLL);
  if (!existing) {
    await chrome.alarms.create(ALARM_POLL, { periodInMinutes: 0.5 });
  }
}

if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onInstalled) {
  chrome.runtime.onInstalled.addListener((details) => {
    serialize(async () => {
      await ensurePollAlarm();
      const cfg = await loadRelayConfig();
      const st = await loadState();
      const curVer = getRunningExtensionVersion();
      if (details?.reason === "update" || (details?.previousVersion && details.previousVersion !== curVer)) {
        pushEvent(
          st,
          st.state || "idle",
          `🎉 主机扩展已全自动热重载升至 v${curVer}${details?.previousVersion ? `（原 v${details.previousVersion}）` : ""}！`,
          cfg
        );
        st.pendingOtaVersion = null;
        await saveState(st);
      }
      await pollRelayOnce({ forceHeartbeat: true });
    });
  });

  chrome.runtime.onStartup.addListener(() => {
    serialize(async () => {
      await ensurePollAlarm();
      await pollRelayOnce({ forceHeartbeat: true });
    });
  });

  chrome.alarms.onAlarm.addListener((alarm) => {
    serialize(async () => {
      if (alarm.name === ALARM_POLL) {
        await pollRelayOnce({ forceHeartbeat: false });
        return;
      }
      const cfg = await loadRelayConfig();
      const st = await loadState();
      if (!cfg || st.paused) return;
      if (alarm.name === ALARM_T4_WARM) {
        await executeAcquireStep(cfg, st, { fromWarmAlarm: true });
      } else if (alarm.name === ALARM_RETRY) {
        await executeAcquireStep(cfg, st, { fromWarmAlarm: false });
      }
    });
  });

  chrome.tabs.onRemoved.addListener((tabId) => {
    serialize(async () => {
      const st = await loadState();
      if (st.controlledTabId === tabId) {
        st.controlledTabId = null;
        await saveState(st);
      }
    });
  });

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || !msg.type) return false;
    if (msg.type === "PILOT_POPUP_GET_STATE") {
      serialize(async () => {
        const cfg = await loadRelayConfig();
        const st = await loadState();
        await capturePinnedNotebookFromOpenTabs(st, cfg);
        const pinnedUrl = extractCanonicalDriveNotebookUrl(st.pinnedNotebookUrl);
        return {
          configured: Boolean(cfg),
          version: getRunningExtensionVersion(),
          pendingOtaVersion: st.pendingOtaVersion || null,
          repo: cfg?.repo || null,
          branch: cfg?.branch || "pilot-host-relay",
          relayOk: Boolean(st.relayOk),
          relayError: st.relayError || null,
          paused: Boolean(st.paused),
          state: st.state || "idle",
          attempt: Number(st.attempt || 0),
          maxAttempts: Number(st.maxAttempts || 30),
          targetGpu: st.targetGpu || null,
          pinnedNotebookUrl: pinnedUrl,
          pinnedNotebookShort: formatPinnedNotebookShort(pinnedUrl),
          nextWaitSec: st.nextWaitSec ?? null,
          nextAttemptAt: st.nextAttemptAt || null,
          lastHeartbeatMs: st.lastHeartbeatMs || 0,
          lastMessage: st.lastMessage || "",
          events: (st.events || []).slice(-12),
        };
      }).then(sendResponse);
      return true;
    }

    if (msg.type === "PILOT_POPUP_PING_NOW") {
      serialize(async () => {
        const st = await pollRelayOnce({ forceHeartbeat: true });
        return { ok: Boolean(st.relayOk), error: st.relayError || null, state: st.state };
      }).then(sendResponse);
      return true;
    }

    if (msg.type === "PILOT_POPUP_TOGGLE_PAUSE") {
      serialize(async () => {
        const cfg = await loadRelayConfig();
        const st = await loadState();
        st.paused = !st.paused;
        if (st.paused) {
          await clearTaskAlarms();
          st.nextWaitSec = null;
          st.nextAttemptAt = null;
          pushEvent(st, "cancelled", "已在主机扩展面板点击【紧急暂停】，已停止全部自动尝试。", cfg);
        } else {
          pushEvent(st, "idle", "已解除暂停，恢复监听私人加密信箱（闲时对 Google 零请求）。", cfg);
        }
        await saveState(st);
        if (cfg) {
          try {
            await pushHostStatus(cfg, st, st.paused ? "manual_pause" : "manual_resume");
            await saveState(st);
          } catch {}
        }
        return { ok: true, paused: st.paused };
      }).then(sendResponse);
      return true;
    }

    return false;
  });
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    STORAGE_KEY,
    COLAB_CREATE_URL,
    SAFE_RELOAD_STATES,
    defaultState,
    getRunningExtensionVersion,
    canAutoReloadNow,
    checkDiskManifestForHotReload,
    extractCanonicalDriveNotebookUrl,
    formatPinnedNotebookShort,
    resolveAcquireTargetUrl,
    capturePinnedNotebookFromOpenTabs,
    applyRemotePinnedNotebookConfig,
    ensureControlledColabTab,
    findOpenColabTabForDriveMount,
    executeMountDriveOnOpenTab,
    handleIncomingCommand,
    executeAcquireStep,
    pollRelayOnce,
    buildStatusPayload,
    verifyCommandSignature,
    redactSecrets,
    _resetTestState: () => {
      _cfgCache = null;
      _isExecutingStep = false;
      _opChain = Promise.resolve();
    },
    _setExecutingStepForTest: (v) => {
      _isExecutingStep = Boolean(v);
    },
  };
}
