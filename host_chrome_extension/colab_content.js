"use strict";

/**
 * Colab Pilot V4.7 — Live-Verified Shadow-DOM + MWC Radio + Closure UI + Same-Origin Backend Verification
 * + In-Page Auto Drive Mount & Notebook Save Engine (EN/ZH/JA)
 *
 * Key V4.7 capabilities:
 *  - In-page `ensureDriveMountedInPage()` strictly scoped to `https://colab.research.google.com/*`:
 *    opens left Files pane (`md-icon-button[command="show-files"]`), clicks `.mount-drive-button`
 *    (strictly guarded against clicking when already `selected` / `Unmount Drive`), confirms Colab's
 *    in-page `Connect to Google Drive` dialog (NEVER touches `accounts.google.com`), waits up to 25s
 *    for mount verification, and triggers `File -> Save` (`#file-menu-button` -> `#file-menu [command="save"]`)
 *    so Colab persists `mount_file_id` into the pinned `/drive/<ID>` notebook!
 */

(function initColabPilotContent(globalScope) {
  const HIGH_MEM_GPUS = new Set(["A100", "T4"]);
  const CAPACITY_TEXT_RE =
    /cannot connect to gpu backend|unable to connect to gpu|gpu backend.*unavailable|无法连接到\s*gpu\s*后端|gpu\s*バックエンドに接続できません|connect without (?:a\s+)?gpu|without a gpu|standard cpu runtime|connect to a (?:standard\s+)?cpu|切换到\s*cpu|无\s*gpu\s*连接|无\s*gpu\s*的运行时|gpu\s*なしで接続|usage limits|使用限制/i;
  const CONNECT_WITHOUT_GPU_RE =
    /connect\s+without\s+(?:a\s+)?gpu|without\s+(?:a\s+)?gpu|standard\s+cpu|无\s*gpu|不使用\s*gpu|gpu\s*なし/i;
  const CANCEL_OR_CLOSE_RE = /^(cancel|close|dismiss|no|no thanks|取消|关闭|否|不用|閉じる|キャンセル)$/i;
  const SAVE_BTN_RE = /^(save|保存)$/i;
  const TERMINATE_DIALOG_RE =
    /terminate\s+existing\s+session|terminate\s+session|disconnect\s+and\s+delete|终止现有会话|终止当前会话|既存のセッションを終了/i;
  const CONFIRM_TERMINATE_RE = /^(ok|yes|terminate|save|confirm|确定|终止|保存|はい)$/i;
  const RUNTIME_MENU_RE = /^(runtime|代码执行程序|ランタイム)$/i;
  const CHANGE_RUNTIME_RE = /change\s+runtime\s+type|更改运行时类型|ランタイムのタイプを変更/i;
  const HIGH_RAM_RE = /high[\s-]*ram|高\s*ram|高内存|ハイメモリ/i;
  const HUMAN_GATE_DIALOG_TEXT_RE =
    /verify\s+it['’]?s\s+you|unusual\s+traffic|i['’]?m\s+not\s+a\s+robot|complete\s+the\s+captcha|进行人机验证|人机身份验证|确认是您本人|验证您的身份|terms\s+of\s+service|accept\s+terms|服务条款|sign\s+in\s+to\s+continue|请登录以继续/i;
  const HUMAN_GATE_BODY_TEXT_RE =
    /verify\s+it['’]?s\s+you|unusual\s+traffic\s+from\s+your\s+computer|our\s+systems\s+have\s+detected\s+unusual\s+traffic|进行人机验证|确认是您本人/i;
  const DISCONNECTED_OR_TRANSITIONING_RE =
    /\b(connect|reconnect|connecting|initializing|allocating|disconnected)\b|重新连接|正在连接|正在初始化|正在分配|未连接|再接続|接続中|初期化中|割り当て中/i;
  const DISCONNECTED_BTN_EXACT_RE =
    /^(connect|reconnect|connecting|initializing|allocating|连接|重新连接|正在连接|正在初始化|正在分配|接続|再接続|接続中|初期化中|割り当て中)$/i;
  const CONNECT_OR_RECONNECT_BTN_RE =
    /^(connect|reconnect|connect\s+to.*|reconnect\s+to.*|连接|重新连接|接続|再接続)$/i;
  const NOTEBOOK_NOT_FOUND_RE =
    /notebook\s+not\s+found|file\s+not\s+found|unable\s+to\s+load\s+notebook|failed\s+to\s+load\s+the\s+file|this\s+file\s+does\s+not\s+exist|could\s+not\s+be\s+found|cannot\s+open\s+file|\b404\b.*(?:not\s+found|error)|找不到笔记本|无法加载笔记本|文件不存在|找不到该文件|ノートブックが見つかりません/i;
  const FILES_SIDEBAR_BTN_RE = /^(files|文件|ファイル)$/i;
  const MOUNT_DRIVE_BTN_RE = /mount\s+drive|挂载云端硬盘|挂载\s*google\s*云端硬盘|ドライブをマウント/i;
  const UNMOUNT_DRIVE_BTN_RE = /unmount\s+drive|取消挂载|卸载云端硬盘|ドライブのマウントを解除|マウント解除/i;
  const DRIVE_CONNECT_DIALOG_RE =
    /permit\s+this\s+notebook\s+to\s+access\s+your\s+google\s+drive|allow\s+this\s+notebook\s+to\s+access\s+your\s+google\s+drive|connect\s+to\s+google\s+drive|允许此笔记本访问您的\s*google\s*云端硬盘|连接到\s*google\s*云端硬盘|连接到云端硬盘|google\s*ドライブのファイルへのアクセスを許可|google\s*ドライブに接続/i;
  const DRIVE_CONNECT_CONFIRM_BTN_RE =
    /connect\s+to\s+google\s+drive|连接到\s*google\s*云端硬盘|连接到云端硬盘|google\s*ドライブに接続/i;
  const DRIVE_NO_THANKS_RE = /^(no\s*thanks|cancel|close|dismiss|deny|拒绝|不用了|取消|关闭|いいえ|キャンセル)$/i;
  const FILE_MENU_RE = /^(file|文件|ファイル)$/i;
  const SAVE_MENU_ITEM_RE = /^(save|保存)(\s+(?:ctrl|cmd|\u2318)\+s)?$/i;
  const ASSIGNMENTS_API_URL = "/tun/m/assignments?authuser=0";

  const DEFAULT_DOM_CONFIG = Object.freeze({
    ready_timeout_ms: 30000,
    dialog_open_timeout_ms: 5000,
    menu_open_timeout_ms: 3000,
    connect_timeout_ms: 75000,
    drive_mount_timeout_ms: 25000,
    files_pane_open_timeout_ms: 5000,
    human_delay_min_ms: 1800,
    human_delay_max_ms: 3500,
    runtime_menu_selectors: ["#runtime-menu-button"],
    change_runtime_item_selectors: [
      '#runtime-menu [command="change-runtime-type"]',
      '[role="menuitem"][command="change-runtime-type"]',
    ],
    file_menu_selectors: ["#file-menu-button"],
    save_menu_item_selectors: [
      '#file-menu [command="save"]',
      '[role="menuitem"][command="save"]',
    ],
    files_sidebar_selectors: [
      'colab-left-pane md-icon-button[command="show-files"]',
      'md-icon-button[command="show-files"]',
      '[command="show-files"]',
    ],
    mount_drive_button_selectors: [
      "md-icon-button.mount-drive-button",
      ".mount-drive-button",
    ],
    connect_dropdown_selectors: [
      "#connect-dropdown",
      '[aria-label*="Additional connection options"]',
    ],
    connect_button_selectors: ["colab-connect-button", "#connect"],
    save_button_selectors: ['md-filled-button[value="ok"]'],
    ignore_safety_selectors: [],
    extra_safety_selectors: [],
  });

  function sanitizeSelectorList(val, fallback) {
    if (!Array.isArray(val)) return [...fallback];
    const out = [];
    for (const item of val) {
      if (typeof item === "string") {
        const s = item.trim();
        if (s && s.length <= 240) out.push(s);
      }
    }
    return out.length ? out : [...fallback];
  }

  function clampInt(val, minVal, maxVal, fallback) {
    const n = Number(val);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(minVal, Math.min(maxVal, Math.round(n)));
  }

  function normalizeDomConfig(raw) {
    const src = raw && typeof raw === "object" ? raw : {};
    return {
      ready_timeout_ms: clampInt(src.ready_timeout_ms, 500, 90000, DEFAULT_DOM_CONFIG.ready_timeout_ms),
      dialog_open_timeout_ms: clampInt(src.dialog_open_timeout_ms, 300, 20000, DEFAULT_DOM_CONFIG.dialog_open_timeout_ms),
      menu_open_timeout_ms: clampInt(src.menu_open_timeout_ms, 200, 10000, DEFAULT_DOM_CONFIG.menu_open_timeout_ms),
      connect_timeout_ms: clampInt(src.connect_timeout_ms, 5000, 180000, DEFAULT_DOM_CONFIG.connect_timeout_ms),
      drive_mount_timeout_ms: clampInt(src.drive_mount_timeout_ms, 1000, 60000, DEFAULT_DOM_CONFIG.drive_mount_timeout_ms),
      files_pane_open_timeout_ms: clampInt(src.files_pane_open_timeout_ms, 500, 20000, DEFAULT_DOM_CONFIG.files_pane_open_timeout_ms),
      human_delay_min_ms: clampInt(src.human_delay_min_ms, 0, 10000, DEFAULT_DOM_CONFIG.human_delay_min_ms),
      human_delay_max_ms: clampInt(src.human_delay_max_ms, 0, 15000, DEFAULT_DOM_CONFIG.human_delay_max_ms),
      runtime_menu_selectors: sanitizeSelectorList(src.runtime_menu_selectors, DEFAULT_DOM_CONFIG.runtime_menu_selectors),
      change_runtime_item_selectors: sanitizeSelectorList(
        src.change_runtime_item_selectors,
        DEFAULT_DOM_CONFIG.change_runtime_item_selectors
      ),
      file_menu_selectors: sanitizeSelectorList(src.file_menu_selectors, DEFAULT_DOM_CONFIG.file_menu_selectors),
      save_menu_item_selectors: sanitizeSelectorList(
        src.save_menu_item_selectors,
        DEFAULT_DOM_CONFIG.save_menu_item_selectors
      ),
      files_sidebar_selectors: sanitizeSelectorList(
        src.files_sidebar_selectors,
        DEFAULT_DOM_CONFIG.files_sidebar_selectors
      ),
      mount_drive_button_selectors: sanitizeSelectorList(
        src.mount_drive_button_selectors,
        DEFAULT_DOM_CONFIG.mount_drive_button_selectors
      ),
      connect_dropdown_selectors: sanitizeSelectorList(
        src.connect_dropdown_selectors,
        DEFAULT_DOM_CONFIG.connect_dropdown_selectors
      ),
      connect_button_selectors: sanitizeSelectorList(
        src.connect_button_selectors,
        DEFAULT_DOM_CONFIG.connect_button_selectors
      ),
      save_button_selectors: sanitizeSelectorList(src.save_button_selectors, DEFAULT_DOM_CONFIG.save_button_selectors),
      ignore_safety_selectors: sanitizeSelectorList(src.ignore_safety_selectors, []),
      extra_safety_selectors: sanitizeSelectorList(src.extra_safety_selectors, []),
    };
  }

  function normText(el) {
    if (!el) return "";
    const parts = [];
    if (typeof el.textContent === "string" && el.textContent.trim()) parts.push(el.textContent.trim());
    if (typeof el.getAttribute === "function") {
      for (const attr of ["aria-label", "label", "title", "placeholder", "value"]) {
        const v = el.getAttribute(attr);
        if (v && String(v).trim()) parts.push(String(v).trim());
      }
    }
    return parts.join(" ").replace(/\s+/g, " ").trim();
  }

  function deepText(root) {
    if (!root) return "";
    const parts = [normText(root)];
    const all = deepQueryAll(root);
    for (const el of all) {
      if (typeof el.getAttribute === "function") {
        const lbl = el.getAttribute("label") || el.getAttribute("aria-label") || "";
        if (lbl) parts.push(lbl);
      }
      if (el.shadowRoot && typeof el.shadowRoot.textContent === "string") {
        const st = el.shadowRoot.textContent.trim();
        if (st) parts.push(st);
      }
    }
    return parts.join(" ").replace(/\s+/g, " ").trim();
  }

  function tagOf(el) {
    return String(el?.tagName || "").toLowerCase();
  }

  function isDisabledEl(el) {
    if (!el) return true;
    if (el.disabled === true) return true;
    if (typeof el.hasAttribute === "function" && el.hasAttribute("disabled")) return true;
    if (typeof el.getAttribute === "function") {
      const ad = el.getAttribute("aria-disabled");
      if (ad && String(ad).toLowerCase() === "true") return true;
    }
    return false;
  }

  function getParentAcrossShadow(node) {
    if (!node) return null;
    if (node.nodeType === 11 && node.host) return node.host;
    if (node.parentElement) return node.parentElement;
    if (node.parentNode) {
      if (node.parentNode.nodeType === 1) return node.parentNode;
      if (node.parentNode.nodeType === 11 && node.parentNode.host) return node.parentNode.host;
    }
    if (typeof node.getRootNode === "function") {
      try {
        const root = node.getRootNode();
        if (root && root !== node && root.host) return root.host;
      } catch {}
    }
    return null;
  }

  function isNodeStyleHidden(node, { minOpacity = 0.05 } = {}) {
    if (!node || node.nodeType !== 1) return false;
    if (node.hidden === true) return true;
    if (typeof node.hasAttribute === "function" && node.hasAttribute("hidden")) return true;
    if (typeof node.getAttribute === "function") {
      if (String(node.getAttribute("aria-hidden") || "").toLowerCase() === "true") return true;
    }
    if (node.style) {
      if (node.style.display === "none" || node.style.visibility === "hidden") return true;
      if (node.style.opacity !== undefined && node.style.opacity !== "") {
        const op = parseFloat(String(node.style.opacity));
        if (!Number.isNaN(op) && op <= minOpacity) return true;
      }
    }
    if (typeof globalScope.getComputedStyle === "function") {
      try {
        const cs = globalScope.getComputedStyle(node);
        if (cs) {
          if (cs.display === "none" || cs.visibility === "hidden") return true;
          if (cs.opacity !== undefined && cs.opacity !== "") {
            const op = parseFloat(String(cs.opacity));
            if (!Number.isNaN(op) && op <= minOpacity) return true;
          }
        }
      } catch {}
    }
    return false;
  }

  function areAllAncestorsVisible(el, { minOpacity = 0.05 } = {}) {
    let cur = el;
    const seen = new Set();
    let depth = 0;
    while (cur && depth < 64) {
      if (seen.has(cur)) break;
      seen.add(cur);
      if (cur.nodeType === 1 && isNodeStyleHidden(cur, { minOpacity })) {
        return false;
      }
      cur = getParentAcrossShadow(cur);
      depth += 1;
    }
    return true;
  }

  function isVisible(el, { allowZeroRectDialogHost = true } = {}) {
    if (!el) return false;
    const tag = tagOf(el);
    if ((tag === "md-dialog" || tag === "mwc-dialog") && el.open === false) {
      return false;
    }
    if (!areAllAncestorsVisible(el, { minOpacity: 0.05 })) {
      return false;
    }
    // Check layout box when getBoundingClientRect is available (real browser or rect-enabled mock).
    // Note: Material 3 <md-dialog open> host itself has 0x0 rect while its shadow <dialog open>
    // sits in top-layer with real dimensions (verified on live 2026 Colab).
    const isDialogHost = tag === "md-dialog" || tag === "mwc-dialog";
    if (typeof el.getBoundingClientRect === "function" && !(allowZeroRectDialogHost && isDialogHost)) {
      try {
        const rect = el.getBoundingClientRect();
        if (rect && (rect.width <= 0 || rect.height <= 0)) {
          return false;
        }
      } catch {}
    }
    return true;
  }

  function safeMatches(el, selector) {
    if (!el || !selector || typeof el.matches !== "function") return false;
    try {
      return Boolean(el.matches(selector));
    } catch {
      return false;
    }
  }

  function matchesAnySelector(el, selectors) {
    if (!Array.isArray(selectors) || !selectors.length) return false;
    for (const sel of selectors) {
      if (safeMatches(el, sel)) return true;
    }
    return false;
  }

  /**
   * Deeply traverse `root` and every nested `shadowRoot` iteratively (no recursion limit).
   */
  function deepQueryAll(root, predicate = null) {
    const out = [];
    if (!root) return out;
    const visited = new Set();
    const stack = [root];

    while (stack.length > 0) {
      const node = stack.pop();
      if (!node || visited.has(node)) continue;
      visited.add(node);

      if (node !== root && node.nodeType !== 9) {
        if (!predicate || predicate(node)) {
          out.push(node);
        }
      }

      const nextChildren = [];
      if (node.shadowRoot) nextChildren.push(node.shadowRoot);
      const kids = node.children || node.childNodes || [];
      for (let i = 0; i < kids.length; i++) {
        const child = kids[i];
        if (child && (child.nodeType === 1 || child.nodeType === 11 || child.tagName)) {
          nextChildren.push(child);
        }
      }
      // Push in reverse so output stays in natural DOM pre-order
      for (let i = nextChildren.length - 1; i >= 0; i--) {
        stack.push(nextChildren[i]);
      }
    }
    return out;
  }

  function deepQuerySelectors(root, selectors = []) {
    if (!root || !Array.isArray(selectors) || !selectors.length) return [];
    const results = [];
    const seen = new Set();

    // First try fast native querySelectorAll on root + every shadowRoot so compound selectors
    // like `#runtime-menu [command="change-runtime-type"]` work cleanly inside each tree.
    const roots = [root];
    const allNodes = deepQueryAll(root);
    for (const n of allNodes) {
      if (n.shadowRoot) roots.push(n.shadowRoot);
    }
    for (const sel of selectors) {
      for (const r of roots) {
        if (typeof r.querySelectorAll === "function") {
          try {
            const list = r.querySelectorAll(sel);
            for (let i = 0; i < list.length; i++) {
              const hit = list[i];
              if (hit && !seen.has(hit)) {
                seen.add(hit);
                results.push(hit);
              }
            }
          } catch {}
        }
      }
      // Also support simple element matching in unit-test mocks without querySelectorAll
      for (const n of allNodes) {
        if (!seen.has(n) && safeMatches(n, sel)) {
          seen.add(n);
          results.push(n);
        }
      }
    }
    return results;
  }

  function sleepMs(ms) {
    if (ms <= 0) return Promise.resolve();
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  async function humanPause(opts = {}) {
    const domCfg = opts.domConfig || DEFAULT_DOM_CONFIG;
    const minMs = typeof opts.minDelayMs === "number" ? opts.minDelayMs : domCfg.human_delay_min_ms;
    const maxMs = typeof opts.maxDelayMs === "number" ? opts.maxDelayMs : domCfg.human_delay_max_ms;
    if (maxMs <= 0) return;
    const wait = minMs + Math.floor(Math.random() * Math.max(1, maxMs - minMs));
    await sleepMs(wait);
  }

  /**
   * Full human-like pointer + mouse click sequence required by Google Closure Library
   * (`goog.ui.MenuButton` / `goog.ui.MenuItem`), which completely ignores plain `el.click()`.
   */
  function simulateRealMouseClick(el) {
    if (!el) return false;
    let cx = 0;
    let cy = 0;
    if (typeof el.getBoundingClientRect === "function") {
      try {
        const r = el.getBoundingClientRect();
        if (r) {
          cx = r.left + r.width / 2;
          cy = r.top + r.height / 2;
        }
      } catch {}
    }

    if (typeof el.dispatchEvent === "function") {
      const view = typeof globalScope.window !== "undefined" ? globalScope.window : undefined;
      const baseOpts = {
        bubbles: true,
        cancelable: true,
        composed: true,
        view,
        button: 0,
        buttons: 1,
        clientX: cx,
        clientY: cy,
      };
      const upOpts = { ...baseOpts, buttons: 0 };
      const PointerEv = globalScope.PointerEvent;
      const MouseEv = globalScope.MouseEvent || globalScope.Event;

      try {
        if (typeof PointerEv === "function") {
          el.dispatchEvent(
            new PointerEv("pointerdown", { ...baseOpts, pointerId: 1, pointerType: "mouse", isPrimary: true })
          );
        }
        if (typeof MouseEv === "function") {
          el.dispatchEvent(new MouseEv("mousedown", baseOpts));
          el.dispatchEvent(new MouseEv("mouseup", upOpts));
        }
        if (typeof PointerEv === "function") {
          el.dispatchEvent(
            new PointerEv("pointerup", { ...upOpts, pointerId: 1, pointerType: "mouse", isPrimary: true })
          );
        }
        if (typeof MouseEv === "function") {
          el.dispatchEvent(new MouseEv("click", upOpts));
        }
        return true;
      } catch {
        // Fall through to el.click() if synthetic event construction is restricted in a mock
      }
    }

    if (typeof el.click === "function") {
      el.click();
      return true;
    }
    return false;
  }

  function clickEl(el) {
    if (!el) return false;
    const cls = String(el.className || "");
    const role = typeof el.getAttribute === "function" ? String(el.getAttribute("role") || "") : "";
    const isClosure = cls.includes("goog-menu-button") || cls.includes("goog-menuitem") || role === "menuitem";
    if (isClosure) {
      return simulateRealMouseClick(el);
    }
    if (typeof el.click === "function") {
      el.click();
      return true;
    }
    return simulateRealMouseClick(el);
  }

  function isIframeVisibleChallenge(el, { viewportWidth, viewportHeight } = {}) {
    if (!el || tagOf(el) !== "iframe") return false;
    const src = typeof el.getAttribute === "function" ? String(el.getAttribute("src") || "").toLowerCase() : "";
    if (!src) return false;

    // Crucial: Colab ALWAYS embeds an invisible `recaptcha/api2/anchor` or `recaptcha/enterprise/anchor`
    // background badge. ONLY `bframe` (the interactive graphic challenge popup) is a real gate!
    const isRecaptchaBframe = src.includes("recaptcha") && src.includes("bframe");
    const isOtherChallenge =
      !src.includes("recaptcha") &&
      (src.includes("captcha") || src.includes("/challenge/"));
    if (!isRecaptchaBframe && !isOtherChallenge) {
      return false;
    }

    // Must have every ancestor visible (display !== none, visibility !== hidden, opacity > 0.1)
    if (!areAllAncestorsVisible(el, { minOpacity: 0.1 })) {
      return false;
    }

    // Must occupy a real interactive challenge bounding box inside the viewport
    const vpW = Number(viewportWidth || globalScope.innerWidth || 1280);
    const vpH = Number(viewportHeight || globalScope.innerHeight || 800);
    if (typeof el.getBoundingClientRect !== "function") {
      return false;
    }
    try {
      const rect = el.getBoundingClientRect();
      if (!rect) return false;
      const inViewport =
        rect.width >= 220 &&
        rect.height >= 220 &&
        rect.bottom > 20 &&
        rect.right > 20 &&
        rect.top < vpH &&
        rect.left < vpW;
      return Boolean(inViewport);
    } catch {
      return false;
    }
  }

  /**
   * Account-protection circuit breaker (V4.1):
   *  - NEVER false-positives on Colab's built-in invisible `.grecaptcha-badge` / `anchor` / hidden `bframe`.
   *  - Triggers `needs_human_attention` ONLY on:
   *      (a) `accounts.google.com` login redirect or `google.com/sorry` traffic gate;
   *      (b) a truly visible `recaptcha ... bframe` graphic challenge inside the viewport (>=220x220);
   *      (c) a visible human-verification / terms-of-service dialog;
   *      (d) optional remote `dom_config.extra_safety_selectors` matching a visible element.
   */
  function detectHumanAttentionRequired(doc = globalScope.document, loc = globalScope.location, domConfigRaw = null) {
    const domCfg = normalizeDomConfig(domConfigRaw);
    const href = String(loc?.href || "").toLowerCase();
    const host = String(loc?.hostname || "").toLowerCase();

    if (host === "accounts.google.com" || host.endsWith(".accounts.google.com") || href.includes("accounts.google.com")) {
      return {
        needed: true,
        reasonCode: "login_redirect",
        detail: "页面已跳转至 accounts.google.com 登录页，已立即停机护号，请人工登录。",
      };
    }

    if (href.includes("google.com/sorry")) {
      return {
        needed: true,
        reasonCode: "google_sorry",
        detail: "检测到 Google 异常流量拦截页（google.com/sorry），已立即停机护号，请人工查看。",
      };
    }

    const vpW = Number(globalScope.innerWidth || 1280);
    const vpH = Number(globalScope.innerHeight || 800);
    const all = deepQueryAll(doc);

    for (const el of all) {
      if (domCfg.ignore_safety_selectors.length && matchesAnySelector(el, domCfg.ignore_safety_selectors)) {
        continue;
      }

      if (isIframeVisibleChallenge(el, { viewportWidth: vpW, viewportHeight: vpH })) {
        return {
          needed: true,
          reasonCode: "visible_recaptcha_bframe",
          detail: "检测到可见的 reCAPTCHA 图形人机验证弹窗（bframe），已立即停机护号（绝不自动绕过验证）！",
        };
      }

      const tag = tagOf(el);
      const role = typeof el.getAttribute === "function" ? el.getAttribute("role") : null;
      if (
        (tag === "md-dialog" || tag === "mwc-dialog" || tag === "paper-dialog" || role === "dialog") &&
        isVisible(el)
      ) {
        const txt = deepText(el);
        if (HUMAN_GATE_DIALOG_TEXT_RE.test(txt)) {
          return {
            needed: true,
            reasonCode: "visible_gate_dialog",
            detail: `检测到安全验证或服务条款拦截弹窗（${txt.slice(0, 80)}），已立即停机护号！`,
          };
        }
      }
    }

    if (domCfg.extra_safety_selectors.length) {
      const extraHits = deepQuerySelectors(doc, domCfg.extra_safety_selectors).filter((el) => isVisible(el));
      if (extraHits.length > 0) {
        return {
          needed: true,
          reasonCode: "custom_safety_selector",
          detail: "检测到远程安全规则匹配的可视拦截组件，已立即停机护号！",
        };
      }
    }

    // Body-text fallback ONLY when NOT inside a normal loaded Colab notebook shell
    // (avoids false positives if a notebook's markdown/output mentions "unusual traffic").
    const hasColabShell = all.some((el) => {
      const id = String(el.id || "").toLowerCase();
      const tag = tagOf(el);
      return id === "runtime-menu-button" || tag === "colab-connect-button";
    });
    if (!hasColabShell) {
      const bodyText = String(doc?.body?.textContent || "");
      if (HUMAN_GATE_BODY_TEXT_RE.test(bodyText)) {
        return {
          needed: true,
          reasonCode: "body_security_gate",
          detail: "检测到 Google 账号安全核验页面提示，已立即停机护号，请人工查看。",
        };
      }
    }

    return { needed: false, reasonCode: null, detail: null };
  }

  function findVisibleDialogs(doc = globalScope.document) {
    return deepQueryAll(doc, (el) => {
      const tag = tagOf(el);
      const role = typeof el.getAttribute === "function" ? el.getAttribute("role") : null;
      const cls = String(el.className || "");
      const isDlg =
        tag === "md-dialog" ||
        tag === "mwc-dialog" ||
        tag === "paper-dialog" ||
        role === "dialog" ||
        cls.includes("colab-dialog");
      if (!isDlg) return false;
      if (!isVisible(el, { allowZeroRectDialogHost: true })) return false;
      if ((tag === "md-dialog" || tag === "mwc-dialog") && el.open === false) {
        return false;
      }
      return true;
    });
  }

  function findButtonsIn(root) {
    return deepQueryAll(root, (el) => {
      const tag = tagOf(el);
      const role = typeof el.getAttribute === "function" ? el.getAttribute("role") : null;
      return (
        tag === "button" ||
        tag === "md-filled-button" ||
        tag === "md-text-button" ||
        tag === "md-outlined-button" ||
        tag === "mwc-button" ||
        tag === "paper-button" ||
        role === "button"
      );
    }).filter((el) => isVisible(el));
  }

  /**
   * Detect GPU capacity / downgrade error dialog and dismiss ONLY via Cancel/Close/Escape.
   * STRICT SAFETY RULE: NEVER clicks "Connect without GPU", "OK", "Yes", or primary confirm buttons!
   */
  function detectCapacityDialog(doc = globalScope.document) {
    const dialogs = findVisibleDialogs(doc);
    for (const dlg of dialogs) {
      const text = deepText(dlg);
      if (!CAPACITY_TEXT_RE.test(text)) continue;

      const buttons = findButtonsIn(dlg);
      let clickedBtn = null;

      // Priority 1: explicit Cancel / Close / Dismiss / No / 取消 / 关闭 ONLY
      for (const b of buttons) {
        const label = normText(b);
        if (CONNECT_WITHOUT_GPU_RE.test(label)) continue;
        if (CANCEL_OR_CLOSE_RE.test(label) || /cancel|close|dismiss|取消|关闭|閉じる|キャンセル/i.test(label)) {
          clickEl(b);
          clickedBtn = label;
          break;
        }
      }

      // Priority 2: safe non-confirm dismissal via Escape key or dialog.close('cancel')
      // NEVER click OK / Yes / primary action button (which often means "Connect without GPU"!).
      if (!clickedBtn) {
        try {
          const KEv = globalScope.KeyboardEvent || globalScope.Event;
          if (typeof KEv === "function" && typeof dlg.dispatchEvent === "function") {
            dlg.dispatchEvent(new KEv("keydown", { key: "Escape", code: "Escape", bubbles: true, composed: true }));
          }
        } catch {}
        try {
          if (typeof dlg.close === "function") {
            dlg.close("cancel");
            clickedBtn = "dialog.close(cancel)";
          } else if ("open" in dlg) {
            dlg.open = false;
            clickedBtn = "Escape/close";
          }
        } catch {}
      }

      return {
        capacityMissed: true,
        dismissed: Boolean(clickedBtn),
        clickedButton: clickedBtn,
        text: text.slice(0, 160),
      };
    }
    return { capacityMissed: false, dismissed: false, clickedButton: null, text: "" };
  }

  function confirmTerminateSessionDialogIfPresent(doc = globalScope.document) {
    const dialogs = findVisibleDialogs(doc);
    for (const dlg of dialogs) {
      const text = deepText(dlg);
      if (!TERMINATE_DIALOG_RE.test(text)) continue;
      if (CAPACITY_TEXT_RE.test(text) || HUMAN_GATE_DIALOG_TEXT_RE.test(text)) continue;
      const buttons = findButtonsIn(dlg);
      for (const b of buttons) {
        const label = normText(b);
        if (CONNECT_WITHOUT_GPU_RE.test(label)) continue;
        if (CONFIRM_TERMINATE_RE.test(label)) {
          clickEl(b);
          return true;
        }
      }
    }
    return false;
  }

  function visibleDirectText(el) {
    if (!el || !isVisible(el)) return "";
    const parts = [];
    if (el.childNodes && el.childNodes.length) {
      for (let i = 0; i < el.childNodes.length; i++) {
        const ch = el.childNodes[i];
        if (ch && ch.nodeType === 3 && typeof ch.nodeValue === "string" && ch.nodeValue.trim()) {
          parts.push(ch.nodeValue.trim());
        }
      }
    } else if (typeof el._text === "string" && el._text.trim()) {
      parts.push(el._text.trim());
    } else if (
      (!el.children || el.children.length === 0) &&
      !el.shadowRoot &&
      typeof el.textContent === "string" &&
      el.textContent.trim()
    ) {
      parts.push(el.textContent.trim());
    }
    if (typeof el.getAttribute === "function") {
      for (const attr of ["aria-label", "label", "title"]) {
        const v = el.getAttribute(attr);
        if (v && String(v).trim()) parts.push(String(v).trim());
      }
    }
    return parts.join(" ").replace(/\s+/g, " ").trim();
  }

  function visibleDeepText(root) {
    if (!root || !isVisible(root)) return "";
    const parts = [];
    const own = visibleDirectText(root);
    if (own) parts.push(own);
    const all = deepQueryAll(root);
    for (const el of all) {
      if (!isVisible(el)) continue;
      const t = visibleDirectText(el);
      if (t) parts.push(t);
    }
    return parts.join(" ").replace(/\s+/g, " ").trim();
  }

  function hasDisconnectedOrTransitioningUi(doc = globalScope.document) {
    const connectWidgets = deepQueryAll(doc, (el) => {
      const tag = tagOf(el);
      const id = String(el.id || "").toLowerCase();
      return (
        tag === "colab-connect-button" ||
        id === "connect" ||
        tag === "colab-usage-display" ||
        tag === "colab-usage-bar"
      );
    }).filter((el) => isVisible(el));

    for (const w of connectWidgets) {
      const txt = visibleDeepText(w);
      if (DISCONNECTED_OR_TRANSITIONING_RE.test(txt)) {
        return true;
      }
      const innerBtns = findButtonsIn(w);
      for (const b of innerBtns) {
        const bId = String(b.id || "").toLowerCase();
        if (bId === "connect-dropdown" || bId.includes("connect-dropdown")) continue;
        const lbl = visibleDeepText(b) || normText(b);
        if (DISCONNECTED_BTN_EXACT_RE.test(lbl) || DISCONNECTED_OR_TRANSITIONING_RE.test(lbl)) {
          return true;
        }
      }
    }

    // Also guard against standalone visible Connect/Reconnect/Connecting/Allocating toolbar buttons
    const standaloneBtns = deepQueryAll(doc, (el) => {
      const tag = tagOf(el);
      const id = String(el.id || "").toLowerCase();
      if (id === "connect-dropdown" || id.includes("connect-dropdown")) return false;
      return (
        id === "connect" ||
        tag === "button" ||
        tag === "md-text-button" ||
        tag === "md-filled-button" ||
        tag === "colab-toolbar-button"
      );
    }).filter((el) => isVisible(el));

    for (const b of standaloneBtns) {
      const lbl = visibleDeepText(b) || normText(b);
      if (DISCONNECTED_BTN_EXACT_RE.test(lbl)) {
        return true;
      }
    }
    return false;
  }

  function isAlreadyConnected(doc = globalScope.document) {
    // Hard UI guard: whenever Connect / Reconnect / Connecting / Initializing / Allocating
    // is visible (e.g., stale reclaimed tab with residual usage-bar DOM), NEVER treat as connected!
    if (hasDisconnectedOrTransitioningUi(doc)) {
      return false;
    }

    const connectWidgets = deepQueryAll(doc, (el) => {
      const tag = tagOf(el);
      const id = String(el.id || "").toLowerCase();
      return (
        tag === "colab-connect-button" ||
        id === "connect" ||
        tag === "colab-usage-display" ||
        tag === "colab-usage-bar"
      );
    }).filter((el) => isVisible(el));

    for (const w of connectWidgets) {
      const txt = visibleDeepText(w);
      if (/\bram\b/i.test(txt) && /\bdisk\b/i.test(txt)) return true;
      if (/内存/.test(txt) && /磁盘/.test(txt)) return true;
      if (
        /connected|已连接|接続済み/i.test(txt) &&
        !DISCONNECTED_OR_TRANSITIONING_RE.test(txt) &&
        !/connect to a new runtime/i.test(txt)
      ) {
        return true;
      }
    }
    const meters = deepQueryAll(doc, (el) => {
      if (!isVisible(el)) return false;
      const txt = visibleDirectText(el);
      return /\bsystem ram\b/i.test(txt) || /\bgpu ram\b/i.test(txt) || /\bconnected to\b/i.test(txt);
    });
    return meters.length > 0;
  }

  function parseAssignmentsResponseText(rawText) {
    const cleaned = String(rawText ?? "").replace(/^\s*\)\]\}'\s*/, "").trim();
    if (!cleaned) return [];
    const parsed = JSON.parse(cleaned);
    if (Array.isArray(parsed)) return parsed;
    if (parsed && Array.isArray(parsed.assignments)) return parsed.assignments;
    return [];
  }

  async function verifyBackendAssignments(opts = {}) {
    const fetchFn = typeof opts.fetchFn === "function" ? opts.fetchFn : globalScope.fetch;
    if (typeof fetchFn !== "function") {
      return {
        ok: false,
        available: false,
        assignments: [],
        count: 0,
        error: "fetch_unavailable",
      };
    }
    const url = typeof opts.assignmentsUrl === "string" && opts.assignmentsUrl ? opts.assignmentsUrl : ASSIGNMENTS_API_URL;
    try {
      const resp = await fetchFn(url, {
        method: "GET",
        credentials: "include",
        cache: "no-store",
      });
      if (!resp || !resp.ok) {
        return {
          ok: false,
          available: true,
          assignments: [],
          count: 0,
          status: resp?.status ?? null,
          error: `http_${resp?.status ?? "error"}`,
        };
      }
      const rawText = typeof resp.text === "function" ? await resp.text() : JSON.stringify(await resp.json());
      const assignments = parseAssignmentsResponseText(rawText);
      return {
        ok: true,
        available: true,
        assignments,
        count: assignments.length,
        error: null,
      };
    } catch (err) {
      return {
        ok: false,
        available: true,
        assignments: [],
        count: 0,
        error: String(err?.message || err),
      };
    }
  }

  /**
   * Authoritative V4.5 connection verification:
   *  1. Page UI MUST NOT show Connect / Reconnect / Connecting / Initializing / Allocating.
   *  2. Page UI MUST look connected (RAM/Disk or connected indicator).
   *  3. Same-origin `GET /tun/m/assignments?authuser=0` MUST return a non-empty `assignments` array!
   */
  async function verifyConnectedWithBackend(doc = globalScope.document, opts = {}) {
    if (hasDisconnectedOrTransitioningUi(doc)) {
      return { connected: false, reason: "ui_disconnected_or_transitioning", assignments: [] };
    }
    if (!isAlreadyConnected(doc)) {
      return { connected: false, reason: "ui_not_connected", assignments: [] };
    }
    const backend = await verifyBackendAssignments(opts);
    if (!backend.ok) {
      return {
        connected: false,
        reason: "backend_check_failed",
        assignments: [],
        error: backend.error || null,
      };
    }
    if (backend.count <= 0) {
      return {
        connected: false,
        reason: "no_backend_assignments",
        assignments: [],
      };
    }
    // Final UI double-check in case page flipped to Reconnect while fetch was in flight
    if (hasDisconnectedOrTransitioningUi(doc)) {
      return { connected: false, reason: "ui_disconnected_or_transitioning", assignments: backend.assignments };
    }
    return {
      connected: true,
      reason: "verified_backend_assignment",
      assignments: backend.assignments,
    };
  }

  function isColabNotebookToolbarReady(doc, domCfg) {
    const bySel = deepQuerySelectors(doc, [
      ...domCfg.runtime_menu_selectors,
      ...domCfg.connect_button_selectors,
    ]).filter((el) => isVisible(el));
    if (bySel.length > 0) return true;

    const fallback = deepQueryAll(doc, (el) => {
      const id = String(el.id || "").toLowerCase();
      const tag = tagOf(el);
      return id === "runtime-menu-button" || tag === "colab-connect-button" || id === "connect-dropdown";
    }).filter((el) => isVisible(el));
    return fallback.length > 0;
  }

  function detectNotebookNotFound(doc = globalScope.document, loc = globalScope.location) {
    const title = String(doc?.title || "");
    if (/\b404\b|notebook\s+not\s+found|找不到笔记本/i.test(title)) {
      return {
        notFound: true,
        detail: `页面标题显示固定启动本不存在（${title.slice(0, 80)}），将自动清空固定绑定并回退 #create=true。`,
      };
    }
    const dialogs = findVisibleDialogs(doc);
    for (const dlg of dialogs) {
      const txt = deepText(dlg);
      if (NOTEBOOK_NOT_FOUND_RE.test(txt)) {
        return {
          notFound: true,
          detail: `弹窗提示固定启动本不存在或已被删除（${txt.slice(0, 100)}），将自动清空固定绑定并回退 #create=true。`,
        };
      }
    }
    const hasToolbar = isColabNotebookToolbarReady(doc, DEFAULT_DOM_CONFIG);
    if (!hasToolbar) {
      const bodyText = String(doc?.body?.textContent || "");
      if (NOTEBOOK_NOT_FOUND_RE.test(bodyText)) {
        return {
          notFound: true,
          detail: "页面提示固定启动本不存在（404 / Notebook not found），将自动清空固定绑定并回退 #create=true。",
        };
      }
    }
    return { notFound: false, detail: null };
  }

  async function waitForColabReady(doc = globalScope.document, loc = globalScope.location, opts = {}) {
    const domCfg = opts.domConfig || normalizeDomConfig(opts.dom_config);
    const timeoutMs =
      typeof opts.readyTimeoutMs === "number" ? opts.readyTimeoutMs : domCfg.ready_timeout_ms;
    const pollMs = typeof opts.readyPollMs === "number" ? opts.readyPollMs : Math.min(500, Math.max(10, opts.pollMs || 500));

    const deadline = Date.now() + timeoutMs;
    while (true) {
      const gate = detectHumanAttentionRequired(doc, loc, domCfg);
      if (gate.needed) {
        return { ready: false, needsHuman: true, notebookNotFound: false, detail: gate.detail };
      }
      const nf = detectNotebookNotFound(doc, loc);
      if (nf.notFound) {
        return { ready: false, needsHuman: false, notebookNotFound: true, detail: nf.detail };
      }
      if (isColabNotebookToolbarReady(doc, domCfg) || findRuntimeSettingsDialog(doc)) {
        return { ready: true, needsHuman: false, notebookNotFound: false, detail: null };
      }
      if (Date.now() >= deadline) {
        return {
          ready: false,
          needsHuman: false,
          notebookNotFound: false,
          detail: `等待 Colab 工具栏就绪超时（${Math.round(timeoutMs / 1000)}s），页面可能尚未完成创建新笔记本。`,
        };
      }
      await sleepMs(pollMs);
    }
  }

  async function waitForCondition(fn, { timeoutMs = 4000, pollMs = 150 } = {}) {
    const deadline = Date.now() + timeoutMs;
    while (true) {
      const res = fn();
      if (res) return res;
      if (Date.now() >= deadline) return null;
      await sleepMs(pollMs);
    }
  }

  function findVisibleChangeRuntimeMenuItem(doc, domCfg) {
    // Priority 1: remote/default CSS selectors matching truly visible items
    const bySel = deepQuerySelectors(doc, domCfg.change_runtime_item_selectors).find((el) => isVisible(el));
    if (bySel) return bySel;

    // Priority 2: command="change-runtime-type" attribute on truly visible item
    const byCmd = deepQueryAll(doc, (el) => {
      if (typeof el.getAttribute !== "function") return false;
      const cmd = el.getAttribute("command") || el.getAttribute("data-command") || "";
      return cmd === "change-runtime-type";
    }).find((el) => isVisible(el));
    if (byCmd) return byCmd;

    // Priority 3: Trilingual menu item text
    return deepQueryAll(doc, (el) => {
      const tag = tagOf(el);
      const role = typeof el.getAttribute === "function" ? el.getAttribute("role") : "";
      const cls = String(el.className || "");
      if (
        tag === "md-menu-item" ||
        tag === "mwc-list-item" ||
        tag === "paper-item" ||
        role === "menuitem" ||
        cls.includes("goog-menuitem") ||
        tag === "button"
      ) {
        return CHANGE_RUNTIME_RE.test(normText(el));
      }
      return false;
    }).find((el) => isVisible(el));
  }

  function findRuntimeSettingsDialog(doc = globalScope.document) {
    const dialogs = findVisibleDialogs(doc);
    for (const dlg of dialogs) {
      const cls = String(dlg.className || "").toLowerCase();
      if (cls.includes("change-runtime-type")) {
        return dlg;
      }
      const hasSelectorWidget =
        deepQueryAll(dlg, (el) => tagOf(el) === "colab-runtime-attributes-selector").length > 0;
      if (hasSelectorWidget) {
        return dlg;
      }
      const txt = deepText(dlg);
      if (
        /hardware accelerator|change runtime type|硬件加速器|更改运行时类型|ハードウェア アクセラレータ|A100|T4|L4|H100/i.test(
          txt
        ) &&
        !CAPACITY_TEXT_RE.test(txt)
      ) {
        return dlg;
      }
    }
    return null;
  }

  async function openChangeRuntimeDialog(doc = globalScope.document, opts = {}) {
    const domCfg = opts.domConfig || normalizeDomConfig(opts.dom_config);
    const pollMs = typeof opts.pollMs === "number" ? Math.min(200, Math.max(5, opts.pollMs)) : 150;
    const menuTimeoutMs =
      typeof opts.menuOpenTimeoutMs === "number" ? opts.menuOpenTimeoutMs : domCfg.menu_open_timeout_ms;
    const dlgTimeoutMs =
      typeof opts.dialogOpenTimeoutMs === "number" ? opts.dialogOpenTimeoutMs : domCfg.dialog_open_timeout_ms;

    // Check if Change runtime type dialog is already open
    const existing = findRuntimeSettingsDialog(doc);
    if (existing) return existing;

    // Path 1 (Live-verified primary): Closure `#runtime-menu-button` -> `#runtime-menu [command="change-runtime-type"]`
    const runtimeBtn =
      deepQuerySelectors(doc, domCfg.runtime_menu_selectors).find((el) => isVisible(el)) ||
      deepQueryAll(doc, (el) => {
        const id = String(el.id || "").toLowerCase();
        if (id === "runtime-menu-button") return true;
        const tag = tagOf(el);
        const role = typeof el.getAttribute === "function" ? el.getAttribute("role") : "";
        if (tag === "div" || tag === "button" || tag === "colab-toolbar-button" || tag === "md-text-button" || role === "button") {
          return RUNTIME_MENU_RE.test(normText(el)) && (el.children || []).length <= 3;
        }
        return false;
      }).find((el) => isVisible(el));

    if (runtimeBtn) {
      simulateRealMouseClick(runtimeBtn);
      const item = await waitForCondition(() => findVisibleChangeRuntimeMenuItem(doc, domCfg), {
        timeoutMs: menuTimeoutMs,
        pollMs,
      });
      if (item) {
        await humanPause({
          ...opts,
          minDelayMs: typeof opts.minDelayMs === "number" ? opts.minDelayMs : 450,
          maxDelayMs: typeof opts.maxDelayMs === "number" ? opts.maxDelayMs : 950,
        });
        simulateRealMouseClick(item);
        const dlg = await waitForCondition(() => findRuntimeSettingsDialog(doc), {
          timeoutMs: dlgTimeoutMs,
          pollMs,
        });
        if (dlg) {
          await humanPause(opts);
          return dlg;
        }
      }
    }

    // Path 2 (Live-verified fallback): `colab-connect-button` -> `#connect-dropdown` -> visible `Change runtime type`
    const dropdownBtn =
      deepQuerySelectors(doc, domCfg.connect_dropdown_selectors).find((el) => isVisible(el)) ||
      deepQueryAll(doc, (el) => {
        const id = String(el.id || "").toLowerCase();
        if (id === "connect-dropdown" || id.includes("connect-dropdown")) return true;
        const lbl = normText(el);
        return /additional connection options|其他连接选项|追加の接続オプション/i.test(lbl);
      }).find((el) => isVisible(el));

    if (dropdownBtn) {
      clickEl(dropdownBtn);
      const item = await waitForCondition(() => findVisibleChangeRuntimeMenuItem(doc, domCfg), {
        timeoutMs: menuTimeoutMs,
        pollMs,
      });
      if (item) {
        await humanPause({
          ...opts,
          minDelayMs: typeof opts.minDelayMs === "number" ? opts.minDelayMs : 450,
          maxDelayMs: typeof opts.maxDelayMs === "number" ? opts.maxDelayMs : 950,
        });
        simulateRealMouseClick(item);
        const dlg = await waitForCondition(() => findRuntimeSettingsDialog(doc), {
          timeoutMs: dlgTimeoutMs,
          pollMs,
        });
        if (dlg) {
          await humanPause(opts);
          return dlg;
        }
      }
    }

    return findRuntimeSettingsDialog(doc);
  }

  function labelContextForControl(ctrl) {
    const pieces = [normText(ctrl)];
    const parent = getParentAcrossShadow(ctrl);
    if (parent) pieces.push(normText(parent));
    const grand = parent ? getParentAcrossShadow(parent) : null;
    if (grand) {
      const gpTag = tagOf(grand);
      if (gpTag === "label" || gpTag === "mwc-formfield" || gpTag === "div" || gpTag === "tr" || gpTag === "li") {
        pieces.push(normText(grand));
      }
    }
    return pieces.join(" ").replace(/\s+/g, " ").trim();
  }

  function dismissDialogWithCancel(dlg) {
    const buttons = findButtonsIn(dlg);
    for (const b of buttons) {
      const lbl = normText(b);
      if (CONNECT_WITHOUT_GPU_RE.test(lbl)) continue;
      if (CANCEL_OR_CLOSE_RE.test(lbl) || /cancel|close|取消|关闭/i.test(lbl)) {
        clickEl(b);
        return true;
      }
    }
    try {
      if (typeof dlg?.close === "function") {
        dlg.close("cancel");
        return true;
      }
      if (dlg && "open" in dlg) {
        dlg.open = false;
        return true;
      }
    } catch {}
    return false;
  }

  function isCustomRadioHostTag(el) {
    const tag = tagOf(el);
    const role = typeof el?.getAttribute === "function" ? el.getAttribute("role") : "";
    return tag === "mwc-radio" || tag === "md-radio" || tag === "paper-radio-button" || role === "radio";
  }

  function findInnerRadioInput(host) {
    if (!host) return null;
    if (tagOf(host) === "input") return host;
    const sr = host.shadowRoot;
    if (!sr) return null;
    if (typeof sr.querySelector === "function") {
      try {
        const direct = sr.querySelector('input[type="radio"]');
        if (direct) return direct;
      } catch {}
    }
    return (
      deepQueryAll(sr, (n) => {
        if (tagOf(n) !== "input") return false;
        const tp = typeof n.getAttribute === "function" ? String(n.getAttribute("type") || n.type || "") : String(n.type || "");
        return tp.toLowerCase() === "radio";
      })[0] || null
    );
  }

  function findFormfieldAndLabel(host) {
    let cur = getParentAcrossShadow(host);
    let depth = 0;
    while (cur && depth < 4) {
      const t = tagOf(cur);
      if (t === "mwc-formfield" || t === "label") {
        let labelEl = cur;
        if (cur.shadowRoot) {
          if (typeof cur.shadowRoot.querySelector === "function") {
            try {
              const innerLbl = cur.shadowRoot.querySelector("label");
              if (innerLbl) labelEl = innerLbl;
            } catch {}
          } else {
            const innerLbl = deepQueryAll(cur.shadowRoot, (n) => tagOf(n) === "label")[0];
            if (innerLbl) labelEl = innerLbl;
          }
        }
        return { formfield: cur, labelEl };
      }
      cur = getParentAcrossShadow(cur);
      depth += 1;
    }
    return { formfield: null, labelEl: null };
  }

  function isRadioItemChecked(item) {
    if (!item || !item.host) return false;
    const host = item.host;
    const inner = item.innerInput;
    if (inner && inner !== host) {
      if ("checked" in host) {
        return Boolean(host.checked === true && inner.checked === true);
      }
      return Boolean(inner.checked === true);
    }
    if ("checked" in host && host.checked === true) return true;
    if ("selected" in host && host.selected === true) return true;
    if (typeof host.getAttribute === "function") {
      if (String(host.getAttribute("aria-checked") || "").toLowerCase() === "true") return true;
    }
    return false;
  }

  function isRadioItemDisabled(item) {
    if (!item || !item.host) return true;
    if (isDisabledEl(item.host)) return true;
    if (item.innerInput && item.innerInput !== item.host && isDisabledEl(item.innerInput)) return true;
    return false;
  }

  function collectAcceleratorRadios(dlg) {
    const raw = deepQueryAll(dlg, (el) => {
      const tag = tagOf(el);
      const type = typeof el.getAttribute === "function" ? String(el.getAttribute("type") || el.type || "").toLowerCase() : "";
      return isCustomRadioHostTag(el) || (tag === "input" && type === "radio");
    });

    const items = [];
    const seenHosts = new Set();
    for (const el of raw) {
      // Skip shadow <input type="radio"> that already belongs to an <mwc-radio>/<md-radio> host
      if (tagOf(el) === "input") {
        let cur = getParentAcrossShadow(el);
        let ownedByCustom = false;
        for (let d = 0; cur && d < 5; d++) {
          if (isCustomRadioHostTag(cur)) {
            ownedByCustom = true;
            break;
          }
          cur = getParentAcrossShadow(cur);
        }
        if (ownedByCustom) continue;
      }
      if (seenHosts.has(el)) continue;
      seenHosts.add(el);

      const innerInput = findInnerRadioInput(el);
      const { formfield, labelEl } = findFormfieldAndLabel(el);
      const val =
        (typeof el.getAttribute === "function" ? el.getAttribute("value") : null) ??
        el.value ??
        (innerInput && typeof innerInput.getAttribute === "function" ? innerInput.getAttribute("value") : null) ??
        innerInput?.value ??
        "";
      const label =
        (formfield && typeof formfield.getAttribute === "function" ? formfield.getAttribute("label") : null) ||
        (innerInput && typeof innerInput.getAttribute === "function" ? innerInput.getAttribute("aria-label") : null) ||
        (typeof el.getAttribute === "function" ? el.getAttribute("aria-label") || el.getAttribute("label") : null) ||
        (labelEl ? normText(labelEl) : "") ||
        normText(el) ||
        String(val || "CPU");
      const cleanLabel = String(label).replace(/\s+/g, " ").trim();
      const valUp = String(val || "").trim().toUpperCase();
      const isCpu =
        (valUp === "" || valUp === "NONE" || valUp === "CPU") &&
        !/\b(gpu|tpu|t4|l4|a100|h100|g4|v2|v5)\b/i.test(cleanLabel) &&
        (/\bcpu\b|\bnone\b|无|なし/i.test(cleanLabel) || valUp === "" || valUp === "NONE");

      items.push({
        host: el,
        innerInput,
        formfield,
        labelEl,
        value: String(val || ""),
        label: cleanLabel || (isCpu ? "CPU" : "UNKNOWN"),
        isCpu,
      });
    }
    return items;
  }

  function formatHardwareSnapshot(radioItems, { targetGpu = null, highMemApplied = null } = {}) {
    if (!Array.isArray(radioItems) || !radioItems.length) return "无硬件单选框";
    const targetRe = targetGpu ? new RegExp(`(^|,|\\b)${targetGpu}(\\b|$)`, "i") : null;
    return radioItems
      .map((item) => {
        const checked = isRadioItemChecked(item);
        const disabled = isRadioItemDisabled(item);
        const flags = [];
        if (disabled) flags.push("disabled");
        flags.push(`checked=${checked}`);
        if (
          checked &&
          highMemApplied !== null &&
          targetRe &&
          (targetRe.test(item.value) || targetRe.test(item.label))
        ) {
          flags.push(`High-RAM=${Boolean(highMemApplied)}`);
        }
        return `${item.label}(${flags.join(", ")})`;
      })
      .join(", ");
  }

  function matchesTargetGpu(ctrl, targetGpu, itemMeta = null) {
    const gpuRegex = new RegExp(`(^|,|\\b)${targetGpu}(\\b|$)`, "i");
    const val =
      itemMeta?.value ??
      (typeof ctrl.getAttribute === "function" ? String(ctrl.getAttribute("value") || ctrl.value || "") : String(ctrl.value || ""));
    if (val && gpuRegex.test(val)) return true;
    if (itemMeta?.label && gpuRegex.test(itemMeta.label)) return true;
    const ctx = labelContextForControl(ctrl);
    return gpuRegex.test(ctx);
  }

  async function activateRadioAndVerify(targetItem, cpuItem, opts = {}) {
    const tickMs =
      typeof opts.radioVerifyDelayMs === "number"
        ? opts.radioVerifyDelayMs
        : opts.maxDelayMs === 0
          ? 0
          : 80;
    const isVerified = () =>
      isRadioItemChecked(targetItem) && (!cpuItem || !isRadioItemChecked(cpuItem));

    if (isVerified()) {
      return { selected: true, method: "already_checked" };
    }

    const host = targetItem.host;
    const inner = targetItem.innerInput;

    // Step 1: Click real native <input type="radio"> inside Shadow DOM (required for MWC/MD radios)
    if (inner && inner !== host) {
      if (typeof inner.click === "function") {
        inner.click();
        await sleepMs(tickMs);
        if (isVerified()) return { selected: true, method: "shadow_input_click" };
      }
      // Step 2: Full pointer+mouse sequence on inner native <input type="radio">
      simulateRealMouseClick(inner);
      await sleepMs(tickMs);
      if (isVerified()) return { selected: true, method: "shadow_input_mouse" };
    }

    // Step 3: Click associated <label> / <mwc-formfield>
    if (targetItem.labelEl) {
      clickEl(targetItem.labelEl);
      await sleepMs(tickMs);
      if (isVerified()) return { selected: true, method: "label_click" };
      simulateRealMouseClick(targetItem.labelEl);
      await sleepMs(tickMs);
      if (isVerified()) return { selected: true, method: "label_mouse" };
    }

    // Step 4: Click custom radio host itself
    clickEl(host);
    await sleepMs(tickMs);
    if (isVerified()) return { selected: true, method: "host_click" };
    simulateRealMouseClick(host);
    await sleepMs(tickMs);
    if (isVerified()) return { selected: true, method: "host_mouse" };

    // Step 5: Programmatic fallback + composed input/change events (ONLY if not disabled)
    // Note: intentionally does NOT force cpuItem.checked = false so if the radio group rejects
    // the change (or host.checked refuses to flip), verification below catches it and refuses to Save!
    if (!isRadioItemDisabled(targetItem)) {
      const Ev = globalScope.Event;
      try {
        if ("checked" in host) host.checked = true;
        if ("selected" in host) host.selected = true;
        if (inner && inner !== host && "checked" in inner) {
          inner.checked = true;
        }
        if (typeof Ev === "function") {
          if (inner && inner !== host && typeof inner.dispatchEvent === "function") {
            inner.dispatchEvent(new Ev("input", { bubbles: true, composed: true }));
            inner.dispatchEvent(new Ev("change", { bubbles: true, composed: true }));
          }
          if (typeof host.dispatchEvent === "function") {
            host.dispatchEvent(new Ev("change", { bubbles: true, composed: true }));
          }
        }
      } catch {}
      await sleepMs(tickMs);
      if (isVerified()) return { selected: true, method: "programmatic_change_fallback" };
    }

    return { selected: false, method: "failed" };
  }

  async function selectGpuAndHighMemInDialog(dlg, gpu, highMem, opts = {}) {
    const domCfg = opts.domConfig || normalizeDomConfig(opts.dom_config);
    const targetGpu = String(gpu || "A100").toUpperCase();
    const allowHighMem = HIGH_MEM_GPUS.has(targetGpu);
    const wantHighMem = allowHighMem && Boolean(highMem);
    const gpuRegex = new RegExp(`(^|,|\\b)${targetGpu}(\\b|$)`, "i");

    let selectedGpu = false;
    let selectedRadioItem = null;

    // Strategy 1: Modern Colab radio buttons (`mwc-radio[name="accelerator"][value="GPU,A100"]`,
    // `md-radio`, `paper-radio-button`, `input[type=radio]`, `role=radio`)
    const radioItems = collectAcceleratorRadios(dlg);
    const cpuItem = radioItems.find((it) => it.isCpu) || null;
    let hardwareSnapshot = formatHardwareSnapshot(radioItems);

    const targetItem = radioItems.find((it) => matchesTargetGpu(it.host, targetGpu, it)) || null;
    if (targetItem) {
      if (isRadioItemDisabled(targetItem)) {
        dismissDialogWithCancel(dlg);
        return {
          ok: false,
          reason: "capacity_disabled_in_dialog",
          detail: `弹窗中 ${targetGpu} 单选框已被置灰禁用（发现选项: ${hardwareSnapshot}），已安全取消。`,
          message: `弹窗中 ${targetGpu} 单选框已被置灰禁用（发现选项: ${hardwareSnapshot}），已安全取消。`,
          hardwareSnapshot,
        };
      }

      const act = await activateRadioAndVerify(targetItem, cpuItem, opts);
      hardwareSnapshot = formatHardwareSnapshot(radioItems);
      if (!act.selected) {
        dismissDialogWithCancel(dlg);
        const detail = `弹窗中 ${targetGpu} 选项当前不可选中/置灰（发现选项: ${hardwareSnapshot}）`;
        return {
          ok: false,
          reason: "radio_not_selectable",
          detail,
          message: detail,
          hardwareSnapshot,
        };
      }
      selectedGpu = true;
      selectedRadioItem = targetItem;
      await humanPause(opts);
    }

    // Strategy 2: Legacy <select> / <md-outlined-select> / <md-filled-select> dropdown fallback
    if (!selectedGpu) {
      const selects = deepQueryAll(dlg, (el) => {
        const tag = tagOf(el);
        return tag === "select" || tag === "md-outlined-select" || tag === "md-filled-select" || tag === "mwc-select";
      });
      for (const sel of selects) {
        const options = deepQueryAll(sel, (o) => {
          const t = tagOf(o);
          return t === "option" || t === "md-select-option" || t === "mwc-list-item";
        });
        for (const opt of options) {
          const txt = normText(opt);
          if (!gpuRegex.test(txt)) continue;
          if (isDisabledEl(opt)) {
            dismissDialogWithCancel(dlg);
            return {
              ok: false,
              reason: "capacity_disabled_in_dialog",
              detail: `下拉菜单中 ${targetGpu} 选项已被禁用，已安全取消。`,
              message: `下拉菜单中 ${targetGpu} 选项已被禁用，已安全取消。`,
              hardwareSnapshot,
            };
          }
          if (tagOf(sel) === "select" && typeof opt.value === "string") {
            sel.value = opt.value;
            if (typeof sel.dispatchEvent === "function") {
              const Ev = globalScope.Event || Object;
              try {
                sel.dispatchEvent(new Ev("change", { bubbles: true }));
              } catch {}
            }
          } else {
            clickEl(sel);
            await humanPause({
              minDelayMs: Math.min(opts.minDelayMs ?? 400, 400),
              maxDelayMs: Math.min(opts.maxDelayMs ?? 800, 800),
            });
            clickEl(opt);
          }
          selectedGpu = true;
          await humanPause(opts);
          break;
        }
        if (selectedGpu) break;
      }
    }

    if (!selectedGpu) {
      dismissDialogWithCancel(dlg);
      const detail = `未在运行时弹窗中找到 ${targetGpu} 选项（发现选项: ${hardwareSnapshot}），已安全关闭弹窗。`;
      return {
        ok: false,
        reason: "gpu_option_not_found",
        detail,
        message: detail,
        hardwareSnapshot,
      };
    }

    // High-RAM switch handling (strictly guarded OFF for H100 / L4 / G4)
    let highMemApplied = false;
    const switches = deepQueryAll(dlg, (el) => {
      const tag = tagOf(el);
      const role = typeof el.getAttribute === "function" ? el.getAttribute("role") : "";
      const type = typeof el.getAttribute === "function" ? String(el.getAttribute("type") || "").toLowerCase() : "";
      return (
        tag === "md-switch" ||
        tag === "mwc-switch" ||
        tag === "paper-toggle-button" ||
        (tag === "input" && type === "checkbox") ||
        role === "switch"
      );
    });

    for (const sw of switches) {
      const ctx = labelContextForControl(sw);
      if (!HIGH_RAM_RE.test(ctx)) continue;
      const isOn = Boolean(
        sw.selected === true ||
          sw.checked === true ||
          (typeof sw.getAttribute === "function" && String(sw.getAttribute("aria-checked") || "").toLowerCase() === "true")
      );
      if (isOn !== wantHighMem && !isDisabledEl(sw)) {
        clickEl(sw);
        if ("selected" in sw) sw.selected = wantHighMem;
        if ("checked" in sw) sw.checked = wantHighMem;
        await humanPause(opts);
      }
      highMemApplied = wantHighMem && !isDisabledEl(sw);
      break;
    }

    // MANDATORY PRE-SAVE VERIFICATION: confirm target radio is STILL checked and CPU is STILL unchecked!
    hardwareSnapshot = formatHardwareSnapshot(radioItems, { targetGpu, highMemApplied });
    if (selectedRadioItem) {
      const stillTargetChecked = isRadioItemChecked(selectedRadioItem);
      const stillCpuUnchecked = !cpuItem || !isRadioItemChecked(cpuItem);
      if (!stillTargetChecked || !stillCpuUnchecked) {
        dismissDialogWithCancel(dlg);
        const detail = `保存前核验失败：${targetGpu} 未保持选中态（发现选项: ${hardwareSnapshot}），已取消保存防误开 CPU！`;
        return {
          ok: false,
          reason: "radio_not_selectable",
          detail,
          message: detail,
          hardwareSnapshot,
        };
      }
    }

    // Click Save button (check remote/default selectors first, then trilingual text)
    const saveBySel = deepQuerySelectors(dlg, domCfg.save_button_selectors).find(
      (b) => isVisible(b) && !isDisabledEl(b)
    );
    const saveBtn =
      saveBySel ||
      findButtonsIn(dlg).find((b) => SAVE_BTN_RE.test(normText(b)) && !isDisabledEl(b));
    if (!saveBtn) {
      dismissDialogWithCancel(dlg);
      return {
        ok: false,
        reason: "save_button_not_found",
        detail: "未找到运行时弹窗中的保存按钮。",
        message: "未找到运行时弹窗中的保存按钮。",
        hardwareSnapshot,
      };
    }
    clickEl(saveBtn);
    const pollMs = typeof opts.pollMs === "number" ? Math.min(150, Math.max(5, opts.pollMs)) : 100;
    const docRef = opts.doc || globalScope.document;
    await waitForCondition(() => !findRuntimeSettingsDialog(docRef), {
      timeoutMs: typeof opts.dialogCloseTimeoutMs === "number" ? opts.dialogCloseTimeoutMs : 2500,
      pollMs,
    });
    await humanPause(opts);

    // Handle optional "Terminate existing session?" dialog on hot switch
    confirmTerminateSessionDialogIfPresent(docRef);

    return {
      ok: true,
      targetGpu,
      highMemApplied,
      wantHighMem,
      hardwareSnapshot,
    };
  }

  function findClickableConnectButton(doc, domCfg) {
    const isDropdownBtn = (el) => {
      const id = String(el?.id || "").toLowerCase();
      if (id === "connect-dropdown" || id.includes("connect-dropdown")) return true;
      return /additional connection options|其他连接选项|追加の接続オプション/i.test(normText(el));
    };

    // Live 2026 Colab structure:
    // <colab-connect-button> -> shadowRoot -> <colab-toolbar-button id="connect"> -> shadowRoot -> <md-text-button id="button">
    // Also handles reclaimed-session `Reconnect` / `重新连接` / `再接続` buttons!
    const hostWidget = deepQueryAll(doc, (el) => tagOf(el) === "colab-connect-button").find((el) => isVisible(el));
    if (hostWidget) {
      const innerToolbarBtn = deepQueryAll(hostWidget, (el) => {
        if (isDropdownBtn(el)) return false;
        const id = String(el.id || "").toLowerCase();
        return id === "connect" || id === "reconnect";
      }).find((el) => isVisible(el));
      if (innerToolbarBtn) {
        const innerMdBtn = deepQueryAll(innerToolbarBtn, (el) => {
          if (isDropdownBtn(el)) return false;
          const t = tagOf(el);
          return t === "md-text-button" || t === "md-filled-button" || t === "button";
        }).find((el) => isVisible(el));
        return innerMdBtn || innerToolbarBtn;
      }
      const labeledInnerBtn = findButtonsIn(hostWidget).find(
        (el) => !isDropdownBtn(el) && CONNECT_OR_RECONNECT_BTN_RE.test(normText(el))
      );
      if (labeledInnerBtn) return labeledInnerBtn;
      return hostWidget;
    }

    const bySel = deepQuerySelectors(doc, domCfg.connect_button_selectors).find(
      (el) => isVisible(el) && !isDropdownBtn(el)
    );
    if (bySel) return bySel;

    return deepQueryAll(doc, (el) => {
      if (isDropdownBtn(el)) return false;
      const tag = tagOf(el);
      const id = String(el.id || "").toLowerCase();
      if (id === "connect" || id === "reconnect") return true;
      if (
        tag === "button" ||
        tag === "md-text-button" ||
        tag === "md-filled-button" ||
        tag === "colab-toolbar-button"
      ) {
        return CONNECT_OR_RECONNECT_BTN_RE.test(normText(el));
      }
      return false;
    }).find((el) => isVisible(el));
  }

  async function clickConnectAndMonitor(doc = globalScope.document, loc = globalScope.location, opts = {}) {
    const domCfg = opts.domConfig || normalizeDomConfig(opts.dom_config);
    const timeoutMs = typeof opts.connectTimeoutMs === "number" ? opts.connectTimeoutMs : domCfg.connect_timeout_ms;
    const pollMs = typeof opts.pollMs === "number" ? opts.pollMs : 1500;

    const gateBefore = detectHumanAttentionRequired(doc, loc, domCfg);
    if (gateBefore.needed) {
      return { ok: false, reason: "needs_human_attention", message: gateBefore.detail };
    }

    const capBefore = detectCapacityDialog(doc);
    if (capBefore.capacityMissed) {
      return {
        ok: false,
        reason: "capacity_unavailable",
        message: `检测到缺卡弹窗（已点击 ${capBefore.clickedButton || "取消"}）`,
      };
    }

    // V4.5 authoritative pre-check: NEVER skip clicking Connect/Reconnect due to stale DOM!
    const initialVerify = await verifyConnectedWithBackend(doc, opts);
    if (!initialVerify.connected) {
      const connectBtn = findClickableConnectButton(doc, domCfg);
      if (connectBtn) {
        clickEl(connectBtn);
      }
    }

    const deadline = Date.now() + timeoutMs;
    while (Date.now() <= deadline) {
      const gate = detectHumanAttentionRequired(doc, loc, domCfg);
      if (gate.needed) {
        return { ok: false, reason: "needs_human_attention", message: gate.detail };
      }
      const cap = detectCapacityDialog(doc);
      if (cap.capacityMissed) {
        return {
          ok: false,
          reason: "capacity_unavailable",
          message: `Colab 后端提示当前无可用 GPU（已点击 ${cap.clickedButton || "取消"}，绝未点击无卡连接）`,
        };
      }
      confirmTerminateSessionDialogIfPresent(doc);
      const verified = await verifyConnectedWithBackend(doc, opts);
      if (verified.connected) {
        return {
          ok: true,
          reason: "connected",
          assignments: verified.assignments,
          message: `Colab 运行时已成功连接（同源后端验真 ${verified.assignments.length} 台活跃实例）！`,
        };
      }
      await sleepMs(pollMs);
    }

    return { ok: false, reason: "connect_timeout", message: "等待 Colab 连接超时（75s），将按安全随机节奏重试。" };
  }

  async function selectAndConnectWorkflow(params = {}, opts = {}) {
    const doc = opts.doc || globalScope.document;
    const loc = opts.loc || globalScope.location;
    const domCfg = normalizeDomConfig(params.domConfig || params.dom_config || opts.domConfig || opts.dom_config);
    const mergedOpts = { ...opts, domConfig: domCfg };

    // 1. Immediate circuit-breaker check BEFORE touching anything
    const gate0 = detectHumanAttentionRequired(doc, loc, domCfg);
    if (gate0.needed) {
      return { ok: false, reason: "needs_human_attention", message: gate0.detail };
    }

    // 2. Wait for Colab notebook toolbar (#runtime-menu-button / colab-connect-button) to mount (up to 30s)
    const readyRes = await waitForColabReady(doc, loc, mergedOpts);
    if (readyRes.needsHuman) {
      return { ok: false, reason: "needs_human_attention", message: readyRes.detail };
    }
    if (readyRes.notebookNotFound) {
      return {
        ok: false,
        reason: "notebook_not_found",
        message: readyRes.detail || "检测到固定启动本 404 / Notebook not found，将自动回退 #create=true。",
      };
    }
    if (!readyRes.ready) {
      return {
        ok: false,
        reason: "page_not_ready",
        message: readyRes.detail || "Colab 笔记本主工具栏尚未就绪，下轮将重试。",
      };
    }

    // Dismiss any leftover capacity dialog safely (Cancel only)
    detectCapacityDialog(doc);

    // 3. Open Change runtime type dialog using full Closure pointer+mouse click sequence
    const dlg = await openChangeRuntimeDialog(doc, mergedOpts);
    if (!dlg) {
      const gateAfter = detectHumanAttentionRequired(doc, loc, domCfg);
      if (gateAfter.needed) {
        return { ok: false, reason: "needs_human_attention", message: gateAfter.detail };
      }
      return {
        ok: false,
        reason: "dialog_not_opened",
        message: "未能打开 Colab 运行时类型设置弹窗（菜单或页面仍在初始化），下轮将重试。",
      };
    }

    // 4. Select target GPU & guarded High-RAM toggle
    const selRes = await selectGpuAndHighMemInDialog(dlg, params.gpu || "A100", Boolean(params.highMem), {
      ...mergedOpts,
      doc,
    });
    if (!selRes.ok) {
      return selRes;
    }

    // 5. Click Connect and monitor for connection / capacity / human gate
    const connRes = await clickConnectAndMonitor(doc, loc, mergedOpts);
    return {
      ...connRes,
      targetGpu: selRes.targetGpu,
      highMemApplied: selRes.highMemApplied,
      hardwareSnapshot: selRes.hardwareSnapshot || null,
      notebookUrl: String(loc?.href || "") || null,
    };
  }

  // -------------------------------------------------------------------------
  // V4.7.0: In-Page Google Drive Auto-Mount & Notebook Save (STRICTLY on colab.research.google.com)
  // -------------------------------------------------------------------------

  function clickIconOrToolbarButton(el) {
    if (!el) return false;
    // On live 2026 Colab, <md-icon-button> hosts a shadow <button id="button">; dispatching a real
    // pointerdown/mousedown/mouseup/pointerup/click sequence on the inner shadow button (when present)
    // bubbles & composes out to <md-icon-button> Lit @click and <colab-left-pane> command delegation.
    if (el.shadowRoot) {
      let innerBtn = null;
      if (typeof el.shadowRoot.querySelector === "function") {
        try {
          innerBtn = el.shadowRoot.querySelector("button");
        } catch {}
      }
      if (!innerBtn) {
        innerBtn = deepQueryAll(el.shadowRoot, (n) => tagOf(n) === "button")[0] || null;
      }
      if (innerBtn && isVisible(innerBtn)) {
        return simulateRealMouseClick(innerBtn);
      }
    }
    return simulateRealMouseClick(el);
  }

  function findFilesSidebarButton(doc = globalScope.document, domCfg = DEFAULT_DOM_CONFIG) {
    const bySel = deepQuerySelectors(doc, domCfg.files_sidebar_selectors || DEFAULT_DOM_CONFIG.files_sidebar_selectors).find(
      (el) => isVisible(el)
    );
    if (bySel) return bySel;

    return (
      deepQueryAll(doc, (el) => {
        if (!isVisible(el)) return false;
        const cmd = typeof el.getAttribute === "function" ? String(el.getAttribute("command") || "") : "";
        const dataId = typeof el.getAttribute === "function" ? String(el.getAttribute("data-id") || "") : "";
        if (cmd === "show-files" || dataId.toLowerCase() === "files") return true;
        const tag = tagOf(el);
        const role = typeof el.getAttribute === "function" ? String(el.getAttribute("role") || "") : "";
        if (tag === "md-icon-button" || tag === "colab-toolbar-button" || tag === "button" || role === "button") {
          const aria =
            typeof el.getAttribute === "function"
              ? String(
                  el.getAttribute("data-aria-label") ||
                    el.getAttribute("aria-label") ||
                    el.getAttribute("title") ||
                    ""
                ).trim()
              : "";
          if (FILES_SIDEBAR_BTN_RE.test(aria)) return true;
        }
        return false;
      })[0] || null
    );
  }

  function findMountDriveButton(doc = globalScope.document, domCfg = DEFAULT_DOM_CONFIG) {
    const bySel = deepQuerySelectors(
      doc,
      domCfg.mount_drive_button_selectors || DEFAULT_DOM_CONFIG.mount_drive_button_selectors
    ).find((el) => isVisible(el));
    if (bySel) return bySel;

    return (
      deepQueryAll(doc, (el) => {
        if (!isVisible(el)) return false;
        const cls = String(el.className || "").toLowerCase();
        if (cls.includes("mount-drive-button")) return true;
        const tag = tagOf(el);
        const role = typeof el.getAttribute === "function" ? String(el.getAttribute("role") || "") : "";
        if (tag === "md-icon-button" || tag === "colab-toolbar-button" || tag === "button" || role === "button") {
          const attrs = [
            typeof el.getAttribute === "function" ? el.getAttribute("title") : "",
            typeof el.getAttribute === "function" ? el.getAttribute("aria-label") : "",
            typeof el.getAttribute === "function" ? el.getAttribute("data-aria-label") : "",
            typeof el.getAttribute === "function" ? el.getAttribute("command") : "",
          ]
            .filter(Boolean)
            .join(" ");
          if (MOUNT_DRIVE_BTN_RE.test(attrs) || UNMOUNT_DRIVE_BTN_RE.test(attrs)) {
            return true;
          }
        }
        return false;
      })[0] || null
    );
  }

  function isMountDriveButtonAlreadyMounted(btn) {
    if (!btn) return false;
    // CRITICAL V4.7.1 live-verified fix:
    // Material Web 3 `<md-icon-button toggle class="mount-drive-button">` optimistically flips
    // `btn.selected = true` IMMEDIATELY on click (0ms) BEFORE Colab's async `setIsDriveMounted(true)`
    // or the "Connect to Google Drive" dialog even finishes!
    // Colab's own `e3c(a)` ONLY updates `title` from "Mount Drive" -> "Unmount Drive" AFTER
    // `userCredentialStatus.value` actually becomes true.
    // Therefore: if `title`/`aria-label` still explicitly says "Mount Drive", NEVER trust `btn.selected`!
    const title = typeof btn.getAttribute === "function" ? String(btn.getAttribute("title") || "") : "";
    const aria = typeof btn.getAttribute === "function" ? String(btn.getAttribute("aria-label") || "") : "";
    let innerAria = "";
    if (btn.shadowRoot) {
      const innerBtn = deepQueryAll(btn.shadowRoot, (n) => tagOf(n) === "button")[0] || null;
      if (innerBtn && typeof innerBtn.getAttribute === "function") {
        innerAria = String(innerBtn.getAttribute("aria-label") || "");
      }
    }
    const combinedLabels = `${title} ${aria} ${innerAria}`.trim();
    if (UNMOUNT_DRIVE_BTN_RE.test(combinedLabels)) {
      return true;
    }
    if (MOUNT_DRIVE_BTN_RE.test(title) || MOUNT_DRIVE_BTN_RE.test(combinedLabels)) {
      return false;
    }
    return false;
  }

  function hasDriveConnectDialogOpen(doc = globalScope.document) {
    const dialogs = findVisibleDialogs(doc);
    for (const dlg of dialogs) {
      const text = deepText(dlg);
      if (DRIVE_CONNECT_DIALOG_RE.test(text) && !HUMAN_GATE_DIALOG_TEXT_RE.test(text) && !CAPACITY_TEXT_RE.test(text)) {
        return true;
      }
    }
    return false;
  }

  function summarizeDriveMountDom(doc = globalScope.document, domCfg = DEFAULT_DOM_CONFIG) {
    const mountBtn = findMountDriveButton(doc, domCfg);
    const btnTitle = mountBtn && typeof mountBtn.getAttribute === "function" ? mountBtn.getAttribute("title") : null;
    const btnAria = mountBtn && typeof mountBtn.getAttribute === "function" ? mountBtn.getAttribute("aria-label") : null;
    const btnSel = mountBtn ? Boolean(mountBtn.selected === true || (typeof mountBtn.hasAttribute === "function" && mountBtn.hasAttribute("selected"))) : null;
    const dialogs = findVisibleDialogs(doc).map((d) => deepText(d).slice(0, 60));
    const files = deepQueryAll(doc, (el) => {
      if (!isVisible(el)) return false;
      const tag = tagOf(el);
      const cls = String(el.className || "").toLowerCase();
      return tag === "colab-file-view" || cls.includes("file-title-row");
    })
      .map((el) => (visibleDeepText(el) || normText(el)).slice(0, 32))
      .filter(Boolean)
      .slice(0, 6);
    return `btnTitle=${btnTitle || "none"}, selected=${btnSel}, files=[${files.join(",")}], dialogs=${dialogs.length}`;
  }

  function hasDriveFolderInFileTree(doc = globalScope.document) {
    const items = deepQueryAll(doc, (el) => {
      if (!isVisible(el)) return false;
      const tag = tagOf(el);
      const cls = String(el.className || "").toLowerCase();
      const role = typeof el.getAttribute === "function" ? String(el.getAttribute("role") || "") : "";
      return (
        tag === "colab-file-view" ||
        cls.includes("file-title-row") ||
        cls.includes("file-name") ||
        role === "treeitem"
      );
    });
    for (const item of items) {
      const txt = visibleDeepText(item) || normText(item);
      if (/^drive\s*\/?$/i.test(txt.trim())) {
        return true;
      }
      // Also check direct label/name child when a row contains icon text + "drive"
      const tokens = txt
        .trim()
        .split(/\s+/)
        .map((t) => t.toLowerCase());
      if (tokens.length <= 3 && tokens.includes("drive") && !tokens.includes("mount") && !tokens.includes("google")) {
        return true;
      }
    }
    return false;
  }

  function isDriveMountedInPage(doc = globalScope.document, domCfg = DEFAULT_DOM_CONFIG) {
    if (hasDriveConnectDialogOpen(doc)) {
      return false;
    }
    const mountBtn = findMountDriveButton(doc, domCfg);
    if (mountBtn && isMountDriveButtonAlreadyMounted(mountBtn)) {
      return true;
    }
    if (hasDriveFolderInFileTree(doc)) {
      return true;
    }
    return false;
  }

  function confirmDriveConnectDialogIfPresent(doc = globalScope.document) {
    const dialogs = findVisibleDialogs(doc);
    for (const dlg of dialogs) {
      const text = deepText(dlg);
      if (HUMAN_GATE_DIALOG_TEXT_RE.test(text) || CAPACITY_TEXT_RE.test(text)) {
        continue;
      }
      if (!DRIVE_CONNECT_DIALOG_RE.test(text)) {
        continue;
      }
      const buttons = findButtonsIn(dlg);
      // Priority 1: Explicit "Connect to Google Drive" / "连接到 Google 云端硬盘" / "Google ドライブに接続"
      for (const b of buttons) {
        if (isDisabledEl(b)) continue;
        const lbl = normText(b);
        if (DRIVE_NO_THANKS_RE.test(lbl) || CONNECT_WITHOUT_GPU_RE.test(lbl)) continue;
        if (DRIVE_CONNECT_CONFIRM_BTN_RE.test(lbl)) {
          clickEl(b);
          return { clicked: true, label: lbl };
        }
      }
      // Priority 2: Standard Colab yes-no-dialog primary confirm md-filled-button[value="ok"] (never Cancel/No thanks)
      const okBtn = deepQuerySelectors(dlg, ['md-filled-button[value="ok"]']).find(
        (b) => isVisible(b) && !isDisabledEl(b) && !DRIVE_NO_THANKS_RE.test(normText(b))
      );
      if (okBtn) {
        clickEl(okBtn);
        return { clicked: true, label: normText(okBtn) || "ok" };
      }
    }
    return { clicked: false, label: null };
  }

  function findVisibleSaveMenuItem(doc, domCfg) {
    const bySel = deepQuerySelectors(
      doc,
      domCfg.save_menu_item_selectors || DEFAULT_DOM_CONFIG.save_menu_item_selectors
    ).find((el) => isVisible(el));
    if (bySel) return bySel;

    return (
      deepQueryAll(doc, (el) => {
        if (!isVisible(el)) return false;
        const cmd = typeof el.getAttribute === "function" ? String(el.getAttribute("command") || "") : "";
        if (cmd === "save") return true;
        const role = typeof el.getAttribute === "function" ? String(el.getAttribute("role") || "") : "";
        const cls = String(el.className || "");
        if (role === "menuitem" || cls.includes("goog-menuitem")) {
          return SAVE_MENU_ITEM_RE.test(normText(el));
        }
        return false;
      })[0] || null
    );
  }

  async function triggerNotebookSave(doc = globalScope.document, opts = {}) {
    const domCfg = opts.domConfig || normalizeDomConfig(opts.dom_config);
    const pollMs = typeof opts.pollMs === "number" ? Math.min(150, Math.max(5, opts.pollMs)) : 100;
    const menuTimeoutMs =
      typeof opts.menuOpenTimeoutMs === "number" ? opts.menuOpenTimeoutMs : Math.min(2500, domCfg.menu_open_timeout_ms);
    const saveSettleMs =
      typeof opts.saveSettleMs === "number" ? opts.saveSettleMs : opts.maxDelayMs === 0 ? 0 : 1500;

    // Priority 1: Live-verified Closure `#file-menu-button` -> `#file-menu [command="save"]`
    const fileBtn =
      deepQuerySelectors(doc, domCfg.file_menu_selectors || DEFAULT_DOM_CONFIG.file_menu_selectors).find((el) =>
        isVisible(el)
      ) ||
      deepQueryAll(doc, (el) => {
        const id = String(el.id || "").toLowerCase();
        if (id === "file-menu-button") return true;
        const tag = tagOf(el);
        const role = typeof el.getAttribute === "function" ? String(el.getAttribute("role") || "") : "";
        if (tag === "div" || tag === "button" || role === "button") {
          return FILE_MENU_RE.test(normText(el)) && (el.children || []).length <= 3;
        }
        return false;
      }).find((el) => isVisible(el));

    if (fileBtn) {
      simulateRealMouseClick(fileBtn);
      const saveItem = await waitForCondition(() => findVisibleSaveMenuItem(doc, domCfg), {
        timeoutMs: menuTimeoutMs,
        pollMs,
      });
      if (saveItem) {
        const cls = String(saveItem.className || "");
        if (isDisabledEl(saveItem) || cls.includes("goog-menuitem-disabled")) {
          // Close the open File menu cleanly via Escape
          try {
            const KEv = globalScope.KeyboardEvent || globalScope.Event;
            if (typeof KEv === "function" && typeof doc?.dispatchEvent === "function") {
              doc.dispatchEvent(new KEv("keydown", { key: "Escape", code: "Escape", bubbles: true, composed: true }));
            }
          } catch {}
          return { saved: true, method: "already_saved_clean" };
        }
        await sleepMs(opts.maxDelayMs === 0 ? 0 : 250);
        simulateRealMouseClick(saveItem);
        await sleepMs(saveSettleMs);
        return { saved: true, method: "file_menu_save" };
      }
    }

    // Priority 2: Dispatch Ctrl+S shortcut on document as safe fallback
    try {
      const KEv = globalScope.KeyboardEvent || globalScope.Event;
      if (typeof KEv === "function") {
        const target = doc?.body || doc;
        if (target && typeof target.dispatchEvent === "function") {
          target.dispatchEvent(
            new KEv("keydown", {
              key: "s",
              code: "KeyS",
              keyCode: 83,
              which: 83,
              ctrlKey: true,
              bubbles: true,
              cancelable: true,
              composed: true,
            })
          );
          await sleepMs(saveSettleMs);
          return { saved: true, method: "ctrl_s_fallback" };
        }
      }
    } catch {}

    return { saved: false, method: "unavailable" };
  }

  /**
   * V4.7.0 In-Page Google Drive Auto-Mount & Notebook Save:
   *  - STRICTLY operates inside `https://colab.research.google.com/*` ONLY (NEVER touches `accounts.google.com`!).
   *  - Step 1: Open left Files sidebar if not already open (`md-icon-button[command="show-files"]`).
   *  - Step 2: Check if Drive is already mounted (`.mount-drive-button[selected]` / `Unmount Drive` / `drive` folder);
   *            if already mounted, NEVER click `.mount-drive-button` (which would unmount!), trigger `File -> Save`, return.
   *  - Step 3: Click `.mount-drive-button`, poll up to 25s for Colab's in-page `Connect to Google Drive` dialog
   *            (clicking ONLY confirm, NEVER Cancel/No thanks) and verify Drive mount completion.
   *  - Step 4: On mount success, trigger `File -> Save` (`#file-menu-button` -> `#file-menu [command="save"]`) so Colab
   *            persists auto-mount metadata into `/drive/<ID>` permanently.
   *  - Step 5: If 25s expires without mounting (e.g., Google popped an external `accounts.google.com` consent window),
   *            leave external window untouched and honestly report `reason: "needs_drive_oauth_click"`.
   */
  async function ensureDriveMountedInPage(params = {}, opts = {}) {
    const doc = opts.doc || globalScope.document;
    const loc = opts.loc || globalScope.location;
    const domCfg = normalizeDomConfig(params.domConfig || params.dom_config || opts.domConfig || opts.dom_config);
    const mergedOpts = { ...opts, domConfig: domCfg };
    const mountTimeoutMs =
      typeof opts.driveMountTimeoutMs === "number"
        ? opts.driveMountTimeoutMs
        : typeof params.driveMountTimeoutMs === "number"
          ? params.driveMountTimeoutMs
          : domCfg.drive_mount_timeout_ms;
    const pollMs = typeof opts.drivePollMs === "number" ? opts.drivePollMs : typeof opts.pollMs === "number" ? opts.pollMs : 500;
    const filesOpenTimeoutMs =
      typeof opts.filesPaneOpenTimeoutMs === "number" ? opts.filesPaneOpenTimeoutMs : domCfg.files_pane_open_timeout_ms;
    const filesSettleMs =
      typeof opts.filesSettleMs === "number" ? opts.filesSettleMs : opts.maxDelayMs === 0 ? 0 : 1200;

    // 0. Safety gate check (NEVER act on accounts.google.com / CAPTCHA / sorry gate)
    const gate0 = detectHumanAttentionRequired(doc, loc, domCfg);
    if (gate0.needed) {
      return {
        ok: false,
        mounted: false,
        already: false,
        clickedMountBtn: false,
        clickedConnectDialog: false,
        saved: false,
        reason: "needs_human_attention",
        message: gate0.detail,
      };
    }

    // 1. Fast path: Drive is already visible & mounted in page!
    if (isDriveMountedInPage(doc, domCfg)) {
      const saveRes = await triggerNotebookSave(doc, mergedOpts);
      return {
        ok: true,
        mounted: true,
        already: true,
        clickedMountBtn: false,
        clickedConnectDialog: false,
        saved: Boolean(saveRes.saved),
        saveMethod: saveRes.method,
        reason: "already_mounted",
        notebookUrl: String(loc?.href || "") || null,
        message: `云端硬盘 /content/drive 已挂载，已顺手触发保存笔记（${saveRes.method}）固化自动挂盘标记！`,
      };
    }

    // 2. Open left Files sidebar ONLY if Mount Drive button is not already visible
    let mountBtn = findMountDriveButton(doc, domCfg);
    if (!mountBtn) {
      const filesBtn = findFilesSidebarButton(doc, domCfg);
      const leftPane = deepQueryAll(doc, (el) => tagOf(el) === "colab-left-pane")[0] || null;
      const paneOpenClass = leftPane ? String(leftPane.className || "").includes("colab-left-pane-open") : false;
      const filesSelected = Boolean(
        filesBtn &&
          (filesBtn.selected === true ||
            (typeof filesBtn.hasAttribute === "function" && filesBtn.hasAttribute("selected")))
      );
      if (filesBtn && !(paneOpenClass && filesSelected)) {
        clickIconOrToolbarButton(filesBtn);
        await sleepMs(filesSettleMs);
      }
      // Wait for Files pane toolbar (.mount-drive-button) or drive folder to render
      await waitForCondition(
        () => isDriveMountedInPage(doc, domCfg) || findMountDriveButton(doc, domCfg),
        { timeoutMs: filesOpenTimeoutMs, pollMs: Math.min(200, Math.max(10, pollMs)) }
      );
    }

    // Re-check safety gate after opening Files sidebar (e.g., unauthenticated "Sign in required" dialog)
    const gateAfterFiles = detectHumanAttentionRequired(doc, loc, domCfg);
    if (gateAfterFiles.needed) {
      return {
        ok: false,
        mounted: false,
        already: false,
        clickedMountBtn: false,
        clickedConnectDialog: false,
        saved: false,
        reason: "needs_human_attention",
        message: gateAfterFiles.detail,
      };
    }

    // Re-check if already mounted once Files pane rendered — CRITICAL: NEVER click Unmount Drive!
    if (isDriveMountedInPage(doc, domCfg)) {
      const saveRes = await triggerNotebookSave(doc, mergedOpts);
      return {
        ok: true,
        mounted: true,
        already: true,
        clickedMountBtn: false,
        clickedConnectDialog: false,
        saved: Boolean(saveRes.saved),
        saveMethod: saveRes.method,
        reason: "already_mounted",
        notebookUrl: String(loc?.href || "") || null,
        message: `打开文件栏检测到云端硬盘已挂载，已触发保存笔记（${saveRes.method}）固化自动挂盘标记！`,
      };
    }

    // 3. Locate and click Mount Drive button
    mountBtn = findMountDriveButton(doc, domCfg);
    if (!mountBtn || isDisabledEl(mountBtn)) {
      return {
        ok: false,
        mounted: false,
        already: false,
        clickedMountBtn: false,
        clickedConnectDialog: false,
        saved: false,
        reason: "mount_button_not_found",
        notebookUrl: String(loc?.href || "") || null,
        message: "左侧文件栏中暂未发现可用的 Mount Drive 按钮（请确认笔记本已连接运行中 GPU 实例）。",
      };
    }

    clickIconOrToolbarButton(mountBtn);

    // Wait briefly for Colab's async command handler & permission dialog to appear before first mount check
    await sleepMs(opts.maxDelayMs === 0 ? 0 : 700);

    // 4. Poll up to 25s: confirm Colab's in-page "Connect to Google Drive" dialog and verify mount completion
    let clickedConnectDialog = false;
    let lastDlgClickTs = 0;
    const deadline = Date.now() + mountTimeoutMs;

    while (true) {
      const gate = detectHumanAttentionRequired(doc, loc, domCfg);
      if (gate.needed) {
        return {
          ok: false,
          mounted: false,
          already: false,
          clickedMountBtn: true,
          clickedConnectDialog,
          saved: false,
          reason: "needs_human_attention",
          message: gate.detail,
        };
      }

      if (!clickedConnectDialog || Date.now() - lastDlgClickTs >= 3000) {
        const dlgRes = confirmDriveConnectDialogIfPresent(doc);
        if (dlgRes.clicked) {
          clickedConnectDialog = true;
          lastDlgClickTs = Date.now();
          await sleepMs(opts.maxDelayMs === 0 ? 0 : 500);
        }
      }

      if (isDriveMountedInPage(doc, domCfg)) {
        await sleepMs(opts.maxDelayMs === 0 ? 0 : 800);
        const saveRes = await triggerNotebookSave(doc, mergedOpts);
        const diag = summarizeDriveMountDom(doc, domCfg);
        return {
          ok: true,
          mounted: true,
          already: false,
          clickedMountBtn: true,
          clickedConnectDialog,
          saved: Boolean(saveRes.saved),
          saveMethod: saveRes.method,
          diag,
          reason: "drive_mounted",
          notebookUrl: String(loc?.href || "") || null,
          message: `已在 Colab 页内全自动挂载 Google Drive${clickedConnectDialog ? "（已自动点选 Connect to Google Drive）" : ""}，并已触发保存笔记（${saveRes.method}）永久固化自动挂盘标记！ [${diag}]`,
        };
      }

      if (Date.now() >= deadline) {
        break;
      }
      await sleepMs(pollMs);
    }

    const diagTimeout = summarizeDriveMountDom(doc, domCfg);
    return {
      ok: false,
      mounted: false,
      already: false,
      clickedMountBtn: true,
      clickedConnectDialog,
      saved: false,
      diag: diagTimeout,
      reason: "needs_drive_oauth_click",
      notebookUrl: String(loc?.href || "") || null,
      message:
        "已在 Colab 页内点击挂载云端硬盘" +
        (clickedConnectDialog ? "及 Connect to Google Drive" : "") +
        `，但 25 秒内未自动完成挂载（Google 可能弹出了外部 accounts.google.com 账号授权窗；按零封号合规红线插件绝不操作外部授权窗，请在主机屏幕点一下允许即可）。 [${diagTimeout}]`,
    };
  }

  const api = {
    DEFAULT_DOM_CONFIG,
    normalizeDomConfig,
    deepQueryAll,
    deepQuerySelectors,
    areAllAncestorsVisible,
    isVisible,
    simulateRealMouseClick,
    detectHumanAttentionRequired,
    checkSafetyGate: detectHumanAttentionRequired,
    detectNotebookNotFound,
    detectCapacityDialog,
    confirmTerminateSessionDialogIfPresent,
    hasDisconnectedOrTransitioningUi,
    isAlreadyConnected,
    parseAssignmentsResponseText,
    verifyBackendAssignments,
    verifyConnectedWithBackend,
    waitForColabReady,
    findRuntimeSettingsDialog,
    openChangeRuntimeDialog,
    collectAcceleratorRadios,
    formatHardwareSnapshot,
    isRadioItemChecked,
    activateRadioAndVerify,
    selectGpuAndHighMemInDialog,
    findClickableConnectButton,
    clickConnectAndMonitor,
    selectAndConnectWorkflow,
    findFilesSidebarButton,
    findMountDriveButton,
    isMountDriveButtonAlreadyMounted,
    hasDriveFolderInFileTree,
    isDriveMountedInPage,
    confirmDriveConnectDialogIfPresent,
    triggerNotebookSave,
    ensureDriveMountedInPage,
    HIGH_MEM_GPUS,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  globalScope.__COLAB_PILOT_CONTENT__ = api;

  // Register Chrome MV3 runtime listener only once in browser context
  if (
    !globalScope.__COLAB_PILOT_CONTENT_LOADED__ &&
    typeof chrome !== "undefined" &&
    chrome.runtime &&
    chrome.runtime.onMessage
  ) {
    globalScope.__COLAB_PILOT_CONTENT_LOADED__ = true;
    chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
      if (!msg || !msg.type) return false;
      if (msg.type === "PILOT_PING") {
        sendResponse({ ok: true, connected: isAlreadyConnected(document) });
        return false;
      }
      if (msg.type === "PILOT_SELECT_AND_CONNECT") {
        selectAndConnectWorkflow(msg).then(sendResponse).catch((err) => {
          sendResponse({ ok: false, reason: "script_error", message: String(err?.message || err) });
        });
        return true;
      }
      if (msg.type === "PILOT_MOUNT_DRIVE") {
        ensureDriveMountedInPage(msg).then(sendResponse).catch((err) => {
          sendResponse({ ok: false, mounted: false, reason: "script_error", message: String(err?.message || err) });
        });
        return true;
      }
      return false;
    });
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
