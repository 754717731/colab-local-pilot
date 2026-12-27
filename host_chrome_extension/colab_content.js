"use strict";

/**
 * Colab Pilot V4.1 — Live-Verified Shadow-DOM + Closure UI Engine (EN/ZH/JA)
 *
 * Key V4.1 fixes (verified on live 2026 Google Colab DOM):
 *  1. Zero false positives on Colab's built-in invisible reCAPTCHA Enterprise badge
 *     (.grecaptcha-badge, recaptcha/api2|enterprise/anchor, hidden/offscreen bframe).
 *     `checkSafetyGate` / `detectHumanAttentionRequired` triggers `needs_human_attention`
 *     ONLY on real login redirect (accounts.google.com), google.com/sorry, a truly
 *     viewport-visible reCAPTCHA `bframe` challenge (>=220x220 with all ancestors visible),
 *     or a visible security/terms dialog.
 *  2. Full Closure Library (`goog.ui.MenuButton` / `goog.ui.MenuItem`) pointer+mouse
 *     click sequence (`pointerdown -> mousedown -> mouseup -> pointerup -> click` with
 *     element center coordinates) + ancestor-chain visibility checking + 30s Colab
 *     toolbar readiness wait before interacting with `#runtime-menu-button`.
 *  3. Real 2026 Colab `<md-dialog class="change-runtime-type">` + `<colab-runtime-attributes-selector>`
 *     + `<mwc-formfield>` + `<mwc-radio name="accelerator" value="GPU,A100">` support,
 *     plus inner `#connect` button resolution inside `<colab-connect-button>` Shadow DOM.
 *  4. Pure-JSON remote selector & timing hot-tuning via `dom_config` (zero eval, 100% MV3 CSP safe).
 */

(function initColabPilotContent(globalScope) {
  const HIGH_MEM_GPUS = new Set(["A100", "T4"]);
  const CAPACITY_TEXT_RE =
    /cannot connect to gpu backend|unable to connect to gpu|gpu backend.*unavailable|无法连接到\s*gpu\s*后端|gpu\s*バックエンドに接続できません|connect without gpu|无\s*gpu\s*连接|gpu\s*なしで接続|usage limits|使用限制/i;
  const CONNECT_WITHOUT_GPU_RE =
    /connect\s+without\s+gpu|without\s+gpu|无\s*gpu|不使用\s*gpu|gpu\s*なし/i;
  const CANCEL_OR_CLOSE_RE = /^(cancel|close|dismiss|no thanks|取消|关闭|閉じる|キャンセル)$/i;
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

  const DEFAULT_DOM_CONFIG = Object.freeze({
    ready_timeout_ms: 30000,
    dialog_open_timeout_ms: 5000,
    menu_open_timeout_ms: 3000,
    connect_timeout_ms: 75000,
    human_delay_min_ms: 1800,
    human_delay_max_ms: 3500,
    runtime_menu_selectors: ["#runtime-menu-button"],
    change_runtime_item_selectors: [
      '#runtime-menu [command="change-runtime-type"]',
      '[role="menuitem"][command="change-runtime-type"]',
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
      human_delay_min_ms: clampInt(src.human_delay_min_ms, 0, 10000, DEFAULT_DOM_CONFIG.human_delay_min_ms),
      human_delay_max_ms: clampInt(src.human_delay_max_ms, 0, 15000, DEFAULT_DOM_CONFIG.human_delay_max_ms),
      runtime_menu_selectors: sanitizeSelectorList(src.runtime_menu_selectors, DEFAULT_DOM_CONFIG.runtime_menu_selectors),
      change_runtime_item_selectors: sanitizeSelectorList(
        src.change_runtime_item_selectors,
        DEFAULT_DOM_CONFIG.change_runtime_item_selectors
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
   * Detect GPU capacity error dialog and dismiss ONLY via Cancel/Close.
   * STRICT SAFETY RULE: NEVER clicks "Connect without GPU" / "无 GPU 连接".
   */
  function detectCapacityDialog(doc = globalScope.document) {
    const dialogs = findVisibleDialogs(doc);
    for (const dlg of dialogs) {
      const text = deepText(dlg);
      if (!CAPACITY_TEXT_RE.test(text)) continue;

      const buttons = findButtonsIn(dlg);
      let clickedBtn = null;

      // Priority 1: explicit Cancel / Close / 取消 / 关闭
      for (const b of buttons) {
        const label = normText(b);
        if (CONNECT_WITHOUT_GPU_RE.test(label)) continue;
        if (CANCEL_OR_CLOSE_RE.test(label) || /cancel|close|取消|关闭|閉じる/i.test(label)) {
          clickEl(b);
          clickedBtn = label;
          break;
        }
      }

      // Priority 2: fallback to a safe non-"Connect without GPU" OK button ONLY if no Cancel exists
      if (!clickedBtn) {
        for (const b of buttons) {
          const label = normText(b);
          if (CONNECT_WITHOUT_GPU_RE.test(label)) continue;
          if (/^(ok|got it|确定|知道了)$/i.test(label)) {
            clickEl(b);
            clickedBtn = label;
            break;
          }
        }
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

  function isAlreadyConnected(doc = globalScope.document) {
    const connectWidgets = deepQueryAll(doc, (el) => {
      const tag = tagOf(el);
      const id = String(el.id || "").toLowerCase();
      return tag === "colab-connect-button" || id === "connect" || tag === "colab-usage-display";
    });
    for (const w of connectWidgets) {
      const txt = deepText(w);
      if (/\bram\b/i.test(txt) && /\bdisk\b/i.test(txt)) return true;
      if (/内存/.test(txt) && /磁盘/.test(txt)) return true;
      if (/connected|已连接|接続済み/i.test(txt) && !/reconnect|connecting|正在连接|重新连接|connect to a new runtime/i.test(txt)) {
        return true;
      }
    }
    const meters = deepQueryAll(doc, (el) => {
      const txt = normText(el);
      return (
        (/\bsystem ram\b/i.test(txt) || /\bgpu ram\b/i.test(txt) || /\bconnected to\b/i.test(txt)) &&
        isVisible(el)
      );
    });
    return meters.length > 0;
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

  async function waitForColabReady(doc = globalScope.document, loc = globalScope.location, opts = {}) {
    const domCfg = opts.domConfig || normalizeDomConfig(opts.dom_config);
    const timeoutMs =
      typeof opts.readyTimeoutMs === "number" ? opts.readyTimeoutMs : domCfg.ready_timeout_ms;
    const pollMs = typeof opts.readyPollMs === "number" ? opts.readyPollMs : Math.min(500, Math.max(10, opts.pollMs || 500));

    const deadline = Date.now() + timeoutMs;
    while (true) {
      const gate = detectHumanAttentionRequired(doc, loc, domCfg);
      if (gate.needed) {
        return { ready: false, needsHuman: true, detail: gate.detail };
      }
      if (isColabNotebookToolbarReady(doc, domCfg) || findRuntimeSettingsDialog(doc)) {
        return { ready: true, needsHuman: false, detail: null };
      }
      if (Date.now() >= deadline) {
        return {
          ready: false,
          needsHuman: false,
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
    return false;
  }

  function matchesTargetGpu(ctrl, targetGpu) {
    const gpuRegex = new RegExp(`(^|,|\\b)${targetGpu}(\\b|$)`, "i");
    const val = typeof ctrl.getAttribute === "function" ? String(ctrl.getAttribute("value") || ctrl.value || "") : String(ctrl.value || "");
    if (val && gpuRegex.test(val)) return true;
    const ctx = labelContextForControl(ctrl);
    return gpuRegex.test(ctx);
  }

  async function selectGpuAndHighMemInDialog(dlg, gpu, highMem, opts = {}) {
    const domCfg = opts.domConfig || normalizeDomConfig(opts.dom_config);
    const targetGpu = String(gpu || "A100").toUpperCase();
    const allowHighMem = HIGH_MEM_GPUS.has(targetGpu);
    const wantHighMem = allowHighMem && Boolean(highMem);
    const gpuRegex = new RegExp(`(^|,|\\b)${targetGpu}(\\b|$)`, "i");

    let selectedGpu = false;

    // Strategy 1: Modern Colab radio buttons (`mwc-radio[name="accelerator"][value="GPU,A100"]`,
    // `md-radio`, `paper-radio-button`, `input[type=radio]`, `role=radio`)
    const radios = deepQueryAll(dlg, (el) => {
      const tag = tagOf(el);
      const role = typeof el.getAttribute === "function" ? el.getAttribute("role") : "";
      const type = typeof el.getAttribute === "function" ? String(el.getAttribute("type") || "").toLowerCase() : "";
      return (
        tag === "mwc-radio" ||
        tag === "md-radio" ||
        tag === "paper-radio-button" ||
        (tag === "input" && type === "radio") ||
        role === "radio"
      );
    });

    for (const r of radios) {
      if (!matchesTargetGpu(r, targetGpu)) continue;
      if (isDisabledEl(r)) {
        dismissDialogWithCancel(dlg);
        return {
          ok: false,
          reason: "capacity_disabled_in_dialog",
          message: `弹窗中 ${targetGpu} 单选框已被置灰禁用（当前不可用/无库存），已安全取消。`,
        };
      }
      clickEl(r);
      if ("checked" in r) r.checked = true;
      if ("selected" in r) r.selected = true;
      selectedGpu = true;
      await humanPause(opts);
      break;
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
              message: `下拉菜单中 ${targetGpu} 选项已被禁用，已安全取消。`,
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
      return {
        ok: false,
        reason: "gpu_option_not_found",
        message: `未在运行时弹窗中找到 ${targetGpu} 选项，已安全关闭弹窗。`,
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

    // Click Save button (check remote/default selectors first, then trilingual text)
    const saveBySel = deepQuerySelectors(dlg, domCfg.save_button_selectors).find(
      (b) => isVisible(b) && !isDisabledEl(b)
    );
    const saveBtn =
      saveBySel ||
      findButtonsIn(dlg).find((b) => SAVE_BTN_RE.test(normText(b)) && !isDisabledEl(b));
    if (!saveBtn) {
      dismissDialogWithCancel(dlg);
      return { ok: false, reason: "save_button_not_found", message: "未找到运行时弹窗中的保存按钮。" };
    }
    clickEl(saveBtn);
    await humanPause(opts);

    // Handle optional "Terminate existing session?" dialog on hot switch
    confirmTerminateSessionDialogIfPresent(opts.doc || globalScope.document);

    return {
      ok: true,
      targetGpu,
      highMemApplied,
      wantHighMem,
    };
  }

  function findClickableConnectButton(doc, domCfg) {
    // Live 2026 Colab structure:
    // <colab-connect-button> -> shadowRoot -> <colab-toolbar-button id="connect"> -> shadowRoot -> <md-text-button id="button">
    const hostWidget = deepQueryAll(doc, (el) => tagOf(el) === "colab-connect-button").find((el) => isVisible(el));
    if (hostWidget) {
      const innerToolbarBtn = deepQueryAll(hostWidget, (el) => String(el.id || "").toLowerCase() === "connect").find((el) =>
        isVisible(el)
      );
      if (innerToolbarBtn) {
        const innerMdBtn = deepQueryAll(innerToolbarBtn, (el) => {
          const t = tagOf(el);
          return t === "md-text-button" || t === "md-filled-button" || t === "button";
        }).find((el) => isVisible(el));
        return innerMdBtn || innerToolbarBtn;
      }
      return hostWidget;
    }

    const bySel = deepQuerySelectors(doc, domCfg.connect_button_selectors).find((el) => isVisible(el));
    if (bySel) return bySel;

    return deepQueryAll(doc, (el) => {
      const tag = tagOf(el);
      const id = String(el.id || "").toLowerCase();
      if (id === "connect") return true;
      if (tag === "button" || tag === "md-text-button" || tag === "md-filled-button") {
        return /^(connect|reconnect|连接|重新连接|接続)$/i.test(normText(el));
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

    if (!isAlreadyConnected(doc)) {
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
      if (isAlreadyConnected(doc)) {
        return { ok: true, reason: "connected", message: "Colab 运行时已成功连接！" };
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
    detectCapacityDialog,
    confirmTerminateSessionDialogIfPresent,
    isAlreadyConnected,
    waitForColabReady,
    findRuntimeSettingsDialog,
    openChangeRuntimeDialog,
    selectGpuAndHighMemInDialog,
    findClickableConnectButton,
    clickConnectAndMonitor,
    selectAndConnectWorkflow,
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
      return false;
    });
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
