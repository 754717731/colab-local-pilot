"use strict";

/**
 * Colab Pilot V4 — Shadow-DOM-Penetrating, Trilingual (EN/ZH/JA) Colab UI Engine
 *
 * Guarantees:
 *  - Traverses arbitrary nested Shadow DOM roots (md-dialog, mwc-dialog, paper-dialog,
 *    colab-connect-button, md-radio, md-outlined-select, md-switch, md-filled-button).
 *  - Natural human rhythm (1.8s ~ 3.5s random pauses between clicks).
 *  - Hard High-RAM guard: H100 / L4 / G4 NEVER enable High-RAM.
 *  - Hard anti-downgrade / capacity guard: NEVER clicks "Connect without GPU" / "无 GPU 连接".
 *  - Hard account-protection circuit breaker: immediately aborts with `needs_human_attention`
 *    if redirected to accounts.google.com or if CAPTCHA / reCAPTCHA / terms gate appears.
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
  const HUMAN_GATE_TEXT_RE =
    /verify\s+it['’]?s\s+you|unusual\s+traffic|i['’]?m\s+not\s+a\s+robot|recaptcha|进行人机验证|人机身份验证|确认是您本人|验证您的身份|terms\s+of\s+service|accept\s+terms|服务条款/i;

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

  function isVisible(el) {
    if (!el) return false;
    if (el.hidden === true) return false;
    if (typeof el.hasAttribute === "function" && el.hasAttribute("hidden")) return false;
    if (typeof el.getAttribute === "function") {
      if (String(el.getAttribute("aria-hidden") || "").toLowerCase() === "true") return false;
    }
    if (el.style && (el.style.display === "none" || el.style.visibility === "hidden")) return false;
    if (typeof globalScope.getComputedStyle === "function" && el.nodeType === 1) {
      try {
        const cs = globalScope.getComputedStyle(el);
        if (cs && (cs.display === "none" || cs.visibility === "hidden")) return false;
      } catch {}
    }
    return true;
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

  function sleepMs(ms) {
    if (ms <= 0) return Promise.resolve();
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  async function humanPause(opts = {}) {
    const minMs = typeof opts.minDelayMs === "number" ? opts.minDelayMs : 1800;
    const maxMs = typeof opts.maxDelayMs === "number" ? opts.maxDelayMs : 3500;
    if (maxMs <= 0) return;
    const wait = minMs + Math.floor(Math.random() * Math.max(1, maxMs - minMs));
    await sleepMs(wait);
  }

  function clickEl(el) {
    if (!el) return false;
    if (typeof el.click === "function") {
      el.click();
      return true;
    }
    if (typeof el.dispatchEvent === "function") {
      const Ev = globalScope.MouseEvent || globalScope.Event || Object;
      try {
        el.dispatchEvent(new Ev("click", { bubbles: true, composed: true }));
        return true;
      } catch {
        return false;
      }
    }
    return false;
  }

  /**
   * Account-protection circuit breaker: detect login redirect, CAPTCHA, or Terms gate.
   * NEVER attempts to click or solve any gate!
   */
  function detectHumanAttentionRequired(doc = globalScope.document, loc = globalScope.location) {
    const href = String(loc?.href || "");
    const host = String(loc?.hostname || "");
    if (host.includes("accounts.google.com") || href.includes("accounts.google.com")) {
      return {
        needed: true,
        detail: "页面已跳转至 accounts.google.com 登录页，已立即停机护号，请人工登录。",
      };
    }

    const all = deepQueryAll(doc);
    for (const el of all) {
      const tag = tagOf(el);
      const id = String(el.id || "").toLowerCase();
      const cls = String(el.className || "").toLowerCase();
      const src = typeof el.getAttribute === "function" ? String(el.getAttribute("src") || "").toLowerCase() : "";
      const sitekey = typeof el.getAttribute === "function" ? el.getAttribute("data-sitekey") : null;

      if (
        (tag === "iframe" && (src.includes("recaptcha") || src.includes("captcha") || src.includes("challenge"))) ||
        id.includes("recaptcha") ||
        cls.includes("g-recaptcha") ||
        Boolean(sitekey)
      ) {
        return {
          needed: true,
          detail: "检测到 reCAPTCHA / 人机验证组件，已立即停机护号（绝不自动绕过验证）！",
        };
      }

      if (
        (tag === "md-dialog" || tag === "mwc-dialog" || tag === "paper-dialog" ||
          (typeof el.getAttribute === "function" && el.getAttribute("role") === "dialog")) &&
        isVisible(el)
      ) {
        const txt = normText(el);
        if (HUMAN_GATE_TEXT_RE.test(txt)) {
          return {
            needed: true,
            detail: `检测到安全验证或服务条款拦截弹窗（${txt.slice(0, 80)}），已立即停机护号！`,
          };
        }
      }
    }

    const bodyText = String(doc?.body?.textContent || "");
    if (/verify\s+it['’]?s\s+you|unusual\s+traffic|进行人机验证|确认是您本人/i.test(bodyText)) {
      return {
        needed: true,
        detail: "检测到 Google 账号安全核验提示，已立即停机护号，请人工查看。",
      };
    }

    return { needed: false, detail: null };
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
      if (!isVisible(el)) return false;
      // Some md-dialog / mwc-dialog use an `open` property/attribute when visible
      if (tag === "md-dialog" || tag === "mwc-dialog") {
        if (el.open === false) return false;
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
    }).filter(isVisible);
  }

  /**
   * Detect GPU capacity error dialog and dismiss ONLY via Cancel/Close.
   * STRICT SAFETY RULE: NEVER clicks "Connect without GPU" / "无 GPU 连接".
   */
  function detectCapacityDialog(doc = globalScope.document) {
    const dialogs = findVisibleDialogs(doc);
    for (const dlg of dialogs) {
      const text = normText(dlg);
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
      const text = normText(dlg);
      if (!TERMINATE_DIALOG_RE.test(text)) continue;
      if (CAPACITY_TEXT_RE.test(text) || HUMAN_GATE_TEXT_RE.test(text)) continue;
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
      const txt = normText(w);
      if (/\bram\b/i.test(txt) && /\bdisk\b/i.test(txt)) return true;
      if (/内存/.test(txt) && /磁盘/.test(txt)) return true;
      if (/connected|已连接|接続済み/i.test(txt) && !/reconnect|connecting|正在连接|重新连接/i.test(txt)) {
        return true;
      }
    }
    // Also inspect inner elements of colab-connect-button shadow DOM
    const meters = deepQueryAll(doc, (el) => {
      const txt = normText(el);
      return (
        (/\bsystem ram\b/i.test(txt) || /\bgpu ram\b/i.test(txt) || /\bconnected to\b/i.test(txt)) &&
        isVisible(el)
      );
    });
    return meters.length > 0;
  }

  async function openChangeRuntimeDialog(doc = globalScope.document, opts = {}) {
    // Check if Change runtime type dialog is already open
    const existing = findRuntimeSettingsDialog(doc);
    if (existing) return existing;

    // Path 1A: Direct command trigger if exposed in DOM
    const direct = deepQueryAll(doc, (el) => {
      if (typeof el.getAttribute !== "function") return false;
      const cmd = el.getAttribute("command") || el.getAttribute("data-command") || "";
      return cmd === "change-runtime-type";
    }).find(isVisible);
    if (direct) {
      clickEl(direct);
      await humanPause(opts);
      const dlg = findRuntimeSettingsDialog(doc);
      if (dlg) return dlg;
    }

    // Path 1B: Runtime menu -> Change runtime type
    const runtimeBtn = deepQueryAll(doc, (el) => {
      const id = String(el.id || "").toLowerCase();
      if (id === "runtime-menu-button") return true;
      const tag = tagOf(el);
      if (tag === "div" || tag === "button" || tag === "colab-toolbar-button" || tag === "md-text-button") {
        return RUNTIME_MENU_RE.test(normText(el));
      }
      return false;
    }).find(isVisible);

    if (runtimeBtn) {
      clickEl(runtimeBtn);
      await humanPause(opts);
      const item = deepQueryAll(doc, (el) => {
        const tag = tagOf(el);
        const role = typeof el.getAttribute === "function" ? el.getAttribute("role") : "";
        if (
          tag === "md-menu-item" ||
          tag === "mwc-list-item" ||
          tag === "paper-item" ||
          tag === "div" ||
          tag === "button" ||
          role === "menuitem"
        ) {
          return CHANGE_RUNTIME_RE.test(normText(el));
        }
        return false;
      }).find(isVisible);
      if (item) {
        clickEl(item);
        await humanPause(opts);
        const dlg = findRuntimeSettingsDialog(doc);
        if (dlg) return dlg;
      }
    }

    // Path 2: colab-connect-button dropdown arrow -> Change runtime type
    const dropdownBtn = deepQueryAll(doc, (el) => {
      const id = String(el.id || "").toLowerCase();
      if (id === "connect-dropdown" || id.includes("connect-dropdown")) return true;
      const lbl = normText(el);
      return /additional connection options|其他连接选项|追加の接続オプション/i.test(lbl);
    }).find(isVisible);

    if (dropdownBtn) {
      clickEl(dropdownBtn);
      await humanPause(opts);
      const item = deepQueryAll(doc, (el) => CHANGE_RUNTIME_RE.test(normText(el))).find(isVisible);
      if (item) {
        clickEl(item);
        await humanPause(opts);
        const dlg = findRuntimeSettingsDialog(doc);
        if (dlg) return dlg;
      }
    }

    return findRuntimeSettingsDialog(doc);
  }

  function findRuntimeSettingsDialog(doc = globalScope.document) {
    const dialogs = findVisibleDialogs(doc);
    for (const dlg of dialogs) {
      const txt = normText(dlg);
      if (
        /hardware accelerator|change runtime type|硬件加速器|更改运行时类型|ハードウェア アクセラレータ|A100|T4|L4|H100/i.test(txt) &&
        !CAPACITY_TEXT_RE.test(txt)
      ) {
        return dlg;
      }
    }
    return null;
  }

  function labelContextForControl(ctrl) {
    const pieces = [normText(ctrl)];
    if (ctrl.parentElement) pieces.push(normText(ctrl.parentElement));
    if (ctrl.parentElement?.parentElement) {
      const gp = ctrl.parentElement.parentElement;
      const gpTag = tagOf(gp);
      if (gpTag === "label" || gpTag === "div" || gpTag === "tr" || gpTag === "li") {
        pieces.push(normText(gp));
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

  async function selectGpuAndHighMemInDialog(dlg, gpu, highMem, opts = {}) {
    const targetGpu = String(gpu || "A100").toUpperCase();
    const allowHighMem = HIGH_MEM_GPUS.has(targetGpu);
    const wantHighMem = allowHighMem && Boolean(highMem);
    const gpuRegex = new RegExp(`\\b${targetGpu}\\b`, "i");

    let selectedGpu = false;

    // Strategy 1: Modern Colab radio buttons (md-radio / mwc-radio / paper-radio-button / input[type=radio] / role=radio)
    const radios = deepQueryAll(dlg, (el) => {
      const tag = tagOf(el);
      const role = typeof el.getAttribute === "function" ? el.getAttribute("role") : "";
      const type = typeof el.getAttribute === "function" ? String(el.getAttribute("type") || "").toLowerCase() : "";
      return (
        tag === "md-radio" ||
        tag === "mwc-radio" ||
        tag === "paper-radio-button" ||
        (tag === "input" && type === "radio") ||
        role === "radio"
      );
    });

    for (const r of radios) {
      const ctx = labelContextForControl(r);
      if (!gpuRegex.test(ctx)) continue;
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

    // Strategy 2: Legacy <select> / <md-outlined-select> dropdown fallback
    if (!selectedGpu) {
      const selects = deepQueryAll(dlg, (el) => {
        const tag = tagOf(el);
        return tag === "select" || tag === "md-outlined-select" || tag === "mwc-select";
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
              try { sel.dispatchEvent(new Ev("change", { bubbles: true })); } catch {}
            }
          } else {
            clickEl(sel);
            await humanPause({ minDelayMs: Math.min(opts.minDelayMs ?? 400, 400), maxDelayMs: Math.min(opts.maxDelayMs ?? 800, 800) });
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

    // Click Save button
    const saveBtn = findButtonsIn(dlg).find((b) => SAVE_BTN_RE.test(normText(b)) && !isDisabledEl(b));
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

  async function clickConnectAndMonitor(doc = globalScope.document, loc = globalScope.location, opts = {}) {
    const timeoutMs = typeof opts.connectTimeoutMs === "number" ? opts.connectTimeoutMs : 75000;
    const pollMs = typeof opts.pollMs === "number" ? opts.pollMs : 1500;

    const gateBefore = detectHumanAttentionRequired(doc, loc);
    if (gateBefore.needed) {
      return { ok: false, reason: "needs_human_attention", message: gateBefore.detail };
    }

    const capBefore = detectCapacityDialog(doc);
    if (capBefore.capacityMissed) {
      return { ok: false, reason: "capacity_unavailable", message: `检测到缺卡弹窗（已点击 ${capBefore.clickedButton || "取消"}）` };
    }

    if (!isAlreadyConnected(doc)) {
      const connectBtn = deepQueryAll(doc, (el) => {
        const tag = tagOf(el);
        const id = String(el.id || "").toLowerCase();
        if (tag === "colab-connect-button" || id === "connect") return true;
        if (tag === "button" || tag === "md-text-button" || tag === "md-filled-button") {
          return /^(connect|reconnect|连接|重新连接|接続)$/i.test(normText(el));
        }
        return false;
      }).find(isVisible);

      if (connectBtn) {
        clickEl(connectBtn);
      }
    }

    const deadline = Date.now() + timeoutMs;
    while (Date.now() <= deadline) {
      const gate = detectHumanAttentionRequired(doc, loc);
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

    // 1. Immediate circuit-breaker check BEFORE touching anything
    const gate0 = detectHumanAttentionRequired(doc, loc);
    if (gate0.needed) {
      return { ok: false, reason: "needs_human_attention", message: gate0.detail };
    }

    // Dismiss any leftover capacity dialog safely (Cancel only)
    detectCapacityDialog(doc);

    // 2. Open Change runtime type dialog
    const dlg = await openChangeRuntimeDialog(doc, opts);
    if (!dlg) {
      const gateAfter = detectHumanAttentionRequired(doc, loc);
      if (gateAfter.needed) {
        return { ok: false, reason: "needs_human_attention", message: gateAfter.detail };
      }
      return {
        ok: false,
        reason: "dialog_not_opened",
        message: "未能打开 Colab 运行时类型设置弹窗（页面可能仍在加载），下轮将重试。",
      };
    }

    // 3. Select target GPU & guarded High-RAM toggle
    const selRes = await selectGpuAndHighMemInDialog(dlg, params.gpu || "A100", Boolean(params.highMem), {
      ...opts,
      doc,
    });
    if (!selRes.ok) {
      return selRes;
    }

    // 4. Click Connect and monitor for connection / capacity / human gate
    const connRes = await clickConnectAndMonitor(doc, loc, opts);
    return {
      ...connRes,
      targetGpu: selRes.targetGpu,
      highMemApplied: selRes.highMemApplied,
    };
  }

  const api = {
    deepQueryAll,
    detectHumanAttentionRequired,
    detectCapacityDialog,
    confirmTerminateSessionDialogIfPresent,
    isAlreadyConnected,
    openChangeRuntimeDialog,
    selectGpuAndHighMemInDialog,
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
