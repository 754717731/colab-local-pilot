"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch {} },
    del(k) { try { localStorage.removeItem(k); } catch {} },
  };
  const SVGNS = "http://www.w3.org/2000/svg";
  const el = (tag, props = {}, ...children) => {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "attrs") for (const [a, b] of Object.entries(v)) node.setAttribute(a, b);
      else if (k === "dataset") Object.assign(node.dataset, v);
      else if (k === "style") node.style.cssText = v;
      else node[k] = v;
    }
    for (const c of children) if (c != null && c !== false) node.append(c);
    return node;
  };
  const sv = (tag, attrs = {}, text) => {
    const node = document.createElementNS(SVGNS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    if (text != null) node.textContent = text;
    return node;
  };
  const replaceKeepingFocus = (container, children) => {
    const key = container.contains(document.activeElement) ? document.activeElement.dataset.key : undefined;
    container.replaceChildren(...children);
    if (key !== undefined) [...container.querySelectorAll("[data-key]")].find((n) => n.dataset.key === key)?.focus();
  };
  const icon = (html) => { const s = document.createElement("span"); s.innerHTML = html; return s.firstChild; };
  const fmt = (n, d = 2) => (n == null || Number.isNaN(n) ? "–" : Number(n).toLocaleString("zh-CN", { minimumFractionDigits: d, maximumFractionDigits: d }));
  const maskEmail = (email) => {
    if (!email || typeof email !== "string") return "";
    const s = email.trim();
    if (!s.includes("@")) return s;
    const [local, domain] = s.split("@", 2);
    if (local.includes("***")) return s;
    return `${local.slice(0, Math.min(2, local.length))}***@${domain}`;
  };
  const rel = (ms) => {
    if (ms == null || Number.isNaN(ms)) return "–";
    const s = Math.round((Date.now() - ms) / 1000);
    if (s < 5) return "刚刚";
    if (s < 60) return `${s} 秒前`;
    if (s < 3600) return `${Math.floor(s / 60)} 分钟前`;
    if (s < 86400) return `${Math.floor(s / 3600)} 小时前`;
    return `${Math.floor(s / 86400)} 天前`;
  };
  const dur = (sec) => {
    if (sec == null || Number.isNaN(sec)) return "–";
    const s = Math.max(0, Math.floor(sec));
    if (s < 60) return `${s} 秒`;
    if (s < 3600) return `${Math.floor(s / 60)} 分钟`;
    if (s < 2 * 86400) {
      const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
      return m ? `${h} 小时 ${m} 分钟` : `${h} 小时`;
    }
    return `${Math.floor(s / 86400)} 天`;
  };
  const when = (ms) => new Date(ms).toLocaleString("zh-CN", Math.abs(ms - Date.now()) < 6 * 86400e3
    ? { weekday: "short", hour: "2-digit", minute: "2-digit", hour12: false }
    : { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
  const estimated = () => el("span", { className: "estimated", textContent: "估算", title: "根据账号总耗点速度估算" });
  const withEstimate = (text, isEstimate) => (isEstimate ? [text, " ", estimated()] : [text]);
  const rateParts = (m) => (m?.rate == null ? ["–"] : withEstimate(`${fmt(m.rate)} 点/时`, m.rate_estimated));
  const bytes = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
  let pilotCsrfToken = "";
  const getJSON = async (url) => {
    const r = await fetch(url, { cache: "no-store" });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const data = await r.json();
    if (data && typeof data === "object") {
      const tok = data.csrf_token || data.pilot?.csrf_token;
      if (typeof tok === "string" && tok) pilotCsrfToken = tok;
    }
    return data;
  };
  const postJSON = async (url, body = {}, _retried = false) => {
    if (!pilotCsrfToken) {
      try { await getJSON("/api/state"); } catch {}
    }
    const headers = {
      "Content-Type": "application/json",
      "X-Colab-Pilot-Request": "1",
    };
    if (pilotCsrfToken) headers["X-Colab-Pilot-CSRF"] = pilotCsrfToken;
    const r = await fetch(url, {
      method: "POST",
      cache: "no-store",
      headers,
      body: JSON.stringify(body),
    });
    let data = null;
    try { data = await r.json(); } catch {}
    if (r.status === 403 && !_retried) {
      try {
        pilotCsrfToken = "";
        await getJSON("/api/state");
        if (pilotCsrfToken) return postJSON(url, body, true);
      } catch {}
    }
    if (!r.ok) {
      const msg = data?.error || `HTTP ${r.status}`;
      const err = new Error(msg);
      err.status = r.status;
      err.data = data;
      throw err;
    }
    return data ?? {};
  };
  const tildify = (p) => (p ?? "").replace(/^\/(Users|home)\/[^/]+/, "~");
  const num = (v) => (Math.abs(v) >= 1000 ? Number(v.toFixed(1)).toLocaleString("zh-CN") : String(Number(Number(v).toPrecision(4))));
  const shortDir = (p) => {
    const t = tildify(p).replace(/[\\/]$/, "");
    if (t.length <= 36) return t;
    const parts = t.split(/[\\/]/);
    return `…\\${parts.slice(-2).join("\\")}`;
  };
  const metricHint = (name) => {
    const low = String(name || "").toLowerCase();
    if (low.includes("loss") || low.includes("err") || low.includes("ppl") || low.includes("perplexity")) {
      return "（误差/困惑度类指标，数值越低代表模型训练越好）";
    }
    if (low.includes("acc") || low.includes("f1") || low.includes("auc") || low.includes("bleu") || low.includes("reward")) {
      return "（准确率/得分指标，数值越高代表效果越好）";
    }
    if (low === "lr" || low.includes("learning_rate")) {
      return "（学习率，控制每步参数更新幅度）";
    }
    return "（训练日志实时提取指标）";
  };

  const ICON = {
    copy: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="5" y="5" width="9" height="9" rx="1.5"/><path d="M11 5V3.5A1.5 1.5 0 009.5 2h-6A1.5 1.5 0 002 3.5v6A1.5 1.5 0 003.5 11H5"/></svg>',
    check: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M3 8.5l3 3 7-7" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    play: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M5 3.5l7 4.5-7 4.5z" stroke-linejoin="round"/></svg>',
    plus: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M8 3v10M3 8h10" stroke-linecap="round"/></svg>',
    stop: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="4" y="4" width="8" height="8" rx="1.5"/></svg>',
    file: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M4 1.5h5L12.5 5v9.5h-8.5z" stroke-linejoin="round"/><path d="M9 1.5V5h3.5"/></svg>',
    err: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="8" cy="8" r="6"/><path d="M8 5v3.5M8 11h.01" stroke-linecap="round"/></svg>',
    dot: '<svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor"><circle cx="8" cy="8" r="2.5"/></svg>',
    close: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 4l8 8M12 4l-8 8"/></svg>',
    chip: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="3.5" y="3.5" width="9" height="9" rx="1.5"/><path d="M6 1.5v2M10 1.5v2M6 12.5v2M10 12.5v2M1.5 6h2M1.5 10h2M12.5 6h2M12.5 10h2"/></svg>',
    clock: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="8" cy="8" r="6"/><path d="M8 4.5V8l2.5 1.5" stroke-linecap="round"/></svg>',
    terminal: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="1.5" y="2.5" width="13" height="11" rx="1.5"/><path d="M4.5 6.5l2 1.5-2 1.5M8 10h3.5" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    warn: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M8 1.5L15 14H1L8 1.5z" stroke-linejoin="round"/><path d="M8 6v3.5M8 11.5v.5" stroke-linecap="round"/></svg>',
    info: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="8" cy="8" r="6.25"/><path d="M8 7.5V11M8 5h.01" stroke-linecap="round"/></svg>',
    ok: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="8" cy="8" r="6.25"/><path d="M5.5 8.25l1.75 1.75 3.25-3.5" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    spinner: '<svg class="spinner" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M14 8a6 6 0 11-6-6"/></svg>',
    sun: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="8" cy="8" r="3"/><path d="M8 1v1.5M8 13.5V15M1 8h1.5M13.5 8H15M3 3l1 1M12 12l1 1M3 13l1-1M12 4l1-1" stroke-linecap="round"/></svg>',
    moon: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M13.5 9.5A5.5 5.5 0 016.5 2.5a5.5 5.5 0 107 7z" stroke-linejoin="round"/></svg>',
    monitor: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="1.5" y="2.5" width="13" height="9" rx="1.5"/><path d="M5 14h6"/></svg>',
  };
  const skel = (cls) => el("span", { className: `skeleton ${cls}`, attrs: { "aria-hidden": "true" } });
  const emptyState = (tag, ic, title, desc, ...more) => el(tag, { className: "empty" },
    ic ? el("div", { className: "empty-icon" }, icon(ic)) : null,
    el("div", { className: "empty-title", textContent: title }),
    desc ? el("div", { className: "empty-desc", textContent: desc }) : null, ...more);
  const MAC = /mac|iphone|ipad/i.test(navigator.userAgentData?.platform ?? navigator.platform ?? "");
  const shortcut = (key) => (MAC ? `⌘${key}` : `Ctrl ${key}`);
  for (const k of document.querySelectorAll("[data-shortcut-label]")) k.textContent = shortcut(k.dataset.shortcutLabel);

  /* ---------- 状态 ---------- */
  let state = null;
  let lastUsage = null;
  let lastEvents = [];
  let route = "overview";
  let measure = store.get("measure") === "balance" ? "balance" : "rate";
  let range = ["1h", "24h", "7d", "30d"].includes(store.get("range")) ? store.get("range") : "24h";
  let statusFilter = "all";
  let selectedLog = store.get("log");
  let selectedHistory = store.get("history");
  let selectedSession = null;
  let jumpToError = false;
  let selectedMetric = store.get("metric");

  /* ---------- 主题 ---------- */
  function applyTheme(t) {
    if (t === "light" || t === "dark") { document.documentElement.dataset.theme = t; store.set("theme", t); }
    else { delete document.documentElement.dataset.theme; store.del("theme"); t = "system"; }
    for (const b of document.querySelectorAll("[data-theme-choice]")) b.setAttribute("aria-pressed", String(b.dataset.themeChoice === t));
  }
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-theme-choice]");
    if (b) applyTheme(b.dataset.themeChoice);
  });

  /* ---------- 轻提示 ---------- */
  const TOAST_ICON = { success: ICON.ok, error: ICON.err, warning: ICON.warn, info: ICON.info };
  function toast(title, { description, tone = "default", code = false, action, duration = 4000 } = {}) {
    const box = $("toaster");
    const dismiss = () => {
      clearTimeout(timer);
      if (!node.isConnected || node.classList.contains("leaving")) return;
      node.classList.add("leaving");
      setTimeout(() => node.remove(), 160);
    };
    const node = el("div", { className: `toast ${tone}`, attrs: tone === "error" ? { role: "alert" } : {} },
      TOAST_ICON[tone] ? el("span", { className: "toast-icon" }, icon(TOAST_ICON[tone])) : null,
      el("div", { className: "toast-body" },
        el("div", { className: "toast-title", textContent: title }),
        description ? el("div", { className: `toast-desc${code ? " code" : ""}`, textContent: description }) : null),
      action ? el("button", { className: "btn sm toast-action", type: "button", textContent: action.label, onclick: () => { dismiss(); action.run(); } }) : null,
      el("button", { className: "toast-close", type: "button", innerHTML: ICON.close, onclick: dismiss, attrs: { "aria-label": "关闭通知" } }));
    let timer = setTimeout(dismiss, duration);
    node.addEventListener("pointerenter", () => clearTimeout(timer));
    node.addEventListener("pointerleave", () => { clearTimeout(timer); timer = setTimeout(dismiss, 2000); });
    node.addEventListener("focusin", () => clearTimeout(timer));
    box.append(node);
    while (box.children.length > 3) box.firstElementChild.remove();
    return dismiss;
  }
  const copyFailed = () => toast("无法自动复制", { tone: "error", description: "浏览器拦截了剪贴板权限，请手动选中命令复制。" });

  /* ---------- 复制按钮 ---------- */
  function flashCheck(btn, restore) { btn.innerHTML = ICON.check; setTimeout(() => (btn.innerHTML = restore), 1200); }
  for (const btn of document.querySelectorAll(".copy")) btn.innerHTML = ICON.copy;
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest(".copy");
    if (!btn) return;
    const text = btn.parentElement.querySelector("code").textContent;
    try { await navigator.clipboard.writeText(text); } catch { copyFailed(); return; }
    flashCheck(btn, ICON.copy);
    toast("已复制到剪贴板", { tone: "success", description: text, code: true });
  });
  const copyCommand = (cmd, label, key) => el("button", { className: "btn sm copy-cmd", type: "button", title: cmd, dataset: { cmd, label, key } },
    icon(ICON.copy), el("span", { textContent: label }));
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest(".copy-cmd");
    if (!btn) return;
    try { await navigator.clipboard.writeText(btn.dataset.cmd); } catch { copyFailed(); return; }
    btn.classList.add("done");
    btn.replaceChildren(icon(ICON.check), el("span", { textContent: "已复制" }));
    setTimeout(() => { btn.classList.remove("done"); btn.replaceChildren(icon(ICON.copy), el("span", { textContent: btn.dataset.label })); }, 1500);
    toast("命令已复制", { tone: "success", description: btn.dataset.cmd, code: true });
  });
  const snippet = (cmd, label = "复制命令", key = cmd) => el("div", { className: "snippet" },
    el("code", { textContent: cmd, title: cmd }),
    el("button", { className: "btn icon copy", type: "button", innerHTML: ICON.copy, dataset: { key, tooltip: label }, attrs: { "aria-label": label } }));

  /* ---------- 路由 ---------- */
  const ROUTES = ["overview", "sessions", "logs", "history", "settings"];
  const ROUTE_TITLES = {
    overview: "总览大屏",
    sessions: "云端显卡",
    logs: "训练日志",
    history: "执行历史",
    settings: "设置与状态",
  };
  const sessionHref = (endpoint) => `#/${route}?session=${encodeURIComponent(endpoint)}`;
  function onRoute() {
    const r = (location.hash.match(/^#\/(\w+)/) || [])[1];
    const next = ROUTES.includes(r) ? r : "overview";
    const param = new URLSearchParams(location.hash.split("?")[1] ?? "").get("session");
    const pageChanged = next !== route || !state;
    route = next;
    if (pageChanged) {
      for (const p of document.querySelectorAll("[data-page]")) p.hidden = p.dataset.page !== route;
      for (const a of document.querySelectorAll("[data-route]")) {
        if (a.dataset.route === route) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
      }
      $("app").classList.remove("nav-open");
      window.scrollTo(0, 0);
    }
    setDrawer(param);
    updateTitle();
    if (pageChanged) tick(true);
  }
  window.addEventListener("hashchange", onRoute);

  /* ---------- 侧边栏 ---------- */
  const phone = window.matchMedia("(max-width: 900px)");
  function syncSidebar() {
    const open = phone.matches ? $("app").classList.contains("nav-open") : document.documentElement.dataset.sidebar !== "collapsed";
    $("menu-btn").setAttribute("aria-expanded", String(open));
  }
  function toggleSidebar() {
    if (phone.matches) $("app").classList.toggle("nav-open");
    else {
      const collapsed = document.documentElement.dataset.sidebar !== "collapsed";
      if (collapsed) { document.documentElement.dataset.sidebar = "collapsed"; store.set("sidebar", "collapsed"); }
      else { delete document.documentElement.dataset.sidebar; store.del("sidebar"); }
    }
    syncSidebar();
  }
  $("menu-btn").addEventListener("click", toggleSidebar);
  $("scrim").addEventListener("click", () => { $("app").classList.remove("nav-open"); syncSidebar(); });
  phone.addEventListener("change", syncSidebar);
  new MutationObserver(syncSidebar).observe($("app"), { attributes: true, attributeFilter: ["class"] });
  syncSidebar();
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && $("app").classList.contains("nav-open")) { $("app").classList.remove("nav-open"); return; }
    if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "b" && !selectedSession) {
      e.preventDefault();
      toggleSidebar();
    }
  });

  const STATUS = {
    busy: ["运行中", "正在执行计算任务"],
    running: ["运行中", "脱机训练 / 后台计算运行中"],
    idle: ["空闲中", "未跑任务但仍在计费"],
    orphan: ["孤儿机", "CLI 未记录但云端仍在计费"],
    gone: ["已释放", "已关闭停机"],
    unknown: ["等待同步", "尚未拉取云端列表"],
    stopping: ["释放中", "已发停机指令，等待云端确认"],
  };
  const WATCH_STATE = {
    idle: ["未运行", "gone"],
    initializing: ["正在启动蹲卡进程", "busy"],
    dry_run_ok: ["干跑自检通过", "ok"],
    watching: ["正在温和蹲卡", "busy"],
    requesting: ["正在尝试申请显卡", "busy"],
    reconciling: ["超时核验服务端状态中", "warn"],
    timeout_retry: ["单次响应超时将重试", "warn"],
    verifying_gpu: ["正在核验物理显卡型号", "busy"],
    gpu_acquired: ["🎉 已成功抢到并收编真卡！", "ok"],
    executing: ["云端执行脚本中", "busy"],
    stopping: ["自动退卡中", "stopping"],
    waiting_backoff: ["防封号随机等待中", "warn"],
    rate_limited: ["429 限流退避中", "warn"],
    capacity_unavailable: ["目标显卡暂缺", "warn"],
    downgrade_rejected: ["防降级止损 · 已秒退错误卡等待重试", "warn"],
    entitlement_fallback: ["权限不足切换备选卡", "warn"],
    entitlement_aborted: ["账号无该卡型权限", "bad"],
    risk_control_aborted: ["触发风控熔断已停机", "bad"],
    auth_error: ["授权失效已停机", "bad"],
    error: ["蹲卡异常退出", "bad"],
    cancelled: ["已手动停止蹲卡", "gone"],
    completed: ["蹲卡与执行已顺利结束", "ok"],
    completed_with_error: ["执行结束但脚本返回报错", "bad"],
    max_attempts_reached: ["已达最大尝试次数安全退出", "gone"],
    dispatched: ["已下发至主机 Chrome 信箱", "busy"],
    opening_tab: ["主机 Chrome 打开受控标签页", "busy"],
    warming_t4: ["主机 Chrome 正在 T4 暖机", "busy"],
    selecting_gpu: ["主机 Chrome 正在选卡连接", "busy"],
    connecting: ["主机 Chrome 正在连接显卡", "busy"],
    connected: ["主机已连上 · 正在自动收编", "ok"],
    waiting_random: ["主机防封号 2~3 分钟随机等待", "warn"],
    needs_human_attention: ["⚠️ 主机遇验证已停机护号", "bad"],
    exhausted: ["主机已达最大尝试次数收工", "gone"],
  };
  const LIVE = new Set(["busy", "running", "idle", "orphan", "stopping"]);
  const hardware = (s) => [s.accelerator === "NONE" ? "CPU" : s.accelerator, s.machine_shape === "HIGH_RAM" ? "高内存" : null].filter(Boolean).join(" · ");
  const baseName = (p) => (p ?? "").split(/[\\/]/).pop();
  const lastRun = (s) => (s.last_execution?.time ? Date.parse(s.last_execution.time.replace(" ", "T")) : null);
  const statusPill = (status) => el("span", { className: `status ${status}` }, el("span", { className: "d" }), (STATUS[status] ?? [status])[0]);

  function renderApiNotice(api, pilot) {
    const auth = pilot?.auth ?? {};
    const issue = auth.issue_kind;
    const failing = api.enabled && (api.error || issue === "missing_scope" || issue === "not_bound");
    for (const n of document.querySelectorAll(".api-notice")) {
      n.hidden = !failing;
      if (!failing) continue;
      const titleEl = n.querySelector(".notice-title");
      const bodyEl = n.querySelector(".notice-body");
      const actEl = n.querySelector(".notice-actions");
      actEl.replaceChildren();

      if (issue === "missing_scope") {
        const acct = auth.masked_email ? `（已绑定账号 ${maskEmail(auth.masked_email)}）` : "";
        titleEl.textContent = `需要补全 Google Colab 授权权限${acct}`;
        bodyEl.textContent =
          "原因：上次在 Google 授权页面没有勾选「全选 (Select all)」，Google 只发了基础邮箱权限（缺少 colaboratory 核心权限），所以云端算力接口返回了 401 Unauthorized。\n" +
          "解决步骤：复制下方命令在终端运行 → 在主号浏览器打开链接 → 务必勾选【全选 (Select all)】再点继续 → 粘贴授权码回车。完成后本页面将在 10 秒内自动同步算力点，无需重启面板！";
        actEl.hidden = false;
        actEl.append(snippet("colab-pilot login", "复制重新授权命令", "reauth-login"));
      } else if (issue === "not_bound") {
        titleEl.textContent = "尚未绑定 Google Colab 主号";
        bodyEl.textContent = "请在终端运行下方命令完成一次性跨设备授权（在主号浏览器勾选「全选」），授权完成后本面板自动开始同步真实算力。";
        actEl.hidden = false;
        actEl.append(snippet("colab-pilot login", "复制授权命令", "first-login"));
      } else {
        titleEl.textContent = api.updated_at
          ? `暂时连不上 Google Colab，当前展示 ${rel(Date.parse(api.updated_at))} 的缓存数据`
          : "暂时未能连接到 Google Colab";
        bodyEl.textContent = `将在 ${Math.round(api.next_poll_in ?? 0)} 秒后自动重试（若代理未开启请先确认 127.0.0.1:7897 在线）。详情：${api.error}`;
        actEl.hidden = true;
      }
    }
  }

  let favicon = null;
  fetch("/favicon.svg?v=6").then((r) => r.text()).then((t) => { favicon = t; updateTitle(); }).catch(() => {});
  let iconKey = "";
  function updateTitle() {
    const items = state?.insights?.attention ?? [];
    const page = `${ROUTE_TITLES[route] ?? "总览"} · Colab 算力监控`;
    document.title = items.length ? `(${items.length}) ${page}` : page;
    const tone = items.some((a) => a.severity === "critical") ? "#e5484d" : items.length ? "#f5a524" : "";
    if (!favicon || tone === iconKey) return;
    iconKey = tone;
    const svg = tone ? favicon.replace("</svg>", `<circle cx="52" cy="12" r="12" fill="${tone}" stroke="#fff" stroke-width="3"/></svg>`) : favicon;
    document.querySelector('link[rel="icon"]').href = `data:image/svg+xml,${encodeURIComponent(svg)}`;
  }

  function renderShell() {
    const api = state.api;
    const pilot = state.pilot ?? {};
    const auth = pilot.auth ?? {};
    renderApiNotice(api, pilot);
    updateTitle();

    const live = state.sessions.filter((s) => LIVE.has(s.status));
    const orphans = live.filter((s) => s.status === "orphan").length;
    const navS = $("nav-sessions");
    navS.hidden = live.length === 0;
    navS.textContent = String(live.length);
    navS.classList.toggle("hot", orphans > 0);
    const navL = $("nav-logs");
    navL.hidden = state.logs.length === 0;
    navL.textContent = String(state.logs.length);

    const checked = api.updated_at ? rel(Date.parse(api.updated_at)) : "尚未同步";
    let cls = "dot", title, sub;
    if (!api.enabled) {
      title = "离线只读模式";
      sub = "当前以 --no-api 启动，仅读取本机日志与历史";
    } else if (auth.issue_kind === "missing_scope") {
      cls = "dot warn";
      title = "待补全 Colab 授权权限";
      sub = "漏勾「全选」复选框 · 终端运行 colab-pilot login 后自动恢复";
    } else if (auth.issue_kind === "not_bound") {
      cls = "dot warn";
      title = "未绑定 Colab 主号";
      sub = "请运行 colab-pilot login 完成一次性授权";
    } else if (api.error) {
      cls = "dot bad";
      title = "云端连接异常";
      sub = `${Math.round(api.next_poll_in ?? 0)} 秒后自动重试`;
    } else {
      cls = "dot ok";
      title = "已连接主号 · 实时同步";
      sub = `最近刷新 ${checked} · 每 ${Math.round(api.interval)} 秒更新 · 自动续期已开启`;
    }
    $("conn-dot").className = cls;
    $("conn-title").textContent = title;
    $("conn-sub").textContent = sub;
    $("conn").title = api.error ?? `${title} · ${sub}`;

    const pill = $("acct-pill");
    if (auth.masked_email) {
      pill.hidden = false;
      pill.textContent = `主号 ${maskEmail(auth.masked_email)}`;
      pill.title = auth.auto_refresh_enabled ? "已开启 refresh_token 静默续期，重启电脑免重登" : "已绑定主号";
    } else {
      pill.hidden = true;
    }

    const sleepPill = $("sleep-pill");
    if (sleepPill) {
      const ls = pilot.lazy_sleep ?? {};
      const thr = ls.idle_threshold_sec ?? 180;
      sleepPill.textContent = ls.stay_awake_active
        ? "⚡ 智能休眠已启用（当前有活跃巡逻保持在线）"
        : "⚡ 智能休眠省流已启用（关页零流量）";
      sleepPill.title = `关闭页面超过 ${thr} 秒且无蹲卡/自动断电巡逻/脱机任务时自动零流量休眠；已毫秒唤醒 ${ls.wake_count ?? 0} 次`;
    }

    const hostPill = $("host-pill");
    if (hostPill) {
      const hr = pilot.host_relay ?? {};
      const online = Boolean(hr.host_online);
      hostPill.className = `host-pill ${online ? "online" : "offline"}`;
      if (online) {
        const hbRel = hr.heartbeat_at ? rel(Date.parse(hr.heartbeat_at)) : "刚刚";
        const hostVer = hr.extension_version ? ` v${hr.extension_version}` : "";
        const otaVer = hr.ota_published_version;
        const otaNote = (otaVer && hr.extension_version && otaVer !== hr.extension_version)
          ? `（云端已发布 v${otaVer}，待自动热更新）`
          : (hr.ota_up_to_date ? "（OTA 最新）" : "");
        const pinShort = hr.pinned_notebook_short || null;
        const pinTag = pinShort ? ` · 📌 ${pinShort}` : "";
        const pinTitle = pinShort
          ? `已绑定自动挂盘启动本 ${pinShort}`
          : "待首次自动捕获挂盘启动本";
        hostPill.textContent = `🟢 主机助手在线${hostVer}${pinTag}`;
        hostPill.title = `主机真 Chrome 已连通私人加密信箱（${hr.chrome_ua_short || "Chrome"}${hostVer}${otaNote} · ${pinTitle} · 最近心跳 ${hbRel}）· 点击发送自检`;
      } else {
        hostPill.textContent = "⚪ 主机助手待装载（点此查看傻瓜包路径）";
        hostPill.title = `主机傻瓜安装包路径：${hr.bundle_dir || "D:\\Orca-main\\主机代开卡一键安装包"}（点击复制路径）`;
      }
    }

    for (const v of document.querySelectorAll(".app-version-only")) {
      v.textContent = `Colab Local Pilot v${pilot.version ?? "4.8.1"} · 内核 v${state.version} · 全中文隔离版`;
    }
  }

  /* ---------- 蹲卡状态卡片、按钮、模态框与抢卡成功提醒 ---------- */
  const GPU_SIM_SPECS = {
    A100: { gpu_name: "NVIDIA A100-SXM4-40GB", memory_mib: 40960 },
    H100: { gpu_name: "NVIDIA H100 80GB HBM3", memory_mib: 81559 },
    L4: { gpu_name: "NVIDIA L4", memory_mib: 23034 },
    T4: { gpu_name: "Tesla T4", memory_mib: 15360 },
    G4: { gpu_name: "NVIDIA RTX PRO / G4", memory_mib: 24576 },
  };
  const HIGH_MEM_SUPPORTED_GPUS = new Set(["T4", "A100"]);
  const HIGH_MEM_GUARDED_HINT = "已自动关闭：H100 / L4 / G4 默认自带固定大内存，不支持额外勾选高内存（仅 A100 与 T4 区分高低内存档）。";
  const HIGH_MEM_NORMAL_HINT = "仅 A100 与 T4 区分高低内存档；若同时设置了 L4 备选卡，降级到 L4 时后台也会自动去勾防报错。";
  let selectedWatchGpu = store.get("watch_gpu") || "A100";
  if (!GPU_SIM_SPECS[selectedWatchGpu]) selectedWatchGpu = "A100";
  let selectedWatchChannel = store.get("watch_channel") || "host_chrome";
  if (!["host_chrome", "local_cli"].includes(selectedWatchChannel)) selectedWatchChannel = "host_chrome";
  let a100HighMemUserTouched = false;
  let watchNotifyWeb = store.get("watch_notify_web") !== "0";
  let watchNotifyDesktop = store.get("watch_notify_desktop") !== "0";
  let seenAcquiredId = store.get("watch_seen_acquired_id") || null;
  let seenHostHumanAlertId = null;
  let initialWatcherChecked = false;
  let watchActionBusy = false;

  const currentWatcher = () => state?.watcher ?? state?.pilot?.watcher ?? state?.pilot?.watch ?? null;
  const currentHostRelay = () => state?.pilot?.host_relay ?? null;
  const effectiveActiveJob = () => {
    const hr = currentHostRelay();
    if (hr?.active) {
      return {
        source: "host_chrome",
        running: true,
        pid: null,
        state: hr.state || "dispatched",
        requested_gpu: hr.target_gpu || "A100",
        current_target_gpu: hr.target_gpu || "A100",
        fallback_gpu: null,
        high_mem: Boolean(hr.high_mem),
        effective_high_mem: Boolean(hr.high_mem),
        warm_t4_first: Boolean(hr.warm_t4_first),
        min_interval_sec: hr.min_interval_sec ?? 120,
        max_interval_sec: hr.max_interval_sec ?? 180,
        attempt: hr.attempt ?? 0,
        max_attempts: hr.max_attempts ?? 30,
        next_wait_sec: hr.next_wait_sec,
        next_attempt_at: hr.next_attempt_at,
        last_message: hr.last_message,
        assigned_gpu: hr.assigned_gpu || null,
        session: hr.adopted_session || null,
        nvidia_smi: hr.nvidia_smi || null,
        acquired_event_id: hr.acquired_event_id || null,
        acquired_at: hr.acquired_at || null,
        updated_at: hr.heartbeat_at || null,
        desktop_notify: hr.desktop_notify !== false,
      };
    }
    const w = currentWatcher();
    if (w) return { ...w, source: "local_cli" };
    return null;
  };

  function playAcquiredChime() {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return false;
      const ctx = new AudioCtx();
      const now = ctx.currentTime;
      const notes = [
        [880, 0.0, 0.16, 0.14],
        [1174.66, 0.13, 0.22, 0.16],
        [1567.98, 0.28, 0.38, 0.15],
      ];
      for (const [freq, start, len, peak] of notes) {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = "triangle";
        osc.frequency.setValueAtTime(freq, now + start);
        gain.gain.setValueAtTime(0.0001, now + start);
        gain.gain.exponentialRampToValueAtTime(peak, now + start + 0.025);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + start + len);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(now + start);
        osc.stop(now + start + len + 0.03);
      }
      setTimeout(() => { try { ctx.close(); } catch {} }, 1200);
      return true;
    } catch {
      return false;
    }
  }

  function formatCountdown(nextAttemptAt) {
    if (!nextAttemptAt) return null;
    const ms = Date.parse(nextAttemptAt) - Date.now();
    if (Number.isNaN(ms) || ms <= 0) return "即将发起下一轮询问…";
    const s = Math.ceil(ms / 1000);
    const m = Math.floor(s / 60), rem = s % 60;
    return `距离下次温和询问还有 ${m > 0 ? `${m} 分 ${String(rem).padStart(2, "0")} 秒` : `${rem} 秒`}`;
  }

  function syncBodyModalLock() {
    const anyOpen = !$("watch-modal").hidden || !$("acquired-modal").hidden
      || !$("job-modal").hidden || !$("stop-modal").hidden;
    document.body.classList.toggle("modal-open", anyOpen);
  }

  function syncHighMemControl(gpu, { applyA100Default = false } = {}) {
    const g = String(gpu || selectedWatchGpu || "A100").toUpperCase();
    const supported = HIGH_MEM_SUPPORTED_GPUS.has(g);
    const cb = $("watch-high-mem");
    const box = $("watch-high-mem-box");
    const sub = $("watch-high-mem-sub");
    const hint = $("watch-high-mem-hint");
    if (!cb) return;
    if (!supported) {
      cb.checked = false;
      cb.disabled = true;
      if (box) box.classList.add("is-disabled");
      if (sub) sub.textContent = `${g} 自带固定大内存，已自动关闭高内存选项`;
      if (hint) {
        hint.textContent = HIGH_MEM_GUARDED_HINT;
        hint.classList.add("is-guarded");
      }
    } else {
      cb.disabled = false;
      if (applyA100Default && g === "A100" && !a100HighMemUserTouched) {
        cb.checked = true;
      }
      if (box) box.classList.remove("is-disabled");
      if (sub) sub.textContent = "适合大数据集与大模型加载（选 A100 时默认勾选；仅 A100 / T4 可选）";
      if (hint) {
        hint.textContent = HIGH_MEM_NORMAL_HINT;
        hint.classList.remove("is-guarded");
      }
    }
    syncWarmT4Control(g);
  }

  function syncWarmT4Control(gpu) {
    const g = String(gpu || selectedWatchGpu || "A100").toUpperCase();
    const cb = $("watch-warm-t4");
    const sub = $("watch-warm-t4-sub");
    if (!cb) return;
    if (g === "T4") {
      cb.checked = false;
      cb.disabled = true;
      if (sub) sub.textContent = "当前目标本身就是 T4，已自动跳过暖机步骤。";
    } else {
      cb.disabled = false;
      if (sub) sub.textContent = `先在同标签页快速连接 T4 暖机 35～50 秒，再热切换至 ${g}（遇终止确认弹窗自动点确定）。`;
    }
  }

  function selectWatchChannel(ch) {
    selectedWatchChannel = ch === "local_cli" ? "local_cli" : "host_chrome";
    store.set("watch_channel", selectedWatchChannel);
    for (const card of document.querySelectorAll("#watch-channel-grid .channel-card")) {
      card.setAttribute("aria-checked", String(card.dataset.channel === selectedWatchChannel));
    }
    const extras = $("wm-host-extras");
    if (extras) extras.hidden = selectedWatchChannel !== "host_chrome";
    const fb = $("watch-fallback");
    if (fb) fb.disabled = selectedWatchChannel === "host_chrome";
    renderWatchModalState(effectiveActiveJob());
  }

  function selectWatchGpu(gpu, { applyA100Default = true } = {}) {
    selectedWatchGpu = GPU_SIM_SPECS[gpu] ? gpu : "A100";
    store.set("watch_gpu", selectedWatchGpu);
    for (const card of document.querySelectorAll("#watch-gpu-grid .gpu-card")) {
      card.setAttribute("aria-checked", String(card.dataset.gpu === selectedWatchGpu));
    }
    const fb = $("watch-fallback");
    if (fb && fb.value === selectedWatchGpu) fb.value = "";
    syncHighMemControl(selectedWatchGpu, { applyA100Default });
  }

  function renderWatchModalState(watcher) {
    const hr = currentHostRelay();
    const hostRunning = Boolean(hr?.active);
    const localRunning = Boolean(currentWatcher()?.running);
    const running = hostRunning || localRunning;
    const activeBox = $("watch-modal-active");
    activeBox.hidden = !running;
    if (running) {
      const target = hostRunning
        ? (hr.target_gpu || "A100")
        : (watcher?.current_target_gpu || watcher?.requested_gpu || "GPU");
      const att = hostRunning ? (hr.attempt ?? 0) : (watcher?.attempt ?? 0);
      const maxAtt = hostRunning ? (hr.max_attempts ?? 30) : (watcher?.max_attempts ?? 30);
      const prefix = hostRunning ? "🌟 主机真 Chrome 正在代开" : "⏳ 本机命令行正在蹲守";
      $("wm-active-title").textContent = `${prefix} ${target}（第 ${att}/${maxAtt} 轮）`;
      $("wm-active-desc").textContent = (hostRunning ? hr.last_message : watcher?.last_message)
        || "正在温和轮询中；停止仅结束等待循环，绝不影响云端在线显卡。";
    }
    const offlineTip = $("wm-host-offline-tip");
    if (offlineTip) {
      offlineTip.hidden = selectedWatchChannel !== "host_chrome" || Boolean(hr?.host_online);
    }
    const badge = $("wm-host-channel-badge");
    if (badge) {
      badge.textContent = hr?.host_online
        ? (hr?.pinned_notebook_short ? `🟢 主机在线 · 📌已绑自动挂盘本` : "🟢 主机在线 · 强烈推荐 · 0风控")
        : "强烈推荐 · 0风控 · 绕过命令行503缺陷";
    }
    const chDesc = $("wm-host-channel-desc");
    if (chDesc) {
      const pinNote = hr?.pinned_notebook_short
        ? `（📌 已绑定固定自动挂盘启动本 ${hr.pinned_notebook_short}，新卡开机自动挂好 /content/drive）`
        : "";
      chDesc.textContent = `通过私人加密 GitHub 孤儿信箱通知主机原装 Chrome 真人节奏开卡，成功后自动收编为本机受控会话并跑 nvidia-smi 验真卡！${pinNote}`;
    }
    const submitBtn = $("watch-submit-btn");
    submitBtn.disabled = running || watchActionBusy;
    if (running) {
      submitBtn.textContent = hostRunning ? "主机 Chrome 正在代开中" : "后台已有蹲卡运行中";
    } else if (watchActionBusy) {
      submitBtn.textContent = "正在下发指令…";
    } else {
      submitBtn.textContent = selectedWatchChannel === "host_chrome"
        ? "🌟 通知主机 Chrome 安全代开卡"
        : "🎯 开始本机命令行蹲卡";
    }
  }

  function openWatchModal() {
    hideTip();
    $("watch-form-error").hidden = true;
    $("watch-form-error").textContent = "";
    const hr = currentHostRelay();
    if (hr?.host_online) {
      selectedWatchChannel = "host_chrome";
    }
    selectWatchChannel(selectedWatchChannel);
    selectWatchGpu(selectedWatchGpu, { applyA100Default: true });
    $("watch-notify-web").checked = watchNotifyWeb;
    $("watch-notify-desktop").checked = watchNotifyDesktop;
    renderWatchModalState(effectiveActiveJob());
    $("watch-modal-scrim").hidden = false;
    $("watch-modal").hidden = false;
    syncBodyModalLock();
    $("watch-modal").focus();
  }

  function closeWatchModal() {
    if ($("watch-modal").hidden) return;
    $("watch-modal").hidden = true;
    $("watch-modal-scrim").hidden = true;
    syncBodyModalLock();
  }

  function openAcquiredModal(info, { simulated = false } = {}) {
    closeWatchModal();
    const gpu = (info.assigned_gpu || info.requested_gpu || "A100").toUpperCase();
    const smi = info.nvidia_smi || {};
    const gpuName = smi.gpu_name || GPU_SIM_SPECS[gpu]?.gpu_name || `NVIDIA ${gpu}`;
    const memMib = smi.memory_mib ?? GPU_SIM_SPECS[gpu]?.memory_mib;
    const vramText = typeof memMib === "number" && memMib > 0
      ? `${memMib.toLocaleString("zh-CN")} MiB（约 ${(memMib / 1024).toFixed(1)} GB）`
      : "以云端 nvidia-smi 为准";
    const sess = info.session || `pilot-${gpu.toLowerCase()}-ready`;

    $("acquired-sim-badge").hidden = !simulated;
    $("acquired-title").textContent = `🎉 已成功抢到真 ${gpu} 显卡！`;
    $("acquired-sub").textContent = simulated
      ? "这是抢到真卡后的置顶庆祝弹窗预览（未连接云端、未消耗算力点），真实蹲卡成功时会以同样方式第一时间叫醒你。"
      : "已通过 nvidia-smi 物理显卡核验，确认不是降级假卡，现在可以直接开工运行训练！";
    $("acquired-gpu-name").textContent = gpuName;
    $("acquired-vram").textContent = vramText;
    $("acquired-session").textContent = sess;

    const cmds = [
      [`colab-pilot status -s ${sess}`, "复制状态核验命令"],
      [`colab-pilot colab exec -s ${sess} -f train.py`, "复制运行脚本命令"],
    ];
    $("acquired-cmd-list").replaceChildren(
      ...cmds.map(([cmd, lbl]) => snippet(cmd, lbl, `acq|${cmd}`))
    );

    const soundPlayed = watchNotifyWeb ? playAcquiredChime() : false;
    let browserNotified = false;
    if (watchNotifyDesktop && canNotify() && Notification.permission === "granted") {
      try {
        new Notification(`🎉 已成功抢到真 ${gpu} 显卡！`, {
          body: `${gpuName} · ${vramText} · 会话 ${sess}${simulated ? "（模拟预览）" : ""}`,
          icon: "/icon.svg",
          tag: info.acquired_event_id || `sim-${gpu}`,
        });
        browserNotified = true;
      } catch {}
    }

    const parts = [
      soundPlayed ? "🔊 已播放双音提示音" : "🔇 提示音已静音或被浏览器暂停",
      browserNotified ? "🖥️ 已推送浏览器系统通知" : (canNotify() && Notification.permission !== "granted" ? "💡 在设置中允许浏览器通知可同步收系统横幅" : null),
      simulated ? "🪟 真实抢到卡时还会同步弹出 Windows 桌面最顶层提醒窗口" : (info.desktop_notify !== false ? "🪟 已同步触发 Windows 桌面置顶提醒窗口" : null),
    ].filter(Boolean);
    $("acquired-notify-meta").textContent = parts.join(" · ");

    $("acquired-modal-scrim").hidden = false;
    $("acquired-modal").hidden = false;
    syncBodyModalLock();
    $("acquired-ok-btn").focus();
  }

  function closeAcquiredModal() {
    if ($("acquired-modal").hidden) return;
    $("acquired-modal").hidden = true;
    $("acquired-modal-scrim").hidden = true;
    syncBodyModalLock();
  }

  function watchIntervalRangeLabel(w) {
    const lo = Number(w?.min_interval_sec ?? 120);
    const hi = Number(w?.max_interval_sec ?? 180);
    if (lo === 120 && hi === 180) return "每轮严格在 2～3 分钟（120～180 秒）内重新随机抽取等待时间";
    return `每轮严格在 ${lo}～${hi} 秒内重新随机抽取等待时间`;
  }

  function updateWatchCountdown() {
    const w = effectiveActiveJob();
    const elNode = $("wlb-countdown");
    if (!elNode || !w || !w.running) return;
    if (w.next_attempt_at) {
      const waitNote = w.next_wait_sec != null ? `（本轮随机抽中 ${Number(w.next_wait_sec).toFixed(1)}s）` : "";
      elNode.textContent = `${formatCountdown(w.next_attempt_at)}${waitNote}`;
    } else if (w.source === "host_chrome") {
      elNode.textContent = w.state === "connected"
        ? "主机已连上显卡，本机正在自动收编接管与核验…"
        : `主机真 Chrome 执行中（${(WATCH_STATE[w.state] ?? [w.state])[0]}）…`;
    } else if (w.state === "verifying_gpu") {
      elNode.textContent = "正在通过 nvidia-smi 核验物理真卡…";
    } else if (w.state === "reconciling") {
      elNode.textContent = "单次响应超时，正在核验服务端是否已分配新实例…";
    } else if (w.state === "requesting") {
      elNode.textContent = `正在温和询问 Google 分配 ${w.current_target_gpu || w.requested_gpu || "GPU"}（单次干净请求）…`;
    } else {
      elNode.textContent = watchIntervalRangeLabel(w);
    }
  }
  setInterval(updateWatchCountdown, 1000);

  function renderWatchUI(watcher) {
    const hr = currentHostRelay();
    const eff = effectiveActiveJob() || watcher;
    const isHost = eff?.source === "host_chrome" && Boolean(hr?.active);
    const running = Boolean(eff?.running);
    const target = eff?.current_target_gpu || eff?.requested_gpu || "GPU";

    for (const btn of document.querySelectorAll("[data-watch-trigger]")) {
      if (btn.classList.contains("watch-cta")) {
        btn.classList.toggle("running", running);
        const textNode = btn.querySelector(".watch-cta-text");
        if (textNode) {
          textNode.textContent = running
            ? (isHost ? `🌟 主机 Chrome 正在代开 ${target}...` : `⏳ 正在蹲守 ${target}...（点击查看/停止）`)
            : "🎯 安全蹲卡 / 申请显卡";
        }
      }
    }

    const banner = $("sessions-watch-banner");
    if (banner) {
      banner.hidden = !running;
      if (running) {
        const [label, tone] = WATCH_STATE[eff.state] ?? [eff.state || "蹲卡中", "busy"];
        const fbTxt = isHost
          ? (eff.warm_t4_first ? " · T4 暖机热切" : " · 主机真 Chrome 通道")
          : (eff.fallback_gpu ? ` · 备选 ${eff.fallback_gpu}` : " · 非目标卡秒退");
        const hmTxt = (eff.effective_high_mem ?? eff.high_mem) ? " · 高内存" : "";
        const dryTxt = eff.dry_run ? " · 干跑模式" : "";
        $("wlb-title").textContent = `${isHost ? "🌟 主机真 Chrome 代开" : "正在安全蹲守"} ${target} 显卡${fbTxt}${hmTxt}${dryTxt}`;
        $("wlb-sub").textContent = isHost
          ? `私人加密中继实时同步 · ${watchIntervalRangeLabel(eff)} · 成功后自动收编为本机受控会话`
          : `PID ${eff.pid ?? "–"} · ${watchIntervalRangeLabel(eff)} · 停止仅结束本机等待循环，不影响云端显卡`;
        const b = $("wlb-badge");
        b.className = `status ${tone}`;
        b.replaceChildren(el("span", { className: "d" }), label);
        const att = Number(eff.attempt ?? 0);
        const maxAtt = Math.max(1, Number(eff.max_attempts ?? 30));
        const pct = Math.min(100, Math.max(6, Math.round((att / maxAtt) * 100)));
        $("wlb-attempt").textContent = `尝试进度：第 ${att} / ${maxAtt} 轮${eff.consecutive_capacity_errors ? `（连续缺卡 ${eff.consecutive_capacity_errors} 次）` : ""}`;
        $("wlb-bar").setAttribute("aria-valuenow", String(pct));
        $("wlb-bar-fill").style.width = `${pct}%`;
        $("wlb-log").textContent = eff.last_message ? `最新日志：${eff.last_message}` : "等待后台进程回报进度…";
        updateWatchCountdown();
      }
    }

    if (!$("watch-modal").hidden) {
      renderWatchModalState(eff);
    }

    // Warn immediately if host Chrome triggered account-protection human gate
    if (hr && hr.state === "needs_human_attention" && hr.active_cmd_id && hr.active_cmd_id !== seenHostHumanAlertId) {
      seenHostHumanAlertId = hr.active_cmd_id;
      toast("⚠️ 主机 Chrome 已停机护号（需人工处理）", {
        tone: "error",
        description: hr.last_message || "检测到 Google 登录页、人机验证或条款弹窗，扩展已立即停止操作保护账号！",
        duration: 12000,
      });
    }

    // Detect brand-new real gpu_acquired event (from EITHER local CLI watcher OR host Chrome auto-adoption!)
    const acqCandidates = [
      hr?.acquired_event_id ? {
        acquired_event_id: hr.acquired_event_id,
        acquired_at: hr.acquired_at,
        state: hr.state,
        assigned_gpu: hr.assigned_gpu || hr.target_gpu,
        requested_gpu: hr.target_gpu,
        session: hr.adopted_session,
        nvidia_smi: hr.nvidia_smi,
        desktop_notify: hr.desktop_notify,
        last_message: hr.last_message,
      } : null,
      watcher?.acquired_event_id ? watcher : null,
    ].filter(Boolean);

    for (const cand of acqCandidates) {
      const evId = cand.acquired_event_id;
      if (!initialWatcherChecked) {
        if (evId && !seenAcquiredId) {
          const acqMs = cand.acquired_at ? Date.parse(cand.acquired_at) : 0;
          const isRecent = acqMs && (Date.now() - acqMs) < 120e3 && cand.state === "gpu_acquired";
          if (!isRecent) {
            seenAcquiredId = evId;
            store.set("watch_seen_acquired_id", evId);
          }
        }
      }
      if (evId && evId !== seenAcquiredId) {
        seenAcquiredId = evId;
        store.set("watch_seen_acquired_id", evId);
        if (watchNotifyWeb) {
          openAcquiredModal(cand, { simulated: false });
        } else {
          toast(`🎉 已抢到真 ${cand.assigned_gpu || cand.requested_gpu} 显卡！`, {
            tone: "success",
            description: cand.last_message || undefined,
            duration: 10000,
          });
        }
      }
    }
    initialWatcherChecked = true;
  }

  async function handleStartWatch() {
    if (watchActionBusy) return;
    const errBox = $("watch-form-error");
    errBox.hidden = true;
    const rawMin = Number($("watch-interval-min").value);
    const rawMax = Number($("watch-interval-max").value);
    const rawMaxAttempts = Number($("watch-max-attempts").value);
    if (!Number.isFinite(rawMin) || rawMin < 120) {
      $("watch-interval-min").value = "120";
      if (!Number.isFinite(rawMax) || rawMax < 130) $("watch-interval-max").value = "180";
      errBox.textContent = "防封号安全红线：最短随机等待不能低于 120 秒（2 分钟），已自动调整为 120 秒，请确认后再次点击开始。";
      errBox.hidden = false;
      $("watch-interval-min").focus();
      return;
    }
    if (!Number.isFinite(rawMax) || rawMax < rawMin + 10) {
      const fixedMax = Math.max(180, Math.round(rawMin) + 10);
      $("watch-interval-max").value = String(fixedMax);
      errBox.textContent = `最长等待秒数需至少比最短大 10 秒以保持真随机节奏，已自动调整为 ${fixedMax} 秒，请确认后再次点击开始。`;
      errBox.hidden = false;
      $("watch-interval-max").focus();
      return;
    }
    if (!Number.isFinite(rawMaxAttempts) || rawMaxAttempts < 1 || rawMaxAttempts > 200) {
      errBox.textContent = "最大尝试次数需在 1 ~ 200 之间。";
      errBox.hidden = false;
      $("watch-max-attempts").focus();
      return;
    }
    watchNotifyWeb = $("watch-notify-web").checked;
    watchNotifyDesktop = $("watch-notify-desktop").checked;
    store.set("watch_notify_web", watchNotifyWeb ? "1" : "0");
    store.set("watch_notify_desktop", watchNotifyDesktop ? "1" : "0");

    if (watchNotifyDesktop && canNotify() && Notification.permission === "default") {
      try { await Notification.requestPermission(); } catch {}
    }

    watchActionBusy = true;
    renderWatchModalState(effectiveActiveJob());
    try {
      const safeMin = Math.max(120, Math.round(rawMin));
      const safeMax = Math.max(safeMin + 10, Math.round(rawMax));
      const highMemChecked = HIGH_MEM_SUPPORTED_GPUS.has(selectedWatchGpu) && $("watch-high-mem").checked;

      if (selectedWatchChannel === "host_chrome") {
        const payload = {
          gpu: selectedWatchGpu,
          fallback: $("watch-fallback")?.value || null,
          fallback_after: 3,
          high_mem: highMemChecked,
          warm_t4_first: selectedWatchGpu !== "T4" && Boolean($("watch-warm-t4")?.checked),
          min_interval_sec: safeMin,
          max_interval_sec: safeMax,
          max_attempts: Math.round(rawMaxAttempts),
          desktop_notify: watchNotifyDesktop,
        };
        const res = await postJSON("/api/host/acquire", payload);
        closeWatchModal();
        toast(`🌟 已通知主机真 Chrome 代开 ${selectedWatchGpu}`, {
          tone: "success",
          description: `指令已加密写入孤儿中继分支（每轮 ${res.min_interval_sec ?? safeMin}～${res.max_interval_sec ?? safeMax}s 全随机），成功后将自动收编接管并弹窗报喜！`,
          duration: 7000,
        });
      } else {
        const payload = {
          gpu: selectedWatchGpu,
          fallback: $("watch-fallback").value || null,
          fallback_after: 3,
          high_mem: highMemChecked,
          min_interval_sec: safeMin,
          max_interval_sec: safeMax,
          max_attempts: Math.round(rawMaxAttempts),
          desktop_notify: watchNotifyDesktop,
        };
        const res = await postJSON("/api/watch/start", payload);
        closeWatchModal();
        const lo = res.min_interval_sec ?? payload.min_interval_sec;
        const hi = res.max_interval_sec ?? payload.max_interval_sec;
        toast(`已启动安全蹲卡（目标 ${selectedWatchGpu}）`, {
          tone: "success",
          description: `每轮严格在 ${lo}～${hi} 秒内重新随机抽取等待时间（绝不固定），抢到真卡会第一时间弹窗提醒。`,
          duration: 6000,
        });
      }
      await refreshState();
      if (route !== "sessions") location.hash = "#/sessions";
    } catch (err) {
      errBox.textContent = err.message || "启动蹲卡失败，请稍后重试。";
      errBox.hidden = false;
    } finally {
      watchActionBusy = false;
      renderWatchModalState(effectiveActiveJob());
    }
  }

  async function handleStopWatch() {
    if (watchActionBusy) return;
    watchActionBusy = true;
    try {
      const hr = currentHostRelay();
      if (hr?.active) {
        await postJSON("/api/host/cancel", {});
        toast("已向主机 Chrome 发送停止指令", {
          tone: "info",
          description: "已停止后续自动重试，云端已开出的显卡完全不受影响。",
          duration: 5000,
        });
      } else {
        await postJSON("/api/watch/stop", {});
        toast("已安全停止本机蹲卡任务", {
          tone: "info",
          description: "仅终止了本地排队等待进程，云端正在运行的显卡完全不受影响。",
          duration: 5000,
        });
      }
      await refreshState();
    } catch (err) {
      toast("停止蹲卡失败", { tone: "error", description: err.message });
    } finally {
      watchActionBusy = false;
      if (!$("watch-modal").hidden) renderWatchModalState(effectiveActiveJob());
    }
  }

  async function copyHostBundlePath() {
    const dir = currentHostRelay()?.bundle_dir || "D:\\Orca-main\\主机代开卡一键安装包";
    try {
      await navigator.clipboard.writeText(dir);
      toast("已复制主机傻瓜安装包路径", {
        tone: "success",
        description: `${dir}（拷到主机双击「一键安装主机代开卡助手.cmd」即可 10 秒完成！）`,
        duration: 7000,
      });
    } catch {
      toast("主机傻瓜安装包路径", {
        tone: "info",
        description: dir,
        duration: 8000,
      });
    }
  }

  $("host-pill")?.addEventListener("click", async () => {
    const hr = currentHostRelay();
    if (hr?.host_online) {
      try {
        await postJSON("/api/host/ping", {});
        toast("🟢 主机真 Chrome 助手在线", {
          tone: "success",
          description: `已发送心跳自检指令（仓库 ${hr.repo || ""} · ${hr.chrome_ua_short || "Chrome"}）。`,
        });
      } catch {
        openWatchModal();
      }
    } else {
      await copyHostBundlePath();
    }
  });
  $("wm-copy-bundle-btn")?.addEventListener("click", copyHostBundlePath);
  $("watch-channel-grid")?.addEventListener("click", (e) => {
    const card = e.target.closest(".channel-card");
    if (card) selectWatchChannel(card.dataset.channel);
  });
  $("watch-high-mem")?.addEventListener("change", () => {
    if (selectedWatchGpu === "A100") a100HighMemUserTouched = true;
  });

  // Bind Watch modal & banner events
  document.addEventListener("click", (e) => {
    const trig = e.target.closest("[data-watch-trigger]");
    if (trig) { openWatchModal(); return; }
  });
  $("watch-gpu-grid").addEventListener("click", (e) => {
    const card = e.target.closest(".gpu-card");
    if (card) selectWatchGpu(card.dataset.gpu);
  });
  $("watch-gpu-grid").addEventListener("change", () => syncHighMemControl(selectedWatchGpu));
  $("watch-fallback").addEventListener("change", () => syncHighMemControl(selectedWatchGpu));
  $("watch-interval-min").addEventListener("blur", () => {
    let lo = Number($("watch-interval-min").value);
    if (!Number.isFinite(lo) || lo < 120) lo = 120;
    $("watch-interval-min").value = String(Math.round(lo));
    const hi = Number($("watch-interval-max").value);
    if (!Number.isFinite(hi) || hi < lo + 10) $("watch-interval-max").value = String(Math.max(180, Math.round(lo) + 10));
  });
  $("watch-interval-max").addEventListener("blur", () => {
    const lo = Math.max(120, Number($("watch-interval-min").value) || 120);
    let hi = Number($("watch-interval-max").value);
    if (!Number.isFinite(hi) || hi < lo + 10) hi = Math.max(180, lo + 10);
    $("watch-interval-max").value = String(Math.round(hi));
  });
  $("watch-notify-web").addEventListener("change", (e) => {
    watchNotifyWeb = e.target.checked;
    store.set("watch_notify_web", watchNotifyWeb ? "1" : "0");
  });
  $("watch-notify-desktop").addEventListener("change", async (e) => {
    watchNotifyDesktop = e.target.checked;
    store.set("watch_notify_desktop", watchNotifyDesktop ? "1" : "0");
    if (watchNotifyDesktop && canNotify() && Notification.permission === "default") {
      try { await Notification.requestPermission(); } catch {}
    }
  });
  $("watch-modal-close").addEventListener("click", closeWatchModal);
  $("watch-cancel-btn").addEventListener("click", closeWatchModal);
  $("watch-modal-scrim").addEventListener("click", closeWatchModal);
  $("watch-submit-btn").addEventListener("click", handleStartWatch);
  $("wm-active-stop-btn").addEventListener("click", handleStopWatch);
  $("wlb-stop-btn").addEventListener("click", handleStopWatch);
  $("ov-watch-stop-btn").addEventListener("click", handleStopWatch);
  $("watch-sim-btn").addEventListener("click", () => {
    const gpu = selectedWatchGpu || "A100";
    const spec = GPU_SIM_SPECS[gpu] || GPU_SIM_SPECS.A100;
    openAcquiredModal({
      assigned_gpu: gpu,
      requested_gpu: gpu,
      session: `pilot-${gpu.toLowerCase()}-demo`,
      nvidia_smi: { gpu_name: spec.gpu_name, memory_mib: spec.memory_mib },
      desktop_notify: $("watch-notify-desktop").checked,
      acquired_event_id: `sim-${Date.now()}`,
    }, { simulated: true });
  });
  $("acquired-ok-btn").addEventListener("click", closeAcquiredModal);
  $("acquired-modal-scrim").addEventListener("click", closeAcquiredModal);
  $("acquired-go-sessions").addEventListener("click", () => {
    closeAcquiredModal();
    if (route !== "sessions") location.hash = "#/sessions";
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    if (!$("stop-modal").hidden) { e.preventDefault(); closeStopModal(); return; }
    if (!$("acquired-modal").hidden) { e.preventDefault(); closeAcquiredModal(); return; }
    if (!$("job-modal").hidden) { e.preventDefault(); closeJobModal(); return; }
    if (!$("files-drawer").hidden) { e.preventDefault(); closeFilesDrawer(); return; }
    if (!$("watch-modal").hidden) { e.preventDefault(); closeWatchModal(); return; }
  });

  /* ---------- V3：防空烧概览、显存探测、二次确认退卡、云端文件转存、脱机训练投递 ---------- */
  let probingSessions = new Set();
  let pendingStopTarget = null;
  let stopActionBusy = false;
  let jobActionBusy = false;
  let filesDrawerSession = null;
  let filesDrawerPath = "/content";
  let guardFilled = false;

  function renderV3Overview(pilot) {
    const grid = $("v3-overview-grid");
    if (!grid) return;
    const guard = pilot.guard ?? {};
    const auto = pilot.autostart ?? {};
    const jobs = pilot.jobs ?? [];
    const queue = pilot.queue ?? [];
    const activeJobs = jobs.filter((j) => ["running", "starting", "submitting", "unpacking"].includes(j.state) && !j.finished).length;
    const modeTxt = guard.idle_guard_enabled
      ? (guard.idle_action === "auto_stop"
        ? `自动断电（${guard.idle_minutes_threshold ?? 20} 分钟 · ${guard.protect_orphan_sessions !== false ? "孤儿机受保护" : "全实例生效"}）`
        : `仅弹窗警告（${guard.idle_minutes_threshold ?? 20} 分钟 · 安全档）`)
      : "已关闭";
    const autoTxt = auto.enabled
      ? (auto.windowless ? "已开启 · pythonw 零黑框" : "已开启")
      : "未开启（可运行 autostart）";
    const cells = [
      ["防空烧闲置保护", modeTxt],
      ["低余额桌面提醒", guard.low_balance_alert_enabled !== false ? `开启（低于 ${guard.low_balance_threshold ?? 200} 点提醒）` : "已关闭"],
      ["开机静默自启", autoTxt],
      ["脱机作业 / 多 Agent 排队", `${activeJobs} 个运行中 / ${queue.length} 条排队`],
    ];
    grid.replaceChildren(
      ...cells.map(([k, v]) => el("div", { className: "watch-cell" },
        el("div", { className: "watch-k", textContent: k }),
        el("div", { className: "watch-v", textContent: v, title: v })))
    );
  }

  function renderProbeCell(targetKey, probe) {
    if (probingSessions.has(targetKey)) {
      return el("div", { className: "probe-box" },
        el("div", { className: "probe-top" }, icon(ICON.spinner), "正在探测显存与利用率…"));
    }
    if (!probe) {
      return el("div", { className: "probe-box" },
        el("span", { className: "faint small", textContent: "未探测（点击右侧按钮按需查看）" }));
    }
    const used = probe.memory_used_mib;
    const total = probe.memory_total_mib;
    const pct = probe.memory_pct ?? (used != null && total ? Math.round((used / total) * 100) : 0);
    const util = probe.utilization_gpu;
    const temp = probe.temperature_c;
    const memStr = (used != null && total != null) ? `${used} / ${total} MB` : (probe.gpu_name || "已探测");
    const extraStr = [util != null ? `GPU ${util}%` : null, temp != null ? `${temp}°C` : null].filter(Boolean).join(" · ");
    return el("div", { className: "probe-box", title: `显存占用 ${memStr}（${pct}%），${probe.verdict_zh || ""}` },
      el("div", { className: "probe-top" },
        el("span", { textContent: memStr }),
        el("span", { textContent: extraStr || `${pct}%` })),
      el("div", { className: `probe-bar${pct >= 85 ? " high" : ""}` },
        el("span", { style: `width:${Math.min(100, Math.max(2, pct))}%` })),
      el("div", { className: `probe-verdict ${probe.tone || ""}`, textContent: probe.verdict_zh || "已探测" }));
  }

  async function handleProbeSession(targetKey) {
    if (!targetKey || probingSessions.has(targetKey)) return;
    probingSessions.add(targetKey);
    if (route === "sessions") renderSessions();
    try {
      const res = await postJSON("/api/sessions/probe", { session: targetKey });
      if (state?.pilot) {
        state.pilot.probes = state.pilot.probes || {};
        state.pilot.probes[targetKey] = res.probe;
      }
      toast("显存与利用率探测完成", {
        tone: "success",
        description: `${res.probe?.memory_used_mib ?? "?"}/${res.probe?.memory_total_mib ?? "?"} MB · ${res.probe?.verdict_zh ?? ""}`,
      });
    } catch (err) {
      toast("探测显存/利用率未成功", { tone: "warning", description: err.message, duration: 6000 });
    } finally {
      probingSessions.delete(targetKey);
      if (route === "sessions") renderSessions();
    }
  }

  /* 二次确认安全退卡模态框 */
  function openStopModal(sessionObj) {
    const target = sessionObj.name || sessionObj.endpoint;
    if (!target) return;
    pendingStopTarget = { target, sessionObj };
    $("stop-target-id").textContent = sessionObj.name ? `${sessionObj.name} (${sessionObj.endpoint})` : sessionObj.endpoint;
    $("stop-target-gpu").textContent = hardware(sessionObj) || sessionObj.accelerator || "GPU";
    $("stop-target-status").replaceChildren(statusPill(sessionObj.status));
    $("stop-form-error").hidden = true;
    $("stop-form-error").textContent = "";
    $("stop-confirm-btn").disabled = false;
    $("stop-confirm-btn").textContent = "🛑 确认退卡释放";
    $("stop-modal-scrim").hidden = false;
    $("stop-modal").hidden = false;
    syncBodyModalLock();
    $("stop-cancel-btn").focus();
  }

  function closeStopModal() {
    if ($("stop-modal").hidden) return;
    $("stop-modal").hidden = true;
    $("stop-modal-scrim").hidden = true;
    pendingStopTarget = null;
    syncBodyModalLock();
  }

  async function handleConfirmStop() {
    if (!pendingStopTarget || stopActionBusy) return;
    const { target } = pendingStopTarget;
    stopActionBusy = true;
    $("stop-confirm-btn").disabled = true;
    $("stop-confirm-btn").textContent = "正在释放显卡…";
    $("stop-form-error").hidden = true;
    try {
      const res = await postJSON("/api/sessions/stop", {
        session: target,
        confirm: true,
        confirm_target: target,
      });
      closeStopModal();
      toast(`已安全退卡：${target}`, { tone: "success", description: res.detail || "实例已释放停止计费。", duration: 6000 });
      await refreshState();
    } catch (err) {
      $("stop-form-error").textContent = err.message || "退卡失败，请重试。";
      $("stop-form-error").hidden = false;
      $("stop-confirm-btn").disabled = false;
      $("stop-confirm-btn").textContent = "🛑 确认退卡释放";
    } finally {
      stopActionBusy = false;
    }
  }

  $("stop-modal-close").addEventListener("click", closeStopModal);
  $("stop-cancel-btn").addEventListener("click", closeStopModal);
  $("stop-modal-scrim").addEventListener("click", closeStopModal);
  $("stop-confirm-btn").addEventListener("click", handleConfirmStop);

  /* 云端文件浏览 & 转存共享 Google Drive 抽屉 */
  function openFilesDrawer(targetKey) {
    filesDrawerSession = targetKey;
    filesDrawerPath = "/content";
    $("files-drawer-ep").textContent = `会话：${targetKey}`;
    $("files-drive-dir").value = `Colab_Shared/${targetKey.replace(/[^A-Za-z0-9_.-]/g, "_")}`;
    $("files-error").hidden = true;
    $("files-drawer-scrim").hidden = false;
    $("files-drawer").hidden = false;
    document.body.classList.add("drawer-open");
    loadRemoteFiles("/content");
    $("files-drawer").focus();
  }

  function closeFilesDrawer() {
    if ($("files-drawer").hidden) return;
    $("files-drawer").hidden = true;
    $("files-drawer-scrim").hidden = true;
    filesDrawerSession = null;
    if (!selectedSession) document.body.classList.remove("drawer-open");
  }

  async function loadRemoteFiles(path) {
    if (!filesDrawerSession) return;
    filesDrawerPath = path || "/content";
    $("files-path-bar").textContent = filesDrawerPath;
    $("files-error").hidden = true;
    $("files-list").replaceChildren(
      el("li", { className: "empty" }, el("div", { className: "empty-desc" }, icon(ICON.spinner), " 正在列出云端目录…"))
    );
    try {
      const data = await getJSON(`/api/sessions/files?session=${encodeURIComponent(filesDrawerSession)}&path=${encodeURIComponent(filesDrawerPath)}`);
      if (!data.ok && data.error) {
        $("files-error").textContent = data.error;
        $("files-error").hidden = false;
      }
      const items = data.items ?? [];
      if (!items.length) {
        $("files-list").replaceChildren(emptyState("li", ICON.file, "该目录下暂无文件", "可尝试切换上级目录或运行训练后再查看。"));
        return;
      }
      $("files-list").replaceChildren(...items.map((it) => {
        const transferBtn = el("button", {
          className: "btn sm",
          type: "button",
          textContent: "☁️ 转存到子号共享 Google Drive（推荐 · 本地0占用）",
        });
        transferBtn.addEventListener("click", (e) => {
          e.stopPropagation();
          handleTransferToDrive(it.path, transferBtn);
        });
        const nameNode = it.is_dir
          ? el("button", { className: "link file-name", type: "button", textContent: `📁 ${it.name}/`, onclick: () => loadRemoteFiles(it.path) })
          : el("div", { className: "file-name", textContent: `📄 ${it.name}` });
        return el("li", {},
          el("div", { className: "grow" },
            nameNode,
            el("div", { className: "file-meta", textContent: it.is_dir ? "目录（转存时自动打包 .zip）" : bytes(it.size_bytes ?? 0) })),
          transferBtn);
      }));
    } catch (err) {
      $("files-error").textContent = err.message || "无法读取云端目录。";
      $("files-error").hidden = false;
      $("files-list").replaceChildren(emptyState("li", ICON.err, "暂时无法读取云端目录", err.message));
    }
  }

  async function handleTransferToDrive(remotePath, btn) {
    if (!filesDrawerSession) return;
    const driveDir = $("files-drive-dir").value.trim() || `Colab_Shared/${filesDrawerSession}`;
    const oldText = btn.textContent;
    btn.disabled = true;
    btn.textContent = "正在云端直传云盘…";
    try {
      const res = await postJSON("/api/sessions/transfer-drive", {
        session: filesDrawerSession,
        remote_path: remotePath,
        drive_dir: driveDir,
      });
      toast("已直接转存至共享 Google Drive（本地 0 占用）", {
        tone: "success",
        description: res.saved_to || `MyDrive/${res.drive_dir}`,
        duration: 6000,
      });
    } catch (err) {
      toast("云盘转存失败", { tone: "error", description: err.message, duration: 6000 });
    } finally {
      btn.disabled = false;
      btn.textContent = oldText;
    }
  }

  $("files-drawer-close").addEventListener("click", closeFilesDrawer);
  $("files-drawer-scrim").addEventListener("click", closeFilesDrawer);
  $("files-refresh-btn").addEventListener("click", () => loadRemoteFiles(filesDrawerPath));
  $("files-up-btn").addEventListener("click", () => {
    const parts = filesDrawerPath.split("/").filter(Boolean);
    if (parts.length > 1) parts.pop();
    loadRemoteFiles("/" + parts.join("/"));
  });

  /* 投递云端脱机训练模态框 */
  function openJobModal() {
    hideTip();
    $("job-form-error").hidden = true;
    $("job-dry-result").hidden = true;
    const sel = $("job-session-mode");
    const live = (state?.sessions ?? []).filter((s) => LIVE.has(s.status) && s.name);
    sel.replaceChildren(
      el("option", { value: "", textContent: "新开一张云端显卡（按下方卡型）" }),
      ...live.map((s) => el("option", { value: s.name, textContent: `复用在线会话：${s.name} (${hardware(s)})` }))
    );
    $("job-modal-scrim").hidden = false;
    $("job-modal").hidden = false;
    syncBodyModalLock();
    $("job-code-dir").focus();
  }

  function closeJobModal() {
    if ($("job-modal").hidden) return;
    $("job-modal").hidden = true;
    $("job-modal-scrim").hidden = true;
    syncBodyModalLock();
  }

  async function handleSubmitJob(dryRun) {
    if (jobActionBusy) return;
    const errBox = $("job-form-error");
    const dryBox = $("job-dry-result");
    errBox.hidden = true;
    dryBox.hidden = true;
    const codeDir = $("job-code-dir").value.trim();
    const entry = $("job-entry").value.trim();
    if (!codeDir || !entry) {
      errBox.textContent = "请先填写「本机项目代码目录」与「入口 Python 脚本」。";
      errBox.hidden = false;
      return;
    }
    jobActionBusy = true;
    $("job-dry-btn").disabled = true;
    $("job-submit-btn").disabled = true;
    try {
      const payload = {
        code_dir: codeDir,
        entry,
        gpu: $("job-gpu").value,
        fallback: $("job-fallback").value || null,
        session: $("job-session-mode").value || null,
        drive_dir: $("job-drive-dir").value.trim() || null,
        gh_repo: $("job-gh-repo").value.trim() || null,
        gh_token_env: $("job-gh-token-env").value.trim() || null,
        auto_stop: $("job-auto-stop").checked,
        dry_run: Boolean(dryRun),
      };
      const res = await postJSON("/api/jobs/submit", payload);
      const job = res.job ?? {};
      if (dryRun) {
        dryBox.hidden = false;
        dryBox.replaceChildren(
          el("div", { textContent: `✅ 干跑预检通过：${job.last_message || ""}` }),
          el("div", { className: "mono", textContent: `作业 ID: ${job.job_id} | 打包文件: ${job.bundle?.file_count ?? 0} 个 | 已排除缓存/密钥: ${job.bundle?.skipped_count ?? 0} 项 | 共享云盘: MyDrive/${job.drive_dir}` })
        );
        toast("干跑预检通过（未连云端）", { tone: "success", description: `已打包 ${job.bundle?.file_count ?? 0} 个文件，零密钥泄漏。` });
      } else {
        closeJobModal();
        toast(`已投递脱机作业：${job.job_id}`, {
          tone: "success",
          description: job.last_message || "云端已脱离会话运行，本机关机也不中断。",
          duration: 7000,
        });
      }
      await refreshState();
    } catch (err) {
      errBox.textContent = err.message || "投递失败，请检查本地路径。";
      errBox.hidden = false;
    } finally {
      jobActionBusy = false;
      $("job-dry-btn").disabled = false;
      $("job-submit-btn").disabled = false;
    }
  }

  document.addEventListener("click", (e) => {
    if (e.target.closest("[data-job-trigger]")) openJobModal();
  });
  $("job-modal-close").addEventListener("click", closeJobModal);
  $("job-cancel-btn").addEventListener("click", closeJobModal);
  $("job-modal-scrim").addEventListener("click", closeJobModal);
  $("job-dry-btn").addEventListener("click", () => handleSubmitJob(true));
  $("job-submit-btn").addEventListener("click", () => handleSubmitJob(false));

  function renderOfflineJobs(jobs) {
    const list = $("offline-jobs-list");
    if (!list) return;
    if (!jobs.length) {
      list.replaceChildren(emptyState("li", ICON.terminal, "暂无云端脱机作业", "点击右上角「+ 新建脱机训练」或运行 colab-pilot job submit 即可一键打包代码直传云端、本机关机照跑。"));
      return;
    }
    const JOB_STATE_ZH = {
      running: "运行中",
      starting: "启动中",
      submitting: "投递中",
      unpacking: "解压中",
      succeeded: "已完成",
      finished: "已完成",
      failed: "失败",
      submit_failed: "投递失败",
      reclaimed: "实例已回收/释放",
      dry_run_ok: "干跑预检",
    };
    list.replaceChildren(...jobs.slice(0, 8).map((j) => {
      const tone = ["running", "starting", "submitting", "unpacking"].includes(j.state)
        ? "run"
        : ["succeeded", "finished", "dry_run_ok"].includes(j.state)
          ? "ok"
          : ["failed", "submit_failed", "reclaimed"].includes(j.state)
            ? "bad"
            : "";
      const stateLabel = j.dry_run ? "干跑预检" : (JOB_STATE_ZH[j.state] ?? j.state);
      const logBtn = el("button", { className: "btn sm", type: "button", textContent: "📄 拉取远端日志" });
      logBtn.addEventListener("click", async () => {
        try {
          const res = await getJSON(`/api/jobs/logs?job_id=${encodeURIComponent(j.job_id)}&tail=200`);
          if (res.mirror_log) {
            openLog(res.mirror_log);
            location.hash = "#/logs";
          } else {
            toast(`作业 ${j.job_id} 日志`, { tone: "info", description: (res.lines || []).slice(-3).join(" | ") || "暂无日志" });
          }
        } catch (err) {
          toast("拉取远端日志失败", { tone: "error", description: err.message });
        }
      });
      return el("li", {},
        el("span", { className: `ev-icon ${tone}` }, icon(ICON.terminal)),
        el("div", { className: "grow" },
          el("div", { className: "title", textContent: `${j.job_id} · ${j.entry} (${j.gpu})` }),
          el("div", { className: "meta", textContent: `会话 ${j.session} · 共享云盘 MyDrive/${j.drive_dir}${j.gh_repo ? ` · GitHub ${j.gh_repo}` : ""} · ${j.last_message || j.state}` })),
        el("span", { className: `badge ${tone || "muted"}`, textContent: stateLabel }),
        logBtn);
    }));
  }

  /* 防空烧断电保护设置表单 */
  function fillGuardForm(guard) {
    if (!guard) return;
    $("guard-low-bal-on").checked = guard.low_balance_alert_enabled !== false;
    $("guard-low-bal-val").value = String(guard.low_balance_threshold ?? 200);
    $("guard-idle-on").checked = guard.idle_guard_enabled !== false;
    $("guard-idle-mins").value = String(guard.idle_minutes_threshold ?? 20);
    $("guard-idle-action").value = guard.idle_action === "auto_stop" ? "auto_stop" : "alert_only";
    $("guard-protect-orphan").checked = guard.protect_orphan_sessions !== false;
    const pill = $("guard-status-pill");
    if (pill) {
      const autoStop = guard.idle_guard_enabled && guard.idle_action === "auto_stop";
      pill.className = `status ${autoStop ? "warn" : "ok"}`;
      pill.replaceChildren(el("span", { className: "d" }), autoStop ? "自动退卡巡逻中" : "安全仅告警档");
    }
    guardFilled = true;
  }

  $("guard-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("guard-error").textContent = "";
    try {
      const payload = {
        low_balance_alert_enabled: $("guard-low-bal-on").checked,
        low_balance_threshold: Number($("guard-low-bal-val").value),
        idle_guard_enabled: $("guard-idle-on").checked,
        idle_minutes_threshold: Number($("guard-idle-mins").value),
        idle_action: $("guard-idle-action").value,
        protect_orphan_sessions: $("guard-protect-orphan").checked,
      };
      const res = await postJSON("/api/guard/config", payload);
      fillGuardForm(res.guard);
      toast("防空烧断电保护配置已保存", {
        tone: "success",
        description: res.guard?.protect_orphan_sessions ? "已保存至 guard_config.json（孤儿机保护已启用）。" : "已保存至 guard_config.json。",
      });
      await refreshState();
    } catch (err) {
      $("guard-error").textContent = err.message || "保存防空烧配置失败。";
    }
  });

  function renderWatchCard(watch, watcher) {
    const card = $("watch-card");
    const hr = currentHostRelay();
    const effective = hr?.active
      ? effectiveActiveJob()
      : (watcher?.running ? watcher : (hr && hr.state && hr.state !== "idle" ? effectiveActiveJob() || hr : (watch || (watcher && watcher.state && watcher.state !== "idle" ? watcher : null))));
    if (!effective) {
      card.hidden = true;
      return;
    }
    card.hidden = false;
    const isHost = effective.source === "host_chrome" || Boolean(hr?.active);
    const [label, tone] = WATCH_STATE[effective.state] ?? [effective.state || "未知", "gone"];
    const badge = $("watch-badge");
    badge.className = `status ${tone}`;
    badge.replaceChildren(el("span", { className: "d" }), label);
    $("ov-watch-stop-btn").hidden = !(watcher?.running || hr?.active);

    const updated = effective.updated_at ? rel(Date.parse(effective.updated_at)) : "–";
    const reqGpu = effective.requested_gpu || effective.target_gpu || "–";
    const gpuTxt = isHost
      ? `${reqGpu}（主机真 Chrome 通道）`
      : (effective.fallback_gpu ? `${reqGpu}（备选 ${effective.fallback_gpu}）` : reqGpu);
    const attemptTxt = effective.max_attempts ? `第 ${effective.attempt ?? 0} / ${effective.max_attempts} 轮` : "–";
    const cells = [
      ["目标显卡 / 通道", gpuTxt],
      ["防封号随机等待", watchIntervalRangeLabel(effective)],
      ["已分配真卡 / 进度", effective.assigned_gpu ? `${effective.assigned_gpu}（已核验）` : attemptTxt],
      ["最近更新时间", updated],
    ];
    $("watch-body").replaceChildren(
      ...cells.map(([k, v]) => el("div", { className: "watch-cell" },
        el("div", { className: "watch-k", textContent: k }),
        el("div", { className: "watch-v", textContent: v, title: v }))),
      effective.last_message ? el("div", { className: "watch-msg", textContent: `最新状态说明：${effective.last_message}` }) : null
    );
  }

  /* ---------- 总览页 ---------- */
  function renderOverview() {
    const api = state.api;
    const pilot = state.pilot ?? {};
    const auth = pilot.auth ?? {};
    const u = api.usage;
    const live = state.sessions.filter((s) => LIVE.has(s.status));
    const counts = { busy: 0, running: 0, idle: 0, orphan: 0, stopping: 0 };
    for (const s of live) counts[s.status]++;
    const activeRunningCount = counts.busy + counts.running;

    let lede;
    if (!api.enabled) {
      lede = "当前为本地只读模式，仅展示本机日志与历史曲线；去掉 --no-api 启动即可实时同步云端算力。";
    } else if (auth.issue_kind === "missing_scope") {
      lede = "主号已绑定且本地自动续期通道正常，但上次授权页漏勾了 Colab 核心权限，按下方提示重新勾选「全选」即可立即显示真实算力。";
    } else if (!u) {
      lede = "正在向 Google Colab 拉取首次算力与显卡状态…";
    } else if (!live.length) {
      lede = `当前没有运行中的云端显卡（零扣费状态），账户剩余 ${fmt(u.balance)} 算力点。`;
    } else {
      lede = `当前共有 ${live.length} 台云端显卡在线，合计每小时消耗 ${fmt(u.rate_per_hour)} 算力点。` +
        (counts.idle ? ` 注意：其中 ${counts.idle} 台处于空闲状态但仍在计费！` : "");
    }
    $("lede").textContent = lede;

    renderAttention(state.insights);
    renderWatchCard(pilot.watch, currentWatcher());
    renderV3Overview(pilot);

    const waiting = api.enabled && !u && !api.error;
    const none = () => (waiting ? skel("value") : "–");
    $("s-balance").replaceChildren(u ? fmt(u.balance) : none());
    $("s-rate").replaceChildren(...(u ? [fmt(u.rate_per_hour), el("span", { className: "unit", textContent: "点/小时" })] : [none()]));
    const spent = state.insights.spend.today;
    $("s-rate-foot").textContent = spent != null ? `今日已消耗 ${fmt(spent)} 点（越低越省钱）` : "所有显卡合计耗速（越低越省钱）";

    const runway = $("s-runway");
    runway.className = "stat-value";
    const h = state.insights.runway.hours;
    if (u && h != null) {
      runway.replaceChildren(...(h >= 48
        ? [fmt(h / 24, 1), el("span", { className: "unit", textContent: "天" })]
        : [fmt(h, 1), el("span", { className: "unit", textContent: "小时" })]));
      if (h < state.insights.thresholds.runway_hours) runway.classList.add("bad");
      else if (h < 48) runway.classList.add("warn");
      const empty = state.insights.runway.empty_at;
      $("s-runway-foot").textContent = empty ? `预计 ${when(empty * 1000)} 耗尽` : "按当前耗速估算还能跑多久";
    } else {
      runway.replaceChildren(u ? "零消耗" : none());
      $("s-runway-foot").textContent = u ? "当前没有机器在扣点，非常省钱" : "按当前耗速估算还能跑多久";
    }

    $("s-machines").replaceChildren(api.enabled && u ? `${live.length} 台` : none());
    $("s-machines-foot").textContent = live.length
      ? [
          activeRunningCount && `${activeRunningCount} 台运行中`,
          counts.idle && `${counts.idle} 台空闲`,
          counts.orphan && `${counts.orphan} 台孤儿机`,
          counts.stopping && `${counts.stopping} 台释放中`,
        ].filter(Boolean).join(" · ")
      : "账号下在线运行/空闲的机器";

    const list = $("ov-sessions");
    if (!live.length) {
      list.replaceChildren(emptyState("li", ICON.chip, "当前没有运行中的云端显卡", "一旦通过 colab-pilot watch 或网页端开启了 GPU，1 分钟内会自动出现在这里。"));
    } else {
      replaceKeepingFocus(list, live.map((s) => el("li", { className: "clickable", dataset: { endpoint: s.endpoint } },
        el("span", { className: `ev-icon ${(s.status === "busy" || s.status === "running") ? "run" : s.status === "orphan" ? "bad" : ""}` }, icon(ICON.chip)),
        el("div", { className: "grow" },
          el("a", { className: `title row-link${s.name ? "" : " faint"}`, href: sessionHref(s.endpoint), textContent: s.name ?? "未命名云端机器", dataset: { key: s.endpoint } }),
          el("div", { className: "meta", textContent: machineMeta(s) })),
        s.metrics?.rate != null ? el("span", { className: "rate" }, ...rateParts(s.metrics)) : null,
        statusPill(s.status))));
    }
    renderJobs(state.insights.jobs);
    renderSpend(state.insights, live);
  }

  function machineMeta(s) {
    const m = s.metrics ?? {};
    const jobLabel = s.running || (s.active_job_entry ? `脱机作业 ${s.active_job_entry}` : s.active_job_id || null);
    const isActiveRun = s.status === "busy" || s.status === "running";
    return [
      hardware(s),
      jobLabel,
      m.uptime_s != null ? `已运行 ${dur(m.uptime_s)}` : null,
      (!isActiveRun && m.idle_s) ? `已空闲 ${dur(m.idle_s)}` : null,
    ].filter(Boolean).join(" · ") || s.endpoint;
  }

  function renderAttention(ins) {
    const items = ins.attention;
    const box = $("attention");
    box.hidden = items.length === 0;
    box.classList.toggle("critical", items.some((a) => a.severity === "critical"));
    $("attention-title").textContent = `有 ${items.length} 项提醒需要留意`;
    replaceKeepingFocus($("attention-list"), items.map((a) => {
      const actions = attentionLinks(a);
      if (a.command) {
        actions.push(copyCommand(
          a.command,
          a.kind === "orphan" ? "复制释放命令" : a.kind === "idle" ? "复制停机命令" : "复制命令",
          `cmd|${a.kind}|${a.subject}`
        ));
      }
      return el("li", { dataset: { kind: a.kind, subject: a.subject } },
        el("span", { className: `sev ${a.severity}` }),
        el("div", { className: "att-msg", textContent: a.message }),
        actions.length ? el("div", { className: "att-actions" }, ...actions) : null);
    }));
    $("orphan-hint").hidden = !items.some((a) => a.kind === "orphan");
  }

  function attentionLinks(a) {
    const links = [];
    const machine = a.endpoint ? state.sessions.find((s) => s.endpoint === a.endpoint)
      : a.session ? state.sessions.find((s) => s.name === a.session && s.status !== "gone") : null;
    const key = (what) => ({ key: `${what}|${a.kind}|${a.subject}` });
    if (machine) links.push(el("a", { className: "btn sm", href: sessionHref(machine.endpoint), textContent: "查看详情", dataset: key("details") }));
    if (a.path) {
      const open = el("a", { className: "btn sm", href: "#/logs", textContent: a.kind === "failed" ? "定位报错" : "查看日志", dataset: key("log") });
      open.addEventListener("click", () => { openLog(a.path); jumpToError = a.kind === "failed"; });
      links.push(open);
    } else if (a.kind === "failed" && a.session) {
      const open = el("a", { className: "btn sm", href: "#/history", textContent: "查看历史", dataset: key("history") });
      open.addEventListener("click", () => { selectedHistory = a.session; store.set("history", a.session); });
      links.push(open);
    }
    return links;
  }

  const openLog = (path) => { selectedLog = path; store.set("log", path); };
  const JOB_STATE = {
    failed: ["运行报错", "bad"],
    stalled: ["日志静默", "warn"],
    finished: ["已完成", "ok"],
    running: ["训练中", "run"],
    quiet: ["暂无新输出", "muted"],
  };
  const jobBadge = (j) => {
    const [label, tone] = JOB_STATE[j.state] ?? [j.state, "muted"];
    return el("span", { className: `badge ${tone}`, textContent: j.state === "stalled" ? `静默 ${dur(j.silent_s)}` : label });
  };

  function renderJobs(jobs) {
    const list = $("ov-jobs");
    if (!jobs.length) {
      list.replaceChildren(emptyState("li", ICON.file, "暂无训练日志文件", `使用 colab-pilot watch --exec 启动训练后，日志会自动写入 ${shortDir(state.log_dirs[0] ?? "_runtime\\logs")} 并在此画出进度与 Loss 曲线。`));
      return;
    }
    const newest = [...jobs].sort((a, b) => (a.silent_s ?? Infinity) - (b.silent_s ?? Infinity)).slice(0, 6);
    replaceKeepingFocus(list, newest.map((j) => {
      const pct = j.progress != null ? Math.floor(j.progress * 100) : null;
      const readings = [j.speed, ...Object.entries(j.metrics ?? {}).slice(0, 3).map(([k, v]) => `${k}=${num(v)}`)];
      const facts = [
        j.session && `运行于 ${j.session}`,
        ...(pct == null && !readings.some(Boolean) ? ["暂未输出进度条或 Loss 数值"] : readings),
        j.silent_s != null && !j.stalled && `更新于 ${j.silent_s < 5 ? "刚刚" : `${dur(j.silent_s)}前`}`,
      ].filter(Boolean);
      const name = el("a", { className: "job-name", href: "#/logs", textContent: j.name, title: tildify(j.path), dataset: { key: j.path } });
      name.addEventListener("click", () => openLog(j.path));
      const failed = j.state === "failed";
      let err = null;
      if (j.last_error) {
        err = el(failed ? "a" : "div", { className: `job-err${failed ? "" : " old"}`, textContent: j.last_error, title: failed ? "点击跳转到日志报错行" : `较早的错误记录：${j.last_error}` });
        if (failed) { err.href = "#/logs"; err.addEventListener("click", () => { openLog(j.path); jumpToError = true; }); }
      }
      const spark = el("span", { className: "spark", dataset: { path: j.path } });
      paintSpark(spark, j.path);
      return el("li", { dataset: { job: j.name, state: j.state } },
        el("span", { className: `ev-icon ${failed ? "bad" : j.state === "finished" ? "ok" : j.stalled ? "" : "run"}` }, icon(failed ? ICON.err : j.state === "finished" ? ICON.check : ICON.file)),
        el("div", { className: "grow" },
          el("div", { className: "job-top" },
            el("div", { className: "title" }, name),
            spark,
            jobBadge(j),
            pct != null ? el("span", { className: "job-pct", textContent: j.eta_s && j.state === "running" ? `${pct}% · 剩余约 ${dur(j.eta_s)}` : `${pct}%` }) : null),
          el("div", { className: "meta", textContent: facts.join(" · ") }),
          pct != null ? el("div", { className: `bar ${failed ? "bad" : j.state === "finished" ? "ok" : ""}`, attrs: { role: "progressbar", "aria-valuenow": String(pct), "aria-valuemin": "0", "aria-valuemax": "100", "aria-label": `${j.name} 训练进度` } },
            el("span", { style: `width:${Math.min(100, Math.max(0, pct))}%` })) : null,
          err));
    }));
    refreshSparks(newest.map((j) => j.path));
  }

  function renderSpend(ins, live) {
    const s = ins.spend;
    const hours = Object.entries(ins.machine_hours_7d).sort(([a], [b]) => a.localeCompare(b));
    const runs = ins.runs["24h"];
    const rows = [
      ["今日已消耗算力点", s.today != null ? `${fmt(s.today)} 点` : "–"],
      ["近 7 天累计消耗", s["7d"] != null ? `${fmt(s["7d"])} 点` : "–"],
      ["近 30 天累计消耗", s["30d"] != null ? `${fmt(s["30d"])} 点` : "–"],
      ["当前空闲浪费估算", ins.idle_cost ? withEstimate(`${fmt(ins.idle_cost)} 点`, live.some((x) => x.metrics?.idle_cost && x.metrics.rate_estimated)) : "–"],
      ["近 7 天显卡运行时长", hours.length ? hours.map(([k, v]) => `${k} ${fmt(v, 1)} 小时`).join(" · ") : "–"],
      ["近 24 小时执行统计", runs.ok + runs.failed ? `${runs.ok} 次成功 · ${runs.failed} 次失败` : "–"],
    ];
    $("ov-spend").replaceChildren(...rows.flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", {}, ...[v].flat())]));
    const since = s.measured_since;
    $("spend-since").textContent = since && since * 1000 > Date.now() - 29 * 86400e3
      ? `累计统计自 ${when(since * 1000)} 起（数据持久化于本机）`
      : "累计已消耗算力点与各卡型运行时长";
  }

  const EVENT = {
    session_created: ["创建云端显卡会话", "ok", ICON.plus],
    session_terminated: ["释放并关闭会话", "", ICON.stop],
    execution: ["执行云端代码", "run", ICON.play],
    automation: ["自动化脚本任务", "run", ICON.play],
    file_operation: ["上传或下载文件", "", ICON.file],
    repl_started: ["启动交互终端", "run", ICON.play],
    console_started: ["启动控制台", "run", ICON.play],
    drive_auth_needed: ["请求挂载 Google Drive", "", ICON.dot],
    drive_auth_success: ["Google Drive 挂载成功", "ok", ICON.check],
    stdin_request: ["等待终端输入", "", ICON.dot],
    input_reply: ["已提交输入", "", ICON.dot],
  };
  const TAG_LABELS = {
    accelerator: { NONE: "CPU" },
    machine_shape: { STANDARD: "标准内存", HIGH_RAM: "高内存" },
    reason: { user_requested: "手动释放", run_completed: "任务完成", run_failed: "任务失败", pruned: "云端已回收" },
    via: {},
  };
  const eventInfo = (ev) => {
    const [title, tone, ic] = EVENT[ev.type] ?? [(ev.type ?? "事件").replaceAll("_", " "), "", ICON.dot];
    return ev.error ? [title, "bad", ICON.err] : [title, tone, ic];
  };

  let activityKey = null;
  async function refreshActivity() {
    try {
      const data = await getJSON("/api/activity?limit=8");
      const key = JSON.stringify(data.events);
      if (key === activityKey) return;
      activityKey = key;
      const list = $("ov-activity");
      if (!data.events.length) {
        list.replaceChildren(emptyState("li", ICON.clock, "暂无本机操作记录", "当你使用 colab-pilot 申请显卡、运行代码或退卡后，流水会实时记录在这里。"));
        return;
      }
      list.replaceChildren(...data.events.map((ev) => {
        const [title, tone, ic] = eventInfo(ev);
        const t = ev.timestamp ? Date.parse(ev.timestamp) : null;
        return el("li", {},
          el("span", { className: `ev-icon ${tone}` }, icon(ic)),
          el("div", { className: "grow" },
            el("div", { className: "title", textContent: title }),
            el("div", { className: "meta", textContent: ev.error ? `${ev.session} · ${ev.error}` : ev.session })),
          el("span", { className: "time", textContent: t ? rel(t) : "", title: t ? new Date(t).toLocaleString("zh-CN") : "" }));
      }));
    } catch {}
  }

  /* ---------- 训练指标曲线 ---------- */
  const seriesCache = new Map();
  async function loadSeries(path, points, maxAge = 10e3) {
    const key = `${points}|${path}`;
    const hit = seriesCache.get(key);
    if (hit && Date.now() - hit.at < maxAge) return hit.series;
    const data = await getJSON(`/api/metrics?points=${points}&path=${encodeURIComponent(path)}`);
    seriesCache.set(key, { at: Date.now(), series: data.series });
    return data.series;
  }
  const xLabel = (p) => (p[1] != null ? `第 ${p[1].toLocaleString("zh-CN")} 步` : `第 ${p[0].toLocaleString("zh-CN")} 行`);
  function trend(s) {
    const first = s.points[0][2], last = s.points.at(-1)[2];
    return `${s.name}：${num(first)} → ${num(last)}（共 ${s.count} 个采样点）${metricHint(s.name)}`;
  }

  function paintSpark(span, path) {
    const s = seriesCache.get(`60|${path}`)?.series?.[0];
    span.hidden = !s;
    if (!s) { span.replaceChildren(); return; }
    const W = 72, H = 18, vs = s.points.map((p) => p[2]);
    const lo = Math.min(...vs), hi = Math.max(...vs), n = s.points.length;
    const d = s.points.map((p, i) => `${i ? "L" : "M"}${((i / (n - 1)) * (W - 4) + 2).toFixed(1)},${(hi === lo ? H / 2 : H - 3 - ((p[2] - lo) / (hi - lo)) * (H - 6)).toFixed(1)}`).join("");
    const svg = sv("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, class: "spark-svg", "aria-hidden": "true" }, null);
    svg.append(sv("path", { d, class: "spark-line" }));
    span.replaceChildren(svg);
    span.title = trend(s);
    span.setAttribute("aria-label", trend(s));
    span.setAttribute("role", "img");
  }
  async function refreshSparks(paths) {
    for (const path of paths) {
      try { await loadSeries(path, 60, 15e3); } catch { continue; }
      for (const span of document.querySelectorAll(".spark")) if (span.dataset.path === path) paintSpark(span, path);
    }
  }

  function drawMetricChart(box, s, height = 150) {
    const W = box.clientWidth || 600, H = height;
    const m = { t: 12, r: 64, b: 24, l: 52 };
    const iw = W - m.l - m.r, ih = H - m.t - m.b;
    const pts = s.points;
    let lo = Math.min(...pts.map((p) => p[2])), hi = Math.max(...pts.map((p) => p[2]));
    if (hi - lo < 1e-12) { hi += Math.abs(hi) * 0.1 || 1; lo -= Math.abs(lo) * 0.1 || 1; }
    const step = niceStep(hi - lo, 3);
    lo = Math.floor(lo / step) * step; hi = Math.ceil(hi / step) * step;
    const x0 = pts[0][0], x1 = Math.max(pts.at(-1)[0], x0 + 1);
    const X = (x) => m.l + ((x - x0) / (x1 - x0)) * iw;
    const Y = (v) => m.t + ih - ((v - lo) / (hi - lo)) * ih;
    const svg = sv("svg", { viewBox: `0 0 ${W} ${H}`, class: "metric-svg", role: "img", "aria-label": trend(s) });
    svg.style.height = `${H}px`;
    const grid = sv("g", { class: "chart-grid" }), axis = sv("g", { class: "chart-axis" });
    for (let v = lo; v <= hi + step / 2; v += step) {
      const y = Math.round(Y(v)) + 0.5;
      grid.append(sv("line", { x1: m.l, x2: m.l + iw, y1: y, y2: y }));
      axis.append(sv("text", { x: m.l - 10, y: y + 4, "text-anchor": "end" }, num(v)));
    }
    axis.append(sv("text", { x: m.l, y: H - 6, "text-anchor": "start" }, xLabel(pts[0])));
    axis.append(sv("text", { x: m.l + iw, y: H - 6, "text-anchor": "end" }, xLabel(pts.at(-1))));
    const d = pts.map((p, i) => `${i ? "L" : "M"}${X(p[0]).toFixed(1)},${Y(p[2]).toFixed(1)}`).join("");
    const last = pts.at(-1);
    const cross = sv("line", { class: "chart-cross", y1: m.t, y2: m.t + ih, visibility: "hidden" });
    const dot = sv("circle", { class: "chart-end", r: 3.5, visibility: "hidden" });
    const hit = sv("rect", { class: "chart-hit", x: m.l, y: m.t, width: iw, height: ih + 1 });
    svg.append(grid, axis, sv("path", { class: "chart-line", d }), sv("circle", { class: "chart-end", cx: X(last[0]), cy: Y(last[2]), r: 3.5 }),
      sv("text", { class: "chart-end-label", x: X(last[0]) + 8, y: Y(last[2]) + 4 }, num(last[2])), cross, dot, hit);
    const tip = el("div", { className: "tooltip", hidden: true });
    box.replaceChildren(svg, tip);
    const show = (evt) => {
      const rect = svg.getBoundingClientRect();
      const x = x0 + ((((evt.clientX - rect.left) / rect.width) * W - m.l) / iw) * (x1 - x0);
      let best = pts[0];
      for (const p of pts) if (Math.abs(p[0] - x) < Math.abs(best[0] - x)) best = p;
      const cx = X(best[0]), cy = Y(best[2]);
      cross.setAttribute("x1", cx); cross.setAttribute("x2", cx); cross.setAttribute("visibility", "visible");
      dot.setAttribute("cx", cx); dot.setAttribute("cy", cy); dot.setAttribute("visibility", "visible");
      tip.replaceChildren(
        el("div", { className: "tip-label", textContent: best[1] != null ? `第 ${best[1].toLocaleString("zh-CN")} 步 · 第 ${best[0].toLocaleString("zh-CN")} 行` : `第 ${best[0].toLocaleString("zh-CN")} 行` }),
        el("div", { className: "tip-row" }, el("span", { className: "key" }), `${s.name} `, el("span", { className: "tip-val", textContent: num(best[2]) })));
      tip.hidden = false;
      const scale = rect.width / W, half = tip.offsetWidth / 2;
      tip.style.left = `${Math.min(Math.max(cx * scale, half + 4), box.clientWidth - half - 4)}px`;
      const below = cy * scale - tip.offsetHeight - 10 < 0;
      tip.style.top = `${below ? cy * scale + 12 : cy * scale - 6}px`;
      tip.style.transform = below ? "translate(-50%, 0)" : "translate(-50%, -100%)";
    };
    const hide = () => { tip.hidden = true; cross.setAttribute("visibility", "hidden"); dot.setAttribute("visibility", "hidden"); };
    hit.addEventListener("pointermove", show);
    hit.addEventListener("pointerdown", show);
    hit.addEventListener("pointerleave", hide);
  }

  function renderMetricPanel(seg, box, caption, series) {
    const s = series.find((x) => x.name === selectedMetric) ?? series[0];
    seg.hidden = series.length < 2;
    seg.replaceChildren(...series.map((x) => el("button", { type: "button", textContent: x.name, dataset: { metric: x.name }, attrs: { "aria-pressed": String(x === s) } })));
    caption.textContent = trend(s);
    drawMetricChart(box, s);
  }

  /* ---------- 算力走势图 ---------- */
  function niceStep(span, count) {
    const raw = span / Math.max(1, count);
    const mag = 10 ** Math.floor(Math.log10(raw));
    const n = raw / mag;
    return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10) * mag;
  }
  const RANGE_MS = { "1h": 3600e3, "24h": 86400e3, "7d": 7 * 86400e3, "30d": 30 * 86400e3 };
  const RANGE_LABEL = { "1h": "最近 1 小时", "24h": "最近 24 小时", "7d": "最近 7 天", "30d": "最近 30 天" };
  let axisSpan = 0;
  const timeFmt = (ms) => {
    const d = new Date(ms);
    return axisSpan < 2 * 86400e3
      ? d.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false })
      : d.toLocaleDateString("zh-CN", { month: "numeric", day: "numeric" });
  };
  const fullTime = (ms) => new Date(ms).toLocaleString("zh-CN", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
  const valueFmt = (v) => (measure === "rate" ? `${fmt(v)} 点/小时` : `${fmt(v)} 点`);

  function drawChart() {
    const svg = $("chart");
    const interval = state?.config?.interval ?? 60;
    const points = (lastUsage ?? []).map((p) => ({ t: p.t * 1000, v: measure === "rate" ? p.rate : p.balance })).filter((p) => p.v != null);
    const enough = points.length >= 2;
    svg.style.display = enough ? "" : "none";
    $("chart-empty").hidden = enough;
    $("tooltip").hidden = true;
    renderChartTable();

    const partial = points.length > 0 && points[0].t > Date.now() - RANGE_MS[range] + 60e3;
    const span = partial ? `自 ${fullTime(points[0].t)} 起` : RANGE_LABEL[range];
    if (points.length) {
      const first = points[0].v, last = points.at(-1).v;
      if (measure === "balance") {
        const d = last - first;
        const note = Math.abs(d) < 0.005 ? `${span}余额基本无变化` : `${span}余额变动 ${d > 0 ? "+" : "−"}${fmt(Math.abs(d))} 点`;
        $("chart-caption").textContent = `${note} · Google 每隔一段时间刷新一次点卡余额（越高越充足）`;
        $("chart-guide").textContent = "图表导读：纵轴为剩余算力点余额（越高越充足），横轴为时间；绿色三角表示开机，灰色方块表示关机。";
      } else {
        $("chart-caption").textContent = `${span}最高耗点速度 ${fmt(Math.max(...points.map((p) => p.v)))} 点/小时（越低越省钱）`;
        $("chart-guide").textContent = "图表导读：纵轴为每小时算力消耗速率（越低越省钱），横轴为时间；开机瞬间速率阶梯上升。";
      }
      const d = (lastUsage.at(-1).balance ?? 0) - (lastUsage[0].balance ?? 0);
      $("s-balance-foot").replaceChildren(
        Math.abs(d) < 0.005 ? "近期余额平稳" : el("span", { className: "delta down", textContent: `${d > 0 ? "+" : "−"}${fmt(Math.abs(d))} 点` }),
        ` · ${span}`
      );
    } else {
      $("chart-caption").textContent = `面板运行期间每 ${Math.round(interval)} 秒自动记录一次算力采样并持久化到本机 _runtime 目录`;
      $("s-balance-foot").textContent = "点卡余额（越高越充足）";
    }
    if (!enough) {
      $("chart-empty-desc").textContent = state?.config?.api_enabled === false
        ? "历史曲线需要连接 Colab 接口采样，请去掉 --no-api 后启动面板。"
        : `连接正常后每 ${Math.round(interval)} 秒保存一个采样点，满 2 个点即自动画出走势曲线（重启电脑不丢失历史）。`;
      svg.replaceChildren();
      return;
    }

    const W = svg.clientWidth || 800, H = 290;
    const m = { t: 18, r: 76, b: 30, l: 54 };
    const iw = W - m.l - m.r, ih = H - m.t - m.b;
    const now = Date.now();
    const x0 = Math.max(points[0].t, now - RANGE_MS[range]), x1 = Math.max(now, points.at(-1).t);
    axisSpan = x1 - x0;
    let lo = Math.min(...points.map((p) => p.v)), hi = Math.max(...points.map((p) => p.v));
    if (measure === "rate") lo = 0;
    if (hi - lo < 1e-9) { hi += 1; lo = measure === "rate" ? 0 : lo - 1; }
    const step = niceStep(hi - lo, 4);
    let places = 0;
    while (places < 6 && Math.abs(step * 10 ** places - Math.round(step * 10 ** places)) > 1e-6) places++;
    lo = Math.floor(lo / step) * step; hi = Math.ceil(hi / step) * step;
    const X = (t) => m.l + ((t - x0) / (x1 - x0)) * iw;
    const Y = (v) => m.t + ih - ((v - lo) / (hi - lo)) * ih;

    const grid = sv("g", { class: "chart-grid" });
    const axis = sv("g", { class: "chart-axis" });
    for (let v = lo; v <= hi + step / 2; v += step) {
      const y = Math.round(Y(v)) + 0.5;
      grid.append(sv("line", { x1: m.l, x2: m.l + iw, y1: y, y2: y }));
      axis.append(sv("text", { x: m.l - 10, y: y + 4, "text-anchor": "end" }, v.toLocaleString("zh-CN", { minimumFractionDigits: places, maximumFractionDigits: places })));
    }
    const ticks = Math.max(2, Math.min(6, Math.floor(iw / 120)));
    for (let i = 0; i <= ticks; i++) {
      const t = x0 + ((x1 - x0) * i) / ticks;
      axis.append(sv("text", { x: X(t), y: m.t + ih + 20, "text-anchor": i === 0 ? "start" : i === ticks ? "end" : "middle" }, timeFmt(t)));
    }

    const gap = Math.max(3 * interval * 1000, 5 * 60e3);
    const segs = [[points[0]]];
    for (let i = 1; i < points.length; i++) {
      if (points[i].t - points[i - 1].t > gap) segs.push([]);
      segs.at(-1).push(points[i]);
    }
    const base = m.t + ih;
    const area = sv("g"), line = sv("g");
    for (const seg of segs) {
      const d = seg.map((p, i) => !i ? `M${X(p.t).toFixed(1)},${Y(p.v).toFixed(1)}`
        : measure === "rate" ? `H${X(p.t).toFixed(1)}V${Y(p.v).toFixed(1)}`
        : `L${X(p.t).toFixed(1)},${Y(p.v).toFixed(1)}`).join("");
      if (seg.length > 1) area.append(sv("path", { class: "chart-area", d: `${d}L${X(seg.at(-1).t).toFixed(1)},${base}L${X(seg[0].t).toFixed(1)},${base}Z` }));
      line.append(sv("path", { class: "chart-line", d: seg.length > 1 ? d : `${d}l0.01,0` }));
    }
    const marks = sv("g", { class: "chart-marks" });
    const events = lastEvents.map((e) => ({ ...e, ms: e.t * 1000 })).filter((e) => e.ms >= x0 && e.ms <= x1);
    for (const e of events) {
      const x = Math.round(X(e.ms)) + 0.5;
      const g = sv("g", { class: `chart-mark ${e.kind}` });
      g.append(sv("title", {}, `${e.name} ${e.kind === "start" ? "开机" : "关机"} (${e.hardware}) · ${fullTime(e.ms)}`),
        sv("line", { x1: x, x2: x, y1: m.t, y2: base }),
        e.kind === "start" ? sv("path", { d: `M${x - 4.5},${base + 1}L${x + 4.5},${base + 1}L${x},${base - 6}Z` })
          : sv("rect", { x: x - 3.5, y: base - 6, width: 7, height: 7, rx: 1 }));
      marks.append(g);
    }
    const lastP = points.at(-1);
    const end = sv("circle", { class: "chart-end", cx: X(lastP.t), cy: Y(lastP.v), r: 4 });
    const endLabel = sv("text", { class: "chart-end-label", x: X(lastP.t) + 10, y: Y(lastP.v) + 4 }, fmt(lastP.v));
    const cross = sv("line", { class: "chart-cross", y1: m.t, y2: base, visibility: "hidden" });
    const hoverDot = sv("circle", { class: "chart-end", r: 4, visibility: "hidden" });
    const hit = sv("rect", { class: "chart-hit", x: m.l, y: m.t, width: iw, height: ih + 1 });
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.setAttribute("aria-label", `${span}${measure === "rate" ? "耗点速度" : "算力点余额"}，最新值 ${valueFmt(lastP.v)}`);
    const defs = sv("defs");
    const fade = sv("linearGradient", { id: "usage-fill", x1: 0, y1: 0, x2: 0, y2: 1 });
    fade.append(sv("stop", { offset: "0%", class: "chart-fill-top" }), sv("stop", { offset: "100%", class: "chart-fill-bottom" }));
    defs.append(fade);
    svg.replaceChildren(defs, grid, area, marks, line, axis, cross, end, endLabel, hoverDot, hit);

    const tip = $("tooltip");
    const show = (evt) => {
      const rect = svg.getBoundingClientRect();
      const px = ((evt.clientX - rect.left) / rect.width) * W;
      const t = x0 + ((px - m.l) / iw) * (x1 - x0);
      let best = points[0];
      for (const p of points) if (Math.abs(p.t - t) < Math.abs(best.t - t)) best = p;
      const cx = X(best.t), cy = Y(best.v);
      cross.setAttribute("x1", cx); cross.setAttribute("x2", cx); cross.setAttribute("visibility", "visible");
      hoverDot.setAttribute("cx", cx); hoverDot.setAttribute("cy", cy); hoverDot.setAttribute("visibility", "visible");
      const near = events.filter((e) => Math.abs(X(e.ms) - px) <= 8);
      tip.replaceChildren(
        el("div", { className: "tip-label", textContent: fullTime(best.t) }),
        el("div", { className: "tip-row" }, el("span", { className: "key" }), `${measure === "rate" ? "耗点速度" : "算力余额"} `, el("span", { className: "tip-val", textContent: valueFmt(best.v) })),
        ...near.map((e) => el("div", { className: `tip-event ${e.kind}`, textContent: `${e.name} ${e.kind === "start" ? "开机" : "关机"} · ${e.hardware} · ${new Date(e.ms).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false })}` })));
      tip.hidden = false;
      const scale = rect.width / W;
      const wrap = $("chart-wrap"), off = rect.left - wrap.getBoundingClientRect().left;
      const half = tip.offsetWidth / 2, px2 = cx * scale + off, py = cy * scale + 8;
      tip.style.left = `${Math.min(Math.max(px2, half + 4), wrap.clientWidth - half - 4)}px`;
      const below = py - tip.offsetHeight - 10 < 0;
      tip.style.top = `${below ? py + 12 : py - 6}px`;
      tip.style.transform = below ? "translate(-50%, 0)" : "translate(-50%, -100%)";
    };
    const hide = () => { tip.hidden = true; cross.setAttribute("visibility", "hidden"); hoverDot.setAttribute("visibility", "hidden"); };
    hit.addEventListener("pointermove", show);
    hit.addEventListener("pointerdown", show);
    hit.addEventListener("pointerleave", hide);
  }

  function renderChartTable() {
    if ($("chart-table").hidden) return;
    const rows = (lastUsage ?? []).slice(-60).reverse();
    $("chart-table-body").replaceChildren(...(rows.length ? rows.map((p) => el("tr", {},
      el("td", { textContent: fullTime(p.t * 1000) }),
      el("td", { className: "num", textContent: fmt(p.balance) }),
      el("td", { className: "num", textContent: fmt(p.rate) }))) : [el("tr", {}, el("td", { colSpan: 3, className: "faint", textContent: "暂无采样记录。" }))]));
  }
  $("table-toggle").addEventListener("click", () => {
    const t = $("chart-table");
    t.hidden = !t.hidden;
    $("table-toggle").textContent = t.hidden ? "查看数据表" : "收起数据表";
    renderChartTable();
  });

  async function refreshUsage() {
    try {
      const data = await getJSON(`/api/usage?range=${range}`);
      lastUsage = data.points;
      lastEvents = data.events ?? [];
      drawChart();
    } catch {}
  }
  function setPressed(groupId, attr, value) {
    for (const b of $(groupId).querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.dataset[attr] === value));
  }
  $("measure-seg").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    measure = b.dataset.measure; store.set("measure", measure); setPressed("measure-seg", "measure", measure); drawChart();
  });
  $("range-seg").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    range = b.dataset.range; store.set("range", range); setPressed("range-seg", "range", range); refreshUsage();
  });
  setPressed("measure-seg", "measure", measure);
  setPressed("range-seg", "range", range);
  let resizeTimer;
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      if (route === "overview") drawChart();
      if (route === "logs") refreshLogMetrics();
      if (selectedSession) refreshDrawerData();
    }, 120);
  });

  let adoptingEndpoints = new Set();

  async function handleAdoptOrphan(endpoint, gpu) {
    if (!endpoint || adoptingEndpoints.has(endpoint)) return;
    adoptingEndpoints.add(endpoint);
    if (route === "sessions") renderSessions();
    try {
      const res = await postJSON("/api/sessions/adopt", { endpoint, gpu });
      const info = res.adopted ?? {};
      toast(`⚡ 已成功收编接管：${info.session || endpoint}`, {
        tone: "success",
        description: `该 ${info.accelerator || "GPU"} 已正式纳入本机全功能托管，现在可直接测显存、投递脱机训练、转存云盘与安全退卡！`,
        duration: 7000,
      });
      await refreshState();
    } catch (err) {
      toast("收编孤儿实例失败", { tone: "error", description: err.message, duration: 7000 });
    } finally {
      adoptingEndpoints.delete(endpoint);
      if (route === "sessions") renderSessions();
    }
  }

  /* ---------- 云端显卡页 ---------- */
  function renderSessions() {
    const pilot = state.pilot ?? {};
    const probes = pilot.probes ?? {};
    const counts = { all: state.sessions.length, busy: 0, idle: 0, orphan: 0, gone: 0 };
    for (const s of state.sessions) {
      if (s.status === "running") counts.busy++;
      else if (s.status in counts) counts[s.status]++;
    }
    for (const n of document.querySelectorAll("#status-seg [data-n]")) n.textContent = String(counts[n.dataset.n] ?? 0);
    const q = $("session-search").value.trim().toLowerCase();
    const rows = state.sessions.filter((s) =>
      (statusFilter === "all" || s.status === statusFilter || (statusFilter === "busy" && s.status === "running")) &&
      (!q || [s.name, s.accelerator, hardware(s), s.endpoint, s.running, s.active_job_id, s.active_job_entry].some((v) => (v ?? "").toLowerCase().includes(q))));
    replaceKeepingFocus($("sessions-body"), rows.map((s) => {
      const hint = s.active_job_entry
        ? `脱机训练中：${s.active_job_entry}`
        : (STATUS[s.status] ?? [])[1];
      const m = s.metrics ?? {};
      const targetKey = s.name || s.endpoint;
      const isLive = LIVE.has(s.status);
      const isActiveRun = s.status === "busy" || s.status === "running";
      const probe = probes[targetKey] || probes[s.endpoint] || null;
      const runIdleText = [m.uptime_s != null ? `运行 ${dur(m.uptime_s)}` : null, (!isActiveRun && m.idle_s) ? `空闲 ${dur(m.idle_s)}` : null].filter(Boolean).join(" / ") || (isActiveRun ? "运行中" : "–");

      const actionWrap = el("div", { className: "sess-actions" });
      if (isLive && targetKey) {
        if (s.status === "orphan" && s.endpoint) {
          const busyAdopt = adoptingEndpoints.has(s.endpoint);
          const adoptBtn = el("button", {
            className: "btn sm primary adopt-btn",
            type: "button",
            disabled: busyAdopt,
            textContent: busyAdopt ? "正在收编…" : "⚡ 一键收编接管",
          });
          adoptBtn.addEventListener("click", (e) => { e.stopPropagation(); handleAdoptOrphan(s.endpoint, s.accelerator); });
          actionWrap.append(adoptBtn);
        }
        const probeBtn = el("button", { className: "btn sm", type: "button", textContent: "🔍 测显存/利用率" });
        probeBtn.addEventListener("click", (e) => { e.stopPropagation(); handleProbeSession(targetKey); });
        const filesBtn = el("button", { className: "btn sm", type: "button", textContent: "📂 云端文件 & 转存云盘" });
        filesBtn.addEventListener("click", (e) => { e.stopPropagation(); openFilesDrawer(targetKey); });
        const stopBtn = el("button", { className: "btn sm danger-soft", type: "button", textContent: "🛑 安全退卡" });
        stopBtn.addEventListener("click", (e) => { e.stopPropagation(); openStopModal(s); });
        actionWrap.append(probeBtn, filesBtn, stopBtn);
      } else {
        actionWrap.append(el("span", { className: "faint small", textContent: "已释放" }));
      }

      return el("tr", { className: "clickable", dataset: { endpoint: s.endpoint } },
        el("td", { className: `name${s.name ? "" : " unknown"}`, title: [s.name, s.endpoint].filter(Boolean).join("\n") },
          el("div", {}, el("a", { className: "row-link", href: sessionHref(s.endpoint), textContent: s.name ?? "未命名机器", dataset: { key: s.endpoint } })),
          el("div", { className: "ep", textContent: s.endpoint ?? "" })),
        el("td", { className: "st", title: hint ?? "" }, statusPill(s.status), hint ? el("span", { className: "status-hint", textContent: hint }) : null),
        el("td", { className: "meta-cell", dataset: { label: "显卡规格" } }, hardware(s) ? el("span", { className: "tag", textContent: hardware(s) }) : "–"),
        el("td", { className: "meta-cell", dataset: { label: "显存/利用率" } }, renderProbeCell(targetKey, probe)),
        el("td", { className: `num meta-cell${m.uptime_s != null || m.idle_s ? "" : " empty-val"}`, dataset: { label: "已运行/空闲" }, textContent: runIdleText }),
        el("td", { className: `num meta-cell${m.rate != null ? "" : " empty-val"}`, dataset: { label: "耗点速度" } }, ...rateParts(m)),
        el("td", { className: "meta-cell", dataset: { label: "快捷操作" } }, actionWrap));
    }));
    const empty = rows.length === 0;
    $("sessions-table").hidden = empty;
    $("sessions-empty").hidden = !empty;
    const anySessions = state.sessions.length > 0;
    $("sessions-empty-title").textContent = anySessions ? "没有符合筛选条件的显卡会话" : "当前没有运行中的云端显卡";
    $("sessions-empty-desc").textContent = anySessions ? "可以尝试切换其他状态标签或清空搜索关键字。" : "此刻没有机器在扣减算力点，非常省钱。如需温和蹲一张 A100 并跑完自动退卡，可复制下方命令：";
    $("sessions-snippet").hidden = anySessions;
    renderOfflineJobs(pilot.jobs ?? []);
  }
  $("status-seg").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    statusFilter = b.dataset.status; setPressed("status-seg", "status", statusFilter); renderSessions();
  });
  $("session-search").addEventListener("input", () => state && renderSessions());
  document.addEventListener("keydown", (e) => {
    if (e.key !== "/" || e.metaKey || e.ctrlKey || /input|textarea|select/i.test(document.activeElement?.tagName ?? "")) return;
    const target = route === "sessions" ? $("session-search") : route === "logs" ? $("log-filter") : null;
    if (target) { e.preventDefault(); target.focus(); }
  });

  /* ---------- 训练日志页 ---------- */
  let logLines = [];
  let logKey = null;
  function renderLogList() {
    const pane = $("log-list");
    if (!state.logs.find((l) => l.path === selectedLog)) {
      const newest = state.logs.reduce((a, b) => ((b.mtime ?? 0) > (a?.mtime ?? 0) ? b : a), null);
      selectedLog = newest?.path ?? null;
    }
    const dirs = state.log_dirs.map(shortDir);
    $("logs-lede").title = state.log_dirs.join("\n");
    $("logs-lede").textContent = `自动监控 ${dirs.join("、") || "日志目录"} 中的 *.log / *.out / *.err 文件，实时绘制 Loss 等训练指标曲线。`;
    if (!state.logs.length) {
      pane.replaceChildren(emptyState("div", ICON.terminal, "暂无训练日志文件", `使用 colab-pilot watch --exec 启动训练后日志会自动出现。`));
      return;
    }
    const jobs = Object.fromEntries(state.insights.jobs.map((j) => [j.path, j]));
    const statusOf = Object.fromEntries(state.sessions.filter((s) => s.name && s.status !== "gone").map((s) => [s.name, s.status]));
    replaceKeepingFocus(pane, state.logs.map((l) => {
      const j = jobs[l.path];
      const machine = j?.session ? statusOf[j.session] ?? "gone" : null;
      const pct = j?.progress != null ? `${Math.floor(j.progress * 100)}%` : null;
      const b = el("button", { type: "button", dataset: { key: l.path, state: j?.state ?? "" }, attrs: { "aria-current": String(l.path === selectedLog) } },
        el("div", { className: "pl-row" },
          machine ? el("span", { className: `pl-dot ${machine}`, title: `所属机器 ${j.session}（${(STATUS[machine] ?? [machine])[0]}）` }) : null,
          el("div", { className: "pl-title", textContent: l.name }),
          j && ["failed", "stalled", "finished"].includes(j.state) ? jobBadge(j) : null),
        el("div", { className: "pl-meta", textContent: l.exists ? [pct, j?.session && `机器 ${j.session}`, bytes(l.size), rel(l.mtime * 1000)].filter(Boolean).join(" · ") : "文件已删除" }));
      b.addEventListener("click", () => { if (selectedLog !== l.path) showLog(l.path); });
      return b;
    }));
  }
  function showLog(path) {
    selectedLog = path; store.set("log", path); logKey = null; logLines = []; errIndex = -1;
    $("log-view").replaceChildren(el("div", { className: "term-empty" }, icon(ICON.spinner), "正在加载日志…"));
    renderLogList(); refreshLog(true);
  }
  const isErrorLine = (line) =>
    /Traceback \(most recent call last\)|\b[A-Z]\w*(?:Error|Exception)\b/.test(line) ||
    /\bout of memory\b|^\s*(?:error|fatal|failed)\b/i.test(line);
  const WARN = /(warn|deprecat)/i;
  function logStatusRight() {
    const entry = state?.logs.find((l) => l.path === selectedLog);
    $("term-right").textContent = entry?.exists ? `${bytes(entry.size)} · 更新于 ${rel(entry.mtime * 1000)}` : "";
  }
  function paintLog(forceBottom = false) {
    const view = $("log-view");
    const q = $("log-filter").value;
    const ql = q.toLowerCase();
    const shown = [];
    logLines.forEach((line, i) => { if (!ql || line.toLowerCase().includes(ql)) shown.push([i + 1, line]); });
    if (!selectedLog) {
      view.replaceChildren(el("div", { className: "term-empty", textContent: "请在左侧选择一个日志文件查看实时输出。" }));
    } else if (!shown.length) {
      view.replaceChildren(el("div", { className: "term-empty", textContent: logLines.length ? `没有包含“${q}”的日志行。` : "日志文件为空，正在等待输出…" }));
    } else {
      view.replaceChildren(...shown.map(([n, line]) => {
        const row = el("div", { className: `tl${isErrorLine(line) ? " err" : WARN.test(line) ? " warn" : ""}` }, el("span", { className: "ln", textContent: String(n) }));
        const body = el("span");
        if (ql) {
          const low = line.toLowerCase();
          let i = 0;
          for (let j = low.indexOf(ql); j !== -1; j = low.indexOf(ql, i)) {
            body.append(line.slice(i, j), el("mark", { textContent: line.slice(j, j + q.length) }));
            i = j + q.length;
          }
          body.append(line.slice(i));
        } else body.textContent = line || " ";
        row.append(body);
        return row;
      }));
    }
    const errs = logLines.filter((l) => isErrorLine(l)).length;
    $("term-left").textContent = selectedLog ? `共 ${logLines.length} 行${q ? ` · 匹配 ${shown.length} 行` : ""}${errs ? ` · 发现 ${errs} 行报错` : ""}` : "";
    const jump = $("err-jump");
    jump.hidden = !view.querySelector(".tl.err");
    jump.textContent = "跳转到报错";
    if (jumpToError && !jump.hidden) { jumpToError = false; errIndex = -1; goToError(); }
    else if ($("follow").checked || forceBottom) pinLog();
    logStatusRight();
  }
  let errIndex = -1;
  function goToError() {
    const rows = [...$("log-view").querySelectorAll(".tl.err")];
    if (!rows.length) return;
    errIndex = errIndex <= 0 ? rows.length - 1 : errIndex - 1;
    const row = rows[errIndex];
    $("follow").checked = false;
    for (const r of rows) r.classList.remove("flash");
    row.classList.add("flash");
    centerError();
    document.fonts?.ready.then(centerError);
    $("err-jump").textContent = rows.length > 1 ? `跳转到报错（第 ${errIndex + 1}/${rows.length} 处）` : "跳转到报错";
  }
  function centerError() {
    const view = $("log-view"), row = view.querySelector(".tl.flash");
    if (!row || $("follow").checked) return;
    pinning = true;
    view.scrollTop += row.getBoundingClientRect().top - view.getBoundingClientRect().top - view.clientHeight / 3;
    requestAnimationFrame(() => { pinning = false; });
  }
  $("err-jump").addEventListener("click", goToError);
  const keepLogPlace = () => { if ($("follow").checked) pinLog(); else centerError(); };
  new ResizeObserver(keepLogPlace).observe($("log-view"));

  async function refreshLogMetrics() {
    const panel = $("log-metrics");
    if (!selectedLog) { panel.hidden = true; return; }
    const path = selectedLog;
    let series;
    try { series = await loadSeries(path, 300, 5e3); } catch { return; }
    if (path !== selectedLog) return;
    const wasHidden = panel.hidden;
    panel.hidden = !series.length;
    if (series.length) renderMetricPanel($("metric-seg"), $("log-metric-chart"), $("metric-caption"), series);
    if (wasHidden !== panel.hidden) keepLogPlace();
  }
  $("metric-seg").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    selectedMetric = b.dataset.metric; store.set("metric", selectedMetric); refreshLogMetrics();
  });
  async function refreshLog(forceBottom = false) {
    const file = $("term-file");
    file.title = selectedLog ?? "";
    if (selectedLog) {
      const cut = Math.max(selectedLog.lastIndexOf("/"), selectedLog.lastIndexOf("\\")) + 1;
      file.replaceChildren(el("span", { className: "dir", textContent: `${shortDir(selectedLog.slice(0, cut))}\\` }), selectedLog.slice(cut));
    } else file.textContent = "未选择日志文件";
    if (!selectedLog) { logLines = []; paintLog(); refreshLogMetrics(); return; }
    refreshLogMetrics();
    const requested = selectedLog;
    try {
      const data = await getJSON(`/api/log?lines=2000&path=${encodeURIComponent(requested)}`);
      if (requested !== selectedLog) return;
      const key = selectedLog + "\n" + data.lines.join("\n");
      if (key === logKey && !forceBottom && !jumpToError) { logStatusRight(); return; }
      logKey = key;
      logLines = data.lines;
      paintLog(forceBottom);
    } catch (e) {
      if (requested !== selectedLog) return;
      $("log-view").replaceChildren(el("div", { className: "term-empty", textContent: `无法读取日志（${e.message}）。` }));
      logKey = null;
    }
  }
  $("log-filter").addEventListener("input", () => paintLog());
  let pinning = false;
  function pinLog() {
    const view = $("log-view");
    pinning = true;
    view.scrollTop = view.scrollHeight;
    requestAnimationFrame(() => { pinning = false; });
  }
  $("log-view").addEventListener("scroll", () => {
    const view = $("log-view");
    const atBottom = view.scrollTop + view.clientHeight >= view.scrollHeight - 8;
    if (!pinning && !atBottom && $("follow").checked) $("follow").checked = false;
  });
  $("follow").addEventListener("change", (e) => { if (e.target.checked) pinLog(); });
  document.fonts?.ready.then(() => { if ($("follow").checked) pinLog(); });
  $("log-copy").innerHTML = ICON.copy;
  $("log-copy").addEventListener("click", async () => {
    const q = $("log-filter").value.toLowerCase();
    const lines = logLines.filter((l) => !q || l.toLowerCase().includes(q));
    try { await navigator.clipboard.writeText(lines.join("\n")); } catch { copyFailed(); return; }
    flashCheck($("log-copy"), ICON.copy);
    toast(`已复制 ${lines.length} 行日志`, { tone: "success", description: selectedLog ? baseName(selectedLog) : undefined });
  });
  $("log-download").addEventListener("click", () => {
    if (!selectedLog) return;
    const name = baseName(selectedLog);
    const dot = name.lastIndexOf(".");
    const tail = dot > 0 ? `${name.slice(0, dot)}-tail${name.slice(dot)}` : `${name}-tail`;
    const a = el("a", { href: URL.createObjectURL(new Blob([logLines.join("\n") + "\n"], { type: "text/plain" })), download: tail });
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });

  /* ---------- 执行历史页 ---------- */
  let historyKey = null;
  function renderHistoryList() {
    const pane = $("history-list-pane");
    if (!state.history.includes(selectedHistory)) selectedHistory = state.history[0] ?? null;
    if (!state.history.length) {
      pane.replaceChildren(emptyState("div", ICON.clock, "暂无会话历史"));
      return;
    }
    const byName = Object.fromEntries(state.sessions.filter((s) => s.name).map((s) => [s.name, s]));
    replaceKeepingFocus(pane, state.history.map((name) => {
      const s = byName[name];
      const b = el("button", { type: "button", dataset: { key: name }, attrs: { "aria-current": String(name === selectedHistory) } },
        el("div", { className: "pl-title", textContent: name }),
        el("div", { className: "pl-meta", textContent: s && LIVE.has(s.status) ? `${STATUS[s.status][0]} · ${hardware(s)}` : "已结束" }));
      b.addEventListener("click", () => { if (selectedHistory !== name) showHistory(name); });
      return b;
    }));
  }
  function showHistory(name) {
    selectedHistory = name; store.set("history", name); historyKey = null;
    $("timeline").replaceChildren(el("li", { className: "empty" }, el("div", { className: "empty-desc" }, icon(ICON.spinner), " 正在加载历史记录…")));
    renderHistoryList(); refreshHistory();
  }
  async function refreshHistory() {
    const list = $("timeline");
    if (!selectedHistory) {
      list.replaceChildren(emptyState("li", ICON.clock, "暂无执行历史", "通过本机 colab-pilot 启动过会话后，每次执行的代码与结果都会沉淀在这里。"));
      return;
    }
    const requested = selectedHistory;
    try {
      const data = await getJSON(`/api/history?limit=100&session=${encodeURIComponent(requested)}`);
      if (requested !== selectedHistory) return;
      const key = selectedHistory + JSON.stringify(data.events);
      if (key === historyKey) return;
      historyKey = key;
      const events = data.events.slice().reverse();
      if (!events.length) { list.replaceChildren(emptyState("li", ICON.clock, "该会话暂无事件")); return; }
      list.replaceChildren(...events.map((ev) => {
        const [title, tone, ic] = eventInfo(ev);
        const t = ev.timestamp ? Date.parse(ev.timestamp) : null;
        const item = el("li", { className: `tli ${tone}` },
          el("span", { className: "node" }, icon(ic)),
          el("div", { className: "tli-head" },
            el("span", { className: "tli-title", textContent: title }),
            el("span", { className: "time", textContent: t ? new Date(t).toLocaleString("zh-CN", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }) : "" })));
        if (ev.details) {
          item.append(el("div", { className: "tli-meta" }, ...Object.entries(ev.details)
            .filter(([k]) => k !== "variant")
            .map(([k, v]) => k in TAG_LABELS
              ? el("span", { className: "tag", textContent: TAG_LABELS[k][v] ?? String(v) })
              : el("span", { textContent: `${k}: ${v}` }))));
        }
        if (ev.error) item.append(el("div", { className: "tli-err", textContent: ev.error }));
        if (ev.code) item.append(el("details", {}, el("summary", { textContent: "展开代码" }), el("pre", { textContent: ev.code })));
        if (ev.output) item.append(el("details", {}, el("summary", { textContent: "展开输出" }), el("pre", { textContent: ev.output })));
        if (ev.images) item.append(el("div", { className: "tli-meta", textContent: `包含 ${ev.images} 张图片输出` }));
        return item;
      }));
    } catch (e) {
      list.replaceChildren(el("li", { className: "empty" }, el("div", { className: "empty-desc", textContent: `无法读取历史记录（${e.message}）。` })));
      historyKey = null;
    }
  }

  /* ---------- 设置页 ---------- */
  function kvRows(target, rows) {
    target.replaceChildren(...rows.flatMap(([k, v]) => [el("div", { className: "k", textContent: k }), el("div", { className: "v", textContent: v })]));
  }
  function renderSettings() {
    const c = state.config, api = state.api, pilot = state.pilot ?? {};
    const auth = pilot.auth ?? {}, proxy = pilot.proxy ?? {}, auto = pilot.autostart ?? {}, ls = pilot.lazy_sleep ?? {}, hr = pilot.host_relay ?? {};
    if (!alertsFilled) fillAlerts();
    if (!guardFilled && pilot.guard) fillGuardForm(pilot.guard);
    renderNotify();

    const st = $("set-api-status");
    const stTone = !c.api_enabled ? "gone" : auth.issue_kind === "missing_scope" ? "warn" : api.error ? "orphan" : "busy";
    const stText = !c.api_enabled ? "离线只读" : auth.issue_kind === "missing_scope" ? "缺少 Colab 权限" : api.error ? "连接重试中" : "已连接 · 自动续期";
    st.className = `status ${stTone}`;
    st.replaceChildren(el("span", { className: "d" }), stText);

    kvRows($("set-api"), [
      ["已绑定主号（脱敏）", auth.masked_email ? maskEmail(auth.masked_email) : (auth.bound ? "已绑定（待同步邮箱）" : "尚未绑定")],
      ["Colab 核心权限", auth.has_colab_scope ? "完整（包含 colaboratory 权限）" : "缺失（需运行 colab-pilot login 并勾选「全选」）"],
      ["静默自动续期", auth.auto_refresh_enabled ? `已开启（refresh_token 就绪，本轮已自动续期 ${auth.auto_refresh_count ?? 0} 次）` : "未开启"],
      ["无黑框开机自启", auto.enabled ? `已开启（${auto.mechanism} · pythonw.exe 零黑框）` : "未开启（可运行 colab-pilot autostart --enable）"],
      ["主机自动挂盘启动本", hr.pinned_notebook_short ? `📌 已绑定 ${hr.pinned_notebook_short}（新卡开机原生自动挂载 /content/drive）` : "待首次自动捕获（主机打开或连上 Colab 后静默绑定）"],
      ["智能休眠省流", `已启用（关页 ${ls.idle_threshold_sec ?? 180} 秒无任务自动休眠，已唤醒 ${ls.wake_count ?? 0} 次）`],
      ["本机代理通道", proxy.active_https_proxy ? `${proxy.active_https_proxy}（${proxy.reachable ? "在线" : "未连通"}）` : "直连模式"],
      ["轮询间隔", c.api_enabled ? `每 ${Math.round(c.interval)} 秒同步一次` : "已关闭（--no-api）"],
      ["最近成功同步", api.updated_at ? new Date(api.updated_at).toLocaleString("zh-CN") : "尚未成功同步"],
      ["最近报错信息", api.error ?? "无"],
    ]);
    kvRows($("set-sources"), [
      ["隔离凭证文件", auth.store_path || "–"],
      ["防空烧配置文件", pilot.guard?.config_path || "–"],
      ["历史算力采样库", `${c.usage_log || "–"}（已持久保存 ${pilot.usage_log_samples ?? 0} 条记录）`],
      ["会话状态文件", c.sessions_paths.map(tildify).join("\n")],
      ["执行历史目录", tildify(c.history_dir)],
      ["训练日志目录", c.log_dirs.map(tildify).join("\n") || "–"],
    ]);
  }

  /* ---------- 机器详情抽屉 ---------- */
  let drawerOpener = null;
  let drawerKey = null;
  function setDrawer(endpoint) {
    const was = selectedSession;
    selectedSession = endpoint || null;
    const open = Boolean(selectedSession);
    $("drawer").hidden = !open;
    $("drawer-scrim").hidden = !open;
    document.body.classList.toggle("drawer-open", open);
    if (open && was !== selectedSession) {
      if (!was) drawerOpener = document.activeElement;
      drawerKey = null;
      $("drawer-body").scrollTop = 0;
      renderDrawer();
      refreshDrawerData();
      $("drawer").focus();
    } else if (!open && was) {
      const row = [...document.querySelectorAll("[data-endpoint] .row-link")].find((a) => a.closest("[data-endpoint]").dataset.endpoint === was);
      (drawerOpener?.isConnected ? drawerOpener : row)?.focus?.();
      drawerOpener = null;
    }
  }
  function closeDrawer() {
    if (!selectedSession) return;
    history.replaceState(null, "", `#/${route}`);
    onRoute();
  }
  $("drawer-close").addEventListener("click", closeDrawer);
  $("drawer-scrim").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => {
    if (!selectedSession) return;
    if (e.key === "Escape") { e.preventDefault(); closeDrawer(); return; }
    if (e.key !== "Tab") return;
    const items = [...$("drawer").querySelectorAll("a[href], button, summary, [tabindex]:not([tabindex='-1'])")].filter((n) => n.offsetParent !== null);
    if (!items.length) return;
    const first = items[0], last = items.at(-1);
    const outside = !$("drawer").contains(document.activeElement) || document.activeElement === $("drawer");
    if (e.shiftKey && (document.activeElement === first || outside)) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && (document.activeElement === last || (outside && document.activeElement !== $("drawer")))) { e.preventDefault(); first.focus(); }
  });
  document.addEventListener("click", (e) => {
    const row = e.target.closest("[data-endpoint].clickable");
    if (!row || e.target.closest("a, button, input, summary") || getSelection()?.toString()) return;
    location.hash = sessionHref(row.dataset.endpoint);
  });

  const section = (title, ...children) => el("section", { className: "d-sec" }, el("h3", { textContent: title }), ...children);
  function renderDrawer() {
    if (!selectedSession || !state) return;
    const s = state.sessions.find((x) => x.endpoint === selectedSession);
    const jobs = s?.name ? state.insights.jobs.filter((j) => j.session === s.name) : [];
    const key = JSON.stringify([s, jobs, state.insights.thresholds]);
    if (key === drawerKey) return;
    const keepScroll = drawerKey !== null;
    drawerKey = key;
    const body = $("drawer-body");
    const scroll = body.scrollTop;
    const kept = new Map([...body.querySelectorAll(".d-chart-cap, .d-chart, .d-term, .d-history")].map((n) => [`${n.className}|${n.dataset.path ?? ""}`, n]));
    const reuse = (made) => { const old = kept.get(`${made.className}|${made.dataset.path ?? ""}`); return old ?? made; };
    if (!s) {
      $("drawer-title").textContent = "未找到该机器";
      $("drawer-ep").textContent = selectedSession;
      $("drawer-status").replaceChildren();
      body.replaceChildren(el("div", { className: "empty" },
        el("div", { className: "empty-title", textContent: "云端已无此实例记录" }),
        el("div", { className: "empty-desc", textContent: "该机器可能已被释放关闭，且本机 CLI 已无对应记录。" })));
      return;
    }
    $("drawer-title").textContent = s.name ?? "未命名云端机器";
    $("drawer-title").classList.toggle("faint", !s.name);
    $("drawer-ep").textContent = s.endpoint;
    $("drawer-status").replaceChildren(statusPill(s.status));
    const m = s.metrics ?? {};
    const t = lastRun(s);
    const tile = (label, value, unit, foot) => el("div", { className: "d-tile", dataset: { tile: label } },
      el("div", { className: "d-tile-label", textContent: label }),
      el("div", { className: "d-tile-value" }, value, value !== "–" && unit ? el("span", { className: "unit", textContent: unit }) : null),
      el("div", { className: "d-tile-foot", textContent: foot ?? "" }));
    const idleFor = m.idle_s ? dur(m.idle_s) : null;
    const isActiveRun = s.status === "busy" || s.status === "running";
    const facts = [
      ["显卡规格", hardware(s) || "–"],
      ["空闲状态", isActiveRun ? "否，正在执行任务" : idleFor ?? "–"],
      ["运行任务", s.running ?? s.active_job_entry ?? s.active_job_id ?? "–"],
      ["最近执行", t ? `${baseName(s.last_execution.source) || "代码"} · ${rel(t)}` : "–"],
    ];
    const parts = [
      el("div", { className: "d-tiles" },
        tile("已运行时长", dur(m.uptime_s), null, m.uptime_s != null ? `启动于 ${when(Date.now() - m.uptime_s * 1000)}` : "无开机时间记录"),
        tile("耗点速度", m.rate != null ? fmt(m.rate) : "–", "点/时", m.rate_estimated && m.rate != null ? "按总速率估算" : m.rate != null ? "整号实时速率" : "暂无数据"),
        tile("累计消耗", m.cost != null ? fmt(m.cost) : "–", "点",
          [m.cost != null && m.rate_estimated && "估算", m.idle_cost && `其中空闲耗 ${fmt(m.idle_cost)} 点`].filter(Boolean).join(" · "))),
      el("dl", { className: "d-facts" }, ...facts.flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", { textContent: v })])),
    ];
    if (m.uptime_s == null && s.status === "orphan") {
      const adoptDrawerBtn = el("button", { className: "btn primary", type: "button", textContent: "⚡ 一键收编为本机受控会话" });
      adoptDrawerBtn.addEventListener("click", () => handleAdoptOrphan(s.endpoint, s.accelerator));
      parts.push(section("一键收编接管（V4 新能力）",
        el("p", { className: "d-note", textContent: "该实例为网页端或主机 Chrome 开启的孤儿机，点击下方按钮立即收编写入本机 sessions.json，随后即可直接测显存、投递脱机训练、转存共享云盘并自动续鲜代理 Token：" }),
        adoptDrawerBtn));
    }
    if (s.command) {
      parts.push(section(s.status === "orphan" ? "释放孤儿机器" : "一键停机退卡",
        el("p", { className: "d-note", textContent: s.status === "orphan"
          ? "确认这台云端机器不再需要后，可复制下方命令在终端执行释放止损："
          : isActiveRun ? "执行下方命令将立即停止当前任务并释放显卡：" : "该机器正在空闲扣费，执行下方命令立即停机止损：" }),
        snippet(s.command, s.status === "orphan" ? "复制释放命令" : "复制停机命令")));
    }
    if (jobs.length) {
      parts.push(section("关联训练任务", ...jobs.map((j) => {
        const pct = j.progress != null ? Math.floor(j.progress * 100) : null;
        const open = el("a", { className: "link", href: "#/logs", textContent: "查看完整日志", dataset: { key: `open|${j.path}` } });
        open.addEventListener("click", () => { openLog(j.path); jumpToError = j.state === "failed"; });
        return el("div", { className: "d-job", dataset: { job: j.name } },
          el("div", { className: "job-top" }, el("div", { className: "title", textContent: j.name }), jobBadge(j),
            pct != null ? el("span", { className: "job-pct", textContent: j.eta_s && j.state === "running" ? `${pct}% · 剩余约 ${dur(j.eta_s)}` : `${pct}%` }) : null),
          pct != null ? el("div", { className: `bar ${j.state === "failed" ? "bad" : j.state === "finished" ? "ok" : ""}` }, el("span", { style: `width:${Math.min(100, Math.max(0, pct))}%` })) : null,
          j.last_error ? el("div", { className: `job-err${j.state === "failed" ? "" : " old"}`, textContent: j.last_error, title: j.last_error }) : null,
          reuse(el("div", { className: "d-chart-cap", dataset: { path: j.path } })),
          reuse(el("div", { className: "metric-chart d-chart", dataset: { path: j.path }, hidden: true })),
          reuse(el("div", { className: "d-term", dataset: { path: j.path }, hidden: true })),
          el("div", { className: "d-links" }, open));
      })));
    } else if (s.name) {
      parts.push(section("关联训练任务", el("p", { className: "d-note" }, "暂无匹配的训练日志文件。把输出保存为 ",
        el("code", { textContent: `${s.name}.log` }), ` 放到 ${shortDir(state.log_dirs[0] ?? "_runtime\\logs")} 即可在此自动追踪。`)));
    }
    if (s.name && state.history.includes(s.name)) {
      const all = el("a", { className: "link", href: "#/history", textContent: "查看完整时间轴", dataset: { key: "history" } });
      all.addEventListener("click", () => { selectedHistory = s.name; store.set("history", s.name); });
      parts.push(section("最近动态", reuse(el("ul", { className: "d-history", id: "d-history" })), el("div", { className: "d-links" }, all)));
    }
    replaceKeepingFocus(body, parts);
    if (keepScroll) body.scrollTop = scroll;
    refreshDrawerData(true);
  }

  const drawerData = { endpoint: null, history: null, logs: new Map(), series: new Map() };
  async function refreshDrawerData(fromCache = false) {
    const ep = selectedSession;
    const s = state?.sessions.find((x) => x.endpoint === ep);
    if (!s) return;
    if (drawerData.endpoint !== ep) {
      Object.assign(drawerData, { endpoint: ep, history: null, logs: new Map(), series: new Map() });
      fromCache = false;
    }
    const changed = (box, data) => {
      const sig = JSON.stringify(data ?? null) + box.clientWidth;
      if (box.dataset.sig === sig) return false;
      box.dataset.sig = sig;
      return true;
    };
    const paint = () => {
      for (const cap of document.querySelectorAll("#drawer .d-chart-cap")) {
        const first = drawerData.series.get(cap.dataset.path)?.[0];
        cap.textContent = first ? trend(first) : "";
      }
      for (const box of document.querySelectorAll("#drawer .d-chart")) {
        const series = drawerData.series.get(box.dataset.path);
        box.hidden = !series?.length;
        if (series?.length && changed(box, series[0])) drawMetricChart(box, series[0], 120);
      }
      for (const box of document.querySelectorAll("#drawer .d-term")) {
        const lines = drawerData.logs.get(box.dataset.path);
        box.hidden = !lines?.length;
        if (lines && changed(box, lines)) box.replaceChildren(...lines.map((line) => el("div", { className: `tl${isErrorLine(line) ? " err" : WARN.test(line) ? " warn" : ""}`, textContent: line || " " })));
      }
      const list = $("d-history");
      if (list && drawerData.history && changed(list, drawerData.history)) {
        list.replaceChildren(...drawerData.history.map((ev) => {
          const [title, tone, ic] = eventInfo(ev);
          const at = ev.timestamp ? Date.parse(ev.timestamp) : null;
          return el("li", {}, el("span", { className: `ev-icon ${tone}` }, icon(ic)),
            el("div", { className: "grow" }, el("div", { className: "title", textContent: title }),
              ev.error ? el("div", { className: "meta err", textContent: ev.error, title: ev.error }) : null),
            el("span", { className: "time", textContent: at ? rel(at) : "", title: at ? new Date(at).toLocaleString("zh-CN") : "" }));
        }));
      }
    };
    if (fromCache) { paint(); return; }
    const jobs = s.name ? state.insights.jobs.filter((j) => j.session === s.name) : [];
    await Promise.all([
      ...jobs.map(async (j) => {
        try {
          const [series, log] = await Promise.all([loadSeries(j.path, 200, 5e3), getJSON(`/api/log?lines=12&path=${encodeURIComponent(j.path)}`)]);
          drawerData.series.set(j.path, series);
          drawerData.logs.set(j.path, log.lines);
        } catch {}
      }),
      s.name && state.history.includes(s.name) ? getJSON(`/api/history?limit=6&session=${encodeURIComponent(s.name)}`)
        .then((d) => { drawerData.history = d.events.slice().reverse(); }).catch(() => {}) : null,
    ]);
    if (ep === selectedSession) paint();
  }

  /* ---------- 告警与通知 ---------- */
  const ALERTS = [["alert-idle", "idle_alert", "idle_minutes"], ["alert-stall", "stall_alert", "stall_minutes"], ["alert-runway", "runway_alert", "runway_hours"]];
  const alertOverrides = () => { try { return JSON.parse(store.get("alerts") ?? "{}") ?? {}; } catch { return {}; } };
  const stateUrl = () => {
    const q = new URLSearchParams(Object.entries(alertOverrides()).filter(([, v]) => Number(v) > 0));
    return q.toString() ? `/api/state?${q}` : "/api/state";
  };
  let alertsFilled = false;
  function fillAlerts() {
    const defaults = state.config.thresholds ?? {}, over = alertOverrides();
    for (const [id, param, field] of ALERTS) $(id).value = String(over[param] ?? defaults[field] ?? "");
    for (const [id, , field] of ALERTS) $(id).placeholder = String(defaults[field] ?? "");
    $("alerts-error").textContent = "";
    alertsFilled = true;
  }
  $("alerts-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const defaults = state?.config.thresholds ?? {};
    const next = {};
    const bad = ALERTS.filter(([id]) => !$(id).value.trim() || !(Number($(id).value) > 0)).map(([id]) => id);
    for (const [id] of ALERTS) setInvalid(id, bad.includes(id));
    if (bad.length) {
      $("alerts-error").textContent = "每项告警阈值必须为大于 0 的数字。";
      $(bad[0]).focus();
      return;
    }
    for (const [id, param, field] of ALERTS) {
      const v = Number($(id).value);
      if (v !== defaults[field]) next[param] = v;
    }
    if (Object.keys(next).length) store.set("alerts", JSON.stringify(next)); else store.del("alerts");
    $("alerts-error").textContent = "";
    await refreshState();
    const btn = $("alerts-form").querySelector('button[type="submit"]');
    btn.textContent = "已保存";
    setTimeout(() => { btn.textContent = "保存设置"; }, 1200);
    toast("告警阈值已保存", { tone: "success", description: "新的提醒规则已在本机浏览器生效。" });
  });
  function setInvalid(id, invalid) {
    const input = $(id), field = input.closest(".field");
    if (invalid) { input.setAttribute("aria-invalid", "true"); input.setAttribute("aria-errormessage", "alerts-error"); field.dataset.invalid = ""; }
    else { input.removeAttribute("aria-invalid"); input.removeAttribute("aria-errormessage"); delete field.dataset.invalid; }
  }
  for (const [id] of ALERTS) {
    $(id).addEventListener("input", () => {
      setInvalid(id, false);
      if (!$("alerts-form").querySelector("[aria-invalid]")) $("alerts-error").textContent = "";
    });
  }
  $("alerts-reset").addEventListener("click", async () => {
    store.del("alerts");
    for (const [id] of ALERTS) setInvalid(id, false);
    await refreshState();
    fillAlerts();
    toast("已恢复默认阈值", { description: "告警规则已重置为系统推荐值。" });
  });

  const canNotify = () => "Notification" in window;
  function renderNotify() {
    const on = store.get("notify") === "1" && canNotify() && Notification.permission === "granted";
    $("notify-toggle").checked = on;
    $("notify-help").textContent = !canNotify() ? "当前浏览器不支持桌面通知。"
      : Notification.permission === "denied" ? "浏览器已禁止本站通知，请先在地址栏权限中放行后再开启。"
      : "当发现新告警、训练完成或报错时弹出系统通知提醒。";
  }
  $("notify-toggle").addEventListener("change", async (e) => {
    if (!e.target.checked) { store.del("notify"); renderNotify(); return; }
    if (canNotify() && Notification.permission === "default") { try { await Notification.requestPermission(); } catch {} }
    if (canNotify() && Notification.permission === "granted") store.set("notify", "1");
    renderNotify();
  });
  const ATTENTION_TOAST = {
    orphan: ["发现孤儿计费机器", "error"],
    runway: ["算力点余额告急", "error"],
    idle: ["显卡空闲提醒", "warning"],
    stalled: ["训练日志长时间无输出", "warning"],
    failed: ["任务运行失败", "error"],
  };
  const goToLog = (path, error) => () => {
    openLog(path); jumpToError = error;
    if (route === "logs") showLog(path); else location.hash = "#/logs";
  };
  function attentionToast(a) {
    if (a.kind === "failed" && a.path) return null;
    const [title, tone] = ATTENTION_TOAST[a.kind] ?? ["需要留意", "warning"];
    const machine = a.endpoint && state.sessions.find((s) => s.endpoint === a.endpoint);
    const action = machine ? { label: "查看详情", run: () => { location.hash = sessionHref(machine.endpoint); } }
      : route !== "overview" ? { label: "前往总览", run: () => { location.hash = "#/overview"; } } : undefined;
    return [title, { tone, description: a.message, action, duration: 8000 }];
  }
  let seen = null;
  function notifyChanges() {
    const now = new Map();
    for (const a of state.insights.attention) {
      now.set(`a|${a.kind}|${a.subject}`, [a.severity === "critical" ? "重要告警" : "Colab 算力监控", a.message, () => attentionToast(a)]);
    }
    for (const j of state.insights.jobs) {
      if (j.state === "failed") {
        now.set(`j|${j.path}|failed`, [`${j.name} 运行失败`, j.last_error ?? "",
          () => [`${j.name} 运行失败`, { tone: "error", description: j.last_error ?? undefined, code: true, action: { label: "定位报错", run: goToLog(j.path, true) }, duration: 10000 }]]);
      }
      if (j.state === "finished") {
        now.set(`j|${j.path}|finished`, [`${j.name} 已完成`, j.session ? `机器 ${j.session}` : "",
          () => [`${j.name} 已完成`, { tone: "success", description: j.session ? `机器 ${j.session}` : undefined, action: { label: "查看日志", run: goToLog(j.path, false) }, duration: 8000 }]]);
      }
    }
    const before = seen;
    seen = new Set(now.keys());
    if (!before) return;
    const fresh = [...now].filter(([k]) => !before.has(k));
    for (const [, [, , make]] of fresh.slice(0, 3)) { const t = make(); if (t) toast(...t); }
    if (store.get("notify") !== "1" || !canNotify() || Notification.permission !== "granted") return;
    for (const [k, [title, body]] of fresh) { try { new Notification(title, { body, tag: k, icon: "/icon.svg" }); } catch {} }
  }

  /* ---------- 命令面板 (Ctrl K) ---------- */
  const PAGES = [
    ["overview", "总览大屏", "算力 余额 耗速 蹲卡 走势"],
    ["sessions", "云端显卡", "机器 GPU A100 L4 T4 空闲 退卡"],
    ["logs", "训练日志", "输出 报错 Loss 曲线"],
    ["history", "执行历史", "记录 时间轴 代码"],
    ["settings", "设置与状态", "主题 告警 自动续期 代理 路径"],
  ];
  const navIcon = (r) => document.querySelector(`nav a[data-route="${r}"] svg`)?.outerHTML ?? ICON.dot;
  let cmdItems = [], cmdShown = [], cmdActive = 0, cmdOpener = null;
  function commandItems() {
    const items = PAGES.map(([r, label, words]) => ({ group: "页面导航", label, words, ic: navIcon(r), run: () => { location.hash = `#/${r}`; } }));
    items.push({
      group: "快捷操作",
      label: "安全蹲卡 / 申请显卡",
      sub: "防封号选卡排队、假卡秒退、抢到真卡弹窗提醒",
      words: "watch gpu 抢卡 蹲卡 申请 A100 H100 L4 T4",
      ic: ICON.chip,
      run: () => openWatchModal(),
    });
    items.push({
      group: "快捷操作",
      label: "投递脱机训练（本地 0 占用）",
      sub: "代码直传云端脱机运行 + 共享云盘/GitHub 双分流 + 自动退卡",
      words: "job submit 脱机 训练 上传 云盘 drive github",
      ic: ICON.terminal,
      run: () => openJobModal(),
    });
    if (state) {
      for (const s of state.sessions) {
        items.push({ group: "云端显卡", label: s.name ?? "未命名云端机器", sub: [hardware(s), s.running].filter(Boolean).join(" · ") || s.endpoint,
          words: [s.endpoint, (STATUS[s.status] ?? [s.status])[0]].join(" "), ic: ICON.chip, badge: statusPill(s.status),
          run: () => { location.hash = sessionHref(s.endpoint); } });
      }
      for (const l of state.logs) {
        items.push({ group: "训练日志", label: l.name, sub: shortDir(l.path.slice(0, Math.max(l.path.lastIndexOf("/"), l.path.lastIndexOf("\\")) + 1)), words: l.path, ic: ICON.terminal,
          run: () => { openLog(l.path); if (route === "logs") showLog(l.path); else location.hash = "#/logs"; } });
      }
      for (const name of state.history) {
        items.push({ group: "执行历史", label: name, sub: "查看代码与输出流水", words: "", ic: ICON.clock,
          run: () => { if (route === "history") showHistory(name); else { selectedHistory = name; store.set("history", name); location.hash = "#/history"; } } });
      }
    }
    for (const [t, label, ic] of [["light", "切换浅色主题", ICON.sun], ["dark", "切换深色主题", ICON.moon], ["system", "切换跟随系统", ICON.monitor]]) {
      items.push({ group: "外观主题", label, words: "主题 深色 浅色 暗黑", ic, run: () => applyTheme(t) });
    }
    return items;
  }
  function renderCommands() {
    const words = $("cmdk-input").value.toLowerCase().split(/\s+/).filter(Boolean);
    cmdShown = cmdItems.filter((it) => {
      const hay = `${it.label} ${it.sub ?? ""} ${it.words} ${it.group}`.toLowerCase();
      return words.every((w) => hay.includes(w));
    });
    cmdActive = Math.min(cmdActive, Math.max(0, cmdShown.length - 1));
    const groups = [];
    cmdShown.forEach((it, i) => {
      let g = groups.at(-1);
      if (g?.name !== it.group) groups.push(g = { name: it.group, rows: [] });
      g.rows.push(el("div", { className: "cmdk-item", id: `cmdk-opt-${i}`, dataset: { i },
        attrs: { role: "option", "aria-selected": String(i === cmdActive) } },
        icon(it.ic), el("span", { className: "cmdk-label", textContent: it.label }),
        el("span", { className: "cmdk-sub", textContent: it.sub ?? "" }), it.badge ?? null));
    });
    $("cmdk-list").replaceChildren(...groups.map((g, n) => el("div", { className: "cmdk-group", attrs: { role: "group", "aria-labelledby": `cmdk-g-${n}` } },
      el("div", { className: "cmdk-heading", id: `cmdk-g-${n}`, textContent: g.name, attrs: { "aria-hidden": "true" } }), ...g.rows)));
    $("cmdk-empty").hidden = cmdShown.length > 0;
    setActive(cmdActive);
  }
  function setActive(i) {
    cmdActive = i;
    for (const n of $("cmdk-list").querySelectorAll("[role=option]")) n.setAttribute("aria-selected", String(Number(n.dataset.i) === i));
    const row = $(`cmdk-opt-${i}`);
    if (row) { $("cmdk-input").setAttribute("aria-activedescendant", row.id); row.scrollIntoView({ block: "nearest" }); }
    else $("cmdk-input").removeAttribute("aria-activedescendant");
  }
  function openCommands() {
    if (!$("cmdk").hidden) return;
    hideTip();
    cmdOpener = document.activeElement;
    cmdItems = commandItems();
    cmdActive = 0;
    $("cmdk-input").value = "";
    $("cmdk").hidden = false;
    $("cmdk-scrim").hidden = false;
    renderCommands();
    $("cmdk-input").focus();
  }
  function closeCommands(restore = true) {
    if ($("cmdk").hidden) return;
    $("cmdk").hidden = true;
    $("cmdk-scrim").hidden = true;
    if (restore && cmdOpener?.isConnected) cmdOpener.focus();
    cmdOpener = null;
  }
  function runCommand(i) {
    const it = cmdShown[i];
    if (!it) return;
    closeCommands();
    it.run();
  }
  $("cmdk-open").addEventListener("click", openCommands);
  $("cmdk-scrim").addEventListener("click", () => closeCommands());
  $("cmdk-input").addEventListener("input", () => { cmdActive = 0; renderCommands(); });
  $("cmdk-list").addEventListener("pointermove", (e) => {
    const row = e.target.closest("[role=option]");
    if (row && Number(row.dataset.i) !== cmdActive) setActive(Number(row.dataset.i));
  });
  $("cmdk-list").addEventListener("click", (e) => {
    const row = e.target.closest("[role=option]");
    if (row) runCommand(Number(row.dataset.i));
  });
  window.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") {
      e.preventDefault();
      e.stopPropagation();
      if ($("cmdk").hidden) openCommands(); else closeCommands();
      return;
    }
    if ($("cmdk").hidden) return;
    const n = cmdShown.length;
    if (e.key === "Escape") closeCommands();
    else if (e.key === "ArrowDown" && n) setActive((cmdActive + 1) % n);
    else if (e.key === "ArrowUp" && n) setActive((cmdActive - 1 + n) % n);
    else if (e.key === "Home" && n && e.ctrlKey) setActive(0);
    else if (e.key === "End" && n && e.ctrlKey) setActive(n - 1);
    else if (e.key === "Enter") runCommand(cmdActive);
    else if (e.key !== "Tab") return;
    e.preventDefault();
    e.stopPropagation();
  }, true);

  /* ---------- 悬浮提示 ---------- */
  let tipFor = null;
  function showTip(target) {
    const tip = $("tip");
    tipFor = target;
    const key = target.dataset.shortcut;
    tip.replaceChildren(target.dataset.tooltip, key ? el("kbd", { className: "kbd", textContent: key.length === 1 ? shortcut(key) : key }) : "");
    tip.hidden = false;
    const r = target.getBoundingClientRect(), w = tip.offsetWidth, h = tip.offsetHeight;
    const side = r.top - h - 8 < 4 ? "bottom" : "top";
    const left = Math.min(Math.max(r.left + r.width / 2 - w / 2, 4), window.innerWidth - w - 4);
    tip.dataset.side = side;
    tip.style.left = `${left}px`;
    tip.style.top = `${side === "top" ? r.top - h - 8 : r.bottom + 8}px`;
    tip.style.setProperty("--arrow-x", `${Math.min(Math.max(r.left + r.width / 2 - left, 10), w - 10)}px`);
  }
  function hideTip() { tipFor = null; $("tip").hidden = true; }
  document.addEventListener("pointerover", (e) => {
    const t = e.target.closest?.("[data-tooltip]");
    if (t && t !== tipFor && e.pointerType !== "touch") showTip(t);
    else if (!t && tipFor) hideTip();
  });
  document.addEventListener("pointerleave", hideTip);
  document.addEventListener("focusin", (e) => {
    const t = e.target.closest?.("[data-tooltip]");
    if (t && t.matches(":focus-visible")) showTip(t); else if (tipFor) hideTip();
  });
  document.addEventListener("focusout", () => { if (tipFor && !tipFor.matches(":hover")) hideTip(); });
  document.addEventListener("pointerdown", hideTip);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && tipFor) hideTip(); });
  window.addEventListener("scroll", hideTip, true);

  /* ---------- 主轮询 ---------- */
  async function refreshState() {
    try {
      state = await getJSON(stateUrl());
      renderShell();
      renderWatchUI(currentWatcher());
      notifyChanges();
      if (route === "overview") renderOverview();
      if (route === "sessions") renderSessions();
      if (route === "logs") renderLogList();
      if (route === "history") renderHistoryList();
      if (route === "settings") renderSettings();
      if (selectedSession) renderDrawer();
    } catch {
      $("conn-dot").className = "dot bad";
      $("conn-title").textContent = "本机监控服务已离线";
      $("conn-sub").textContent = "请双击「启动中文监控面板.cmd」或运行 colab-pilot monitor --daemon";
    }
  }

  let ticks = 0;
  async function tick(routeChanged = false) {
    if (routeChanged) { logKey = null; historyKey = null; activityKey = null; alertsFilled = false; guardFilled = false; }
    await refreshState();
    if (!state) return;
    if (route === "overview") {
      if (routeChanged || ticks % 10 === 0) refreshUsage();
      if (routeChanged || ticks % 2 === 0) refreshActivity();
    }
    if (route === "logs") refreshLog(routeChanged);
    if (route === "history" && (routeChanged || ticks % 2 === 0)) refreshHistory();
    if (selectedSession && !routeChanged && ticks % 2 === 0) refreshDrawerData();
    ticks++;
  }

  applyTheme(store.get("theme") || "system");
  onRoute();
  setInterval(() => tick(false), 3000);
})();
