"use strict";

const STATE_LABELS = {
  idle: "待命中（对 Google 零请求）",
  opening_tab: "正在打开受控 Colab 标签页",
  warming_t4: "正在先连 T4 暖机",
  selecting_gpu: "正在弹窗选择目标 GPU",
  connecting: "正在连接云端显卡",
  mounting_drive: "正在页内自动挂载云端硬盘",
  connected: "🎉 已连上目标显卡（等待本机收编）",
  drive_mounted: "✅ 已自动挂载云端硬盘并保存笔记",
  needs_drive_oauth_click: "⚠️ 待人工在外部弹窗点一下云盘授权",
  waiting_random: "防封号 2~3 分钟随机等待中",
  needs_human_attention: "⚠️ 已停机护号：需要人工登录/验证",
  cancelled: "已暂停 / 已取消",
  exhausted: "已达最大尝试次数安全收工",
  error: "运行异常",
};

const $ = (id) => document.getElementById(id);

function fmtTime(isoOrMs) {
  if (!isoOrMs) return "–";
  const d = new Date(isoOrMs);
  if (Number.isNaN(d.getTime())) return "–";
  return d.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

function render(st) {
  const verEl = $("ext-ver");
  if (verEl && st.version) {
    verEl.textContent = st.pendingOtaVersion
      ? `v${st.version} (待重载 v${st.pendingOtaVersion})`
      : `v${st.version}`;
  }
  const pill = $("relay-pill");
  if (!st.configured) {
    pill.className = "pill warn";
    pill.textContent = "🟡 未配置信箱";
  } else if (st.relayOk) {
    pill.className = "pill ok";
    pill.textContent = "🟢 已连接私人加密信箱";
  } else {
    pill.className = "pill bad";
    pill.textContent = "🔴 中继连接异常";
  }

  $("st-state").textContent = st.paused ? "⏹ 已紧急暂停" : (STATE_LABELS[st.state] || st.state || "待命中");
  $("st-gpu").textContent = st.targetGpu || "–";
  $("st-attempt").textContent = `${st.attempt || 0} / ${st.maxAttempts || 30}`;
  const pinnedEl = $("st-pinned");
  if (pinnedEl) {
    pinnedEl.textContent = st.pinnedNotebookShort
      ? `📌 已绑定自动挂盘启动本: ${st.pinnedNotebookShort}`
      : "待首次自动捕获（已开 Colab 页时静默读取）";
    pinnedEl.title = st.pinnedNotebookUrl || "尚无已绑定的固定自动挂盘启动本";
  }
  $("st-hb").textContent = st.lastHeartbeatMs ? fmtTime(st.lastHeartbeatMs) : "尚未发送";
  $("st-repo").textContent = st.repo ? `${st.repo} (${st.branch || "pilot-host-relay"})` : "请用一键包生成";
  $("st-msg").textContent = st.relayError ? `连接提示：${st.relayError}` : (st.lastMessage || "一切正常");

  const pauseBtn = $("btn-pause");
  pauseBtn.textContent = st.paused ? "▶ 恢复监听" : "⏹ 紧急暂停";

  const list = $("ev-list");
  const events = Array.isArray(st.events) ? st.events.slice().reverse() : [];
  if (!events.length) {
    list.innerHTML = "<li>暂无步骤记录（闲时对 Google 零请求）</li>";
    return;
  }
  list.replaceChildren(
    ...events.map((ev) => {
      const li = document.createElement("li");
      const t = document.createElement("div");
      t.className = "ev-time";
      t.textContent = `${fmtTime(ev.at)} · 第 ${ev.attempt || 0} 轮`;
      const m = document.createElement("div");
      m.textContent = ev.message || "";
      li.append(t, m);
      return li;
    })
  );
}

async function refresh() {
  try {
    const st = await chrome.runtime.sendMessage({ type: "PILOT_POPUP_GET_STATE" });
    if (st) render(st);
  } catch (err) {
    $("st-msg").textContent = `无法读取后台状态：${err?.message || err}`;
  }
}

$("btn-ping").addEventListener("click", async () => {
  const btn = $("btn-ping");
  btn.disabled = true;
  btn.textContent = "正在发送心跳…";
  try {
    await chrome.runtime.sendMessage({ type: "PILOT_POPUP_PING_NOW" });
    await refresh();
  } finally {
    btn.disabled = false;
    btn.textContent = "⚡ 立即发送心跳自检";
  }
});

$("btn-pause").addEventListener("click", async () => {
  const btn = $("btn-pause");
  btn.disabled = true;
  try {
    await chrome.runtime.sendMessage({ type: "PILOT_POPUP_TOGGLE_PAUSE" });
    await refresh();
  } finally {
    btn.disabled = false;
  }
});

refresh();
