"use strict";

/**
 * Zero-dependency Node.js unit test suite for host_chrome_extension/background.js (V4.3 OTA Auto-Reload).
 *
 * Verifies:
 *  1. In `idle` state, when disk `manifest.json` version changes (4.2.0 -> 4.3.0),
 *     background.js reports the OTA reload status message to `host_status.json` AND triggers `chrome.runtime.reload()`.
 *  2. In `selecting_gpu` busy state (and while executing a step), disk version change MUST NOT interrupt
 *     with `chrome.runtime.reload()`, records `pendingOtaVersion`, and triggers reload immediately once back in `idle`.
 *  3. When disk `manifest.json` version matches running version, `chrome.runtime.reload()` is NOT called.
 */

const assert = require("assert");
const path = require("path");

function createChromeEnv({ runningVersion = "4.2.0", diskVersion = "4.2.0", sendMessageHandler = null } = {}) {
  const store = {};
  let reloadCount = 0;
  const statusPushes = [];

  const createdTabs = [];
  const removedTabIds = [];
  const updatedTabs = [];
  const reloadedTabIds = [];
  let queryCalls = 0;
  const liveTabs = new Map();
  let nextTabId = 100;

  const env = {
    runningVersion,
    diskVersion,
    get reloadCount() {
      return reloadCount;
    },
    get queryCalls() {
      return queryCalls;
    },
    statusPushes,
    store,
    createdTabs,
    removedTabIds,
    updatedTabs,
    reloadedTabIds,
    liveTabs,
    sendMessageHandler,
  };

  globalThis.chrome = {
    runtime: {
      getManifest: () => ({ version: env.runningVersion }),
      getURL: (rel) => `chrome-extension://fake-id/${rel}`,
      reload: () => {
        reloadCount += 1;
      },
    },
    storage: {
      local: {
        get: async (key) => ({ [key]: store[key] }),
        set: async (obj) => {
          Object.assign(store, obj);
        },
      },
    },
    alarms: {
      get: async () => null,
      create: async () => {},
      clear: async () => true,
    },
    tabs: {
      query: async (q = {}) => {
        queryCalls += 1;
        const arr = Array.from(liveTabs.values());
        if (q?.url && String(q.url).includes("colab.research.google.com")) {
          return arr.filter((t) => String(t.url || "").startsWith("https://colab.research.google.com/"));
        }
        return arr;
      },
      create: async (opts) => {
        const tab = { id: nextTabId++, url: opts.url, status: "complete", active: Boolean(opts.active) };
        liveTabs.set(tab.id, tab);
        createdTabs.push({ ...tab });
        return tab;
      },
      get: async (tabId) => {
        if (!liveTabs.has(tabId)) throw new Error("Tab not found");
        return liveTabs.get(tabId);
      },
      update: async (tabId, opts) => {
        const cur = liveTabs.get(tabId);
        if (!cur) throw new Error("Tab not found");
        Object.assign(cur, opts);
        updatedTabs.push({ tabId, opts });
        return cur;
      },
      reload: async (tabId) => {
        reloadedTabIds.push(tabId);
      },
      remove: async (tabId) => {
        removedTabIds.push(tabId);
        liveTabs.delete(tabId);
      },
      sendMessage: async (tabId, msg) => {
        if (typeof env.sendMessageHandler === "function") {
          return await env.sendMessageHandler(tabId, msg, liveTabs.get(tabId));
        }
        return { ok: true };
      },
    },
    scripting: {
      executeScript: async () => [],
    },
  };

  globalThis.fetch = async (url, opts = {}) => {
    const u = String(url);
    if (u.endsWith("/manifest.json")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ version: env.diskVersion }),
      };
    }
    if (u.endsWith("/relay_config.json")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          repo: "754717731/neumann-a100-sync",
          branch: "pilot-host-relay",
          token: "github_pat_fake_test_token_12345678901234567890",
          relay_secret: "secret_test_value_0123456789abcdef",
        }),
      };
    }
    if (u.includes("/contents/command.json")) {
      return {
        ok: false,
        status: 304,
        headers: { get: () => '"etag-1"' },
      };
    }
    if (u.includes("/contents/host_status.json") && (!opts.method || opts.method === "GET")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ sha: "sha-status-1" }),
      };
    }
    if (u.includes("/contents/host_status.json") && opts.method === "PUT") {
      const bodyObj = JSON.parse(opts.body);
      const decoded = JSON.parse(Buffer.from(bodyObj.content, "base64").toString("utf8"));
      statusPushes.push(decoded);
      return {
        ok: true,
        status: 200,
        json: async () => ({ content: { sha: `sha-status-${statusPushes.length + 1}` } }),
      };
    }
    throw new Error(`Unexpected fetch: ${opts.method || "GET"} ${u}`);
  };

  return env;
}

async function runTests() {
  const bgPath = path.resolve(__dirname, "../host_chrome_extension/background.js");
  const bg = require(bgPath);

  // Test 1: Same version -> NO reload
  {
    const env = createChromeEnv({ runningVersion: "4.3.0", diskVersion: "4.3.0" });
    bg._resetTestState();
    await bg.pollRelayOnce({ forceHeartbeat: false });
    assert.strictEqual(env.reloadCount, 0, "Must NOT reload when disk version equals running version");
    console.log("PASS [1/3]: Matching disk manifest version triggers 0 reloads");
  }

  // Test 2: Idle state + disk manifest upgraded (4.2.0 -> 4.3.0) -> pushes OTA status + calls chrome.runtime.reload()
  {
    const env = createChromeEnv({ runningVersion: "4.2.0", diskVersion: "4.3.0" });
    bg._resetTestState();
    env.store[bg.STORAGE_KEY] = { ...bg.defaultState(), state: "idle", lastHeartbeatMs: Date.now() };

    await bg.pollRelayOnce({ forceHeartbeat: false });
    assert.strictEqual(env.reloadCount, 1, "Idle state MUST immediately trigger chrome.runtime.reload() on disk version change");
    assert.strictEqual(env.statusPushes.length, 1, "Must push OTA reload notice before calling reload()");
    assert.ok(
      env.statusPushes[0].last_message.includes("检测到新版本 v4.3.0") &&
        env.statusPushes[0].last_message.includes("自动无感热重载"),
      `Unexpected OTA status message: ${env.statusPushes[0].last_message}`
    );
    console.log("PASS [2/3]: Idle state reports OTA update and triggers chrome.runtime.reload()");
  }

  // Test 3: Busy selecting_gpu state defers reload until state returns to idle
  {
    const env = createChromeEnv({ runningVersion: "4.2.0", diskVersion: "4.3.0" });
    bg._resetTestState();
    env.store[bg.STORAGE_KEY] = { ...bg.defaultState(), state: "selecting_gpu", lastHeartbeatMs: Date.now() };

    await bg.pollRelayOnce({ forceHeartbeat: false });
    assert.strictEqual(env.reloadCount, 0, "MUST NOT call chrome.runtime.reload() while state is selecting_gpu!");
    assert.strictEqual(env.store[bg.STORAGE_KEY].pendingOtaVersion, "4.3.0", "Must record deferred pendingOtaVersion");

    // Also test active in-memory step execution guard even if state were idle
    env.store[bg.STORAGE_KEY].state = "idle";
    bg._setExecutingStepForTest(true);
    await bg.pollRelayOnce({ forceHeartbeat: false });
    assert.strictEqual(env.reloadCount, 0, "MUST NOT reload while _isExecutingStep guard is true!");
    bg._setExecutingStepForTest(false);

    // Once back in idle and not executing a step, next poll triggers reload immediately!
    await bg.pollRelayOnce({ forceHeartbeat: false });
    assert.strictEqual(env.reloadCount, 1, "Must trigger deferred chrome.runtime.reload() once back in idle");
    assert.strictEqual(env.store[bg.STORAGE_KEY].pendingOtaVersion, null, "Must clear pendingOtaVersion on reload");
    console.log("PASS [3/3]: Busy selecting_gpu state defers reload safely and reloads once idle");
  }

  // Test 4 (V4.5): New acquire / retry opens brand-new clean Colab tab FIRST then closes stale tab;
  // warm_t4_first hot-switch (forceFresh=false) keeps the existing tab intact!
  {
    const env = createChromeEnv({ runningVersion: "4.5.0", diskVersion: "4.5.0" });
    bg._resetTestState();
    env.liveTabs.set(42, { id: 42, url: "https://colab.research.google.com/drive/stale-session", status: "complete" });
    const st = { ...bg.defaultState(), controlledTabId: 42 };

    // 4a: forceFresh=true -> creates fresh tab first (id=100), then removes stale tab 42!
    const freshRes = await bg.ensureControlledColabTab(st, { forceFresh: true });
    assert.strictEqual(freshRes.tabId, 100, "Must create a brand-new clean Colab tab");
    assert.strictEqual(st.controlledTabId, 100);
    assert.deepStrictEqual(env.removedTabIds, [42], "Must close the old stale controlled tab after creating new one");
    assert.strictEqual(env.createdTabs.length, 1);
    assert.ok(env.createdTabs[0].url.includes("notebook?hl=en#create=true"));

    // 4b: forceFresh=false (during warm_t4_first hot-switch) -> reuses tab 100 without closing it
    const reuseRes = await bg.ensureControlledColabTab(st, { forceFresh: false });
    assert.strictEqual(reuseRes.tabId, 100, "Warm T4 hot-switch must reuse the warmed tab");
    assert.strictEqual(env.createdTabs.length, 1, "Must not spawn extra tabs during warm_t4_first");
    assert.deepStrictEqual(env.removedTabIds, [42], "Must not close warmed tab");
    console.log("PASS [4/7]: V4.5 fresh tab replaces stale Colab tab cleanly while preserving warm_t4_first reuse");
  }

  // Test 5 (V4.6): extractCanonicalDriveNotebookUrl & read-only open-tab scan binds pinned_notebook_url
  // WITHOUT ever closing, reloading, or mutating the active live A100 Colab tab!
  {
    assert.strictEqual(
      bg.extractCanonicalDriveNotebookUrl("https://colab.research.google.com/drive/1AbCdEfGhIjKlMnOpQrStUvWx?usp=sharing#scrollTo=xyz&create=true"),
      "https://colab.research.google.com/drive/1AbCdEfGhIjKlMnOpQrStUvWx?hl=en"
    );
    assert.strictEqual(bg.extractCanonicalDriveNotebookUrl("https://colab.research.google.com/notebook?hl=en#create=true"), null);
    assert.strictEqual(bg.extractCanonicalDriveNotebookUrl("https://colab.research.google.com/drive/shortid"), null);

    const env = createChromeEnv({ runningVersion: "4.6.0", diskVersion: "4.6.0" });
    bg._resetTestState();
    // Simulate active live A100 notebook tab already open in host Chrome!
    env.liveTabs.set(77, {
      id: 77,
      url: "https://colab.research.google.com/drive/1LiveA100PinnedNotebookID98765#scrollTo=abc",
      status: "complete",
      active: true,
    });
    env.store[bg.STORAGE_KEY] = { ...bg.defaultState(), state: "idle", lastHeartbeatMs: Date.now() };

    await bg.pollRelayOnce({ forceHeartbeat: false });

    const saved = env.store[bg.STORAGE_KEY];
    assert.strictEqual(
      saved.pinnedNotebookUrl,
      "https://colab.research.google.com/drive/1LiveA100PinnedNotebookID98765?hl=en",
      "Must auto-bind canonical /drive/<ID>?hl=en from currently open Colab tab"
    );
    assert.strictEqual(env.removedTabIds.length, 0, "MUST NEVER close existing live Colab tab!");
    assert.strictEqual(env.reloadedTabIds.length, 0, "MUST NEVER reload existing live Colab tab!");
    assert.strictEqual(env.updatedTabs.length, 0, "MUST NEVER update/activate existing live Colab tab!");
    assert.strictEqual(env.createdTabs.length, 0, "MUST NEVER create new tabs during idle scan!");
    assert.strictEqual(env.statusPushes.length, 1, "Must immediately report newly captured pinned_notebook_url in host_status.json");
    assert.strictEqual(
      env.statusPushes[0].pinned_notebook_url,
      "https://colab.research.google.com/drive/1LiveA100PinnedNotebookID98765?hl=en"
    );
    assert.ok(env.statusPushes[0].pinned_notebook_short.startsWith("/drive/1LiveA"));
    console.log("PASS [5/7]: V4.6 read-only scan binds pinned_notebook_url with ZERO disturbance to open live A100 tab");
  }

  // Test 6 (V4.6): When pinned_notebook_url is bound, new acquire (including fresh_tab=true) opens pinned URL
  // instead of #create=true; remote dom_config override & reset work cleanly.
  {
    const env = createChromeEnv({ runningVersion: "4.6.0", diskVersion: "4.6.0" });
    bg._resetTestState();
    const pinnedUrl = "https://colab.research.google.com/drive/1PinnedAutoMountDriveNb2026?hl=en";
    env.liveTabs.set(55, { id: 55, url: pinnedUrl, status: "complete" });
    const st = { ...bg.defaultState(), controlledTabId: 55, pinnedNotebookUrl: pinnedUrl };

    const freshPinned = await bg.ensureControlledColabTab(st, { forceFresh: true });
    assert.strictEqual(freshPinned.usedPinnedUrl, true);
    assert.strictEqual(env.createdTabs[0].url, pinnedUrl, "fresh_tab=true MUST open pinned_notebook_url, NOT #create=true!");
    assert.ok(!env.createdTabs[0].url.includes("#create=true"));
    assert.deepStrictEqual(env.removedTabIds, [55], "Still closes old stale controlled tab after creating clean pinned tab");

    // Remote override & reset
    const ov = bg.applyRemotePinnedNotebookConfig(st, {
      dom_config: { pinned_notebook_url: "https://colab.research.google.com/drive/1OverrideNotebookID999999?usp=sharing" },
    });
    assert.strictEqual(ov.changed, true);
    assert.strictEqual(st.pinnedNotebookUrl, "https://colab.research.google.com/drive/1OverrideNotebookID999999?hl=en");

    const rst = bg.applyRemotePinnedNotebookConfig(st, { dom_config: { pinned_notebook_url: "" } });
    assert.strictEqual(rst.changed, true);
    assert.strictEqual(st.pinnedNotebookUrl, null);
    assert.strictEqual(bg.resolveAcquireTargetUrl(st), bg.COLAB_CREATE_URL);
    console.log("PASS [6/7]: V4.6 acquire (incl. fresh_tab=true) reuses pinned_notebook_url & supports remote override/reset");
  }

  // Test 7 (V4.6): 404 / Notebook not found self-healing automatically clears pinnedNotebookUrl,
  // falls back to #create=true in-place, and captures the newly created /drive/<NEW_ID>?hl=en!
  {
    const realSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = (fn) => {
      fn();
      return 0;
    };
    try {
      const deletedPinned = "https://colab.research.google.com/drive/1DeletedPinnedNotebook404?hl=en";
      const freshCreatedDriveUrl = "https://colab.research.google.com/drive/1FreshHealedNotebook2026ABC?hl=en";
      let msgCalls = 0;

      const env = createChromeEnv({
        runningVersion: "4.6.0",
        diskVersion: "4.6.0",
        sendMessageHandler: async (tabId, msg, tab) => {
          msgCalls += 1;
          if (String(tab?.url || "").includes("1DeletedPinnedNotebook404")) {
            return { ok: false, reason: "notebook_not_found", message: "404 Notebook not found" };
          }
          // Simulate Colab redirecting #create=true to a new persistent /drive/<NEW_ID> URL after connect
          tab.url = freshCreatedDriveUrl;
          return {
            ok: true,
            reason: "connected",
            targetGpu: "A100",
            notebookUrl: freshCreatedDriveUrl,
          };
        },
      });
      bg._resetTestState();
      const cfg = {
        repo: "754717731/neumann-a100-sync",
        branch: "pilot-host-relay",
        token: "github_pat_fake_test_token_12345678901234567890",
        relay_secret: "secret_test_value_0123456789abcdef",
      };
      const st = {
        ...bg.defaultState(),
        pinnedNotebookUrl: deletedPinned,
        activeCmd: { cmd_id: "cmd-404-heal", action: "acquire", gpu: "A100", high_mem: true, fresh_tab: true, max_attempts: 5 },
      };

      await bg.executeAcquireStep(cfg, st, { fromWarmAlarm: false });

      assert.strictEqual(msgCalls, 2, "Must try pinned notebook once, hit 404, then self-heal via #create=true");
      assert.strictEqual(env.createdTabs.length, 2);
      assert.strictEqual(env.createdTabs[0].url, deletedPinned, "First tab must try pinned_notebook_url");
      assert.strictEqual(env.createdTabs[1].url, bg.COLAB_CREATE_URL, "Second tab must fall back to #create=true");
      assert.strictEqual(st.state, "connected");
      assert.strictEqual(st.attempt, 1, "In-place 404 self-heal must not double-count attempt");
      assert.strictEqual(st.pinnedNotebookUrl, freshCreatedDriveUrl, "Must capture newly created /drive/<NEW_ID>?hl=en");
      assert.strictEqual(
        env.statusPushes[env.statusPushes.length - 1].pinned_notebook_url,
        freshCreatedDriveUrl
      );
      console.log("PASS [7/7]: V4.6 404 / Notebook not found auto-clears pinned URL, falls back to #create=true, and re-pins new ID");
    } finally {
      globalThis.setTimeout = realSetTimeout;
    }
  }

  console.log("ALL 7 HOST CHROME V4.6 BACKGROUND OTA, PINNED AUTO-MOUNT NOTEBOOK & SELF-HEALING TESTS PASSED!");
}

runTests().catch((err) => {
  console.error("TEST FAILED:", err);
  process.exit(1);
});
