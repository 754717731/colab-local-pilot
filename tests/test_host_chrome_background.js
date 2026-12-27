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

function createChromeEnv({ runningVersion = "4.2.0", diskVersion = "4.2.0" } = {}) {
  const store = {};
  let reloadCount = 0;
  const statusPushes = [];

  const env = {
    runningVersion,
    diskVersion,
    get reloadCount() {
      return reloadCount;
    },
    statusPushes,
    store,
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

  console.log("ALL 3 HOST CHROME V4.3 BACKGROUND OTA AUTO-RELOAD TESTS PASSED!");
}

runTests().catch((err) => {
  console.error("TEST FAILED:", err);
  process.exit(1);
});
