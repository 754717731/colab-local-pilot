"use strict";

/**
 * Zero-dependency Node.js Shadow-DOM unit test suite for host_chrome_extension/colab_content.js.
 *
 * Verifies:
 *  1. Recursive nested Shadow DOM traversal (`deepQueryAll`).
 *  2. A100 + High-RAM selection AND H100 High-RAM hard guard (never enables High-RAM on H100).
 *  3. Capacity error dialog ("Cannot connect to GPU backend") clicks ONLY Cancel/Close
 *     and NEVER clicks "Connect without GPU".
 *  4. Disabled GPU radio inside Change runtime type dialog returns `capacity_disabled_in_dialog`.
 *  5. Account-protection circuit breaker immediately returns `needs_human_attention` on
 *     `accounts.google.com` redirect or `recaptcha` presence without clicking anything.
 */

const assert = require("assert");
const path = require("path");
const content = require(path.resolve(__dirname, "../host_chrome_extension/colab_content.js"));

class FakeEl {
  constructor(tag, attrs = {}, text = "") {
    this.nodeType = 1;
    this.tagName = String(tag).toUpperCase();
    this._attrs = { ...attrs };
    this.id = attrs.id || "";
    this.className = attrs.class || "";
    this._text = text;
    this.children = [];
    this.parentElement = null;
    this.shadowRoot = null;
    this.hidden = Boolean(attrs.hidden);
    this.disabled = Boolean(attrs.disabled);
    this.open = attrs.open !== undefined ? attrs.open : undefined;
    this.checked = Boolean(attrs.checked);
    this.selected = Boolean(attrs.selected);
    this.style = {};
    this.clickedCount = 0;
    this._onClick = null;
  }

  get textContent() {
    let acc = this._text || "";
    for (const c of this.children) acc += " " + c.textContent;
    if (this.shadowRoot) acc += " " + this.shadowRoot.textContent;
    return acc.trim();
  }

  getAttribute(name) {
    if (name === "id") return this.id || null;
    if (name === "class") return this.className || null;
    return Object.prototype.hasOwnProperty.call(this._attrs, name) ? String(this._attrs[name]) : null;
  }

  hasAttribute(name) {
    if (name === "disabled") return this.disabled || Object.prototype.hasOwnProperty.call(this._attrs, "disabled");
    return Object.prototype.hasOwnProperty.call(this._attrs, name);
  }

  append(...nodes) {
    for (const n of nodes) {
      n.parentElement = this;
      this.children.push(n);
    }
    return this;
  }

  attachFakeShadow() {
    const sr = new FakeEl("shadow-root");
    sr.nodeType = 11;
    this.shadowRoot = sr;
    return sr;
  }

  click() {
    this.clickedCount += 1;
    if (typeof this._onClick === "function") this._onClick(this);
  }
}

class FakeDoc {
  constructor() {
    this.nodeType = 9;
    this.body = new FakeEl("body");
    this.children = [this.body];
  }
}

async function runTests() {
  const fastOpts = { minDelayMs: 0, maxDelayMs: 0, connectTimeoutMs: 50, pollMs: 10 };

  // Test 1: Deep nested Shadow DOM traversal
  {
    const doc = new FakeDoc();
    const shell = new FakeEl("colab-shell");
    const sr1 = shell.attachFakeShadow();
    const toolbar = new FakeEl("colab-toolbar");
    const sr2 = toolbar.attachFakeShadow();
    const deepBtn = new FakeEl("md-filled-button", { id: "deep-save" }, "Save");
    sr2.append(deepBtn);
    sr1.append(toolbar);
    doc.body.append(shell);

    const found = content.deepQueryAll(doc, (el) => el.id === "deep-save");
    assert.strictEqual(found.length, 1, "Must find button inside nested shadow roots");
    assert.strictEqual(found[0], deepBtn);
    console.log("PASS [1/5]: Recursive nested Shadow DOM traversal");
  }

  // Test 2: A100 + High-RAM selection vs H100 High-RAM hard guard
  {
    const makeRuntimeScene = ({ initialHighRam = false } = {}) => {
      const doc = new FakeDoc();
      const dlg = new FakeEl("md-dialog", { open: true });
      const dlgSr = dlg.attachFakeShadow();
      dlgSr.append(new FakeEl("h2", {}, "Change runtime type - Hardware accelerator"));

      const rowA100 = new FakeEl("label", {}, "A100 GPU");
      const radioA100 = new FakeEl("md-radio", { "aria-label": "A100 GPU" });
      rowA100.append(radioA100);

      const rowH100 = new FakeEl("label", {}, "H100 GPU");
      const radioH100 = new FakeEl("md-radio", { "aria-label": "H100 GPU" });
      rowH100.append(radioH100);

      const rowHighRam = new FakeEl("div", {}, "High-RAM");
      const swHighRam = new FakeEl("md-switch", { "aria-label": "High-RAM", selected: initialHighRam });
      swHighRam._onClick = () => { swHighRam.selected = !swHighRam.selected; };
      rowHighRam.append(swHighRam);

      const saveBtn = new FakeEl("md-filled-button", {}, "Save");
      saveBtn._onClick = () => { dlg.open = false; };

      dlgSr.append(rowA100, rowH100, rowHighRam, saveBtn);
      doc.body.append(dlg);
      return { doc, dlg, radioA100, radioH100, swHighRam, saveBtn };
    };

    // Case 2a: A100 with highMem=true MUST enable High-RAM
    const sA100 = makeRuntimeScene({ initialHighRam: false });
    const resA100 = await content.selectGpuAndHighMemInDialog(sA100.dlg, "A100", true, { ...fastOpts, doc: sA100.doc });
    assert.strictEqual(resA100.ok, true);
    assert.strictEqual(sA100.radioA100.clickedCount, 1);
    assert.strictEqual(sA100.swHighRam.selected, true, "A100 must allow High-RAM switch ON");
    assert.strictEqual(sA100.saveBtn.clickedCount, 1);

    // Case 2b: H100 with highMem=true MUST hard-guard High-RAM OFF (even if switch started ON!)
    const sH100 = makeRuntimeScene({ initialHighRam: true });
    const resH100 = await content.selectGpuAndHighMemInDialog(sH100.dlg, "H100", true, { ...fastOpts, doc: sH100.doc });
    assert.strictEqual(resH100.ok, true);
    assert.strictEqual(sH100.radioH100.clickedCount, 1);
    assert.strictEqual(sH100.swHighRam.selected, false, "H100 MUST hard-guard High-RAM OFF");
    assert.strictEqual(resH100.wantHighMem, false);
    console.log("PASS [2/5]: A100 High-RAM enabled & H100 High-RAM hard-guarded OFF");
  }

  // Test 3: Capacity dialog ("Cannot connect to GPU backend") clicks ONLY Cancel, NEVER "Connect without GPU"
  {
    const doc = new FakeDoc();
    const dlg = new FakeEl("mwc-dialog", { open: true });
    const sr = dlg.attachFakeShadow();
    sr.append(new FakeEl("div", {}, "Cannot connect to GPU backend. You cannot currently connect to a GPU due to usage limits."));
    const connectNoGpuBtn = new FakeEl("md-filled-button", {}, "Connect without GPU");
    const cancelBtn = new FakeEl("md-text-button", {}, "Cancel");
    sr.append(connectNoGpuBtn, cancelBtn);
    doc.body.append(dlg);

    const cap = content.detectCapacityDialog(doc);
    assert.strictEqual(cap.capacityMissed, true);
    assert.strictEqual(cap.dismissed, true);
    assert.strictEqual(cancelBtn.clickedCount, 1, "Must click Cancel button");
    assert.strictEqual(connectNoGpuBtn.clickedCount, 0, "MUST NEVER click Connect without GPU!");
    console.log("PASS [3/5]: Capacity dialog clicks ONLY Cancel and NEVER Connect without GPU");
  }

  // Test 4: Disabled GPU radio returns `capacity_disabled_in_dialog` and closes dialog
  {
    const doc = new FakeDoc();
    const dlg = new FakeEl("md-dialog", { open: true });
    const sr = dlg.attachFakeShadow();
    const rowA100 = new FakeEl("label", {}, "A100 GPU");
    const radioA100 = new FakeEl("md-radio", { "aria-label": "A100 GPU", disabled: true });
    rowA100.append(radioA100);
    const cancelBtn = new FakeEl("md-text-button", {}, "Cancel");
    sr.append(rowA100, cancelBtn);
    doc.body.append(dlg);

    const res = await content.selectGpuAndHighMemInDialog(dlg, "A100", true, { ...fastOpts, doc });
    assert.strictEqual(res.ok, false);
    assert.strictEqual(res.reason, "capacity_disabled_in_dialog");
    assert.strictEqual(radioA100.clickedCount, 0);
    assert.strictEqual(cancelBtn.clickedCount, 1);
    console.log("PASS [4/5]: Disabled GPU radio safely cancels and returns capacity_disabled_in_dialog");
  }

  // Test 5: Account-protection circuit breaker (accounts.google.com & reCAPTCHA) aborts with 0 clicks
  {
    const docLogin = new FakeDoc();
    const fakeBtn = new FakeEl("colab-connect-button", {}, "Connect");
    docLogin.body.append(fakeBtn);
    const resLogin = await content.selectAndConnectWorkflow(
      { gpu: "A100", highMem: true },
      { ...fastOpts, doc: docLogin, loc: { hostname: "accounts.google.com", href: "https://accounts.google.com/ServiceLogin" } }
    );
    assert.strictEqual(resLogin.ok, false);
    assert.strictEqual(resLogin.reason, "needs_human_attention");
    assert.strictEqual(fakeBtn.clickedCount, 0);

    const docCaptcha = new FakeDoc();
    const hostEl = new FakeEl("div");
    const sr = hostEl.attachFakeShadow();
    sr.append(new FakeEl("iframe", { src: "https://www.google.com/recaptcha/api2/anchor" }));
    const connectBtn = new FakeEl("colab-connect-button", {}, "Connect");
    docCaptcha.body.append(hostEl, connectBtn);
    const resCap = await content.selectAndConnectWorkflow(
      { gpu: "A100", highMem: true },
      { ...fastOpts, doc: docCaptcha, loc: { hostname: "colab.research.google.com", href: "https://colab.research.google.com/" } }
    );
    assert.strictEqual(resCap.ok, false);
    assert.strictEqual(resCap.reason, "needs_human_attention");
    assert.strictEqual(connectBtn.clickedCount, 0);
    console.log("PASS [5/5]: Account-protection circuit breaker aborts immediately on login redirect & reCAPTCHA");
  }

  console.log("ALL 5 HOST CHROME SHADOW-DOM TESTS PASSED!");
}

runTests().catch((err) => {
  console.error("TEST FAILED:", err);
  process.exit(1);
});
