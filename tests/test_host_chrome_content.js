"use strict";

/**
 * Zero-dependency Node.js Shadow-DOM + MWC Radio + Closure unit test suite for host_chrome_extension/colab_content.js (V4.2).
 *
 * Verifies:
 *  1. Recursive nested Shadow DOM traversal (`deepQueryAll`).
 *  2. Real 2026 Colab `mwc-formfield` + `mwc-radio[value="GPU,A100"]` + High-RAM selection
 *     AND H100 High-RAM hard guard (never enables High-RAM on H100).
 *  3. Capacity error dialog ("Cannot connect to GPU backend") clicks ONLY Cancel/Close
 *     and NEVER clicks "Connect without GPU".
 *  4. Disabled GPU radio inside Change runtime type dialog returns `capacity_disabled_in_dialog`.
 *  5. Colab's built-in invisible `.grecaptcha-badge` + `recaptcha/enterprise/anchor` + `recaptcha/api2/anchor`
 *     + hidden/offscreen `bframe` (`top: -10000px`, `visibility: hidden`, `opacity: 0`) NEVER false-positive!
 *  6. Truly visible `250x400` centered `recaptcha/enterprise/bframe` challenge, `accounts.google.com`
 *     redirect, and `google.com/sorry` ALL 100% trigger `needs_human_attention` with 0 clicks.
 *  7. Closure `goog-menu-button` & `goog-menuitem` that completely ignore `.click()` and only respond
 *     to `mousedown` + `mouseup` (plus hidden `#runtime-menu` ancestor check) 100% open the dialog.
 *  8. Delayed toolbar readiness (`waitForColabReady`) waits for `#runtime-menu-button` to mount.
 *  9. Pure-JSON remote `dom_config` hot-tuning (custom selectors + `extra_safety_selectors`, zero eval).
 * 10. V4.2 MWC `<mwc-radio>` where external host `.click()` is ignored and ONLY shadow `<input type="radio">.click()`
 *     toggles `cpuRadio.checked = false && a100Radio.checked = true`, plus hardware X-Ray snapshot.
 * 11. V4.2 unselectable `A100` radio MUST NEVER click `Save` (no accidental CPU!) and returns `radio_not_selectable`.
 * 12. V4.2 capacity/downgrade dialog with no Cancel button NEVER clicks `OK` / primary button; closes safely via Escape/close.
 */

const assert = require("assert");
const path = require("path");
const content = require(path.resolve(__dirname, "../host_chrome_extension/colab_content.js"));

class FakeEvent {
  constructor(type, init = {}) {
    this.type = type;
    Object.assign(this, init);
  }
}

globalThis.Event = FakeEvent;
globalThis.MouseEvent = FakeEvent;
globalThis.PointerEvent = FakeEvent;
globalThis.innerWidth = 1280;
globalThis.innerHeight = 800;

class FakeEl {
  constructor(tag, attrs = {}, text = "") {
    this.nodeType = 1;
    this.tagName = String(tag).toUpperCase();
    this._attrs = { ...attrs };
    this.id = attrs.id || "";
    this.className = attrs.class || "";
    this.value = attrs.value !== undefined ? String(attrs.value) : "";
    this._text = text;
    this.children = [];
    this.parentElement = null;
    this.shadowRoot = null;
    this.hidden = Boolean(attrs.hidden);
    this.disabled = Boolean(attrs.disabled);
    this.open = attrs.open !== undefined ? attrs.open : undefined;
    this.checked = Boolean(attrs.checked);
    this.selected = Boolean(attrs.selected);
    this.style = { ...(attrs.style || {}) };
    this._rect = attrs.rect || null;
    this.clickedCount = 0;
    this.dispatchedEvents = [];
    this._listeners = {};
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
    if (name === "value" && this.value !== "") return this.value;
    return Object.prototype.hasOwnProperty.call(this._attrs, name) ? String(this._attrs[name]) : null;
  }

  hasAttribute(name) {
    if (name === "disabled") return this.disabled || Object.prototype.hasOwnProperty.call(this._attrs, "disabled");
    return Object.prototype.hasOwnProperty.call(this._attrs, name);
  }

  getBoundingClientRect() {
    if (this._rect) return this._rect;
    return { top: 40, left: 40, width: 120, height: 32, right: 160, bottom: 72 };
  }

  matches(selector) {
    const s = String(selector || "").trim();
    if (!s) return false;
    if (s.startsWith("#")) return this.id === s.slice(1);
    if (s.startsWith(".")) return this.className.split(/\s+/).includes(s.slice(1));
    const attrMatch = s.match(/^\[([a-zA-Z0-9_-]+)="([^"]+)"\]$/);
    if (attrMatch) return this.getAttribute(attrMatch[1]) === attrMatch[2];
    const tagAttrMatch = s.match(/^([a-zA-Z0-9_-]+)\[([a-zA-Z0-9_-]+)="([^"]+)"\]$/);
    if (tagAttrMatch) {
      return (
        this.tagName.toLowerCase() === tagAttrMatch[1].toLowerCase() &&
        this.getAttribute(tagAttrMatch[2]) === tagAttrMatch[3]
      );
    }
    return this.tagName.toLowerCase() === s.toLowerCase();
  }

  addEventListener(type, fn) {
    if (!this._listeners[type]) this._listeners[type] = [];
    this._listeners[type].push(fn);
  }

  dispatchEvent(ev) {
    this.dispatchedEvents.push(ev.type);
    const fns = this._listeners[ev.type] || [];
    for (const fn of fns) fn(ev);
    return true;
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
    sr.host = this;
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

globalThis.getComputedStyle = (el) => ({
  display: el?.style?.display || "block",
  visibility: el?.style?.visibility || "visible",
  opacity: el?.style?.opacity !== undefined ? String(el.style.opacity) : "1",
});

async function runTests() {
  const fastOpts = { minDelayMs: 0, maxDelayMs: 0, connectTimeoutMs: 50, pollMs: 10, readyTimeoutMs: 200, readyPollMs: 10 };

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
    console.log("PASS [1/12]: Recursive nested Shadow DOM traversal");
  }

  // Test 2: Real 2026 Colab mwc-formfield + mwc-radio[value=GPU,A100] + H100 High-RAM hard guard
  {
    const makeRuntimeScene = ({ initialHighRam = false } = {}) => {
      const doc = new FakeDoc();
      // Live 2026 Colab <md-dialog> host has 0x0 rect while inner <dialog> sits in top layer!
      const dlg = new FakeEl("md-dialog", {
        class: "change-runtime-type yes-no-dialog",
        open: true,
        rect: { top: 0, left: 0, width: 0, height: 0, right: 0, bottom: 0 },
      });
      const selector = new FakeEl("colab-runtime-attributes-selector");
      const selSr = selector.attachFakeShadow();

      const ffA100 = new FakeEl("mwc-formfield", { label: "A100 GPU" });
      const radioA100 = new FakeEl("mwc-radio", { name: "accelerator", value: "GPU,A100" });
      ffA100.append(radioA100);

      const ffH100 = new FakeEl("mwc-formfield", { label: "H100 GPU" });
      const radioH100 = new FakeEl("mwc-radio", { name: "accelerator", value: "GPU,H100" });
      ffH100.append(radioH100);

      const rowHighRam = new FakeEl("div", {}, "High-RAM");
      const swHighRam = new FakeEl("md-switch", { "aria-label": "High-RAM", selected: initialHighRam });
      swHighRam._onClick = () => {
        swHighRam.selected = !swHighRam.selected;
      };
      rowHighRam.append(swHighRam);

      selSr.append(ffA100, ffH100, rowHighRam);
      const saveBtn = new FakeEl("md-filled-button", { value: "ok" }, "Save");
      saveBtn._onClick = () => {
        dlg.open = false;
      };
      dlg.append(selector, saveBtn);
      doc.body.append(dlg);
      return { doc, dlg, radioA100, radioH100, swHighRam, saveBtn };
    };

    const sA100 = makeRuntimeScene({ initialHighRam: false });
    const resA100 = await content.selectGpuAndHighMemInDialog(sA100.dlg, "A100", true, { ...fastOpts, doc: sA100.doc });
    assert.strictEqual(resA100.ok, true);
    assert.strictEqual(sA100.radioA100.clickedCount, 1);
    assert.strictEqual(sA100.swHighRam.selected, true, "A100 must allow High-RAM switch ON");
    assert.strictEqual(sA100.saveBtn.clickedCount, 1);

    const sH100 = makeRuntimeScene({ initialHighRam: true });
    const resH100 = await content.selectGpuAndHighMemInDialog(sH100.dlg, "H100", true, { ...fastOpts, doc: sH100.doc });
    assert.strictEqual(resH100.ok, true);
    assert.strictEqual(sH100.radioH100.clickedCount, 1);
    assert.strictEqual(sH100.swHighRam.selected, false, "H100 MUST hard-guard High-RAM OFF");
    assert.strictEqual(resH100.wantHighMem, false);
    console.log("PASS [2/12]: Real 2026 mwc-radio A100 High-RAM enabled & H100 High-RAM hard-guarded OFF");
  }

  // Test 3: Capacity dialog clicks ONLY Cancel, NEVER "Connect without GPU"
  {
    const doc = new FakeDoc();
    const dlg = new FakeEl("mwc-dialog", { open: true });
    const sr = dlg.attachFakeShadow();
    sr.append(
      new FakeEl("div", {}, "Cannot connect to GPU backend. You cannot currently connect to a GPU due to usage limits.")
    );
    const connectNoGpuBtn = new FakeEl("md-filled-button", {}, "Connect without GPU");
    const cancelBtn = new FakeEl("md-text-button", {}, "Cancel");
    sr.append(connectNoGpuBtn, cancelBtn);
    doc.body.append(dlg);

    const cap = content.detectCapacityDialog(doc);
    assert.strictEqual(cap.capacityMissed, true);
    assert.strictEqual(cap.dismissed, true);
    assert.strictEqual(cancelBtn.clickedCount, 1, "Must click Cancel button");
    assert.strictEqual(connectNoGpuBtn.clickedCount, 0, "MUST NEVER click Connect without GPU!");
    console.log("PASS [3/12]: Capacity dialog clicks ONLY Cancel and NEVER Connect without GPU");
  }

  // Test 4: Disabled GPU radio returns `capacity_disabled_in_dialog` and closes dialog
  {
    const doc = new FakeDoc();
    const dlg = new FakeEl("md-dialog", { class: "change-runtime-type", open: true });
    const ffA100 = new FakeEl("mwc-formfield", { label: "A100 GPU" });
    const radioA100 = new FakeEl("mwc-radio", { name: "accelerator", value: "GPU,A100", disabled: true });
    ffA100.append(radioA100);
    const cancelBtn = new FakeEl("md-text-button", { value: "cancel" }, "Cancel");
    dlg.append(ffA100, cancelBtn);
    doc.body.append(dlg);

    const res = await content.selectGpuAndHighMemInDialog(dlg, "A100", true, { ...fastOpts, doc });
    assert.strictEqual(res.ok, false);
    assert.strictEqual(res.reason, "capacity_disabled_in_dialog");
    assert.strictEqual(radioA100.clickedCount, 0);
    assert.strictEqual(cancelBtn.clickedCount, 1);
    console.log("PASS [4/12]: Disabled GPU radio safely cancels and returns capacity_disabled_in_dialog");
  }

  // Test 5 (Bug 1 regression): Real Colab invisible `.grecaptcha-badge` + `anchor` + hidden/offscreen `bframe` NEVER false-positive!
  {
    const doc = new FakeDoc();
    doc.body.append(new FakeEl("div", { id: "runtime-menu-button", class: "goog-menu-button" }, "Runtime"));

    // 5a: Normal Colab invisible .grecaptcha-badge + recaptcha/enterprise/anchor + g-recaptcha-response textarea
    const badge = new FakeEl("div", {
      class: "grecaptcha-badge",
      style: { visibility: "hidden" },
      rect: { top: 700, left: 1000, width: 256, height: 60, right: 1256, bottom: 760 },
    });
    badge.append(
      new FakeEl("iframe", {
        src: "https://www.google.com/recaptcha/enterprise/anchor?ar=1&k=6LfQPtEUAAAA",
        rect: { top: 700, left: 1000, width: 256, height: 60, right: 1256, bottom: 760 },
      }),
      new FakeEl("textarea", {
        id: "g-recaptcha-response-100000",
        class: "g-recaptcha-response",
        style: { display: "none", visibility: "hidden" },
      })
    );

    // 5b: Visible anchor iframe (even if visibility=visible, anchor is ONLY the corner badge, NOT a challenge!)
    const visibleAnchor = new FakeEl("iframe", {
      src: "https://www.google.com/recaptcha/api2/anchor?ar=1&k=6LfQPtEUAAAA",
      rect: { top: 720, left: 1020, width: 256, height: 60, right: 1276, bottom: 780 },
    });

    // 5c: Pre-mounted hidden bframe wrapped in visibility:hidden / opacity:0 / offscreen top:-10000px
    const hiddenWrapper1 = new FakeEl("div", { style: { visibility: "hidden", opacity: "0" } });
    hiddenWrapper1.append(
      new FakeEl("iframe", {
        src: "https://www.google.com/recaptcha/enterprise/bframe?hl=en&k=6LfQPtEUAAAA",
        rect: { top: 100, left: 400, width: 400, height: 580, right: 800, bottom: 680 },
      })
    );
    const offscreenWrapper = new FakeEl("div", { style: { visibility: "visible", opacity: "1" } });
    offscreenWrapper.append(
      new FakeEl("iframe", {
        src: "https://www.google.com/recaptcha/api2/bframe?hl=en&k=6LfQPtEUAAAA",
        rect: { top: -10000, left: 0, width: 400, height: 580, right: 400, bottom: -9420 },
      })
    );

    doc.body.append(badge, visibleAnchor, hiddenWrapper1, offscreenWrapper);

    const gate = content.checkSafetyGate(doc, {
      hostname: "colab.research.google.com",
      href: "https://colab.research.google.com/drive/1abc?hl=en",
    });
    assert.strictEqual(gate.needed, false, "Invisible Colab reCAPTCHA badge/anchor/hidden bframe MUST NOT false-positive!");
    console.log("PASS [5/12]: Colab built-in invisible reCAPTCHA badge/anchor/hidden bframe produces ZERO false positives");
  }

  // Test 6 (Bug 1 true positive): Visible 250x400 centered `bframe`, `accounts.google.com`, and `google.com/sorry` 100% halt!
  {
    // 6a: Visible 250x400 centered bframe challenge
    const docVisibleBframe = new FakeDoc();
    const visibleWrapper = new FakeEl("div", { style: { display: "block", visibility: "visible", opacity: "1" } });
    visibleWrapper.append(
      new FakeEl("iframe", {
        src: "https://www.google.com/recaptcha/enterprise/bframe?hl=en&k=6LfQPtEUAAAA",
        rect: { top: 180, left: 500, width: 250, height: 400, right: 750, bottom: 580 },
      })
    );
    const connectBtn = new FakeEl("colab-connect-button", {}, "Connect");
    docVisibleBframe.body.append(visibleWrapper, connectBtn);

    const resBframe = await content.selectAndConnectWorkflow(
      { gpu: "A100", highMem: true },
      {
        ...fastOpts,
        doc: docVisibleBframe,
        loc: { hostname: "colab.research.google.com", href: "https://colab.research.google.com/drive/1abc" },
      }
    );
    assert.strictEqual(resBframe.ok, false);
    assert.strictEqual(resBframe.reason, "needs_human_attention");
    assert.strictEqual(connectBtn.clickedCount, 0, "Must NEVER click anything when visible bframe challenge appears!");

    // 6b: accounts.google.com login redirect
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

    // 6c: google.com/sorry traffic gate
    const gateSorry = content.checkSafetyGate(new FakeDoc(), {
      hostname: "www.google.com",
      href: "https://www.google.com/sorry/index?continue=https://colab.research.google.com/",
    });
    assert.strictEqual(gateSorry.needed, true);
    assert.strictEqual(gateSorry.reasonCode, "google_sorry");
    console.log("PASS [6/12]: Visible 250x400 bframe, accounts.google.com, and google.com/sorry 100% halt with 0 clicks");
  }

  // Test 7 (Bug 2 regression): Closure goog-menu-button ignores `.click()`, opens ONLY on mousedown+mouseup,
  // AND hidden `#runtime-menu` items are skipped until menu ancestor becomes display:block!
  {
    const doc = new FakeDoc();
    const runtimeBtn = new FakeEl(
      "div",
      { id: "runtime-menu-button", class: "goog-menu-button goog-inline-block", role: "button" },
      "Runtime"
    );
    // Explicitly ignore plain .click() (just like real Google Closure Library!)
    runtimeBtn._onClick = () => {
      throw new Error("Closure menu button should NOT rely on plain .click()!");
    };

    const runtimeMenu = new FakeEl("div", {
      id: "runtime-menu",
      class: "goog-menu",
      role: "menu",
      style: { display: "none" },
    });
    const changeItem = new FakeEl(
      "div",
      {
        id: ":29",
        class: "goog-menuitem",
        role: "menuitem",
        command: "change-runtime-type",
        // Note: item itself has display:block (just like real Colab!), only ancestor #runtime-menu is display:none!
        style: { display: "block" },
      },
      "Change runtime type"
    );
    runtimeMenu.append(changeItem);

    // Closure opens #runtime-menu ONLY on mousedown + mouseup!
    let sawDown = false;
    runtimeBtn.addEventListener("mousedown", () => {
      sawDown = true;
    });
    runtimeBtn.addEventListener("mouseup", () => {
      if (sawDown) runtimeMenu.style.display = "block";
    });

    // Closure triggers Change runtime type dialog ONLY on mousedown + mouseup on the menu item!
    let itemSawDown = false;
    changeItem.addEventListener("mousedown", () => {
      itemSawDown = true;
    });
    changeItem.addEventListener("mouseup", () => {
      if (itemSawDown && runtimeMenu.style.display === "block") {
        runtimeMenu.style.display = "none";
        const dlg = new FakeEl("md-dialog", { class: "change-runtime-type", open: true });
        const ffA100 = new FakeEl("mwc-formfield", { label: "A100 GPU" });
        const radioA100 = new FakeEl("mwc-radio", { name: "accelerator", value: "GPU,A100" });
        ffA100.append(radioA100);
        const saveBtn = new FakeEl("md-filled-button", { value: "ok" }, "Save");
        dlg.append(ffA100, saveBtn);
        doc.body.append(dlg);
      }
    });

    doc.body.append(runtimeBtn, runtimeMenu);

    // Before clicking runtimeBtn, changeItem MUST be reported invisible due to display:none ancestor!
    assert.strictEqual(content.isVisible(changeItem), false, "Item inside display:none #runtime-menu must be invisible");

    const openedDlg = await content.openChangeRuntimeDialog(doc, fastOpts);
    assert.ok(openedDlg, "Closure mousedown+mouseup sequence MUST open Change runtime type dialog!");
    assert.ok(runtimeBtn.dispatchedEvents.includes("pointerdown"));
    assert.ok(runtimeBtn.dispatchedEvents.includes("mousedown"));
    assert.ok(runtimeBtn.dispatchedEvents.includes("mouseup"));
    assert.ok(changeItem.dispatchedEvents.includes("mousedown"));
    assert.ok(changeItem.dispatchedEvents.includes("mouseup"));
    console.log("PASS [7/12]: Closure goog-menu-button/menuitem opens dialog via full pointer+mouse sequence");
  }

  // Test 8: waitForColabReady polls asynchronously until toolbar mounts
  {
    const doc = new FakeDoc();
    setTimeout(() => {
      doc.body.append(new FakeEl("div", { id: "runtime-menu-button", class: "goog-menu-button" }, "Runtime"));
    }, 35);
    const res = await content.waitForColabReady(
      doc,
      { hostname: "colab.research.google.com", href: "https://colab.research.google.com/notebook?hl=en#create=true" },
      { readyTimeoutMs: 500, readyPollMs: 10 }
    );
    assert.strictEqual(res.ready, true, "Must wait until delayed #runtime-menu-button mounts");
    assert.strictEqual(res.needsHuman, false);
    console.log("PASS [8/12]: waitForColabReady waits cleanly for delayed notebook toolbar mount");
  }

  // Test 9: Pure-JSON remote dom_config hot-tuning (custom selectors + extra_safety_selectors, zero eval)
  {
    const doc = new FakeDoc();
    const customGate = new FakeEl("div", { id: "new-google-gate-2027" }, "Verify account");
    doc.body.append(new FakeEl("div", { id: "runtime-menu-button" }, "Runtime"), customGate);

    const withoutExtra = content.checkSafetyGate(
      doc,
      { hostname: "colab.research.google.com", href: "https://colab.research.google.com/" },
      {}
    );
    assert.strictEqual(withoutExtra.needed, false);

    const withExtra = content.checkSafetyGate(
      doc,
      { hostname: "colab.research.google.com", href: "https://colab.research.google.com/" },
      { extra_safety_selectors: ["#new-google-gate-2027"] }
    );
    assert.strictEqual(withExtra.needed, true);
    assert.strictEqual(withExtra.reasonCode, "custom_safety_selector");
    console.log("PASS [9/12]: Remote JSON dom_config hot-tuning works without eval (MV3 CSP compliant)");
  }

  // Test 10 (V4.2 Bug 1 regression): Real MWC <mwc-radio> where host .click() is ignored and ONLY
  // shadowRoot <input type="radio">.click() flips cpuRadio.checked=false && a100Radio.checked=true!
  {
    const doc = new FakeDoc();
    const dlg = new FakeEl("md-dialog", { class: "change-runtime-type yes-no-dialog", open: true });
    const selector = new FakeEl("colab-runtime-attributes-selector");
    const selSr = selector.attachFakeShadow();

    const makeMwcRadio = (label, value, initialChecked) => {
      const ff = new FakeEl("mwc-formfield", { label });
      const radio = new FakeEl("mwc-radio", { name: "accelerator", value, checked: initialChecked });
      const sr = radio.attachFakeShadow();
      const inner = new FakeEl("input", {
        type: "radio",
        name: "accelerator",
        value,
        "aria-label": label,
        checked: initialChecked,
      });
      sr.append(inner);
      // Host .click() intentionally does NOTHING (reproducing real broken MWC host click!)
      radio._onClick = () => {};
      ff.append(radio);
      return { ff, radio, inner };
    };

    const cpu = makeMwcRadio("CPU", "", true);
    const a100 = makeMwcRadio("A100 GPU", "GPU,A100", false);
    const allRadios = [cpu, a100];
    for (const item of allRadios) {
      item.inner._onClick = () => {
        for (const other of allRadios) {
          other.radio.checked = other === item;
          other.inner.checked = other === item;
        }
      };
    }

    const rowHighRam = new FakeEl("div", {}, "High-RAM");
    const swHighRam = new FakeEl("md-switch", { "aria-label": "High-RAM", selected: false });
    swHighRam._onClick = () => {
      swHighRam.selected = !swHighRam.selected;
    };
    rowHighRam.append(swHighRam);

    selSr.append(cpu.ff, a100.ff, rowHighRam);
    const saveBtn = new FakeEl("md-filled-button", { value: "ok" }, "Save");
    saveBtn._onClick = () => {
      dlg.open = false;
    };
    const cancelBtn = new FakeEl("md-text-button", { value: "cancel" }, "Cancel");
    dlg.append(selector, cancelBtn, saveBtn);
    doc.body.append(dlg);

    const res = await content.selectGpuAndHighMemInDialog(dlg, "A100", true, { ...fastOpts, doc });
    assert.strictEqual(res.ok, true, "Must select A100 via shadowRoot inner <input type=radio>.click()");
    assert.strictEqual(cpu.radio.checked, false, "CPU radio MUST become unchecked");
    assert.strictEqual(cpu.inner.checked, false, "CPU shadow input MUST become unchecked");
    assert.strictEqual(a100.radio.checked, true, "A100 radio MUST become checked");
    assert.strictEqual(a100.inner.checked, true, "A100 shadow input MUST become checked");
    assert.strictEqual(a100.inner.clickedCount, 1, "Must click inner shadow <input type=radio>");
    assert.strictEqual(a100.radio.clickedCount, 0, "Should succeed on inner input click without needing host click");
    assert.strictEqual(saveBtn.clickedCount, 1, "Must click Save after verifying A100 is checked");
    assert.ok(res.hardwareSnapshot.includes("CPU(checked=false)"), "Hardware X-Ray snapshot must record CPU=false");
    assert.ok(
      res.hardwareSnapshot.includes("A100 GPU(checked=true, High-RAM=true)"),
      "Hardware X-Ray snapshot must record A100=true + High-RAM=true"
    );
    console.log("PASS [10/12]: MWC shadowRoot <input type=radio> click selects A100 & unchecks CPU with X-Ray snapshot");
  }

  // Test 11 (V4.2 Bug 1 guard): When A100 radio cannot be selected (stays unchecked while CPU stays checked),
  // MUST NEVER click Save (no accidental CPU!) -> cancels and returns `radio_not_selectable`!
  {
    const doc = new FakeDoc();
    const dlg = new FakeEl("md-dialog", { class: "change-runtime-type yes-no-dialog", open: true });
    const selector = new FakeEl("colab-runtime-attributes-selector");
    const selSr = selector.attachFakeShadow();

    const ffCpu = new FakeEl("mwc-formfield", { label: "CPU" });
    const cpuRadio = new FakeEl("mwc-radio", { name: "accelerator", value: "", checked: true });
    const cpuSr = cpuRadio.attachFakeShadow();
    const cpuInner = new FakeEl("input", { type: "radio", name: "accelerator", value: "", checked: true });
    cpuSr.append(cpuInner);
    ffCpu.append(cpuRadio);

    const ffA100 = new FakeEl("mwc-formfield", { label: "A100 GPU" });
    const a100Radio = new FakeEl("mwc-radio", { name: "accelerator", value: "GPU,A100", checked: false });
    // Simulate a locked/non-selectable MWC radio whose checked property refuses to stay true
    Object.defineProperty(a100Radio, "checked", {
      get() {
        return false;
      },
      set() {
        /* ignored by locked/unavailable radio */
      },
      configurable: true,
    });
    const a100Sr = a100Radio.attachFakeShadow();
    const a100Inner = new FakeEl("input", { type: "radio", name: "accelerator", value: "GPU,A100", checked: false });
    a100Sr.append(a100Inner);
    ffA100.append(a100Radio);

    selSr.append(ffCpu, ffA100);
    const saveBtn = new FakeEl("md-filled-button", { value: "ok" }, "Save");
    const cancelBtn = new FakeEl("md-text-button", { value: "cancel" }, "Cancel");
    dlg.append(selector, cancelBtn, saveBtn);
    doc.body.append(dlg);

    const res = await content.selectGpuAndHighMemInDialog(dlg, "A100", true, { ...fastOpts, doc });
    assert.strictEqual(res.ok, false);
    assert.strictEqual(res.reason, "radio_not_selectable");
    assert.strictEqual(saveBtn.clickedCount, 0, "MUST NEVER click Save when A100 radio failed verification!");
    assert.strictEqual(cancelBtn.clickedCount, 1, "Must click Cancel to dismiss dialog safely");
    assert.ok(String(res.detail || "").includes("CPU(checked=true)"), "Must include hardware options in detail");
    console.log("PASS [11/12]: Unselectable A100 radio refuses to Save CPU, clicks Cancel, returns radio_not_selectable");
  }

  // Test 12 (V4.2 Bug 1 downgrade guard): Capacity dialog without Cancel button NEVER clicks OK/primary button!
  {
    const doc = new FakeDoc();
    const dlg = new FakeEl("md-dialog", { open: true });
    dlg.close = (val) => {
      dlg.open = false;
      dlg._closedWith = val;
    };
    const sr = dlg.attachFakeShadow();
    sr.append(
      new FakeEl("div", {}, "Cannot connect to GPU backend. Would you like to connect without a GPU?")
    );
    const okBtn = new FakeEl("md-filled-button", {}, "OK");
    sr.append(okBtn);
    doc.body.append(dlg);

    const cap = content.detectCapacityDialog(doc);
    assert.strictEqual(cap.capacityMissed, true);
    assert.strictEqual(okBtn.clickedCount, 0, "MUST NEVER click OK on capacity/downgrade dialog!");
    assert.strictEqual(dlg.open, false, "Must safely close dialog via Escape/dialog.close('cancel')");
    console.log("PASS [12/12]: Capacity/downgrade dialog NEVER clicks OK/primary button; closes via cancel/Escape");
  }

  // Test 13 (V4.5 stale tab + same-origin /tun/m/assignments authoritative verification):
  // A stale reclaimed tab with residual <colab-usage-bar> (RAM/Disk) + visible "Reconnect" button
  // and empty /tun/m/assignments MUST NEVER report `connected`, MUST click "Reconnect", and ONLY
  // reports `connected` once UI is genuinely connected AND /tun/m/assignments returns a real GPU!
  {
    const doc = new FakeDoc();
    const connectHost = new FakeEl("colab-connect-button");
    const connectSr = connectHost.attachFakeShadow();
    const staleUsageBar = new FakeEl("colab-usage-bar", {}, "RAM 1.4 GB Disk 28 GB");
    const toolbarBtn = new FakeEl("colab-toolbar-button", { id: "connect" });
    const toolbarSr = toolbarBtn.attachFakeShadow();
    const reconnectMdBtn = new FakeEl("md-text-button", { id: "button" }, "Reconnect");
    toolbarSr.append(reconnectMdBtn);
    connectSr.append(staleUsageBar, toolbarBtn);
    doc.body.append(connectHost);

    let backendAssignments = [];
    const fetchCalls = [];
    const fakeFetch = async (url, init) => {
      fetchCalls.push({ url, init });
      return {
        ok: true,
        status: 200,
        text: async () => `)]}'\n${JSON.stringify({ assignments: backendAssignments })}`,
      };
    };

    // 13a: Stale usage-bar + Reconnect button -> isAlreadyConnected MUST be false!
    assert.strictEqual(content.hasDisconnectedOrTransitioningUi(doc), true, "Visible Reconnect must mark UI disconnected");
    assert.strictEqual(content.isAlreadyConnected(doc), false, "Stale tab with Reconnect MUST NOT look connected");

    // 13b: Chinese/Japanese Reconnect labels also strictly treated as disconnected!
    reconnectMdBtn._text = "重新连接";
    assert.strictEqual(content.isAlreadyConnected(doc), false, "重新连接 MUST NOT look connected");
    reconnectMdBtn._text = "再接続";
    assert.strictEqual(content.isAlreadyConnected(doc), false, "再接続 MUST NOT look connected");
    reconnectMdBtn._text = "Reconnect";

    // 13c: Even if Reconnect button is gone leaving ONLY stale usage-bar, empty /tun/m/assignments MUST reject!
    toolbarBtn.style.display = "none";
    assert.strictEqual(content.isAlreadyConnected(doc), true, "UI-only check sees residual usage-bar");
    const emptyCheck = await content.verifyConnectedWithBackend(doc, { fetchFn: fakeFetch });
    assert.strictEqual(emptyCheck.connected, false, "Empty /tun/m/assignments MUST NEVER report connected!");
    assert.strictEqual(emptyCheck.reason, "no_backend_assignments");
    assert.ok(fetchCalls.some((c) => String(c.url).includes("/tun/m/assignments?authuser=0")));
    toolbarBtn.style.display = "block";

    // 13d: clickConnectAndMonitor on stale tab with empty backend MUST click Reconnect and NEVER false-report connected!
    const resEmpty = await content.clickConnectAndMonitor(
      doc,
      { hostname: "colab.research.google.com", href: "https://colab.research.google.com/drive/stale123" },
      { ...fastOpts, connectTimeoutMs: 40, pollMs: 10, fetchFn: fakeFetch }
    );
    assert.strictEqual(resEmpty.ok, false, "MUST NEVER falsely report connected when /tun/m/assignments is empty!");
    assert.strictEqual(resEmpty.reason, "connect_timeout");
    assert.strictEqual(reconnectMdBtn.clickedCount, 1, "MUST click Reconnect button on stale reclaimed tab!");

    // 13e: When clicking Reconnect actually allocates a real GPU VM (UI switches to RAM/Disk + backend returns A100),
    // clickConnectAndMonitor succeeds and returns the verified backend assignment!
    reconnectMdBtn._onClick = () => {
      toolbarBtn.style.display = "none"; // Reconnect button replaced by connected usage bar
      backendAssignments = [{ endpoint: "m-s-real-a100-v45", accelerator: "A100", variant: 1 }];
    };
    const resReal = await content.clickConnectAndMonitor(
      doc,
      { hostname: "colab.research.google.com", href: "https://colab.research.google.com/drive/stale123" },
      { ...fastOpts, connectTimeoutMs: 100, pollMs: 10, fetchFn: fakeFetch }
    );
    assert.strictEqual(resReal.ok, true, "Must report connected once Reconnect triggers real backend A100 assignment");
    assert.strictEqual(resReal.reason, "connected");
    assert.strictEqual(reconnectMdBtn.clickedCount, 2, "Must click Reconnect to trigger real allocation");
    assert.strictEqual(resReal.assignments.length, 1);
    assert.strictEqual(resReal.assignments[0].endpoint, "m-s-real-a100-v45");
    console.log("PASS [13/14]: V4.5 stale-tab Reconnect click + /tun/m/assignments authoritative verification");
  }

  // Test 14 (V4.6): Deleted / missing pinned notebook (404 / "Notebook not found") immediately returns
  // `notebook_not_found` so background.js can auto-clear pinned_notebook_url and fall back to #create=true!
  {
    const doc404 = new FakeDoc();
    doc404.title = "Google Colaboratory";
    const dlg404 = new FakeEl("md-dialog", { open: true });
    dlg404.append(new FakeEl("div", {}, "Notebook not found. The file you requested does not exist or was deleted."));
    doc404.body.append(dlg404);

    const nfCheck = content.detectNotebookNotFound(doc404, {
      hostname: "colab.research.google.com",
      href: "https://colab.research.google.com/drive/1DeletedPinnedNotebook404?hl=en",
    });
    assert.strictEqual(nfCheck.notFound, true, "Must detect Notebook not found dialog");

    const wfRes = await content.selectAndConnectWorkflow(
      { gpu: "A100", highMem: true },
      {
        ...fastOpts,
        doc: doc404,
        loc: { hostname: "colab.research.google.com", href: "https://colab.research.google.com/drive/1DeletedPinnedNotebook404?hl=en" },
      }
    );
    assert.strictEqual(wfRes.ok, false);
    assert.strictEqual(wfRes.reason, "notebook_not_found");

    // Normal notebook with toolbar MUST NOT false-positive even if cell output text mentions "file not found"
    const docNormal = new FakeDoc();
    docNormal.title = "train.ipynb - Colab";
    docNormal.body.append(
      new FakeEl("div", { id: "runtime-menu-button" }, "Runtime"),
      new FakeEl("div", {}, "FileNotFoundError: file not found in cell output")
    );
    const nfNormal = content.detectNotebookNotFound(docNormal, {
      hostname: "colab.research.google.com",
      href: "https://colab.research.google.com/drive/1ValidNotebookID1234567?hl=en",
    });
    assert.strictEqual(nfNormal.notFound, false, "Normal loaded Colab toolbar must NEVER false-positive on 404 check");
    console.log("PASS [14/17]: V4.6 detects deleted pinned notebook (404 / Notebook not found) with 0 false positives");
  }

  // Test 15 (V4.7): Full in-page auto Drive mount: Files sidebar -> .mount-drive-button -> Connect to Google Drive -> File -> Save!
  {
    const doc = new FakeDoc();
    const leftPane = new FakeEl("colab-left-pane", { class: "" });
    const filesBtn = new FakeEl("md-icon-button", { command: "show-files", "data-aria-label": "Files", title: "Files" });
    const filesShadow = filesBtn.attachFakeShadow();
    const filesInnerBtn = new FakeEl("button", { id: "button", "aria-label": "Files" });
    filesShadow.append(filesInnerBtn);

    const filesPanel = new FakeEl("div", { class: "files-panel", style: { display: "none" } });
    const mountBtn = new FakeEl("md-icon-button", {
      class: "mount-drive-button",
      title: "Mount Drive",
      "aria-label": "Mount Drive",
    });
    const mountShadow = mountBtn.attachFakeShadow();
    const mountInnerBtn = new FakeEl("button", { id: "button", "aria-label": "Mount Drive" });
    mountShadow.append(mountInnerBtn);
    filesPanel.append(mountBtn);
    leftPane.append(filesBtn, filesPanel);

    const fileMenuBtn = new FakeEl("div", { id: "file-menu-button", class: "goog-menu-button", role: "button" }, "File");
    const fileMenu = new FakeEl("div", { id: "file-menu", class: "goog-menu", role: "menu", style: { display: "none" } });
    const saveItem = new FakeEl("div", { class: "goog-menuitem", role: "menuitem", command: "save" }, "Save");
    fileMenu.append(saveItem);

    let filesClicks = 0;
    let mountClicks = 0;
    let connectDlgClicks = 0;
    let noThanksClicks = 0;
    let saveClicks = 0;

    filesInnerBtn.addEventListener("click", () => {
      filesClicks += 1;
      leftPane.className = "colab-left-pane-open";
      filesBtn.selected = true;
      filesPanel.style.display = "block";
    });

    const permitDlg = new FakeEl("md-dialog", { class: "yes-no-dialog", open: false });
    permitDlg.append(
      new FakeEl("div", {}, "Permit this notebook to access your Google Drive files? Connecting to Google Drive will permit code executed in this notebook to modify files.")
    );
    const noThanksBtn = new FakeEl("md-text-button", { value: "cancel" }, "No thanks");
    noThanksBtn._onClick = () => {
      noThanksClicks += 1;
    };
    const connectDriveBtn = new FakeEl("md-filled-button", { value: "ok" }, "Connect to Google Drive");
    connectDriveBtn._onClick = () => {
      connectDlgClicks += 1;
      permitDlg.open = false;
      // Simulate Google Colab finishing mount: mount button flips to selected/Unmount Drive + drive folder appears!
      mountBtn.selected = true;
      mountBtn._attrs.title = "Unmount Drive";
      filesPanel.append(new FakeEl("colab-file-view", { class: "file-title-row" }, "drive"));
    };
    permitDlg.append(noThanksBtn, connectDriveBtn);

    mountInnerBtn.addEventListener("click", () => {
      mountClicks += 1;
      // Simulate real Material Web 3 `<md-icon-button toggle>` behavior: optimistically flips
      // `selected = true` IMMEDIATELY on click while `title` is still "Mount Drive"!
      // V4.7.1 MUST NOT falsely treat optimistic `selected=true` as mounted before dialog & title flip!
      mountBtn.selected = true;
      permitDlg.open = true;
    });

    fileMenuBtn.addEventListener("mouseup", () => {
      fileMenu.style.display = "block";
    });
    saveItem.addEventListener("mouseup", () => {
      saveClicks += 1;
      fileMenu.style.display = "none";
    });

    doc.body.append(leftPane, fileMenuBtn, fileMenu, permitDlg);

    const res = await content.ensureDriveMountedInPage(
      {},
      {
        ...fastOpts,
        doc,
        loc: { hostname: "colab.research.google.com", href: "https://colab.research.google.com/drive/1307ReIbTsOV7P4rV5ivKv_oBW00AT1l5?hl=en" },
        driveMountTimeoutMs: 200,
        drivePollMs: 10,
      }
    );

    assert.strictEqual(res.ok, true);
    assert.strictEqual(res.mounted, true);
    assert.strictEqual(res.already, false);
    assert.strictEqual(res.clickedMountBtn, true);
    assert.strictEqual(res.clickedConnectDialog, true);
    assert.strictEqual(res.saved, true);
    assert.strictEqual(res.saveMethod, "file_menu_save");
    assert.strictEqual(filesClicks, 1, "Must click Files sidebar once");
    assert.strictEqual(mountClicks, 1, "Must click Mount Drive once");
    assert.strictEqual(connectDlgClicks, 1, "Must click Connect to Google Drive dialog button");
    assert.strictEqual(noThanksClicks, 0, "MUST NEVER click No thanks / Cancel!");
    assert.strictEqual(saveClicks, 1, "Must trigger File -> Save after mount succeeds!");
    console.log("PASS [15/17]: V4.7 full in-page Drive mount (Files -> Mount Drive -> Connect -> File -> Save)");
  }

  // Test 16 (V4.7): When Drive is ALREADY mounted (selected=true / Unmount Drive), MUST NEVER click unmount, still triggers Save!
  {
    const doc = new FakeDoc();
    const mountBtn = new FakeEl("md-icon-button", {
      class: "mount-drive-button",
      title: "Unmount Drive",
      "aria-label": "Unmount Drive",
      selected: true,
    });
    let mountClicked = 0;
    mountBtn.addEventListener("click", () => {
      mountClicked += 1;
    });
    const fileMenuBtn = new FakeEl("div", { id: "file-menu-button", class: "goog-menu-button", role: "button" }, "File");
    const fileMenu = new FakeEl("div", { id: "file-menu", class: "goog-menu", role: "menu", style: { display: "none" } });
    const saveItem = new FakeEl("div", { class: "goog-menuitem", role: "menuitem", command: "save" }, "Save");
    let saveClicks = 0;
    fileMenuBtn.addEventListener("mouseup", () => {
      fileMenu.style.display = "block";
    });
    saveItem.addEventListener("mouseup", () => {
      saveClicks += 1;
      fileMenu.style.display = "none";
    });
    fileMenu.append(saveItem);
    doc.body.append(mountBtn, fileMenuBtn, fileMenu);

    const res = await content.ensureDriveMountedInPage(
      {},
      {
        ...fastOpts,
        doc,
        loc: { hostname: "colab.research.google.com", href: "https://colab.research.google.com/drive/1307ReIbTsOV7P4rV5ivKv_oBW00AT1l5?hl=en" },
      }
    );

    assert.strictEqual(res.ok, true);
    assert.strictEqual(res.mounted, true);
    assert.strictEqual(res.already, true);
    assert.strictEqual(res.saved, true);
    assert.strictEqual(mountClicked, 0, "CRITICAL: MUST NEVER click .mount-drive-button when already mounted (would unmount!)");
    assert.strictEqual(saveClicks, 1, "Must still save notebook to persist auto-mount metadata");
    console.log("PASS [16/17]: V4.7 already-mounted guard NEVER clicks Unmount Drive and still saves notebook");
  }

  // Test 17 (V4.7): Timeout without mounting (external accounts.google.com popup) cleanly returns `needs_drive_oauth_click`!
  {
    const doc = new FakeDoc();
    const mountBtn = new FakeEl("md-icon-button", {
      class: "mount-drive-button",
      title: "Mount Drive",
      "aria-label": "Mount Drive",
    });
    let mountClicked = 0;
    mountBtn.addEventListener("click", () => {
      mountClicked += 1;
    });
    doc.body.append(mountBtn);

    const res = await content.ensureDriveMountedInPage(
      {},
      {
        ...fastOpts,
        doc,
        loc: { hostname: "colab.research.google.com", href: "https://colab.research.google.com/drive/1307ReIbTsOV7P4rV5ivKv_oBW00AT1l5?hl=en" },
        driveMountTimeoutMs: 40,
        drivePollMs: 10,
      }
    );

    assert.strictEqual(res.ok, false);
    assert.strictEqual(res.mounted, false);
    assert.strictEqual(res.clickedMountBtn, true);
    assert.strictEqual(mountClicked, 1);
    assert.strictEqual(res.reason, "needs_drive_oauth_click");
    console.log("PASS [17/17]: V4.7 timeout reports needs_drive_oauth_click without ever touching accounts.google.com");
  }

  console.log("ALL 17 HOST CHROME V4.7 SHADOW-DOM, MWC RADIO, CLOSURE, BACKEND, 404 SELF-HEAL & IN-PAGE DRIVE MOUNT TESTS PASSED!");
}

runTests().catch((err) => {
  console.error("TEST FAILED:", err);
  process.exit(1);
});
