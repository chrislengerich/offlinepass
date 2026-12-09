/**
 * THE ACTION-CLICK ROUTER's matrix (T8): the mode + the pairing state →
 * the page the toolbar click opens. The DEFAULT = paste (no mode stored
 * reads paste). The UNPAIRED paste click opens the POPUP — the mode
 * picker is the first surface (the measured first-run: the pairing
 * flow swallowed the mode choice); the pairing itself lives one button
 * inside, preserving the ?tab= target.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { routePage, focusSurface, focusOrOpenSurface, focusTrackedSurface,
  trackSurface, pruneSurface, SURFACE_KEY } from "../lib/route.js";

const here = path.dirname(fileURLToPath(import.meta.url));

test("paste mode: paired → the scan window", () => {
  assert.equal(routePage("paste", true), "scan.html");
});

test("paste mode: unpaired → the popup (the mode picker first, the pairing inside)", () => {
  assert.equal(routePage("paste", false), "popup.html");
});

test("no mode stored = paste (the default)", () => {
  assert.equal(routePage(undefined, true), "scan.html");
  assert.equal(routePage(undefined, false), "popup.html");
});

test("full mode: the vault surface regardless of the pairing", () => {
  assert.equal(routePage("full", true), "popup.html");
  assert.equal(routePage("full", false), "popup.html");
});

// -- THE SURFACE'S TRACKING (the recreate bug's fix) ------------------------

/** The fake windows facade: the ids alive, the states tracked, the
 *  update calls recorded. */
function fakeWindows(alive) {
  const updates = [];
  return {
    updates,
    async get(id) {
      if (!alive.has(id)) throw new Error("No window with id: " + id);
      return { id, state: alive.get(id) };
    },
    async update(id, patch) {
      if (!alive.has(id)) throw new Error("No window with id: " + id);
      updates.push([id, patch]);
      if (patch.state) alive.set(id, patch.state);
    },
  };
}

function fakeChrome(windows, slot = {}) {
  return {
    windows,
    storage: { session: {
      async get(k) { return slot[k] != null ? { [k]: slot[k] } : {}; },
      async set(o) { Object.assign(slot, o); },
      async remove(k) { delete slot[k]; },
    } },
    slot,
  };
}

test("focusSurface: the alive window focuses (the plain patch)", async () => {
  const alive = new Map([[7, "normal"]]);
  const win = fakeWindows(alive);
  assert.equal(await focusSurface(win, 7), "focused");
  assert.deepEqual(win.updates, [[7, { focused: true }]]);
});

test("focusSurface: the minimized window restores the state FIRST, then focuses", async () => {
  const alive = new Map([[9, "minimized"]]);
  const win = fakeWindows(alive);
  assert.equal(await focusSurface(win, 9), "focused");
  assert.deepEqual(win.updates, [[9, { focused: true, state: "normal" }]]);
  assert.equal(alive.get(9), "normal", "the restore landed");
});

test("focusSurface: the stale id (the window was closed) = missing", async () => {
  const win = fakeWindows(new Map());
  assert.equal(await focusSurface(win, 42), "missing");
  assert.deepEqual(win.updates, []);
});

test("the ledger's walk: the first alive surface focuses, the dead prune", async () => {
  const alive = new Map([[3, "normal"]]); // id 1 dead, id 3 alive
  const win = fakeWindows(alive);
  const ch = fakeChrome(win, { [SURFACE_KEY]: [
    { id: 1, page: "popup.html" }, { id: 3, page: "scan.html" }] });
  assert.equal(await focusTrackedSurface(ch), "focused");
  assert.deepEqual(win.updates, [[3, { focused: true }]],
    "the dead popup's id probed and dropped, the scan surfaced");
  assert.deepEqual(ch.slot[SURFACE_KEY], [{ id: 3, page: "scan.html" }],
    "the ledger self-heals (the dead entry gone)");
});

test("the ledger's walk: nothing alive = none, the ledger empties", async () => {
  const win = fakeWindows(new Map());
  const ch = fakeChrome(win, { [SURFACE_KEY]: [{ id: 1, page: "popup.html" }] });
  assert.equal(await focusTrackedSurface(ch), "none");
  assert.equal(ch.slot[SURFACE_KEY], undefined, "the all-dead ledger clears");
});

test("trackSurface: the create appends (the multi-surface ledger)", async () => {
  const win = fakeWindows(new Map([[3, "normal"]]));
  const ch = fakeChrome(win, { [SURFACE_KEY]: [{ id: 3, page: "popup.html" }] });
  await trackSurface(ch, { id: 5 }, "scan.html");
  assert.deepEqual(ch.slot[SURFACE_KEY], [
    { id: 3, page: "popup.html" }, { id: 5, page: "scan.html" }]);
});

test("pruneSurface: the closed window's id leaves the ledger (the onRemoved's heal)", async () => {
  const win = fakeWindows(new Map([[3, "normal"]]));
  const ch = fakeChrome(win, { [SURFACE_KEY]: [
    { id: 3, page: "popup.html" }, { id: 5, page: "scan.html" }] });
  assert.equal(await pruneSurface(ch, 5), true,
    "the tracked surface's close REPORTS itself — the caller's release decision");
  assert.deepEqual(ch.slot[SURFACE_KEY], [{ id: 3, page: "popup.html" }]);
  assert.equal(await pruneSurface(ch, 999), false,
    "the unknown id: no write, no release (the user's web pages close freely)");
});

test("focusOrOpenSurface: the same page's tracked surface focuses, no create", async () => {
  const win = fakeWindows(new Map([[3, "normal"]]));
  const ch = fakeChrome(win, { [SURFACE_KEY]: [{ id: 3, page: "popup.html" }] });
  let created = 0;
  const res = await focusOrOpenSurface(ch, "popup.html", () => { created++; return { id: 8 }; });
  assert.equal(res, "focused");
  assert.equal(created, 0, "no second popup");
  assert.deepEqual(win.updates, [[3, { focused: true }]]);
});

test("focusOrOpenSurface: a DIFFERENT page's surface does not steal the focus — the create runs and joins the ledger", async () => {
  const win = fakeWindows(new Map([[3, "normal"]]));
  const ch = fakeChrome(win, { [SURFACE_KEY]: [{ id: 3, page: "scan.html" }] });
  let created = 0;
  const res = await focusOrOpenSurface(ch, "popup.html", () => { created++; return { id: 8 }; });
  assert.equal(res, "created");
  assert.equal(created, 1);
  assert.deepEqual(win.updates, [], "the scan window keeps its state");
  assert.deepEqual(ch.slot[SURFACE_KEY], [
    { id: 3, page: "scan.html" }, { id: 8, page: "popup.html" }],
    "BOTH ride the ledger (the scan closes itself, but the ledger's honest)");
});

test("focusOrOpenSurface: the all-dead ledger creates and records", async () => {
  const win = fakeWindows(new Map());
  const ch = fakeChrome(win, { [SURFACE_KEY]: [{ id: 11, page: "popup.html" }] });
  const res = await focusOrOpenSurface(ch, "popup.html", () => ({ id: 12 }));
  assert.equal(res, "created");
  assert.deepEqual(ch.slot[SURFACE_KEY], [{ id: 12, page: "popup.html" }]);
});

test("bg.js tracks the surface in storage.session BEFORE relying on the scan", () => {
  const bg = readFileSync(path.join(here, "../bg.js"), "utf8");
  assert.ok(bg.includes("focusTrackedSurface"), "the ledger's walk first");
  assert.ok(bg.includes("onRemoved"), "the self-heal listener wired");
  assert.ok(bg.includes("trackSurface(chrome, created"), "the create recorded");
  assert.ok(bg.includes("focusSurface(chrome.windows, found.id)"),
    "the fallback scan's focus kept");
});

test("popup.js's openWindow records its creates (the recreate bug's hole)", () => {
  const popup = readFileSync(path.join(here, "../popup.js"), "utf8");
  assert.ok(popup.includes("trackSurface(chrome, created, page)"),
    "the scan/pair/selftest windows join the ledger BEFORE the popup closes");
  assert.ok(popup.includes('import("./lib/route.js")'),
    "the classic script's dynamic import");
});
