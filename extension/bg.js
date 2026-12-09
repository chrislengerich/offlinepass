// Toolbar click → open or focus THE surface (lib/route.js — the T8
// matrix decides the destination ONLY when none is open). THE MEASURED
// BUG (the recreate): the old single-instance scan matched the open
// surface by tab.url, but without the tabs permission the populated
// tabs' url is UNDEFINED — the scan never matched and every click
// recreated the window. The fix = the tracked window id in
// storage.session (the worker's cold-starts survive it; the browser's
// death clears it; no new permissions), the focus with the minimized
// restore, and the populate scan demoted to the fallback. The click's
// rule: ANY open extension surface comes to the top — the navigation
// happens inside it (the popup's mode bar, the scan window's cards).
// The activeTab grant is issued BY this click for the active tab — the
// extension never touches a site without it.
import { routePage, focusSurface, SURFACE_KEY } from "./lib/route.js";

// THE SINGLE-INSTANCE + THE IN-FLIGHT LOCK: the toolbar click opens one
// extension surface — no accumulation, no double-spawn.
//
// - THE IN-FLIGHT LOCK: the MV3's cold-start can dispatch a click twice
//   into the same worker (the measured: one click, two windows, the
//   second degraded to a new-tab) — the boolean is held from the
//   dispatch to the create's settle, dropping the second dispatch
//   BEFORE it creates. No time window to tune: the prior timestamp
//   debounce's 500ms lost to the Chromebook's slower cold-start gap.
// - THE SINGLE-INSTANCE: an existing extension surface is focused, not
//   duplicated — this also covers a dispatch that arrives after the
//   first window already exists (the lock released, the surface live).
// - THE ABSOLUTE URL: chrome.runtime.getURL keeps every create call
//   extension-resolved so no default page can appear.
let opening = false;
const EXT_PAGES = new Set(["popup.html", "onboard.html", "app.html", "scan.html"]);

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === "release-card") {
    // THE SETTING'S GATE: the autoReleaseCard (the default on = the
    // undefined) — the off = the no release (the card stays held).
    // THE RESPONSE HELD (return true): the fire-and-forget shape left
    // the sender's channel unanswered, which Chrome surfaces as the
    // unchecked "Could not establish connection" lastError (measured).
    chrome.storage.local.get("autoReleaseCard").then((store) => {
      if (store.autoReleaseCard === false) {
        sendResponse({ ok: true, skipped: true });
        return null;
      }
      return import("./card/transport-connector.js")
        .then((m) => m.setConnectorEnabled(false))
        .then(() => sendResponse({ ok: true }));
    }).catch(() => {
      try { sendResponse({ ok: false }); } catch (e) { /* the channel's gone */ }
    });
    return true; // the async sendResponse
  }
  return false; // the unknown types: no response — the senders catch
});

chrome.action.onClicked.addListener(async (tab) => {
  if (opening) return; // the double-dispatch's drop — before any create
  opening = true;
  try {
    // THE TRACKED SURFACE FIRST: the id survives the worker's
    // cold-starts (storage.session); the focus restores a minimized
    // window (the state first, then the focus).
    const { [SURFACE_KEY]: surface } = await chrome.storage.session.get(SURFACE_KEY);
    if (surface && surface.id != null) {
      if (await focusSurface(chrome.windows, surface.id) === "focused") return;
      await chrome.storage.session.remove(SURFACE_KEY); // the stale id
    }

    // THE FALLBACK SCAN: the urls are visible only for the granted tab
    // (no tabs permission) — a weak net for the untracked edge cases.
    const existing = await chrome.windows.getAll({ populate: true });
    const found = existing.find((w) => (w.tabs || []).some((t) =>
      t.url && EXT_PAGES.has(new URL(t.url).pathname.slice(1))));
    if (found) {
      await focusSurface(chrome.windows, found.id);
      await chrome.storage.session.set({ [SURFACE_KEY]: { id: found.id, page: null } });
      return;
    }

    const store = await chrome.storage.local.get(["devices", "mode"]);
    const paired = Array.isArray(store.devices) && store.devices.length > 0;
    const q = tab && tab.id != null ? "?tab=" + tab.id : "";
    const page = routePage(store.mode, paired);
    // THE CREATE IS AWAITED: the lock must hold until the window exists
    // (a fire-and-forget create would release the lock while the window
    // is still unreal — the second dispatch's scan would see nothing).
    const created = await chrome.windows.create({
      url: chrome.runtime.getURL(page) + q,
      type: "popup",
      width: 560,
      height: page === "popup.html" ? 720 : (paired ? 720 : 800),
      focused: true,
    });
    // THE TRACKING: the created window's id — the next click focuses.
    if (created && created.id != null) {
      await chrome.storage.session.set({ [SURFACE_KEY]: { id: created.id, page } });
    }
  } finally {
    opening = false;
  }
});
