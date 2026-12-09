// Toolbar click → the MODE decides the destination (lib/route.js — the
// T8 matrix pins it). The DEFAULT = paste: a paired key goes straight
// to the scan window (the fill target = the tab that was active at
// click time); an unpaired key goes straight to pairing. FULL mode = the
// vault surface (popup.html) — the entries matched to the tab's site,
// the touch decrypts on pick. Everything else (the mode toggle, the
// menu, self-test, forget) is reachable from the popup / the scan
// window's menu link. The activeTab grant is issued BY this click for
// the active tab — the extension never touches a site without it.
import { routePage } from "./lib/route.js";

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
    const existing = await chrome.windows.getAll({ populate: true });
    const surface = existing.find((w) => (w.tabs || []).some((t) =>
      t.url && EXT_PAGES.has(new URL(t.url).pathname.slice(1))));
    if (surface) {
      await chrome.windows.update(surface.id, { focused: true });
      return;
    }

    const store = await chrome.storage.local.get(["devices", "mode"]);
    const paired = Array.isArray(store.devices) && store.devices.length > 0;
    const q = tab && tab.id != null ? "?tab=" + tab.id : "";
    const page = routePage(store.mode, paired);
    // THE CREATE IS AWAITED: the lock must hold until the window exists
    // (a fire-and-forget create would release the lock while the window
    // is still unreal — the second dispatch's scan would see nothing).
    await chrome.windows.create({
      url: chrome.runtime.getURL(page) + q,
      type: "popup",
      width: 560,
      height: page === "popup.html" ? 720 : (paired ? 720 : 800),
      focused: true,
    });
  } finally {
    opening = false;
  }
});
