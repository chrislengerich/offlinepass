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

// THE SINGLE-INSTANCE + THE DEBOUNCE: the toolbar click opens one
// extension surface — no accumulation, no double-spawn.
//
// - THE DEBOUNCE: the MV3's cold-start can dispatch a click twice into
//   the same worker (the measured: one click, two windows, the second
//   degraded to a new-tab) — the module-level timestamp drops the
//   second dispatch inside the 500ms window.
// - THE SINGLE-INSTANCE: an existing extension surface is focused, not
//   duplicated.
// - THE ABSOLUTE URL: chrome.runtime.getURL keeps every create call
//   extension-resolved so no default page can appear.
let lastClick = 0;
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
        .then(() => chrome.storage.local.remove("pinVerifiedSerial"))
        .then(() => sendResponse({ ok: true }));
    }).catch(() => {
      try { sendResponse({ ok: false }); } catch (e) { /* the channel's gone */ }
    });
    return true; // the async sendResponse
  }
  return false; // the unknown types: no response — the senders catch
});

chrome.action.onClicked.addListener(async (tab) => {
  const now = Date.now();
  if (now - lastClick < 500) return; // the double-dispatch's drop
  lastClick = now;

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
  chrome.windows.create({
    url: chrome.runtime.getURL(page) + q,
    type: "popup",
    width: 560,
    height: page === "popup.html" ? 720 : (paired ? 720 : 800),
    focused: true,
  });
});
