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
import { routePage, focusSurface, focusTrackedSurface, trackSurface,
  pruneSurface, SURFACE_KEY } from "./lib/route.js";
// THE STATIC IMPORT (the measured: the DYNAMIC import is DISALLOWED on
// ServiceWorkerGlobalScope — the release's dynamic import threw EVERY
// time, which is why the Connector's disable never landed from the
// worker: the ledger's onRemoved path AND the dying page's message
// path BOTH died on the throw, and the only working releases were the
// in-page flows' finally (the page context allows it). The management
// surface needs no lazy lib — the static import rides the worker's
// module evaluation fine. The structural test bans the bare call
// spelling — even this comment avoids it.
import { setConnectorEnabled, connectorEnabled } from "./card/transport-connector.js";

// THE WORKER'S DIAGNOSTICS: the recreate bug's second report — the
// ledger path's behavior on the real Chromebook needs VISIBILITY, and
// the popup's log buffer cannot see the worker. Every phase logs to
// the service worker's console (chrome://extensions → offlinepass →
// "service worker" → Inspect). THE VERSION STAMPS every line: a stale
// loaded copy mimics every bug (the reload check, the manifest bump's
// whole point).
const VERSION = chrome.runtime.getManifest().version;
const diag = (...a) => console.log("[offlinepass " + VERSION + "]", ...a);

chrome.runtime.onInstalled.addListener(() => {
  diag("installed/updated — the worker's start");
  diag("storage.session available:", !!chrome.storage.session);
});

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

// THE CARD'S RELEASE (the shared gate): the setting's off = no release
// (the Connector stays held); the default = the Connector app disabled
// — the CCID interface free for the container's pcscd. BOTH exit paths
// call it: the dying page's visibilitychange message AND the ledger's
// onRemoved (the deterministic one — the worker knows the surface's
// death without racing the dying page's messaging).
function releaseCard() {
  return chrome.storage.local.get("autoReleaseCard").then((store) => {
    if (store.autoReleaseCard === false) return { ok: true, skipped: true };
    return disableConnectorWithRetry().then((r) => ({ ok: true, ...r }));
  });
}

/** THE INCONSISTENCY'S FIX (the user's report: the disable lands only
 *  SOMETIMES): the disable DEFERS while the Connector's own worker
 *  holds the live SCard session the popup's sheet left open — a single
 *  setEnabled lands only when the app idles, which is a coin flip at
 *  exit time. The disable VERIFIES via connectorEnabled() and RETRIES
 *  (600ms apart, eight tries ≈ 5s — the worker stays alive for the
 *  chain), and every attempt lands in the diag so the console shows
 *  exactly what the app did. */
async function disableConnectorWithRetry() {
  for (let attempt = 1; attempt <= 8; attempt++) {
    await setConnectorEnabled(false);
    const enabled = await connectorEnabled();
    diag("the disable attempt", attempt + ":", enabled
      ? "STILL ENABLED — retrying" : "released ✓");
    if (!enabled) return { released: true, attempts: attempt };
    await new Promise((r) => setTimeout(r, 600));
  }
  diag("THE RELEASE EXHAUSTED — the Connector stayed enabled");
  return { released: false, attempts: 8 };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === "release-card") {
    // THE RESPONSE HELD (return true): the fire-and-forget shape left
    // the sender's channel unanswered, which Chrome surfaces as the
    // unchecked "Could not establish connection" lastError (measured).
    releaseCard().then((r) => sendResponse(r)).catch(() => {
      try { sendResponse({ ok: false }); } catch (e) { /* the channel's gone */ }
    });
    return true; // the async sendResponse
  }
  return false; // the unknown types: no response — the senders catch
});

chrome.action.onClicked.addListener(async (tab) => {
  if (opening) { diag("the click dropped — the lock holds"); return; }
  opening = true;
  try {
    // THE TRACKED LEDGER FIRST: the ids survive the worker's
    // cold-starts (storage.session); the walk prunes the dead ones and
    // focuses the first alive (the minimized restore included).
    const ledger = await chrome.storage.session.get(SURFACE_KEY);
    diag("the click — the ledger:", JSON.stringify(ledger[SURFACE_KEY] ?? null));
    const walk = await focusTrackedSurface(chrome);
    diag("the walk:", walk);
    if (walk === "focused") return;

    // THE FALLBACK SCAN: the urls are visible only for the granted tab
    // (no tabs permission) — a weak net for the untracked edge cases.
    const existing = await chrome.windows.getAll({ populate: true });
    const found = existing.find((w) => (w.tabs || []).some((t) =>
      t.url && EXT_PAGES.has(new URL(t.url).pathname.slice(1))));
    diag("the fallback scan:", found ? "matched window " + found.id : "no match");
    if (found) {
      await focusSurface(chrome.windows, found.id);
      await trackSurface(chrome, found, null);
      return;
    }

    const store = await chrome.storage.local.get(["devices", "mode"]);
    const paired = Array.isArray(store.devices) && store.devices.length > 0;
    const q = tab && tab.id != null ? "?tab=" + tab.id : "";
    const page = routePage(store.mode, paired);
    // THE MODE-SIZED POPUP: the full's vault (the 536px body) vs the
    // paste's compact pairing surface (the 300px body) — one window
    // shape per mode (the setMode's switch resizes the live one).
    const full = store.mode === "full";
    const size = page === "popup.html"
      ? (full ? { width: 560, height: 720 } : { width: 320, height: 600 })
      : { width: 560, height: paired ? 720 : 800 };
    // THE CREATE IS AWAITED: the lock must hold until the window exists
    // (a fire-and-forget create would release the lock while the window
    // is still unreal — the second dispatch's scan would see nothing).
    const created = await chrome.windows.create({
      url: chrome.runtime.getURL(page) + q,
      type: "popup",
      ...size,
      focused: true,
    });
    diag("created", page, "window", created && created.id);
    // THE RECORD: the created window joins the ledger — the next click
    // focuses it. THE VERIFICATION READ: a silently-failing write is
    // the recreate's perfect recipe — the next line names it.
    await trackSurface(chrome, created, page);
    const check = await chrome.storage.session.get(SURFACE_KEY);
    diag("the ledger after the record:", JSON.stringify(check[SURFACE_KEY] ?? null));
  } catch (e) {
    // THE SILENT-ABORT HOLE CLOSED: the handler had no catch — any
    // throw (the storage's seam, the api's shape) died unlogged and
    // the click's behavior stayed unexplainable.
    diag("THE CLICK'S ERROR:", e && e.message || String(e));
    throw e;
  } finally {
    opening = false;
  }
});

// THE SELF-HEAL: a closed surface leaves the ledger the moment it
// closes (the event wakes the worker — no persistent run).
chrome.windows.onRemoved.addListener((windowId) => {
  diag("onRemoved", windowId);
  pruneSurface(chrome, windowId).then((pruned) => {
    if (!pruned) return null; // an untracked window — not ours, no release
    diag("the surface closed — the card's release");
    return releaseCard();
  }).then((r) => {
    if (r) diag("the release:", JSON.stringify(r));
  }).catch((e) => {
    diag("the release failed:", e && e.message || String(e));
  });
});
