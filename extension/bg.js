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

// THE CARD RELEASE: the surfaces (the popup's/onboard's) message this
// worker on their exit — the worker (alive past the page's teardown)
// disables the Smart Card Connector extension, releasing the CCID
// interface to the Linux container's pcscd (the dual-use arbitration —
// the measured: the held interface hides the key from the container's
// gpg). The fire-and-forget shape: the popup's death must not depend
// on this completing.
chrome.runtime.onMessage.addListener((msg) => {
  if (msg && msg.type === "release-card") {
    // THE SETTING'S GATE: the autoReleaseCard (the default on = the
    // undefined) — the off = the no release (the card stays held).
    chrome.storage.local.get("autoReleaseCard").then((store) => {
      if (store.autoReleaseCard === false) return;
      return import("./card/transport-connector.js")
        .then((m) => m.setConnectorEnabled(false));
    }).catch(() => {});
  }
  return false; // no async sendResponse — the sender's promise rejects, caught
});

chrome.action.onClicked.addListener(async (tab) => {
  const store = await chrome.storage.local.get(["devices", "mode"]);
  const paired = Array.isArray(store.devices) && store.devices.length > 0;
  const q = tab && tab.id != null ? "?tab=" + tab.id : "";
  const page = routePage(store.mode, paired);
  chrome.windows.create({
    url: page + q,
    type: "popup",
    width: 560,
    height: page === "popup.html" ? 720 : (paired ? 720 : 800),
    focused: true,
  });
});
