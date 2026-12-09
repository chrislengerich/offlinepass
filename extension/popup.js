"use strict";

const msg = document.getElementById("msg");
const devBox = document.getElementById("dev");
const devList = document.getElementById("devlist");

// -- THE MODE (the paste / full toggle; the DEFAULT = paste) --------------
// Paste = the scan-first flow (the vault section hidden). Full = the
// vault surface (the entries matched to the tab's site, the touch
// decrypts on pick — the two-push session). The choice persists in
// chrome.storage.local and the toolbar's routing follows it (bg.js).
let mode = "paste";
// The fill target captured at the window-open (the bg's ?tab=) — the
// window-opened popup's currentWindow is ITSELF, so the original tab
// travels only through this param.
const urlTab = new URLSearchParams(location.search).get("tab");
const fixedTabId = urlTab != null ? parseInt(urlTab, 10) : null;

// THE MODES SEPARATED: each mode's surface carries ONLY its own
// furniture — the full mode's vault view shows nothing of the paste
// flow (the device list, the scan, the pairing), the paste mode's
// scan-first view shows nothing of the vault. The shared rows (the
// self-test, the card release, the docs link) stay in both.
function applyMode() {
  document.getElementById("mode_paste").classList.toggle("on", mode === "paste");
  document.getElementById("mode_full").classList.toggle("on", mode === "full");
  // THE FULL MODE'S SUB-NAV: the Vault | Setup tabs ride the full mode
  // only (the paste mode's surface has no administration).
  document.getElementById("fulltabs").classList.toggle("hidden", mode !== "full");
  const vault = document.getElementById("vault");
  const scan = document.getElementById("btn_scan");
  const pairbtns = document.getElementById("pairbtns");
  const pasteOnly = document.querySelectorAll(".pasteonly");
  if (mode === "full") {
    document.body.classList.add("fullmode");
    vault.classList.remove("hidden");
    scan.classList.add("hidden");
    pairbtns.classList.add("hidden");
    pasteOnly.forEach((el) => el.classList.add("hidden"));
  } else {
    document.body.classList.remove("fullmode");
    pasteOnly.forEach((el) => el.classList.remove("hidden"));
    vault.classList.add("hidden");
    scan.classList.remove("hidden");
    scan.classList.remove("secondary");
    // THE PAIRING ALWAYS OFFERED: the paste keys block IS the paste
    // mode's pairing surface — the paired status + the rows with the
    // Forget above, the two actions below (the new key, the restore) —
    // the Android's Setup → Paste devices shape, in the paste mode's
    // home. The unpaired first run uses the same two; nothing hides
    // once a key pairs.
  }
  // THE SEAM'S SIGNAL: the full-mode module closes its views on the
  // switch (the editor's plaintext dies with them) and parks/unparks
  // the shared card rows (the Setup tab hosts them in the full mode) —
  // one-directional, the event carries the mode.
  window.dispatchEvent(new CustomEvent("lp-mode-change", { detail: { mode } }));
}

// THE MODE'S SINGLE WRITE PATH: the bar's tabs and the full mode's
// "Open the paste mode" action (the lp-set-mode event) both land here —
// the persist + the apply, one place.
function setMode(next) {
  mode = next;
  chrome.storage.local.set({ mode }).then(applyMode);
  // THE WINDOW'S FIT (the measured: the scan's menu opens the popup at
  // 320×460 — the full mode's 536px vault clipped inside it): the
  // window adapts per mode — the paste's compact pairing surface vs
  // the full's vault width. The popup-type windows only (the
  // normal-type onboard page carries its own size).
  chrome.windows.getCurrent((w) => {
    if (!w || w.type !== "popup") return;
    const size = next === "full" ? { width: 560, height: 720 }
      : { width: 320, height: 600 };
    chrome.windows.update(w.id, size).catch(() => {});
  });
}
document.getElementById("mode_paste").addEventListener("click", () => setMode("paste"));
document.getElementById("mode_full").addEventListener("click", () => setMode("full"));
// THE SEAM'S RETURN PATH: the full mode's Setup (the paste keys) asks
// for the paste surface — the event carries the mode, popup.js applies
// (the one-directional seam: the full module never touches the mode
// directly).
window.addEventListener("lp-set-mode",
  (e) => setMode(e.detail?.mode === "full" ? "full" : "paste"));

chrome.storage.local.get("mode", (v) => {
  mode = v.mode === "full" ? "full" : "paste"; // the default = paste
  applyMode();
});

function openWindow(page) {
  // Capture the paste target BEFORE opening the scan window — unless the
  // popup itself was opened from the scan window's menu link, which passes
  // the original target through (?tab=).
  const urlTab = new URLSearchParams(location.search).get("tab");
  const resolveTab = urlTab != null
    ? Promise.resolve({ id: parseInt(urlTab, 10) })
    : new Promise((res) => chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => res(tabs && tabs[0] ? tabs[0] : {})));
  resolveTab.then(async (t) => {
    const tabId = t && t.id != null ? t.id : null;
    const url = page + (tabId != null ? "?tab=" + tabId : "");
    // THE LEDGER: the created surface window joins it BEFORE this
    // popup closes — the untracked scan window was the recreate bug's
    // hole (the slot pointed at the dead popup while the scan sat
    // open, so every toolbar click spawned a fresh window).
    try {
      const { trackSurface } = await import("./lib/route.js");
      const created = await chrome.windows.create({ url, type: "popup",
        width: 560, height: 720, focused: true });
      await trackSurface(chrome, created, page);
    } catch (e) {
      chrome.windows.create({ url, type: "popup", width: 560, height: 720, focused: true });
    }
    window.close();
  });
}

document.getElementById("btn_scan").addEventListener("click", () => openWindow("scan.html"));

// -- THE VAULT AUTOFILL: the stubs in, the keypress-decrypt on select -----
const vaultBox = document.getElementById("vault");
const vaultList = document.getElementById("vaultlist");

/** The active tab's fill: the fill.js injected + the message — the
 *  same contract the scan window's fill uses. */
async function fillTab(password, username, tabIdOverride = null) {
  let tabId = tabIdOverride;
  if (tabId == null) {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    tabId = tabs && tabs[0] && tabs[0].id;
  }
  if (tabId == null) throw new Error("no active tab");
  await chrome.scripting.executeScript({ target: { tabId }, files: ["fill.js"] });
  const res = await chrome.tabs.sendMessage(tabId,
    { type: "offlinepass-fill", password, username });
  if (!res || !res.ok) throw new Error(res && res.error || "the fill failed");
  return res;
}
// THE MODULE SEAM: the full-mode session (popupfull.js) reuses the fill
// handoff — the inject + the offlinepass-fill message.
window.__lpFillTab = fillTab;

async function renderVaultStubs() {
  const { stubs } = await chrome.storage.local.get("stubs");
  if (!stubs || !stubs.length) { vaultBox.classList.add("hidden"); return; }
  vaultBox.classList.remove("hidden");
  vaultList.textContent = "";
  for (const it of stubs) {
    const row = document.createElement("button");
    row.className = "secondary";
    row.textContent = `${it.name}${it.username ? " — " + it.username : ""}`;
    row.onclick = async () => {
      msg.textContent = "Touch the security key…";
      try {
        // THE KEYPRESS = THE DECRYPT: the card re-decrypts the synced
        // vault (the LightningFS's 10.gpg persists) and the entry's
        // secret fills the active tab. The touch = per selection —
        // the stubs' metadata never carries the secrets.
        const { OpenPgpCard } = await import("./card/openpgp.js");
        const { decryptWithCard } = await import("./card/decrypt.js");
        const card = await OpenPgpCard.open();
        await card.select();
        const bytes = await new window.LightningFS("offlinepass-fs")
          .promises.readFile("/offlinepass/state/10.gpg");
        const result = await decryptWithCard(bytes, card, (l) => { msg.textContent = l; });
        const env = JSON.parse(new TextDecoder().decode(result.data));
        const items = env.vaults.local.items || [];
        const hit = items.find((x) => x.data.metadata.itemUuid === it.uuid);
        if (!hit) throw new Error("the entry not found in the vault");
        const res = await fillTab(hit.data.content.password || "",
          hit.data.content.itemUsername || "");
        msg.textContent = `filled (${res.count} password field(s))`;
        window.close();
      } catch (e) {
        msg.textContent = "the fill failed: " + e.message;
      }
    };
    vaultList.appendChild(row);
  }
}
document.getElementById("btn_restore").addEventListener("click", () => openWindow("scan.html?expect=pairing"));
document.getElementById("btn_pair").addEventListener("click", () => openWindow("pair.html"));
document.getElementById("btn_test").addEventListener("click", () => openWindow("selftest.html"));
document.getElementById("lnk_docs").addEventListener("click", (e) => { e.preventDefault(); window.close(); });

async function renderDevices() {
  const list = await LpStore.devices();
  devList.textContent = "";
  // THE CLASSLIST ONLY: the className assignment WIPED the whole class
  // string — the pasteonly/hidden classes the mode switch had applied
  // died with it (the measured: the device row reappeared in the full
  // mode the moment this render ran). The state classes survive.
  devBox.classList.toggle("none", !list.length);
  if (!list.length) {
    devBox.textContent = "No security key paired yet.";
    return;
  }
  devBox.textContent = list.length + " key" + (list.length === 1 ? "" : "s") + " paired:";
  list.forEach((d) => {
    const row = document.createElement("div");
    row.className = "devrow";
    const label = document.createElement("span");
    label.textContent = d.name + " (" + d.keyId + ")";
    const forget = document.createElement("button");
    forget.textContent = "Forget";
    forget.title = "Remove this record from this browser (R5). The phone keeps its copy until you remove it there.";
    forget.addEventListener("click", async () => {
      const rest = (await LpStore.devices()).filter((x) => x.keyId !== d.keyId);
      await LpStore.save(rest);
      renderDevices();
    });
    row.append(label, forget);
    devList.append(row);
  });
}

renderDevices().catch((e) => { msg.textContent = String(e); });