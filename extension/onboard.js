/**
 * onboard.js — THE FULL-MODE ONBOARDING (the guided wizard, the
 * Android GetStarted's shape): 1. the repo (the clone — no card),
 * 2. the security key (the one WebUSB authorization), 3. the sync +
 * seal (the vault decrypt → the per-item re-seal → the done).
 *
 * The PAT = the fine-grained one (the contents R/W on the vault repo
 * only) — it seals to the card's DEC pubkey at the end of step 3 (a
 * push to unwrap at sync; the plaintext in memory during the push
 * only). The tab target (?tab=) survives the whole flow and returns
 * to the popup's sheet at the end.
 */
import { bareClone, syncVault, recipientKeys, normalizeRemote } from "./git.js";
import { sealStore, sealPat, saveStore } from "./lib/sealstore.js";

const msg = document.getElementById("msg");
const urlTab = new URLSearchParams(location.search).get("tab");
const tabId = urlTab != null ? parseInt(urlTab, 10) : null;

let card = null;
let done = false;

function log(line, ok = false) {
  msg.innerHTML = ok ? `<span class="ok">${line}</span>` : line;
}

function showStep(n) {
  for (const id of ["step1", "step2", "step3"]) {
    const el = document.getElementById(id);
    el.classList.toggle("active", id === "step" + n);
  }
}

// -- step 1: the repo ------------------------------------------------------

document.getElementById("btn_clone").addEventListener("click", async (e) => {
  e.target.disabled = true;
  try {
    const url = document.getElementById("url").value.trim();
    const pat = document.getElementById("pat").value.trim();
    if (!url || !pat) throw new Error("the remote and the PAT both needed");
    log("Cloning the repo…");
    // THE REMOTE NORMALIZED (the https/ssh/bare forms → the https URL
    // the PAT authenticates) — the un-normalized forms are why GitHub
    // answered with its sign-in flow.
    const remote = normalizeRemote(url);
    await bareClone({ httpUrl: remote, token: pat, onLog: log });
    // The app page's compatibility: the same storage keys its settings read.
    await chrome.storage.local.set({ url: remote ?? url, token: pat });
    document.getElementById("step1").classList.remove("active");
    document.getElementById("step1").classList.add("done");
    showStep(2);
    log("The repo is in place. Now the key.", true);
  } catch (err) {
    const m = String(err && err.message || err);
    log(/401|Repository not found|Unauthorized/i.test(m)
      ? "GitHub rejected the token (401 'Repository not found.') — the " +
        "fine-grained PAT needs Repository access = THIS repo selected, " +
        "and Permissions → Contents = Read and write."
      : "The clone failed: " + m);
  }
  e.target.disabled = false;
});

// -- step 2: the key -------------------------------------------------------

document.getElementById("btn_key").addEventListener("click", async (e) => {
  e.target.disabled = true;
  try {
    log("Chrome will ask for the USB device…");
    const { OpenPgpCard } = await import("./card/openpgp.js");
    card = await OpenPgpCard.open();
    await card.select();
    const ver = await card.version();
    document.getElementById("step2").classList.remove("active");
    document.getElementById("step2").classList.add("done");
    showStep(3);
    log(`The key is authorized (applet ${ver}).`, true);
  } catch (err) {
    log("The key step failed: " + (err && err.message || err.name || err));
  }
  e.target.disabled = false;
});

// -- step 3: the sync + the seal ------------------------------------------

document.getElementById("btn_sync").addEventListener("click", async (e) => {
  e.target.disabled = true;
  try {
    const url = document.getElementById("url").value.trim();
    const pat = document.getElementById("pat").value.trim();
    log("Syncing the vault (the merge touches the key)…");
    const remote = normalizeRemote(url);
    const out = await syncVault({ httpUrl: remote, token: pat, card, onLog: log });
    log("Reading the merged vault…");
    const bytes = await new window.LightningFS("offlinepass-fs")
      .promises.readFile("/offlinepass/state/10.gpg");
    log("Decrypting for the re-seal (a touch)…");
    const { decryptWithCard } = await import("./card/decrypt.js");
    const result = await decryptWithCard(bytes, card, log);
    const env = JSON.parse(new TextDecoder().decode(result.data));
    log("Re-sealing per item…");
    const fsp = new window.LightningFS("offlinepass-fs");
    const recipients = await recipientKeys(fsp.promises ?? fsp, "/offlinepass");
    const store = await sealStore(env, recipients);
    Object.assign(store, await sealPat(pat, recipients));
    await saveStore(store);
    // The app page's compatibility: the settings it reads.
    await chrome.storage.local.set({ url: remote ?? url, token: pat });
    done = true;
    document.getElementById("step3").classList.remove("active");
    document.getElementById("step3").classList.add("done");
    log(`Done — the vault is sealed locally (rev ${out.rev}).`, true);
    // The return: the popup's sheet (the same tab target).
    setTimeout(() => {
      const q = tabId != null ? "?tab=" + tabId : "";
      chrome.windows.create({ url: "popup.html" + q, type: "popup",
        width: 560, height: 720, focused: true });
      window.close();
    }, 1200);
  } catch (err) {
    const m = String(err && err.message || err);
    log(/401|Repository not found|Unauthorized/i.test(m)
      ? "GitHub rejected the token (401) — the PAT's Repository access " +
        "and the Contents permission are the usual cause."
      : "The sync failed: " + m);
  }
  e.target.disabled = false;
});

document.getElementById("lnk_adv").addEventListener("click", (e) => {
  e.preventDefault();
  const q = tabId != null ? "?tab=" + tabId : "";
  chrome.windows.create({ url: "app.html" + q, type: "popup",
    width: 560, height: 800, focused: true });
  window.close();
});
