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

// THE PW1 PIN HOOK: the OpenPGP card's PSO:DEC needs the user
// verification (the card remembers it per plug-session) — the prompt =
// the MVP dialog; the nicer inline input = a later polish.
import { setPinPrompt, setCardDebug } from "./card/openpgp.js";
setPinPrompt(async (attempt) =>
  window.prompt("The OpenPGP user PIN" +
    (attempt > 0 ? ` (the attempt ${attempt + 1} — the card remembers the verification for this plug-session)` : "") + ":"));


const msg = document.getElementById("msg");
setCardDebug((s) => log(s));
const urlTab = new URLSearchParams(location.search).get("tab");
const tabId = urlTab != null ? parseInt(urlTab, 10) : null;

// THE REPO DEFAULT (the convenience): the stored url wins (the
// re-setup), otherwise the test repo — the user's single vault home.
const REPO_DEFAULT = "https://github.com/planetaltitude/offlinepass-test0";
chrome.storage.local.get(["url", "token"], (v) => {
  document.getElementById("url").value = v.url || REPO_DEFAULT;
  // THE PAT'S PREFILL: the stored token (the app page's earlier
  // settings) fills the masked field — the empty field was sending the
  // tokenless fetch into the browser's Basic-auth dialog (the measured
  // "the github login for username/password").
  if (v.token) document.getElementById("pat").value = v.token;
});

// THE SCAN OPTION: the phone exports the bootstrap item's QR (the
// plaintext Proton JSON — the fine-grained PAT, the user's scoped
// risk) → the scan window stores the config → the fields fill
// themselves (the event-driven — no polling).
document.getElementById("btn_scan_config").addEventListener("click", () => {
  const q = tabId != null ? "?tab=" + tabId + "&" : "?";
  chrome.windows.create({ url: "scan.html" + q + "expect=onboard-config",
    type: "normal", width: 560, height: 720, focused: true });
  log("Scanning… the wizard fills when the phone's QR lands.<br>" +
    "The expected item: Name = 'GitHub bootstrap…', URLs = the repo " +
    "remote, Password = the fine-grained PAT.");
});
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  if (changes.bootstrapUrl && changes.bootstrapUrl.newValue) {
    document.getElementById("url").value = changes.bootstrapUrl.newValue;
    document.getElementById("pat").value = changes.bootstrapPat?.newValue || "";
    document.getElementById("step1").classList.add("active");
    log("The config scanned — review and click Clone.", true);
  }
});

let card = null;
let done = false;

function log(line, ok = false) {
  // THE ACCUMULATING LOG: the transport's sequence narrates each hop —
  // the overwrite hid the intermediate lines under the final error (the
  // measured no-log-lines report). The console mirror = the capture.
  const text = (msg.textContent ? msg.textContent + "\n" : "") + line;
  msg.textContent = text;
  console.log("[onboard]", line);
}

function showStep(n) {
  for (const id of ["step1", "step2", "step3"]) {
    const el = document.getElementById(id);
    el.classList.toggle("active", id === "step" + n);
  }
}

// -- step 1: the repo ------------------------------------------------------

// THE OVERWRITE: a local clone can hold UN-PUSHED local commits (the
// save's push-failure semantics keep them locally) — the re-clone
// discards them. The first click = the warning; the second = the
// deliberate overwrite (the remote = the source of truth, but the
// local-only commits die with the copy).
let overwriteArmed = false;

async function repoExists() {
  const fsp = new window.LightningFS("offlinepass-fs");
  try {
    await fsp.promises.stat("/offlinepass/.git");
    return true;
  } catch (e) { return false; }
}

/** The recursive delete (the lightning-fs's rmdir has no recursive). */
async function rmrf(fsp, path) {
  let stat = null;
  try { stat = await fsp.promises.stat(path); } catch (e) { return; }
  if (stat.isDirectory()) {
    const names = await fsp.promises.readdir(path);
    for (const n of names) await rmrf(fsp, path + "/" + n);
    await fsp.promises.rmdir(path);
  } else {
    await fsp.promises.unlink(path);
  }
}

/** The PAT's resolution: the field first, the stored token as the
 *  fallback (the field's prefill covers the common case; the fallback
 *  catches a cleared field). */
async function patValue() {
  const typed = document.getElementById("pat").value.trim();
  if (typed) return typed;
  return new Promise((r) => chrome.storage.local.get("token", (v) => r(v.token || "")));
}

document.getElementById("btn_clone").addEventListener("click", async (e) => {
  const btn = e.target;
  btn.disabled = true;
  try {
    const url = document.getElementById("url").value.trim();
    const pat = await patValue();
    if (!url || !pat) throw new Error("the remote and the PAT both needed");
    if (!overwriteArmed && (await repoExists())) {
      overwriteArmed = true;
      log("A local copy of this repo already exists — re-cloning DISCARDS it, " +
        "including any un-pushed local commits. Click again to overwrite.", true);
      btn.textContent = "Overwrite the local copy and clone";
      return;
    }
    log("Cloning the repo…");
    // THE REMOTE NORMALIZED (the https/ssh/bare forms → the https URL
    // the PAT authenticates) — the un-normalized forms are why GitHub
    // answered with its sign-in flow.
    const remote = normalizeRemote(url);
    if (overwriteArmed) {
      const fsp = new window.LightningFS("offlinepass-fs");
      await rmrf(fsp, "/offlinepass");
      log("The local copy wiped — cloning fresh…");
    }
    await bareClone({ httpUrl: remote, token: pat, onLog: log });
    overwriteArmed = false;
    btn.textContent = "Clone the repo";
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
  } finally {
    // THE RE-ENABLE LIVES IN THE FINALLY: the warning path's early
    // return used to skip it — the button stayed disabled and the
    // 'click again to overwrite' had no way to happen (the measured bug).
    btn.disabled = false;
  }
});

// -- step 2: the key -------------------------------------------------------

document.getElementById("btn_key").addEventListener("click", async (e) => {
  e.target.disabled = true;
  try {
    log("Chrome will ask for the USB device…");
    const { OpenPgpCard } = await import("./card/openpgp.js");
    card = await OpenPgpCard.open(log);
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
    const pat = await patValue();
    if (!pat) throw new Error("the PAT needed — paste it (or set it in the app's settings)");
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
