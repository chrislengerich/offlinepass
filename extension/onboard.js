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
import { setPinPrompt, setCardDebug, setTouchPrompt } from "./card/openpgp.js";

// THE TOUCH INTERSTITIAL: the same overlay as the popup's — the card's
// touch policy makes the PSO:DEC blink-and-wait during the sync's
// decrypts, and the user should know what the LED is asking for.
setTouchPrompt((on) => {
  let el = document.getElementById("touchOverlay");
  if (on && !el) {
    el = document.createElement("div");
    el.id = "touchOverlay";
    el.style.cssText =
      "position:fixed;inset:0;background:rgba(0,0,0,.75);z-index:1000;" +
      "display:flex;flex-direction:column;align-items:center;" +
      "justify-content:center;text-align:center;";
    el.innerHTML =
      '<div style="font-size:1.6rem;font-weight:700;color:#fff;">TOUCH THE KEY</div>' +
      '<div style="margin-top:10px;color:#bbb;">the LED is blinking — the card awaits your touch</div>';
    document.body.append(el);
  } else if (!on && el) el.remove();
});
import { setReaderPickHook } from "./card/transport-connector.js";

// THE FLOWS' RELEASE: unlike the popup (the visibility's = its exit),
// the onboard's tab-switch is not an exit — the card releases on the
// flow completions instead (the key step's, the sync's — success or
// fail), via the service worker.
function releaseCard() {
  chrome.runtime.sendMessage({ type: "release-card" }).catch(() => {});
}
setPinPrompt(async (attempt) => {
  // THE MASKED MODAL: the window.prompt shows the typed text in the
  // clear — the overlay with the type=password input keeps the PIN off
  // the screen (the same pattern as the popup's).
  return new Promise((resolve) => {
    const overlay = document.createElement("div");
    overlay.style.cssText =
      "position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:999;" +
      "display:flex;align-items:center;justify-content:center;";
    const box = document.createElement("div");
    box.style.cssText =
      "background:#fff;color:#111;border-radius:8px;padding:16px;" +
      "max-width:440px;font-family:sans-serif;";
    const label = document.createElement("div");
    label.textContent = "The OpenPGP user PIN" +
      (attempt > 0 ? ` (the attempt ${attempt + 1})` : "") +
      " — type it and click OK; TOUCH THE KEY if its LED starts blinking" +
      " (the touch policy may gate the verify or the decrypt):";
    label.style.cssText = "margin-bottom:8px";
    const input = document.createElement("input");
    input.type = "password";
    input.style.cssText = "width:100%;padding:8px;box-sizing:border-box";
    const row = document.createElement("div");
    row.style.cssText = "margin-top:8px;text-align:right";
    const cancel = document.createElement("button");
    cancel.textContent = "Cancel";
    cancel.onclick = () => { overlay.remove(); resolve(null); };
    const ok = document.createElement("button");
    ok.textContent = "OK";
    ok.style.cssText = "margin-left:8px";
    ok.onclick = () => { overlay.remove(); resolve(input.value); };
    row.appendChild(cancel); row.appendChild(ok);
    box.appendChild(label); box.appendChild(input); box.appendChild(row);
    overlay.appendChild(box);
    document.body.appendChild(overlay);
    input.focus();
    input.onkeydown = (ev) => {
      if (ev.key === "Enter") { ev.preventDefault(); ok.click(); }
      if (ev.key === "Escape") { ev.preventDefault(); cancel.click(); }
    };
  });
});

// THE TOUCH-PICK: when the bus carries several DEC-capable keys, the
// user touches the intended one — the YubiKey's OTP slot types its
// one-time password over HID (the default short-press config) and the
// OTP's first 12 modhex chars encode the key's serial, matched against
// the walk's per-reader serials. The serial buttons = the fallback
// (the keys with the OTP slot disabled) and the decode calibration.
setReaderPickHook(async (candidates) => new Promise((resolve) => {
  const overlay = document.createElement("div");
  overlay.style.cssText =
    "position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:999;" +
    "display:flex;align-items:center;justify-content:center;";
  const box = document.createElement("div");
  box.style.cssText =
    "background:#fff;color:#111;border-radius:8px;padding:16px;" +
    "max-width:440px;font-family:sans-serif;";
  box.innerHTML =
    '<div style="font-weight:600;margin-bottom:8px">More than one DEC-capable key is plugged in</div>' +
    '<div style="margin-bottom:8px">Touch the key you want to use, or click its serial:</div>';
  const status = document.createElement("div");
  status.style.cssText = "margin:8px 0;color:#555;min-height:1.2em";
  box.appendChild(status);
  const list = document.createElement("div");
  for (const c of candidates) {
    const b = document.createElement("button");
    b.textContent = c.reader + " — the serial " + c.serial;
    b.style.cssText = "display:block;width:100%;margin:4px 0;padding:8px;cursor:pointer";
    b.onclick = () => { cleanup(); resolve(c); };
    list.appendChild(b);
  }
  box.appendChild(list);
  const cancel = document.createElement("button");
  cancel.textContent = "Cancel";
  cancel.style.cssText = "margin-top:8px;cursor:pointer";
  cancel.onclick = () => { cleanup(); resolve(null); };
  box.appendChild(cancel);
  overlay.appendChild(box);
  document.body.appendChild(overlay);

  const MODHEX = "cbdefghijklnrtuv";
  let acc = "";
  const onKey = (ev) => {
    if (ev.key === "Enter" || ev.key === "Tab") { ev.preventDefault(); return; }
    const ch = ev.key && ev.key.length === 1 ? ev.key.toLowerCase() : "";
    if (!ch || !MODHEX.includes(ch)) return;
    ev.preventDefault();
    acc += ch;
    status.textContent = "the touch heard: " + acc.length + "/12 chars…";
    if (acc.length < 12) return;
    const bytes = [];
    for (let i = 0; i < 6; i++) {
      bytes.push((MODHEX.indexOf(acc[2 * i]) << 4) | MODHEX.indexOf(acc[2 * i + 1]));
    }
    // The public ID's last 4 bytes = the serial (the Yubico's serial→
    // public-ID mapping; the no-match keeps listening — the calibration).
    const serialHex = bytes.slice(2).map((b) =>
      b.toString(16).padStart(2, "0")).join("");
    const m = candidates.find((c) => c.serial === serialHex);
    if (m) { cleanup(); resolve(m); return; }
    status.textContent = "the touch's ID decoded to the serial 0x" + serialHex +
      " — no candidate matches it; use the buttons below" +
      " (the candidates: " + candidates.map((c) => c.serial).join(", ") + ")";
    acc = "";
  };
  const cleanup = () => {
    document.removeEventListener("keydown", onKey, true);
    overlay.remove();
  };
  document.addEventListener("keydown", onKey, true);
}));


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

// THE LOG BUFFER: the onboard's accumulating display + the capture for
// the download-button (the APDU diagnostics included, the PIN redacted).
const logLines = [];
function log(line, ok = false) {
  // THE ACCUMULATING LOG: the transport's sequence narrates each hop —
  // the overwrite hid the intermediate lines under the final error (the
  // measured no-log-lines report). The console mirror = the capture.
  const text = (msg.textContent ? msg.textContent + "\n" : "") + line;
  msg.textContent = text;
  logLines.push(new Date().toISOString().slice(11, 23) + " " + line);
  console.log("[onboard]", line);
}
function downloadLogs() {
  const blob = new Blob([logLines.join("\n") + "\n"], { type: "text/plain" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "offlinepass-onboard-log.txt";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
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
  } finally {
    releaseCard(); // the flow's end: the CCID's back to the container
    e.target.disabled = false;
  }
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
    // The return: the popup's sheet (the same tab target). THE
    // SINGLE-INSTANCE: the tracked popup surface focuses; the create
    // only when none is.
    setTimeout(async () => {
      const q = tabId != null ? "?tab=" + tabId : "";
      const create = () => chrome.windows.create({ url: "popup.html" + q,
        type: "popup", width: 560, height: 720, focused: true });
      try {
        const { focusOrOpenSurface } = await import("./lib/route.js");
        await focusOrOpenSurface(chrome, "popup.html", create);
      } catch (err) {
        create();
      }
      window.close();
    }, 1200);
  } catch (err) {
    const m = String(err && err.message || err);
    log(/401|Repository not found|Unauthorized/i.test(m)
      ? "GitHub rejected the token (401) — the PAT's Repository access " +
        "and the Contents permission are the usual cause."
      : "The sync failed: " + m);
  } finally {
    releaseCard(); // the flow's end: the CCID's back to the container
    e.target.disabled = false;
  }
});

document.getElementById("lnk_logs").addEventListener("click", (e) => {
  e.preventDefault();
  downloadLogs();
});

document.getElementById("lnk_adv").addEventListener("click", (e) => {
  e.preventDefault();
  const q = tabId != null ? "?tab=" + tabId : "";
  chrome.windows.create({ url: "app.html" + q, type: "popup",
    width: 560, height: 800, focused: true });
  window.close();
});
