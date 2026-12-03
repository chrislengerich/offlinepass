/**
 * popupfull.js — THE FULL-MODE SESSION (the module half of the popup;
 * the classic popup.js keeps the mode bar and the paste flow). The
 * two-push contract:
 *
 *   PUSH 1 (the sheet): decrypt the sealed manifest ONCE per popup —
 *   filter for the captured tab's site in memory (LpMatch) — the
 *   matched entries listed first.
 *   PUSH 2 (the pick): decrypt THAT entry's secret blob — fill the tab
 *   via fill.js — the secrets never retained by this module.
 *
 * The setup gate: no sealed store + no repo config = the banner to the
 * app page (the repo/keys setup flow). The first successful sync seals
 * the store (the manifest blob + the per-item secrets) and migrates the
 * storage token into the sealed PAT.
 */
import { loadStore, saveStore, sealStore, sealPat,
  unsealManifest, unsealSecret, unsealPat } from "./lib/sealstore.js";
import { createSession } from "./lib/sealsession.js";

// THE PW1 PIN HOOK: the OpenPGP card's PSO:DEC needs the user
// verification (the card remembers it per plug-session) — the prompt =
// the MVP dialog; the nicer inline input = a later polish.
import { setPinPrompt, setCardDebug, setTouchPrompt } from "./card/openpgp.js";
import { setReaderPickHook } from "./card/transport-connector.js";

// THE EXIT RELEASE: the popup's death races any direct call — the
// service worker (alive past the teardown) flips the Connector off,
// releasing the CCID interface for the container's pcscd — gated by
// the UI setting (the default on) in the worker.
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "hidden") {
    chrome.runtime.sendMessage({ type: "release-card" }).catch(() => {});
  }
});

document.getElementById("btn_logs").addEventListener("click", downloadLogs);

// THE TOUCH INTERSTITIAL: the card's touch policy makes the PSO:DEC
// blink-and-wait — the overlay tells the user what the LED is asking
// for. Non-modal: the touch is physical, no click needed.
setTouchPrompt((on, label) => {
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
      '<div style="margin-top:10px;color:#cdd6f4;">' + (label || "") + '</div>' +
      '<div style="margin-top:6px;color:#9fe29f;">the LED is blinking — the card awaits your touch</div>';
    document.body.append(el);
  } else if (!on && el) el.remove();
});

// THE SETTING'S TOGGLE: the storage's autoReleaseCard (the default on
// = the undefined); the worker reads it at the release-time.
{
  const chk = document.getElementById("chk_release");
  chrome.storage.local.get("autoReleaseCard", (v) => {
    chk.checked = v.autoReleaseCard !== false;
  });
  chk.addEventListener("change", () => {
    chrome.storage.local.set({ autoReleaseCard: chk.checked });
  });
}
setPinPrompt(async (attempt) => {
  // THE MASKED MODAL: the window.prompt shows the typed text in the
  // clear (the measured complaint) — the overlay with the type=
  // password input keeps the PIN off the screen.
  return new Promise((resolve) => {
    const overlay = document.createElement("div");
    overlay.style.cssText =
      "position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:999;" +
      "display:flex;align-items:center;justify-content:center;";
    const box = document.createElement("div");
    box.style.cssText =
      "background:#fff;color:#111;border-radius:8px;padding:16px;" +
      "max-width:380px;font-family:sans-serif;";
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

// THE PICK (the popup's flavor): the serial buttons — the touch
// capture stays in the onboard (the popup dies on the focus loss).
setReaderPickHook(async (candidates) => new Promise((resolve) => {
  const overlay = document.createElement("div");
  overlay.style.cssText =
    "position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:999;" +
    "display:flex;align-items:center;justify-content:center;";
  const box = document.createElement("div");
  box.style.cssText =
    "background:#fff;color:#111;border-radius:8px;padding:16px;" +
    "max-width:380px;font-family:sans-serif;";
  box.innerHTML =
    '<div style="font-weight:600;margin-bottom:8px">More than one DEC-capable key is plugged in</div>' +
    '<div style="margin-bottom:8px">Click the key\'s serial:</div>';
  const list = document.createElement("div");
  for (const c of candidates) {
    const b = document.createElement("button");
    b.textContent = c.reader + " — the serial " + c.serial;
    b.style.cssText = "display:block;width:100%;margin:4px 0;padding:8px;cursor:pointer";
    b.onclick = () => { overlay.remove(); resolve(c); };
    list.appendChild(b);
  }
  box.appendChild(list);
  const cancel = document.createElement("button");
  cancel.textContent = "Cancel";
  cancel.onclick = () => { overlay.remove(); resolve(null); };
  box.appendChild(cancel);
  overlay.appendChild(box);
  document.body.appendChild(overlay);
}));


const msg = document.getElementById("msg");
setCardDebug((s) => log(s));
const vaultHead = document.getElementById("vault_head");
const vaultList = document.getElementById("vaultlist");
const REPO_DIR = "/offlinepass";
const VAULT_PATH = "state/10.gpg";

// The URL params (the bg passes ?tab=; the popup.js captures the same
// into fixedTabId — this module re-reads for its own use).
const urlTab = new URLSearchParams(location.search).get("tab");
const tabId = urlTab != null ? parseInt(urlTab, 10) : null;

let store = null;      // the sealed store (the loaded once per open)
let session = null;    // the two-push session (the manifest cache)
let pageHost = null;   // the captured tab's site host

// THE LOG BUFFER: every line (the status, the sync's narration, the
// APDU diagnostics — the PIN already redacted) rides the array for the
// download-button's full capture.
const logLines = [];
function log(line) {
  logLines.push(new Date().toISOString().slice(11, 23) + " " + line);
  msg.textContent = line;
}
function downloadLogs() {
  const blob = new Blob([logLines.join("\n") + "\n"], { type: "text/plain" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "offlinepass-popup-log.txt";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

/** The card acquisition (the app.js pattern): the paired device or the
 *  WebUSB request prompt. */
let openCard = null; // the last-open card — releaseConnector() closes it
async function ensureCard() {
  // THE LIFECYCLE TOGGLE: the Connector enabled for the card ops'
  // duration, disabled at each flow's end — the CCID released for the
  // Linux container's pcscd between uses (the dual-use arbitration).
  const { setConnectorEnabled } = await import("./card/transport-connector.js");
  await setConnectorEnabled(true);
  const { OpenPgpCard } = await import("./card/openpgp.js");
  const card = await OpenPgpCard.open(log);
  await card.select();
  openCard = card;
  return card;
}
async function releaseConnector() {
  try {
    if (openCard) {
      await openCard.close(); // the transport's disconnect + the Context's dispose
    }
  } catch (e) { /* the best-effort release */ }
  openCard = null;
  try {
    const { setConnectorEnabled } = await import("./card/transport-connector.js");
    await setConnectorEnabled(false);
    // THE MEMORY'S INVALIDATION: the interface release behaves like a
    // re-plug (the measured — the card's PIN-verified session resets
    // when the CCID is re-acquired), so the verified flag must not
    // survive it — the next flow re-prompts if the card still says
    // not-authorized. Wrong-flag costs nothing: the flag only chose to
    // ask, and the card's answer governs.
    await chrome.storage.local.remove("pinVerifiedSerial");
  } catch (e) { /* the best-effort release */ }
}

async function pageHostOf() {
  if (tabId == null) return null;
  try {
    const tab = await chrome.tabs.get(tabId);
    return window.LpMatch.hostOf(tab.url || "");
  } catch (e) { return null; }
}

/** The setup gate: no sealed store AND no repo config = the first run —
 *  the GUIDED onboarding (the Android GetStarted's shape: the repo →
 *  the key → the sync+seal), not the app page's power surface. */
async function gateOrRun() {
  store = await loadStore();
  const { url, token } = await chrome.storage.local.get(["url", "token"]);
  if (!store && !(url && token)) {
    // THE STATE MACHINE: the state 0 (nothing) / the state 1 (the paste
    // paired) / the bootstrapped (the config received from the phone).
    const { devices, bootstrapUrl, bootstrapPat } = await chrome.storage.local
      .get(["devices", "bootstrapUrl", "bootstrapPat"]);
    const pastePaired = Array.isArray(devices) && devices.length > 0;
    // THE BOOTSTRAPPED CONFIG = THE AUTO-SETUP (no user input — the
    // card touches only: the vault decrypt + the re-seal).
    if (bootstrapUrl && bootstrapPat) {
      vaultHead.textContent = "Converting to full mode (the auto-setup):";
      const btn = document.createElement("button");
      btn.textContent = "Sync + seal (touch the key when asked)";
      btn.onclick = async () => {
        btn.disabled = true;
        try {
          const card = await ensureCard();
          log("Syncing the bootstrapped repo (the touches)…");
          const { syncVault } = await import("./git.js");
          const out = await syncVault({ httpUrl: bootstrapUrl, token: bootstrapPat,
            card, onLog: log });
          const bytes = await new window.LightningFS("offlinepass-fs")
            .promises.readFile(REPO_DIR + "/" + VAULT_PATH);
          log("Decrypting for the re-seal (a touch)…");
          const { decryptWithCard } = await import("./card/decrypt.js");
          const result = await decryptWithCard(
            bytes, card, log, "decrypting the merged vault (the re-seal)");
          const env = JSON.parse(new TextDecoder().decode(result.data));
          log("Re-sealing per item…");
          const { recipientKeys } = await import("./git.js");
          const fsp = new window.LightningFS("offlinepass-fs");
          const recipients = await recipientKeys(fsp.promises ?? fsp, REPO_DIR);
          const sealed = await sealStore(env, recipients);
          Object.assign(sealed, await sealPat(bootstrapPat, recipients));
          await saveStore(sealed);
          store = sealed;
          await chrome.storage.local.remove(["bootstrapUrl", "bootstrapPat"]);
          log(`Full mode ready (rev ${out.rev}).`, true);
          await openSheet();
        } catch (err) {
          log("The conversion failed: " + (err && err.message || err));
          btn.disabled = false;
        }
      };
      vaultList.textContent = "";
      vaultList.append(btn);
      return false;
    }
    // THE STATE 1 (the paste paired, nothing bootstrapped): the phone
    // sends the config paste — the instruction + the scan.
    if (pastePaired) {
      vaultHead.textContent = "Convert to full mode from the paste setup:";
      vaultList.textContent = "";
      const btn = document.createElement("button");
      btn.textContent = "Receive the bootstrap from the phone";
      btn.onclick = () => {
        const q = tabId != null ? "?tab=" + tabId + "&" : "?";
        chrome.windows.create({ url: "scan.html" + q + "expect=bootstrap",
          type: "popup", width: 560, height: 720, focused: true });
        window.close();
      };
      vaultList.append(btn);
      log("On the phone: the repo-config item → send it to this " +
        "computer (the paste flow) — the full mode configures itself.");
      return false;
    }
    // THE STATE 0: the guided onboarding (the manual repo+PAT path).
    vaultHead.textContent = "Full mode — needs its first setup:";
    const btn = document.createElement("button");
    btn.textContent = "Set up full mode (the guided flow)";
    btn.onclick = () => {
      const q = tabId != null ? "?tab=" + tabId : "";
      chrome.windows.create({ url: "onboard.html" + q, type: "normal",
        width: 560, height: 800, focused: true });
      window.close();
    };
    vaultList.textContent = "";
    vaultList.append(btn);
    log("Three steps: the repo, the key, the first sync — then the " +
      "entries match this site automatically.");
    return false;
  }
  if (!store) {
    // The repo configured (the app page's era) but nothing sealed: the
    // onboarding's step 3 completes it — the guided flow skips the
    // already-done parts gracefully (the clone is a no-op re-clone).
    vaultHead.textContent = "Full mode — the repo exists, the store doesn't:";
    const btn = document.createElement("button");
    btn.textContent = "Finish the setup (the guided flow)";
    btn.onclick = () => {
      const q = tabId != null ? "?tab=" + tabId : "";
      chrome.windows.create({ url: "onboard.html" + q, type: "normal",
        width: 560, height: 800, focused: true });
      window.close();
    };
    vaultList.textContent = "";
    vaultList.append(btn);
    log("The guided flow re-uses the stored repo and the key.");
    return false;
  }
  return true;
}

/** PUSH 1: the manifest decrypt (once per popup) + the site-filtered
 *  render. The touch prompt = this call. */
async function openSheet() {
  const card = await ensureCard();
  log("Touch the security key (the vault manifest)…");
  session = createSession(store, card, log);
  const manifest = await session.ensureManifest();
  pageHost = await pageHostOf();
  renderList();
  // THE SEARCH: the stub-content filter (the name/username/urls — the
  // Android's rule; the full content = the per-item unlock). The
  // re-render runs off the session-cached manifest — zero card ops.
  const search = document.getElementById("vaultsearch");
  search.addEventListener("input", () => renderList(search.value));
}

/** THE LIST'S RENDER: the site-ranked, filtered, count-headed — the
 *  extracted from openSheet so the search re-renders without the card.
 *  [query] = the case-insensitive substring over name/username/urls. */
function renderList(query = "") {
  const q = (query || "").trim().toLowerCase();
  const manifest = session ? session.manifest : [];
  const ranked = manifest
    .filter((entry) => !q ||
      [entry.name, entry.username, ...(entry.urls || [])]
        .some((s) => String(s || "").toLowerCase().includes(q)))
    .map((entry) => ({ entry, hit: pageHost && !q
      ? window.LpMatch.rank(entry, pageHost) : 0 }))
    .sort((a, b) => (b.hit - a.hit) ||
      (b.entry.modifyTime - a.entry.modifyTime) ||
      a.entry.name.localeCompare(b.entry.name));

  vaultList.textContent = "";
  let inMatched = false;
  for (const { entry, hit } of ranked) {
    if (hit && !inMatched) {
      const section = document.createElement("div");
      section.className = "sechead";
      section.textContent = "On " + pageHost + ":";
      vaultList.append(section);
      inMatched = true;
    }
    if (!hit && inMatched && !vaultList.querySelector("#allsec")) {
      const all = document.createElement("div");
      all.id = "allsec";
      all.className = "sechead";
      all.textContent = "All entries:";
      vaultList.append(all);
    }
    const rowWrap = document.createElement("div");
    rowWrap.style.cssText = "display:flex;gap:4px;margin-bottom:6px;";
    const row = document.createElement("button");
    row.className = "secondary";
    row.style.cssText = "flex:1;margin:0;text-align:left;";
    row.textContent = entry.name + (entry.username ? " — " + entry.username : "");
    row.onclick = () => pick(entry);
    const editBtn = document.createElement("button");
    editBtn.className = "secondary";
    editBtn.style.cssText = "width:34px;margin:0;padding:6px 0;";
    editBtn.title = "Update the password";
    editBtn.textContent = "✎";
    editBtn.onclick = () => updatePassword(entry);
    const delBtn = document.createElement("button");
    delBtn.className = "secondary";
    delBtn.style.cssText = "width:34px;margin:0;padding:6px 0;";
    delBtn.title = "Delete the entry";
    delBtn.textContent = "🗑";
    delBtn.onclick = () => deleteEntry(entry);
    rowWrap.append(row, editBtn, delBtn);
    vaultList.append(rowWrap);
  }
  if (!ranked.length) {
    const none = document.createElement("div");
    none.className = "sechead";
    none.textContent = q ? `No entries match "${query.trim()}".` : "The vault is empty.";
    vaultList.append(none);
  }
  const n = session ? session.manifest.length : 0;
  vaultHead.textContent = (q ? `Matches (${ranked.length})` :
    (pageHost ? `The vault for ${pageHost}` : "The vault")) +
    ` — ${n} entries:`;
}

/** PUSH 2: the picked entry's secret decrypt → the fill → the wipe. */
async function pick(entry) {
  try {
    log("Touch the security key (the fill)…");
    const sec = await session.secretFor(entry.uuid);
    if (!sec) throw new Error("the entry's secret missing in the store");
    const res = await window.__lpFillTab(sec.password, entry.username, tabId);
    log(`filled (${res.count} password field(s))`);
    // THE WIPE: the value is used and gone — the session never kept it,
    // and the local reference dies with this closure.
    setTimeout(() => { log(""); }, 4000);
  } catch (e) {
    log("the fill failed: " + (e && e.message || e));
  } finally {
    await releaseConnector();
  }
}

/** THE SYNC: the repo fetch/merge/push (the sealed PAT) → the re-seal
 *  into the manifest + the per-item secrets. */
async function syncNow() {
  try {
    const card = await ensureCard();
    const { url } = await chrome.storage.local.get("url");
    if (!url) throw new Error("no repo configured — the setup first");
    // THE PAT: the sealed unwrap (a push) or the storage token's
    // one-time migration (the app page's legacy input).
    let pat = store?.pat ? await unsealPat(store, card, log) : null;
    if (!pat) {
      const { token } = await chrome.storage.local.get("token");
      if (!token) throw new Error("no PAT — the setup first");
      pat = token;
    }
    const { syncVault } = await import("./git.js");
    const out = await syncVault({ httpUrl: url, token: pat, card, onLog: log });
    // The merged + pushed vault file → one decrypt (a push) → the re-seal.
    const bytes = await new window.LightningFS("offlinepass-fs")
      .promises.readFile(REPO_DIR + "/" + VAULT_PATH);
    log("sealing the store…");
    const result = await (await import("./card/decrypt.js")).decryptWithCard(
      bytes, card, log, "decrypting the merged vault (the re-seal)");
    const env = JSON.parse(new TextDecoder().decode(result.data));
    const recipients = await (await import("./git.js")).recipientKeys(
      new window.LightningFS("offlinepass-fs"), REPO_DIR);
    const sealed = await sealStore(env, recipients);
    if (!sealed.pat && pat) Object.assign(sealed, await sealPat(pat, recipients));
    await saveStore(sealed);
    store = sealed;
    session = null; // the fresh store = the fresh session
    log(`synced (rev ${out.rev}) — touch to open the sheet`);
    await openSheet();
    await releaseConnector();
  } catch (e) {
    await releaseConnector();
    log("the sync failed: " + (e && e.message || e));
  }
}

/** THE SITE+IDENTITY UPSERT MATCH (the Android upsertMatch rule's port):
 *  the SITE = the url-host overlap (the dot-boundary rule), the
 *  IDENTITY = the username-first trimmed equality. The password never
 *  gates the match (a changed password on the same login = the update). */
function findUpsertTarget(env, newItem) {
  const hosts = (newItem.data.content.urls || [])
    .map((u) => window.LpMatch.hostOf(u)).filter(Boolean);
  const identity = (newItem.data.content.itemUsername ||
    newItem.data.content.itemEmail || "").trim();
  if (!identity) return null;
  return (env.vaults.local.items || []).find((ex) => {
    if ((env.deletedItemUuids || []).includes(ex.data?.metadata?.itemUuid)) return false;
    const exHosts = (ex.data?.content?.urls || [])
      .map((u) => window.LpMatch.hostOf(u)).filter(Boolean);
    const siteMatch = hosts.some((h) =>
      exHosts.some((eh) => eh && (eh === h || eh.endsWith("." + h) || h.endsWith("." + eh))));
    if (!siteMatch) return false;
    const exIdentity = (ex.data?.content?.itemUsername ||
      ex.data?.content?.itemEmail || "").trim();
    return exIdentity === identity;
  });
}

/** THE PASSWORD GEN (the Android's default shape): 16 chars over the
 *  letters + the digits. */
function genPassword() {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const buf = new Uint32Array(16);
  crypto.getRandomValues(buf);
  return Array.from(buf, (v) => alphabet[v % alphabet.length]).join("");
}

/** THE ⚡ GENERATE + SAVE + FILL: the vault decrypt (a push) → the
 *  site+identity upsert → the re-encrypt/commit/push (the PAT unwrap =
 *  a push) → the store re-seal (no pushes — the public-key encrypts) →
 *  the fill (the generated password is in memory — no decrypt needed). */
async function generateAndSave() {
  try {
    if (!pageHost) throw new Error("no site context — open from a site's tab");
    const username = genUser.value.trim();
    const password = genPassword();
    const card = await ensureCard();
    log("Decrypting the vault (a touch)…");
    const bytes = await new window.LightningFS("offlinepass-fs")
      .promises.readFile(REPO_DIR + "/" + VAULT_PATH);
    const { decryptWithCard } = await import("./card/decrypt.js");
    const result = await decryptWithCard(
      bytes, card, log, "decrypting the entry's secret");
    const env = JSON.parse(new TextDecoder().decode(result.data));
    const newItem = {
      data: {
        metadata: { itemUuid: "", name: pageHost, note: "" },
        content: {
          itemUsername: username, itemEmail: "", password,
          urls: ["https://" + pageHost], modifyTime: 0,
        },
      },
    };
    const existing = findUpsertTarget(env, newItem);
    if (existing) newItem.data.metadata.itemUuid = existing.data.metadata.itemUuid;
    const { upsertItem } = await import("./vault.js");
    upsertItem(env, newItem);
    log("Re-encrypting + committing…");
    const { persistEnvelope, recipientKeys } = await import("./git.js");
    const fsp = new window.LightningFS("offlinepass-fs");
    const recipients = await recipientKeys(fsp.promises ?? fsp, REPO_DIR);
    const pat = await (async () => {
      const p = store.pat ? await unsealPat(store, card, log) : null;
      if (p) return p;
      const { token } = await chrome.storage.local.get("token");
      return token;
    })();
    if (!pat) throw new Error("no PAT for the push — the setup first");
    const out = await persistEnvelope({ env, recipients,
      httpUrl: (await chrome.storage.local.get("url")).url, token: pat, onLog: log });
    // THE RE-SEAL (no pushes — the public-key encrypts) + the session's
    // manifest patch (the new entry joins the cache without a touch —
    // the metadata is in memory, no re-decrypt).
    const sealed = await sealStore(env, recipients);
    Object.assign(sealed, { pat: store.pat });
    await saveStore(sealed);
    store = sealed;
    session.addManifestEntry({
      uuid: newItem.data.metadata.itemUuid,
      name: newItem.data.metadata.name,
      username: newItem.data.content.itemUsername,
      email: newItem.data.content.itemEmail,
      urls: newItem.data.content.urls,
      modifyTime: newItem.data.content.modifyTime,
    });
    log((existing ? "Updated" : "Saved") + (out.pushed ? " + pushed ✓" : " ✓ (the local commit — the sync merges)") +
      " — filling…");
    // THE FILL: the generated password is in memory — no decrypt.
    const res = await window.__lpFillTab(password, username, tabId);
    log(`filled (${res.count} password field(s))`);
    genUser.value = "";
  } catch (e) {
    log("the generate failed: " + (e && e.message || e));
  } finally {
    await releaseConnector();
  }
}

/** THE ✨ GENERATE-ALIAS + SAVE + FILL: the SL item's key (the per-item
 *  decrypt — a push) → the chain (the options → the default domain →
 *  the create) → the vault decrypt (a push) → the upsert (the alias =
 *  the username AND the email) → the re-encrypt/commit/push (the PAT =
 *  a push) → the re-seal → the fill (the generated password in
 *  memory). The SL-limit failure = the honest toast, no save. */
async function generateAliasAndSave() {
  try {
    if (!pageHost) throw new Error("no site context — open from a site's tab");
    const username = aliasUser.value.trim();
    // THE SL ITEM: the manifest's SL-host entry (the metadata is in
    // memory after push 1 — the linked check needs no extra decrypt).
    const slEntry = (session.manifest || []).find((m) =>
      (m.urls || []).some((u) => u.includes("simplelogin.io")));
    if (!slEntry) throw new Error("SimpleLogin is not linked");
    log("Decrypting the SimpleLogin key (a touch)…");
    const slSec = await session.secretFor(slEntry.uuid);
    const apiKey = slSec?.password;
    if (!apiKey) throw new Error("the SimpleLogin key is blank");
    const { createSlChain } = await import("./lib/slchain.js");
    const alias = await createSlChain().createAlias(apiKey, pageHost);
    log(`The alias created: ${alias} — saving…`);
    const password = genPassword();
    const card = await ensureCard();
    log("Decrypting the vault (a touch)…");
    const bytes = await new window.LightningFS("offlinepass-fs")
      .promises.readFile(REPO_DIR + "/" + VAULT_PATH);
    const { decryptWithCard } = await import("./card/decrypt.js");
    const result = await decryptWithCard(
      bytes, card, log, "decrypting the entry's secret");
    const env = JSON.parse(new TextDecoder().decode(result.data));
    const newItem = {
      data: {
        metadata: { itemUuid: "", name: pageHost, note: "" },
        content: {
          itemUsername: username || alias, itemEmail: alias, password,
          urls: ["https://" + pageHost], modifyTime: 0,
        },
      },
    };
    const existing = findUpsertTarget(env, newItem);
    if (existing) newItem.data.metadata.itemUuid = existing.data.metadata.itemUuid;
    const { upsertItem } = await import("./vault.js");
    upsertItem(env, newItem);
    log("Re-encrypting + committing…");
    const { persistEnvelope, recipientKeys } = await import("./git.js");
    const fsp = new window.LightningFS("offlinepass-fs");
    const recipients = await recipientKeys(fsp.promises ?? fsp, REPO_DIR);
    const pat = await (async () => {
      const p = store.pat ? await unsealPat(store, card, log) : null;
      if (p) return p;
      const { token } = await chrome.storage.local.get("token");
      return token;
    })();
    if (!pat) throw new Error("no PAT for the push — the setup first");
    const out = await persistEnvelope({ env, recipients,
      httpUrl: (await chrome.storage.local.get("url")).url, token: pat, onLog: log });
    const sealed = await sealStore(env, recipients);
    Object.assign(sealed, { pat: store.pat });
    await saveStore(sealed);
    store = sealed;
    session.addManifestEntry({
      uuid: newItem.data.metadata.itemUuid,
      name: newItem.data.metadata.name,
      username: newItem.data.content.itemUsername,
      email: newItem.data.content.itemEmail,
      urls: newItem.data.content.urls,
      modifyTime: newItem.data.content.modifyTime,
    });
    log((existing ? "Updated" : "Saved") + (out.pushed ? " + pushed ✓" : " ✓") +
      " — filling…");
    const res = await window.__lpFillTab(password, username || alias, tabId);
    log(`filled (${res.count} password field(s))`);
    aliasUser.value = "";
  } catch (e) {
    log("the alias failed: " + (e && e.message || e));
  } finally {
    await releaseConnector();
  }
}


/** THE UPDATE PASSWORD: the vault decrypt (a push) → the entry's
 *  password replaced (the modifyTime = now, the LWW) → the
 *  re-encrypt/commit/push (the PAT = a push) → the re-seal (the
 *  manifest's stamp updated, no extra touch). */
async function updatePassword(entry) {
  const np = window.prompt("The new password for '" + entry.name + "':");
  if (np == null || !np) return;
  try {
    const card = await ensureCard();
    log("Decrypting the vault (a touch)…");
    const bytes = await new window.LightningFS("offlinepass-fs")
      .promises.readFile(REPO_DIR + "/" + VAULT_PATH);
    const { decryptWithCard } = await import("./card/decrypt.js");
    const result = await decryptWithCard(
      bytes, card, log, "decrypting the entry's secret");
    const env = JSON.parse(new TextDecoder().decode(result.data));
    const target = (env.vaults.local.items || []).find((x) =>
      x.data.metadata.itemUuid === entry.uuid);
    if (!target) throw new Error("the entry not found in the vault");
    target.data.content.password = np;
    target.data.content.modifyTime = Math.floor(Date.now() / 1000);
    log("Re-encrypting + committing…");
    const { persistEnvelope, recipientKeys } = await import("./git.js");
    const fsp = new window.LightningFS("offlinepass-fs");
    const recipients = await recipientKeys(fsp.promises ?? fsp, REPO_DIR);
    const pat = store.pat ? await unsealPat(store, card, log) : null;
    const out = await persistEnvelope({ env, recipients,
      httpUrl: (await chrome.storage.local.get("url")).url,
      token: pat || (await chrome.storage.local.get("token")).token, onLog: log });
    const sealed = await sealStore(env, recipients);
    Object.assign(sealed, { pat: store.pat });
    await saveStore(sealed);
    store = sealed;
    session = null; // the fresh store = the fresh session (the next open re-derives)
    log((out.pushed ? "Updated + pushed ✓" : "Updated ✓ (the local commit)") +
      " — reopen the sheet for the fresh state.");
  } catch (e) {
    log("the update failed: " + (e && e.message || e));
  } finally {
    await releaseConnector();
  }
}

/** THE DELETE ENTRY: the vault decrypt (a push) → the item removed +
 *  the tombstone recorded (the sync merge's delete semantics) → the
 *  re-encrypt/commit/push → the re-seal (the manifest's entry dropped). */
async function deleteEntry(entry) {
  if (!window.confirm("Delete '" + entry.name + "' permanently?")) return;
  try {
    const card = await ensureCard();
    log("Decrypting the vault (a touch)…");
    const bytes = await new window.LightningFS("offlinepass-fs")
      .promises.readFile(REPO_DIR + "/" + VAULT_PATH);
    const { decryptWithCard } = await import("./card/decrypt.js");
    const result = await decryptWithCard(
      bytes, card, log, "decrypting the entry's secret");
    const env = JSON.parse(new TextDecoder().decode(result.data));
    env.vaults.local.items = (env.vaults.local.items || []).filter((x) =>
      x.data.metadata.itemUuid !== entry.uuid);
    env.deletedItemUuids = env.deletedItemUuids || [];
    env.deletedItemUuids.push(entry.uuid);
    log("Re-encrypting + committing…");
    const { persistEnvelope, recipientKeys } = await import("./git.js");
    const fsp = new window.LightningFS("offlinepass-fs");
    const recipients = await recipientKeys(fsp.promises ?? fsp, REPO_DIR);
    const pat = store.pat ? await unsealPat(store, card, log) : null;
    const out = await persistEnvelope({ env, recipients,
      httpUrl: (await chrome.storage.local.get("url")).url,
      token: pat || (await chrome.storage.local.get("token")).token, onLog: log });
    const sealed = await sealStore(env, recipients);
    Object.assign(sealed, { pat: store.pat });
    await saveStore(sealed);
    store = sealed;
    session = null;
    log((out.pushed ? "Deleted + pushed ✓" : "Deleted ✓ (the local commit)") +
      " — reopen the sheet for the fresh state.");
    await openSheet();
  } catch (e) {
    log("the delete failed: " + (e && e.message || e));
  } finally {
    await releaseConnector();
  }
}

// -- the wiring ------------------------------------------------------------

const syncBtn = document.createElement("button");
syncBtn.className = "secondary";
syncBtn.textContent = "Sync the vault (fetch + seal)";
syncBtn.onclick = syncNow;
document.getElementById("vault").prepend(syncBtn);

// THE ⚡ GENERATE ROW: the optional username + the generate — the save
// (the site+identity upsert) rides the same session, the fill = free
// (the generated password never needs a decrypt).
const genRow = document.createElement("div");
genRow.id = "genrow";
genRow.style.cssText = "display:flex;gap:4px;margin:6px 0;";
const genUser = document.createElement("input");
genUser.placeholder = "username (optional)";
genUser.style.cssText = "flex:1;box-sizing:border-box;padding:6px;font-size:0.8rem;" +
  "background:#0f1116;color:#eee;border:1px solid #2a2e37;border-radius:6px;";
const genBtn = document.createElement("button");
genBtn.style.cssText = "width:auto;margin:0;padding:6px 10px;font-size:0.8rem;";
genBtn.textContent = "⚡ Generate & save";
genBtn.onclick = generateAndSave;
genRow.append(genUser, genBtn);
document.getElementById("vault").appendChild(genRow);

// THE ✨ ALIAS ROW: only when the manifest carries the SL item (the
// linked check = the metadata scan — no extra decrypt). The visibility
// toggles the INLINE display (the .hidden class loses to the inline
// flex).
function refreshAliasRow() {
  const linked = (session?.manifest || []).some((m) =>
    (m.urls || []).some((u) => u.includes("simplelogin.io")));
  aliasRow.style.display = linked ? "flex" : "none";
}
const aliasRow = document.createElement("div");
aliasRow.id = "aliasrow";
aliasRow.style.cssText = "display:none;gap:4px;margin:6px 0;";
const aliasUser = document.createElement("input");
aliasUser.placeholder = "username (optional — the alias fills the email)";
aliasUser.style.cssText = genUser.style.cssText;
const aliasBtn = document.createElement("button");
aliasBtn.style.cssText = "width:auto;margin:0;padding:6px 10px;font-size:0.8rem;";
aliasBtn.textContent = "✨ Alias & save";
aliasBtn.onclick = generateAliasAndSave;
aliasRow.append(aliasUser, aliasBtn);
document.getElementById("vault").appendChild(aliasRow);
// The refresh hook: the sheet's open re-evaluates the alias row.
const _origOpen = openSheet;
openSheet = async function () {
  await _origOpen.apply(this, arguments);
  refreshAliasRow();
};

(async () => {
  if (!(await gateOrRun())) return;
  if (!store) {
    log("The repo is configured but not sealed yet — sync once to build the store.");
    return;
  }
  try { await openSheet(); }
  catch (e) { log("the sheet failed: " + (e && e.message || e)); }
})();
