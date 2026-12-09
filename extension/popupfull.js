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
  unsealManifest, unsealSecret, unsealPat,
  manifestFromEnv, STORE_KEY } from "./lib/sealstore.js";
import { createSession } from "./lib/sealsession.js";
import { findUpsertTarget, applyEdits, newLoginItem,
  findSimpleLoginEntry, findSimpleLoginRawItem } from "./vault.js";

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

// (THE SETTING'S TOGGLE REMOVED — the user's call: the envelope design
// disables the Connector around EVERY request, so the exit's release
// is a safety net with nothing to configure.)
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

/** THE CARD REQUEST ENVELOPE (the user's design: the Connector app
 *  DISABLED BY DEFAULT — even with the popup open — enabled ONLY
 *  around the actual card requests, disabled immediately after; the
 *  container's pcscd interleaves between ANY two requests). The card
 *  remembers its PW1 verification ACROSS the envelopes (the card
 *  hardware's state — the lazy verify in decrypt.js) — the PIN asks
 *  once per card-power-session, never per request. The exit's
 *  releaseCard (the ledger's onRemoved) = the idempotent safety net. */
async function withCard(fn) {
  const { withConnector } = await import("./card/transport.js");
  return withConnector(async (transport) => {
    const { OpenPgpCard } = await import("./card/openpgp.js");
    const card = new OpenPgpCard(transport);
    await card.select();
    return fn(card);
  }, log);
}

async function pageHostOf() {
  if (tabId == null) return null;
  try {
    const tab = await chrome.tabs.get(tabId);
    return window.LpMatch.hostOf(tab.url || "");
  } catch (e) { return null; }
}

/** THE ONBOARD'S SPAWN (the ledger-tracked): the guided-setup window
 *  joins the surfaces ledger so the toolbar SURFACES it instead of
 *  spawning another window over it. */
async function openOnboard() {
  const q = tabId != null ? "?tab=" + tabId : "";
  const create = () => chrome.windows.create({ url: "onboard.html" + q,
    type: "normal", width: 560, height: 800, focused: true });
  try {
    const { trackSurface } = await import("./lib/route.js");
    const created = await create();
    await trackSurface(chrome, created, "onboard.html");
  } catch (e) {
    create(); // the storage seam broke — the spawn still serves
  }
}

/** The setup gate: no sealed store AND no repo config = the first run —
 *  the GUIDED onboarding (the Android GetStarted's shape: the repo →
 *  the key → the sync+seal), not the app page's power surface. The
 *  paste-dependent conversion paths are GONE (the modes separated):
 *  the full mode sets up on its own — the repo + the key + the sync —
 *  and a paste-mode user migrating here runs the same guided flow
 *  (the phone's config paste no longer bridges; the scan window's
 *  bootstrap handler stays for the paste mode but nothing in the full
 *  mode opens it). */
async function gateOrRun() {
  store = await loadStore();
  const { url, token } = await chrome.storage.local.get(["url", "token"]);
  if (!store && !(url && token)) {
    // THE STATE 0: the guided onboarding (the manual repo+PAT path).
    vaultHead.textContent = "Full mode — needs its first setup:";
    const btn = document.createElement("button");
    btn.textContent = "Set up full mode (the guided flow)";
    btn.onclick = async () => {
      await openOnboard();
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
    btn.onclick = async () => {
      await openOnboard();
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
  session = await withCard(async (card) => {
    log("Touch the security key (the vault manifest)…");
    const s = createSession(store, card, log);
    await s.ensureManifest();
    return s;
  });
  pageHost = await pageHostOf();
  log(`the manifest: ${session.manifest.length} entries`);
  renderList();
  // THE SEARCH: the stub-content filter (the name/username/urls — the
  // Android's rule; the full content = the per-item unlock). The
  // re-render runs off the session-cached manifest — zero card ops.
  // THE ONCE GUARD: syncNow's openSheet re-runs here — a second
  // listener would render N times per keystroke.
  const search = document.getElementById("vaultsearch");
  if (!search.dataset.bound) {
    search.dataset.bound = "1";
    search.addEventListener("input", () => renderList(search.value));
  }
}

/** THE LIST'S RENDER: the site-ranked, filtered, count-headed — the
 *  rules live in lib/listui.js (the pure, the tested): the all-words
 *  search (the name/username/email/urls — the note is sealed, the
 *  search stays metadata-only), the site-match-first when a host is
 *  captured and the query empty, the name ascending, the modified
 *  tiebreak on the chip's ask. The re-render runs off the session-
 *  cached manifest — zero card ops. */
let sortByModified = false;

function renderList(query = "") {
  // THE NULL-MANIFEST GUARD: the session exists BEFORE its manifest —
  // createSession's cache stays null until the ensureManifest touch
  // settles; any renderList in that window (the Vault tab's click, the
  // showView's return) must see an empty list, not null.length.
  const manifest = session?.manifest || [];
  const rows = window.LpListUI.order(manifest,
    { query, pageHost, sortByModified, match: window.LpMatch });

  vaultList.textContent = "";
  let inMatched = false;
  for (const { entry, hit } of rows) {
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
    // THE TWO-LINE ROW: the name — identity on the first, the modified
    // stamp + the ⏱ marker (the PUBLIC boolean — never the URI) on the
    // second — the Android's supporting text.
    const line1 = document.createElement("div");
    line1.textContent = entry.name + (entry.username ? " — " + entry.username : "");
    const line2 = document.createElement("div");
    line2.style.cssText = "font-size:0.68rem;color:#8b93a3;font-weight:normal;";
    const stamp = window.LpListUI.modifiedText(entry.modifyTime);
    line2.textContent = (stamp ? "Modified " + stamp : "") +
      (entry.totp ? (stamp ? "  ·  ⏱" : "⏱") : "");
    row.append(line1, line2);
    row.onclick = () => pick(entry);
    const editBtn = document.createElement("button");
    editBtn.className = "secondary";
    editBtn.style.cssText = "width:34px;margin:0;padding:6px 0;";
    editBtn.title = "Details";
    editBtn.textContent = "✎";
    editBtn.onclick = () => openDetail(entry);
    rowWrap.append(row, editBtn);
    vaultList.append(rowWrap);
  }
  if (!rows.length) {
    const none = document.createElement("div");
    none.className = "sechead";
    none.textContent = query.trim() ? `No entries match "${query.trim()}".`
      : "The vault is empty.";
    vaultList.append(none);
  }
  const n = manifest.length;
  vaultHead.textContent = (query.trim() ? `Matches (${rows.length})` :
    (pageHost ? `The vault for ${pageHost}` : "The vault")) +
    ` — ${n} entries:`;
}

// THE SORT CHIP: the persisted toggle (the Android's pref) — the name
// ascending by default, the modified-newest tiebreak when on.
{
  const btn = document.getElementById("btn_sort");
  chrome.storage.local.get("sortByModified", (v) => {
    sortByModified = v.sortByModified === true;
    paintSort();
  });
  function paintSort() {
    btn.textContent = sortByModified ? "Modified ↓" : "Name only";
  }
  btn.addEventListener("click", () => {
    sortByModified = !sortByModified;
    chrome.storage.local.set({ sortByModified });
    paintSort();
    const search = document.getElementById("vaultsearch");
    renderList(search ? search.value : "");
  });
}

/** PUSH 2: the picked entry's secret decrypt → the fill → the wipe. */
async function pick(entry) {
  try {
    // THE ENVELOPE: the enable → the secret's unwrap → the disable —
    // the fill's tab-messaging runs OUTSIDE it (the connector's free
    // during the network). The card's swap rides inside (the session's
    // captured transport dies with every envelope's disable — the
    // fresh card per request, the session's setCard).
    const sec = await withCard(async (card) => {
      session.setCard(card);
      log("Touch the security key (the fill)…");
      return session.secretFor(entry.uuid);
    });
    if (!sec) throw new Error("the entry's secret missing in the store");
    const res = await window.__lpFillTab(sec.password, entry.username, tabId);
    log(`filled (${res.count} password field(s))`);
    // THE WIPE: the value is used and gone — the session never kept it,
    // and the local reference dies with this closure.
    setTimeout(() => { log(""); }, 4000);
  } catch (e) {
    log("the fill failed: " + (e && e.message || e));
  }
}

/** THE SYNC: the repo fetch/merge/push (the sealed PAT) → the re-seal
 *  into the manifest + the per-item secrets. THE ENVELOPE HOLDS ACROSS
 *  THE WHOLE SYNC (the git's fetch/push interleave the card's decrypts
 *  inside syncVault — splitting would mean restructuring the merge;
 *  the hold = the sync's duration, the user-intent moment — the
 *  container's pcscd waits it out). */
async function syncNow() {
  try {
    await withCard(async (card) => {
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
      const result = await (await import("./card/decrypt.js")).decryptWithCard(bytes, card, log);
      const env = JSON.parse(new TextDecoder().decode(result.data));
      const recipients = await (await import("./git.js")).recipientKeys(
        new window.LightningFS("offlinepass-fs"), REPO_DIR);
      const sealed = await sealStore(env, recipients);
      if (!sealed.pat && pat) Object.assign(sealed, await sealPat(pat, recipients));
      await saveStore(sealed);
      store = sealed;
      session = null; // the fresh store = the fresh session
      log(`synced (rev ${out.rev}) — touch to open the sheet`);
    });
    // THE LANDING: the sync leaves the Setup tab — the vault list is
    // the main view, and the fresh manifest needs its touch.
    showView(null);
    await openSheet();
    paintSetup(); // the PAT's state may have changed (the legacy's migration)
  } catch (e) {
    log("the sync failed: " + (e && e.message || e));
  }
}


/** THE VAULT WRITE (the one shape every mutation shares): the ENVELOPE
 *  (the repo file's decrypt + the PAT's unwrap — one enable) → the
 *  caller's mutate (it may return a REPLACEMENT env — the
 *  union-merge's shape) → the re-encrypt/commit/push OUTSIDE the
 *  envelope (the connector's free during the network) → the re-seal
 *  (no pushes — the public-key encrypts) → the store saved, the
 *  session's manifest patched in place (no extra touch). Returns
 *  { env, out }. */
async function vaultWrite(mutate) {
  const { env: fresh, pat } = await withCard(async (card) => {
    log("Decrypting the vault (a touch)…");
    const bytes = await new window.LightningFS("offlinepass-fs")
      .promises.readFile(REPO_DIR + "/" + VAULT_PATH);
    const { decryptWithCard } = await import("./card/decrypt.js");
    const result = await decryptWithCard(bytes, card, log);
    const env = JSON.parse(new TextDecoder().decode(result.data));
    const pat = store.pat ? await unsealPat(store, card, log) : null;
    return { env, pat };
  });
  const next = (await mutate(fresh)) || fresh;
  log("Re-encrypting + committing…");
  const { persistEnvelope, recipientKeys } = await import("./git.js");
  const fsp = new window.LightningFS("offlinepass-fs");
  const recipients = await recipientKeys(fsp.promises ?? fsp, REPO_DIR);
  const legacy = pat ? null
    : ((await chrome.storage.local.get("token")).token || null);
  const out = await persistEnvelope({ env: next, recipients,
    httpUrl: (await chrome.storage.local.get("url")).url,
    token: pat || legacy, onLog: log });
  const sealed = await sealStore(next, recipients);
  if (store.pat) Object.assign(sealed, { pat: store.pat });
  else if (legacy) Object.assign(sealed, await sealPat(legacy, recipients));
  await saveStore(sealed);
  store = sealed;
  refreshManifest(next);
  return { env: next, out };
}

/** THE MANIFEST'S PATCH (the write's tail): the session's cached
 *  manifest rebuilt from the fresh env's metadata — the adds, the
 *  edits, the deletes land in the list with zero card ops (the
 *  metadata is in memory; the secrets re-sealed under the same
 *  recipients). */
function refreshManifest(env) {
  if (!session || !session.manifest) return;
  const metas = manifestFromEnv(env);
  session.manifest.length = 0;
  session.manifest.push(...metas);
}

/** THE DELETE ENTRY (the detail's Delete; the vaultWrite carries the
 *  touches): the item removed + the tombstone recorded (the sync
 *  merge's delete semantics). */
async function deleteEntry(entry) {
  if (!window.confirm("Delete '" + entry.name + "' permanently?")) return;
  try {
    const { out } = await vaultWrite((env) => {
      env.vaults.local.items = (env.vaults.local.items || []).filter((x) =>
        x.data.metadata.itemUuid !== entry.uuid);
      env.deletedItemUuids = env.deletedItemUuids || [];
      env.deletedItemUuids.push(entry.uuid);
    });
    log((out.pushed ? "Deleted + pushed ✓" : "Deleted ✓ (the local commit)"));
    closeDetail();
  } catch (e) {
    log("the delete failed: " + (e && e.message || e));
  }
}

// -- THE VIEW COORDINATION --------------------------------------------------
// ONE view at a time: opening a view hides the list (and any open
// view); closing returns to the list. The scan surface carries a
// RETURN target — the TOTP's scan goes back to the detail, the
// import's back to the import screen, the export's to the list.

const vaultSec = document.getElementById("vault");
const viewSecs = {
  detail: document.getElementById("detail"),
  addentry: document.getElementById("addentry"),
  qrscan: document.getElementById("qrscan"),
  exppick: document.getElementById("exppick"),
  importsec: document.getElementById("importsec"),
  setup: document.getElementById("setup"),
};
let scanReturnTo = null;

function showView(id) {
  for (const [k, sec] of Object.entries(viewSecs))
    sec.classList.toggle("hidden", k !== id);
  vaultSec.classList.toggle("hidden", id != null);
  // THE TABS' PAINT: the Setup tab carries the highlight only while the
  // setup view is open; every other view (and the list) = the Vault tab.
  const setup = id === "setup";
  document.getElementById("btn_tab_vault").classList.toggle("on", !setup);
  document.getElementById("btn_tab_setup").classList.toggle("on", setup);
  if (id == null) renderList(document.getElementById("vaultsearch").value);
}

// THE SHARED ROWS' PARKING: the map form — each row names its Setup
// home. The release toggle + the logs and the docs link live at the
// body's bottom for the paste mode; THE PASTE KEYS (the paired device
// list + the Forget — the Android's Setup → Paste devices) park into
// their own section. The SAME nodes move (the single wiring), the
// original slots remembered for the restore. The self-test does NOT
// park: it LIVES in the Setup (the diagnostics are the administrative
// surface's business; the paste mode reaches it via the mode bar's
// Full tab).
const PARKED = {
  "logsrow": "setup_shared",
  "lnk_docs": "setup_shared",
  "dev": "setup_pastekeys",
  "devlist": "setup_pastekeys",
};
const parkedAt = new Map();

function parkShared(intoSetup) {
  if (intoSetup && !parkedAt.size) {
    for (const [id, hostId] of Object.entries(PARKED)) {
      const el = document.getElementById(id);
      parkedAt.set(el, el.nextSibling);
      document.getElementById(hostId).appendChild(el);
    }
  } else if (!intoSetup && parkedAt.size) {
    // THE REVERSE RESTORE (the measured: the adjacent parked pair — dev
    // then devlist — threw the restore: walking FORWARD, dev's
    // remembered sibling was the still-parked devlist (the insert
    // landed back in the Setup container), and devlist's remembered
    // sibling was the BODY's pairbtns — an insertBefore across parents,
    // the DOMException that killed the whole mode switch mid-flight).
    // Reversing settles the later siblings first; each insert verifies
    // the reference node sits in the BODY (the home) and falls back to
    // the append when it doesn't.
    const entries = [...parkedAt.entries()].reverse();
    for (const [el, sib] of entries) {
      try {
        if (sib && sib.parentNode === document.body) {
          document.body.insertBefore(el, sib);
        } else {
          document.body.appendChild(el);
        }
      } catch (e) {
        document.body.appendChild(el);
      }
    }
    parkedAt.clear();
  }
}

/** THE MODE SWITCH'S CLEANUP: the paste mode's arrival closes every
 *  full-mode view — the editor's plaintext dies with them (the
 *  detail's revealed secrets, the add's generated password) — and the
 *  shared rows unpark. THE GUARD: the park's failure (the DOM's
 *  oddities) must never block the switch's cleanup — the views close
 *  and the secrets die even if a restore stumbles (the measured: the
 *  park's throw left the Setup view open over the paste surface). The
 *  FULL mode's arrival parks and touches nothing else (the mode's
 *  owner just showed the list — hiding it here was the
 *  boot-in-full-mode bug). popup.js fires the event with the mode; the
 *  seam stays one-directional. */
window.addEventListener("lp-mode-change", (e) => {
  try { parkShared(e.detail?.mode === "full"); }
  catch (err) { console.error("[offlinepass] the park failed:", err); }
  if (e.detail?.mode === "full") {
    // THE TABS' STATE (the user's report: full → Setup → paste → full
    // kept the setup tab highlighted over the vault screen): the
    // paint lives in showView, which the mode switches bypass — the
    // paste's sojourn left the setup tab's "on" (invisible while the
    // tabs hid in paste). The full's arrival lands on the MODE'S HOME
    // explicitly: the vault list, the vault tab's highlight (the
    // views were already closed by the paste's cleanup — no cross-
    // mode view state to preserve).
    showView(null);
    return;
  }
  stopDetTotp();
  dEls.d_pass.value = "";
  dEls.d_note.value = "";
  dEls.d_totp.value = "";
  setPassVisible(false);
  aEls.a_pass.value = "";
  for (const sec of Object.values(viewSecs)) sec.classList.add("hidden");
  vaultSec.classList.add("hidden"); // the paste mode's owner keeps it hidden
});

// THE BOOT'S SELF-HEAL: the storage callback's applyMode may fire
// BEFORE this module evaluates (the script's defer vs the storage's
// IPC — the race the "sometimes the paste keys show at the top" was):
// the boot's lp-mode-change dispatches into the void, no listener
// yet, and the park never runs. The body's fullmode class is the
// APPLIED mode's ground truth — the module's own evaluation parks
// when the full's already applied. The later events ride the
// listener; the missed boot event heals HERE (both orders covered).
if (document.body.classList.contains("fullmode")) parkShared(true);

// -- THE DETAIL VIEW (the Android's EntryDetailScreen) ----------------------
// The PUBLIC half (the manifest meta) fills the fields instantly; the
// SECRET half (the password, the note, the TOTP URI) arrives with ONE
// touch via the session's per-item unwrap. The view holds the secrets
// in the DOM while open (the editor's nature — the Android's detail
// does the same); closing clears them. The save rides the vaultWrite.

const dEls = {};
for (const id of ["det_title", "d_name", "d_user", "d_email", "d_urls",
    "d_pass", "d_note", "d_totp", "d_totp_code"])
  dEls[id] = document.getElementById(id);

let detEntry = null;      // the manifest meta being edited
let detTotpTimer = null;
let detShowPw = false;

function setPassVisible(on) {
  detShowPw = on;
  dEls.d_pass.type = on ? "text" : "password";
  document.getElementById("btn_pass_show").textContent = on ? "Hide" : "Show";
}

function stopDetTotp() {
  if (detTotpTimer) { clearInterval(detTotpTimer); detTotpTimer = null; }
  dEls.d_totp_code.textContent = "";
}

/** THE LIVE CODE (the LpWrap's RFC 6238 — the scan window's same
 *  helper): the 1s tick, the countdown beside the code. */
function startDetTotp() {
  stopDetTotp();
  const uri = dEls.d_totp.value.trim();
  if (!uri) return;
  const tick = async () => {
    let r = null;
    try { r = await window.LpWrap.totp(uri); } catch (e) { r = null; }
    dEls.d_totp_code.textContent = r
      ? r.code + " · " + r.secondsLeft + "s"
      : (uri.startsWith("otpauth://") ? "(the non-SHA1 params — copy the URI)" : "");
  };
  tick();
  detTotpTimer = setInterval(tick, 1000);
}

function closeDetail() {
  stopDetTotp();
  // THE SECRET'S CLEARING: the editor's plaintext dies with the view.
  dEls.d_pass.value = "";
  dEls.d_note.value = "";
  dEls.d_totp.value = "";
  setPassVisible(false);
  detEntry = null;
  showView(null);
}

async function openDetail(entry) {
  detEntry = entry;
  dEls.det_title.textContent = entry.name || "(untitled)";
  dEls.d_name.value = entry.name || "";
  dEls.d_user.value = entry.username || "";
  dEls.d_email.value = entry.email || "";
  dEls.d_urls.value = (entry.urls || []).join(", ");
  dEls.d_pass.value = "";
  dEls.d_note.value = "";
  dEls.d_totp.value = "";
  setPassVisible(false);
  showView("detail");
  // THE SECRET HALF: one touch — the Android's gated key. THE ENVELOPE:
  // the enable → the unwrap → the disable.
  try {
    const sec = await withCard(async (card) => {
      session.setCard(card);
      log("Touch the security key (the entry's secrets)…");
      return session.secretFor(entry.uuid);
    });
    if (!sec) throw new Error("the entry's secret missing in the store");
    dEls.d_pass.value = sec.password || "";
    dEls.d_note.value = sec.note || "";
    dEls.d_totp.value = sec.totpUri || "";
    startDetTotp();
    log("the secrets revealed — they clear when the view closes");
  } catch (e) {
    log("the reveal failed: " + (e && e.message || e));
  }
}

/** THE SAVE: the edits applied to the raw item (the metadata AND the
 *  secret halves), the modifyTime = now (the LWW), the vaultWrite's
 *  commit+push+re-seal. */
async function saveDetail() {
  if (!detEntry) return;
  try {
    const edits = {
      name: dEls.d_name.value.trim(),
      username: dEls.d_user.value,
      email: dEls.d_email.value,
      urls: dEls.d_urls.value.split(",").map((u) => u.trim()).filter(Boolean),
      password: dEls.d_pass.value,
      note: dEls.d_note.value,
      totpUri: dEls.d_totp.value.trim(),
    };
    const { out } = await vaultWrite((env) => {
      const target = (env.vaults.local.items || []).find((x) =>
        x.data.metadata.itemUuid === detEntry.uuid);
      if (!target) throw new Error("the entry not found in the vault");
      applyEdits(target, edits);
    });
    log((out.pushed ? "Saved + pushed ✓" : "Saved ✓ (the local commit)"));
    closeDetail();
  } catch (e) {
    log("the save failed: " + (e && e.message || e));
  }
}

/** THE FILL FROM THE DETAIL: the password's already revealed in the
 *  field — no second touch (the same trust moment, reused). */
async function fillFromDetail() {
  try {
    const res = await window.__lpFillTab(dEls.d_pass.value,
      dEls.d_user.value, tabId);
    log(`filled (${res.count} password field(s))`);
  } catch (e) {
    log("the fill failed: " + (e && e.message || e));
  }
}

async function copyField(label, value) {
  if (!value) { log(label + " is blank — nothing to copy"); return; }
  try { await navigator.clipboard.writeText(value); log(label + " copied"); }
  catch (e) { log("the copy failed: " + (e && e.message || e)); }
}

document.getElementById("btn_det_back").addEventListener("click", closeDetail);
document.getElementById("btn_det_save").addEventListener("click", saveDetail);
document.getElementById("btn_det_del").addEventListener("click",
  () => { if (detEntry) deleteEntry(detEntry); });
document.getElementById("btn_det_fill").addEventListener("click", fillFromDetail);
document.getElementById("btn_pass_show").addEventListener("click",
  () => setPassVisible(!detShowPw));
document.getElementById("btn_det_regen").addEventListener("click", () => {
  dEls.d_pass.value = window.LpListUI.genPassword();
  setPassVisible(true);
});
document.getElementById("d_copy_user").addEventListener("click",
  () => copyField("Username", dEls.d_user.value));
document.getElementById("d_copy_email").addEventListener("click",
  () => copyField("Email", dEls.d_email.value));
document.getElementById("d_copy_pass").addEventListener("click",
  () => copyField("Password", dEls.d_pass.value));
dEls.d_totp.addEventListener("input", () => {
  if (dEls.d_totp.value.trim()) startDetTotp(); else stopDetTotp();
});

// -- THE ADD ENTRY (the Android's AddEntryScreen) ---------------------------
// The password starts GENERATED and VISIBLE (the Android's defaults);
// the save rides the site+identity upsert — a same-site same-identity
// entry UPDATES (the changed password on the same login = the update),
// matching the ⚡ row's rule.

const aEls = {};
for (const id of ["a_url", "a_email", "a_user", "a_pass", "a_note"])
  aEls[id] = document.getElementById(id);
let addShowPw = true;

function addPwVisible(on) {
  addShowPw = on;
  aEls.a_pass.type = on ? "text" : "password";
  document.getElementById("btn_a_show").textContent = on ? "Hide" : "Show";
}

function openAdd() {
  aEls.a_url.value = pageHost ? "https://" + pageHost : "";
  aEls.a_email.value = "";
  aEls.a_user.value = "";
  aEls.a_pass.value = window.LpListUI.genPassword();
  aEls.a_note.value = "";
  addPwVisible(true);
  // THE SL LINK (the Android's ONE predicate over the manifest): the
  // linked check = the metadata scan — no touch (the same rule the ✨
  // alias row used). NOT LINKED = the honest reason in the log: the
  // item must carry the app.simplelogin.io URL (the phone's link flow
  // writes it; the older/manual items may lack it — edit the item's
  // URL on the phone and sync).
  const slEntry = findSimpleLoginEntry(session?.manifest);
  document.getElementById("btn_sl_alias").classList.toggle("hidden", !slEntry);
  if (!slEntry) {
    log("SimpleLogin: not linked — no vault item carries the " +
      "app.simplelogin.io URL (the phone's link flow writes it; edit " +
      "the SL item's URL on the phone and sync to link here).");
  }
  showView("addentry");
}

function closeAdd() {
  // THE SECRET'S CLEARING: the generated (or typed) password dies here.
  aEls.a_pass.value = "";
  addPwVisible(true);
  showView(null);
}

async function saveAdd() {
  try {
    const url = aEls.a_url.value.trim();
    if (!url) { log("the URL is required"); return; }
    const host = window.LpMatch.hostOf(url) || url;
    const { upsertItem } = await import("./vault.js");
    const newItem = newLoginItem({
      name: host,
      username: aEls.a_user.value,
      email: aEls.a_email.value.trim(),
      password: aEls.a_pass.value,
      urls: [url],
      note: aEls.a_note.value,
    });
    let existing = null;
    const { out } = await vaultWrite((env) => {
      existing = findUpsertTarget(env, newItem, window.LpMatch.hostOf);
      if (existing) newItem.data.metadata.itemUuid = existing.data.metadata.itemUuid;
      upsertItem(env, newItem);
    });
    log((existing ? "Updated" : "Saved") +
      (out.pushed ? " + pushed ✓" : " ✓ (the local commit)"));
    closeAdd();
  } catch (e) {
    log("the save failed: " + (e && e.message || e));
  }
}

/** THE REAL SIMPLELOGIN ALIAS (the Android's AddEntry's shape): the
 *  URL's host names the alias; the SL item's key = one touch; the
 *  created alias lands in the EMAIL field (the delivery target — the
 *  Android's measured miss, respected here). */
async function createAddAlias() {
  const btn = document.getElementById("btn_sl_alias");
  try {
    const url = aEls.a_url.value.trim();
    if (!url) throw new Error("the URL first — the alias names the site's domain");
    const host = window.LpMatch.hostOf(url);
    const slEntry = findSimpleLoginEntry(session?.manifest);
    if (!slEntry) throw new Error("SimpleLogin is not linked — no vault " +
      "item carries the app.simplelogin.io URL");
    btn.textContent = "Creating…";
    log("Decrypting the SimpleLogin key (a touch)…");
    const slSec = await withCard(async (card) => {
      session.setCard(card);
      return session.secretFor(slEntry.uuid);
    });
    const apiKey = slSec?.password;
    if (!apiKey) throw new Error("the SimpleLogin key is blank");
    const { createSlChain } = await import("./lib/slchain.js");
    const alias = await createSlChain().createAlias(apiKey, host);
    aEls.a_email.value = alias;
    log(`The alias created: ${alias} — it rides the email field`);
  } catch (e) {
    log("the alias failed: " + (e && e.message || e));
  } finally {
    btn.textContent = "✨ SimpleLogin alias";
  }
}

document.getElementById("btn_addentry").addEventListener("click", openAdd);
document.getElementById("btn_add_back").addEventListener("click", closeAdd);
document.getElementById("btn_add_save").addEventListener("click", saveAdd);
document.getElementById("btn_a_show").addEventListener("click",
  () => addPwVisible(!addShowPw));
document.getElementById("btn_a_regen").addEventListener("click",
  () => { aEls.a_pass.value = window.LpListUI.genPassword(); addPwVisible(true); });
document.getElementById("btn_sl_alias").addEventListener("click", createAddAlias);

// -- THE SCAN SURFACE (the camera + the canvas; the modes route here) -------
// The TOTP enrollment now; the export's render and the QRFT's import
// join with their views.

const scanVideo = document.getElementById("scan_video");
const scanCanvas = document.getElementById("scan_canvas");
const scanStatus = document.getElementById("scan_status");
let scanAbort = null;

function openScan(title, returnTo = null) {
  document.getElementById("scan_title").textContent = title;
  scanVideo.classList.remove("hidden");
  scanCanvas.classList.add("hidden");
  scanStatus.textContent = "starting the camera…";
  scanReturnTo = returnTo;
  showView("qrscan");
}

function closeScan() {
  if (scanAbort) { scanAbort.abort(); scanAbort = null; }
  showView(scanReturnTo);
  scanReturnTo = null;
}

document.getElementById("btn_scan_back").addEventListener("click", closeScan);

/** THE TOTP ENROLLMENT (the Android's raw-QR scan rule): the scanned
 *  URI PRE-FILLS the detail's field — it never saves alone; the Save
 *  commits it after the review (the live code confirms it decodes). */
async function enrollTotpScan() {
  if (!detEntry) return;
  openScan("Scan the TOTP QR (an otpauth:// code)", "detail");
  try {
    const { scanSingleQr } = await import("./qrft-both.js");
    const text = await scanSingleQr(scanVideo,
      (s) => { scanStatus.textContent = s; }, scanAbort.signal);
    closeScan();
    if (!text.startsWith("otpauth://")) {
      log("not an otpauth:// QR — nothing enrolled");
      return;
    }
    dEls.d_totp.value = text;
    startDetTotp();
    log("the URI scanned — review it, then Save");
  } catch (e) {
    if (String(e && e.message).includes("cancelled")) {
      scanStatus.textContent = "cancelled";
      return;
    }
    closeScan();
    log("the scan failed: " + (e && e.message || e));
  }
}

document.getElementById("btn_totp_scan").addEventListener("click", enrollTotpScan);

// -- THE EXPORT PICKER (the Android's ExportPickScreen) ---------------------
// The selection rides the manifest's metadata — no touch to pick. The
// render = ONE full-vault decrypt (a touch) and the selected items'
// FULL data (the secrets included — the QRFT export IS the secret's
// transfer) shaped by LpListUI.exportPayload (single = the object, the
// multi = the array), then the frames loop onto the canvas.

const expList = document.getElementById("explist");
const expPicked = new Set();

function openExport() {
  // THE SHEET'S GATE: the picker renders off the session's cached
  // manifest — without the push-1 touch it would be a silent empty
  // list; the honest line names the touch instead.
  if (!session?.manifest) {
    log("the vault's sheet isn't open — the export needs the manifest (a touch); reopen the vault tab");
    return;
  }
  expPicked.clear();
  renderExpList();
  showView("exppick");
}

function renderExpList() {
  const manifest = session?.manifest || [];
  expList.textContent = "";
  for (const entry of manifest) {
    const row = document.createElement("label");
    row.className = "exrow";
    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.checked = expPicked.has(entry.uuid);
    chk.onchange = () => {
      if (chk.checked) expPicked.add(entry.uuid);
      else expPicked.delete(entry.uuid);
      paintExpCount();
    };
    const label = document.createElement("span");
    label.textContent = entry.name +
      (entry.username ? " — " + entry.username : "");
    row.append(chk, label);
    expList.append(row);
  }
  paintExpCount();
}

function paintExpCount() {
  const n = session?.manifest?.length || 0;
  document.getElementById("exp_count").textContent = expPicked.size
    ? `${expPicked.size} of ${n} selected` : `Nothing selected (${n} entries)`;
  const btn = document.getElementById("btn_exp_render");
  btn.disabled = !expPicked.size;
  btn.textContent = expPicked.size === 1
    ? "Export 1 entry as QRFT" : `Export ${expPicked.size} entries as QRFT`;
}

/** THE RENDER: one touch for the whole selection (the per-item route
 *  would touch N times); the scan surface flips to the canvas half. */
async function renderExport() {
  if (!expPicked.size) return;
  try {
    const uuids = [...expPicked];
    // THE ENVELOPE: the decrypt's touch, then the connector's free for
    // the QR render (the canvas loop's minutes — the card never held).
    const env = await withCard(async (card) => {
      log("Decrypting the vault (a touch)…");
      const bytes = await new window.LightningFS("offlinepass-fs")
        .promises.readFile(REPO_DIR + "/" + VAULT_PATH);
      const { decryptWithCard } = await import("./card/decrypt.js");
      const result = await decryptWithCard(bytes, card, log);
      return JSON.parse(new TextDecoder().decode(result.data));
    });
    const picked = window.LpListUI.pickForExport(env, uuids);
    if (!picked.length) {
      throw new Error("the selected entries vanished from the vault — sync first");
    }
    const payload = window.LpListUI.exportPayload(picked);
    document.getElementById("scan_title").textContent =
      "QRFT — the phone's scanner reads this";
    scanVideo.classList.add("hidden");
    scanCanvas.classList.remove("hidden");
    scanStatus.textContent = "";
    scanReturnTo = null; // the export's done — the back lands on the list
    showView("qrscan");
    const { renderFrames } = await import("./qrft-both.js");
    const n = await renderFrames("offlinepass-export", payload, scanCanvas,
      (s) => { scanStatus.textContent = s; }, 1500);
    log(`the QRFT rendered: ${n} frame(s) — the phone's QRFT import picks it up`);
  } catch (e) {
    log("the export failed: " + (e && e.message || e));
  }
}

document.getElementById("btn_export").addEventListener("click", openExport);
document.getElementById("btn_exp_back").addEventListener("click", () => showView(null));
document.getElementById("btn_exp_all").addEventListener("click", () => {
  for (const m of session?.manifest || []) expPicked.add(m.uuid);
  renderExpList();
});
document.getElementById("btn_exp_clear").addEventListener("click", () => {
  expPicked.clear();
  renderExpList();
});
document.getElementById("btn_exp_render").addEventListener("click", renderExport);

// -- THE IMPORT (the app page's flow, re-hosted on the sealed session) ------
// No autodetection: the format is the explicit choice (Proton / Google),
// the channel explicit too (the USB file / the phone's QRFT scan). The
// whole batch merges in ONE transaction — one decrypt, one union-merge,
// one re-encrypt, one commit, one push (the vaultWrite's shape).

const impFile = document.getElementById("imp_file");
let impFmt = null;        // "proton" | "google"
let impPending = null;    // { items, label } awaiting the confirm

function openImport() {
  impPending = null;
  document.getElementById("imp_summary").classList.add("hidden");
  showView("importsec");
}

function closeImport() {
  impPending = null;
  showView(null);
}

const impParseText = (text, mods) => impFmt === "google"
  ? mods.parseGoogleCsv(text)
  : mods.parseProtonPlaintext(text);

const impLabel = () => impFmt === "google"
  ? "Google Passwords CSV" : "Proton Pass export";

function impChannelUsb() { impFile.click(); }

/** The shared pre-commit: the explicit parse → the provenance notes →
 *  the summary (the confirm runs the ONE commit). */
async function impRun(text, channel) {
  const mods = await import("./formats.js");
  const items = impParseText(text, mods);
  if (items === null) {
    log("not a plaintext " + impLabel() + " — the wrong format picked?");
    return;
  }
  if (!items.length) {
    log("no entries found in the " + impLabel());
    return;
  }
  const label = impLabel() + " (" + channel + ")";
  for (const it of items) mods.appendImportNote(it, label);
  impPending = { items, label };
  document.getElementById("imp_text").textContent =
    `${items.length} entries from the ${label}:\n` +
    items.map((it) =>
      `• ${it.data.metadata.name || "(unnamed)"}` +
      (it.data.content.itemUsername ? ` — ${it.data.content.itemUsername}` : ""))
      .join("\n") +
    `\n\nEach carries: [Imported from ${label} — today]\n` +
    "One commit; the push follows the save.";
  document.getElementById("imp_summary").classList.remove("hidden");
  log(`${items.length} entries staged — review, then Import`);
}

/** THE ONE COMMIT: the union-merge inside the vaultWrite — the fresh
 *  env's rev rides the incoming, the merged envelope persists. */
async function importCommit() {
  if (!impPending) return;
  const { items, label } = impPending;
  impPending = null;
  try {
    const { unionMerge } = await import("./vault.js");
    const { out } = await vaultWrite((env) => {
      const incoming = {
        rev: env.rev ?? 0, deviceId: env.deviceId,
        deletedItemUuids: [], vaults: { local: { items } },
      };
      return unionMerge(env, incoming);
    });
    log(`the import committed — ${items.length} entries, ${label}` +
      (out.pushed ? " + pushed ✓" : " (the local commit — the sync merges)"));
    closeImport();
  } catch (e) {
    log("the import commit failed: " + (e && e.message || e));
  }
}

/** THE QRFT OWN-FORMAT IMPORT: the phone's paste of ITS entries — the
 *  dedupe runs INSIDE the write (the local kept for the existing
 *  uuids), the adds carry the provenance note and the upsert. */
async function qrftImportCommit(payloadText) {
  try {
    const parsed = JSON.parse(payloadText);
    const entries = parsed.entries || parsed.vaults?.local?.items ||
      (parsed.data ? [parsed] : []);
    if (!entries.length) throw new Error("no entries in the payload");
    const { upsertItem } = await import("./vault.js");
    const { appendImportNote } = await import("./formats.js");
    let skipped = [];
    const { out } = await vaultWrite((env) => {
      const pick = window.LpListUI.qrftPick(entries, env);
      skipped = pick.skipped;
      for (const it of pick.add) {
        appendImportNote(it, "QRFT scan (the phone's paste)");
        upsertItem(env, it);
      }
    });
    log(`imported ${entries.length - skipped.length} of ${entries.length}` +
      (skipped.length ? ` — skipped: ${skipped.join(", ")} (the local kept)` : "") +
      (out.pushed ? " + pushed ✓" : " ✓ (the local commit)"));
    closeImport();
  } catch (e) {
    log("the QRFT import failed: " + (e && e.message || e));
  }
}

document.getElementById("btn_import").addEventListener("click", openImport);
document.getElementById("btn_imp_back").addEventListener("click", closeImport);
document.getElementById("btn_imp_proton").addEventListener("click", () => {
  impFmt = "proton"; impChannelUsb();
});
document.getElementById("btn_imp_google").addEventListener("click", () => {
  impFmt = "google"; impChannelUsb();
});
document.getElementById("btn_imp_qrft").addEventListener("click", async () => {
  // THE QRFT OWN-FORMAT ROUTE: straight to the camera — no format step.
  openScan("QRFT import — the phone shows the QR", "importsec");
  try {
    const { cameraImport } = await import("./qrft-both.js");
    const payload = await cameraImport(scanVideo,
      (s) => { scanStatus.textContent = s; }, scanAbort.signal);
    closeScan();
    await qrftImportCommit(payload.text);
  } catch (e) {
    if (String(e && e.message).includes("cancelled")) {
      scanStatus.textContent = "cancelled";
      return;
    }
    closeScan();
    log("the QRFT scan failed: " + (e && e.message || e));
  }
});
impFile.addEventListener("change", async () => {
  try {
    const f = impFile.files[0];
    if (!f) return;
    await impRun(new TextDecoder().decode(
      new Uint8Array(await f.arrayBuffer())), "USB file");
  } catch (e) {
    log("the import failed: " + (e && e.message || e));
  }
  impFile.value = ""; // the re-pick of the same file must fire
});
document.getElementById("btn_imp_confirm").addEventListener("click", importCommit);
document.getElementById("btn_imp_abort").addEventListener("click", () => {
  impPending = null;
  document.getElementById("imp_summary").classList.add("hidden");
});

// -- THE SETUP TAB (the full mode's administrative surface) -----------------

function openSetup() {
  paintSetup();
  showView("setup");
}

/** THE STATE LINES: the repo's url (the git remote — not a secret) and
 *  the PAT's state (sealed = one touch at the sync; legacy = the
 *  storage token that seals at the next sync; none = the setup). */
async function paintSetup() {
  const { url, token } = await chrome.storage.local.get(["url", "token"]);
  document.getElementById("s_remote").textContent = url
    ? "The repo: " + url
    : "No repo configured — the guided setup first.";
  document.getElementById("s_pat").textContent = store?.pat
    ? "The PAT: sealed — one touch unwraps it at the sync."
    : (token
      ? "The PAT: the legacy token rides in storage — it seals at the next sync."
      : "No PAT — the guided setup first.");
  // THE SIMPLELOGIN'S STATE (the free metadata — the linked account's
  // email rides the SL item's meta; the domains come live at the alias
  // time). The button's label flips with the state (the Android's
  // Link/Relink).
  const slEntry = findSimpleLoginEntry(session?.manifest);
  document.getElementById("s_sl").textContent = slEntry
    ? "SimpleLogin: linked (" + (slEntry.email || "the account email") + ")"
    : "SimpleLogin: not linked. The aliases are created on the linked account.";
  document.getElementById("btn_sl_link").textContent =
    slEntry ? "Relink SimpleLogin" : "Link SimpleLogin";
}

/** THE SIMPLELOGIN'S LINK (the Android's linkSimpleLogin port): the
 *  pasted key → the GET /api/user_info VALIDATION (the 401 = the
 *  wrong key, refused by name) → the v5 options' domains → the api
 *  key stores AS A VAULT ITEM (the name "SimpleLogin API", the linked
 *  account's email in the email field, the SL host URL, the domains
 *  note) — the card-encrypted, synced storage the alias features arm
 *  on. The relink = the uuid reuse (the update in place — the merge
 *  propagates it; a removal-without-tombstone would resurrect the old
 *  key on the peer's next sync). */
async function linkSimpleLogin() {
  const keyInput = document.getElementById("sl_key");
  const key = keyInput.value.trim();
  if (!key) { log("the SimpleLogin api key first"); return; }
  log("Verifying the SimpleLogin key…");
  try {
    const { createSlChain } = await import("./lib/slchain.js");
    const sl = createSlChain();
    const info = await sl.userInfo(key);
    const domains = await sl.aliasDomains(key);
    const note = "Created via offlinepass (SimpleLogin)" +
      (domains.length ? "\nSimpleLogin alias domains: " + domains.join(", ") : "");
    const { upsertItem } = await import("./vault.js");
    await vaultWrite((env) => {
      // THE UUID REUSE = THE ENV'S LOOKUP (the freshly decrypted
      // envelope is the authoritative source — the session's cached
      // manifest may be null (the Setup opens before the touch) or
      // stale, and a wrong uuid mints a DUPLICATE SL item whose old
      // key the alias chain might pick up — the same-env rule the
      // saveAdd's findUpsertTarget already follows).
      const slRaw = findSimpleLoginRawItem(env);
      const item = newLoginItem({
        name: "SimpleLogin API",
        email: info.email,
        password: key,
        urls: ["https://app.simplelogin.io"],
        note,
      });
      if (slRaw) item.data.metadata.itemUuid = slRaw.data.metadata.itemUuid;
      upsertItem(env, item);
    });
    log(`SimpleLogin linked (${info.email}) — the api key stores as a vault item.`);
    keyInput.value = "";
    await paintSetup();
  } catch (e) {
    log("SimpleLogin link failed: " + (e && e.message || e));
  }
}

/** THE DANGER ZONE: the local state's forget — the sealed store, the
 *  repo config, the sealed PAT (the store's shape carries it) leave
 *  THIS DEVICE; the vault stays in the repo. The next guided setup
 *  re-clones and re-seals. The confirm names all of it. */
async function forgetStore() {
  if (!window.confirm("Forget the sealed store on this device?\n\n" +
      "The local sealed cache, the repo config and the PAT die here. " +
      "The vault itself stays in the repo — the guided setup re-seals " +
      "on the next run.")) return;
  await chrome.storage.local.remove([STORE_KEY, "url", "token"]);
  store = null;
  session = null;
  log("the store forgotten — the guided setup rebuilds it");
  showView(null);
  await gateOrRun();
}

document.getElementById("btn_tab_vault").addEventListener("click", () => showView(null));
document.getElementById("btn_tab_setup").addEventListener("click", openSetup);
document.getElementById("btn_sync_now").addEventListener("click", syncNow);
document.getElementById("btn_rerun_setup").addEventListener("click", openOnboard);
document.getElementById("btn_forget_store").addEventListener("click", forgetStore);
document.getElementById("btn_sl_link").addEventListener("click", linkSimpleLogin);
document.getElementById("btn_goto_paste").addEventListener("click",
  () => window.dispatchEvent(new CustomEvent("lp-set-mode", { detail: { mode: "paste" } })));

// -- the wiring ------------------------------------------------------------

// (The Add Entry's form carries the single Save — the fill happens by
// picking the entry (the list) or the detail's Fill button; the old
// one-step fill button left with the ⚡ row's fold-back.)

(async () => {
  if (!(await gateOrRun())) return;
  if (!store) {
    log("The repo is configured but not sealed yet — sync once to build the store.");
    return;
  }
  try { await openSheet(); }
  catch (e) { log("the sheet failed: " + (e && e.message || e)); }
})();
