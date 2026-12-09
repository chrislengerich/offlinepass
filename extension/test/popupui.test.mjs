/**
 * THE POPUP UI's STRUCTURAL CONTRACT (the full mode's growth): every
 * getElementById the popup's scripts reference resolves in the page
 * (the missing id = the runtime ReferenceError — the measured class of
 * break), the paste-only furniture carries the .pasteonly class (the
 * modes' separation can't silently regress), and the classic globals
 * the full mode needs (LpListUI, LpWrap, LpQrft, jsQR, qrcode) are
 * actually loaded by the page's script tags.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const ext = (f) => readFileSync(path.join(here, "..", f), "utf8");

const html = ext("popup.html");
const htmlIds = new Set([...html.matchAll(/id="([^"]+)"/g)].map((m) => m[1]));
// The dynamically created overlays (the touch prompt, the PIN modal,
// the reader pick) reference themselves post-create — not the page's.
const DYNAMIC = new Set(["touchOverlay"]);

test("every getElementById in the popup's scripts resolves in the page", () => {
  const missing = [];
  for (const f of ["popup.js", "popupfull.js"]) {
    const src = ext(f);
    for (const m of src.matchAll(/getElementById\("([^"]+)"\)/g)) {
      if (!htmlIds.has(m[1]) && !DYNAMIC.has(m[1])) missing.push(f + ": #" + m[1]);
    }
  }
  assert.deepEqual(missing, [],
    "the scripts reference ids the page does not have: " + missing.join(", "));
});

test("the paste-only furniture carries .pasteonly (the modes' separation)", () => {
  for (const id of ["btn_scan", "pairbtns"]) {
    const tag = html.match(new RegExp('id="' + id + '"([^>]*)'));
    assert.ok(tag, "the element #" + id + " exists");
    assert.ok(tag[1].includes("pasteonly"),
      "#" + id + " must carry the pasteonly class (the full mode hides it)");
  }
  // THE DEVICE ROWS ARE NOT PASTEONLY: they PARK into the Setup's
  // paste-keys section in the full mode (the Android's Setup → Paste
  // devices) — their visibility is the parking's, not the mode's.
  for (const id of ["dev", "devlist"]) {
    const tag = html.match(new RegExp('id="' + id + '"([^>]*)'));
    assert.ok(tag && !tag[1].includes("pasteonly"),
      "#" + id + " must NOT carry pasteonly — it parks into the Setup");
  }
});

test("the device rows park into the Setup's paste-keys section", () => {
  assert.ok(htmlIds.has("setup_pastekeys"), "the Setup needs #setup_pastekeys");
  const full = ext("popupfull.js");
  const m = full.match(/const PARKED = \{([^}]*)\}/);
  assert.ok(m, "the parking map exists");
  for (const pair of ['"logsrow": "setup_shared"', '"lnk_docs": "setup_shared"',
    '"dev": "setup_pastekeys"', '"devlist": "setup_pastekeys"']) {
    assert.ok(m[1].includes(pair), "the parking map names " + pair);
  }
  const popupSrc = ext("popup.js");
  assert.ok(!popupSrc.includes("devBox.className"),
    "the device row's classes must never be clobbered — classList only " +
    "(the measured: the className assignment wiped the mode's hidden)");
  // THE PAIRING ALWAYS OFFERED in the paste mode: the device count
  // never hides the pair buttons again (the re-pair/add + the restore
  // stay reachable while paired — the Android's Paste devices shape).
  assert.ok(!popupSrc.includes('pairbtns.classList.toggle("hidden", devices.length'),
    "the pair buttons must not hide once a key pairs");
  assert.ok(popupSrc.includes("function setMode(") &&
    popupSrc.includes('addEventListener("lp-set-mode"'),
    "the mode's single write path + the Setup's return-path listener");
  // THE BLOCK GROUPS: the pair actions sit between the device rows and
  // the scan button (the paste keys block, one place).
  const devlistIdx = html.indexOf('id="devlist"');
  const pairIdx = html.indexOf('id="pairbtns"');
  const scanIdx = html.indexOf('id="btn_scan"');
  assert.ok(devlistIdx < pairIdx && pairIdx < scanIdx,
    "the paste keys block: the rows, then the pair actions, then the scan");
});

test("the Setup's paste keys route back to the paste surface", () => {
  const pasteIdx = html.indexOf('id="setup_pastekeys"');
  const gotoIdx = html.indexOf('id="btn_goto_paste"');
  const cardIdx = html.indexOf("The card &amp; the diagnostics");
  assert.ok(gotoIdx > pasteIdx && gotoIdx < cardIdx,
    "the 'Open the paste mode' action sits in the paste-keys section");
  const full = ext("popupfull.js");
  assert.ok(full.includes('dispatchEvent(new CustomEvent("lp-set-mode"'),
    "the full module asks for the mode through the event (the one-directional seam)");
});

test("the full mode's views exist and start hidden", () => {
  for (const id of ["detail", "addentry", "exppick", "importsec", "qrscan"]) {
    const tag = html.match(new RegExp('id="' + id + '"([^>]*)'));
    assert.ok(tag, "the view #" + id + " exists");
    assert.ok(tag[1].includes("hidden"),
      "#" + id + " must start hidden (the list is the landing view)");
  }
});

test("the classic globals the full mode needs are loaded by the page", () => {
  for (const src of ["lib/listui.js", "lib/wrap.js", "vendor/mlkem.js",
    "lib/qrft.js", "lib/qrcode.js", "lib/jsQR.js",
    "lib/match.js", "lib/store.js"]) {
    assert.ok(html.includes('src="' + src + '"'),
      "popup.html must load " + src + " (the full mode's views use its global)");
  }
});

test("the sort chip and the action row exist (the list's full-mode affordances)", () => {
  for (const id of ["btn_sort", "btn_addentry",
    "vaultsearch", "vaultlist", "vault_head"]) {
    assert.ok(htmlIds.has(id), "the list needs #" + id);
  }
  // THE LIST STAYS PURE: the export/import live in the Setup tab's
  // "The vault's data" section (the administrative surface) — the
  // vault's slice (up to the add-entry's comment) carries neither.
  const vaultSlice = html.slice(html.indexOf('id="vault"'),
    html.indexOf("<!-- THE ADD ENTRY"));
  assert.ok(vaultSlice.includes("btn_addentry"), "the list keeps Add entry");
  for (const gone of ["btn_export", "btn_import"]) {
    assert.ok(!vaultSlice.includes(gone),
      "#" + gone + " left the list — it lives in the Setup tab now");
  }
  const setupIdx = html.indexOf('id="setup"');
  for (const id of ["btn_export", "btn_import"]) {
    assert.ok(html.indexOf('id="' + id + '"') > setupIdx,
      "#" + id + " sits in the Setup section");
  }
});

test("the self-test LIVES in Setup (no parking); the parked rows stay shared", () => {
  const setupIdx = html.indexOf('id="setup"');
  const dangerIdx = html.indexOf('id="btn_forget_store"');
  const testIdx = html.indexOf('id="btn_test"');
  assert.ok(testIdx > setupIdx && testIdx < dangerIdx,
    "the self-test button sits in the Setup's card & diagnostics block");
  const full = ext("popupfull.js");
  assert.ok(!full.includes('["btn_test"'),
    "the self-test must not ride the parking list — it lives in the Setup");
  for (const id of ["logsrow", "lnk_docs"]) {
    assert.ok(full.includes('"' + id + '"'),
      "the still-shared #" + id + " keeps its parking");
  }
});

test("the .hidden inputs inside the .view sections hide for real", () => {
  // The CSS order beats the class: .view input { display:block }
  // out-specifies .hidden { display:none } — a class-hidden input in a
  // view must carry the inline display:none (the file picker's shape)
  // or it shows on the page.
  for (const m of html.matchAll(/<input\b[^>]*>/g)) {
    const tag = m[0];
    if (tag.includes('class="') && tag.match(/class="[^"]*\bhidden\b/)) {
      assert.ok(/style="[^"]*display:\s*none/.test(tag),
        "a class-hidden input must carry the inline display:none: " + tag);
    }
  }
});

test("no duplicate ids in the popup page", () => {
  const all = [...html.matchAll(/id="([^"]+)"/g)].map((m) => m[1]);
  const dupes = all.filter((id, i) => all.indexOf(id) !== i);
  assert.deepEqual(dupes, [], "the duplicate ids: " + dupes.join(", "));
});

test("the ⚡/✨ rows are gone — their flow folded into the Add Entry form", () => {
  const full = ext("popupfull.js");
  for (const gone of ["Generate & save", "Alias & save", "genrow", "aliasrow",
    "generateAndSave", "generateAliasAndSave", "btn_add_fill", "Save & fill",
    "saveAdd(fillAfter"]) {
    assert.ok(!full.includes(gone) && !html.includes(gone),
      `the '${gone}' must not survive — the form carries the single Save, ` +
      "the fill happens by picking the entry or the detail's Fill");
  }
  for (const id of ["btn_add_save", "btn_sl_alias"]) {
    assert.ok(htmlIds.has(id), "the add form needs #" + id);
  }
  // THE SL LINK'S PLACE: under the email field, before the Username
  // label (the Android's TextButton shape — not a button in the row).
  const emailIdx = html.indexOf('id="a_email"');
  const aliasIdx = html.indexOf('id="btn_sl_alias"');
  const userLabelIdx = html.indexOf('id="a_user"');
  assert.ok(aliasIdx > emailIdx && aliasIdx < userLabelIdx,
    "the SimpleLogin link sits under the email field");
  assert.ok(html.includes('class="linkbtn hidden"'),
    "the alias control is the link-style button (the .linkbtn), not a row box");
  assert.ok(html.includes("Generate the email with SimpleLogin"),
    "the link says what it generates");
});

test("the pages brand offlinepass (the manifest's name — the window's title)", () => {
  for (const f of ["popup.html", "pair.html", "scan.html", "selftest.html",
    "app.html", "onboard.html"]) {
    const page = ext(f);
    assert.ok(!page.includes("linuxpass"),
      f + " still carries the stale 'linuxpass' branding");
    assert.ok(page.includes("<title>offlinepass"), f + " titles offlinepass");
  }
  const manifest = JSON.parse(readFileSync(
    path.join(here, "../manifest.json"), "utf8"));
  assert.equal(manifest.name, "offlinepass");
});

test("the id rules' hidden guards: every display-bearing id carries the compound hidden", () => {
  // THE SPECIFICITY FIGHT (the measured: the tabs showed in the paste
  // mode — the id's display:flex beats .hidden regardless of the
  // order): an id selector that sets display MUST have the
  // id.hidden compound rule beside it.
  assert.ok(html.includes("#fulltabs.hidden { display: none; }"),
    "#fulltabs's display:flex needs the #fulltabs.hidden guard");
});

test("the Setup tab exists: the sub-nav, the sync's surface, the danger zone", () => {
  for (const id of ["fulltabs", "btn_tab_vault", "btn_tab_setup", "setup",
    "s_remote", "s_pat", "btn_sync_now", "btn_rerun_setup",
    "setup_shared", "btn_forget_store"]) {
    assert.ok(htmlIds.has(id), "the setup surface needs #" + id);
  }
  const tag = html.match(/id="setup"([^>]*)/);
  assert.ok(tag[1].includes("hidden"), "the setup view starts hidden");
  const tabs = html.match(/id="fulltabs"([^>]*)/);
  assert.ok(tabs[1].includes("hidden"), "the sub-nav rides the full mode only");
  const full = ext("popupfull.js");
  assert.ok(!full.includes("Sync the vault (fetch + seal)"),
    "the dynamic sync button left the list — the Setup's static one replaces it");
  assert.ok(full.includes("parkShared"), "the shared rows park into the Setup");
});

test("the manifest keeps NO default_popup (the recreate's guard)", () => {
  const manifest = JSON.parse(readFileSync(
    path.join(here, "../manifest.json"), "utf8"));
  assert.ok(!manifest.action?.default_popup,
    "a default_popup would silently bypass the bg's onClicked routing AND " +
    "the surface ledger — the toolbar's window behavior dies with it");
  assert.ok(manifest.action?.default_title, "the action keeps its title");
});

test("the danger zone's wipe scope is exactly the local state's triple", () => {
  const full = ext("popupfull.js");
  const m = full.match(/chrome\.storage\.local\.remove\(\[([^\]]*)\]\)/);
  assert.ok(m, "the forget's remove call exists");
  const keys = m[1].split(",").map((k) => k.trim().replaceAll('"', ""));
  assert.deepEqual(keys, ["STORE_KEY", "url", "token"],
    "the forget dies: the sealed store, the repo config, the PAT — " +
    "nothing more (the settings ride), nothing less (the cache must go)");
});

test("the mode-sized windows: the switch resizes, the creates match, the version rides", () => {
  const popupSrc = ext("popup.js");
  assert.ok(popupSrc.includes("chrome.windows.update(w.id, size)"),
    "the mode switch resizes the live popup window (the scan-menu's 320px " +
    "window clipped the full mode's vault)");
  assert.ok(popupSrc.includes('{ width: 560, height: 720 }') &&
    popupSrc.includes('{ width: 320, height: 600 }'),
    "the two window shapes pinned: the full's vault, the paste's pairing");
  const bg = readFileSync(path.join(here, "../bg.js"), "utf8");
  assert.ok(bg.includes('store.mode === "full"') && bg.includes("{ width: 320, height: 600 }"),
    "the bg's create sizes popup.html by the resolved mode");
  const scan = readFileSync(path.join(here, "../scan.js"), "utf8");
  assert.ok(scan.includes("width: 320, height: 600"),
    "the scan's menu popup opens at the paste's size (the 460 clipped)");
  // THE STALE-COPY TRIPWIRE: the behavior changes ride a manifest bump —
  // the user's loaded copy must be identifiable (the In-Flight Lock's
  // convention; the recreate's second report was a stale copy).
  const manifest = JSON.parse(readFileSync(
    path.join(here, "../manifest.json"), "utf8"));
  const [, minor, patch] = manifest.version.split(".").map(Number);
  assert.ok(minor > 1 || patch >= 15,
    `the manifest version (${manifest.version}) must ride the recent ` +
    "behavior changes — bump it when the reload matters");
});

test("the park's restore walks REVERSED and never throws across parents", () => {
  // THE MEASURED: the adjacent parked pair (dev, then devlist) walked
  // FORWARD — dev's remembered sibling was the still-parked devlist
  // (the insert landed back in the Setup container) and devlist's was
  // the BODY's pairbtns (the cross-parent insertBefore → the
  // DOMException that killed the whole mode switch mid-flight — the
  // Setup view stayed open over the paste surface).
  const full = ext("popupfull.js");
  const park = full.match(/function parkShared\(intoSetup\) \{([\s\S]*?)\n\}/);
  assert.ok(park, "parkShared exists");
  assert.ok(park[1].includes(".reverse()"),
    "the restore walks the parked map REVERSED (the later siblings settle first)");
  assert.ok(park[1].includes("sib.parentNode === document.body"),
    "each insert verifies the reference node sits in the home (the body)");
  assert.ok(park[1].includes("catch"),
    "each insert falls back to the append — the restore never throws");
  const listener = full.match(/addEventListener\("lp-mode-change", \(e\) => \{([\s\S]*?)\}\);/);
  assert.ok(listener && listener[1].includes("try { parkShared"),
    "the mode switch's cleanup survives a park failure (the views close, " +
    "the secrets die — the switch must always complete)");
});

test("renderList carries no stray identifier (the renamed-parameter class)", () => {
  // THE MEASURED TWICE: the commit-2 rewrite dropped `const q` but left
  // TWO bare references — the empty-state line (caught, pinned) and the
  // HEAD line (masked behind the null-manifest crash until that fix
  // landed, then it threw on EVERY render). The whole function's body
  // is pinned identifier-clean now.
  const full = ext("popupfull.js");
  const fn = full.match(/function renderList\(query = ""\) \{([\s\S]*?)\n\}/);
  assert.ok(fn, "renderList exists");
  const strays = [...fn[1].matchAll(/(^|[^a-zA-Z0-9_.'"\-])q([^a-zA-Z0-9_']|$)/g)];
  assert.deepEqual(strays.map((m) => m.index), [],
    "the bare 'q' reference(s) at offsets " + strays.map((m) => m.index) +
    " — the parameter is 'query'");
  assert.ok(fn[1].includes("query.trim() ? `Matches"),
    "the head line keys off the query like the empty state does");
});

test("the surface's close releases the card (the deterministic exit path)", () => {
  // THE MEASURED: the visibilitychange on a window's CLOSE is
  // unreliable — the Connector app stayed enabled after the exit. The
  // worker already knows the surface's death (the ledger's onRemoved).
  const bg = readFileSync(path.join(here, "../bg.js"), "utf8");
  assert.ok(bg.includes("function releaseCard()"),
    "the shared gate factored (the setting's off = held; the default = the release)");
  const chain = bg.match(/onRemoved[\s\S]*?pruneSurface\(chrome, windowId\)([\s\S]*?)\}\);/);
  assert.ok(chain && chain[1].includes("releaseCard()"),
    "the onRemoved → the ledger's prune → the release (the deterministic path)");
  assert.ok(!/pruneSurface\(chrome, windowId\)\.catch\(\(e\) => \{[\s\S]*?prune failed/.test(bg),
    "the old fire-and-forget prune (no release decision) is gone");
  // The message path keeps its gate (the hide/focus-loss cases).
  assert.ok(bg.includes('msg.type === "release-card"'),
    "the dying page's message path stays (the two paths cover each other)");
});

test("the disable VERIFIES and RETRIES (the inconsistent-release's fix)", () => {
  // THE MEASURED: the single setEnabled landed only when the
  // Connector's own worker idled — the live SCard session the popup's
  // sheet left open deferred the disable, a coin flip at exit time.
  // THE SETTING'S GATE REMOVED (the envelope made it moot): the
  // release ALWAYS disables now.
  const bg = readFileSync(path.join(here, "../bg.js"), "utf8");
  const fn = bg.match(/async function disableConnectorWithRetry\(\) \{([\s\S]*?)\n\}/);
  assert.ok(fn, "the verify-then-retry disable exists");
  assert.ok(fn[1].includes("connectorEnabled()"),
    "every attempt VERIFIES via the enabled probe");
  assert.ok(fn[1].includes("setTimeout(r, 600)"),
    "the retry waits (600ms — the app's idle window)");
  assert.ok(fn[1].includes("released ✓") && fn[1].includes("THE RELEASE EXHAUSTED"),
    "the diag names both outcomes — the console shows what the app did");
  assert.ok(!bg.includes("autoReleaseCard"),
    "the release-toggle's setting is GONE (the envelope made the gate moot)");
  assert.ok(!bg.includes("import("),
    "no dynamic import in the worker (the measured ban)");
  assert.ok(bg.includes('msg.type === "release-card"'),
    "the dying page's message path stays (the safety net)");
});

test("the worker bans the dynamic import (the release's fatal throw)", () => {
  // THE MEASURED: import() is DISALLOWED on ServiceWorkerGlobalScope —
  // the release's dynamic import threw EVERY time ("import() is
  // disallowed…"), so the Connector's disable never landed from the
  // worker (the ledger's onRemoved path AND the dying page's message
  // path BOTH died on it; the user's worker log named it verbatim).
  // Static imports ride the worker's module evaluation fine.
  const bg = readFileSync(path.join(here, "../bg.js"), "utf8");
  assert.ok(!bg.includes("import("),
    "bg.js must never use the dynamic import() — it throws in the " +
    "service worker; use the static import");
  assert.ok(bg.includes('import { setConnectorEnabled, connectorEnabled }'),
    "the release's management surface arrives via the static import");
});

test("the host permissions carry no codeload (the narrowed surface)", () => {
  const manifest = JSON.parse(readFileSync(
    path.join(here, "../manifest.json"), "utf8"));
  const hosts = manifest.host_permissions.join(" ");
  assert.ok(!hosts.includes("codeload"),
    "codeload.github.com serves the archive downloads nothing fetches");
});

test("the Setup's SimpleLogin section: the state line, the a/b/c hint, the Link/Relink", () => {
  for (const id of ["s_sl", "sl_key", "btn_sl_link"]) {
    assert.ok(htmlIds.has(id), "the Setup's SimpleLogin needs #" + id);
  }
  assert.ok(html.includes("app.simplelogin.io/dashboard/api_key"),
    "the a/b/c hint links the API key's dashboard page");
  assert.ok(ext("popupfull.js").includes('slEntry ? "Relink SimpleLogin"'),
    "the button's label flips with the linked state (the Android's Link/Relink)");
});

test("THE CONNECTOR'S ENVELOPE (the user's design: the default DISABLED)", () => {
  // The enable ONLY around the card requests; the disable UNCONDITIONAL
  // (even on the callback's throw); the exit's release = the safety net.
  const transport = readFileSync(path.join(here, "../card/transport.js"), "utf8");
  const env = transport.match(/export async function withConnector\(fn, log = \(\) => \{\}, opener = openTransport\) \{([\s\S]*?)\n\}/);
  assert.ok(env, "withConnector exists in the transport layer");
  assert.ok(env[1].includes("connectorEnabled()"),
    "the enable only when actually disabled");
  assert.ok(env[1].includes("connectorAvailable()"),
    "the readiness probe guards the listener's startup race");
  const finallyIdx = env[1].indexOf("finally");
  assert.ok(finallyIdx > -1 && env[1].indexOf("setConnectorEnabled(false)", finallyIdx) > -1,
    "the disable rides the finally — unconditional");
  assert.ok(env[1].includes("await fn(await opener(log))"),
    "the callback receives the opened transport (the injected opener)");
  // The popup's flows ride the envelope; the per-flow releases are GONE.
  const full = ext("popupfull.js");
  assert.ok(full.includes("async function withCard(fn)"),
    "the popup's withCard wraps the connector's envelope");
  assert.ok(!full.includes("releaseConnector") && !full.includes("ensureCard"),
    "the per-flow ensure/release pair is GONE (the envelope owns the lifecycle)");
  assert.ok(!full.includes("autoReleaseCard"),
    "the toggle's setting left the popup too");
});

test("the card layer's APDU surface (the source-level whitelist)", () => {
  // The literals in openpgp.js: the verify = the USER's 0x82 flavor
  // ONLY (the admin's 0x83 burned an attempt once — the measured);
  // the keygen/reset/sign/lifecycle INSs never appear.
  const src = readFileSync(path.join(here, "../card/openpgp.js"), "utf8");
  assert.ok(src.includes("0x00, 0x20, 0x00, 0x82"),
    "the PW1's user verify (the decrypt-capable P2=0x82) present");
  assert.ok(!src.includes("0x00, 0x20, 0x00, 0x83"),
    "the ADMIN's verify slot (0x83) NEVER appears");
  assert.ok(!/0x00,\s*0x47\b/.test(src), "no key-generation INS");
  assert.ok(!/0x00,\s*0x24\b/.test(src), "no reset-retry-counter INS");
  assert.ok(!src.includes("0x2a, 0x9e"), "no PSO:SIGN");
  assert.ok(!/0x00,\s*0xe4\b|0x00,\s*0x44\b/.test(src),
    "no terminate/activate lifecycle INS");
});

test("the sync holds the envelope (the documented tradeoff)", () => {
  const full = ext("popupfull.js");
  const sync = full.match(/async function syncNow\(\) \{[\s\S]*?\n\}/);
  assert.ok(sync && sync[0].includes("withCard"),
    "syncNow's whole body rides the envelope (the git's fetch/push " +
    "interleave the card's decrypts inside syncVault)");
  const vaultWrite = full.match(/async function vaultWrite\(mutate\) \{([\s\S]*?)\n\}/);
  assert.ok(vaultWrite && vaultWrite[1].includes("withCard"),
    "vaultWrite's decrypt rides the envelope");
  // THE SPLIT'S SHAPE: the persistEnvelope OUTSIDE the envelope's
  // callback (the connector's free during the network).
  assert.ok(vaultWrite[1].indexOf("withCard") < vaultWrite[1].indexOf("persistEnvelope"),
    "the network phase runs after the envelope's close");
});

test("the boot's park self-heals (the storage-callback's race)", () => {
  // THE MEASURED ("sometimes the paste keys show at the top of the
  // full mode"): the storage callback's applyMode may fire BEFORE the
  // deferred module evaluates — the boot's lp-mode-change dispatches
  // into the void (no listener yet) and the park never ran. The
  // module's own evaluation self-heals off the body's fullmode class
  // (the APPLIED mode's ground truth — both orders covered).
  const full = ext("popupfull.js");
  assert.ok(full.includes(
    'if (document.body.classList.contains("fullmode")) parkShared(true);'),
    "the module's evaluation self-heals the missed boot event");
});

test("the full's arrival lands on the mode's home (the tab/view agreement)", () => {
  // THE MEASURED (full → Setup → paste → full): the paste's sojourn
  // left the setup tab's "on" (the paint lives in showView, which the
  // mode switches bypass) — the full's arrival showed the vault under
  // a highlighted SETUP tab. The listener's full branch lands on the
  // mode's home explicitly (the vault list + the vault tab's paint).
  const full = ext("popupfull.js");
  const listener = full.match(/addEventListener\("lp-mode-change", \(e\) => \{([\s\S]*?)\}\);/);
  assert.ok(listener, "the mode-change listener exists");
  assert.ok(listener[1].includes("showView(null);"),
    "the full's arrival = showView(null) — the tab's paint and the " +
    "vault's visibility agree");
});
