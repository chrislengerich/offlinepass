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
  for (const id of ["dev", "devlist", "btn_scan", "pairbtns"]) {
    const tag = html.match(new RegExp('id="' + id + '"([^>]*)'));
    assert.ok(tag, "the element #" + id + " exists");
    assert.ok(tag[1].includes("pasteonly"),
      "#" + id + " must carry the pasteonly class (the full mode hides it)");
  }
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
  for (const id of ["releaserow", "lnk_docs"]) {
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
    "generateAndSave", "generateAliasAndSave"]) {
    assert.ok(!full.includes(gone),
      `popupfull.js must not carry the list row's '${gone}' — it lives in the Add Entry form now`);
  }
  for (const id of ["btn_add_fill", "btn_add_save", "btn_sl_alias"]) {
    assert.ok(htmlIds.has(id), "the add form needs #" + id);
  }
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
