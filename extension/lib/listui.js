/**
 * lib/listui.js — THE FULL MODE'S LIST LOGIC (the pure, the node-
 * testable half of the popup's views): the search, the ordering, the
 * modified stamp, the export payload's shape, the QRFT-import's pick.
 * The DOM half lives in popupfull.js; this module holds the rules so
 * the tests pin them without a browser.
 *
 * THE SEARCH'S SCOPE (the deliberate divergence from the Android's
 * matches()): the manifest carries only the PUBLIC metadata — the note
 * and the password live in the sealed per-item secrets, so the search
 * covers name/username/email/urls and NEVER touches the card. The
 * Android matches the note too (its list runs off the decrypted
 * items); here that would cost a full-vault decrypt per keystroke.
 *
 * The dual shape (the lib/match.js convention): the browser classic
 * script sets window.LpListUI; the node harness requires the same
 * file. LpMatch (the site ranking) arrives as the argument — the
 * injected, not the global, so the tests pass a stub.
 */
(function (g) {
  "use strict";

  /** THE ALL-WORDS MATCH (the Android's ProtonItem.matches port): every
   *  whitespace-split word must appear somewhere in the entry's public
   *  metadata (name, username, email, urls). Case-insensitive. */
  function matches(entry, query) {
    const q = String(query || "").trim().toLowerCase();
    if (!q) return true;
    const hay = [entry.name, entry.username, entry.email,
      ...(entry.urls || [])].map((s) => String(s || "").toLowerCase());
    return q.split(/\s+/).filter(Boolean)
      .every((w) => hay.some((s) => s.includes(w)));
  }

  /**
   * THE ORDER: the site-matched entries first (only when a page host
   * exists AND the query is empty — the search re-ranks globally),
   * then the name ascending; the modified-desc tiebreak joins ONLY
   * when the sort chip asks (the Android's sortByModified rule). Each
   * row = { entry, hit } (hit = the LpMatch tier, 0 = unmatched).
   */
  function order(manifest, opts = {}) {
    const { query = "", pageHost = null, sortByModified = false, match = null } = opts;
    const q = String(query || "").trim().toLowerCase();
    const ranked = (manifest || [])
      .filter((entry) => matches(entry, q))
      .map((entry) => ({
        entry,
        hit: pageHost && !q && match ? match.rank(entry, pageHost) : 0,
      }))
      .sort((a, b) => (b.hit - a.hit) ||
        a.entry.name.localeCompare(b.entry.name) ||
        (sortByModified ? (b.entry.modifyTime - a.entry.modifyTime) : 0));
    return ranked;
  }

  /** The row's modified stamp (the ISO date — locale-free, the test's
   *  pinned shape; modifyTime = seconds since the epoch, 0 = none). */
  function modifiedText(modifyTime) {
    if (!modifyTime) return "";
    return new Date(modifyTime * 1000).toISOString().slice(0, 10);
  }

  /**
   * THE EXPORT PAYLOAD (the Android's ExportPick contract): ONE entry
   * exports as the single Proton item object; SEVERAL export as the
   * JSON ARRAY of Proton item objects — the receiving app's Import-
   * from-QRFT parses both and dedupes. The items = the RAW vault items
   * (the full data — the secrets ride along, deliberately: the QRFT
   * export IS the secret's transfer, the same trust moment the Android's
   * screen shows).
   */
  function exportPayload(items) {
    if (!Array.isArray(items) || !items.length) return null;
    return items.length === 1 ? JSON.stringify(items[0]) : JSON.stringify(items);
  }

  /**
   * THE QRFT IMPORT'S PICK (the app page's dedupe rule, pure): the
   * entries whose uuid the vault already holds are SKIPPED (the local
   * kept — the same rule), the rest ride the upsert. Returns
   * { add: [items], skipped: [names] }.
   */
  function qrftPick(entries, env) {
    const existing = new Set(
      ((env && env.vaults && env.vaults.local && env.vaults.local.items) || [])
        .map((it) => it.data && it.data.metadata && it.data.metadata.itemUuid));
    const deleted = new Set((env && env.deletedItemUuids) || []);
    const add = [], skipped = [];
    for (const it of entries || []) {
      const uuid = it && it.data && it.data.metadata && it.data.metadata.itemUuid;
      if (uuid && existing.has(uuid) && !deleted.has(uuid)) {
        skipped.push(it.data.metadata.name || "(unnamed)");
        continue;
      }
      add.push(it);
    }
    return { add, skipped };
  }

  /**
   * THE EXPORT'S SELECTION (the render's core, extracted from the
   * popup): the checked uuids → the RAW vault items, the tombstoned
   * skipped, the vanished uuids ignored (the sync may have moved them
   * — the honest "the selected entries vanished" is the caller's line).
   */
  function pickForExport(env, uuids) {
    const wanted = new Set(uuids || []);
    const deleted = new Set((env && env.deletedItemUuids) || []);
    return ((env && env.vaults && env.vaults.local && env.vaults.local.items) || [])
      .filter((it) => wanted.has(it.data && it.data.metadata && it.data.metadata.itemUuid) &&
        !deleted.has(it.data && it.data.metadata && it.data.metadata.itemUuid));
  }

  /**
   * THE PASSWORD GEN (the Android's default shape): 16 chars over the
   * letters + the digits — crypto.getRandomValues, no modulo bias
   * correction (62 does not divide 2^32; the skew is ~10^-7 of a bit —
   * the same tradeoff the Android's PasswordGen makes).
   */
  function genPassword() {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const buf = new Uint32Array(16);
    crypto.getRandomValues(buf);
    return Array.from(buf, (v) => alphabet[v % alphabet.length]).join("");
  }

  const api = { matches, order, modifiedText, exportPayload, qrftPick,
    pickForExport, genPassword };
  g.LpListUI = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})((typeof window !== "undefined" ? window : globalThis));
