/**
 * lib/sealsession.js — THE TWO-PUSH SESSION (the sheet's state; the
 * T5/T6 contracts live here):
 *
 *  - the manifest: cached after ONE unwrap (push 1) — a second sheet
 *    open in the same session NEVER re-decrypts it;
 *  - the secrets: ALWAYS a fresh unwrap per pick (push 2) — the session
 *    holds NO secret state at all (the wipe is structural, not a flag);
 *  - the ops counter = the card-touch accounting (the test seam).
 *
 * The store argument = the already-loaded sealed store object
 * (lib/sealstore.js's shape).
 */
import { unsealManifest, unsealSecret } from "./sealstore.js";

export function createSession(store, card, log = () => {}) {
  let manifest = null; // push 1's product — the metadata working set
  let ops = 0;         // the unwrap count (the card-touch accounting)

  return {
    get ops() { return ops; },
    get manifest() { return manifest; },

    /** Push 1 (or the cache): the manifest once per session. */
    async ensureManifest() {
      if (manifest) return manifest;
      manifest = await unsealManifest(store, card, log);
      ops++;
      return manifest;
    },

    /** Push 2: the selected item's secrets — ALWAYS a fresh decrypt.
     *  Returns null for an unknown uuid. The caller fills + drops the
     *  value; the session never retains it. */
    async secretFor(uuid) {
      if (!manifest) throw new Error("the session not opened — the manifest first");
      const s = await unsealSecret(store, uuid, card, log);
      ops++;
      return s;
    },

    /** THE GENERATE'S TAIL: the new entry's metadata joins the cached
     *  manifest in place (the store was re-sealed by the caller — the
     *  cache stays consistent without a re-decrypt touch). */
    addManifestEntry(meta) {
      if (!manifest) return;
      manifest.push(meta);
    },
  };
}
