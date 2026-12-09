/**
 * lib/sealstore.js — THE SEALED STORE (the full mode's device-local
 * vault cache, derived from the repo at each sync, never synced):
 *
 *   manifest — ALL entries' public metadata (uuid/name/username/urls/
 *              email/modifyTime) as ONE OpenPGP message to the card's
 *              DEC recipients. One push → the whole manifest in memory
 *              (the sheet's site filter runs there).
 *   secrets[uuid] — the item's password/note/totpUri as its OWN OpenPGP
 *              message. One push = exactly the selected item.
 *   pat      — the fine-grained PAT, sealed the same way (a push to
 *              unwrap at sync).
 *
 * NO plaintext metadata at rest (only the entry count leaks); NO KEK;
 * the card = the only key. The blobs travel base64 in
 * chrome.storage.local (the JSON-safe). The tombstoned entries are
 * dropped at the re-seal (the same filter the list applies).
 */
import * as openpgp from "./openpgp.mjs";
import { decryptWithCard } from "../card/decrypt.js";

export const STORE_KEY = "sealedStore";

function toB64(u8) {
  let s = "";
  for (const b of u8) s += String.fromCharCode(b);
  return btoa(s);
}
function fromB64(s) {
  const bin = atob(s);
  const u8 = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
  return u8;
}

/** The item's two halves — the PUBLIC metadata (the manifest carries
 *  it) and the SECRET view (the per-item blob carries it). The split
 *  the at-rest guarantee enforces: a leak of one half is not a leak of
 *  the other. */
export function splitItem(raw) {
  const meta = raw.data?.metadata ?? {};
  const content = raw.data?.content ?? {};
  return {
    meta: {
      uuid: meta.itemUuid,
      name: meta.name ?? "",
      username: content.itemUsername ?? "",
      email: content.itemEmail ?? "",
      urls: Array.isArray(content.urls) ? content.urls : [],
      modifyTime: content.modifyTime ?? 0,
      // THE TOTP MARKER (the Android's ⏱): the boolean rides the PUBLIC
      // metadata — the presence, never the secret — so the list shows
      // the marker (and the detail's live code) with zero card ops.
      totp: !!content.totpUri,
    },
    secret: {
      password: content.password ?? "",
      note: meta.note ?? "",
      totpUri: content.totpUri ?? "",
    },
  };
}

async function sealJson(obj, recipients) {
  const msg = await openpgp.createMessage({
    binary: new TextEncoder().encode(JSON.stringify(obj)),
  });
  const sealed = await openpgp.encrypt({
    message: msg, encryptionKeys: recipients, format: "binary",
  });
  return toB64(sealed);
}

async function unsealJson(b64, card, log) {
  const result = await decryptWithCard(fromB64(b64), card, log);
  return JSON.parse(new TextDecoder().decode(result.data));
}

/** THE MANIFEST'S SOURCE (the refresh's core, extracted from the
 *  popup): the decrypted envelope → the metadata metas (the tombstones
 *  filtered, the splitItem's public half). The popup's refreshManifest
 *  writes this into the session's cache; the tests pin the filter. */
export function manifestFromEnv(env) {
  const deleted = env?.deletedItemUuids || [];
  return (env?.vaults?.local?.items || [])
    .filter((it) => !deleted.includes(it.data?.metadata?.itemUuid))
    .map((it) => splitItem(it).meta);
}

/** The re-seal: the decrypted vault (the parsed envelope) → the store
 *  object. The encryption = the recipients' PUBLIC keys — no card ops
 *  (the pushes happened for the full decrypt already). */
export async function sealStore(env, recipients) {
  const deleted = env.deletedItemUuids || [];
  const items = (env.vaults?.local?.items || [])
    .filter((it) => !deleted.includes(it.data?.metadata?.itemUuid));
  const manifest = [];
  const secrets = {};
  for (const raw of items) {
    const { meta, secret } = splitItem(raw);
    if (!meta.uuid) continue;
    manifest.push(meta);
    secrets[meta.uuid] = await sealJson(secret, recipients);
  }
  return { v: 1, manifest: await sealJson(manifest, recipients), secrets };
}

/** The PAT's seal/unwrap — the same recipients, the same shape (a push
 *  to unwrap at sync; the plaintext in memory during the push only). */
export async function sealPat(pat, recipients) {
  return { pat: await sealJson({ pat }, recipients) };
}

// -- chrome.storage.local (the JSON-safe persistence) ----------------------

export async function loadStore() {
  const o = await chrome.storage.local.get(STORE_KEY);
  return o[STORE_KEY] || null;
}

export async function saveStore(store) {
  await chrome.storage.local.set({ [STORE_KEY]: store });
}

// -- the unwraps (each = exactly one card decrypt op) ----------------------

export async function unsealManifest(store, card, log) {
  return unsealJson(store.manifest, card, log);
}

export async function unsealSecret(store, uuid, card, log) {
  const b = store.secrets?.[uuid];
  if (!b) return null;
  return unsealJson(b, card, log);
}

export async function unsealPat(store, card, log) {
  return (await unsealJson(store.pat, card, log)).pat;
}
