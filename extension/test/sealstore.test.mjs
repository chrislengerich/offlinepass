/**
 * THE SEALED STORE's CONTRACTS (T1–T7 of the full-mode test plan): the
 * round-trip, THE AT-REST GUARANTEE (the negative assertions — no
 * plaintext survives in the serialized store), the PAT seal, the push
 * accounting, the structural wipe, and the upsert matrix. The fake
 * card = the software RSA recipient (the same harness the decrypt
 * contract uses); the assertions target the CONTRACTS, not the crypto.
 */
globalThis.self = globalThis;
import { test } from "node:test";
import assert from "node:assert/strict";
import { rsaRecipient, fakeRsaCard, openpgp } from "./fakecard.mjs";
import {
  sealStore, sealPat, splitItem, manifestFromEnv,
  unsealManifest, unsealSecret, unsealPat,
} from "../lib/sealstore.js";
import { createSession } from "../lib/sealsession.js";

const recipient = await rsaRecipient(2048);
const recipients = [recipient.key.publicKey];
const card = fakeRsaCard(recipient, "new");

function vaultEnv(items, rev = 7, deleted = []) {
  return {
    rev,
    deletedItemUuids: deleted,
    vaults: { local: { items } },
  };
}

function item(uuid, name, username, password, urls = ["https://" + name.replace(/\..*/, "") + ".example"]) {
  return {
    data: {
      metadata: { itemUuid: uuid, name, note: "note-for-" + uuid },
      content: { itemUsername: username, password,
        itemEmail: "", urls, modifyTime: 42 },
    },
  };
}

const env = vaultEnv([
  item("u-1", "github.com", "github.flounder533@aleeas.com", "pw-one"),
  item("u-2", "mail.proton.me", "ajsj.nuptials469@aleeas.com", "pw-two",
    ["https://account.proton.me"]),
  item("u-3", "no-secret.example", "", ""),
]);

test("T1 — the sealstore round-trip: the manifest + the per-item secrets", async () => {
  const store = await sealStore(env, recipients);
  assert.ok(store.manifest, "one manifest blob");
  assert.equal(Object.keys(store.secrets).length, 3,
    "one secret blob per item");

  const manifest = await unsealManifest(store, card);
  assert.equal(manifest.length, 3);
  const one = manifest.find((m) => m.uuid === "u-1");
  assert.equal(one.name, "github.com");
  assert.equal(one.username, "github.flounder533@aleeas.com");
  assert.deepEqual(one.urls, ["https://github.example"]);

  const sec = await unsealSecret(store, "u-1", card);
  assert.equal(sec.password, "pw-one");
  assert.equal(sec.note, "note-for-u-1");
});

test("T2 — THE AT-REST GUARANTEE: no plaintext survives in the stored JSON", async () => {
  const store = await sealStore(env, recipients);
  const { sealPat } = await import("../lib/sealstore.js");
  const patStore = { ...store, ...(await sealPat("ghp_finegrained_SECRET", recipients)) };
  const serialized = JSON.stringify(patStore);
  for (const secret of ["github.com", "github.flounder533@aleeas.com",
    "pw-one", "pw-two", "note-for-u-1", "ghp_finegrained_SECRET",
    "mail.proton.me", "ajsj.nuptials469@aleeas.com"]) {
    assert.ok(!serialized.includes(secret),
      `the plaintext '${secret}' must not survive at rest`);
  }
  // The structural shape: the opaque base64 blobs + the uuid keys only.
  const parsed = JSON.parse(serialized);
  assert.ok(parsed.manifest.length > 100, "the manifest = an opaque blob");
  assert.deepEqual(Object.keys(parsed.secrets).sort(), ["u-1", "u-2", "u-3"]);
});

test("T3 — the PAT seal: the unwrap = the PAT; the bytes differ from it", async () => {
  const pat = "github_pat_11AAAA0123_fineGrained";
  const { pat: sealedPat } = await sealPat(pat, recipients);
  assert.ok(!Buffer.from(sealedPat).toString().includes(pat),
    "the sealed blob must not contain the PAT");
  const store = { pat: sealedPat };
  assert.equal(await unsealPat(store, card), pat);
});

test("T4 — the matcher matrix lives in lib/match.js (the same rules as Android)", async () => {
  const { hostOf, hostMatches } = (await import("../lib/match.js")).default ||
    (await import("../lib/match.js"));
  assert.equal(hostOf("https://login.icml.cc/x"), "login.icml.cc");
  assert.equal(hostOf("example.com/x"), "example.com");
  assert.equal(hostOf("https://www.Example.com"), "example.com");
  assert.equal(hostOf("not a url"), null);
  assert.ok(hostMatches("login.icml.cc", "icml.cc"));
  assert.ok(!hostMatches("xicml.cc", "icml.cc"), "the dot-boundary trap");
  assert.ok(!hostMatches("evil-gmail.com", "gmail.com"));
});

test("T5 — the push accounting: the manifest once per session, the secrets per pick", async () => {
  const store = await sealStore(env, recipients);
  const session = createSession(store, card);
  await session.ensureManifest();
  assert.equal(session.ops, 1, "push 1 = exactly one decrypt (the manifest)");
  await session.ensureManifest();
  assert.equal(session.ops, 1, "the re-open does NOT re-decrypt the manifest");

  await session.secretFor("u-1");
  assert.equal(session.ops, 2, "push 2 = exactly one more (the secret)");
  await session.secretFor("u-2");
  assert.equal(session.ops, 3, "a second pick = one more (no manifest re-decrypt)");
  await session.secretFor("u-1");
  assert.equal(session.ops, 4, "the same item re-picked = a fresh decrypt (the wipe's structural counterpart)");
});

test("T6 — the structural wipe: the session holds no secret state", async () => {
  const store = await sealStore(env, recipients);
  const session = createSession(store, card);
  await session.ensureManifest();
  const sec = await session.secretFor("u-1");
  assert.equal(sec.password, "pw-one");
  // The introspection: the session's own surface carries ONLY the
  // manifest metadata + the counters — no password anywhere.
  const surfaced = JSON.stringify(Object.keys(session)) +
    JSON.stringify(session.manifest);
  assert.ok(!surfaced.includes("pw-one"));
});

test("T7 — the upsert matrix (the re-seal applies the tombstones; the split keeps the halves)", async () => {
  // The tombstoned entry drops at the re-seal.
  const envWithTomb = vaultEnv([
    item("u-1", "github.com", "u1@x", "pw"),
    item("u-gone", "gone.example", "", ""),
  ], 8, ["u-gone"]);
  const store = await sealStore(envWithTomb, recipients);
  const manifest = await unsealManifest(store, card);
  assert.deepEqual(manifest.map((m) => m.uuid), ["u-1"],
    "the tombstoned entry is gone from the store");
  assert.equal(store.secrets["u-gone"], undefined);

  // The split: the metadata and the secret halves are INDEPENDENT
  // (the manifest blob alone yields no password material).
  const manifestBlob = store.manifest;
  assert.ok(manifestBlob.length > 50);
  const manifestOnly = { manifest: manifestBlob, secrets: {} };
  const meta = await unsealManifest(manifestOnly, card);
  assert.equal(meta[0].name, "github.com");
  const secretFromManifestOnly = await unsealSecret(manifestOnly, "u-1", card);
  assert.equal(secretFromManifestOnly, null,
    "the metadata blob alone decrypts to no secrets");
});

test("the split helper: the metadata and the secret halves", () => {
  const { meta, secret } = splitItem({
    data: {
      metadata: { itemUuid: "u-9", name: "S", note: "the note" },
      content: { itemUsername: "the-user", itemEmail: "e@x",
        password: "the-pw", urls: ["https://s"], modifyTime: 5 },
    },
  });
  assert.deepEqual(meta, { uuid: "u-9", name: "S", username: "the-user",
    email: "e@x", urls: ["https://s"], modifyTime: 5, totp: false });
  assert.deepEqual(secret, { password: "the-pw", note: "the note", totpUri: "" });
  assert.ok(!JSON.stringify(meta).includes("the-pw"),
    "the metadata half must not carry the secret");
  // THE TOTP MARKER: the presence rides the public metadata (the ⏱);
  // the URI itself stays in the secret half.
  const withTotp = splitItem({
    data: { metadata: { itemUuid: "u-t", name: "T" },
      content: { totpUri: "otpauth://totp/x?secret=ABC" } },
  });
  assert.equal(withTotp.meta.totp, true);
  assert.ok(!JSON.stringify(withTotp.meta).includes("otpauth"),
    "the marker = the boolean, never the URI");
});

test("manifestFromEnv: the tombstones filtered, the totp flag, the mapping", () => {
  const env = vaultEnv([
    item("u-1", "github.com", "ko", "pw-one", ["https://github.example"]),
    { data: { metadata: { itemUuid: "u-t", name: "Totter", note: "" },
      content: { itemUsername: "t", itemEmail: "", password: "pw",
        urls: [], totpUri: "otpauth://totp/x?secret=ABC", modifyTime: 9 } } },
  ], 7, ["u-2"]);
  // The vaultEnv's items lack u-2 — the deleted list still names it; the
  // filter must tolerate both directions.
  env.vaults.local.items.push(item("u-2", "mail.proton.me", "x", "pw-two"));
  const metas = manifestFromEnv(env);
  assert.deepEqual(metas.map((m) => m.uuid), ["u-1", "u-t"],
    "the tombstoned u-2 leaves the manifest");
  const totter = metas.find((m) => m.uuid === "u-t");
  assert.equal(totter.totp, true);
  assert.ok(!JSON.stringify(metas).includes("otpauth"),
    "the metas carry the marker, never the URI");
  assert.ok(!JSON.stringify(metas).includes("pw-one"),
    "the metas are the PUBLIC half — no secrets");
  const one = metas.find((m) => m.uuid === "u-1");
  assert.equal(one.modifyTime, 42);
});

// -- THE SEALING'S CRYPTO CONTRACTS (the audit's round): the integrity
//    invariant, the tamper detection, the multi-recipient sealing, the
//    encoding's edges, the at-rest scan's extension. -----------------------

test("THE INTEGRITY INVARIANT: the manifest's uuids == the secrets' keys, after every seal", async () => {
  // The fresh seal.
  const s1 = await sealStore(env, recipients);
  const m1 = await unsealManifest(s1, card);
  assert.deepEqual(Object.keys(s1.secrets).sort(),
    m1.map((x) => x.uuid).sort(),
    "no orphan secrets, no manifest entry without its blob");

  // The re-seal after the tombstone (the popup's delete path).
  const envDel = vaultEnv([item("u-1", "github.com", "ko", "pw-one")], 9, ["u-2"]);
  envDel.vaults.local.items.push(item("u-2", "mail.proton.me", "x", "pw-two"));
  const s2 = await sealStore(envDel, recipients);
  const m2 = await unsealManifest(s2, card);
  assert.deepEqual(Object.keys(s2.secrets).sort(), m2.map((x) => x.uuid).sort(),
    "the deleted entry's secret blob DIES with the re-seal");
  assert.ok(!s2.secrets["u-2"], "the corpse's blob is gone");
});

test("THE TAMPER DETECTION: a flipped byte in a sealed blob fails LOUDLY, never wrongly", async () => {
  const store = await sealStore(env, recipients);
  // The manifest blob: base64 → bytes → flip one middle byte → back.
  const bin = atob(store.manifest);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  bytes[Math.floor(bytes.length / 2)] ^= 0x40;
  const tampered = { ...store, manifest: btoa(String.fromCharCode(...bytes)) };
  await assert.rejects(
    () => unsealManifest(tampered, card, () => {}),
    (e) => /decrypt|MDC|tag|session|recipient/i.test(e.name + " " + (e.message || "")),
    "the tampered manifest must fail with the integrity error, not yield plaintext");
  // The secret blob: the same treatment.
  const sbin = atob(store.secrets["u-1"]);
  const sbytes = Uint8Array.from(sbin, (c) => c.charCodeAt(0));
  sbytes[3] ^= 0x01;
  const tamperedSecret = { ...store,
    secrets: { ...store.secrets, "u-1": btoa(String.fromCharCode(...sbytes)) } };
  await assert.rejects(
    () => unsealSecret(tamperedSecret, "u-1", card, () => {}),
    (e) => /decrypt|MDC|tag|session|recipient/i.test(e.name + " " + (e.message || "")),
    "the tampered secret must fail, not yield a wrong password");
});

test("THE MULTI-RECIPIENT SEALING: both keys open the same store (the share-vault model)", async () => {
  const second = await rsaRecipient();
  const both = [...recipients, second.key.publicKey];
  const store = await sealStore(env, both);
  // The FIRST key (the fixture's card) opens.
  const m1 = await unsealManifest(store, card);
  assert.equal(m1.length, 3);
  const sec1 = await unsealSecret(store, "u-1", card);
  assert.equal(sec1.password, "pw-one");
  // The SECOND key (its own fake card) opens the SAME blobs.
  const card2 = fakeRsaCard(second, "new");
  const m2 = await unsealManifest(store, card2);
  assert.equal(m2.length, 3);
  const sec2 = await unsealSecret(store, "u-2", card2);
  assert.equal(sec2.password, "pw-two");
  // The PAT rides the same recipients.
  const patStore = { ...store, ...(await sealPat("ghp_shared", both)) };
  assert.equal(await unsealPat(patStore, card2), "ghp_shared",
    "the sealed PAT opens with the second key too");
});

test("THE ENCODING'S EDGES: the high-byte + the astral-plane secrets survive the base64 ride", async () => {
  const weird = vaultEnv([
    item("u-w", "weird.example", "ko", "påsswörd😀 — 0x00-adjacent \u0007 bell"),
  ]);
  const store = await sealStore(weird, recipients);
  const sec = await unsealSecret(store, "u-w", card);
  assert.equal(sec.password, "påsswörd😀 — 0x00-adjacent \u0007 bell",
    "the UTF-8 → base64 → UTF-8 round-trip is lossless");
});

test("THE AT-REST SCAN EXTENDED: the TOTP URIs and the notes never ride the store", async () => {
  const withSecrets = vaultEnv([
    { data: { metadata: { itemUuid: "u-s", name: "Secret-y", note: "the-note-PLAINTEXT" },
      content: { itemUsername: "ko", itemEmail: "", password: "pw-s",
        urls: [], totpUri: "otpauth://totp/x?secret=TOPSECRETBASE32", modifyTime: 1 } } },
  ]);
  const store = await sealStore(withSecrets, recipients);
  const serialized = JSON.stringify(store);
  for (const banned of ["otpauth://", "TOPSECRETBASE32", "the-note-PLAINTEXT", "pw-s"]) {
    assert.ok(!serialized.includes(banned),
      `the at-rest store must not carry '${banned}'`);
  }
  // THE PUBLIC HALF at the object level: the unsealed manifest's metas
  // carry no password, no note, no TOTP URI — only the marker boolean.
  const manifest = await unsealManifest(store, card);
  const meta = manifest[0];
  assert.equal(meta.password, undefined);
  assert.equal(meta.note, undefined);
  assert.equal(meta.totpUri, undefined);
  assert.equal(meta.totp, true, "the marker boolean rides, the URI never");
});

test("THE CARD SWAP COSTS NO TOUCH: setCard is a transport fix, not a decrypt", async () => {
  const store = await sealStore(env, recipients);
  const session = createSession(store, card);
  await session.ensureManifest();
  const opsBefore = session.ops;
  const card2 = fakeRsaCard(recipient, "new");
  session.setCard(card2);
  const sec = await session.secretFor("u-1");
  assert.equal(sec.password, "pw-one");
  assert.equal(session.ops, opsBefore + 1,
    "exactly ONE new op (the secret's unwrap) — the swap added none");
});
