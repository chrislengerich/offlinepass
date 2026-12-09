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
