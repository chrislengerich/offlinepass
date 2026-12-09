/**
 * THE VAULT WRITE's CHOREOGRAPHY E2E (the popup's vaultWrite shape —
 * the one shape every full-mode mutation shares): the repo file's
 * decrypt (the fake card) → the mutate → the re-encrypt/commit/push
 * → the re-seal → the session manifest's in-place patch. The
 * chrome-storage seam stays out (the store object travels by arg) —
 * the choreography itself, the touch accounting, the manifest's
 * freshness, the tombstone's merge survival, the PAT's carry-over —
 * all pinned here against the REAL modules (git.js, sealstore.js,
 * sealsession.js, vault.js) and the smart-HTTP fixture.
 */
import "./chromestub.mjs";
import { connectorState, connectorEnabledProbe } from "./chromestub.mjs";
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { rsaRecipient, fakeRsaCard, envelopeTo } from "./fakecard.mjs";
import { sealStore, sealPat, unsealManifest, unsealSecret,
  splitItem, unsealPat } from "../lib/sealstore.js";
import { createSession } from "../lib/sealsession.js";
import { decryptWithCard } from "../card/decrypt.js";
import { withConnector } from "../card/transport.js";
import { OpenPgpCard, setPinPrompt } from "../card/openpgp.js";
import { OpenPgpCardSim } from "./cardsim.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
globalThis.window = globalThis;
globalThis.self = globalThis;
const require = createRequire(import.meta.url);
const git = require("../lib/isogit.umd.min.js");
globalThis.git = git;
globalThis.GitHttp = require("../lib/isogit-http.umd.js").default ||
  require("../lib/isogit-http.umd.js");

const { startSmartHttp, FIXTURE_TOKEN } = await import("./smhttp.mjs");
const { persistEnvelope, recipientKeys } = await import("../git.js");
const { upsertItem, tombstone, unionMerge } = await import("../vault.js");

let server, remoteUrl, root, bare, dir, recipient, card, recipients;
let sim, opener;   // THE CARD SIM (the envelope's transport fixture)

const item = (uuid, name, extra = {}) => ({
  itemId: uuid, shareId: "local", state: 1,
  data: { type: "login",
    metadata: { name, itemUuid: uuid, note: extra.note ?? "" },
    content: { itemUsername: extra.username ?? "u",
      itemEmail: extra.email ?? "", password: extra.password ?? "pw",
      urls: extra.urls ?? [], totpUri: extra.totpUri ?? "",
      modifyTime: extra.modifyTime ?? 1 } } });

before(async () => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "op-vw-"));
  bare = path.join(root, "test.git");
  execFileSync("git", ["init", "--bare", bare]);
  execFileSync("git", ["-C", bare, "config", "http.receivepack", "true"]);
  server = await startSmartHttp(root, 0);
  remoteUrl = server.url;

  recipient = await rsaRecipient();
  recipients = [recipient.key.publicKey];
  card = fakeRsaCard(recipient, "old");

  // The remote's rev 1: two items + the recipient's public key.
  const seed = path.join(root, "seed");
  execFileSync("git", ["clone", "--quiet", bare, seed]);
  fs.mkdirSync(path.join(seed, "state"), { recursive: true });
  fs.mkdirSync(path.join(seed, "keys", "encrypt"), { recursive: true });
  fs.writeFileSync(path.join(seed, "keys/encrypt/test.pub.asc"),
    recipient.key.publicKey.armor());
  fs.writeFileSync(path.join(seed, "state/10.gpg"),
    await envelopeTo([recipient], JSON.stringify({
      rev: 1, deviceId: "seed-dev", deletedItemUuids: [],
      vaults: { local: { items: [
        item("u-1", "GitHub", { username: "ko", password: "pw-one",
          urls: ["https://github.com"], totpUri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP" }),
        item("u-2", "Mail", { username: "alice", password: "pw-two",
          note: "the note" }),
      ] } },
    })));
  execFileSync("git", ["-C", seed, "add", "."]);
  execFileSync("git", ["-C", seed, "-c", "user.name=t", "-c", "user.email=t@t",
    "commit", "-m", "the seed"]);
  execFileSync("git", ["-C", seed, "push", "--quiet", "origin", "main"]);

  dir = path.join(root, "work", "offlinepass");
  fs.mkdirSync(dir, { recursive: true });
  await git.clone({ fs, http: globalThis.GitHttp,
    url: remoteUrl, dir, ref: "main", singleBranch: true, onAuth: () => ({
      username: "x", password: FIXTURE_TOKEN }) });

  // THE CARD SIM (the envelope's transport): the DEC's fingerprint =
  // the ENCRYPTION SUBKEY's (the PKESK's keyid's match — the gate).
  const subkey = recipient.key.privateKey.getKeys()
    .find((k) => k.keyPacket.constructor.name === "SecretSubkeyPacket");
  sim = new OpenPgpCardSim({
    decFingerprint: Uint8Array.from(subkey.keyPacket.getFingerprintBytes()),
    pin: "123456", rsaJwk: recipient.jwk, modulusLen: recipient.modulusLen,
  });
  opener = async () => ({ xfrBlock: (apdu) => sim.xfr(apdu) });
  setPinPrompt(async () => "123456");   // the USER pin (the sim's match)
});

after(() => { try { server.close(); } catch { /* */ } });

const readVaultBytes = () =>
  fs.readFileSync(path.join(dir, "state/10.gpg"));

/** THE VAULTWRITE REPLICA — the popup's choreography (the ENVELOPE's
 *  restructured shape): the decrypt + the PAT's unwrap INSIDE the
 *  connector's envelope (the enabled phase), the re-encrypt/commit/
 *  push OUTSIDE (the DISABLED network — the container's arbitration
 *  promise, asserted at both boundaries). Any drift from popupfull.js's
 *  vaultWrite is a test bug: the two must stay twins. */
async function vaultWrite(store, mutate, { httpUrl = remoteUrl,
    token = FIXTURE_TOKEN } = {}) {
  const { env: fresh, pat } = await withConnector(async (transport) => {
    const card = new OpenPgpCard(transport);
    await card.select();
    assert.equal(await connectorEnabledProbe(), true,
      "the decrypt rides the ENABLED envelope");
    const bytes = readVaultBytes();
    const result = await decryptWithCard(bytes, card, () => {});
    const env = JSON.parse(new TextDecoder().decode(result.data));
    const pat = store.pat ? await unsealPat(store, card, () => {}) : null;
    return { env, pat };
  }, () => {}, opener);
  assert.equal(await connectorEnabledProbe(), false,
    "the persist's push runs with the Connector DISABLED " +
    "(the container's pcscd can interleave)");
  const next = (await mutate(fresh)) || fresh;
  const rkeys = await recipientKeys(fs.promises, dir);
  const out = await persistEnvelope({ env: next, recipients: rkeys,
    fs, repoDir: dir, httpUrl, token, onLog: () => {} });
  const sealed = await sealStore(next, rkeys);
  if (store.pat) Object.assign(sealed, { pat: store.pat });
  else if (token) Object.assign(sealed, await sealPat(token, rkeys));
  return { store: sealed, out, env: next };
}

/** THE MANIFEST PATCH's twin (the popup's refreshManifest). */
function refreshManifest(session, env) {
  if (!session || !session.manifest) return;
  const deleted = env.deletedItemUuids || [];
  const metas = (env.vaults?.local?.items || [])
    .filter((it) => !deleted.includes(it.data?.metadata?.itemUuid))
    .map((it) => splitItem(it).meta);
  session.manifest.length = 0;
  session.manifest.push(...metas);
}

test("the edit's write: the manifest + the secret + the remote all carry it", async () => {
  const store0 = await sealStore(JSON.parse(new TextDecoder().decode(
    (await decryptWithCard(readVaultBytes(), card, () => {})).data)), recipients);

  const { store, out } = await vaultWrite(store0, (env) => {
    const target = env.vaults.local.items.find((x) =>
      x.data.metadata.itemUuid === "u-1");
    target.data.metadata.name = "GitHub Renamed";
    target.data.content.password = "pw-new";
    target.data.content.modifyTime = Math.floor(Date.now() / 1000);
  });

  assert.equal(out.pushed, true, "the push must succeed");

  // THE MANIFEST: the re-sealed store's public half carries the edit.
  const manifest = await unsealManifest(store, card, () => {});
  const one = manifest.find((m) => m.uuid === "u-1");
  assert.equal(one.name, "GitHub Renamed");
  assert.equal(one.totp, true, "the TOTP marker survives the re-seal");

  // THE SECRET: the per-item blob carries the new password.
  const sec = await unsealSecret(store, "u-1", card, () => {});
  assert.equal(sec.password, "pw-new");

  // THE REMOTE: a fresh clone decrypts to the edit (the push landed).
  const checkDir = path.join(root, "check-edit");
  execFileSync("git", ["clone", "--quiet", bare, checkDir]);
  const dec = await decryptWithCard(
    fs.readFileSync(path.join(checkDir, "state/10.gpg")), card, () => {});
  const env = JSON.parse(new TextDecoder().decode(dec.data));
  assert.equal(env.vaults.local.items.find((x) =>
    x.data.metadata.itemUuid === "u-1").data.content.password, "pw-new");
});

test("the manifest patch: the session's cache refreshes with ZERO extra ops", async () => {
  const store0 = await sealStore(JSON.parse(new TextDecoder().decode(
    (await decryptWithCard(readVaultBytes(), card, () => {})).data)), recipients);
  const session = createSession(store0, card, () => {});
  await session.ensureManifest();
  const opsBefore = session.ops;

  const { store, env } = await vaultWrite(store0, (e) => {
    e.vaults.local.items.push(item("u-new", "Fresh Entry",
      { username: "fx", password: "pw-fresh" }));
  });
  refreshManifest(session, env);

  assert.equal(session.ops, opsBefore,
    "the patch must cost no card ops (the metadata is in memory)");
  const names = session.manifest.map((m) => m.name);
  assert.ok(names.includes("Fresh Entry"), "the add lands in the cache");
  assert.ok(!names.includes("the deleted-later"), "no ghost rows");

  // The patched cache's secret path still works (the store was swapped).
  const sec = await unsealSecret(store, session.manifest.find(
    (m) => m.name === "Fresh Entry").uuid, card, () => {});
  assert.equal(sec.password, "pw-fresh");
});

test("the delete's write: the tombstone survives the fresh clone (the merge's rule)", async () => {
  const store0 = await sealStore(JSON.parse(new TextDecoder().decode(
    (await decryptWithCard(readVaultBytes(), card, () => {})).data)), recipients);
  const { store } = await vaultWrite(store0, (env) => {
    tombstone(env, "u-2");
  });

  const manifest = await unsealManifest(store, card, () => {});
  assert.ok(!manifest.some((m) => m.uuid === "u-2"),
    "the deleted entry leaves the manifest");
  assert.ok(!store.secrets["u-2"], "the secret blob leaves the store");

  const checkDir = path.join(root, "check-del");
  execFileSync("git", ["clone", "--quiet", bare, checkDir]);
  const dec = await decryptWithCard(
    fs.readFileSync(path.join(checkDir, "state/10.gpg")), card, () => {});
  const env = JSON.parse(new TextDecoder().decode(dec.data));
  assert.ok((env.deletedItemUuids || []).includes("u-2"),
    "the tombstone rides the push");
  assert.ok(!env.vaults.local.items.some((x) =>
    x.data.metadata.itemUuid === "u-2"));
});

test("the import's write: the union-merge lands the batch in one commit", async () => {
  const store0 = await sealStore(JSON.parse(new TextDecoder().decode(
    (await decryptWithCard(readVaultBytes(), card, () => {})).data)), recipients);
  const batch = [item("i-1", "Imported One", { username: "a", password: "pw-i1" }),
    item("i-2", "Imported Two", { username: "b", password: "pw-i2" })];
  const { store, out } = await vaultWrite(store0, (env) => {
    const incoming = {
      rev: env.rev ?? 0, deviceId: env.deviceId,
      deletedItemUuids: [], vaults: { local: { items: batch } },
    };
    return unionMerge(env, incoming);
  });
  assert.equal(out.pushed, true);

  const manifest = await unsealManifest(store, card, () => {});
  const names = manifest.map((m) => m.name);
  for (const n of ["Imported One", "Imported Two", "GitHub Renamed"]) {
    assert.ok(names.includes(n), n + " rides the merged manifest");
  }
  assert.ok(!names.includes("Mail"), "the earlier delete stays deleted");
});

test("the PAT: the sealed blob carries over byte-identical; the legacy token migrates", async () => {
  // The carry-over: a store WITH a pat re-seals without re-sealing it.
  const envNow = JSON.parse(new TextDecoder().decode(
    (await decryptWithCard(readVaultBytes(), card, () => {})).data));
  const withPat = await sealStore(envNow, recipients);
  Object.assign(withPat, await sealPat("ghp_the_pat", recipients));
  const patBefore = withPat.pat;
  const { store } = await vaultWrite(withPat, (env) => {
    env.vaults.local.items.push(item("u-pat", "Pat Era", { username: "p" }));
  });
  assert.equal(store.pat, patBefore,
    "the sealed PAT blob must carry over, not re-seal");

  // The migration: no store.pat + the legacy token → the new store seals it.
  const bare0 = await sealStore(envNow, recipients);
  assert.equal(bare0.pat, undefined);
  const { store: migrated } = await vaultWrite(bare0, (env) => {
    env.vaults.local.items.push(item("u-mig", "Mig Era", { username: "m" }));
  }, { token: "ghp_legacy_token" });
  assert.ok(migrated.pat, "the legacy token seals into the store");
  const unsealed = JSON.parse(new TextDecoder().decode(
    (await decryptWithCard(Buffer.from(migrated.pat, "base64"), card, () => {})).data));
  assert.equal(unsealed.pat, "ghp_legacy_token");
});
