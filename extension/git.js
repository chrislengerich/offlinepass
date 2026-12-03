/**
 * THE VAULT SYNC (the phase 3): isomorphic-git over HTTPS with a
 * token, the LightningFS (IndexedDB) working tree, and the vault-level
 * merge pipeline — the same shape as the Android's syncNow:
 *
 *   fetch → decrypt both sides (the card) → union-merge → re-encrypt →
 *   commit → push.
 *
 * Everything runs from the vendored files; the only network = the git
 * transport itself (HTTPS).
 */
import * as openpgp from "./lib/openpgp.mjs";
import { decryptWithCard } from "./card/decrypt.js";

const REPO_DIR = "/offlinepass";
const VAULT_PATH = "state/10.gpg";

/** The isomorphic-git's module: the UMD global (the lib sets
 *  window.git / the module.exports — the extension's import via the
 *  script tag in the host page; this module lazily grabs it). */
function gitLib() {
  const g = (typeof window !== "undefined" && window.git) ||
    (typeof globalThis !== "undefined" && globalThis.git);
  if (!g) throw new Error("the isomorphic-git bundle not loaded (the script tag first)");
  return g;
}

/** The isomorphic-git's HTTP client: the SEPARATE UMD bundle
 *  (lib/isogit-http.umd.js → the global GitHttp), the fetch-based. */
function httpLib() {
  const h = typeof window !== "undefined" && window.GitHttp;
  if (!h) throw new Error("the isomorphic-git HTTP bundle not loaded (the script tag first)");
  return h;
}

/** The vault's current plaintext (the decrypted by the card, on
 *  demand): reads state/10.gpg from the FS and runs the card pipeline.
 *  The [dir] = the repo dir override (the tests' absolute dir; the app
 *  omits it). */
export async function currentPlaintext(fs, card, token, httpUrl, onLog = () => {}, dir = REPO_DIR) {
  const git = gitLib();
  const bytes = await fs.promises.readFile(`${dir}/${VAULT_PATH}`);
  const result = await decryptWithCard(bytes, card, onLog);
  return new TextDecoder().decode(result.data);
}

/** The recipients' public keys: the repo's keys/encrypt/*.pub.asc — the
 *  SAME contract app.js's persist() uses for its saves. [fsP] = the
 *  normalized promises API (the caller's `fsp.promises ?? fsp`). */
export async function recipientKeys(fsP, dir) {
  let names;
  try { names = await fsP.readdir(`${dir}/keys/encrypt`); }
  catch (e) {
    throw new Error("no recipient keys in the synced repo (keys/encrypt/) — " +
      "sync once with the phone first");
  }
  const out = [];
  for (const name of names.filter((n) => n.endsWith(".pub.asc"))) {
    const armor = await fsP.readFile(`${dir}/keys/encrypt/${name}`, "utf8");
    const key = await openpgp.readKey({ armoredKey: armor });
    // THE USERLESS-PATCH: the phone's BC-exported .pub.asc's carry no
    // user IDs (the measured) — openpgp.js's getEncryptionKey runs
    // verifyPrimaryKey first, which demands a self-certified user and
    // throws "Could not find primary user" before the encryption packet
    // is ever considered; getPreferredAlgo also calls getPrimaryUser.
    // The duck keeps the encrypt's internals' shape (getKeyID() +
    // keyPacket) and routes around the user-ID gate. THE PACKET RULE:
    // PKESKs target the ENCRYPTION SUBKEY — prefer an existing subkey
    // packet over the primary (the full-key armors' = the measured
    // checksum-mismatch when the primary's numbers were used); the
    // bare-subkey armors read as the primary's packet, which IS the
    // encryption key. The empty self-certification = the algorithm
    // preferences fall to the defaults.
    const subkey = key.subkeys?.[0];
    const chosen = subkey ?? key;
    out.push({
      getEncryptionKey: async () => ({
        getKeyID: () => chosen.getKeyID(),
        keyPacket: chosen.keyPacket,
      }),
      getPrimaryUser: async () => ({ selfCertification: [] }),
    });
  }
  if (!out.length) {
    throw new Error("no recipient keys in the synced repo (keys/encrypt/) — " +
      "sync once with the phone first");
  }
  return out;
}

/** The envelope JSON's item extraction + the union-merge (the SAME
 *  rules as the Android's VaultMerge: the uuid-keyed, the newer
 *  modifyTime wins, the tombstones survive). */
/** THE UNION MERGE — the exact port of the Android's VaultMerge
 *  unionMerge: the item-uuid union in envelope order (the older's
 *  copies first, then the newer's), the ITEM-LEVEL modifyTime deciding
 *  same-uuid conflicts with the newer-envelope copy winning ties, the
 *  tombstones' union, the removed-device-ids' union, the paired-device
 *  records merged by keyId with the newer envelope's copy winning,
 *  unknown envelope fields passed through older-then-newer, and the
 *  final displayName sort. */
export function unionMerge(current, incoming) {
  const cur = JSON.parse(current);
  const inc = JSON.parse(incoming);
  const newerIs = (inc.rev || 0) > (cur.rev || 0) ? inc : cur;
  const olderIs = newerIs === inc ? cur : inc;
  const rev = Math.max(cur.rev || 0, inc.rev || 0) + 1;

  const itemsOf = (env) => env?.vaults?.local?.items || [];
  const uuidOf = (it) => it.data?.metadata?.itemUuid;
  const mtimeOf = (it) => it.data?.content?.modifyTime ?? it.data?.modifyTime ?? 0;

  const byUuid = new Map();
  const addAll = (env, isNewer) => {
    for (const it of itemsOf(env)) {
      const uuid = uuidOf(it);
      if (!uuid) continue;
      const existing = byUuid.get(uuid);
      if (!existing) { byUuid.set(uuid, it); continue; }
      // The item's own modifyTime decides (the envelope-rev rule LOST a
      // locally-edited entry when the other side rode a higher rev
      // without touching it — the Android's measured fix); a known
      // modifyTime beats an unknown (0); equal = the newer envelope's
      // copy (the deterministic fallback).
      const a = mtimeOf(existing), b = mtimeOf(it);
      if (b > a || (b === a && isNewer)) byUuid.set(uuid, it);
    }
  };
  addAll(olderIs, false);
  addAll(newerIs, true);

  const deleted = new Set([
    ...(newerIs.deletedItemUuids || []), ...(olderIs.deletedItemUuids || [])]);
  const removedDevices = new Set([
    ...(newerIs.removedDeviceIds || []), ...(olderIs.removedDeviceIds || [])]);

  // The paired paste devices: the union by keyId; on the same keyId the
  // NEWER envelope's copy wins so seed re-wraps and restores propagate
  // through sync; removals tombstone.
  const devices = new Map();
  for (const env of [olderIs, newerIs]) {
    for (const d of env.devices || []) {
      const key = d.keyId ?? d.id;
      if (key != null) devices.set(key, d);
    }
  }
  const mergedDevices = [...devices.values()]
    .filter((d) => !removedDevices.has(d.keyId ?? d.id));

  const items = [...byUuid.values()]
    .filter((it) => !deleted.has(uuidOf(it)));
  const nameOf = (it) => (it.data?.metadata?.name || "").toLowerCase();
  items.sort((a, b) => nameOf(a).localeCompare(nameOf(b)));

  // The unknown envelope fields pass through: the older's then the
  // newer's (the newer's value wins on collision).
  const KNOWN = new Set(["rev", "deviceId", "deletedItemUuids",
    "removedDeviceIds", "devices", "vaults"]);
  const out = {};
  for (const k of Object.keys({ ...olderIs, ...newerIs })) {
    if (!KNOWN.has(k)) {
      out[k] = newerIs[k] !== undefined ? newerIs[k] : olderIs[k];
    }
  }
  out.rev = rev;
  out.deviceId = newerIs.deviceId || olderIs.deviceId || "ext";
  out.deletedItemUuids = [...deleted];
  if (newerIs.removedDeviceIds || olderIs.removedDeviceIds) {
    out.removedDeviceIds = [...removedDevices];
  }
  if (newerIs.devices || olderIs.devices) {
    out.devices = mergedDevices;
  }
  out.vaults = { local: { items } };
  return JSON.stringify(out, null, 0);
}

/** THE FULL SYNC: the fetch → the merge (if diverged) → the commit →
 *  the push. The credentials = the Basic with the token. The [fs] and
 *  [repoDir] params = the test seams (the app omits them → the
 *  LightningFS's IndexedDB tree at the standard repo path; the tests
 *  inject the node fs + the absolute dir). */
export async function syncVault({ httpUrl, token, card, fs: fsOverride = null, repoDir = null, onLog = () => {} }) {
  const git = gitLib();
  const fsp = fsOverride ?? new (window.LightningFS)("offlinepass-fs");
  const fsPromises = fsp.promises ?? fsp;
  const dir = repoDir ?? REPO_DIR;
  const author = { name: "offlinepass-extension", email: "offlinepass@ext.local" };
  const out = { pushed: false, fetched: false, merged: false, rev: null };

  // The remote state first (the fetch = cheap; the tracking = isogit's).
  onLog("fetching…");
  await git.fetch({ fs: fsp, http: httpLib(), url: authUrl(httpUrl, token), dir,
    onAuth: () => ({ username: "x", password: token }) });
  out.fetched = true;
  await scrubConfigAuth(fsp, dir);

  // THE LOCAL VAULT'S DECRYPT FIRST: the local branch may be about to
  // be reset (the diverged case below) — the vault's plaintext is
  // captured before any branch movement so nothing is lost.
  let localPlain = null, hasLocal = false;
  try {
    localPlain = await currentPlaintext(fsp, card, token, httpUrl, onLog, dir);
    hasLocal = true;
  } catch (e) { onLog(`the local decrypt: ${e.message} — proceeding remote-only`); }

  // THE PULL-FIRST: the remote may have advanced since the local repo
  // was initialized. A fast-forward lands the remote's head in the
  // local branch; a DIVERGED local branch (local commits ahead — the
  // failed pushes of earlier syncs) fails the FF and sets [diverged]:
  // the vault reconciliation happens via the union-merge below and the
  // git-level history is preserved by a two-parent merge commit.
  let diverged = false;
  try {
    onLog("pulling the remote's head (fast-forward)…");
    await git.pull({ fs: fsp, http: httpLib(), url: authUrl(httpUrl, token), dir,
      ref: "main", fastForwardOnly: true, author,
      onAuth: () => ({ username: "x", password: token }) });
    onLog("the local branch is at the remote's head");
  } catch (e) {
    // THE DIVERGED CASE: the local branch has commits the remote does
    // not (the earlier failed pushes) — the real merge happens below:
    // the union-merge resolves the items, and git.merge makes the
    // two-parent merge commit so the local commit hashes survive.
    diverged = true;
    onLog("the pull: " + (e && e.message || e) + " — diverged; the " +
      "union-merge resolves the items and the merge commit keeps both " +
      "histories");
  }
  await scrubConfigAuth(fsp, dir);

  // The remote's plaintext (the fetched 10.gpg).
  let remotePlain = null;
  try {
    const oid = await git.resolveRef({ fs: fsp, dir, ref: "refs/remotes/origin/main" });
    const { blob } = await git.readBlob({ fs: fsp, dir, oid, filepath: VAULT_PATH });
    const remoteResult = await decryptWithCard(blob, card, onLog);
    remotePlain = new TextDecoder().decode(remoteResult.data);
  } catch (e) {
    onLog(`the remote read: ${e.message} — treating the remote as absent`);
  }

  // The merge: the union (the SAME rules as the Android's VaultMerge).
  let mergedPlain = null;
  if (localPlain && remotePlain) {
    const a = JSON.parse(localPlain), b = JSON.parse(remotePlain);
    if (a.rev === b.rev && JSON.stringify(a) === JSON.stringify(b)) {
      mergedPlain = localPlain;  // in sync
    } else {
      mergedPlain = unionMerge(localPlain, remotePlain);
      out.merged = true;
    }
  } else mergedPlain = remotePlain || localPlain;
  if (!mergedPlain) throw new Error("nothing to sync — neither side decryptable");
  const merged = JSON.parse(mergedPlain);
  out.rev = merged.rev;

  // The write + the commit + the push (the ALWAYS: the local truth).
  // THE RE-ENCRYPT FIRST: the merged plaintext NEVER touches the repo —
  // the write/commit/push carry the sealed envelope (the recipients =
  // the repo's keys/encrypt/*.pub.asc). No keys → abort BEFORE the
  // write: committing plaintext would defeat the whole design.
  const keys = await recipientKeys(fsPromises, dir);
  const sealed = await openpgp.encrypt({
    message: await openpgp.createMessage({
      binary: new TextEncoder().encode(mergedPlain) }),
    encryptionKeys: keys, format: "binary",
  });
  try {
    // THE LIGHTNINGFS'S mkdir = no recursive support and a bare EEXIST
    // when the dir exists (the measured) — guard both ways.
    await fsPromises.mkdir(`${dir}/state`, { recursive: true });
  } catch (e) {
    if (e && (e.code === "EEXIST" || String(e.message || e) === "EEXIST")) {
      try { await fsPromises.stat(`${dir}/state`); }
      catch (e2) { throw e; }
    } else {
      throw e;
    }
  }
  await fsPromises.writeFile(`${dir}/${VAULT_PATH}`, sealed);
  await git.add({ fs: fsp, dir, filepath: VAULT_PATH });
  if (diverged) {
    // THE MERGE COMMIT (the two-parent — the local commit hashes
    // survive, same as the Android's git flow): "ours" already holds
    // the union-merged vault (written and staged above); the
    // mergeDriver resolves the one inevitable conflict — both sides
    // changed the encrypted blob — by taking ours (the union-decided
    // vault). The remote's non-conflicting additions (keys/encrypt/*
    // .pub.asc) merge in normally.
    const mergedRes = await git.merge({
      fs: fsp, dir, ours: "main", theirs: "refs/remotes/origin/main",
      abortOnConflict: false, author,
      message: `Merge with remote (rev ${merged.rev})`,
      mergeDriver: async (args) => {
        const oursIdx = args.branches?.indexOf?.("ours") ?? 1;
        const oursText = String(args.contents[oursIdx >= 0 ? oursIdx : 1]);
        return { cleanMerge: true, mergedText: oursText };
      },
    });
    onLog("the merge commit: " +
      (mergedRes && mergedRes.oid ? mergedRes.oid.slice(0, 8) : "?"));
  } else {
    await git.commit({ fs: fsp, dir, message: `Update 10.gpg (rev ${merged.rev})`, author });
  }
  try {
    await git.push({ fs: fsp, http: httpLib(), url: authUrl(httpUrl, token), dir, force: false,
    onAuth: () => ({ username: "x", password: token }) });
    out.pushed = true;
    await scrubConfigAuth(fsp, dir);
  } catch (e) {
    onLog(`the push failed (${e.message}) — the local commit stays, retried next sync`);
  }
  return out;
}

/** The one-time clone (the fresh device). The [fs]/[repoDir] params =
 *  the same test seams [syncVault] has. */
export async function cloneVault({ httpUrl, token, card, fs: fsOverride = null, repoDir = null, onLog = () => {} }) {
  const fsp = fsOverride ?? new (window.LightningFS)("offlinepass-fs");
  const dir = repoDir ?? REPO_DIR;
  await bareClone({ httpUrl, token, fs: fsp, repoDir: dir, onLog });
  return syncVault({ httpUrl, token, card, fs: fsp, repoDir: dir, onLog });
}

/** THE REMOTE NORMALIZER: whatever the user pastes — the https form,
 *  the SSH form (git@github.com:owner/repo), the bare owner/repo, with
 *  or without the .git — becomes the https URL the isogit transport
 *  authenticates with the PAT. The un-normalized forms are WHY GitHub
 *  answered with its sign-in flow (an SSH URL or a schemeless path
 *  can't carry the Basic auth). */
export function normalizeRemote(input) {
  let t = (input || "").trim();
  if (!t) return "";
  // The SSH form: git@host:owner/repo(.git)
  const ssh = t.match(/^git@([^:]+):(.+?)(?:\.git)?$/);
  if (ssh) return `https://${ssh[1]}/${ssh[2]}.git`;
  if (!t.includes("://")) {
    // The bare owner/repo or the host/path without the scheme.
    t = t.startsWith("github.com") ? "https://" + t : "https://github.com/" + t;
  }
  if (!t.endsWith(".git")) t += ".git";
  return t;
}

/** THE AUTH-EMBEDDED URL: the isogit core parses the userinfo from the
 *  URL for the FIRST request (the onAuth fires only on the 401 retry) —
 *  and the extension's privileged fetch surfaces Chrome's NATIVE
 *  sign-in dialog on the bare 401's Basic challenge (the measured
 *  'spurious empty login form'). The token rides the URL → the first
 *  request carries the Authorization header → no 401 → no dialog. */
export function authUrl(httpUrl, token) {
  try {
    const u = new URL(httpUrl);
    if (!token) return u.toString();
    u.username = "x";
    u.password = token;
    return u.toString();
  } catch (e) { return httpUrl; }
}

/** THE CONFIG SCRUB: isogit's clone writes the remote url INTO
 *  .git/config (the IndexedDB at rest!) — the auth-embedded form would
 *  park the PAT on disk. The userinfo is stripped after every git op
 *  (best-effort: the config shapes vary). */
export async function scrubConfigAuth(fsp, dir) {
  try {
    const path = `${dir}/.git/config`;
    const cfg = await fsp.promises.readFile(path, "utf8");
    const clean = cfg.replace(/(https?:\/\/)[^@/\s]+@/g, "$1");
    if (clean !== cfg) await fsp.promises.writeFile(path, clean);
  } catch (e) { /* best-effort */ }
}

/** The BARE clone (no decrypt, no card): the full-mode onboarding's
 *  step 1 — the repo materializes before the key step; the card sync
 *  follows in step 3. The clone's fetch rides the AUTH-EMBEDDED url
 *  (the first-request auth — no 401 challenge, no Chrome dialog), and
 *  the config is scrubbed after (the PAT never parks in the
 *  IndexedDB). */
export async function bareClone({ httpUrl, token, fs: fsOverride = null, repoDir = null, onLog = () => {} }) {
  const git = gitLib();
  const fsp = fsOverride ?? new (window.LightningFS)("offlinepass-fs");
  const dir = repoDir ?? REPO_DIR;
  await git.clone({ fs: fsp, http: httpLib(), url: authUrl(httpUrl, token), dir, depth: 50,
    onAuth: () => ({ username: "x", password: token }) });
  onLog("cloned");
  await scrubConfigAuth(fsp, dir);
}

/** THE PERSIST PRIMITIVE (the app page's persist, shared): the re-encrypt
 *  the env → the write → the add → the commit → the push attempt. The
 *  plaintext NEVER touches the repo (the write carries the sealed
 *  envelope). The push failure = the local commit stays (the Android
 *  save's semantics — the next sync merges). Returns {pushed}. */
export async function persistEnvelope({ env, recipients, fs: fsOverride = null, repoDir = null, httpUrl = null, token = null, onLog = () => {} }) {
  const git = gitLib();
  const fsp = fsOverride ?? new (window.LightningFS)("offlinepass-fs");
  const dir = repoDir ?? REPO_DIR;
  const { serialize } = await import("./vault.js");
  const msg = await openpgp.createMessage({
    binary: new TextEncoder().encode(serialize(env)),
  });
  const sealedBytes = await openpgp.encrypt({
    message: msg, encryptionKeys: recipients, format: "binary",
  });
  await fsp.promises.mkdir(`${dir}/state`, { recursive: true });
  await fsp.promises.writeFile(`${dir}/${VAULT_PATH}`, sealedBytes);
  await git.add({ fs: fsp, dir, filepath: VAULT_PATH });
  await git.commit({ fs: fsp, dir,
    message: `Update 10.gpg (rev ${env.rev})`,
    author: { name: "offlinepass-extension", email: "offlinepass@ext.local" } });
  let pushed = false;
  if (httpUrl && token) {
    try {
      await git.push({ fs: fsp, http: httpLib(), httpUrl: authUrl(httpUrl, token), token, dir, force: false });
      pushed = true;
      await scrubConfigAuth(fsp, dir);
      onLog(`pushed (rev ${env.rev})`);
    } catch (e) {
      onLog(`the push failed — the local commit stays (${e.message})`);
    }
  }
  return { pushed };
}
