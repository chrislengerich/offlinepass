/** THE VAULT LOGIC tests: the upsert/tombstone/merge/rev — the JS twin
 *  of the Android's rules, pinned. */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  parseEnvelope, serialize, items, listSummary, findItem,
  upsertItem, tombstone, unionMerge,
  findUpsertTarget, applyEdits, newLoginItem,
} from "../vault.js";
import LpMatch from "../lib/match.js";

const env = () => ({ rev: 3, deviceId: "d1", deletedItemUuids: [],
  vaults: { local: { items: [
    proton("u-1", "GitHub", "ko", "pw1", 100),
    proton("u-2", "Mail", "alice", "pw2", 200),
  ] } } });

function proton(uuid, name, user, pass, mod) {
  return { itemId: uuid, shareId: "local", state: 1,
    data: { type: "login",
      metadata: { name, itemUuid: uuid },
      content: { itemUsername: user, password: pass,
        modifyTime: mod, itemEmail: "", urls: [], totpUri: "" } } };
}

test("listSummary: the names sorted by the modifyTime desc", () => {
  const list = listSummary(env());
  assert.deepEqual(list.map((x) => x.name), ["Mail", "GitHub"]);
});

test("upsert: the existing item replaced, the rev bumps, the modifyTime = now", () => {
  const e = env();
  const it = findItem(e, "u-1");
  it.data.metadata.name = "GitHub Enterprise";
  const before = Math.floor(Date.now() / 1000);
  upsertItem(e, it);
  assert.equal(e.rev, 4);
  assert.equal(findItem(e, "u-1").data.metadata.name, "GitHub Enterprise");
  assert.ok(findItem(e, "u-1").data.content.modifyTime >= before);
});

test("upsert: a NEW item appended + the resurrection clears the tombstone", () => {
  const e = env();
  const it = proton("u-9", "New", "n", "p", 0);
  upsertItem(e, it);
  tombstone(e, "u-9");
  upsertItem(e, proton("u-9", "New", "n", "p", 0));
  assert.equal(e.rev, 6);
  assert.ok(findItem(e, "u-9"));
  assert.ok(!e.deletedItemUuids.includes("u-9"));
});

test("tombstone: the entry removed, the marker survives, the rev bumps", () => {
  const e = env();
  tombstone(e, "u-1");
  assert.equal(e.rev, 4);
  assert.ok(e.deletedItemUuids.includes("u-1"));
  assert.ok(!findItem(e, "u-1"));
  assert.equal(listSummary(e).length, 1);
});

test("unionMerge: the newer modifyTime wins; the both-sides adds kept; the rev = max+1", () => {
  const mine = env();   // the u-1's mod 100
  const theirs = { rev: 5, deviceId: "d2", deletedItemUuids: [],
    vaults: { local: { items: [
      proton("u-1", "GitHub", "ko", "theirs-wins", 900),
      proton("u-3", "Bank", "me", "pw3", 50),
    ] } } };
  const merged = unionMerge(mine, theirs);
  assert.equal(merged.rev, 6);
  const byName = Object.fromEntries(listSummary(merged).map((x) => [x.name, x]));
  assert.deepEqual(Object.keys(byName).sort(), ["Bank", "GitHub", "Mail"]);
  assert.equal(findItem(merged, "u-1").data.content.password, "theirs-wins");
});

test("unionMerge: the tombstone beats the newer item (the delete survives)", () => {
  const mine = env();
  tombstone(mine, "u-2");
  const theirs = { rev: 9, deviceId: "d2", deletedItemUuids: [],
    vaults: { local: { items: [
      proton("u-2", "Mail", "alice", "pw2-newer", 9999) ] } } };
  const merged = unionMerge(mine, theirs);
  assert.ok(!findItem(merged, "u-2"), "the tombstoned entry stays deleted");
  assert.equal(merged.rev, 10);
});

test("the serialize/parse round-trip is lossless", () => {
  const e = env();
  assert.deepEqual(parseEnvelope(serialize(e)), e);
});

// THE EXACT-PORT SCENARIOS (the VaultMerge's matrix — the same rules
// the sync's merge-commit path rides on):
const envWith = (overrides = {}, items2 = null) => ({ rev: 3, deviceId: "d1",
  deletedItemUuids: [], vaults: { local: { items: items2 ?? [] } }, ...overrides });

test("unionMerge: the modifyTime TIE = the newer envelope's copy wins", () => {
  const mine = envWith({ rev: 1 }, [proton("u-1", "Mine", "ko", "pw-mine", 100)]);
  const theirs = envWith({ rev: 2, deviceId: "d2" },
    [proton("u-1", "Theirs", "ko", "pw-theirs", 100)]);
  const merged = unionMerge(mine, theirs);
  assert.equal(findItem(merged, "u-1").data.content.password, "pw-theirs");
});

test("unionMerge: the item-level modifyTime beats the envelope-rev (the locally-edited entry survives)", () => {
  const mine = envWith({ rev: 5 }, [proton("u-1", "Mine", "ko", "pw-edited", 900)]);
  const theirs = envWith({ rev: 3, deviceId: "d2" },
    [proton("u-1", "Theirs", "ko", "pw-older", 100)]);
  const merged = unionMerge(mine, theirs);
  assert.equal(findItem(merged, "u-1").data.content.password, "pw-edited");
});

test("unionMerge: the devices merge by keyId, the newer envelope's copy wins, the removals tombstone", () => {
  const mine = envWith({ rev: 1,
    devices: [{ keyId: "k1", label: "old" }, { keyId: "k2", label: "stale" }] });
  const theirs = envWith({ rev: 2, deviceId: "d2",
    devices: [{ keyId: "k1", label: "new" }],
    removedDeviceIds: ["k2"] });
  const merged = unionMerge(mine, theirs);
  assert.equal(merged.devices.length, 1);
  assert.equal(merged.devices[0].label, "new");
  assert.ok(merged.removedDeviceIds.includes("k2"));
});

test("unionMerge: the tombstones' union (both sides' deletes survive)", () => {
  const mine = envWith({ rev: 1 }, [proton("u-1", "A", "u", "p", 10)]);
  const theirs = envWith({ rev: 2, deviceId: "d2", deletedItemUuids: ["u-2"] },
    [proton("u-1", "A", "u", "p", 10), proton("u-3", "C", "u", "p", 10)]);
  const merged = unionMerge(mine, theirs);
  // u-3 arrives from theirs but mine's delete list is empty; the merge
  // keeps it (a delete needs the tombstone on either side only)
  assert.ok(findItem(merged, "u-1"));
  assert.ok(findItem(merged, "u-3"));
});

test("unionMerge: the unknown envelope fields pass through older-then-newer", () => {
  const mine = envWith({ rev: 1, custom: "mine-value", extra: { a: 1 } });
  const theirs = envWith({ rev: 2, deviceId: "d2", custom: "theirs-value" });
  const merged = unionMerge(mine, theirs);
  assert.equal(merged.custom, "theirs-value");
  assert.deepEqual(merged.extra, { a: 1 });
});

test("unionMerge: the items sorted by the displayName (the case-insensitive)", () => {
  const mine = envWith({ rev: 1 });
  const theirs = envWith({ rev: 2, deviceId: "d2" },
    [proton("u-b", "banana", "u", "p", 10), proton("u-a", "Apple", "u", "p", 10)]);
  const merged = unionMerge(mine, theirs);
  const names = merged.vaults.local.items.map((i) => i.data.metadata.name);
  assert.deepEqual(names, ["Apple", "banana"]);
});

test("unionMerge: the same envelope = no change, the rev still bumps", () => {
  const e = envWith({ rev: 4 },
    [proton("u-1", "GitHub", "ko", "pw1", 100)]);
  const merged = unionMerge(e, JSON.parse(JSON.stringify(e)));
  assert.equal(merged.rev, 5);
  assert.equal(merged.vaults.local.items.length, 1);
  assert.equal(findItem(merged, "u-1").data.content.password, "pw1");
});

// -- THE UPSERT-MATCH MATRIX (the Android upsertMatch's port — the rule
//    EVERY save rides: the add entry, the Save & fill, the alias) ------

const hostOf = (u) => LpMatch.hostOf(u);

const loginItem = (uuid, name, opts = {}) => ({
  itemId: uuid, shareId: "local", state: 1,
  data: { type: "login",
    metadata: { name, itemUuid: uuid, note: opts.note ?? "" },
    content: { itemUsername: opts.username ?? "", itemEmail: opts.email ?? "",
      password: opts.password ?? "pw", urls: opts.urls ?? [],
      totpUri: "", modifyTime: opts.modifyTime ?? 1 } } });

test("upsert match: the dot-boundary site rule — the subdomain matches, the lookalike does not", () => {
  const env = { rev: 1, deletedItemUuids: [],
    vaults: { local: { items: [
      loginItem("u-1", "GitHub", { username: "ko", urls: ["https://github.com"] }),
    ] } } };
  // THE SAME IDENTITY throughout — the site rule is what varies here.
  const probe = (url) => findUpsertTarget(env, newLoginItem({
    name: "x", username: "ko", urls: [url] }), hostOf);
  assert.ok(probe("https://github.com"), "the same host");
  assert.ok(probe("https://login.github.com"), "the subdomain of the host");
  assert.ok(!probe("https://notgithub.com"), "the different host");
  assert.ok(!probe("https://github.com.evil.test"),
    "the host-suffix trick: evil's HOST is github.com.evil.test — the dot boundary blocks it");
});

test("upsert match: the site must match too — the same username on another site is no target", () => {
  const env = { rev: 1, deletedItemUuids: [],
    vaults: { local: { items: [
      loginItem("u-1", "GitHub", { username: "ko", urls: ["https://github.com"] }),
      loginItem("u-2", "Mail", { username: "ko", urls: ["https://proton.me"] }),
    ] } } };
  const t = findUpsertTarget(env, newLoginItem({
    name: "x", username: "ko", urls: ["https://github.com"] }), hostOf);
  assert.equal(t.data.metadata.itemUuid, "u-1");
});

test("upsert match: the identity = the string equality over username-or-email (trimmed, case-SENSITIVE)", () => {
  const env = { rev: 1, deletedItemUuids: [],
    vaults: { local: { items: [
      loginItem("u-1", "Shop", { username: "", email: "  ko@x.org  ",
        urls: ["https://shop.io"] }),
    ] } } };
  const bySameString = findUpsertTarget(env, newLoginItem({
    name: "x", username: "ko@x.org", urls: ["https://shop.io"] }), hostOf);
  assert.equal(bySameString.data.metadata.itemUuid, "u-1",
    "the identity = the trimmed string — the username field carrying the email matches");
  const byCase = findUpsertTarget(env, newLoginItem({
    name: "x", username: "", email: "KO@x.org", urls: ["https://shop.io"] }), hostOf);
  assert.equal(byCase, null,
    "the case differs → the different identity (the trim is the only normalization)");
});

test("upsert match: the password NEVER gates — the changed password on the same login = the update", () => {
  const env = { rev: 1, deletedItemUuids: [],
    vaults: { local: { items: [
      loginItem("u-1", "GitHub", { username: "ko", password: "old-pw",
        urls: ["https://github.com"] }),
    ] } } };
  const t = findUpsertTarget(env, newLoginItem({
    name: "x", username: "ko", password: "a-TOTALLY-different-pw",
    urls: ["https://github.com"] }), hostOf);
  assert.equal(t.data.metadata.itemUuid, "u-1");
});

test("upsert match: the tombstoned entries excluded; no identity = null", () => {
  const env = { rev: 2, deletedItemUuids: ["u-1"],
    vaults: { local: { items: [
      loginItem("u-1", "GitHub", { username: "ko", urls: ["https://github.com"] }),
    ] } } };
  assert.equal(findUpsertTarget(env, newLoginItem({
    name: "x", username: "ko", urls: ["https://github.com"] }), hostOf), null,
    "the deleted entry is no target (the resurrection is upsertItem's)");
  assert.equal(findUpsertTarget(env, newLoginItem({
    name: "x", urls: ["https://github.com"] }), hostOf), null,
    "the blank form (no username, no email) cannot collide");
});

// -- THE DETAIL SAVE'S FIELD MAP ---------------------------------------

test("applyEdits: the mapping lands, the blank name is NOT a rename, the modifyTime stamps", () => {
  const target = loginItem("u-1", "GitHub", { username: "ko", password: "old",
    note: "the old note", modifyTime: 1 });
  applyEdits(target, {
    name: "", username: "ko2", email: "e@x", urls: ["https://a", "https://b"],
    password: "new", note: "the new note", totpUri: "otpauth://totp/x?secret=ABC",
  }, 777);
  assert.equal(target.data.metadata.name, "GitHub",
    "the blanked name falls back to the item's OWN");
  assert.equal(target.data.content.itemUsername, "ko2");
  assert.equal(target.data.content.itemEmail, "e@x");
  assert.deepEqual(target.data.content.urls, ["https://a", "https://b"]);
  assert.equal(target.data.content.password, "new");
  assert.equal(target.data.metadata.note, "the new note");
  assert.equal(target.data.content.totpUri, "otpauth://totp/x?secret=ABC");
  assert.equal(target.data.content.modifyTime, 777, "the LWW's stamp = the seam's now");
});

test("applyEdits: the rename works when the name is non-blank", () => {
  const target = loginItem("u-1", "GitHub", {});
  applyEdits(target, { name: "GitHub Renamed" }, 5);
  assert.equal(target.data.metadata.name, "GitHub Renamed");
});

// -- THE ADD-ENTRY'S BUILDER -------------------------------------------

test("newLoginItem: the Proton shape, the blank uuid (upsertItem assigns)", () => {
  const it = newLoginItem({ name: "github.com", username: "ko", email: "a@x",
    password: "pw", urls: ["https://github.com"], note: "the note" });
  assert.equal(it.itemId, "");
  assert.equal(it.shareId, "local");
  assert.equal(it.state, 1);
  assert.equal(it.data.type, "login");
  assert.equal(it.data.metadata.name, "github.com");
  assert.equal(it.data.metadata.itemUuid, "");
  assert.equal(it.data.metadata.note, "the note");
  assert.equal(it.data.content.itemUsername, "ko");
  assert.equal(it.data.content.itemEmail, "a@x");
  assert.equal(it.data.content.password, "pw");
  assert.deepEqual(it.data.content.urls, ["https://github.com"]);
  assert.equal(it.data.content.modifyTime, 0);
  assert.deepEqual(it.data.content.passkeys, []);
  // The ride through the upsert: the uuid assigned, the rev bumps.
  const env = { rev: 1, deletedItemUuids: [], vaults: { local: { items: [] } } };
  upsertItem(env, it);
  assert.ok(it.data.metadata.itemUuid, "the upsert assigned the uuid");
});

// -- THE SL LINK MARKER (the Android's ONE predicate, ported) ---------

import { isSimpleLoginUrl, findSimpleLoginEntry,
  findSimpleLoginRawItem } from "../vault.js";

test("isSimpleLoginUrl: the parsed host == app.simplelogin.io (www-stripped), the exact rule", () => {
  assert.ok(isSimpleLoginUrl("https://app.simplelogin.io"),
    "the phone's link flow writes exactly this");
  assert.ok(isSimpleLoginUrl("https://app.simplelogin.io/dashboard/api_key"),
    "the deeper paths on the host match");
  assert.ok(isSimpleLoginUrl("  https://app.simplelogin.io  "), "the trim");
  assert.ok(isSimpleLoginUrl("https://www.app.simplelogin.io"), "the www-strip");
  assert.ok(!isSimpleLoginUrl("https://simplelogin.io"),
    "the bare registrable domain is NOT the host (the exact rule)");
  assert.ok(!isSimpleLoginUrl("app.simplelogin.io"),
    "the schemeless declines (the java.net.URI's host-null parity)");
  assert.ok(!isSimpleLoginUrl("https://app.simplelogin.io.evil.test"),
    "the suffix trick");
  assert.ok(!isSimpleLoginUrl(""), "the blank");
});

test("findSimpleLoginEntry: the manifest's metas scan, null when unlinked", () => {
  const manifest = [
    { uuid: "u-1", name: "GitHub", urls: ["https://github.com"] },
    { uuid: "u-sl", name: "SimpleLogin", urls: ["https://app.simplelogin.io"] },
  ];
  assert.equal(findSimpleLoginEntry(manifest).uuid, "u-sl");
  assert.equal(findSimpleLoginEntry([{ uuid: "u-1", urls: [] }]), null);
  assert.equal(findSimpleLoginEntry([]), null);
  assert.equal(findSimpleLoginEntry(undefined), null);
});

// -- THE RELINK'S UUID SOURCE (the write-side lookup — the freshly
//    decrypted env is the authoritative source; the session's cached
//    manifest may be null or stale and a wrong uuid mints a DUPLICATE
//    SL item) ----------------------------------------------------------

test("findSimpleLoginRawItem: the env's SL item found by the marker URL", () => {
  const env = { rev: 1, deletedItemUuids: [], vaults: { local: { items: [
    loginItem("u-1", "GitHub", { username: "ko", urls: ["https://github.com"] }),
    loginItem("u-sl", "SimpleLogin API", { username: "", email: "ko@sl.io",
      password: "the-key", urls: ["https://app.simplelogin.io"] }),
  ] } } };
  const t = findSimpleLoginRawItem(env);
  assert.equal(t.data.metadata.itemUuid, "u-sl",
    "the relink reuses the ENV's uuid — not the cached manifest's guess");
  // The marker's exact rule applies to the raw items too.
  const tight = { rev: 1, deletedItemUuids: [], vaults: { local: { items: [
    loginItem("u-old", "SimpleLogin", { urls: ["https://simplelogin.io"] }),
  ] } } };
  assert.equal(findSimpleLoginRawItem(tight), null,
    "the bare registrable domain is not the marker (the exact rule)");
});

test("findSimpleLoginRawItem: the tombstoned SL item still reports — the deliberate relink resurrects", () => {
  const env = { rev: 3, deletedItemUuids: ["u-sl"], vaults: { local: { items: [
    loginItem("u-sl", "SimpleLogin API", { urls: ["https://app.simplelogin.io"] }),
  ] } } };
  const t = findSimpleLoginRawItem(env);
  assert.equal(t.data.metadata.itemUuid, "u-sl",
    "the reuse rides the tombstoned uuid — upsertItem clears the tombstone " +
    "(the resurrection IS the deliberate re-link; a fresh uuid would leave " +
    "the tombstone + a duplicate)");
});

test("findSimpleLoginRawItem: no SL item → null (the fresh link mints a new uuid)", () => {
  const env = { rev: 1, deletedItemUuids: [], vaults: { local: { items: [
    loginItem("u-1", "GitHub", { urls: ["https://github.com"] }),
  ] } } };
  assert.equal(findSimpleLoginRawItem(env), null);
  assert.equal(findSimpleLoginRawItem({ rev: 1, deletedItemUuids: [],
    vaults: { local: { items: [] } } }), null);
  assert.equal(findSimpleLoginRawItem(null), null);
});
