/**
 * THE LIST LOGIC tests (lib/listui.js — the popup's pure half): the
 * all-words search's scope, the ordering's rules (the site-match
 * first, the name, the modified tiebreak), the modified stamp, the
 * export payload's shapes, the QRFT-import's dedupe pick.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import LpListUI from "../lib/listui.js";

const entry = (uuid, name, extra = {}) => ({
  uuid, name,
  username: extra.username ?? "",
  email: extra.email ?? "",
  urls: extra.urls ?? [],
  modifyTime: extra.modifyTime ?? 0,
});

const MANIFEST = [
  entry("u-1", "GitHub", { username: "ko", urls: ["https://github.com"] }),
  entry("u-2", "Mail", { username: "alice", email: "a@x.org", modifyTime: 200 }),
  entry("u-3", "Bank", { username: "ko", modifyTime: 300 }),
  entry("u-4", "GitHub Work", { username: "kw", urls: ["https://github.example.com"],
    modifyTime: 100 }),
];

test("matches: the all-words rule — every word lands somewhere", () => {
  assert.ok(LpListUI.matches(MANIFEST[0], ""));
  assert.ok(LpListUI.matches(MANIFEST[0], "git"));
  assert.ok(LpListUI.matches(MANIFEST[0], "git ko"));
  assert.ok(LpListUI.matches(MANIFEST[0], "GITHUB KO"));
  assert.ok(LpListUI.matches(MANIFEST[1], "a@x.org"));
  assert.ok(LpListUI.matches(MANIFEST[3], "github work"));
  assert.ok(!LpListUI.matches(MANIFEST[0], "git ko alice"));
  assert.ok(!LpListUI.matches(MANIFEST[2], "github"));
});

test("matches: the urls ride the haystack (the site search)", () => {
  assert.ok(LpListUI.matches(MANIFEST[1], "x.org"));
  assert.ok(LpListUI.matches(MANIFEST[3], "example.com"));
});

test("order: the site-matched first, then the name ascending", () => {
  const match = { rank: (e, host) =>
    (e.urls || []).some((u) => u.includes(host)) ? 1 : 0 };
  const rows = LpListUI.order(MANIFEST, { pageHost: "github.com", match });
  // The hit first; the rest by name (Bank < GitHub Work < Mail).
  assert.deepEqual(rows.map((r) => r.entry.uuid), ["u-1", "u-3", "u-4", "u-2"]);
  assert.equal(rows[0].hit, 1);
  assert.equal(rows[1].hit, 0);
});

test("order: the query suppresses the site ranking (the global search)", () => {
  const match = { rank: () => 1 };
  const rows = LpListUI.order(MANIFEST,
    { query: "ko", pageHost: "github.com", match });
  // The ko-entries by name: Bank < GitHub — NO match-first with a query.
  assert.deepEqual(rows.map((r) => r.entry.uuid), ["u-3", "u-1"]);
});

test("order: the modified tiebreak only when the chip asks", () => {
  const koEntries = [entry("a", "Same", { modifyTime: 10 }),
    entry("b", "Same", { modifyTime: 20 })];
  const plain = LpListUI.order(koEntries, {});
  assert.deepEqual(plain.map((r) => r.entry.uuid), ["a", "b"]);
  const mod = LpListUI.order(koEntries, { sortByModified: true });
  assert.deepEqual(mod.map((r) => r.entry.uuid), ["b", "a"]);
});

test("modifiedText: the ISO date, the blank for 0", () => {
  assert.equal(LpListUI.modifiedText(0), "");
  assert.equal(LpListUI.modifiedText(200), "1970-01-01");
  assert.equal(LpListUI.modifiedText(1765244400), "2025-12-09");
});

test("exportPayload: the single = the item object, the multi = the array", () => {
  const item = { itemId: "u-1", data: { metadata: { name: "GitHub" } } };
  assert.equal(LpListUI.exportPayload([item]), JSON.stringify(item));
  const two = [item, { itemId: "u-2", data: { metadata: { name: "Mail" } } }];
  assert.deepEqual(JSON.parse(LpListUI.exportPayload(two)), two);
  assert.equal(LpListUI.exportPayload([]), null);
  assert.equal(LpListUI.exportPayload(null), null);
});

test("qrftPick: the existing uuid skipped (the local kept), the new rides", () => {
  const env = { rev: 1, deletedItemUuids: ["u-9"],
    vaults: { local: { items: [
      { data: { metadata: { itemUuid: "u-1", name: "GitHub" } } },
    ] } } };
  const entries = [
    { data: { metadata: { itemUuid: "u-1", name: "GitHub" } } },
    { data: { metadata: { itemUuid: "u-2", name: "Mail" } } },
    { data: { metadata: { itemUuid: "u-9", name: "Resurrected" } } },
  ];
  const { add, skipped } = LpListUI.qrftPick(entries, env);
  assert.deepEqual(add.map((i) => i.data.metadata.itemUuid), ["u-2", "u-9"]);
  assert.deepEqual(skipped, ["GitHub"]);
});

// -- THE EXPORT'S SELECTION + THE PASSWORD GEN (the popup's extracted) --

test("pickForExport: the checked uuids only, the tombstoned skipped, the vanished ignored", () => {
  const env = { rev: 1, deletedItemUuids: ["u-9"],
    vaults: { local: { items: [
      { data: { metadata: { itemUuid: "u-1", name: "GitHub" } } },
      { data: { metadata: { itemUuid: "u-2", name: "Mail" } } },
      { data: { metadata: { itemUuid: "u-9", name: "Deleted" } } },
    ] } } };
  const picked = LpListUI.pickForExport(env, ["u-1", "u-9", "u-missing"]);
  assert.deepEqual(picked.map((i) => i.data.metadata.itemUuid), ["u-1"],
    "the tombstoned skipped, the missing ignored, the order kept");
  assert.deepEqual(LpListUI.pickForExport(env, []), []);
  assert.deepEqual(LpListUI.pickForExport(null, ["u-1"]), []);
});

test("genPassword: 16 chars over the letters + the digits, the calls differ", () => {
  for (let i = 0; i < 50; i++) {
    const pw = LpListUI.genPassword();
    assert.equal(pw.length, 16);
    assert.ok(/^[A-Za-z0-9]{16}$/.test(pw), "the alphabet only: " + pw);
  }
  assert.notEqual(LpListUI.genPassword(), LpListUI.genPassword(),
    "the randomness sanity (a collision's odds ~62^-16 — never in practice)");
});
