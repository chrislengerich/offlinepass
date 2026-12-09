/**
 * THE SIMPLELOGIN CHAIN's tests (the injected fetch — no network): the
 * link flow's additions (the userInfo's validation + the 401's named
 * refusal, the aliasDomains' suffix parse) and the createAlias chain's
 * happy path — the SAME numbers the Android's SimpleLogin flows pin.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createSlChain } from "../lib/slchain.js";

/** The fake fetch: the path-keyed responses, the calls recorded. */
function fakeFetch(routes) {
  const calls = [];
  const fn = async (url, opts = {}) => {
    calls.push({ url, opts });
    const path = new URL(url).pathname + (new URL(url).search || "");
    const hit = routes.find(([p]) => path.startsWith(p));
    if (!hit) return { status: 404, text: async () => "{}" };
    const [, respond] = hit;
    const r = typeof respond === "function" ? respond(opts) : respond;
    return { status: r.status, text: async () => r.body };
  };
  fn.calls = calls;
  return fn;
}

const AUTH = (opts) => opts.headers?.Authentication;

test("userInfo: the email rides; the 401 = the wrong key, refused BY NAME", async () => {
  const fetch = fakeFetch([
    ["/api/user_info", (o) => AUTH(o) === "good-key"
      ? { status: 200, body: JSON.stringify({ email: "ko@sl.io" }) }
      : { status: 401, body: "{}" }],
  ]);
  const sl = createSlChain(fetch);
  const info = await sl.userInfo("good-key");
  assert.equal(info.email, "ko@sl.io");
  assert.equal(AUTH(fetch.calls[0].opts), "good-key",
    "the key rides the Authentication header — no cookies, no OAuth");
  await assert.rejects(() => sl.userInfo("bad-key"),
    /the SimpleLogin key is wrong \(401\)/,
    "the wrong key refused BY NAME (the Android's rule)");
});

test("aliasDomains: the suffix's post-@ parse, the dot stripped, distinct", async () => {
  const fetch = fakeFetch([
    ["/api/v5/alias/options", { status: 200, body: JSON.stringify({
      canCreate: true, prefixSuggestion: "alias",
      suffixes: [
        { suffix: "@a.io", signedSuffix: "@a.io.SIG" },
        { suffix: "@b.io", signedSuffix: "@b.io.SIG" },
        { suffix: "@a.io", signedSuffix: "@a.io.SIG2" },
      ] }) }],
  ]);
  const sl = createSlChain(fetch);
  const domains = await sl.aliasDomains("k");
  assert.deepEqual(domains, ["a.io", "b.io"],
    "the post-@ parse, the leading dot stripped, the DISTINCT set");
});

test("createAlias: the chain's happy path (the options → the default mailbox → the create)", async () => {
  const fetch = fakeFetch([
    ["/api/v5/alias/options", { status: 200, body: JSON.stringify({
      canCreate: true, prefixSuggestion: "myalias",
      suffixes: [{ suffix: "@x.io", signedSuffix: "@x.io.SIG" }] }) }],
    ["/api/v2/mailboxes", { status: 200, body: JSON.stringify([
      { id: 7, default: false }, { id: 2, default: true }]) }],
    ["/api/v3/alias/custom/new", { status: 201, body: JSON.stringify({
      alias: "myalias@x.io" }) }],
  ]);
  const sl = createSlChain(fetch);
  const email = await sl.createAlias("k", "example.com");
  assert.equal(email, "myalias@x.io");
  const create = fetch.calls.find((c) => c.url.includes("/api/v3/alias/custom/new"));
  assert.deepEqual(JSON.parse(create.opts.body),
    { alias_prefix: "myalias", signed_suffix: "@x.io.SIG", mailbox_ids: [2] },
    "the DEFAULT mailbox rides (id 2), the signed suffix verbatim");
  assert.ok(create.url.includes("hostname=example.com"),
    "the hostname rides the create's query (the alias's context)");
});

test("createAlias: the limit and the no-domains refused BY NAME", async () => {
  const limit = createSlChain(fakeFetch([
    ["/api/v5/alias/options", { status: 200, body: JSON.stringify({
      canCreate: false, suffixes: [{ suffix: "@x.io", signedSuffix: "s" }] }) }],
  ]));
  await assert.rejects(() => limit.createAlias("k"),
    /cannot create more aliases \(the limit\)/);
  const noDomains = createSlChain(fakeFetch([
    ["/api/v5/alias/options", { status: 200, body: JSON.stringify({
      canCreate: true, suffixes: [] }) }],
  ]));
  await assert.rejects(() => noDomains.createAlias("k"),
    /no alias domains/);
});
