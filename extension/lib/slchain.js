/**
 * lib/slchain.js — THE SIMPLELOGIN CHAIN (the JS port of the Android's
 * SimpleLoginChain/SimpleLoginClient): the api key in the
 * `Authentication` header — no cookies, no OAuth.
 *
 *   GET  /api/v5/alias/options?hostname=  → canCreate, the suffixes
 *          (the suffix + the SIGNED suffix), the prefix suggestion
 *   GET  /api/v2/mailboxes               → the mailboxes (the default)
 *   POST /api/v3/alias/custom/new        → {alias} (the created email)
 *
 * createAlias = the chain: the options → the canCreate gate → the
 * DEFAULT domain (the first offered suffix) → the default mailbox →
 * the create. Throws the NAMED errors (the limit, no domains) — the
 * callers fall back honestly (the measured SL-limit toast).
 */
export function createSlChain(fetchImpl = ((u, o) => fetch(u, o))) {
  const BASE = "https://app.simplelogin.io";

  async function call(apiKey, path, { q = {}, method = "GET", jsonBody = null } = {}) {
    const qs = new URLSearchParams(q).toString();
    const res = await fetchImpl(BASE + path + (qs ? "?" + qs : ""), {
      method,
      headers: {
        "Authentication": apiKey,
        ...(jsonBody ? { "Content-Type": "application/json" } : {}),
      },
      body: jsonBody ? JSON.stringify(jsonBody) : undefined,
    });
    return { code: res.status, body: await res.text() };
  }

  return {
    /** THE USER INFO (the link flow's validation — the Android's
     *  linkSimpleLogin): GET /api/user_info — the 401 = the wrong key,
     *  refused BY NAME. */
    async userInfo(apiKey) {
      const { code, body } = await call(apiKey, "/api/user_info");
      if (code === 401) throw new Error("the SimpleLogin key is wrong (401)");
      if (code < 200 || code > 299) throw new Error("the user info failed (" + code + ")");
      const u = JSON.parse(body);
      return { email: u.email || "" };
    },

    /** THE DOMAINS (the link flow's note): the account's creatable
     *  alias domains — the suffix's post-@ part, the leading dot
     *  stripped, distinct (the Android's parse). */
    async aliasDomains(apiKey) {
      const o = await this.aliasOptions(apiKey);
      return [...new Set(o.suffixes.map((s) => (s.suffix.split("@")[1] || "")
        .replace(/^\./, "")).filter(Boolean))];
    },

    async aliasOptions(apiKey, hostname) {
      const { code, body } = await call(apiKey, "/api/v5/alias/options",
        hostname ? { q: { hostname } } : {});
      if (code < 200 || code > 299) throw new Error("the alias options failed (" + code + ")");
      const o = JSON.parse(body);
      return {
        canCreate: !!o.canCreate,
        prefixSuggestion: o.prefixSuggestion || "alias",
        suffixes: (o.suffixes || []).map((s) => ({
          suffix: s.suffix, signedSuffix: s.signedSuffix,
        })),
      };
    },

    async mailboxes(apiKey) {
      const { code, body } = await call(apiKey, "/api/v2/mailboxes");
      if (code < 200 || code > 299) throw new Error("the mailboxes failed (" + code + ")");
      return (JSON.parse(body) || []).map((m) => ({ id: m.id, isDefault: !!m.default }));
    },

    async createCustomAlias(apiKey, prefix, signedSuffix, mailboxIds, hostname) {
      const { code, body } = await call(apiKey, "/api/v3/alias/custom/new", {
        q: hostname ? { hostname } : {},
        method: "POST",
        jsonBody: { alias_prefix: prefix, signed_suffix: signedSuffix, mailbox_ids: mailboxIds },
      });
      if (code !== 201) throw new Error("the alias creation failed (" + code + ")");
      return { email: JSON.parse(body).alias };
    },

    /** THE CHAIN (the Android's SimpleLoginChain.createAlias): the
     *  options → the canCreate gate → the default domain → the default
     *  mailbox → the create. Returns the alias email. */
    async createAlias(apiKey, hostname) {
      const opts = await this.aliasOptions(apiKey, hostname);
      if (!opts.canCreate) throw new Error(
        "the SimpleLogin account cannot create more aliases (the limit)");
      const suffix = opts.suffixes[0];
      if (!suffix) throw new Error("the SimpleLogin account has no alias domains");
      const boxes = await this.mailboxes(apiKey);
      const mailbox = boxes.find((b) => b.isDefault) || boxes[0];
      if (!mailbox) throw new Error("the SimpleLogin account has no mailbox");
      const created = await this.createCustomAlias(apiKey,
        opts.prefixSuggestion, suffix.signedSuffix, [mailbox.id], hostname);
      return created.email;
    },
  };
}
