/**
 * lib/match.js — THE ORIGIN MATCHER (the extension's twin of the
 * Android's OriginMatch): which vault entries belong to the page's
 * site. The rules: the host parse (scheme-tolerant, www-stripped),
 * the DOT-BOUNDARY suffix match (login.icml.cc ↔ icml.cc match;
 * xicml.cc does not), the ranking tier (a match = 1, else 0 — the
 * package tier is meaningless in a browser).
 *
 * The dual shape (the lib/store.js convention): the browser classic
 * script sets window.LpMatch; the node harness imports the same file
 * via the CJS default (the fakecard.mjs's window shim not required).
 */
(function (g) {
  "use strict";

  function hostOf(url) {
    try {
      const t = (url || "").trim();
      if (!t) return null;
      const withScheme = t.includes("://") ? t : "https://" + t;
      const u = new URL(withScheme);
      return u.hostname ? u.hostname.toLowerCase().replace(/^www\./, "") : null;
    } catch (e) { return null; }
  }

  function hostMatches(a, b) {
    return a === b || a.endsWith("." + b) || b.endsWith("." + a);
  }

  /** The entry matches the page's host? (entry.urls = the item's urls.) */
  function rank(entry, pageHost) {
    if (!pageHost) return 0;
    return (entry.urls || []).some((u) => {
      const h = hostOf(u);
      return h && hostMatches(h, pageHost);
    }) ? 1 : 0;
  }

  const api = { hostOf, hostMatches, rank };
  g.LpMatch = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})((typeof window !== "undefined" ? window : globalThis));
