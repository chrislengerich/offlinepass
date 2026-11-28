/**
 * THE ACTION-CLICK ROUTER's matrix (T8): the mode + the pairing state →
 * the page the toolbar click opens. The DEFAULT = paste (no mode stored
 * reads paste) — full mode routes to the vault surface regardless of
 * the pairing (its own setup gate walks the first run).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { routePage } from "../lib/route.js";

test("paste mode: paired → the scan window, unpaired → pairing", () => {
  assert.equal(routePage("paste", true), "scan.html");
  assert.equal(routePage("paste", false), "pair.html");
});

test("no mode stored = paste (the default)", () => {
  assert.equal(routePage(undefined, true), "scan.html");
  assert.equal(routePage(undefined, false), "pair.html");
});

test("full mode: the vault surface regardless of the pairing", () => {
  assert.equal(routePage("full", true), "popup.html");
  assert.equal(routePage("full", false), "popup.html");
});
