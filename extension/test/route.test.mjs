/**
 * THE ACTION-CLICK ROUTER's matrix (T8): the mode + the pairing state →
 * the page the toolbar click opens. The DEFAULT = paste (no mode stored
 * reads paste). The UNPAIRED paste click opens the POPUP — the mode
 * picker is the first surface (the measured first-run: the pairing
 * flow swallowed the mode choice); the pairing itself lives one button
 * inside, preserving the ?tab= target.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { routePage } from "../lib/route.js";

test("paste mode: paired → the scan window", () => {
  assert.equal(routePage("paste", true), "scan.html");
});

test("paste mode: unpaired → the popup (the mode picker first, the pairing inside)", () => {
  assert.equal(routePage("paste", false), "popup.html");
});

test("no mode stored = paste (the default)", () => {
  assert.equal(routePage(undefined, true), "scan.html");
  assert.equal(routePage(undefined, false), "popup.html");
});

test("full mode: the vault surface regardless of the pairing", () => {
  assert.equal(routePage("full", true), "popup.html");
  assert.equal(routePage("full", false), "popup.html");
});
