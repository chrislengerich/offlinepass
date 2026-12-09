/**
 * THE CONNECTOR ENVELOPE's LIFECYCLE (the behavioral pins over the
 * fake chrome + the injected opener — no real routes, no vendored
 * lib): the enable ONLY when actually disabled; the disable
 * UNCONDITIONAL (even on the callback's throw — the measured
 * inconsistency); the readiness race handled (the Connector's
 * listener startup = the delivery errors, then the pong); the
 * callback receives the opened transport. THE SEAM IS THE POINT.
 *
 * THE ORDERING MATTERS: globalThis.chrome is set BEFORE the module's
 * dynamic import — the transport-connector's onMessageExternal guard
 * reads it at evaluation.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

// -- THE FAKE CHROME (the management records; the runtime echoes the
//    pong AFTER the seeded number of the delivery failures — the
//    startup-race model) --------------------------------------------------
const managementCalls = [];
let connectorState = false;     // the Connector app's enabled state
let pongFailures = 0;           // the seeded delivery errors (the race)

globalThis.chrome = {
  management: {
    async get(appId) {
      managementCalls.push(["get", appId]);
      return { enabled: connectorState };
    },
    async setEnabled(appId, enabled) {
      managementCalls.push(["setEnabled", appId, enabled]);
      connectorState = enabled;
    },
  },
  runtime: {
    async sendMessage(appId, msg) {
      managementCalls.push(["sendMessage", appId, msg.type]);
      if (pongFailures > 0) { pongFailures--; throw new Error("no receiver"); }
      if (msg?.type === "ping") {
        // The pong arrives via OUR onMessageExternal listener (the
        // sent-back message's shape — the Connector's model).
        pongDispatch({ type: "pong", data: {} }, { id: appId });
      }
      return {};
    },
    onMessageExternal: {
      addListener(fn) { pongDispatch = fn; },
    },
  },
};
let pongDispatch = null;

const CONNECTOR_APP_ID = (await import("../card/transport-connector.js"))
  .CONNECTOR_APP_ID;
const { withConnector } = await import("../card/transport.js");

/** The fake opener: the transport = the recorded xfrBlock. */
function fakeOpener(recorded) {
  return async () => ({
    xfrBlock: async (apdu) => { recorded.push(Array.from(apdu)); return new Uint8Array([0x90, 0x00]); },
  });
}

test("the envelope: the enable → the callback's transport → the disable", async () => {
  connectorState = false;
  const recorded = [];
  const out = await withConnector(async (t) => {
    recorded.push("cb");
    await t.xfrBlock(new Uint8Array([0x00, 0xa4, 0x04, 0x00, 0x06]));
    return "done";
  }, () => {}, fakeOpener(recorded));
  assert.equal(out, "done");
  assert.deepEqual(recorded, ["cb", [0, 164, 4, 0, 6]],
    "the callback received the opened transport and drove its xfrBlock");
  const enabled = managementCalls.filter((c) => c[0] === "setEnabled");
  assert.deepEqual(enabled.map((c) => c[2]), [true, false],
    "the enable FIRST, the disable LAST — the envelope's shape");
  assert.ok(managementCalls.some((c) => c[0] === "sendMessage" && c[2] === "ping"),
    "the readiness probe ran before the open");
});

test("the envelope: the callback's THROW still disables (the measured consistency)", async () => {
  connectorState = true; // the already-enabled: no enable call either
  managementCalls.length = 0;
  await assert.rejects(
    () => withConnector(async () => { throw new Error("the op's boom"); },
      () => {}, async () => ({ xfrBlock: async () => new Uint8Array([0x90, 0x00]) })),
    /the op's boom/,
    "the callback's error propagates (the caller's catch logs it)");
  const enabled = managementCalls.filter((c) => c[0] === "setEnabled");
  assert.deepEqual(enabled.map((c) => c[2]), [false],
    "the ALREADY-enabled: no setEnabled(true) churn; the disable STILL ran");
});

test("the envelope: the readiness race — the delivery errors, then the pong", async () => {
  connectorState = false;
  pongFailures = 2; // the Connector's listener not up for the first two pings
  managementCalls.length = 0;
  let opened = 0;
  await withConnector(async () => { opened++; }, () => {},
    async () => ({ xfrBlock: async () => new Uint8Array([0x90, 0x00]) }));
  assert.equal(opened, 1);
  const pings = managementCalls.filter((c) => c[0] === "sendMessage" && c[2] === "ping");
  assert.ok(pings.length >= 3,
    "the ping retried past the startup race (" + pings.length + " pings)");
});

test("the readiness probe ADVISES, never blocks (the all-pings-fail → the open still runs)", async () => {
  // The WebUSB route may still serve when the Connector's dead — the
  // probe's exhaustion must NOT hard-gate the open.
  connectorState = false;
  pongFailures = 99;
  managementCalls.length = 0;
  let opened = 0;
  await withConnector(async () => { opened++; }, () => {},
    async () => ({ xfrBlock: async () => new Uint8Array([0x90, 0x00]) }));
  assert.equal(opened, 1,
    "the probe's exhaustion = the open proceeds (the routes decide, not the ping)");
});
