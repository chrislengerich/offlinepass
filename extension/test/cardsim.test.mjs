/**
 * THE CARD SIM's TESTS — the APDU whitelist, BEHAVIORALLY: the full
 * decrypt pipeline (the envelopeTo's real OpenPGP envelope →
 * decryptWithCard) runs against the OpenPgpCardSim through
 * withConnector's envelope, and EVERY APDU the layer sent is asserted
 * against the read/decrypt whitelist — the admin/keygen/reset/sign/
 * lifecycle commands fail the test on their ARRIVAL. The pin's
 * once-per-card-power-session is proven at the APDU level: the second
 * decrypt on the same (still-plugged) sim sends ZERO verify APDUs.
 *
 * THE ORDERING: globalThis.chrome is set BEFORE the card modules'
 * import (the transport-connector's onMessageExternal guard reads it
 * at evaluation).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

globalThis.chrome = {
  management: {
    async get() { managementLog.push(["get"]); return { enabled: connectorState }; },
    async setEnabled(appId, enabled) {
      managementLog.push(["setEnabled", enabled]); connectorState = enabled;
    },
  },
  runtime: {
    async sendMessage(appId, msg) {
      managementLog.push(["sendMessage", msg?.type]);
      if (msg?.type === "ping") {
        pongDispatch({ type: "pong", data: {} }, { id: appId });
      }
      return {};
    },
    onMessageExternal: { addListener(fn) { pongDispatch = fn; } },
  },
};
let connectorState = false;
let pongDispatch = null;
const managementLog = [];

const { OpenPgpCard } = await import("../card/openpgp.js");
const { setPinPrompt } = await import("../card/openpgp.js");
const { withConnector } = await import("../card/transport.js");
const { decryptWithCard } = await import("../card/decrypt.js");
const { sealStore } = await import("../lib/sealstore.js");
const { rsaRecipient, envelopeTo } = await import("./fakecard.mjs");
const { OpenPgpCardSim } = await import("./cardsim.mjs");
const { serialize } = await import("../vault.js");

const PAYLOAD = JSON.stringify({ rev: 1, vaults: { local: { items: [
  { data: { metadata: { name: "Sim Entry", itemUuid: "sim-1" },
    content: { itemUsername: "ko", password: "the-sim-pw",
      urls: [], totpUri: "", modifyTime: 1 } } },
] } } });

const ALLOWED_INS = new Set([0xa4, 0xca, 0xc0, 0x20, 0x2a]);
const BANNED = (a) =>
  (a[1] === 0x20 && a[3] === 0x83) ||   // the ADMIN pin's verify
  a[1] === 0x47 ||                      // the generate asymmetric keypair
  a[1] === 0x24 ||                      // the reset retry counter
  (a[1] === 0x2a && a[2] === 0x9e) ||   // the PSO:SIGN
  a[1] === 0xe4 || a[1] === 0x44;       // the terminate / the activate

function buildSim(recipient) {
  // THE DEC'S FINGERPRINT = the ENCRYPTION SUBKEY's (the PKESK's keyid
  // = its last 8 bytes — the gate's match is the sim's contract).
  const subkey = recipient.key.privateKey.getKeys()
    .find((k) => k.keyPacket.constructor.name === "SecretSubkeyPacket");
  const fp = subkey.keyPacket.getFingerprintBytes();
  return new OpenPgpCardSim({
    decFingerprint: Uint8Array.from(fp),
    pin: "123456",
    rsaJwk: recipient.jwk,
    modulusLen: recipient.modulusLen,
  });
}

test("the sim's full pipeline: the envelope → the APDU whitelist → the payload", async () => {
  const recipient = await rsaRecipient();
  const sim = buildSim(recipient);
  const env = { rev: 1, deletedItemUuids: [], vaults: { local: { items: [] } } };
  const blob = await envelopeTo([recipient], PAYLOAD);

  setPinPrompt(async () => "123456");   // the USER pin (the masked modal's shape)

  const closed = [];
  const out = await withConnector(async (transport) => {
    const card = new OpenPgpCard(transport);
    await card.select();
    return decryptWithCard(blob, card, () => {});
  }, () => {}, async () => ({
    xfrBlock: (apdu) => sim.xfr(apdu),
    disconnect: async () => { closed.push("disconnect"); managementLog.push(["disconnect"]); },
  }));

  assert.equal(new TextDecoder().decode(out.data), PAYLOAD,
    "the APDU-level card sim opens the real envelope");

  // THE WHITELIST: every APDU in the allowed INS set; the verify's P2 =
  // the user's 0x82; the DEC's shape.
  for (const a of sim.log) {
    assert.ok(ALLOWED_INS.has(a[1]),
      "the INS 0x" + a[1].toString(16) + " outside the whitelist");
    if (a[1] === 0x20) assert.equal(a[3], 0x82, "the verify's P2");
    if (a[1] === 0x2a) { assert.equal(a[2], 0x80); assert.equal(a[3], 0x86); }
    assert.ok(!BANNED(a),
      "the BANNED command arrived: " + a.map((b) =>
        b.toString(16).padStart(2, "0")).join(" "));
  }
  // THE LIFECYCLE: the connector's toggles = the enable then the
  // disable (the envelope's shape — the SIM's log proves the sim was
  // the transport the callback drove).
  assert.ok(sim.log.some((a) => a[1] === 0xa4), "the select rode the sim");
  // THE PIN'S ONCE: the first decrypt = exactly ONE verify APDU.
  assert.equal(sim.verifyCount, 1,
    "the lazy verify: ONE prompt cycle for the first decrypt");
  // THE CLEAN CLOSE BEFORE THE DISABLE (the measured uncaught
  // "disconnected port object" — the lib's pinger posting to the port
  // the app's death disconnected): the transport's disconnect runs
  // BEFORE the final setEnabled(false).
  assert.deepEqual(closed, ["disconnect"], "the transport's close ran");
  const timeline = managementLog.map((c) => c[0] + (c[1] !== undefined ? ":" + c[1] : ""));
  const disableIdx = timeline.lastIndexOf("setEnabled:false");
  const closeIdx = timeline.indexOf("disconnect");
  assert.ok(closeIdx > -1 && disableIdx > closeIdx,
    "the disconnect precedes the app's disable: " + timeline.join(" → "));
});

test("the sim's SECOND decrypt: ZERO verify APDUs (the card remembers)", async () => {
  const recipient = await rsaRecipient();
  const sim = buildSim(recipient);
  const blob = await envelopeTo([recipient], PAYLOAD);
  setPinPrompt(async () => "123456");

  const drive = () => withConnector(async (transport) => {
    const card = new OpenPgpCard(transport);
    await card.select();
    return decryptWithCard(blob, card, () => {});
  }, () => {}, async () => ({ xfrBlock: (apdu) => sim.xfr(apdu) }));

  await drive();  // the first: the prompt fires, the card's pw1 sets
  const afterFirst = sim.verifyCount;
  assert.equal(afterFirst, 1);

  // THE GUARD: from here ANY prompt fires — the second decrypt must
  // ride the card's remembered state.
  setPinPrompt(async () => { throw new Error("THE PROMPT MUST NOT FIRE"); });
  const out = await drive();
  assert.equal(new TextDecoder().decode(out.data), PAYLOAD);
  assert.equal(sim.verifyCount, afterFirst,
    "the SECOND decrypt sent ZERO verify APDUs — the pin's spam is dead " +
    "(the card hardware's remembered PW1, the lazy verify's silence)");
});

test("the burn-guard: the wrong pin = ONE prompt per envelope; the same-instance retry = zero", async () => {
  // THE MEASURED LOCK: each verify APDU decrements the counter — the
  // guessing loop burns the card toward its lock. The REAL
  // ensureDecVerified's guard (one prompt per INSTANCE) through the
  // sim: the wrong pin → 63C3 → the named failure; the SAME instance's
  // second decryptWithCard prompts ZERO times (the retry = the
  // re-plug, the fresh transport).
  const recipient = await rsaRecipient();
  const sim = buildSim(recipient);
  sim.pin = "123456";                  // the card's truth
  const blob = await envelopeTo([recipient], PAYLOAD);
  let prompts = 0;
  setPinPrompt(async () => { prompts++; return "0000"; });   // the USER's wrong guess

  await withConnector(async (transport) => {
    const card = new OpenPgpCard(transport);
    await card.select();
    // The FIRST decryptWithCard: the 6982 → ONE prompt → the WRONG pin
    // ("0000" ≠ the card's "123456") → 63C3 → the failure propagates
    // (the loop aborts — no second verify against the counter).
    await assert.rejects(() => decryptWithCard(blob, card, () => {}),
      (e) => e.sw === 0x63c3 || /63c3|pin/i.test(e.message || ""));
    assert.equal(sim.verifyCount, 1, "exactly ONE verify APDU against the counter");
    assert.equal(prompts, 1, "exactly ONE prompt cycle");
    // The SAME instance's second call: the burn-guard's
    // __pw1Prompted = false-returning — the retry = the re-plug.
    await assert.rejects(() => decryptWithCard(blob, card, () => {}));
    assert.equal(prompts, 1, "the instance's guard: NO second prompt");
    assert.equal(sim.verifyCount, 1, "NO second verify APDU");
    return true;
  }, () => {}, async () => ({ xfrBlock: (apdu) => sim.xfr(apdu) }));
});

test("THE FULL CIRCLE: sealStore's blobs open through the card sim", async () => {
  const recipient = await rsaRecipient();
  const sim = buildSim(recipient);
  const recipients = [recipient.key.publicKey];
  const env = { rev: 4, deletedItemUuids: [], vaults: { local: { items: [
    { itemId: "u-s", shareId: "local", state: 1,
      data: { type: "login", metadata: { name: "Sealed Entry", itemUuid: "u-s",
        note: "the sealed note" },
        content: { itemUsername: "ko", itemEmail: "", password: "the-sealed-pw",
          urls: ["https://sealed.example"], totpUri: "", modifyTime: 9 } } },
  ] } } };
  setPinPrompt(async () => "123456");
  const store = await sealStore(env, recipients);
  // The SIM opens the store's manifest blob AND the per-item secret —
  // the seal↔card loop closed (the two suites' opposite ends meet).
  await withConnector(async (transport) => {
    const card = new OpenPgpCard(transport);
    await card.select();
    const manifest = await (await import("../lib/sealstore.js"))
      .unsealManifest(store, card, () => {});
    assert.equal(manifest.length, 1);
    assert.equal(manifest[0].name, "Sealed Entry");
    const sec = await (await import("../lib/sealstore.js"))
      .unsealSecret(store, "u-s", card, () => {});
    assert.equal(sec.password, "the-sealed-pw");
    assert.equal(sec.note, "the sealed note");
    return true;
  }, () => {}, async () => ({ xfrBlock: (apdu) => sim.xfr(apdu) }));
});
