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
    async get() { return { enabled: connectorState }; },
    async setEnabled(appId, enabled) { connectorState = enabled; },
  },
  runtime: {
    async sendMessage(appId, msg) {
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

const { OpenPgpCard } = await import("../card/openpgp.js");
const { setPinPrompt } = await import("../card/openpgp.js");
const { withConnector } = await import("../card/transport.js");
const { decryptWithCard } = await import("../card/decrypt.js");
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

  const out = await withConnector(async (transport) => {
    const card = new OpenPgpCard(transport);
    await card.select();
    return decryptWithCard(blob, card, () => {});
  }, () => {}, async () => ({ xfrBlock: (apdu) => sim.xfr(apdu) }));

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
