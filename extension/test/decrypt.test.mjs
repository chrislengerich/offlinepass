/**
 * THE CARD-IN-THE-MIDDLE DECRYPT CONTRACT: decryptWithCard() over a
 * FAKE card (node crypto, software RSA keys — see fakecard.mjs) — the
 * same pipeline the extension pages run, with the hardware's PSO:DEC
 * response shapes reproduced:
 *
 *  - the OLD applet shape = the full PKCS#1 type-2 block (00 02 PS 00
 *    M) out of the raw RSA — decryptWithCard's stripType2 strips;
 *  - the NEW applet shape = the unpadded M — parsed directly;
 *  - the multi-recipient envelope = the PKESKs tried in order, the
 *    card opens ITS recipient (the ENCRYPTION SUBKEY's, not the
 *    primary's — the measured rule);
 *  - the WRONG CARD = the mismatch: the card decrypts a foreign
 *    recipient's PKESK into garbage → the checksum rejects it → the
 *    named "opens none of the N" error (distinct from blank);
 *  - the BLANK CARD = no GPG key on the DEC slot → the named
 *    initialize-the-key-set error (the discrimination the paired-key
 *    interaction needs: blank ≠ wrong);
 *  - the EdDSA PKESK (algo 22) cannot decrypt — rejected by name.
 *
 * The session-key shapes and the SEIPD framing compatibility against
 * the REAL device vault files were hardware-measured (the phase-2
 * probe); this suite pins the pipeline logic on the reproducible
 * fixtures.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { rsaRecipient, fakeRsaCard, fakeBlankCard, envelopeTo } from "./fakecard.mjs";

const { decryptWithCard, DecryptError } = await import("../card/decrypt.js");

const PAYLOAD = JSON.stringify({ rev: 1, vaults: { local: { items: [] } } });

test("the RSA card-in-the-middle decrypt — the OLD applet shape (the full type-2 block)", async () => {
  const recipient = await rsaRecipient();
  const blob = await envelopeTo([recipient], PAYLOAD);
  const out = await decryptWithCard(blob, fakeRsaCard(recipient, "old"),
    () => {});
  assert.equal(new TextDecoder().decode(out.data), PAYLOAD);
});

test("the RSA decrypt — the NEW applet shape (the unpadded M)", async () => {
  const recipient = await rsaRecipient();
  const blob = await envelopeTo([recipient], PAYLOAD);
  const out = await decryptWithCard(blob, fakeRsaCard(recipient, "new"),
    () => {});
  assert.equal(new TextDecoder().decode(out.data), PAYLOAD);
});

test("the multi-recipient envelope: the PKESKs tried in order, the card opens ITS recipient", async () => {
  const mine = await rsaRecipient();
  const other = await rsaRecipient();
  const blob = await envelopeTo([other, mine], PAYLOAD);  // the card's is SECOND
  const out = await decryptWithCard(blob, fakeRsaCard(mine, "old"), () => {});
  assert.equal(new TextDecoder().decode(out.data), PAYLOAD);
});

test("the WRONG CARD: the foreign recipient's PKESK decrypts to garbage — the named mismatch", async () => {
  const foreign = await rsaRecipient();
  const blob = await envelopeTo([foreign], PAYLOAD);
  // The card = a DIFFERENT key: the raw RSA decrypt still runs (the
  // hardware does too) but produces garbage — the checksum rejects it.
  const other = await rsaRecipient();
  await assert.rejects(
    decryptWithCard(blob, fakeRsaCard(other, "old"), () => {}),
    (e) => e instanceof DecryptError && e.message.includes("opens none of the 1 recipient(s)"));
});

test("the BLANK CARD: no GPG key on the DEC slot — the named initialize-the-key-set error", async () => {
  const blob = await envelopeTo([await rsaRecipient()], PAYLOAD);
  await assert.rejects(
    decryptWithCard(blob, fakeBlankCard(), () => {}),
    (e) => e instanceof DecryptError && e.message.includes("no GPG key"));
});

test("the EdDSA PKESK (algo 22) is rejected by name (it cannot decrypt)", async () => {
  // The synthetic v3 PKESK with the EdDSA algorithm byte — the whole
  // point: decryptWithCard refuses BEFORE any card op.
  const recipient = await rsaRecipient();
  const blob = await envelopeTo([recipient], PAYLOAD);
  // Swap the PKESK's algorithm byte (9 → 22): the rest stays structurally
  // valid, so openpgp.readMessage accepts it and the dispatch sees 22.
  const m = Buffer.from(blob);
  let p = 0;
  outer: while (p < m.length) {
    const first = m[p]; const tag = first & 0x3f; const lt = first & 3;
    let len, hdr;
    if (lt === 0) { len = m[p + 1]; hdr = 2; }
    else if (lt === 1) { len = ((m[p + 1] & 0x1f) << 8 | m[p + 2]) + 192; hdr = 3; }
    else { len = (m[p + 1] << 24 | m[p + 2] << 16 | m[p + 3] << 8 | m[p + 4]); hdr = 5; }
    if (tag === 1) { m[p + hdr + 9] = 22; break outer; }
    p += hdr + len;
  }
  await assert.rejects(
    decryptWithCard(m, fakeRsaCard(recipient, "old"), () => {}),
    (e) => e instanceof DecryptError && e.message.includes("EdDSA cannot decrypt"));
});

// -- THE PW1 GATE (the verify-on-demand: the measured freshly-plugged
//    key's PSO:DEC fails with the 6982/6985 until the PIN) --------------

test("the PW1 gate: the prompt + the verify + the retry of the SAME recipient", async () => {
  const recipient = await rsaRecipient();
  const blob = await envelopeTo([recipient], PAYLOAD);
  const base = fakeRsaCard(recipient, "new");
  let verified = false;
  let prompts = 0;
  let pinPromptHook = null;
  pinPromptHook = async (attempt) => (prompts < 2 ? "123456" : null);
  const flaky = Object.assign(Object.create(base), {
    async ensureDecVerified() {
      const p = await pinPromptHook?.(0);
      if (p == null) return false;
      await this.verifyPin(p);
      return verified;
    },
    async psodec(ct, dk) {
      if (!verified) {
        const e = new Error("the card status 0x6982");
        e.sw = 0x6982;
        throw e;
      }
      return base.psodec(ct, dk);
    },
    async verifyPin(pin) {
      prompts++;
      if (pin === "123456") { verified = true; return; }
      const e = new Error("the card status 0x63c2");
      e.sw = 0x63c2;
      throw e;
    },
  });
  const { setPinPrompt } = await import("../card/openpgp.js");
  setPinPrompt((a) => pinPromptHook?.(a));
  const lines = [];
  const out = await decryptWithCard(blob, flaky, (l) => lines.push(l));
  assert.ok(out.data, "the decrypt succeeds after the verify");
  assert.equal(prompts, 1, "one prompt (the correct PIN on the first attempt)");
  assert.ok(lines.some((l) => l.includes("the card wants its user PIN")),
    "the gate logs the prompting");
  setPinPrompt(null);
});

test("the PW1 gate declined → the named failure, no hang", async () => {
  const recipient = await rsaRecipient();
  const blob = await envelopeTo([recipient], PAYLOAD);
  const base = fakeRsaCard(recipient, "new");
  let verified = false;
  let pinPromptHook = null;
  const flaky = Object.assign(Object.create(base), {
    async ensureDecVerified() { return false; }, // THE DECLINE
    async psodec(ct, dk) {
      if (!verified) { const e = new Error("0x6982"); e.sw = 0x6982; throw e; }
      return base.psodec(ct, dk);
    },
    async verifyPin() { verified = true; }, // the user's correct PIN given
  });
  const { setPinPrompt } = await import("../card/openpgp.js");
  setPinPrompt(() => null); // THE DECLINE
  await assert.rejects(() => decryptWithCard(blob, flaky), DecryptError);
  setPinPrompt(null);
});

test("the PW1 gate: the wrong PIN rides the counter, the correct one on the retry", async () => {
  const recipient = await rsaRecipient();
  const blob = await envelopeTo([recipient], PAYLOAD);
  const base = fakeRsaCard(recipient, "new");
  let verified = false;
  const pin = "000000";
  let pinPromptHook = null;
  pinPromptHook = async (attempt) => {
    tried.push(attempt);
    return attempt === 0 ? "999999" : pin; // the wrong first, the correct second
  };
  const flaky = Object.assign(Object.create(base), {
    // THE CLASS'S SHAPE: the 0x63CX counter → the re-prompt loop (the
    // wrong PIN then the correct — the counter rides the prompts).
    async ensureDecVerified() {
      for (let attempt = 0; attempt < 3; attempt++) {
        const p = await pinPromptHook?.(attempt);
        if (p == null) return false;
        try {
          await this.verifyPin(p);
          verified = true;
          return true;
        } catch (e) {
          if (e.sw && (e.sw & 0xff00) === 0x6300) continue;
          throw e;
        }
      }
      return false;
    },
    async psodec(ct, dk) {
      if (!verified) { const e = new Error("0x6982"); e.sw = 0x6982; throw e; }
      return base.psodec(ct, dk);
    },
    async verifyPin(p) {
      if (p === pin) { verified = true; return; }
      const e = new Error("the card status 0x63c2");
      e.sw = 0x63c2;
      throw e;
    },
  });
  const { setPinPrompt } = await import("../card/openpgp.js");
  const tried = [];
  setPinPrompt((a) => pinPromptHook?.(a));
  const out = await decryptWithCard(blob, flaky);
  assert.ok(out.data, "the decrypt succeeds on the corrected retry");
  assert.equal(tried.length, 2, "the counter rode the second prompt");
  setPinPrompt(null);
});

// -- THE PQ RECIPIENT'S ARRIVAL (the vault sealed to [card, PQ]) ----------
// The PQ (ML-KEM composite) PKESK is one the card can never open — the
// pre-filter must skip it (zero card ops) and the card's OWN PKESK must
// still open the envelope.

test("the PQ PKESK in the envelope: skipped by key-id, zero card ops on it", async () => {
  const mine = await rsaRecipient();
  const pqTarget = await rsaRecipient();   // a foreign recipient's slot
  const blob = await envelopeTo([pqTarget, mine], PAYLOAD);  // the PQ's FIRST
  // Patch the FIRST PKESK's algorithm byte to the ML-KEM composite (35):
  // a real PQ envelope's PKESK looks exactly like this shape-wise (a v3
  // PKESK whose algorithm byte says 35) — the field's bytes don't matter,
  // the pipeline must never LOOK at them (the skip is by key-id).
  const m = Buffer.from(blob);
  let p = 0;
  outer: while (p < m.length) {
    const first = m[p]; const tag = first & 0x3f; const lt = first & 3;
    let len, hdr;
    if (lt === 0) { len = m[p + 1]; hdr = 2; }
    else if (lt === 1) { len = ((m[p + 1] & 0x1f) << 8 | m[p + 2]) + 192; hdr = 3; }
    else { len = (m[p + 1] << 24 | m[p + 2] << 16 | m[p + 3] << 8 | m[p + 4]); hdr = 5; }
    if (tag === 1) { m[p + hdr + 9] = 35; break outer; }
    p += hdr + len;
  }
  // The card WITH the DEC fingerprint (the real card's shape — the gate
  // and the pre-filter both key on it) + the psodec counter.
  const base = fakeRsaCard(mine, "old");
  const decFingerprint = (() => {
    // The tail must END-match the mine recipient's PKESK key-id — the
    // ground truth is the envelope itself: walk to the SECOND tag-1
    // packet (the envelope = [pqTarget, mine]) and take its 8-byte id,
    // exactly the bytes parsePkesk renders as lowercase hex.
    const m2 = Buffer.from(blob);
    const ids = [];
    let p2 = 0;
    while (p2 < m2.length) {
      const first = m2[p2]; const tag = first & 0x3f; const lt = first & 3;
      let len, hdr;
      if (lt === 0) { len = m2[p2 + 1]; hdr = 2; }
      else if (lt === 1) { len = ((m2[p2 + 1] & 0x1f) << 8 | m2[p2 + 2]) + 192; hdr = 3; }
      else { len = (m2[p2 + 1] << 24 | m2[p2 + 2] << 16 | m2[p2 + 3] << 8 | m2[p2 + 4]); hdr = 5; }
      if (tag === 1) ids.push([...m2.slice(p2 + hdr + 1, p2 + hdr + 9)]
        .map((b) => b.toString(16).padStart(2, "0")).join(""));
      p2 += hdr + len;
    }
    const keyId = ids[1]; // mine's (the second PKESK)
    const fp = Buffer.alloc(20);
    Buffer.from(keyId, "hex").copy(fp, 12);
    return new Uint8Array(fp);
  })();
  let psodecCalls = 0;
  const counted = Object.assign(Object.create(base), {
    decPublicKey: async () => ({ ...await base.decPublicKey(), decFingerprint }),
    async psodec(ct, dk) { psodecCalls++; return base.psodec(ct, dk); },
  });
  const out = await decryptWithCard(m, counted, () => {});
  assert.equal(new TextDecoder().decode(out.data), PAYLOAD);
  assert.equal(psodecCalls, 1, "exactly ONE psodec — the card's own PKESK; the PQ one skipped");
});
