/**
 * cardsim.mjs — THE OPENPGP CARD SIMULATOR (the APDU-level fixture,
 * built from what the card layer knows and assumes about the
 * hardware):
 *
 *   SELECT        00 A4 04 00 + the OpenPGP AID → 9000
 *   GET DATA      00 CA P1 P2 → the DO (the composite 6E; the 7F49
 *                 refused 6A82 — driving the layer's composite
 *                 fallback, the firmware-gap's real shape)
 *   PW1 VERIFY    00 20 00 82 + the PIN block → 9000 + the card's
 *                 remembered state | 63C3 (the attempts) — THE ADMIN'S
 *                 0x83 SLOT IS NEVER WIRED (the sim answers 6D00 and
 *                 the whitelist's test fails on the arrival itself)
 *   PSO:DEC       00 2A 80 86 + the 0x00-prefixed padded block → the
 *                 RAW RSA modexp (the PKCS#1 type-2 block out — the
 *                 decrypt.js's stripType2) | 6982 when the PW1's down
 *
 * EVERY APDU rides `log` — the whitelist's behavioral assertion (the
 * admin/keygen/reset/sign/lifecycle commands can't slip through
 * unnoticed: the test fails on the ARRIVAL, not the effect).
 *
 * The composite's shape mirrors the layer's parser exactly: the 6E's
 * outer = the 2-byte length; the walk's two-byte tags (5F/7F-class)
 * consume two tag bytes; the C2 = the RSA attrs (01, bits-hi, bits-lo,
 * eBits-hi, eBits-lo…); the C5 = the 3×20-byte fingerprints with the
 * DEC in the middle; NO 7F74 (the KDF-DO) — the PIN block = the raw
 * bytes, the layer's none-algorithm path.
 */
import crypto from "node:crypto";

const AID = [0xd2, 0x76, 0x00, 0x01, 0x24, 0x01];

function tlv(tag, bytes) {
  const tagBytes = tag > 0xff ? [tag >> 8, tag & 0xff] : [tag];
  if (bytes.length > 127) {
    return new Uint8Array([...tagBytes, 0x81, bytes.length, ...bytes]);
  }
  return new Uint8Array([...tagBytes, bytes.length, ...bytes]);
}

export class OpenPgpCardSim {
  constructor({ decFingerprint, pin = "1234", rsaJwk, modulusLen }) {
    if (!decFingerprint || decFingerprint.length !== 20) {
      throw new Error("the sim needs the DEC slot's 20-byte fingerprint");
    }
    this.decFingerprint = decFingerprint;
    this.pin = pin;
    this.priv = crypto.createPrivateKey({ key: rsaJwk, format: "jwk" });
    this.modulusLen = modulusLen;
    this.pw1 = false;        // the card's remembered PW1 verification
    this.verifyCount = 0;    // the verify APDUs (the pin-spam's meter)
    this.log = [];           // EVERY APDU — the whitelist's source
  }

  composite() {
    const aid = tlv(0x4f, AID);
    const hist = tlv(0x5f52, [0x00, 0x00]);
    const c0 = tlv(0xc0, [0x00, 0x20, 0x20, 0x20, 0x00, 0x00]);
    const c2 = tlv(0xc2, [0x01,
      (this.modulusLen * 8) >> 8, (this.modulusLen * 8) & 0xff,
      0x00, 0x11]);                       // RSA, 2048 bits, e = 65537
    const c5 = tlv(0xc5, [
      ...new Uint8Array(20).fill(0x11),   // the SIG's fps (irrelevant)
      ...this.decFingerprint,             // THE DEC's — the gate's match
      ...new Uint8Array(20).fill(0x33),   // the AUT's
    ]);
    const disc = tlv(0x73, [...c0, ...c2, ...c5]);
    // THE 6E's OUTER = [0x6E, 0x82, lenHi, lenLo, body] — the layer's
    // parser skips resp[1] (the 0x82 marker) and reads the 2-byte
    // length at resp[2..3] unconditionally (the sim's first drafts —
    // the short form, then the bare 2-byte — walked garbage → the
    // "no GPG key" misdiagnosis).
    const body = [...aid, ...hist, ...disc];
    return new Uint8Array([0x6e, 0x82, (body.length >> 8) & 0xff,
      body.length & 0xff, ...body]);
  }

  xfr(apdu) {
    const a = Array.from(apdu);
    this.log.push(a);
    const ins = a[1], p1 = a[2], p2 = a[3];
    const sw = (lo) => new Uint8Array([...lo, 0x90, 0x00]);

    if (ins === 0xa4 && p1 === 0x04 && p2 === 0x00) {
      const sent = a.slice(5, 5 + (a[4] || 0));
      const ok = sent.length === AID.length &&
        sent.every((b, i) => b === AID[i]);
      return ok ? sw([]) : this.err(0x6a82);
    }
    if (ins === 0xca) {
      if (p1 === 0x00 && p2 === 0x6e) return sw(this.composite());
      if (p1 === 0x7f && p2 === 0x49) return this.err(0x6a82);
      return this.err(0x6a82);            // the DOs the layer never reads
    }
    if (ins === 0x20) {
      if (p2 === 0x83) return this.err(0x6d00); // the admin: NEVER wired
      if (p2 !== 0x82) return this.err(0x6d00);
      this.verifyCount++;
      const block = a.slice(5, 5 + (a[4] || 0));
      const pinBytes = Array.from(new TextEncoder().encode(this.pin));
      if (block.length === pinBytes.length &&
          block.every((b, i) => b === pinBytes[i])) {
        this.pw1 = true;
        return sw([]);
      }
      return this.err(0x63c3);            // the wrong pin: the attempts
    }
    if (ins === 0x2a && p1 === 0x80 && p2 === 0x86) {
      if (!this.pw1) return this.err(0x6982);
      // THE LADDER'S DISPATCH by the frame-length consistency: the
      // extended (apduExt) = [4 hdr][3 Lc][Lc body][3 Le]; the short =
      // [5 hdr][Lc body][0-1 Le]; the first ladder rung (the
      // multi-byte Lc in the short form) = malformed by construction —
      // the layer EXPECTS the 6700 and advances.
      const lcExt = (a[4] << 16) | (a[5] << 8) | a[6];
      const isExt = a.length === 7 + lcExt + 3;
      let body = null;
      if (isExt) body = a.slice(7, 7 + lcExt);
      else if (a.length >= 5 + a[4]) body = a.slice(5, 5 + a[4]);
      if (!body || body[0] !== 0x00 || body.length !== 1 + this.modulusLen) {
        return this.err(0x6700);          // the ladder's length-error rung
      }
      const padded = Buffer.from(body.slice(1));
      const raw = crypto.privateDecrypt(
        { key: this.priv, padding: crypto.constants.RSA_NO_PADDING }, padded);
      return sw(raw);                     // the type-2 block, unstripped
    }
    if (ins === 0xc0) return sw([]);      // the GET RESPONSE: nothing held
    return this.err(0x6d00);              // the unsupported INS
  }

  err(sw) { return new Uint8Array([sw >> 8, sw & 0xff]); }
}
