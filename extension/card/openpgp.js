/**
 * The OpenPGP applet over the CCID transport — the operations the
 * extension's decrypt needs. The same card contract the Android's
 * YubiKitCardDecrypt implements (docs/crypto session notes):
 *   - the RSA PSO:DEC: the PKESK's MPI (zero-padded to the modulus) in,
 *     the PKCS#1 type-2 block (or the unpadded M on the newer applets) out
 *   - the ECDH PSO:DEC: the bare ephemeral point in, the plain session
 *     data out (the card performs the RFC 6637 KDF + the AES-key-unwrap)
 *   - the PIN verify with the "extended" flavor (P2=0x82 = the
 *     decrypt-capable; the P2=0x81 sign-only flavor fails PSO:DEC with
 *     0x6982 despite the verify's own 9000)
 *
 * The extended-length APDUs: the PSO:DEC for RSA-4096 = the 512-byte
 * command — the 3-byte extended header (0xC3-style lengths).
 */
import { openTransport } from "./transport.js";

// The OpenPGP applet's AID: D2 76 00 01 24 01 (the RID D276 + the
// application 000124 + the version 01). The previous value
// A0 00 00 00 03 00 00 00 was the GlobalPlatform ISD - the SELECT
// returned 0x6A82 file-not-found on the real key (the measured).
const OPENPGP_AID = [0xd2, 0x76, 0x00, 0x01, 0x24, 0x01];

// THE PIN-PROMPT HOOK (the module-level, the Android's openPgpPinPrompt
// pattern): the UI surfaces (the popup, the onboarding) set it; the
// decrypt path consumes it on the PW1-required statuses. The hook
// receives the attempt index (0-based) and returns the PIN or null
// (the declined).
let pinPromptHook = null;
export function setPinPrompt(fn) { pinPromptHook = fn; }

// THE CARD DEBUG HOOK (the pinPromptHook pattern): the raw exchanges'
// hex routed into the UI's status log (the round-trip diagnostics).
let cardDebugHook = null;
export function setCardDebug(fn) { cardDebugHook = fn; }
function cardDebug(s) { if (cardDebugHook) cardDebugHook(s); }
function hex(buf, max = 24) {
  const b = Array.from(buf instanceof Uint8Array ? buf : new Uint8Array(buf));
  const head = b.slice(0, max).map((x) => x.toString(16).padStart(2, "0")).join(" ");
  return (b.length > max ? head + " …(" + b.length + "B)" : head) || "(empty)";
}

// THE TOUCH-PROMPT HOOK: the UI surfaces set it; the decrypt path fires
// it with (true, label) when the card is about to be handed the PSO:DEC
// whose touch policy may make it blink-and-wait — the label names the
// transaction — and with (false) when the exchange finished.
// Fire-and-forget — the overlay's lifetime only.
let touchPromptHook = null;
export function setTouchPrompt(fn) { touchPromptHook = fn; }
export function touchNotify(on, label) {
  try { if (touchPromptHook) touchPromptHook(on, label); } catch (e) { /* the UI's */ }
}

export class OpenPgpCard {
  static async open(log) { return new OpenPgpCard(await openTransport(log)); }

  constructor(ccid) { this.ccid = ccid; }

  /** The session's end: the transport's disconnect (the PC/SC cleanup +
   *  the client-library Context's dispose — the port's closed so the
   *  library's log channel stops posting after the Connector's
   *  release). The card's PIN-verified state lives on the hardware. */
  async close() {
    try {
      if (this.ccid && typeof this.ccid.disconnect === "function") {
        await this.ccid.disconnect();
      }
    } catch (e) { /* the cleanup is best-effort */ }
  }

  apdu(cla, ins, p1, p2, data = [], le = 0) {
    const cmd = [cla, ins, p1, p2, data.length, ...data];
    if (le) cmd.push(le & 0xff);
    return new Uint8Array(cmd);
  }

  /** The extended-length command frame — THE ISO SHAPE: no short-Lc
   *  placeholder; the 3-byte Lc follows P2 directly (the spurious 0x00
   *  made the card parse Lc=0 then garbage = the measured 0x6700s on
   *  every extended form). The Le = 3 bytes, the SPECIFIC length
   *  (leExt=true = the data's own length — the RSA's response = the
   *  same block length as the input); the leExt=false = no Le. */
  apduExt(cla, ins, p1, p2, data, leExt = true) {
    const cmd = [cla, ins, p1, p2,
      (data.length >>> 16) & 0xff, (data.length >>> 8) & 0xff, data.length & 0xff,
      ...data];
    if (leExt) {
      const le = leExt === true ? data.length : leExt;
      cmd.push((le >>> 16) & 0xff, (le >>> 8) & 0xff, le & 0xff);
    }
    return new Uint8Array(cmd);
  }

  async send(apdu) {
    const resp = await this.ccid.xfrBlock(apdu);
    if (resp.length < 2) throw new Error("the empty card response");
    // THE VERIFY'S REDACTION: the INS 0x20 = the PIN verify — its data
    // IS the PIN — never in the logs (the measured leak in the debug
    // lines; the user's pin belongs to the card alone).
    cardDebug("APDU> " + (apdu[1] === 0x20
      ? hex(apdu.slice(0, 5)) + " [the pin redacted]"
      : hex(apdu)) + "  RSP< " + hex(resp, 16));
    const sw = (resp[resp.length - 2] << 8) | resp[resp.length - 1];
    if (sw === 0x9000) return resp.slice(0, resp.length - 2);
    // 6Cxx = the wrong Le - the card names the right one; re-send with it.
    if ((sw >> 8) === 0x6c) {
      return this.send(this.apdu(
        apdu[0], apdu[1], apdu[2], apdu[3],
        apdu.slice(5, 5 + apdu[4]), sw & 0xff));
    }
    // 61xx = the data's tail remains - the GET RESPONSE loop (each chunk
    // carries the announced byte count; the long DOs and the RSA-4096
    // responses arrive this way).
    if ((sw >> 8) === 0x61) {
      let data = Array.from(resp.slice(0, resp.length - 2));
      let le = sw & 0xff;
      for (let i = 0; i < 16; i++) {
        // The Le built explicitly (the apdu()'s le=0 omits the byte -
        // the 6100 case needs the Le=00 present, the measured 6700s).
        const r2 = await this.ccid.xfrBlock(
          new Uint8Array([0x00, 0xc0, 0x00, 0x00, le & 0xff]));
        if (r2.length < 2) throw new Error("the empty GET RESPONSE chunk");
        const sw2 = (r2[r2.length - 2] << 8) | r2[r2.length - 1];
        data.push(...r2.slice(0, r2.length - 2));
        if (sw2 === 0x9000) return data;
        if ((sw2 >> 8) !== 0x61) {
          const e = new Error(
            `the card status 0x${sw2.toString(16).padStart(4, "0")}` +
            " in the GET RESPONSE for the command " +
            `0x${apdu[0].toString(16)}/0x${apdu[1].toString(16)}`);
          e.sw = sw2; e.data = data;
          throw e;
        }
        le = sw2 & 0xff;
      }
      throw new Error("the GET RESPONSE loop ran off - " +
        `the command 0x${apdu[0].toString(16)}/0x${apdu[1].toString(16)}`);
    }
    const e = new Error(
      `the card status 0x${sw.toString(16).padStart(4, "0")}` +
      ` for the command 0x${apdu[0].toString(16)}/0x${apdu[1].toString(16)}`);
    e.sw = sw; e.data = resp.slice(0, resp.length - 2);
    throw e;
  }

  async select() {
    await this.send(this.apdu(0x00, 0xa4, 0x04, 0x00, OPENPGP_AID, 0));
  }

  /** The GET DATA: the tag in, the value out. The unauthenticated reads
   *  (the applet version, the fingerprints) need no PIN. The long DOs
   *  (the 7F49 DEC pubkey = 526 bytes for the RSA-4096) exceed the
   *  short APDU's 256-byte ceiling and the YubiKey's applet rejects the
   *  mis-sized forms with 0x6B00/0x6700 instead of the spec's 61xx
   *  chunking (the measured) - the ladder walks the valid encodings:
   *  the short with Le=0 (the gpg-style), the short bare, the extended
   *  3-byte Le, the Lc-then-Le variant; the 61xx chunking and the 6Cxx
   *  re-send are handled inside send(). */
  async getData(tagHi, tagLo, expectedLen = 0) {
    const read = async (apdu) => {
      const resp = await this.send(apdu);
      // The DO envelope, the two shapes: the two-byte tags (7F49) carry
      // the 2-byte length; the single-byte tags (4F, C5) carry the
      // 1-byte short-form length. Strip whichever fits, else the raw.
      if (tagHi && resp[0] === tagHi && resp[1] === tagLo) {
        const len = (resp[2] << 8) | resp[3];
        return resp.slice(4, 4 + len);
      }
      if (!tagHi && resp[0] === tagLo) {
        const len = resp[1];
        return resp.slice(2, 2 + len);
      }
      return resp;
    };
    const forms = [
      [0x00, 0xca, tagHi, tagLo, 0x00],
      [0x00, 0xca, tagHi, tagLo],
      [0x00, 0xca, tagHi, tagLo, 0x00, 0x00, 0x00],
      [0x00, 0xca, tagHi, tagLo, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    ];
    const retryable = new Set([0x6b00, 0x6700, 0x6a86, 0x6a87]);
    let lastErr = null;
    for (const form of forms) {
      try {
        return await read(new Uint8Array(form));
      } catch (e) {
        lastErr = e;
        if (!retryable.has(e.sw)) throw e;
      }
    }
    // THE DIAGNOSTIC PASS: the tag's rejected everywhere — ask the
    // neighbors. The C0 (the extended capabilities — its bytes tell
    // whether the extended APDUs are even claimed), the C5 (the
    // fingerprints — the DEC key's presence without the 7F49), the 6E
    // (the app data). Their SWs/hex ride the error into the log.
    const probe = async (tagHi2, tagLo2) => {
      try {
        const resp = await this.send(new Uint8Array(
          [0x00, 0xca, tagHi2, tagLo2, 0x00]));
        return "0x" + hex(resp, 14).replaceAll(" ", "");
      } catch (e) {
        return "the SW 0x" + (e.sw ? e.sw.toString(16).padStart(4, "0") : "????");
      }
    };
    throw new Error(
      `the GET DATA tag 0x${tagHi.toString(16)}${tagLo.toString(16).padStart(2, "0")}` +
      ` rejected by every encoding — the last: ${lastErr && lastErr.message}` +
      ` [the diagnostics: C0=${await probe(0x00, 0xc0)}` +
      `, C5=${await probe(0x00, 0xc5)}` +
      `, 6E=${await probe(0x00, 0x6e)}]`);
  }

  async version() {
    // The DO 4F = the SINGLE-byte tag - the GET DATA carries it as
    // P1=00 P2=4F (the P1P2 = the tag; the reversed pair names the
    // nonexistent DO 4F00 and the applet answers 6B00 - the measured).
    const aid = await this.getData(0x00, 0x4f);
    return `${aid[6]}.${aid[7]}.${aid[8]}`;
  }

  /** The fingerprints DO (the tag 0x005E = the composite, or the 0x00C5 =
   *  the 3x20-byte fingerprints of the SIG/DEC/AUT slots). */
  async fingerprints() {
    const raw = await this.getData(0x00, 0xc5);
    return {
      sig: raw.slice(0, 20), dec: raw.slice(20, 40), aut: raw.slice(40, 60),
    };
  }

  /** The PW1 verify, the decrypt-capable flavor (the P2=0x82; the PIN =
   *  the ASCII digits, the space-padded to 8). */
  /** The PW1's verify — the PIN's block = THE KDF-DERIVED (the
   *  default = the raw UTF-8 bytes with the EXACT length — the
   *  space-padded 8-byte block was the measured 6982-everywhere bug),
   *  the slot = the 0x82 (the YubiKit's extended/decrypt-session's
   *  PW1: the P2 = 0x81 + the mode). THE ADMIN'S SLOT (0x83) IS NEVER
   *  TOUCHED — the measured: the diagnostic probe burned an admin
   *  attempt and bought nothing. */
  async verifyPin(pin) {
    const d = await this.compositeDo();
    const pinBlock = await this.derivePin(d["7f74"], "user", pin);
    await this.send(new Uint8Array([
      0x00, 0x20, 0x00, 0x82, pinBlock.length, ...pinBlock]));
  }
  /** The card's serial (the walk's 4F fingerprint — the Connector
   *  transport carries it; the WebUSB's stays null). The verified-
   *  session memory keys on it. */
  get serial() { return (this.ccid && this.ccid.serial) || null; }

  async ensureDecVerified() {
    if (this.__pw1Verified) return true;
    // THE VERIFIED-SESSION MEMORY (the storage's, serial-keyed): the
    // card's PW1 verification lives from the verify until the card's
    // power cycle — the plug-session. If this same serial verified in
    // an earlier surface of the same plug-session, skip the prompt
    // window entirely (the user's gate: "we know when we're asking").
    // Stale after a re-plug self-heals: the PSO:DEC then answers the
    // not-authorized status and the prompt happens normally — no PIN
    // attempt is burned by a wrong guess, the flag only chose to ask.
    if (this.serial && typeof chrome !== "undefined" && chrome.storage) {
      const { pinVerifiedSerial } = await chrome.storage.local.get("pinVerifiedSerial");
      if (pinVerifiedSerial === this.serial) {
        this.__pw1Verified = true;
        return true;
      }
    }
    // THE SESSION'S BURN-GUARD: one prompt-cycle per PLUG-SESSION. A
    // failed verify leaves the counter at its post-burn value — further
    // guesses in the same session = the lock (the measured: ALL the
    // user's attempts + an admin's attempt burned in one sitting). The
    // retry = the re-plug (the fresh transport, the fresh instance).
    if (this.__pw1Prompted) return false;
    if (!pinPromptHook) return false;
    this.__pw1Prompted = true;
    const pin = await pinPromptHook(0);
    if (!pin) return false; // the declined
    try {
      await this.verifyPin(pin);
      this.__pw1Verified = true;
      // THE MEMORY'S WRITE: the verify's success = the serial rides the
      // storage — the next surface of this plug-session skips the
      // prompt window.
      if (this.serial && typeof chrome !== "undefined" && chrome.storage) {
        try { await chrome.storage.local.set({ pinVerifiedSerial: this.serial }); }
        catch (e) { /* the memory's best-effort */ }
      }
      return true;
    } catch (e) {
      if (e.sw && (e.sw & 0xff00) === 0x6300 && (e.sw & 0xff) === 0) {
        throw new Error(
          "the OpenPGP PIN is blocked (the zero attempts left) — the unblock " +
          "runs through the admin PIN (gpg's card-edit or ykman)");
      }
      throw e;
    }
  }
  /** The composite 6E (the application related data): the chunked
   *  read, the TLV walk, the children mapped — cached per instance
   *  (the verify path reads it for the KDF-DO; the chunked read = 2
   *  APDUs per call — the cache keeps the ceremony lean). THE YUBIKEY'S
   *  FIRMWARE GAP: the individual DO reads (the C0/C5/7F49) are refused
   *  with 0x6B00 in every encoding while the composite serves them all
   *  (the measured) — gpg's scdaemon works around it the same way. */
  async compositeDo() {
    if (this.__composite) return this.__composite;
    const resp = await this.send(new Uint8Array([0x00, 0xca, 0x00, 0x6e, 0x00]));
    if (resp[0] !== 0x6e) throw new Error("the composite 6E came back unshaped");
    const len = (resp[2] << 8) | resp[3];
    const body = resp.slice(4, 4 + len);
    const out = {};
    const walk = (src, into) => {
      let p = 0;
      while (p + 2 <= src.length) {
        let tag = src[p++];
        if ((tag & 0x1f) === 0x1f) tag = (tag << 8) | src[p++];
        let len = src[p++];
        if (len & 0x80) {
          const n = len & 0x7f; len = 0;
          for (let i = 0; i < n; i++) len = (len << 8) | src[p++];
        }
        const val = src.slice(p, p + len); p += len;
        if (tag === 0x73) walk(val, into); // the discretionary's children
        else into[tag.toString(16)] = val;
      }
    };
    walk(body, out);
    this.__composite = out;
    return out;
  }

  /** The KDF-DO's (the 7F74's) PIN derivation — the port of the
   *  YubiKit's Kdf.java (the working reference; the measured-6982s:
   *  the space-padded raw PIN ≠ the card's stored hash). The "none"
   *  algorithm = the raw UTF-8 bytes (NO 8-byte pad — the pad was the
   *  bug); the IterSaltedS2k (the algorithm 3) = the RFC 4880's
   *  §3.7.1.3's iterated-salted hash — the iterationCount = the TOTAL
   *  bytes fed to the digest (the salt || pin always hashed whole),
   *  realized as the one-shot digest of the concatenation (the SHA =
   *  streaming-deterministic). The pw = "user"|"admin"|"reset" picks
   *  the salt (the missing per-PW salts fall back to the user's). */
  async derivePin(kdfDo, pw, pin) {
    const pinBytes = new TextEncoder().encode(pin);
    if (!kdfDo) return pinBytes;
    // The KDF-DO's content = its own TLV map.
    const map = {};
    {
      let p = 0;
      while (p + 2 <= kdfDo.length) {
        let tag = kdfDo[p++];
        if ((tag & 0x1f) === 0x1f) tag = (tag << 8) | kdfDo[p++];
        let len = kdfDo[p++];
        if (len & 0x80) {
          const n = len & 0x7f; len = 0;
          for (let i = 0; i < n; i++) len = (len << 8) | kdfDo[p++];
        }
        map[tag] = kdfDo.slice(p, p + len); p += len;
      }
    }
    const alg = map[0x81];
    if (!alg || alg[0] !== 3) return pinBytes; // the none = the raw
    const hashAlg = map[0x82] && map[0x82][0] === 0x0a ? "SHA-512" : "SHA-256";
    const c = map[0x83];
    if (!c || c.length !== 4) throw new Error("the KDF's iteration count malformed");
    const iterationCount =
      ((c[0] << 24) | (c[1] << 16) | (c[2] << 8) | c[3]) >>> 0;
    const salt = pw === "admin" ? (map[0x86] || map[0x84])
      : pw === "reset" ? (map[0x85] || map[0x84])
      : map[0x84];
    if (!salt || !salt.length) throw new Error("the KDF's salt missing");
    const data = new Uint8Array(salt.length + pinBytes.length);
    data.set(salt, 0); data.set(pinBytes, salt.length);
    const total = Math.max(iterationCount, data.length);
    const n = Math.floor(total / data.length);
    const trailing = total % data.length;
    const all = new Uint8Array(total);
    for (let i = 0; i < n; i++) all.set(data, i * data.length);
    if (trailing) all.set(data.slice(0, trailing), n * data.length);
    const digest = await crypto.subtle.digest(hashAlg, all);
    return new Uint8Array(digest);
  }

  /** The DEC slot's public key (the DO 0x7F49): the TLV parse → the
   *  modulus (the 0x81 tag) for the RSA's zero-padding, and the key
   *  type. The read = unauthenticated (no PIN). THE FALLBACK: the
   *  YubiKey's firmware refuses the individual 7F49 (the measured) —
   *  the composite's C2 (the DEC's algorithm attributes) then names
   *  the RSA's modulus bits (the decrypt's flow needs the LENGTH
   *  only — the PSO:DEC's padding — not the modulus value), and the
   *  exponent's bits (17 = e=65537, the YubiKey's fixed). */
  async decPublicKey() {
    try {
      const dof = await this.getData(0x7f, 0x49, 0);
      // The TLV walk: the 0x81 = the modulus, the 0x82 = the exponent.
      let p = 0;
      let modulus = null, exponent = null, isEcdh = false;
      while (p + 2 <= dof.length) {
        const tag = dof[p]; const len = dof[p + 1]; p += 2;
        const val = dof.slice(p, p + len); p += len;
        if (tag === 0x81) modulus = val;
        if (tag === 0x82) exponent = val;
        if (tag === 0x86) { isEcdh = true; modulus = val; }
      }
      if (isEcdh) return { rsa: false, pointLen: modulus.length };
      if (!modulus) throw new Error("the DEC DO carries no modulus");
      return { rsa: true, modulusLen: modulus.length, exponent };
    } catch (e) {
      const d = await this.compositeDo();
      const c5 = d["c5"];
      const c2 = d["c2"];
      if (!c5 || c5.slice(20, 40).every((b) => b === 0)) {
        throw new Error(
          "the DEC slot holds no key — the composite's C5 shows no DEC " +
          "fingerprint (the direct 7F49 read also failed: " + e.message + ")");
      }
      if (!c2 || c2[0] !== 1) {
        throw new Error(
          "the DEC key is present (the fingerprint) but the algorithm " +
          "attributes aren't RSA — this flow needs RSA (the cause: " +
          e.message + ")");
      }
      const bits = (c2[1] << 8) | c2[2];
      const eBits = (c2[3] << 8) | c2[4];
      const exponent = eBits === 17 ? [0x01, 0x00, 0x01] : null;
      return {
        rsa: true, modulusLen: bits / 8, exponent, fromComposite: true,
        decFingerprint: c5.slice(20, 40),
      };
    }
  }

  /** The PSO:DEC. The algorithm is read from the DEC slot's public key:
   *  the RSA = the zero-padded ciphertext in (the extended APDU for the
   *  4096-bit keys), the ECDH = the bare ephemeral point in. The
   *  response = the decrypted session data (the shape differences
   *  between the applets handled by the caller, as on Android). */
  async psodec(ciphertext, decPublicKey) {
    // The PKESK's MPI field = [the 2-byte bit-length][the MPI bytes] —
    // the card's PSO:DEC takes the BARE MPI (the RSA's = the zero-padded
    // block, the ECDH's = the bare point) — the prefix is stripped here
    // (the measured: the un-stripped 514-byte field overflowed the
    // RSA-4096's 512-byte pad with "offset is out of bounds").
    const mpi = ciphertext.slice(2);
    const isRsa = decPublicKey.rsa;
    const padded = isRsa
      ? zeroPad(mpi, decPublicKey.modulusLen)
      : mpi;
    // THE PADDING-INDICATOR: the spec's PSO:DEC's data = 0x00 followed
    // by the cipher — the YubiKit's decrypt prepends it explicitly
    // (the measured-missing: our bare block's forms).
    const body = new Uint8Array(1 + padded.length);
    body[0] = 0x00; body.set(padded, 1);
    // THE RSA'S LARGE-COMMAND LADDER: the applet rejected the extended
    // case 4E (the measured 0x6700 twice) — the ladder: the case 3
    // (no Le, the YubiKit's exact shape — the response via the 61xx
    // chunks) → the case 4E → the COMMAND CHAINING (the CLA 0x10
    // blocks). Only the length errors advance; the auth states
    // (the 6982/6985/63xx) propagate to the PW1 gate untouched.
    if (isRsa && padded.length > 255) {
      const lengthErr = (e) => e && e.sw &&
        (e.sw === 0x6700 || e.sw === 0x6b00 || e.sw === 0x6a86 || e.sw === 0x6a87);
      try {
        return await this.send(new Uint8Array([
          0x00, 0x2a, 0x80, 0x86,
          (body.length >>> 16) & 0xff, (body.length >>> 8) & 0xff, body.length & 0xff,
          ...body]));
      } catch (e) {
        if (!lengthErr(e)) throw e;
      }
      try {
        return await this.send(this.apduExt(0x00, 0x2a, 0x80, 0x86, body));
      } catch (e) {
        if (!lengthErr(e)) throw e;
      }
      // The command chaining: the 255-byte blocks (the CLA 0x10 = the
      // more-to-come), the last block short-form with the Le=00 (the
      // response's chunks ride the send()'s 61xx loop).
      let off = 0;
      for (;;) {
        const n = Math.min(255, body.length - off);
        const last = off + n >= body.length;
        const frame = new Uint8Array([
          last ? 0x00 : 0x10, 0x2a, 0x80, 0x86, n,
          ...body.slice(off, off + n), ...(last ? [0x00] : [])]);
        if (last) return this.send(frame);
        const resp = await this.ccid.xfrBlock(frame);
        if (resp.length < 2) throw new Error("the empty chained block");
        const sw = (resp[resp.length - 2] << 8) | resp[resp.length - 1];
        if (sw !== 0x9000) {
          const e = new Error(
            `the chained block's status 0x${sw.toString(16).padStart(4, "0")}`);
          e.sw = sw;
          throw e;
        }
        off += n;
      }
    }
    const cmd = isRsa
      ? this.apduExt(0x00, 0x2a, 0x80, 0x86, body)
      : this.apdu(0x00, 0x2a, 0x80, 0x86, body, 0);
    return this.send(cmd);
  }
}

function zeroPad(data, len) {
  const out = new Uint8Array(len);
  out.set(data, len - data.length);
  return out;
}
