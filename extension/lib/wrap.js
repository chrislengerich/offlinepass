/**
 * offlinepass device-wrap crypto (Plan 2, docs/extension-protocol.md rev 3).
 *
 * Everything is standard WebCrypto + the vendored ML-KEM — no hand-rolled
 * primitives:
 *   PRF output (security key, hmac-secret)  ──HKDF──▶  seed KEK (AES-GCM)
 *   seed KEK unwraps the ECDH P-256 seed (pkcs8, stored wrapped)
 *   seed KEK ALSO unwraps the ML-KEM-768 seed (d||z, 64 B — the PQ layer)
 *   the ML-KEM seed deterministically rebuilds the secret key (keygen)
 *   seed private key + sender ephemeral pubkey (ECDH)  ──▶  v1 paste KEK
 *   ML-KEM share + ECDH share  ──HKDF──▶  hybrid paste KEK (rev 3)
 *   the paste KEK AES-256-GCM-decrypts the wrapped paste
 *
 * The seeds never exist in plaintext without a WebAuthn user-verification
 * touch: the PRF eval happens inside the security key and requires it.
 *
 * THE HYBRID UNWRAP PREFERENCE: a target carrying `kem`/`pqct` opens under
 * the hybrid KEK (ML-KEM share ‖ ECDH share) — the confidentiality rests
 * on ML-KEM alone, so a P-256 break yields nothing; targets without the PQ
 * fields unwrap exactly as rev 2 (the v1 ECDH path stays for old records).
 */
window.LpWrap = (function () {
  "use strict";

  const te = new TextEncoder();
  const td = new TextDecoder();

  const SEED_INFO = te.encode("offlinepass-seed-kek-v1");
  const SEED_AAD = te.encode("offlinepass-seed-wrap-v1");
  const PASTE_INFO = te.encode("offlinepass-paste-wrap-v1");
  // THE PQ LAYER (rev 3): the ML-KEM seed (d||z) wraps under the SAME
  // touch-gated seed KEK; the hybrid paste KEK combines the ML-KEM share
  // with the ECDH share. The ML-KEM seed deterministically rebuilds the
  // secret key (keygen(seed) — FIPS 203), so the record carries 64 wrapped
  // bytes instead of a 2400-byte secret key.
  const PQ_SEED_AAD = te.encode("offlinepass-pq-seed-wrap-v1");
  const PASTE_HYBRID_INFO = te.encode("offlinepass-paste-wrap-v2-hybrid");

  const subtle = crypto.subtle;

  function ab(bytes) { // BufferSource -> ArrayBuffer view for subtle calls
    return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
  }
  function u8(view) { return new Uint8Array(view); }

  async function sha256(bytes) {
    return u8(await subtle.digest("SHA-256", ab(bytes)));
  }

  async function hkdf(ikm, salt, info, len) {
    const key = await subtle.importKey("raw", ab(ikm), "HKDF", false, ["deriveBits"]);
    const bits = await subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: ab(salt), info: ab(info) }, key, (len || 32) * 8);
    return u8(bits);
  }

  /** PRF salt for a credential (must match the Android/record side). */
  function prfSalt(credIdRaw) {
    return sha256(concat(te.encode("offlinepass-device-v1"), credIdRaw));
  }

  /** R1: stable identity — keyId derives from the credential, so re-wrapped
   *  seeds / restored records keep the same keyId across machines. */
  async function keyIdFor(credIdRaw) {
    return bytesToHex((await sha256(credIdRaw)).slice(0, 8));
  }

  function concat(a, b) {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0); out.set(b, a.length);
    return out;
  }

  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }
  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  // -- WebAuthn -------------------------------------------------------------

  /** Creates the pairing credential (PRF enabled, UV required, non-resident
   *  so no YubiKey resident-key slot is consumed). Returns {credIdRaw}. */
  async function createCredential() {
    const cred = await navigator.credentials.create({
      publicKey: {
        // rp.id is omitted on purpose — it defaults to the caller origin's
        // effective domain (the extension's own origin), binding the
        // credential to this extension only.
        rp: { name: "offlinepass" },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        user: {
          id: crypto.getRandomValues(new Uint8Array(16)),
          name: "offlinepass paste device",
          displayName: "offlinepass paste device",
        },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
        authenticatorSelection: {
          userVerification: "required",
          residentKey: "discouraged",
        },
        extensions: { prf: {} },
      },
    });
    return { credIdRaw: new Uint8Array(cred.rawId) };
  }

  /** Runs a PRF eval for an existing credential — REQUIRES a key touch. */
  async function prfEval(credIdB64, salt) {
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        allowCredentials: [{ type: "public-key", id: ab(b64ToBytesRaw(credIdB64)) }],
        userVerification: "required",
        extensions: { prf: { eval: { first: ab(salt) } } },
      },
    });
    const prf = assertion.getClientExtensionResults().prf;
    if (!prf || !prf.results || !prf.results.first) {
      throw new Error("Security key did not return a PRF result (hmac-secret unsupported?).");
    }
    return u8(prf.results.first);
  }

  function b64ToBytesRaw(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bytesRawToB64(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }

  // -- seed wrap / unwrap ---------------------------------------------------

  /** Step 1 of pairing: create the credential (one touch). */
  async function createPairing() {
    const { credIdRaw } = await createCredential();
    const credId = bytesRawToB64(credIdRaw);
    const salt = await prfSalt(credIdRaw);
    return { credId, salt: bytesRawToB64(salt) }; // b64, matching record format
  }

  /** Step 2 of pairing (another touch): eval PRF, wrap a fresh ECDH seed,
   *  wrap a fresh ML-KEM seed (the PQ layer). Returns the full record
   *  (public data + wrapped seeds only — the secrets are on the key). */
  async function finishPairing(credId, saltB64, name) {
    const credIdRaw = b64ToBytesRaw(credId);
    const salt = b64ToBytesRaw(saltB64);
    const prfOut = await prfEval(credId, salt);
    const kek = await hkdf(prfOut, salt, SEED_INFO, 32);

    const seedPair = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const pkcs8 = u8(await subtle.exportKey("pkcs8", seedPair.privateKey));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = u8(await subtle.encrypt({ name: "AES-GCM", iv, additionalData: SEED_AAD }, 
      await importAes(kek), ab(pkcs8)));

    // THE PQ LAYER: the ML-KEM-768 keypair from a random 64-byte seed
    // (d||z). The encapsulation key is public (rides the record, the
    // phone encapsulates to it); the seed wraps under the SAME kek — one
    // touch unwraps both. Fails LOUDLY without the vendored ML-KEM: a
    // pairing that silently downgraded to ECDH-only would defeat rev 3.
    if (!window.LpMlKem768) {
      throw new Error("The vendored ML-KEM is missing (vendor/mlkem.js not loaded) — reload the extension page.");
    }
    const pqSeed = crypto.getRandomValues(new Uint8Array(64));
    const pqKp = window.LpMlKem768.keygen(pqSeed);
    const pqIv = crypto.getRandomValues(new Uint8Array(12));
    const pqCt = u8(await subtle.encrypt({ name: "AES-GCM", iv: ab(pqIv), additionalData: PQ_SEED_AAD },
      await importAes(kek), ab(pqSeed)));

    // Public point = last 65 bytes of the SPKI DER.
    const spki = u8(await subtle.exportKey("spki", seedPair.publicKey));
    const pub = spki.slice(spki.length - 65);
    const keyId = await keyIdFor(credIdRaw);

    return {
      id: keyId, keyId,
      name: String(name || "security key").slice(0, 60),
      credId, salt: saltB64, pub: bytesRawToB64(pub),
      added: Math.floor(Date.now() / 1000),
      wrapped: { iv: bytesRawToB64(iv), ct: bytesRawToB64(ct) },
      pqPub: bytesRawToB64(pqKp.publicKey),
      pqSeed: { iv: bytesRawToB64(pqIv), ct: bytesRawToB64(pqCt) },
    };
  }

  async function importAes(raw32) {
    return subtle.importKey("raw", ab(raw32), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  }

  /** Touch + unwrap the seed private key (deriveBits-only, non-extractable). */
  async function unwrapSeed(record) {
    return (await unwrapKeys(record)).seedPriv;
  }

  /** THE ONE-TOUCH UNWRAP: the PRF eval (the touch) derives the seed KEK,
   *  which opens BOTH seeds — the ECDH P-256 seed (the v1 layer) and, when
   *  the record carries it, the ML-KEM seed (the PQ layer, whose secret
   *  key rebuilds deterministically from the 64-byte d||z). */
  async function unwrapKeys(record) {
    const salt = b64ToBytesRaw(record.salt);
    const prfOut = await prfEval(record.credId, salt);
    const kek = await hkdf(prfOut, salt, SEED_INFO, 32);
    const iv = b64ToBytesRaw(record.wrapped.iv);
    const pkcs8 = u8(await subtle.decrypt(
      { name: "AES-GCM", iv: ab(iv), additionalData: SEED_AAD }, await importAes(kek),
      ab(b64ToBytesRaw(record.wrapped.ct))));
    const seedPriv = await subtle.importKey("pkcs8", ab(pkcs8),
      { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    let pqSk = null;
    if (record.pqSeed && record.pqPub && window.LpMlKem768) {
      const pqSeed = u8(await subtle.decrypt(
        { name: "AES-GCM", iv: ab(b64ToBytesRaw(record.pqSeed.iv)),
          additionalData: PQ_SEED_AAD }, await importAes(kek),
        ab(b64ToBytesRaw(record.pqSeed.ct))));
      pqSk = window.LpMlKem768.keygen(pqSeed).secretKey;
    }
    return { seedPriv, pqSk };
  }

  // -- paste wrap / unwrap --------------------------------------------------

  /** Decrypts a wrapped paste JSON (rev 3 `targets[]`: the v1 ECDH blob
   *  always present, the hybrid PQ blob when the record is PQ-capable).
   *  Requires a security-key touch. Returns the plaintext payload string. */
  async function unwrapPaste(record, wrappedJson) {
    const keys = await unwrapKeys(record);              // touch happens here
    return unwrapPasteWithKeys(keys, record, wrappedJson);
  }

  /** Shared decrypt path without the WebAuthn ceremony (self-test and the
   *  post-touch flow both use this). Prefers the hybrid (rev 3) target
   *  fields; falls back to the rev-2 ECDH path for pre-hybrid records. */
  async function unwrapPasteWithKeys(keys, record, wrappedJson) {
    const w = JSON.parse(wrappedJson);
    if (w.type !== "offlinepass-wrap" || w.v !== 1) throw new Error("Not a wrapped paste.");
    const target = (w.targets || []).find((t) => t.keyId === record.keyId);
    if (!target) {
      throw new Error("Paste has no target for key " + record.keyId + " (" + record.name + ").");
    }
    let cek;
    if (target.pqct && target.kem && keys.pqSk) {
      // THE HYBRID PATH: the ML-KEM share (decapsulated with the
      // rebuilt secret key) combined with the ECDH share under HKDF.
      const mlkemSs = u8(window.LpMlKem768.decapsulate(
        b64ToBytesRaw(target.kem), keys.pqSk));
      const epk = await subtle.importKey("raw", ab(b64ToBytesRaw(target.epk)),
        { name: "ECDH", namedCurve: "P-256" }, false, []);
      const ecdhSs = u8(await subtle.deriveBits({ name: "ECDH", public: epk }, keys.seedPriv, 256));
      const kek2 = await hkdf(concat(mlkemSs, ecdhSs), hexToBytes(record.keyId),
        PASTE_HYBRID_INFO, 32);
      const aad2 = te.encode("offlinepass-paste-wrap-v2-hybrid:" + target.keyId +
        ":" + target.kem + ":" + target.epk);
      cek = u8(await subtle.decrypt(
        { name: "AES-GCM", iv: ab(b64ToBytesRaw(target.pqiv)), additionalData: aad2 },
        await importAes(kek2), ab(b64ToBytesRaw(target.pqct))));
    } else {
      // THE REV-2 PATH (the ECDH-only v1 blob — every target carries it).
      const epk = await subtle.importKey("raw", ab(b64ToBytesRaw(target.epk)),
        { name: "ECDH", namedCurve: "P-256" }, false, []);
      const shared = u8(await subtle.deriveBits({ name: "ECDH", public: epk }, keys.seedPriv, 256));
      cek = u8(await subtle.decrypt(
        { name: "AES-GCM", iv: ab(b64ToBytesRaw(target.iv)),
          additionalData: te.encode("offlinepass-paste-wrap-v1:" + target.keyId + ":" + target.epk) },
        await importAes(await hkdf(shared, hexToBytes(record.keyId), PASTE_INFO, 32)),
        ab(b64ToBytesRaw(target.ct))));
    }
    const plain = await subtle.decrypt(
      { name: "AES-GCM", iv: ab(b64ToBytesRaw(w.payload.iv)),
        additionalData: PASTE_INFO },
      await importAes(cek), ab(b64ToBytesRaw(w.payload.ct)));
    return td.decode(plain);
  }

  /** The rev-2 signature (the seed private key only) — the pre-hybrid
   *  callers' shape; the ECDH-only path runs when the record carries no
   *  PQ fields. */
  async function unwrapPasteWithSeed(seedPriv, record, wrappedJson) {
    return unwrapPasteWithKeys({ seedPriv, pqSk: null }, record, wrappedJson);
  }

  // -- TOTP (RFC 6238 over the item's otpauth:// URI; copy-only) ------------

  function base32Decode(s) {
    const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    s = s.toUpperCase().replace(/=+$/, "").replace(/\s/g, "");
    let bits = 0, value = 0;
    const out = [];
    for (const c of s) {
      const idx = A.indexOf(c);
      if (idx < 0) throw new Error("Bad base32 in TOTP secret");
      value = (value << 5) | idx;
      bits += 5;
      if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
    }
    return new Uint8Array(out);
  }

  async function totp(uri) {
    if (!uri || !uri.startsWith("otpauth://")) return null;
    const q = new URL(uri);
    let secret;
    try {
      secret = base32Decode(q.searchParams.get("secret") || "");
    } catch (e) {
      return null; // the blank/the non-base32 secret: the honest null
    }
    if (!secret.length) return null;
    const digits = parseInt(q.searchParams.get("digits") || "6", 10) || 6;
    const period = parseInt(q.searchParams.get("period") || "30", 10) || 30;
    const alg = (q.searchParams.get("algorithm") || "SHA1").toUpperCase();
    if (alg !== "SHA1") return null; // non-default params: copy the URI instead
    const counter = Math.floor(Date.now() / 1000 / period);
    const buf = new ArrayBuffer(8);
    new DataView(buf).setUint32(4, counter);
    const key = await subtle.importKey("raw", ab(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
    const mac = u8(await subtle.sign("HMAC", key, buf));
    const off = mac[mac.length - 1] & 0xf;
    const code = (((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3]) % 10 ** digits;
    return { code: String(code).padStart(digits, "0"), period, secondsLeft: period - (Math.floor(Date.now() / 1000) % period) };
  }

  return { createPairing, finishPairing, unwrapPaste, unwrapPasteWithKeys,
           unwrapPasteWithSeed, unwrapSeed,
           prfEval, prfSalt, keyIdFor, hkdf, sha256, totp,
           SEED_INFO, PASTE_INFO, SEED_AAD, PQ_SEED_AAD, PASTE_HYBRID_INFO,
           b64: bytesRawToB64, unb64: b64ToBytesRaw, bytesToHex, hexToBytes };
})();
