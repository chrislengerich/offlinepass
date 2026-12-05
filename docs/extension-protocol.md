# offlinepass device-wrap protocol (Chrome extension ⇄ Android)

> **Rev 3 (this revision):** the HYBRID PQ layer — every pairing carries an
> ML-KEM-768 key (the encapsulation key public, the 64-byte seed wrapped
> under the same touch-gated seed KEK), and every PQ-capable target wraps
> the CEK under the hybrid KEK (ML-KEM ‖ ECDH) in addition to the rev-2
> ECDH blob, which stays so old extensions keep working. A current
> extension prefers the hybrid: the paste's confidentiality rests on
> ML-KEM alone and survives a P-256 break. ML-KEM is the vendored
> `extension/vendor/mlkem.js` (@noble/post-quantum, the bundled build —
> see its header for the versions and the rebuild recipe).
>
> **Naming note:** the wire constants (`offlinepass-device`,
> `offlinepass-wrap`, `offlinepass-device-v1`, `offlinepass-seed-kek-v1`,
> `offlinepass-paste-wrap-v1`) follow the product rename. The
> pre-rename `linuxpass-*` constants are gone: the PRF salt string derives
> the paired seed, so the rename **orphaned pairings made before it** —
> re-pair (extension → Pair → phone → Pair paste device (scan)); the R1
> identity (keyId = hash of the credential) makes the fresh pairing update
> the existing record in place rather than duplicating it.

Plan 2 rev 2 reference. Scope: Android app + `extension/` only — the Linux
TUI is untouched (it preserves the new envelope fields verbatim; locked in
by `test_passlib.py::test_paste_devices_preserved_for_extension`).

## 1. Roles

- **Phone (Android app)** — the offline password manager. Holds the vault,
  pairs paste targets, encrypts single-entry QRFT pastes to ALL selected
  paired keys, renders the looping QRFT frames (existing generator page).
- **Chromebook (extension)** — scans the phone's QR with its camera,
  decrypts the paste **only after a FIDO2 PIN + security-key touch**,
  auto-fills the active tab. Persists public data + wrapped seed only.

## 2. Trust root

A FIDO2 security key (YubiKey 5, fw ≥ 5.3) used as a WebAuthn authenticator
with the **PRF (`hmac-secret`) extension**:

- Pairing credential: `userVerification: "required"`,
  `residentKey: "discouraged"` (non-discoverable — no resident-key slot
  consumed; PRF works with non-discoverable credentials).
- **UV = FIDO2 PIN (knowledge) + touch (possession)**. The FIDO2 PIN is the
  same one passkeys on the key use — one FIDO2 PIN per YubiKey, separate
  from the OpenPGP and PIV PINs. If unset, Chrome prompts to create one
  during pairing (retry lockout is per-power-cycle). Works on Chromebooks
  without fingerprint readers. In practice the PIN is **re-asked per
  operation** (the CTAP2.1 `pinUvAuthToken` expires after ~30s of
  inactivity), while the touch is required every time — the desired
  posture: possession + knowledge per paste.
- The ChromeOS platform authenticator (PIN-based UV, per-machine pairing)
  is the documented fallback.

**State on the key: none.** Non-resident credentials wrap the credential key
material and PRF secret INSIDE the credential ID (which the extension
stores), keyed by the YubiKey's internal wrapping key — the resident-slot
pool and any existing passkeys are never written, and FIDO2 operations
cannot reach the OpenPGP or PIV applets. The only destructive FIDO2
operation (a full FIDO2 reset, which would also wipe existing passkeys) is
never invoked.

The ECDH seed is a random WebCrypto keypair whose pkcs8 is AES-256-GCM-wrapped
under a PRF-derived KEK. The seed never exists in plaintext without a PIN +
touch. (Why not a PRF-*derived* scalar: WebCrypto cannot multiply curve
points, so a scalar → public-key conversion would require hand-rolled EC
math. The wrapped form has the same properties.)

## 3. Key chain

```
salt      = SHA-256("offlinepass-device-v1" || rawCredentialId)
seed KEK  = HKDF-SHA256(ikm = PRF(salt), salt, info = "offlinepass-seed-kek-v1")
seed      = ECDH P-256 keypair, stored as AES-GCM(pkcs8, seed KEK, aad = "offlinepass-seed-wrap-v1")
pqSeed    = ML-KEM-768 seed (d||z, 64 B), stored as AES-GCM(pqSeed, seed KEK, aad = "offlinepass-pq-seed-wrap-v1")
            (the SAME touch-gated KEK; keygen(pqSeed) deterministically rebuilds the secret key)
pqPub     = ML-KEM-768 encapsulation key (public, rides the record)
keyId     = hex( SHA-256(rawCredentialId)[0..8] )        (stable identity)
cek       = random 32 bytes per paste
payload   = AES-256-GCM(cek, iv_p, aad = "offlinepass-paste-wrap-v1", protonJson)
per target (v1, every target — old extensions read this):
            shared = ECDH(ephemeral priv, device pub) (X coordinate, 32B)
            kek_t  = HKDF-SHA256(shared, salt = keyId bytes, info = "offlinepass-paste-wrap-v1")
            ct_t   = AES-256-GCM(kek_t, iv_t, aad_t, cek)
per target (rev 3, PQ-capable records only — a current extension prefers this):
            (kem, ss_mlkem) = ML-KEM-768.Encaps(pqPub, m)
            ikm_h  = ss_mlkem || shared            (the HYBRID combiner: PQ + classic)
            kek_h  = HKDF-SHA256(ikm_h, salt = keyId bytes, info = "offlinepass-paste-wrap-v2-hybrid")
            aad_h  = "offlinepass-paste-wrap-v2-hybrid:" + keyId + ":" + base64(kem) + ":" + base64(epk)
            pqct   = AES-256-GCM(kek_h, iv_h, aad_h, cek)
```

Target AAD string: `"offlinepass-paste-wrap-v1:" + keyId + ":" + base64(epk)`.
HKDF is RFC 5869 (JCE has none; the Android side uses HmacSHA256
extract+expand). Public points are 65-byte uncompressed (`0x04 || X || Y`),
standard base64.

## 4. Wire formats

### 4.1 Pairing record (extension → phone)

Emitted by the pair page as a tiny QRFT transfer (metadata frame + one
chunk), so the phone's existing **Import from QRFT** scan reads it with no
new UI:

```json
{"type": "offlinepass-device", "device": {
  "id": "<keyId>", "name": "<user label>", "credId": "<b64>",
  "pub": "<b64 raw point>", "keyId": "<hex8>", "added": <unix sec>,
  "salt": "<b64>", "wrapped": {"iv": "<b64>", "ct": "<b64>"},
  "pqPub": "<b64 ML-KEM-768 encapsulation key>",          (rev 3, optional)
  "pqSeed": {"iv": "<b64>", "ct": "<b64>"}}}              (rev 3, optional)
```

The rev-3 fields ride the record when the pairing page ran with the
vendored ML-KEM present; pre-hybrid records (and old extensions) simply
lack them, and every consumer treats them as optional. `pqSeed` is the
64-byte ML-KEM seed AES-GCM-wrapped under the SAME seed KEK as `wrapped`
— the vault record stays public-data-only, and the vault backup (§6)
carries the full PQ pairing state.

The phone stores it in the envelope's top-level `devices` array (union by
`keyId` in merges; same-`keyId` conflicts → **newer envelope's copy wins**;
`removedDeviceIds` tombstones unpairing). Scanning a record whose `keyId`
already exists **updates it in place** — that is how re-wrapped seeds
propagate. The Linux TUI preserves the field without understanding it.

The record doubles as the **pairing-state backup** (see §6): it contains
everything the extension needs, wrapped seed included (itself encrypted
under the PRF, inside the GPG vault — two independent layers).

### 4.2 Wrapped paste (phone → extension) — rev 3: hybrid targets

The QRFT payload (the string the generator page transmits — it is gzipped
and chunked by the QRFT layer like any other payload):

```json
{"v": 1, "type": "offlinepass-wrap",
 "payload": {"iv": "<b64>", "ct": "<b64>"},
 "targets": [{"keyId": "<hex8>", "epk": "<b64 raw ephemeral point>",
              "iv": "<b64>", "ct": "<b64>",
              "kem": "<b64 ML-KEM ciphertext>",       (rev 3, optional)
              "pqiv": "<b64>", "pqct": "<b64>"}]}     (rev 3, optional)
```

- `payload.ct` decrypts (after a touch) to the usual Proton Pass JSON
  (item, array, or envelope) — the same payload shapes the plain QRFT path
  carries. Plain payloads (no `type: "offlinepass-wrap"`) remain accepted.
- **Every target keeps the v1 ECDH blob** (`iv`/`ct`) — an OLD extension
  (or an old record without `pqPub`) opens the paste exactly as rev 2. A
  CURRENT extension PREFERS the hybrid blob (`kem`/`pqct`): the CEK is
  wrapped under the hybrid KEK (the ML-KEM share ‖ the ECDH share), so the
  paste's confidentiality rests on ML-KEM ALONE — a broken P-256 (the
  harvest-now-decrypt-later adversary) recovers nothing from a recorded
  QR. The AAD binds both encapsulations' public material (`keyId`, `kem`,
  `epk`), so a wrapped CEK cannot be re-attached to a different exchange.
- **Any one of the targets' keys opens the paste**: each target wraps the
  same CEK. The default export wraps to **all paired keys** (redundancy
  matching the vault's multi-key model). Budget: ≈170 chars per extra
  v1 target; the hybrid blob adds ≈1.5 KB per PQ target (the ML-KEM
  ciphertext alone is 1088 B) ≈ 6 extra QR frames.
- The extension picks the target matching its local `keyId`.

### 4.3 QRFT framing (unchanged, upstream airgap-qr-offline)

- metadata frame: `{"name": ..., "chunks": N, "size": M}`
- data frames: `"<index>,<base64(chunk)>"`, 250-byte chunks of the gzip
- **Chunk encoding quirk (must match upstream `encode_data`)**: chunk bytes
  are turned into a Latin-1 string, **UTF-8-encoded**, then base64'd.
  Decoding inverts: base64 → UTF-8 decode → char codes. Skipping the
  inversion corrupts every byte ≥ 0x80 — i.e. every gzip stream. (The
  vendored Android `scanner.html` was missing this step and has been fixed
  on this branch.)
- **Resource caps (both receivers, ported from `~/3p/airgap-qr-offline`)**:
  `valid_meta` rejects metadata frames with junk (`chunks` outside
  1..1,000,000, non-integer or oversized `size` (>3 GiB), names > 5000
  chars), and `safe_inflate` streams the gzip in 64 KiB slices, aborting the
  moment output exceeds `declared size + 1 MiB` (or 3 GiB when no size is
  declared). A hostile QR therefore cannot exhaust memory (decompression
  bomb) or steer the transfer with a spoofed metadata frame; the first valid
  metadata frame wins and later ones are ignored.

## 5. User flows

**Pair (once per key):** extension toolbar → *Pair a security key* → touch
(create credential; FIDO2 PIN if prompted) → touch again (derive + wrap
seed) → phone scans the pairing QR via *Import from QRFT* → record syncs
through git to all clients.

**Send (phone):** Setup → *Export as QRFT* → pick entries → target
checklist (all paired keys pre-selected) → looping QR of the wrapped paste.

**Receive (Chromebook):** click the toolbar icon → **straight into the scan
window** (the target tab is the one active at click time; `activeTab`
grants access to that tab only, by the click — the extension never touches
a site without it) → camera scans the phone's screen → decryption **starts
automatically** once the transfer completes — insert the key, PIN + touch
(no button) — the prompt names the expected key → the paste routes itself:
if an entry's URLs match the target tab (scheme-insensitive, host-only,
`www.`-stripped, subdomain-aware; exact host preferred) the extension
**auto-fills immediately** — no further click — and closes; otherwise the
entry cards appear (Fill / Reveal / Copy / TOTP-copy; fill also closes the
window outright). Passwords are dropped from memory after fill; TOTP is
copy-only. The scan window's *menu* link opens the management popup (pair
another key / self-test / forget). With **no key paired**, the click lands
on the pair page directly.

**Restore pairing (Chromebook/profile loss, or second Chromebook):** phone
Setup → Paste devices → *Show QR* → extension scan window → *Restore
pairing* → same key, same keyId, no duplicate record.

**Unpair / replace:** phone Setup → Paste devices → Remove (tombstoned;
merges honor it). Extension popup → Forget prunes the local record. A
replaced key = pair the new one, remove the old one. Pastes wrapped for a
removed key become undecryptable — regenerate. A lost key alone decrypts
nothing (the wrapped seed is on the Chromebook).

## 6. The vault is the pairing-state backup

The full record — pub, salt, wrapped seed — lives in the envelope, inside
the GPG-encrypted vault. Two independent encryption layers protect the
wrapped seed (AES under the PRF, inside the OpenPGP vault). Consequences:
any client holding the vault + the physical key can recover an extension
install or onboard a new Chromebook without re-pairing, and record updates
sync via the normal git merge rules (newer wins).

## 7. Threat model (honest boundaries)

- A wrapped paste decrypts only with (a) possession of the paired security
  key, (b) the FIDO2 PIN + a deliberate touch, and (c) the extension
  deriving the seed in memory. Compromise of the Chromebook (no touch), the
  key alone (no wrapped seed), or the vault alone (no key) each yield
  nothing on their own.
- **The PQ boundary (rev 3):** the hybrid blob's confidentiality rests on
  ML-KEM-768 ALONE (the ECDH share only widens the combiner) — a passive
  QR recorder with a broken P-256 still gets nothing from a paste wrapped
  by a current phone to a current extension. The v1 blob remains
  decryptable under a broken P-256 by design (the old-extension fallback);
  a QR recorded from a PRE-HYBRID pairing (no `pqPub`) has no PQ layer —
  re-pair to upgrade.
- The ML-KEM layer gates nothing: the security key's touch still gates the
  seed unwrap (both seeds ride one KEK), and the AES keys still live in
  extension memory, not in a chip. The PQ layer answers REMOTE ciphertext
  capture; local-compromise boundaries are unchanged.
- Decryption happens in extension memory; the secure element **gates** it.
  State this explicitly — the AES keys are not inside the chip.
- `chrome.storage.local` holds public records + the wrapped seed only; the
  plaintext seed never persists anywhere.
- The security key accumulates no state (§2).
- The extension makes no network requests (MV3 CSP pins this).
- Plain QRFT export remains available and is flagged as such in the
  Android UI (existing behavior, used for the QR Autofill companion).
- Camera scanning is local-only; frames never leave the device.
- A crafted pairing QR could inject a bogus local record, but such a record
  decrypts nothing (its wrapped seed won't match the real key's PRF — AES-GCM
  fails) — worst case is clutter, cleaned by the explicit confirm + Forget.

## 8. Cross-implementation vectors

`scripts/gen_device_wrap_vectors.py` generates fixed inputs/outputs for the
whole chain (including a 2-target paste — target-1 hybrid, target-2
pre-hybrid); both implementations assert them. The ML-KEM side's fixed
inputs live in `scripts/device_wrap_pq_constants.json` (generated by the
VENDORED @noble/post-quantum — see its provenance field; FIPS 203 is
(pk, m)-deterministic, and the Android test asserts BC reproduces the same
ciphertext, which is the Android↔extension cross-check):

- Android: `android/app/src/test/.../DeviceWrapTest.kt` (JCE chain + RFC 5869
  HKDF test case)
- Extension: `extension/selftest.html` (run from the popup; needs a browser —
  asserts the same WebCrypto chain + the QRFT frame round-trip)

Regenerate only with a protocol change, and update BOTH sides.
