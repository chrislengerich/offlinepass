# offlinepass TODO

- [~] The OpenPGP v6/AEAD: the v6 PKESK **dispatch** pinned by test
  (EcdhDecryptTest). The v6-ECDH **decrypt** = still failing after the
  BC 1.87 bump (parseECDHEncSessionKey's "encoded length out of range"
  — the v6 session-data semantics differ from the v3's; needs either
  the correct v6 ECDH session-data construction or the BC's guidance).
  The AEAD SEIPD-v2 public-key generation = not exposed by BC 1.87's
  PGPEncryptedDataGenerator (the SK-based builder only).
- [x] **Post-quantum crypto support** — LANDED (the `feature/pq` branch):
  the BC 1.88 pinned-source build (scripts/build-bc.sh — the RFC 9980
  high-level stack), the SOFTWARE ML-KEM-768+X25519 vault recipient
  (sealed under the AndroidKeyStore AES — the harvest-now-decrypt-later
  defense), the HYBRID pastes (rev 3: the CEK under the ML-KEM ‖ ECDH
  combiner; the v1 blob stays for old extensions), the RSA-2048
  StrongBox screenlock signer (the v2 generation; the enc/dec purposes
  born-but-dormant), and the PQ card's DECRYPT seam (the composite PKESK
  field → the card verbatim; proven against BC's reference math).
  THE BC WATCH: the pin (118a29d9) is NEWER than any released artifact
  (Maven tops out at 1.87 — no RFC 9980 high-level layer; no 1.88 tag
  yet). When bcpg 1.88 ships on Maven Central: re-pin or drop the
  local build entirely (the signed Central artifact = the simpler
  supply chain), then re-run the interop + crypto suites
  (scripts/test_pq_envelope_interop.py, the crypto package).
  REMAINING: (1) the PQ card's SIGN path — the OpenPGP v6 composite
  signature packet (v4 sigs MUST NOT carry the composite algorithms; a
  v6 sig-packet builder is needed) + the card's PSO:CDS contract for
  ML-DSA — AND the whole PQ card surface is PARKED for a reason worth
  keeping: the published card spec (3.4.1) defines NO PQ algorithms —
  the composite-key DOs and the PSO:CDS/DEC contracts are spec-4.0-draft
  territory, so coding the card-side contracts now = guessing. The v6
  signature-packet BUILDER is the one spec-completed piece (RFC 9580)
  and can land as groundwork when the card work resumes; the DECRYPT
  seam is already shipped and proven (CompositeCardDecryptTest).
  (1 continued — the OpenPGP v6 composite
  signature packet (v4 sigs MUST NOT carry the composite algorithms; a
  v6 sig-packet builder is needed) + the card's PSO:CDS contract for
  ML-DSA (the exact (context, message) the card must sign for BC's
  verifier to accept — unresolvable without the card spec/hardware);
  (2) the card-side key GENERATION/import for the PQ slots (the draft
  card spec's DOs); (3) the hardware (the YubiKey PQ firmware — the
  Nitrokey-3 class is the practical target).
- [ ] **The feature-complete Chrome extension** (the standalone client,
  the card-resident keys):
  - the card-over-WebUSB (the OpenPGP applet: the PIN, the PSO:DEC for
    RSA/ECDH, the INTERNAL AUTHENTICATE for Ed25519) — the private
    keys never leave the key
  - openpgp.js for the envelope; the card-in-the-middle session-key
    recovery
  - the at-rest + the memory: the WebAuthn-PRF-derived WebCrypto
    AES-256-GCM (the secure element derivation, gated by the key press
    — the phone's trust model reused; the one-time PRF registration)
  - the sync: isomorphic-git over HTTPS with a token (the MV3's
    no-TCP; the SSH stays the phone's identity)
  - [x] the full CRUD + the search + the TOTP + the multi-entry fill
    (the popup's full mode: the list with the all-words search + the
    sort chip, the detail with the copy/show-hide/the live TOTP/the
    delete, the add entry with the SL alias, the TOTP enrollment by
    the camera scan, the export picker + the import — the Android
    parity pass; the note-search diverges — the note is sealed, the
    search stays metadata-only; the remote ATTACH to a local-only
    vault stays open below)
  - the QRFT both directions (the export to the phone, the camera
    import) — [x] the export picker + the QRFT/CSV import live in the
    popup's full mode now; the remote attach and the remaining polish
    stay open
  - the phases: ① the card-over-WebUSB prototype ② the openpgp.js
    integration + the decrypt ③ the git + the CRUD + the config ④ the
    QRFT + the TOTP polish
