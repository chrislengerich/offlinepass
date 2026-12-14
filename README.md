# offlinepass (alpha)

[![tests](https://github.com/chrislengerich/offlinepass/actions/workflows/tests.yml/badge.svg)](https://github.com/chrislengerich/offlinepass/actions/workflows/tests.yml)

A low-dependency password manager in the spirit of [Proton Pass](https://proton.me/pass):
one OpenPGP-encrypted vault file in a git repo, with three clients. Data is encrypted at rest and in memory to hardware secure elements.

- **Linux (terminal UI)** — this repo's `linux/offlinepass.py`: search, display,
  and manage Proton Pass login entries; render any entry as a QR code.
  See [the Linux client](#linux-client-tui) below. 
- **Android (native app)** — drop-in replacement for Proton Pass Android, including
  autofill, email aliases and autogeneration, share vaults to friends and other devices offline. See **[`android/README.md`](android/README.md)**
- **Chrome extension** — receives an encrypted single-entry paste from
  the phone's QR and auto-fills it into the browser tab, gated by a
  security-key PIN + touch. **Status: paste mode = alpha** (in use);
  **full mode (the in-browser vault: the sealed store, the sync, the
  multi-entry fill) = pre-alpha** (in active development, not for daily
  data). **[`extension/README.md`](extension/README.md)**
- **Release tooling** — the build/sign/verify/publish pipeline, the
  baseline-profile generator, and the protocol vector generators.
  **[`scripts/README.md`](scripts/README.md)**

Key Features: 
- Works fully offline, no account needed.
- Encrypts memory at rest in addition to files, ensuring defense-in-depth against browser compromises like the recent Optimizely hack.
- E2E encrypted to hardware-backed private keys (YubiKey and screenlock), unlike Proton Pass, which uses software-based private keys that are more easily stolen.[^protonkeys]
[^protonkeys]: Verified against the Proton Pass Android source (at [`60cf8cb0`](https://github.com/protonpass/android-pass/blob/60cf8cb0ae7d2f26ff0f313ce3d726e3280e97b6)): the share keys are in-memory encrypted blobs ([`ShareKey.kt#L25`](https://github.com/protonpass/android-pass/blob/60cf8cb0ae7d2f26ff0f313ce3d726e3280e97b6/pass/domain/src/main/kotlin/proton/android/pass/domain/key/ShareKey.kt#L25)), decrypted via the software PGP chain ([`CoreUserKeys.kt#L49`](https://github.com/protonpass/android-pass/blob/60cf8cb0ae7d2f26ff0f313ce3d726e3280e97b6/pass/crypto/impl/src/main/kotlin/proton/android/pass/crypto/impl/CoreUserKeys.kt#L49)), and the AndroidKeyStore appears only as the local cache wrapper and biometric gates ([`NavHostController.kt#L41`](https://github.com/protonpass/android-pass/blob/60cf8cb0ae7d2f26ff0f313ce3d726e3280e97b6/pass/navigation/api/src/main/kotlin/proton/android/pass/navigation/api/NavHostController.kt#L41), [`EnrollmentGuardKey.kt#L36`](https://github.com/protonpass/android-pass/blob/60cf8cb0ae7d2f26ff0f313ce3d726e3280e97b6/pass/biometry/impl/src/main/java/proton/android/pass/biometry/EnrollmentGuardKey.kt#L36)) — no security key anywhere in the item crypto (the YubiKey = the account 2FA only). Our keys, at [`a681b99`](https://github.com/chrislengerich/offlinepass/blob/a681b9931d3a4b0ba0f22f5b3e46baf3d33d0bd1e): the vault decrypt runs as `PSO:DEC` **on the card's DEC slot** — the private key never leaves the Secure Element ([`YubiKitCardDecrypt.kt#L20`](https://github.com/chrislengerich/offlinepass/blob/a681b99/android/app/src/main/java/com/offlinepass/app/crypto/YubiKitCardDecrypt.kt#L20), [`OpenPgpCardCrypto.kt#L128`](https://github.com/chrislengerich/offlinepass/blob/a681b99/android/app/src/main/java/com/offlinepass/app/crypto/OpenPgpCardCrypto.kt#L128)); the seal and the screenlock signing use the TEE-held, non-exportable AndroidKeyStore keys with `setUserAuthenticationRequired(true)` (the 60s biometric window) — [`SealedVault.kt#L50`](https://github.com/chrislengerich/offlinepass/blob/a681b99/android/app/src/main/java/com/offlinepass/app/vault/SealedVault.kt#L50), [`SealedVault.kt#L194`](https://github.com/chrislengerich/offlinepass/blob/a681b99/android/app/src/main/java/com/offlinepass/app/vault/SealedVault.kt#L194), [`KeystoreSigner.kt#L54`](https://github.com/chrislengerich/offlinepass/blob/a681b99/android/app/src/main/java/com/offlinepass/app/crypto/KeystoreSigner.kt#L54).
- Signed transactions using Yubikey or screenlock. No changes to your data unless you explicitly authorize with a touch.
- Transaction memory, no more accidentally overwritten passwords.
- Share passwords via QR codes (qrft.org) to other phones or friends (encrypted) or to desktop (via the Chrome extension: https://github.com/chrislengerich/offlinepass/blob/main/extension/README.md), without logging in.
- Back up to any Git remote (VPC or public Internet) or USB cold storage, allowing for decentralized and self-hosted state.
- Low-dependency vault format - single git repo that can also be decrypted using GPG and linux tools.
- Low-dependency supply chain - security keys and cellphone screenlocks; the crypto library (Bouncy Castle) builds from source at a pinned SHA (`scripts/build-bc.sh`) until the PQ release ships to Maven Central.
- Import/export from Proton Pass and Google Passwords.
- Will make smoothie for you, if you ask it nicely (or so I’ve heard).

Getting Started:
- Grab an Android phone and Yubikey if you don't have one already.
- **Install** — F-Droid client: Repositories → ➕ → scan:

<p align="center">
  <img src="fdroid/repo-qr.png" alt="Add the offlinepass F-Droid repo" width="220">
</p>

  [https://chrislengerich.github.io/offlinepass/fdroid/repo](https://chrislengerich.github.io/offlinepass/fdroid/repo)
  (the client pins the fingerprint on first add — verify it matches):

```
Fingerprint: d3d5 7795 6234 588b 6a68 eebe 7370 a3e0 9beb d267
             666c ff0b 43b3 f763 637f b2a3
```

- or direct: download the most recent release APK of the Android app
  from https://github.com/chrislengerich/offlinepass/releases/
- Setup your key and app per instructions in [`android/README.md`](android/README.md)

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE). Contributions
welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) (the repo assumptions and
the test expectations before a change).

## Prerequisites: a security key holding an OpenPGP key set

The whole system assumes a **YubiKey (or any OpenPGP-compatible token)
that holds a GPG key set** — the three card slots (SIGN, ENCRYPT, AUTH).
The vault's decrypt happens in-process against the card (the DEC slot),
the git commits sign with it (the SIG slot or the device screenlock
key), and the sync authenticates with it (the AUT slot).

To initialize a key set on the card — either from **Linux** (`gpg
--card-edit`, the authoritative flow) or from **Android** (OpenKeyChain
over NFC/USB) — see the step-by-step in
**[`android/README.md`](android/README.md#initialize-the-security-key-openpgp-key-set)**.

## Security & authentication

### Encryption suites (the vault at rest, synced)

| Layer | What | Details |
|---|---|---|
| Vault file (`state/10.gpg`) | OpenPGP SEIPD | AES-256 session key, MDC-integrity-checked, encrypted to the recipients' public keys |
| Recipient key types | RSA-4096 (the card's DEC slot), EC (the card's EC DEC slot), **ML-KEM-768+X25519 (PQ, opt-in)** | the encrypt side accepts any BC-supported OpenPGP public key; the PQ layer is a SOFTWARE composite key (RFC 9980, algorithm 35) whose secret half is sealed device-locally under the AndroidKeyStore's AES key — never synced; the harvest-now-decrypt-later defense (an envelope opens with the card OR the PQ layer) |
| Device-local sealed cache | AES-256-GCM | each item's secrets sealed directly under the screenlock-gated AndroidKeyStore key (no KEK, no wrapping layer); never synced |

### Authentication types

| What | Where | Mechanism |
|---|---|---|
| Hardware security key | the vault decrypt, the commit signing, the SSH sync | OpenPGP card: the PIN + the touch per operation (PSO:DEC / internally consistent) |
| Device screenlock | the entry gate, the at-rest seal, screenlock commit signing | the AndroidKeyStore keys gated by biometric/PIN (the 60 s validity window); the signing key = **RSA-2048, StrongBox-backed when the device declares the feature** (PSS/SHA-384; the legacy generation = EC P-256, still signing on existing deployments) |
| SSH keys over GitHub | the git sync transport | `rsa-sha2-256`/`rsa-sha2-512`, `ecdsa-sha2-nistp256`, `ssh-ed25519`, `ssh-rsa` |
| HTTPS + PAT | the git sync transport (deprecated) | the fine-grained PAT, stored encrypted |

### The PQ layers (the quantum posture)

Three independent layers landed, each answering a different face of the
"assume P-256 is broken" threat model:

1. **The vault's PQ recipient** — a software ML-KEM-768+X25519 composite
   key (RFC 9980) beside the card's DEC key: the confidentiality of
   everything sealed after it was added survives an ECDLP break. gpg
   2.4 (no PQ support) still opens such vaults via its own recipient —
   it skips the unknown-algorithm PKESK; gpg 2.5+ understands it
   natively (proven by `scripts/test_pq_envelope_interop.py`). THE
   ENROLLMENT IS NOT CURRENTLY OFFERED IN THE UI — the layer's code
   ships (the decrypt dispatch, the tests), but the intended home for
   PQ recipients is a card's ML-KEM composite DEC slot, whose decrypt
   seam also ships; the UI returns when the card hardware does.
2. **The hybrid pastes** (the QRFT transfers to the Chrome extension) —
   the paste's CEK wraps under a hybrid KEK (the ML-KEM share ‖ the
   ECDH share): a recorded QR is confidential under ML-KEM alone. Old
   extensions keep working off the rev-2 blob every target still
   carries (`docs/extension-protocol.md` rev 3).
3. **The RSA-2048 commit signer** — the screenlock signing key's current
   generation is RSA-2048 (StrongBox-backed where available,
   PSS/SHA-384): the commit history's authorship survives what the
   NIST curve does not. The legacy EC generation keeps signing on
   existing deployments until a re-enroll.

The PQ crypto's supply chain: Bouncy Castle is built **from source at a
pinned SHA** (`scripts/build-bc.sh` → mavenLocal) because the RFC 9980
layer has not shipped to Maven Central yet — every byte of the crypto
library is inspectable, and the diff vs upstream is tooling-only.

## Key-type support roadmap

The card slots (the OpenPGP applet) and what the app does with each —
the encrypt side is BC-native (it emits PKESKs for any supported
algorithm); the card-side decrypt/sign needs per-algorithm support:

| Key type (slot) | Sign | Encrypt/decrypt | Status |
|---|---|---|---|
| RSA-3072/4096 (DEC, SIG) | ✓ | ✓ | supported (the PSO:DEC RSA path) |
| ECDSA NIST P-256/P-384/P-521 (SIG/AUT) | ✓ | n/a | supported (the commit signing — the curve-agnostic r/s MPIs; the SSH auth via YubiKit) |
| ECDH NIST P-256 (DEC) | — | ✓ | the card PSO:DEC with the ephemeral point; the card performs the RFC 6637 KDF + the AES-key-unwrap |
| ECDH NIST P-384/P-521 (DEC) | — | ✓ | the same flow; the point length follows the card's reported key |
| ECDH Curve25519 (DEC) | — | ✓ | the same flow (the v6-era packets; the card applet 5.7+ / the OpenPGP 3.4 cards) |
| Ed25519 (SIG/AUT) | ✓ | n/a | supported — the alg-22 sig body (the card PureEdDSAs the raw SHA-256 digest per the card spec's digest-only PSO:CDS; the BC round-trip test pins it) |
| RSA-2048 (any slot) | supported | supported | the same paths as RSA-4096 (the shorter moduli) |
| **ML-KEM-768+X25519 (PQ, the vault recipient)** | — | ✓ | the layer ships (the decrypt dispatch, the enrollment API, the tests) — **the UI enrollment is currently withheld**: a PQ recipient's home is a card's ML-KEM composite DEC slot, whose decrypt seam ships; the enrollment UI returns with the card hardware |
| **ML-KEM composite (PQ, a PQ card's DEC slot)** | — | ✓ | the decrypt seam: the composite PKESK's field → the card verbatim, the card performs the decapsulation + the ECDH + the RFC 9980 combiner internally (the same on-card shape as the EC slot's RFC 6637 KDF); hardware = the Nitrokey-3-class firmware (proven against BC's reference math, `CompositeCardDecryptTest`) |
| ML-DSA (PQ, a PQ card's SIG slot) | ✓ | n/a | **remaining** — the OpenPGP v6 composite signature packet (v4 sigs MUST NOT carry the composite algorithms; a v6 sig-packet builder) + the card's PSO:CDS contract for ML-DSA; the verify side is READY (`scripts/verify-commit-sig.py` handles ML-DSA-87 via openssl ≥ 3.2) — see TODO.md |
| secp256k1 | not planned | not planned | the niche OpenPGP use |

The unit-test strategy: BC's own `BcPublicKeyDataDecryptorFactory`
implements the exact RFC 6637 math the card performs — the tests use it
as the fake card, so the app's decrypt pipeline is proven against the
card's contract without hardware in the loop.

**OpenPGP v6**: the v6 PKESK dispatch is pinned by test. The v6-ECDH
session-data recovery's old BC 1.87 quirk is moot on the pinned 1.88
(the parse was reworked upstream with proper length checks); the AEAD
SEIPD-v2 emission is supported by the same BC upgrade — both paths
retest against a gpg-generated corpus when one is built.

## Repository layout

```
offlinepass/
├── linux/                  # THE LINUX CLIENT (the TUI + the library)
│   ├── offlinepass.py      #   curses TUI (search, detail, QR, writes, TOTP)
│   ├── passlib.py          #   item model, GPG storage, git sync, generators
│   ├── test_data.json      #   5 sample entries for testing
│   └── test_passlib.py     #   unit tests (37)
├── android/                # Android: Gradle project — README has the build/
│   └── README.md           #   test/release instructions + the key-init guide
├── extension/              # Chrome MV3 extension: scan/pair/decrypt/autofill
│   ├── README.md           #   install, security model, the contract test
│   └── test/               #   the paste-crypto contract test (node)
├── fdroidrepo/             # personal F-Droid repo: config + metadata
│                           #   (scripts/release.sh repo deploys fdroid/repo
│                           #   to the gh-pages branch — GitHub Pages)
├── scripts/                # release pipeline + generators — README covers each
│   └── README.md
└── docs/                   # design, work plan, testing plan, extension protocol
```

## The shared vault format

The store file is a **Proton Pass JSON export envelope** (`vaults.<id>.items[]`),
extended with sync bookkeeping all clients understand:

| Field | Meaning |
|---|---|
| `rev` | monotonic envelope revision, bumped per save |
| `deviceId` | stable per-clone/per-device id |
| `deletedItemUuids` | tombstones — deletes survive merges/syncs |
| `devices` | paired paste targets (Chrome extension security keys); union-merged by keyId, newer copy wins |
| `removedDeviceIds` | unpaired-device tombstones |
| *(unknown fields)* | preserved verbatim through round-trips |

The file is **always ciphertext at rest**: GPG-encrypted on the desktop,
card-encrypted on the phone (in-process YubiKit + BouncyCastle framing),
to the configured recipients. Git history holds ciphertext commits only —
that enables rollback/audit without exposing content, and sync is
ordinary pull/push with an application-level union-merge (by `itemUuid` +
tombstones) when two devices diverge.

### QR exports

"Display QR code" (TUI) and "Export as QRFT" (Android) encode one item —
the object inside `vaults.<id>.items[]`. The Android app's
`ProtonPassParser` reads `data.content.itemUsername` (falling back to
`itemEmail`) and `data.content.password`:

```json
{"itemId":"...","shareId":"local","data":{"type":"login","metadata":{"name":"GitHub","itemUuid":"..."},"content":{"itemEmail":"","itemUsername":"ko","password":"secret","urls":["https://github.com"],"totpUri":"","passkeys":[]}},"state":1,...}
```

Keep the payload small — the minimal item (~100 chars) produces a 21x21 QR
that scans in under a second.

## Linux client (TUI)

### Install

Prerequisites: Python 3.12+, `qrencode`, `gpg` (production only), `git`
(optional, for auto-commit).

```bash
# 1. Clone the repo
git clone <repo-url> ~/offlinepass
cd ~/offlinepass

# 2. Install system dependencies
sudo apt install qrencode gpg

# 3. (Optional) Set up encrypted storage with git sync
mkdir -p ~/product/state && cd ~/product/state && git init
cd ~/offlinepass

# 4. Run in test mode (unencrypted, no GPG needed)
python3 linux/offlinepass.py
```

### Production configuration

```bash
offlinepass_USE_GPG=1 \
offlinepass_GPG_RECIPIENTS="key-id-1,key-id-2" \
offlinepass_FILE="~/product/state/10.gpg" \
offlinepass_GIT_DIR="~/product/state" \
python3 offlinepass.py
```

(Or export the variables in your shell profile; the single-recipient form
`offlinepass_GPG_RECIPIENT` also works.)

| Variable | Default | Description |
|----------|---------|-------------|
| `offlinepass_FILE` | `~/offlinepass/linux/test_data.json` | Path to store file |
| `offlinepass_USE_GPG` | `0` | Set to `1` for GPG encryption |
| `offlinepass_GPG_RECIPIENTS` | — | Comma-separated GPG key IDs/emails |
| `offlinepass_GIT_DIR` | directory of `offlinepass_FILE` | Git repo root for auto-commit |

### Usage

- **Main menu** — Search, Add entry (username or SimpleLogin-style email
  alias; generated 24-char password, editable), git repo location, Quit.
- **Entry detail** — Display QR code, Show credentials (live TOTP with
  countdown when enrolled), Update password, Enroll TOTP (base32 secret or
  `otpauth://` URI), Back.
- **Add entry** collects URL, username/alias, password, and notes; display
  names derive from explicit name → URL domain → username → email.
- **Search** matches all words across name, username, email, URL, and note.

| Key | Action |
|-----|--------|
| `j` / `↓`, `k` / `↑` | move down / up |
| `Enter` | select / confirm |
| `q` / `Esc` | back / cancel |
| any key | dismiss message / exit credentials view |

On exit the TUI pushes any pending commit to the remote (best-effort,
`GIT_TERMINAL_PROMPT=0`).

## Testing

CI runs the matrix on every push/PR (the badge at the top): the Linux
unit tests, the extension's paste-crypto contract test, and the Android
suite + the release build with the baseline-profile guard. The
hardware-in-the-loop layers stay manual.

```bash
# Linux unit tests (no terminal needed)
python3 linux/test_passlib.py

# Interactive TUI test
python3 linux/offlinepass.py
# → Search "git" → Enter → select GitHub → Show credentials
# → or Display QR code → scan with the phone

# Android unit tests + the paste-crypto contract test
cd android && ./gradlew :app:testDebugUnitTest
node extension/test/wrap_contract_test.mjs

# Extension self-test (fixed cross-impl vectors; needs a browser)
# → chrome://extensions → offlinepass → the "Run self-test" link
```

Linux tests cover item parsing, search matching, password generation, TOTP
(verified against RFC 6238 test vectors), display-name derivation, and
file round-trips. The Android side (229 unit tests + the extension
contract test) is detailed in
[`android/README.md`](android/README.md#test-layout) and
[`docs/testing-plan.md`](docs/testing-plan.md).
