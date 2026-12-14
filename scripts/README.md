# offlinepass scripts

The release pipeline and the generators. Run everything from the repo
root unless noted.

## The release pipeline (`release.sh`)

Build → stage → sign → verify → publish → F-Droid repo. The only human
steps are the YubiKey touches and running the GPG step in a terminal
with a working pinentry.

Versioning is git-derived (android/app/build.gradle.kts): versionName =
the nearest `v*` tag (`git describe`), versionCode = the rev-list
count. `build` bumps the gradle fallback constants (the static values
no-git builds use) to name the release, commits them, and tags
`v<version>` — tagging is the only release step, and a forgotten
versionCode bump is structurally impossible. The version argument is
REQUIRED for every step.

```bash
# 1. Build + stage dist/vX.Y.Z/ (all three variants; runs the
#    baseline-profile verification below). Bumps the gradle fallback
#    constants + tags vX.Y.Z as the release commit.
scripts/release.sh build 0.11.1

# 2. Sign the release APK with the YubiKey (PKCS11; expect the touch).
#    NOTE: android/sign.sh runs from android/ and reads android/opensc.cfg
#    (the PKCS11 driver config: OpenSC + the slot).
cd android && ./sign.sh && cd ..

# 3. Restage (the build refuses a stale signed APK: its git-derived
#    versionName must read exactly the requested version), then GPG-
#    detach-sign every staged artifact — run in YOUR terminal
#    (pinentry needs a TTY; a non-interactive shell fails with
#    "Inappropriate ioctl for device")
scripts/release.sh build 0.11.1
scripts/release.sh sign 0.11.1

# 4. Verify (gpg + checksums) at any time
scripts/release.sh verify 0.11.1

# 5. Publish: the commit-check, the tag, the push, the GH release.
#    Requires a clean tree + gh authed with repo write; resumable
#    (completed steps skipped; OFFLINEPASS_RETAG=1 moves a stale tag).
scripts/release.sh publish 0.11.1

# 6. The personal F-Droid repo (GitHub Pages, gh-pages branch at
#    fdroid/repo): stages EVERY dist/v*/offlinepass-*-release.apk +
#    .asc into fdroidrepo/repo, `fdroid update` signs the index with
#    the SAME YubiKey (PKCS11; the OpenPGP PIN is prompted — never
#    stored), and two invariants gate the deploy: the staged APK's
#    versionCode == the release commit's gitCount, and the index
#    signing cert == the APK signer cert (installs stay upgradeable
#    from the GitHub releases). Prints the repo URL + the fingerprint
#    clients pin on first add. Resumable. Tests: test-release.sh.
scripts/release.sh repo 0.11.1
```

Artifacts attach to the GitHub release only — `dist/` is gitignored
(the F-Droid repo carries the same bytes; the debug and profileable
builds never enter it).
Env knobs: `OFFLINEPASS_VERSION`, `OFFLINEPASS_GPG_KEY` (a non-default
signing key), `OFFLINEPASS_RENOTES=1` (regenerate the stage's release
notes), `FDROID_CARD_PIN` (pre-set the index-signing PIN;
`repo` prompts when unset).

## The release toolchain tests (`test-release.sh`)

Tests for `release.sh` itself: versioning (`ensure_gradle_version`), the
fdroid repo pipeline, sign/verify/publish. Sandboxed — throwaway clones
against a local bare origin, software keystore, no network; the real
repo is only ever read.

```bash
scripts/test-release.sh           # fast: versioning + fixtures (~1 min)
scripts/test-release.sh --repo    # + the fdroid repo suite (fdroid update in the sandbox)
scripts/test-release.sh --card    # + live YubiKey: real index signing (PIN + touch)
scripts/test-release.sh --full    # + a real gradle build; asserts the APK's
                                  #   versionCode == the release commit's gitCount
```

## The APK signing (`../android/sign.sh`)

Signs the release APK with the OpenPGP SIG certificate via OpenSC/PKCS11
(the same security key offlinecam signs with). Expects the touch; writes
`android/app-release-signed.apk` (the device-install artifact). The
`.idsig` sidecar (the v4 signature) travels with it.

## The baseline profile (`verify-profile.sh`, `gen-baseline-profile.py`)

The release APK embeds a baseline profile: the JGit/JSch/BouncyCastle
method rules ART pre-compiles at install — the first Setup/sync never
pays the JIT cliff.

- **`verify-profile.sh`** — the packaging guard (runs automatically
  inside `release.sh build`): dumps the assembled release's compiled
  profile and asserts the method-rule counts (≥ 5000 jgit, ≥ 1500 jsch,
  ≥ 800 bc; `Git.open`/`Git.commit` present). Guards the silent-death
  modes: a mangled rule (the L-type's trailing `;` is descriptor
  content!), and the R8 rename drop (fixed by `-keepnames` on the
  scoped packages — allowshrinking still strips unused code).

- **`gen-baseline-profile.py`** — regenerates the METHOD-level rules by
  static analysis (javap over the pinned jars — no device, no
  macrobenchmark). Run after any dependency bump; the rules land in
  `android/app/src/main/baseline-prof.txt` between the GENERATED
  markers.

## The protocol vector generator (`gen_device_wrap_vectors.py`)

Generates the fixed cross-implementation vectors for the device-wrap
protocol (the paste path): the seed wrap, the ECDH/HKDF paste KEK, the
two-target wrapped paste, and the expected plaintext. The SAME numbers
are pinned by the Android `DeviceWrapTest` and driven through the
extension's real `wrap.js` by `extension/test/wrap_contract_test.mjs` —
the two implementations cannot drift without a red test. Run after any
protocol change and re-embed.

## The YubiKey helper (`yubikey_ec_auth_key.sh`)

A desktop one-shot: swaps the card's AUTH slot to an ECDSA P-256 key
(the admin PIN required; the old AUTH key is destroyed). Background:
the EC-AUT path and the RSA-4096-over-USB dead end are documented in the
script's header.

## The commit-signature verifier (`verify-commit-sig.py`)

Verifies a git commit's OpenPGP signature offline (the audit trail's
spot-check): the signed content + the gpgsig header against the
enrolled public keys. The algorithm dispatches on the public key's
SPKI OID: EC P-256 (the legacy screenlock generation), RSA-2048-PSS
(the v2 StrongBox generation), ML-DSA-87 (the PQ card signer's verify
path — openssl ≥ 3.2). Its contract test:
`python3 scripts/test_verify_commit_sig.py` (forges a commit per
generation with BC, verifies through the script — no hardware).

## The PQ-era scripts

- **`build-bc.sh`** — builds Bouncy Castle (bcprov/bcpg jdk18on) from
  the PINNED upstream SHA into mavenLocal: the RFC 9980 (PQ OpenPGP)
  layer is only on bc-git main until 1.88 ships to Maven Central. The
  patches are tooling-only (documented in the script); the crypto
  source is upstream's byte-for-byte. The BC watch lives in TODO.md.
- **`test_pq_envelope_interop.py`** — seals an envelope with the app's
  exact BC construction to [a gpg recipient + the PQ ML-KEM recipient]
  and proves gpg 2.4 (no PQ support) decrypts it, skipping the
  unknown-algorithm PKESK — the "decodable with linux tools" backbone
  surviving the PQ layer's arrival.
- **`gen_device_wrap_vectors.py`** (+ `device_wrap_pq_constants.json`)
  — the paste-protocol cross-implementation vectors (the Android and
  the extension assert the same fixed numbers; the ML-KEM side's
  constants come from the vendored @noble/post-quantum, FIPS 203's
  (pk, m)-determinism being the cross-check).

## Reference

- **`docs/release.md`** — the release doc
- **`docs/fdroid-runbook.md`** — the F-Droid repo runbook (the `repo` step,
  the invariants, the first-deployment walkthrough)
- `../android/README.md` — the app's build/test/storage map + the
  security-key initialization guide (Linux gpg + Android OpenKeyChain)
- `../docs/testing-plan.md` — the test layers and the hardware-in-the-loop plan

## License

GNU General Public License v3.0 — see [../LICENSE](../LICENSE). Contributions: [../CONTRIBUTING.md](../CONTRIBUTING.md).
