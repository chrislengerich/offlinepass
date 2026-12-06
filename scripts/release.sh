#!/usr/bin/env bash
#
# offlinepass release pipeline: build → stage → (you gpg-sign) → verify → publish.
#
# Usage:
#   scripts/release.sh build [version]    # assemble + stage dist/v<version>/
#   scripts/release.sh sign  [version]    # gpg --detach-sign --armor each APK
#   scripts/release.sh verify [version]   # gpg --verify + checksums
#   scripts/release.sh publish [version]  # commit-check, tag, push, GH release
#
# Signing: each APK gets a detached ASCII-armored GPG signature (.asc
# sidecar) from the security key. Set OFFLINEPASS_GPG_KEY=<keyid/email> to
# pick a non-default key (the key's secret half lives on the hardware
# token — expect the touch prompt). APK-side Android signing is DONE
# LOCALLY by android/sign.sh (hardware-key PKCS11 via apksigner — same key
# as offlinecam); this pipeline ships the UNSIGNED APK + its GPG
# signature; device installs use android/app-release-signed.apk (or the
# debug APK).
#
# The `publish` step requires: a CLEAN git tree (commit the release first),
# and the `gh` CLI logged in with write access to the origin repo (push is
# SSH — the security key is the SSH identity, expect the touch prompt).
# It is RESUMABLE: a tag left behind by a failed run is reused as-is
# (OFFLINEPASS_RETAG=1 moves it to HEAD instead), completed steps are
# skipped. Artifacts attach to the GitHub release; they are NOT committed
# into git (dist/ is gitignored).
#
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ANDROID_DIR="$REPO_ROOT/android"
DIST_ROOT="$REPO_ROOT/dist"
VERSION="${2:-${OFFLINEPASS_VERSION:-0.10.2}}"
TAG="v$VERSION"
STAGE="$DIST_ROOT/$TAG"

# -- helpers ----------------------------------------------------------------

die() { echo "release: $*" >&2; exit 1; }

build_tools_dir() {
  # Newest build-tools from ANDROID_HOME, ANDROID_SDK_ROOT, or local.properties.
  local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  if [ -z "$sdk" ] && [ -f "$ANDROID_DIR/local.properties" ]; then
    sdk=$(grep '^sdk.dir' "$ANDROID_DIR/local.properties" | cut -d= -f2- | sed 's/\\:/:/g')
  fi
  [ -n "$sdk" ] || die "SDK dir unknown — set ANDROID_HOME"
  ls -d "$sdk"/build-tools/*/ 2>/dev/null | sort -V | tail -1
}

checksums() {
  ( cd "$STAGE" && shasum -a 256 ./*.apk > SHA256SUMS.txt )
}

require_stage() {
  [ -d "$STAGE" ] || die "$STAGE missing — run: scripts/release.sh build $VERSION"
}

gpg_key_args() {
  [ -n "${OFFLINEPASS_GPG_KEY:-}" ] && echo "--local-user" "$OFFLINEPASS_GPG_KEY"
}

# -- build -------------------------------------------------------------------

cmd_build() {
  ( cd "$ANDROID_DIR" && ./gradlew :app:assembleDebug :app:assembleProfileable :app:assembleRelease --console=plain )
  # Keep the R8 mapping next to the build — a minified-build crash shows
  # obfuscated class names in the log viewer; this de-obfuscates them
  # (untracked: device-local only, not part of the release artifacts).
  [ -f "$ANDROID_DIR/app/build/outputs/mapping/release/mapping.txt" ] && \
    cp "$ANDROID_DIR/app/build/outputs/mapping/release/mapping.txt" \
       "$ANDROID_DIR/app-release-mapping.txt"
  mkdir -p "$STAGE"
  cp "$ANDROID_DIR/app/build/outputs/apk/debug/app-debug.apk" \
     "$STAGE/offlinepass-$VERSION-debug.apk"
  cp "$ANDROID_DIR/app/build/outputs/apk/profileable/app-profileable-unsigned.apk" \
     "$STAGE/offlinepass-$VERSION-profileable.apk"
  # Existing signatures survive a rebuild only if the bytes are identical;
  # any stale sidecar for CHANGED artifacts is stale by definition.
  rm -f "$STAGE"/*.asc
  # The hardware-key-signed release APK (android/sign.sh — the device-
  # install artifact) joins the stage when it exists.
  if [ -f "$ANDROID_DIR/app-release-signed.apk" ]; then
    cp "$ANDROID_DIR/app-release-signed.apk" \
       "$STAGE/offlinepass-$VERSION-release.apk"
    rm -f "$STAGE/offlinepass-$VERSION-release.apk.asc"
  fi
  if [ ! -f "$STAGE/RELEASE_NOTES.md" ] || [ "${OFFLINEPASS_RENOTES:-0}" = 1 ]; then
    cat > "$STAGE/RELEASE_NOTES.md" <<NOTES
## offlinepass v$VERSION

### Android (com.offlinepass.app)
- **Post-quantum vault encryption (opt-in)** — Setup gains "Add PQ
  recipient key (quantum-safe)": a software ML-KEM-768+X25519 key
  (RFC 9980) joins the card's DEC key as an envelope recipient. From the
  next save, the vault's confidentiality rests on ML-KEM in addition to
  the card's RSA — everything sealed after that survives a future
  elliptic-curve break (the harvest-now-decrypt-later defense). The
  secret half is sealed on the phone under the AndroidKeyStore's AES key
  and never synced; the envelope still opens with the card alone, and
  the PQ layer opens it when the card is elsewhere. Removing the PQ key
  drops both halves cleanly.
- **The screenlock signing key is now RSA-2048 on StrongBox** — new
  screenlock enrollments generate an RSA-2048 key backed by the secure
  element when the device declares it (the TEE otherwise), signing
  commits with PSS/SHA-384: the commit history's authorship survives
  what the NIST P-256 curve does not (the key's public half is public by
  design — GitHub carries it). The key is born with the encrypt/decrypt
  capabilities too, ready for a future recipient role. Existing
  deployments keep their EC P-256 key signing until an explicit
  re-enroll; both generations verify through
  scripts/verify-commit-sig.py.
- **A PQ card's decrypt works** — a security key whose DEC slot carries
  the ML-KEM composite (RFC 9980; Nitrokey-3-class firmware) decrypts
  the vault through the same PIN + touch flow: the composite ciphertext
  goes to the card verbatim and the card does the PQ math internally.
  Proven against BouncyCastle's reference implementation; the hardware
  is the gate for the rest.
- **The crypto library upgrade** — Bouncy Castle now builds from source
  at a pinned SHA (scripts/build-bc.sh → the local Maven repo): the
  post-quantum OpenPGP layer (RFC 9980) is not on Maven Central yet, so
  the supply chain is the script + the SHA — every byte of the crypto
  library is inspectable, the diff vs upstream is tooling-only. The gpg
  story is unchanged and proven: gpg 2.4 (no PQ support) still opens
  PQ-bearing vaults via its own key; gpg 2.5+ understands the PQ
  recipient natively.

- **Migrating the screenlock signer to RSA-2048 (the P-256-signed
  installs)** — the upgrade itself changes nothing: the existing EC
  P-256 key keeps signing. The migration = a deliberate two-tap
  sequence, safe by construction (the new RSA-2048 key is generated and
  validated FIRST; the legacy key stays in the keystore as the
  rollback, and nothing is deleted):
  1. Setup → the Commit-signer section → **"Use the YubiKey (touch to
     sign)"** — the mode moves to the card; the screenlock key is
     untouched.
  2. → **"Re-enable screenlock signing"** — the enroll detects the
     legacy generation and re-keys: the RSA-2048 key is generated
     (StrongBox when the device declares it; expect a 5-12 s pause —
     the secure element is slow), the card re-signs the enrollment
     cert, and the status names the move ("The signer moved to
     RSA-2048 — the legacy EC key retained").
  3. The commits now sign with RSA-2048-PSS —
     scripts/verify-commit-sig.py verifies them through its RSA branch.
     The legacy EC key remains in the keystore; the un-enroll stays the
     only deletion. The YubiKey-less deployments keep EC signing until
     a dedicated Setup action lands (the same re-key flow).

### Chrome extension
- **Hybrid PQ pastes** — pairing now also generates an ML-KEM-768 key
  (the vendored vendor/mlkem.js, @noble/post-quantum — deterministic
  across Chromebooks, no browser-API roulette). Pastes from a current
  phone wrap their key under the hybrid of ML-KEM and ECDH: a QR
  recorded off the screen is confidential under ML-KEM alone, so a
  future P-256 break recovers nothing from it. The touch ceremony is
  unchanged (one touch unwraps both secrets), the pairing QR grows about
  7 frames once, and old extensions keep working — every paste still
  carries the rev-2 blob they read.

### Repository
- **The cross-tool proofs, scripted** —
  scripts/test_pq_envelope_interop.py (the gpg-decodes-a-PQ-bearing-vault
  property), scripts/test_verify_commit_sig.py (all three signer
  generations' verify branches), and the paste-protocol vectors extended
  to the hybrid format — the Android, the extension, and the python
  sides assert the same fixed numbers.
- The paste protocol spec (docs/extension-protocol.md) is rev 3; the
  key-type matrix and the threat posture live in the top-level README.
NOTES
  fi
  checksums
  # The baseline profile must survive packaging (work-plan T2): the two
  # silent-death modes (rule mangling, the R8 rename drop) otherwise
  # regress the first-run to the JIT cliff with no other signal.
  "$REPO_ROOT/scripts/verify-profile.sh" \
    "$ANDROID_DIR/app/build/outputs/apk/release/app-release-unsigned.apk" \
    || die "baseline-profile verification failed"
  echo
  echo "Staged: $STAGE"
  echo "Next:   scripts/release.sh sign $VERSION   (gpg --detach-sign --armor every artifact)"
}

# -- sign --------------------------------------------------------------------

cmd_sign() {
  require_stage
  for apk in "$STAGE"/offlinepass-"$VERSION"-*.apk; do
    [ -f "$apk" ] || continue
    local sig="$apk.asc" tmp="$apk.asc.tmp"
    if [ -f "$sig" ] && [ ! -s "$sig" ]; then
      echo "empty signature: $(basename "$apk").asc — re-signing"
    elif [ -f "$sig" ]; then
      echo "already signed: $(basename "$apk") — keeping the existing .asc"
      continue
    fi
    # Sign to a temp file and move into place: an aborted hardware-token
    # sign leaves no empty .asc for verify to trip over (gpg creates its
    # --output file before the touch/pinentry). The mv is atomic within
    # the stage dir, so a concurrent verify can never see a partial sig.
    rm -f "$tmp"
    gpg --detach-sign --armor --output "$tmp" $(gpg_key_args) "$apk"
    mv "$tmp" "$sig"
    echo "signed: $(basename "$apk")"
  done
  checksums
  cmd_verify
}

# -- verify ------------------------------------------------------------------

cmd_verify() {
  require_stage
  local found=0
  for apk in "$STAGE"/offlinepass-"$VERSION"-*.apk; do
    [ -f "$apk" ] || continue
    found=1
    echo "== $(basename "$apk")"
    [ -f "$apk.asc" ] || die "missing signature: $apk.asc — run: scripts/release.sh sign $VERSION"
    [ -s "$apk.asc" ] || die "empty signature file: $apk.asc — re-run: scripts/release.sh sign $VERSION"
    gpg --verify "$apk.asc" "$apk" || die "GPG signature INVALID: $apk"
  done
  [ "$found" = 1 ] || die "no APKs staged in $STAGE"
  checksums
  ( cd "$STAGE" && shasum -a 256 --check SHA256SUMS.txt )
  echo "verify OK"
}

# -- publish -----------------------------------------------------------------

cmd_publish() {
  require_stage
  for apk in "$STAGE"/offlinepass-"$VERSION"-*.apk; do
    [ -f "$apk" ] || continue
    [ -s "$apk.asc" ] || die "$(basename "$apk") missing or empty signature — run: scripts/release.sh sign $VERSION"
  done
  ( cd "$REPO_ROOT"
    [ -z "$(git status --porcelain)" ] || die "git tree is dirty — commit the release first"
    # Resumable: a previous run may have tagged before failing at push/release.
    # An EXISTING tag is reused as-is (publish attaches the release to it);
    # OFFLINEPASS_RETAG=1 moves it to HEAD instead.
    head_sha=$(git rev-parse HEAD)
    if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null 2>&1; then
      tagged_sha=$(git rev-parse -q --verify "refs/tags/$TAG^{commit}")
      if [ "${OFFLINEPASS_RETAG:-0}" = "1" ]; then
        if [ "${OFFLINEPASS_SIGN_TAG:-0}" = "1" ]; then
          git tag -f -s "$TAG" -m "offlinepass $TAG" "$head_sha"
        else
          git tag -f -a "$TAG" -m "offlinepass $TAG" "$head_sha"
        fi
        echo "$TAG moved to HEAD ($head_sha)"
      elif [ "$tagged_sha" != "$head_sha" ]; then
        echo "note: reusing $TAG at ${tagged_sha:0:7} (HEAD is ${head_sha:0:7}; OFFLINEPASS_RETAG=1 moves it)"
      else
        echo "$TAG already tagged at HEAD"
      fi
    else
      # Annotated tag; export OFFLINEPASS_SIGN_TAG=1 for a GPG-signed tag.
      if [ "${OFFLINEPASS_SIGN_TAG:-0}" = "1" ]; then
        git tag -s "$TAG" -m "offlinepass $TAG"
      else
        git tag -a "$TAG" -m "offlinepass $TAG"
      fi
    fi
    # Idempotent push: harmless if both (or either) already arrived. The
    # SSH identity is the security key — expect the touch prompt.
    git push origin HEAD "$TAG" || die "push failed — fix git auth and re-run publish (it resumes)"
    if command -v gh >/dev/null 2>&1; then
      if gh release view "$TAG" >/dev/null 2>&1; then
        echo "release $TAG exists — (re-)uploading artifacts"
        gh release upload "$TAG" --clobber \
          "$STAGE"/offlinepass-"$VERSION"-*.apk \
          "$STAGE"/offlinepass-"$VERSION"-*.apk.asc \
          "$STAGE"/SHA256SUMS.txt "$STAGE"/RELEASE_NOTES.md
      else
        gh release create "$TAG" \
          "$STAGE"/offlinepass-"$VERSION"-*.apk \
          "$STAGE"/offlinepass-"$VERSION"-*.apk.asc \
          "$STAGE"/SHA256SUMS.txt "$STAGE"/RELEASE_NOTES.md \
          --notes-file "$STAGE/RELEASE_NOTES.md" \
          --title "offlinepass $TAG"
      fi
      echo "GitHub release in place."
    else
      echo "gh not found — upload $STAGE/* manually:"
      echo "  https://github.com/$(git remote get-url origin | sed -E 's#.*github.com[:/]##;s#\.git$##')/releases/new?tag=$TAG"
    fi
  )
  echo "v$VERSION published."
}

case "${1:-}" in
  build)  cmd_build ;;
  sign)   cmd_sign ;;
  verify) cmd_verify ;;
  publish) cmd_publish ;;
  *) die "usage: scripts/release.sh {build|sign|verify|publish} [version]" ;;
esac
