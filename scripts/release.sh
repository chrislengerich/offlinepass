#!/usr/bin/env bash
#
# offlinepass release pipeline: build → stage → (YubiKey APK sign) →
# (you gpg-sign) → verify → publish → F-Droid repo.
#
# Usage:
#   scripts/release.sh build   <version>  # assemble + stage dist/v<version>/
#   scripts/release.sh sign    <version>  # gpg --detach-sign --armor each APK
#   scripts/release.sh verify  <version>  # gpg --verify + checksums
#   scripts/release.sh publish <version>  # commit-check, tag, push, GH release
#   scripts/release.sh repo    <version>  # F-Droid repo on GitHub Pages
#                                         # from the STAGED, YubiKey-signed
#                                         # APK (same signature as the
#                                         # GitHub release assets)
#
# VERSION is REQUIRED for every step (export OFFLINEPASS_VERSION=<ver>
# to pin it for a run) — with git-derived versioning there is no sane
# static default to fall back to.
#
# Versioning: gradle derives versionName from `git describe --tags
# --match v*` and versionCode from the rev-list count. `build` runs
# ensure_gradle_version first: the gradle fallback constants
# (var gitCount/gitName in android/app/build.gradle.kts — the static
# values no-git builds use) are bumped to name THIS release and
# committed, then v<version> is tagged at that commit — tagging is the
# only release step and every tag carries constants that describe
# itself. The constants' gitCount equals the tagged commit's rev-list
# count, which is exactly the versionCode gradle derives at build time.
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
# fdroidserver working dir for the personal F-Droid repo (cmd_repo):
# config.yml + metadata/ committed, repo/ + gh-pages machine-local
FDROID_DIR="$REPO_ROOT/fdroidrepo"
VERSION="${2:-${OFFLINEPASS_VERSION:-}}"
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

require_version() {
  [ -n "$VERSION" ] || die "no version — pass one (scripts/release.sh $1 <version>) or export OFFLINEPASS_VERSION=<version>"
}

# -- versioning ----------------------------------------------------------------
#
# ensure_gradle_version <version> <auto-tag:yes|no>
#
# The gradle fallback constants (var gitCount/gitName in
# android/app/build.gradle.kts — the static values no-git builds use
# and the F-Droid index machinery reads) MUST name the tagged release
# itself: the constants' gitCount equals the tagged commit's rev-list
# count, which is exactly the versionCode gradle derives from git at
# build time. This helper makes that true and keeps it true:
#
#   constants already == (HEAD count, version)  →  no-op
#   otherwise  →  rewrite to (count+1, version) + commit (the bump commit
#                 becomes HEAD; its rev count IS the gitCount it writes)
#
# With auto-tag=yes (build): if v<version> doesn't exist, tag the
# (possibly fresh) bump commit — build derives versionName from
# `git describe`, so the tag must exist before gradle runs. If the tag
# exists elsewhere, die (the built versionName wouldn't match).

ensure_gradle_version() {
  local ver="${1#v}" want_tag="$2"
  local gradle="$REPO_ROOT/android/app/build.gradle.kts"
  [ -f "$gradle" ] || die "gradle file missing: $gradle"
  local count; count=$(git -C "$REPO_ROOT" rev-list --count HEAD)
  local tag_ok=no
  if [ "$want_tag" = yes ] && git -C "$REPO_ROOT" rev-parse -q --verify "refs/tags/v$ver" >/dev/null; then
    # the release tag already exists — it must be AT HEAD, otherwise the
    # built versionName (git describe) wouldn't match the claimed version
    local tag_sha head_sha
    tag_sha=$(git -C "$REPO_ROOT" rev-parse "refs/tags/v$ver^{commit}")
    head_sha=$(git -C "$REPO_ROOT" rev-parse HEAD)
    [ "$tag_sha" = "$head_sha" ] || die "tag v$ver exists at ${tag_sha:0:7} but HEAD is ${head_sha:0:7} — check out the release commit (or retag) so the built versionName matches"
    tag_ok=yes
  fi
  if grep -qE "^[[:space:]]*var gitCount = $count[[:space:]]*\$" "$gradle" \
     && grep -qE "^[[:space:]]*var gitName = \"$ver\"[[:space:]]*\$" "$gradle"; then
    echo "[+] gradle fallback constants already name v$ver"
  else
    local other_dirty
    other_dirty=$(git -C "$REPO_ROOT" status --porcelain | grep -v "app/build.gradle.kts" || true)
    [ -z "$other_dirty" ] || die "uncommitted changes besides the gradle version constants — commit them first, then re-run"
    [ "$tag_ok" = yes ] && die "tag v$ver is at HEAD but its gradle fallback constants are stale — delete the tag, then re-run to bump + retag"
    sed -i -E "s/^([[:space:]]*var gitCount = )[0-9]+[[:space:]]*\$/\1$((count + 1))/" "$gradle"
    sed -i -E "s/^([[:space:]]*var gitName = )\"[^\"]*\"[[:space:]]*\$/\1\"$ver\"/" "$gradle"
    grep -qE "^[[:space:]]*var gitCount = $((count + 1))[[:space:]]*\$" "$gradle" \
      || die "failed to patch gitCount in $gradle — patch it by hand and commit"
    grep -qE "^[[:space:]]*var gitName = \"$ver\"[[:space:]]*\$" "$gradle" \
      || die "failed to patch gitName in $gradle — patch it by hand and commit"
    git -C "$REPO_ROOT" commit -q -a -m "v$ver: gradle fallback version constants"
    echo "[+] gradle fallback constants bumped: gitCount = $((count + 1)), gitName = \"$ver\""
  fi
  if [ "$want_tag" = yes ] && [ "$tag_ok" != yes ]; then
    git -C "$REPO_ROOT" tag -a "v$ver" -m "offlinepass v$ver"
    echo "[+] tagged v$ver at HEAD"
  fi
}

# -- build -------------------------------------------------------------------

cmd_build() {
  if [ -n "${1:-}" ]; then VERSION="$1"; TAG="v$VERSION"; STAGE="$DIST_ROOT/$TAG"; fi
  require_version build
  # the implicit version bump + tag: the constants must name THIS
  # release and v<version> must exist before gradle derives its
  # versionName from `git describe`
  ensure_gradle_version "$VERSION" yes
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
  # install artifact) joins the stage when it exists AND is fresh: with
  # git-derived versionName, the signed APK of THIS release reads
  # exactly "<version>" — anything else (a previous release, a dev
  # build between tags) is stale bytes under the new name.
  if [ -f "$ANDROID_DIR/app-release-signed.apk" ]; then
    local signed_vn
    signed_vn=$("$(build_tools_dir)/aapt" dump badging "$ANDROID_DIR/app-release-signed.apk" 2>/dev/null \
      | grep -oE "versionName='[^']+'" | head -1 | cut -d"'" -f2) || signed_vn=""
    if [ "$signed_vn" = "$VERSION" ]; then
      cp "$ANDROID_DIR/app-release-signed.apk" \
         "$STAGE/offlinepass-$VERSION-release.apk"
      rm -f "$STAGE/offlinepass-$VERSION-release.apk.asc"
    else
      echo "[!] app-release-signed.apk is versionName '${signed_vn:-?}', not '$VERSION' — stale; not staging it."
      echo "    Run: cd android && ./sign.sh   (sign the FRESH unsigned apk — touch + the card PIN at the keystore prompt),"
      echo "    then re-run this build."
    fi
  fi
  if [ ! -f "$STAGE/RELEASE_NOTES.md" ] || [ "${OFFLINEPASS_RENOTES:-0}" = 1 ]; then
    cat > "$STAGE/RELEASE_NOTES.md" <<NOTES
## offlinepass v$VERSION

### Android (com.offlinepass.app)
- **The post-quantum decrypt layer (in code; the enrollment UI withheld
  for now)** — the vault's decrypt dispatch now supports a software
  ML-KEM-768+X25519 recipient (RFC 9980) beside the card's DEC key, and
  the whole hybrid-multi-recipient machinery is tested against
  gpg-generated fixtures and the cross-tool interop suite. The PQ
  recipient's intended home is a card's ML-KEM composite DEC slot (the
  decrypt seam ships today, awaiting the card hardware); the
  software-key enrollment UI returns with it. Envelopes remain fully
  gpg-compatible either way.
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
  if [ -n "${1:-}" ]; then VERSION="$1"; TAG="v$VERSION"; STAGE="$DIST_ROOT/$TAG"; fi
  require_version sign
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
  if [ -n "${1:-}" ]; then VERSION="$1"; TAG="v$VERSION"; STAGE="$DIST_ROOT/$TAG"; fi
  require_version verify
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

# -- repo --------------------------------------------------------------------
#
# Publish the staged, YubiKey-signed release APK as a personal F-Droid
# repo on GitHub Pages (branch gh-pages, path fdroid/repo). fdroid
# update reads versionCode/versionName straight from each APK's signing
# block — the served bytes are the staged release artifacts, never
# rebuilt or re-signed, so installs upgrade seamlessly from either
# channel.
#
#   scripts/release.sh repo <version>
#
# The repo index is signed by the SAME YubiKey (PKCS11 — keystore NONE
# in fdroidrepo/config.yml); the OpenPGP PIN is prompted, never stored.

cmd_repo() {
  if [ -n "${1:-}" ]; then VERSION="$1"; TAG="v$VERSION"; STAGE="$DIST_ROOT/$TAG"; fi
  require_version repo
  require_stage
  local signed_apk="$STAGE/offlinepass-$VERSION-release.apk"
  [ -f "$signed_apk" ] || die "offlinepass-$VERSION-release.apk missing in $STAGE — sign (android/sign.sh) and re-run build first"

  command -v fdroid >/dev/null 2>&1 || die "fdroid not on PATH — pip install fdroidserver"
  # fdroid update needs apksigner (cryptic KeyError otherwise)
  if ! command -v apksigner >/dev/null 2>&1 && [ -z "${ANDROID_HOME:-}" ]; then
    die "apksigner not found and ANDROID_HOME unset — fdroid update needs the Android SDK"
  fi
  # The repo index is signed by the YubiKey (keystore NONE + PKCS11).
  # ALWAYS prompt for the card PIN and never fall back to a default —
  # a wrong PIN burns one of the card's 3 verification attempts (at 0
  # the user PIN locks; only the Admin PIN can reset it). The PIN is
  # used in-process and never stored or logged. Software-keystore
  # configs (tests) skip the prompt.
  if grep -qE '^keystore: *"?NONE"?' "$FDROID_DIR/config.yml"; then
    local pin=""
    while [ -z "$pin" ]; do
      read -rsp "OpenPGP card PIN (repo index signing): " pin || die "the PIN prompt needs a TTY"
      echo >&2
      [ -n "$pin" ] || echo "[!] empty PIN — the card counts failed logins; type the real PIN" >&2
    done
    export FDROID_CARD_PIN="$pin"
    unset pin
  fi
  # scdaemon (gpg-agent's card daemon) holds the reader exclusively and
  # breaks every PKCS11 op — same dance android/sign.sh does; gpg
  # respawns it.
  if pgrep -x scdaemon >/dev/null; then
    echo "[*] killing scdaemon (holds the reader exclusively)..."
    gpgconf --kill scdaemon
    sleep 1
  fi
  # the sign.sh machinery, for fdroidserver's internal java calls:
  # OpenSC must talk to the OpenPGP applet (slot 1 — the default driver
  # sees only PIV), and Java 21's module encapsulation blocks apksigner's
  # reflective SunPKCS11 load without the add-exports
  export OPENSC_DRIVER=openpgp
  export JDK_JAVA_OPTIONS='--add-exports jdk.crypto.cryptoki/sun.security.pkcs11=ALL-UNNAMED'

  # --- prod invariants (checked BEFORE fdroid update) ------------------------
  # 1. the staged release APK must BE the tagged release: its versionCode
  #    equals the gradle fallback gitCount (the release commit's rev
  #    count) — kills the "stale APK staged under the new name" class
  local gradle="$REPO_ROOT/android/app/build.gradle.kts"
  local sdk_dir="${ANDROID_HOME:-$HOME/android-sdk}"
  local aapt_bin; aapt_bin=$(ls "$sdk_dir"/build-tools/*/aapt 2>/dev/null | sort -V | tail -1)
  [ -n "$aapt_bin" ] || die "aapt not found under $sdk_dir/build-tools — Android SDK required"
  local want_code
  want_code=$(grep -oE "^[[:space:]]*var gitCount = [0-9]+" "$gradle" | grep -oE "[0-9]+")
  local apk_vc
  apk_vc=$("$aapt_bin" dump badging "$signed_apk" 2>/dev/null | grep -oE "versionCode='[0-9]+'" | grep -oE "[0-9]+")
  [ "$apk_vc" = "$want_code" ] || die "stale APK staged: $signed_apk is versionCode ${apk_vc:-?}, but the release commit's gradle says $want_code — re-run: scripts/release.sh build $VERSION (after android/sign.sh)"

  local work="$FDROID_DIR"
  mkdir -p "$work/repo"
  # stage EVERY signed release artifact currently in dist/ — the repo
  # accumulates all releases; fdroid update re-indexes whatever is
  # present. Only the YubiKey-signed release APKs (the debug and
  # profileable builds never enter the repo); the GPG sidecars ride
  # along when present.
  local copied=0 apk
  for apk in "$DIST_ROOT"/v*/offlinepass-*-release.apk; do
    [ -f "$apk" ] || continue
    cp -f "$apk" "$work/repo/"
    if [ -f "$apk.asc" ]; then cp -f "$apk.asc" "$work/repo/"; fi
    copied=$((copied + 1))
  done
  [ "$copied" -gt 0 ] || die "no signed release APKs found under $DIST_ROOT"
  echo "[*] staging $copied signed APK(s) into the repo, running fdroid update..."
  echo "[*] fdroid update signs TWO artifacts — YubiKey touches #2 and #3 of 3:"
  echo "    #2 = the repo index (index-v1.jar)   #3 = entry.jar — touch when the key blinks"
  local upd_log="$work/update.log"
  if ! ( cd "$work" && fdroid update ) 2>&1 | tee "$upd_log"; then
    die "fdroid update failed — see its output above"
  fi
  upd_out=$(cat "$upd_log")
  rm -f "$upd_log"
  # fdroid update SKIPS unsigned/invalid APKs with only a warning — a
  # silently-emptied repo must not deploy: the app MUST be indexed
  grep -q '"com.offlinepass.app"' "$work/repo/index-v1.json" \
    || die "com.offlinepass.app missing from the generated index — check fdroid update's output (unsigned/invalid APK?)"
  # 2. trust chain: the index must be signed by the SAME key as the APKs
  #    (F-Droid installs must stay upgradeable from the GitHub releases)
  local apksigner_bin; apksigner_bin=$(command -v apksigner || ls "$sdk_dir"/build-tools/*/apksigner 2>/dev/null | sort -V | tail -1)
  local index_fp signer_fp
  # the cert hex prints on the LINE AFTER "this key (SHA256):" — but that
  # line carries a log-timestamp prefix ("2026-12-13 15:48:14,025 INFO: D3
  # D5 …"), so take the LAST spaced-hex-pair run on the line (the cert)
  # and strip spaces; (…) || var="" keeps pipefail+set -e from exiting
  # silently when the pattern is missing (the [ -n ] guard then dies loudly)
  index_fp=$(grep -A1 "this key (SHA256):" <<<"$upd_out" | tail -1 | grep -oE "([0-9A-F]{2} )+[0-9A-F]{2}" | tail -1 | tr -d '[:space:]') || index_fp=""

  [ -n "$index_fp" ] || die "fdroid update did not report the index signing cert — cannot verify the trust chain"
  signer_fp=$("$apksigner_bin" verify --print-certs "$signed_apk" 2>/dev/null | grep -oE "SHA-256 digest: [0-9a-f]+" | head -1 | grep -oE "[0-9a-f]+$") || signer_fp=""
  [ "${index_fp^^}" = "${signer_fp^^}" ] || die "index signing cert (${index_fp:-none}) != APK signer cert (${signer_fp:-none}) — F-Droid installs would not be upgradeable from the GitHub releases; aborting"
  echo "[+] trust chain OK: index signed by the same key as the APKs (${index_fp:0:16}…)"

  # deploy: gh-pages branch of this repo, repo/ under fdroid/repo
  local deploy_dir="$work/gh-pages"
  local gh_user gh_mail
  gh_user=$(git -C "$REPO_ROOT" config user.name || echo "offlinepass release")
  gh_mail=$(git -C "$REPO_ROOT" config user.email || echo "release@offlinepass.invalid")
  if [ -d "$deploy_dir/.git" ]; then
    git -C "$deploy_dir" fetch origin gh-pages       || die "fetch of gh-pages failed — fix git auth and re-run repo (it resumes)"
    git -C "$deploy_dir" reset --hard origin/gh-pages
  else
    rm -rf "$deploy_dir"
    if git -C "$REPO_ROOT" ls-remote --heads origin gh-pages | grep -q gh-pages; then
      git clone -q --branch gh-pages --single-branch "$REPO_ROOT" "$deploy_dir"         || die "cloning gh-pages failed — re-run repo (it resumes)"
    else
      git clone -q "$REPO_ROOT" "$deploy_dir"         || die "cloning the repo failed — re-run repo (it resumes)"
      git -C "$deploy_dir" checkout -q --orphan gh-pages
      git -C "$deploy_dir" rm -rqf . 2>/dev/null || true
    fi
  fi
  mkdir -p "$deploy_dir/fdroid"
  rm -rf "$deploy_dir/fdroid/repo.new"
  cp -a "$work/repo" "$deploy_dir/fdroid/repo.new"     || die "staging the repo into the deploy worktree failed — re-run repo (it resumes)"
  rm -rf "$deploy_dir/fdroid/repo"
  mv "$deploy_dir/fdroid/repo.new" "$deploy_dir/fdroid/repo"     || die "repo swap failed — re-run repo (it resumes)"
  git -C "$deploy_dir" add -A
  if git -C "$deploy_dir" -c user.name="$gh_user" -c user.email="$gh_mail" diff --cached --quiet; then
    echo "[=] F-Droid repo unchanged — nothing to deploy"
  else
    git -C "$deploy_dir" -c user.name="$gh_user" -c user.email="$gh_mail" commit -q -m "F-Droid repo: $VERSION"
    git -C "$deploy_dir" -c user.name="$gh_user" -c user.email="$gh_mail" push -q origin gh-pages || die "push failed — fix git auth and re-run repo (it resumes)"
    echo "[+] F-Droid repo deployed to gh-pages (fdroid/repo)"
  fi
  # the deploy clone's origin is the LOCAL repo — carry gh-pages the rest
  # of the way to the real remote (Pages serves from there)
  git -C "$REPO_ROOT" push -q origin gh-pages \
    || die "pushing gh-pages to the remote failed — fix git auth and re-run repo (it resumes)"
  echo "[+] F-Droid repo pushed to the remote (gh-pages)"
  # the repo URL comes from config.yml (the remote may be an SSH alias);
  # the fingerprint is the index cert just verified above
  local repo_url; repo_url=$(grep -oE '^repo_url: *"?[^" ]+' "$FDROID_DIR/config.yml" | head -1 | cut -d' ' -f2 | tr -d '"')
  echo "    repo URL: ${repo_url:-https://chrislengerich.github.io/offlinepass/fdroid/repo}"
  echo "    index fingerprint (clients pin this on first add): ${index_fp,,}"
  echo "    (grouped: $(echo "${index_fp,,}" | fold -w8 | tr '\n' ' '))"
}

# -- publish -----------------------------------------------------------------

cmd_publish() {
  if [ -n "${1:-}" ]; then VERSION="$1"; TAG="v$VERSION"; STAGE="$DIST_ROOT/$TAG"; fi
  require_version publish
  require_stage
  for apk in "$STAGE"/offlinepass-"$VERSION"-*.apk; do
    [ -f "$apk" ] || continue
    [ -s "$apk.asc" ] || die "$(basename "$apk") missing or empty signature — run: scripts/release.sh sign $VERSION"
  done
  # Safety net: the bump is implicit in `build` (which tags), so this is
  # a no-op in the normal flow — but publish guarantees it regardless of
  # how the artifacts were staged.
  ensure_gradle_version "$VERSION" no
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
  build)  shift; cmd_build "$@" ;;
  sign)   shift; cmd_sign "$@" ;;
  verify) shift; cmd_verify "$@" ;;
  publish) shift; cmd_publish "$@" ;;
  repo)   shift; cmd_repo "$@" ;;
  *) die "usage: scripts/release.sh {build|sign|verify|publish|repo} <version>" ;;
esac
