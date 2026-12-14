# The F-Droid repo runbook

How offlinepass reaches phones through its own F-Droid repo on GitHub
Pages, and what each release run looks like. The machinery: the SAME
YubiKey-signed APKs as the GitHub releases — fdroid reads
versionCode/versionName straight out of each APK's signing block,
nothing is rebuilt or re-signed — so both channels stay install-
upgradeable from one signature.

    repo URL      https://chrislengerich.github.io/offlinepass/fdroid/repo
    index cert    the YubiKey's SIG certificate (the APK signer — one
                  trust root: GitHub releases, GPG sigs, and the F-Droid
                  index are all the same key)
    fingerprint   d3d5 7795 6234 588b 6a68 eebe 7370 a3e0 9beb d267
                  666c ff0b 43b3 f763 637f b2a3
    index state   fdroidrepo/repo/ (gitignored — regenerated every run)
    deployed to   the gh-pages branch, path fdroid/repo

## The layout

    fdroidrepo/config.yml           fdroidserver config (committed)
    fdroidrepo/opensc.cfg           the PKCS11 driver config (committed)
    fdroidrepo/metadata/            the app's index metadata (committed)
    fdroidrepo/repo/                the generated index + staged APKs (local)
    fdroidrepo/gh-pages/            the deploy clone (local)
    dist/vX.Y.Z/                    the staged release artifacts (local)

## First deployment (one-time)

Prerequisites:

- `fdroid` on PATH (`pip install fdroidserver`; on this machine it
  lives in a conda env — the test suite finds it at
  `/home/ko/miniconda3/envs/*/bin/fdroid`)
- the Android SDK (`apksigner` + `aapt` under `$ANDROID_HOME`/build-tools)
- the YubiKey plugged in, `scdaemon` not holding the reader (the script
  kills it for you)
- a staged, YubiKey-signed release APK in `dist/v<ver>/` (the
  `android/sign.sh` artifact), with its GPG `.asc` sidecar

Run:

    scripts/release.sh repo <version>

What happens, in order:

1. the OpenPGP card PIN is prompted (`FDROID_CARD_PIN` pre-empts the
   prompt; never stored) — it signs the index, not the APKs;
2. the staged APK's versionCode is checked against the release
   commit's gradle gitCount (the stale-APK invariant — see below);
3. every `dist/v*/offlinepass-*-release.apk` + `.asc` is copied into
   `fdroidrepo/repo/` — the repo ACCUMULATES all releases;
4. `fdroid update` runs from `fdroidrepo/` — **two YubiKey touches**
   (#2 = the repo index `index-v1.jar`, #3 = `entry.jar`);
5. the index gate: `com.offlinepass.app` must be in `index-v1.json`
   (an unsigned/invalid APK is skipped with only a warning — a
   silently-emptied repo must not deploy);
6. the trust chain: the index signing cert must equal the APK signer
   cert — else die before any deploy;
7. the repo swaps into the `gh-pages` deploy clone, commits, pushes
   the branch to the remote (first run creates `gh-pages` as an orphan);
8. the repo URL + the index fingerprint print — **compare the
   fingerprint against the one in the README** (they must match; the
   README's is already the right one — same YubiKey as the v0.11.0 APK).

After the first run:

- confirm https://chrislengerich.github.io/offlinepass/fdroid/repo
  serves `index.html` (fdroid update generates it — the browsable
  repo page comes free);
- in an F-Droid client: add the repo (scan `fdroid/repo-qr.png` from
  the README), verify the pinned fingerprint, install;
- note the versionCode jump: the static era ended at code 13; the
  git-derived era starts at the release commit's rev count (~765) —
  upgrades from the static builds go FORWARD cleanly.

## Every release (the standing runbook)

    scripts/release.sh build <version>    # 1 — bump+commit+tag, gradle, stage
    cd android && ./sign.sh && cd ..      # 2 — YubiKey APK signature (touch)
    scripts/release.sh build <version>    # 3 — restage (fresh signed APK)
    scripts/release.sh sign <version>     # 4 — GPG .asc sidecars (touch)
    scripts/release.sh verify <version>   # 5 — gpg + checksums
    scripts/release.sh publish <version>  # 6 — tag/push/GitHub release
    scripts/release.sh repo <version>     # 7 — the F-Droid repo (2 touches + PIN)

Steps 1–6 are documented in `docs/release.md`; step 7 is the section
above. Step 3 is new with the git-derived versioning: the build refuses
a stale `app-release-signed.apk` (its versionName must read exactly
`<version>`), so sign first, then re-run build to restage.

## The invariants (what can die, and why)

| Failure | Meaning | Fix |
|---|---|---|
| `stale APK staged: … versionCode X … gradle says Y` | the staged APK is not the tagged release | re-run `build <ver>` (after `android/sign.sh`) |
| `… missing from the generated index` | fdroid skipped the APK (unsigned/invalid) | read fdroid update's output above the failure |
| `index signing cert != APK signer cert` | the repo would break upgrades from the GitHub releases | never bypass — find why the keys differ |
| `tag v<ver> exists at … but HEAD is …` | the tag is not at the build commit | check out the release commit, or retag |
| `uncommitted changes besides the gradle version constants` | the auto-bump needs a clean tree | commit first, re-run |
| push failures | git auth (SSH = the key; expect the touch) | fix auth, re-run — every step resumes |

The run is resumable throughout: a failed `repo` run re-clones/re-syncs
the gh-pages worktree and re-deploys; a second `repo` run with an
unchanged repo commits nothing.

## Versioning (why versionCode cannot regress)

Gradle derives versionCode = `git rev-list --count HEAD` and
versionName = `git describe --tags --match v*` (leading `v` stripped);
`build` runs `ensure_gradle_version <version>`: the fallback constants
in `android/app/build.gradle.kts` (`var gitCount`/`var gitName` — what
no-git builds use, and what the fdroid invariant reads) are bumped to
name the release, committed, and tagged. So at every `v*` tag, the
constants' gitCount == that commit's rev count == the built APK's
versionCode — which is exactly what step 2 of the repo run asserts.

## Testing the machinery (no release needed)

    scripts/test-release.sh           # versioning + fixtures (~1 min, no java)
    scripts/test-release.sh --repo    # + the fdroid suite (software keystore)
    scripts/test-release.sh --card    # + live YubiKey index signing (PIN + touch)
    scripts/test-release.sh --full    # + a real gradle build (needs ~2.5GB free)

Sandboxes only: throwaway clones against local bare origins — the real
repo is read, never pushed to, and gh-pages deploys land in the sandbox.
