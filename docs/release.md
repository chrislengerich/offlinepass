# Cutting a offlinepass release

The pipeline: **build → stage → sign → verify → publish → F-Droid repo**,
all via `scripts/release.sh`. Artifacts attach to a GitHub release (they
are never committed into git — `dist/` is gitignored) and — the same
signed bytes — to the personal F-Droid repo on GitHub Pages
(`https://chrislengerich.github.io/offlinepass/fdroid/repo`; the README
carries the repo QR + the pinned fingerprint).

Versioning is git-derived: versionName = the nearest `v*` tag
(`git describe` — `0.11.0` at the tag, `0.11.0-N-g<sha>` between tags),
versionCode = the rev-list count. `build` bumps the gradle fallback
constants (the no-git-build values in `android/app/build.gradle.kts`)
to name the release, commits, and tags `v<version>` — tagging is the
only release step; a forgotten versionCode bump is structurally
impossible, and the F-Droid repo step re-verifies it (staged APK's
versionCode == the release commit's gitCount).

## Artifacts

| File | What |
|---|---|
| `offlinepass-vX.Y.Z-debug.apk` | Debuggable build, signed with the debug key — for development installs. |
| `offlinepass-vX.Y.Z-profileable.apk` | Minified release build + `<profileable android:shell="true"/>` — profilers (simpleperf, perfetto) can attach. APK itself is **unsigned** (Android-keystore signing deferred — app-store mechanics); ships with a GPG detached signature. |
| `*.asc` | Detached armored GPG signatures over each APK (`gpg --detach-sign --armor`), made with the security key. Verify: `gpg --verify <file>.asc <file>`. |
| `SHA256SUMS.txt` | sha256 of both APKs; verify downloads with `shasum -a 256 -c`. |

The profileable build installs alongside the debug build (application id
`com.offlinepass.app.profileable`).

## Steps

### 1. Build + stage

The release notes are drafted in [`docs/update-notes.md`](update-notes.md)
(the running log — the unreleased section becomes this release's notes);
fold it into the `RELEASE_NOTES.md` heredoc in `scripts/release.sh` (or
override the staged file after `build`) before publishing.

```bash
scripts/release.sh build 0.11.1
# → dist/v0.11.1/: unsigned profileable APK, debug APK, release notes, checksums
```

### 2. Sign (manual — the release holder does this)

Each APK is detached-signed with the security key (`gpg --detach-sign
--armor` → `.asc` sidecar). The key's secret half lives on the hardware
token, so expect the touch prompt. To pick a non-default key, export
`OFFLINEPASS_GPG_KEY=<keyid/email>`:

```bash
scripts/release.sh sign 0.11.1
# → offlinepass-v0.11.1-debug.apk.asc, offlinepass-v0.11.1-profileable.apk.asc
```

Existing `.asc` files are kept (don't get overwritten), so re-running
`sign` is safe. Note the profileable APK is **not** APK-signed — Android
keystore signing is deferred until app-store mechanics; it's not
installable on a device until then (the debug APK is, and is what gets
installed for development).

### 3. Verify

```bash
scripts/release.sh verify 0.11.1
# apksigner verify on both APKs + sha256 check
```

### 4. Publish

Commit the release work first (the script refuses to run on a dirty tree):

```bash
git add -A && git commit -m "Release v0.11.1"
scripts/release.sh publish 0.11.1
```

`publish` creates the annotated tag (`OFFLINEPASS_SIGN_TAG=1` for a GPG-signed
tag), pushes the branch + tag (SSH — the security key is the SSH identity;
expect the touch prompt), and creates the GitHub release with both APKs +
signatures + checksums + release notes via `gh`. Requires `gh auth login`
with write access to the origin repo.

`publish` is **resumable** — a failed run (e.g. push denied before the key
touch) can simply be re-run: an existing tag is reused as-is for the
release, completed steps are skipped. To move an existing tag to HEAD
instead, `OFFLINEPASS_RETAG=1`; to sign the tag with GPG,
`OFFLINEPASS_SIGN_TAG=1`.

## Bumping the version

Automatic: pass the version to `scripts/release.sh build <version>` — it
bumps the gradle fallback constants (`var gitCount`/`var gitName` in
`android/app/build.gradle.kts`), commits, and tags `v<version>`. The
APK's versionName/versionCode are derived from git at build time; the
fallback constants only cover no-git builds.

## Install from a release

```bash
gh release download v0.11.1 -R chrislengerich/offlinepass -p '*-profileable.apk'
adb install -r offlinepass-v0.11.1-profileable.apk
```

The debug APK installs with `-r` the same way.
