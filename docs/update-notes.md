# Running update notes

The running log of user-facing changes — one entry per landed feature,
newest section first. When a release is cut, the top (unreleased) section
is folded into the release notes (`scripts/release.sh` writes
`RELEASE_NOTES.md` at build stage) and any standing README claims are
updated; the entries then move under that release's version heading here.

## v0.11.0 (unreleased)

### Android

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
  what the NIST P-256 curve does not (the key's public half is public
  by design — GitHub carries it). The key is born with the
  encrypt/decrypt capabilities too, ready for the future recipient
  role. **Existing deployments keep their EC P-256 key signing** until
  an explicit re-enroll; both generations verify through
  `scripts/verify-commit-sig.py`.
- **A PQ card's decrypt works** — a security key whose DEC slot
  carries the ML-KEM composite (RFC 9980; Nitrokey-3-class firmware)
  decrypts the vault through the same PIN + touch flow: the composite
  ciphertext goes to the card verbatim and the card does the PQ math
  internally. Proven against BouncyCastle's reference implementation;
  the hardware is the gate for the rest.
- **The crypto library upgrade** — Bouncy Castle now builds **from
  source at a pinned SHA** (`scripts/build-bc.sh` → the local Maven
  repo): the post-quantum OpenPGP layer (RFC 9980) is not on Maven
  Central yet, so the supply chain is the script + the SHA — every
  byte of the crypto library is inspectable, the diff vs upstream is
  tooling-only. The gpg story is unchanged and proven: gpg 2.4 (no PQ
  support) still opens PQ-bearing vaults via its own key; gpg 2.5+
  understands the PQ recipient natively.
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

### Extension

- **The full mode grows its Android parity** — the in-browser vault's
  surface rebuilt: the site-ranked list (the all-words search, the
  persisted sort chip, the modified dates, the ⏱ marker); the detail
  view (every field editable, the per-field copy, the show/hide, the
  LIVE TOTP code with the countdown, the regen, the save, the delete —
  the secret half with one touch, cleared on close); the add-entry
  form with the ✨ Generate-the-email SimpleLogin link under the email;
  the TOTP enrollment by camera scan (the URI never saves unreviewed);
  the QRFT export picker (single = the item object, multi = the array
  — the phone's import reads both) and the import (Proton/Google CSV +
  the phone's QRFT — one commit per batch); the **Setup tab** (the
  sync with the PAT's state, the paste keys, the card & diagnostics
  with the crypto self-test, the vault's data, the danger zone's
  forget-the-store). The modes are SEPARATED — each surface carries
  only its own furniture.
- **The toolbar surfaces the open window** — the recreate bug's two
  layers fixed: the single-instance scan could never see the open
  surface (no tabs permission → the populated tabs' urls are
  undefined), and the single-slot tracking left stale ids after the
  popup's navigations (the scan window opened untracked while the slot
  pointed at the closed popup). The window ledger + the onRemoved
  pruning = one surface, focused on the re-click; the window resizes
  per mode (the paste's 320×600, the full's 560×720).
- **The extension's pushes actually reach the remote** — the
  persist-era push passed isogit a parameter it does not have
  (`httpUrl` vs `url`): every commit through that path silently stayed
  local while the log said "the push failed" as if routine. Fixed; the
  E2E pins the push (the edit/delete/import round-trips to a fresh
  clone).
- **The exit releases the smart card connector** — the worker's
  release used a dynamic import, which the service worker BANS
  (`import() is disallowed…`): the disable threw every time, so the
  Connector stayed enabled after the exit. The static import + the
  ledger's onRemoved (the deterministic surface's death) + the
  verify-then-retry disable (the Connector's own worker defers the
  disable while it holds the live SCard session) = the Connector flips
  OFF on every close; the container's pcscd reclaims the card.
  **Deeper: the Connector is now DISABLED BY DEFAULT** — enabled only
  around each actual card request (the envelope; the pcscd interleaves
  between any two requests), and the card remembers its PIN
  verification across the envelopes (the PIN asks once per
  card-power session, never per request; the admin PIN is never
  requested). The "Release card on exit" toggle is gone (moot).
- **The paste mode's pairing is always offered** — the paste keys
  block (the status, the Forget, the new-key and the restore actions)
  groups in one place and stays reachable while paired; the Setup's
  paste keys section routes back to the paste surface.
- **The brand unified** — every window titles offlinepass (the
  manifest's name); codeload.github.com leaves the manifest (nothing
  fetched it); the crash fixes ride along (the null-manifest render in
  the touch-prompt window, the stray identifier in the list's count
  line, the garbage TOTP secret's decline).

- **Hybrid PQ pastes** — pairing now also generates an ML-KEM-768 key
  (the vendored `vendor/mlkem.js`, @noble/post-quantum — deterministic
  across Chromebooks, no browser-API roulette). Pastes from a current
  phone wrap their key under the **hybrid of ML-KEM and ECDH**: a QR
  recorded off the screen is confidential under ML-KEM alone, so a
  future P-256 break recovers nothing from it. The touch ceremony is
  unchanged (one touch unwraps both secrets), the pairing QR grows
  ~7 frames once, and **old extensions keep working** — every paste
  still carries the rev-2 blob they read.

### Repository

- **The cross-tool proofs, scripted** — `scripts/test_pq_envelope_interop.py`
  (the gpg-decodes-a-PQ-bearing-vault property),
  `scripts/test_verify_commit_sig.py` (all three signer generations'
  verify branches), and the paste-protocol vectors extended to the
  hybrid format — the Android, the extension, and the python sides
  assert the same fixed numbers.
- The paste protocol spec (`docs/extension-protocol.md`) is rev 3; the
  key-type matrix and the threat posture live in the top-level README.

## v0.10.6

### Android

- **Autofill generate chips** — two generate options in the autofill sheet:
  - **⚡ Generate a strong password** — offered on every password field.
    Tapping it generates a 16-character password and saves it immediately
    — no save card, no second prompt. Saving matches on site + username:
    the same login is updated in place (its note, TOTP, and other fields
    survive); a different username is saved as a second entry.
  - **✨ Generate SimpleLogin alias + password** — offered on
    username/email fields when SimpleLogin is linked. Tapping it creates
    a real alias on the account's default domain plus a generated
    password, and saves it immediately. If SimpleLogin is unreachable,
    only the password fills — never a dead end.
  - **Filling is one tap**: the chip fills the form immediately — the
    auth result carries the filled dataset and the platform applies it
    right away (this requires the auth PendingIntents to be mutable on
    Android 12+; immutable bindings abort the fill — see
    `docs/upstream-vanadium-dataset-auth-report.md`). A toast after each
    generate confirms the save.
  - No screenlock before generation. When a save does need a screenlock,
    the prompt shows what is being saved: site, username, URL, and the
    password length (the password itself stays hidden).
- **Cleaner autofill sheet when locked** — locked entries show site and
  username in plain text (no lock icon, no instruction text), and the
  permanent "Unlock offlinepass" button is gone from that sheet; entries
  unlock by tapping them. The alias chip no longer appears on password
  fields.
- **Generated password default** — 16 characters over letters and
  digits (was 24 with symbols).
- **TOTP enrollment reworked** — the entry field sits inline next to
  Enroll TOTP, with a Scan QR option that reads an otpauth:// QR code
  straight into the field. Enrolled items show the live code with a
  Re-enroll TOTP action behind a replace warning; the counter updates
  only after the save confirms.
- **Save prompt shows the transaction** — the screenlock prompt for an
  item save names the site, username, URL, and the password length (the
  password itself stays hidden).
- **Form parser hardening** — URL-shaped fields (loginUrl, returnUrl) and
  URL-shaped values are never captured as the username; explicitly marked
  email/username fields always win over loose id/hint matches.
- **SimpleLogin linked accounts** — Setup → Linked accounts links the
  SimpleLogin account by pasting an API key from the dashboard
  (numbered a/b/c instructions with a direct link to the API-keys
  page). The key is stored as a regular vault item ("SimpleLogin API",
  url `app.simplelogin.io`) — card-encrypted and synced like anything
  else. **Relink** replaces the key in place (the same item uuid, so an
  old key cannot resurrect through the merge); the linked state shows
  the account email and the alias domains.
- **SimpleLogin aliases on Add-entry** — the email field is always
  present; "✨ SimpleLogin alias" creates a real alias on the linked
  account and writes it into the email field, saved with the entry.
- **SimpleLogin status on the item page** — for an item whose email is
  an alias, "Check SimpleLogin status" reveals its enabled/disabled
  state and arms the enable/disable toggle. Items carry no SimpleLogin
  state and make no requests by default.
- **Google Passwords import/export** — the second foreign format beside
  the Proton export. Setup → Import gains **"From Google CSV"**: pick a
  Google Password Manager export (the Android or Chrome CSV), the entries
  land as normal vault items through the same save path. Setup → Export
  gains **"To Google Passwords (CSV)"**: the vault writes the exact
  four-column CSV Chrome's password import accepts back.
  - The Google CSV carries ONLY name / url / username / password — the
    notes, the TOTP, the extra URLs and the passkeys are dropped in BOTH
    directions (the format has no columns for them). The export flow
    says so up front; delete the plaintext file once imported.
  - Import handles the real-shaped exports: quoted fields (passwords
    with commas/quotes/newlines), the BOM, case-insensitive headers,
    app rows without a URL.

### Extension

- **Fill without a URL match** — "Fill in tab" no longer refuses when
  no entry URL matches the captured tab: the first entry fills anyway
  and the window stays open with a warning banner naming the origin it
  filled into (Reveal/Copy/TOTP keep working). The matched-fill path is
  unchanged.

### Repository

- **Ed25519 + EC card crypto** — commit signing works on Ed25519
  (alg 22, the card PureEdDSAs the raw SHA-256 digest) alongside
  RSA/ECDSA; the vault decrypt covers ECDH card keys; BouncyCastle
  1.79 → 1.87. The OpenPGP v6/AEAD and the post-quantum algorithms
  remain documented blockers.
- **CI** — GitHub Actions runs the Linux, extension, and Android test
  jobs on every push/PR, with the test reports uploaded on failure and
  the baseline-profile verification guarding the release build.
- **Layout & licensing** — the Linux client lives under `linux/`; the
  GPLv3 LICENSE and CONTRIBUTING.md added; the READMEs split per
  component.
