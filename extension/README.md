# offlinepass Chrome extension (paste receive + the full-mode vault)

Chrome MV3 companion: scan the phone's looping paste QR, decrypt with a
paired security key (PIN + touch), auto-fill the entry into the tab —
or, in **full mode**, run the vault in the browser: the sealed store on
the security key, the git sync, the full CRUD, the TOTP, the QRFT both
ways.

**Status: the PASTE mode = alpha** (the daily-driver flow — the pair,
the scan, the fill). **The FULL mode = pre-alpha** (the in-browser
vault: the sealed store, the sync, the multi-entry fill — feature-
complete to the Android's core surface, in active development; not for
daily data yet).

**The PQ layer (protocol rev 3):** every pairing also generates an
ML-KEM-768 keypair (the vendored `vendor/mlkem.js` — @noble/post-quantum
bundled, the provenance + the rebuild recipe in its header). Pastes from
a current phone carry the HYBRID blob (the CEK under the ML-KEM ‖ ECDH
combiner) that this extension prefers — the paste's confidentiality
rests on ML-KEM alone, so a recorded QR survives a P-256 break. The
rev-2 ECDH blob stays on every target, so an OLD extension keeps
opening pastes. `docs/extension-protocol.md` is the wire spec.

## What it does

Click the offlinepass icon in Chrome: with a key paired, the scan window
opens instantly for the tab you clicked from; scan the phone's looping
paste QR with the Chromebook's camera; decryption starts automatically
once the transfer completes (insert key → FIDO2 PIN + touch — no extra
click); an entry whose URLs match the tab (subdomain-aware) **auto-fills**
the password plus the entry's username/email into the login form; the scan
window stays open with the entry cards (Fill / Reveal / Copy / TOTP-copy) so
the fill can be verified, copied, or redone by hand — the decrypted
passwords zero only when the window closes. With no URL match the extension
still attempts the fill (the first entry) with a warning banner. Login-form
detection prefers `autocomplete="username"/"email"` hints and never fills
search boxes (site-header search inputs are skipped). Nothing runs on any
site by default: `activeTab` + no content
scripts — the platform grants access only to the tab you clicked on, and
every decryption requires the key.

## Install (ChromeOS / desktop Chrome)

1. `chrome://extensions` → enable **Developer mode** → **Load unpacked**
   → select this `extension/` directory.
2. Click the offlinepass icon → the pair page opens → follow the two
   touches (set a **FIDO2 PIN** if Chrome asks — the same PIN your
   passkeys use, separate from the OpenPGP/PIV PINs).
3. On the phone: offlinepass → Setup → **"Pair paste device (scan)"** →
   scan the extension's pairing QR → the record lands in the vault and
   syncs to all clients via git.
4. Send a paste: open the entry → **Export as QRFT** → leave
   *"Encrypt to paired paste keys (N)"* checked → scan the looping QR
   with the extension (insert + PIN + touch) → auto-filled.

**Requirements:** a security key with the WebAuthn `prf` extension
(YubiKey 5, fw ≥ 5.3) and Chrome on ChromeOS/desktop. Pairing is per key,
not per Chromebook — the same key works on any machine via the extension,
and the pairing record can be re-shown from the phone (Setup → Paste
devices → "Show QR") to restore a lost browser profile without
re-pairing. The OpenPGP key set on the same key (the vault's decrypt/
sign slots) is independent — see
[`../android/README.md`](../android/README.md#initialize-the-security-key-openpgp-key-set).

## Files

| File | Role |
|---|---|
| `bg.js` | the service worker: the popup wiring, the scan/decrypt pipeline |
| `fill.js` | the content script injected into the active tab: the fill/reveal |
| `lib/wrap.js` | the paste-crypto chain (WebCrypto): the PRF seed KEK, the ECDH paste KEK, AES-GCM layers, TOTP |
| `lib/qrft.js` / `lib/store.js` | the QR reassembly + the pairing store |
| `pair.html/js`, `scan.html/js` | the pair wizard + the scan window |
| `selftest.html/js` | the in-browser self-test over the fixed cross-impl vectors |
| `popupfull.js` | the FULL mode's session: the sealed-store sheet, the views (the detail, the add, the export, the import, the TOTP enroll), the sync |
| `lib/sealstore.js` / `lib/sealsession.js` | the device-local sealed cache (the manifest + the per-item secrets) + the two-push session |
| `lib/listui.js` | the list's pure logic: the all-words search, the ordering, the export payload, the QRFT-import dedupe |
| `onboard.html/js` | the FULL mode's guided setup (the repo → the key → the sync+seal) |

## The FULL mode (pre-alpha)

The mode bar's second tab: the in-browser vault on the SAME card — no
phone paste involved. The modes are SEPARATED: the full mode's surface
carries none of the paste furniture (the device list, the scan, the
pairing), the paste mode's carries none of the vault. Setup is the
guided flow (`onboard.html`): the repo's HTTPS URL + PAT → the key →
the first sync seals the store (the manifest + the per-item secrets,
encrypted to the repo's recipients — no plaintext at rest, the card is
the only key).

The popup's views (each hides the list; the back returns to it). The
sub-nav (**Vault | Setup**) rides the full mode only — the vault list is
the main view; the Setup carries the administrative surface:

**The card's lifecycle**: the Smart Card Connector app is DISABLED BY
DEFAULT — enabled only around each actual card request (the
enable → the ops → the disable envelope; the container's pcscd
interleaves between any two requests) — and the card remembers its PIN
verification across the envelopes (the PIN asks once per card-power
session, never per request; the admin PIN is never requested — the
card layer's APDU surface is pinned to the read/decrypt whitelist by
test).

- **The list** — the site-matched entries first, then all: the
  all-words search over name/username/email/URLs (the note is sealed —
  the search never touches the card), the persisted sort chip
  (Name only ↔ Modified ↓), the modified dates, the ⏱ TOTP marker.
  The row click = fill (the two-push contract); ✎ = the detail.
- **The detail** — the editable fields (name, username, email, URLs,
  password with show/hide, note, TOTP URI), the per-field copy, the
  LIVE TOTP code (the 1s tick + the countdown), the regen, the fill
  (from the already-revealed field — no second touch), the save, the
  delete. The secret half arrives with ONE touch; closing clears it.
- **The add entry** — the URL (pre-filled from the tab's host), the
  email with the **✨ Generate the email with SimpleLogin** link under
  it (when the SL item is linked — the created alias lands in the
  email field; the alias call uses the SL entry's key and a touch —
  the SimpleLogin API, NOT the PAT), the username, the generated
  password (regen, show/hide), the notes. **Save** rides the
  site+identity upsert (a same-site same-identity entry updates);
  the fill happens by picking the entry from the list or the detail's
  Fill button.
- **The export** — the checkbox picker (picking costs no touch; the
  select-all starts OFF), the render = ONE full-vault decrypt for the
  whole selection, the QRFT frames looped on the canvas for the
  phone's QRFT import. Single entry = the item object, several = the
  array (the phone's parser takes both). **Plain QRFT — anyone
  scanning reads the secrets.**
- **The import** — the format named explicitly (Proton export /
  Google Passwords CSV), the channel chosen (the USB file / the
  phone's QRFT scan), the summary confirm, ONE commit (one
  union-merge, one re-encrypt, one push). The QRFT own-format route
  dedupes at the write (the local kept).
- **The TOTP enrollment** — the camera scan of an otpauth:// QR
  (or the paste into the field) pre-fills the URI; it never saves
  alone — the Save commits it after the review.
- **The Setup tab** — the administrative surface:
  - *The sync*: the repo's remote displayed, the PAT's state line
    (sealed = one touch unwraps it at the sync; the legacy token =
    it seals at the next sync), **Sync now** (fetch + merge + push +
    re-seal — the vault's writes push through the PAT), **Re-run the
    guided setup**.
  - *The paste keys*: the paired paste-device list (the status + the
    Forget) — the Android's Setup → Paste devices; the rows PARK here
    from the paste mode's bottom (the same nodes, one wiring; the
    paste mode keeps them at its bottom, WITH the pairing actions
    always offered — the new key and the restore stay reachable while
    paired) and the **Open the paste mode** action routes back to the
    paste surface (the scan, the pairing).
  - *The card & the diagnostics*: the crypto self-test (the fixed
    wire-format vectors — the extension vs the phone's protocol
    contract: the HKDF/ECDH/AES-GCM chain, the QRFT chunking, the PQ
    layer; no card needed) — it LIVES here (no parking; the paste mode
    reaches it via the mode bar's Full tab) — plus the logs, the paste
    mode's bottom rows that PARK here while the full mode is active
    (the same nodes, one wiring).
  - *The vault's data*: the **Export…** (the QRFT picker for the
    phone) and the **Import…** (the Proton/Google CSV or the phone's
    QRFT) — the administrative moves, reached from here; the views
    are the list-adjacent ones (the back returns to the vault list).
  - *The danger zone*: **Forget the sealed store on this device** —
    the confirm names what dies (the sealed cache, the repo config,
    the sealed PAT); the vault stays in the repo and the guided setup
    re-seals on the next run.

Writes share one shape (`vaultWrite`): one decrypt (a touch) → the
mutation → the re-encrypt/commit/push (the sealed PAT) → the re-seal
(no touches — the public-key encrypts) → the list patched in place.
The paste era's bootstrap bridge (the phone's repo-config paste
converting a paste setup to the full mode) is DORMANT — a paste user
migrates through the guided onboarding instead.

## Tests

```bash
# The extension's test SUITE (node ≥ 19, no deps): the vault logic, the
# sealing contracts (the round-trip, the at-rest guarantee, the tamper
# detection, the multi-recipient), the list rules, the sync E2E (the
# smart-HTTP fixture + the fake card), the popup's structural contract.
node --test extension/test/

# The paste-crypto CONTRACT test (node ≥ 19, no deps): wrap.js must
# decrypt the DEVICE-generated vectors — the same numbers the Android
# DeviceWrapTest pins. Run from the repo root:
node extension/test/wrap_contract_test.mjs

# The in-browser crypto self-test: the full mode's Setup → "Run the
# crypto self-test" (or the pair page's link) — the fixed wire-format
# vectors, no card needed.

# Regenerate the cross-implementation vectors (protocol change only):
python3 scripts/gen_device_wrap_vectors.py
```

Both implementations (the extension's WebCrypto and the Android JCE side)
assert the same vector numbers — they cannot drift apart without a red
test.

## Security model

A paste decrypts only with the paired key present + PIN + touch (touch
every paste; the PIN re-asks per operation in practice — CTAP2.1
auth-token expiry). The extension stores public records plus an
AES-wrapped seed only — the seed never exists in plaintext without the
touch — makes **no network requests**, and decrypts in memory. The
security key accumulates no state: non-resident credential, no passkey
slots used, existing GPG/PIV keys and passkeys untouched. Lost key → it
alone decrypts nothing; unpair on the phone and re-pair. Lost
Chromebook/profile → restore from the phone's "Show QR". Full wire
format, key chain, and threat model:
[`../docs/extension-protocol.md`](../docs/extension-protocol.md).

## Troubleshooting

- **Pairing fails with a PRF error** — the key lacks `hmac-secret`
  (YubiKey fw < 5.3): update the firmware, or pair the ChromeOS platform
  authenticator instead (PIN-based UV; pairing becomes per-machine).
- **"No paired key for \<keyId\>"** — that key isn't paired in this
  browser: pair it, or restore its pairing QR from the phone.
- **Transfer stalls mid-chunks** — hold the phone steady; the progress
  line names the missing chunk; if nothing moves for 5s, check the
  sender's speed selector on the phone.
- **Decrypt asks for the PIN every time** — expected: the key's PIN/UV
  token expires between operations; the touch is always required.

## License

GNU General Public License v3.0 — see [../LICENSE](../LICENSE). Contributions: [../CONTRIBUTING.md](../CONTRIBUTING.md).
