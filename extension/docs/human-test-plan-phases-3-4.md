# Human test plan — phases ③ (git sync) and ④ (QRFT) — run on the Chromebook

Everything runs from the vendored files (the repo-local libraries); the
only network = the GitHub sync itself. The extension = Load unpacked
(`chrome://extensions` → the developer mode → the `extension/` dir).

## 0. The setup (once)

- [ ] The YubiKey plugged into the Chromebook's USB port
- [ ] The token ready: a GitHub fine-grained PAT with the read/write
      Contents on the vault repo (the Settings page has the field)
- [ ] A phone with the vault (the source of the QRFT + the backup file)

## 1. Phase ③ — the git sync

### 1a. The clone
1. Open the extension's settings → the sync: paste the repo's HTTPS URL
   (`https://github.com/<user>/<repo>.git`) + the token
2. Tap **Clone**
- **Expect**: "Cloned (rev N)" — the Setup's sync line shows the
  "in sync with origin/main" state; the entries count nonzero

### 1b. The fetch (the phone pushed meanwhile)
1. On the phone: edit/save an entry → sync (the phone pushes)
2. In the extension: tap **Fetch**
- **Expect**: "Fetched (rev M)" with M > N; the search list shows the
  phone's edit

### 1c. The push (the extension edited)
1. In the extension: edit an entry's note → **Save** (the local commit
   lands first) → **Sync**
- **Expect**: "Pushed (rev N+1)"; the Setup's line = in-sync
- **Verify**: on the phone, sync → the extension's edit appears

### 1d. The divergence (the both-sides edits)
1. The phone edits entry A + pushes; the extension (without fetching)
   edits entry B → **Sync**
- **Expect**: the merge completes ("Merged + pushed") — the A and the B
  edits both survive; the rev > both parents
- **Verify**: the phone syncs → both edits present

### 1e. The wrong token
1. Break the token in the settings → **Sync**
- **Expect**: the actionable auth error, the local state intact, no
  retry storm

## 2. Phase ④ — the QRFT

### 2a. The extension → the phone (the export)
1. In the extension: open an entry → **Export as QRFT** → the QR
   displays
2. On the phone: **Import from QRFT (scan)** → scan
- **Expect**: the phone imports the entry (the dedupe rule: the same
  uuid = the local kept)

### 2b. The phone → the extension (the import)
1. On the phone: an entry → **Export as QRFT** → the QR displays
2. In the extension: **Import from camera** → grant the camera → hold
   the phone steady (~15–30 cm, the QR fills ~60% of the frame)
- **Expect**: the frame counter ticks up → "Imported"; the entry in
  the extension's list

### 2c. The multi-frame (the big payload)
1. The phone: export an entry with a LONG note (~1–2 KB) → the QRFT
   stream = the many frames
2. The extension: the camera import
- **Expect**: the frames decode sequentially; the reassembled payload
  parses; the entry lands

### 2d. The encrypted paste (the paired keys)
1. The phone: export with **Encrypt to paired paste keys** (the
   extension's pairing = the QR scanned on the phone first)
2. The extension: the import → the decrypt with the paired WebCrypto
   key
- **Expect**: the entry opens (the decryption needs no card — the
  paired-key model); an unpaired second extension CANNOT open it

## 3. The regression sweep (after any change)
- [ ] The card decrypt (the phase 2 probe: the vault file → the card →
      the entries)
- [ ] The idle-lock/the at-rest behavior unchanged (the at-rest = the
      WebAuthn-PRF: not yet implemented — the memory-only session dies
      with the tab; the re-open = the card again)
- [ ] The autofill still works for the received pastes
- [ ] The matched auto-fill leaves the scan window OPEN with the entry
      cards (Reveal/Copy/TOTP still work); the passwords zero when the
      window is closed (reopen → Reveal shows "No password" only if the
      window was actually destroyed, not merely refocused)
- [ ] On a page with a site-header search box the username/email lands in
      the login field, NEVER the search input (type="search", a
      name/id/placeholder like "search"/"query"/"filter", or a
      form[role="search"])
- [ ] A username-only entry (no password on the page) still fills the
      username field and reports success

## 4. The failure-recovery drill
- [ ] The tab closed mid-sync → re-open: the local commit intact; the
      sync completes
- [ ] The card unplugged mid-decrypt → the clean error; the retry works
      after the replug

## 5. The FULL mode's views (the feature/full-mode-ui pass)

The precondition: the full mode set up (the guided onboarding done —
the store sealed), the popup in the Full mode tab. EVERY touch below =
the card's LED; the status line narrates each one.

### 5a. The modes' separation
- [ ] The Full mode tab: the device list, the "Scan a paste" button and
      the pairing pair are GONE (only the vault's surface + the shared
      card rows remain); the window's width breathes (the 536px shape)
- [ ] The Paste mode tab: the paste surface back, the vault gone; the
      switch mid-view closes every view and the editor plaintexts die

### 5b. The list
- [ ] The two-line rows: the name — identity, the modified date, the
      ⏱ on the TOTP-bearing entries
- [ ] The search: two words ("git ko") narrow like one; a word in the
      email or the URL matches; the note does NOT (the sealed-half rule)
- [ ] The sort chip: Name only ↔ Modified ↓; the choice survives the
      popup's reopen

### 5c. The detail
- [ ] ✎ opens the detail — the public fields instant, ONE touch
      reveals the password/note/TOTP; the live code ticks with the
      countdown; the ⏱-less entry shows no code
- [ ] The copy buttons land the values on the clipboard; the blank
      field's copy says so
- [ ] Show/Hide; the Regen replaces the field (visible); the Save
      (a touch) commits + pushes, the list re-sorted, the modified
      date refreshed with NO extra touch
- [ ] The TOTP URI paste → the live code appears; the Scan QR → the
      camera → the otpauth:// QR pre-fills the field (nothing saved
      until Save); a non-otpauth QR is rejected with the status
- [ ] The Delete (in the detail): the confirm, the tombstone, the
      entry gone from the list — and STILL gone after a sync round-trip
- [ ] The fill from the detail: NO second touch (the field's value
      fills the tab)
- [ ] Closing the detail clears the password/note/TOTP fields

### 5d. The add entry
- [ ] Add entry: the URL pre-fills from the tab's host; the password
      pre-generated and visible; the regen works
- [ ] The save with the same site + the same username as an existing
      entry = the UPDATE (the status says so); a new identity = new
- [ ] The SL alias button only when the SL item is linked; the created
      alias lands in the EMAIL field; the save carries it

### 5e. The export
- [ ] Export…: the checkboxes off the metadata (no touch to pick); the
      select-all starts OFF; the count line follows
- [ ] The render: ONE touch, the frames loop on the canvas; the
      phone's QRFT import reads the single (object) and the multi
      (array) payload; the re-import of the same = the dedupe (the
      local kept)

### 5f. The import
- [ ] The Proton export / the Google CSV via the file → the parse →
      the summary → the confirm = ONE touch, one commit; the entries
      carry the provenance note; the vault syncs clean after
- [ ] The QRFT from the phone (its own format): the camera reads the
      phone's export QR; the existing entries skip (the status names
      them), the new ride in
- [ ] The wrong format picked (a CSV parsed as Proton) → the honest
      "not a plaintext …" status, NO commit

### 5g. The Add Entry's Save & fill + the Setup tab (the round 2)

- [ ] The ⚡/✨ rows are GONE from the list (the search, the entries, the
      Add/Export/Import row only)
- [ ] The Add entry form: the SINGLE Save (the Save & fill button is
      GONE — the fill happens by picking the entry or the detail's
      Fill); the ✨ Generate the email with SimpleLogin LINK sits under
      the email field (the link style, not a row box), only when the SL
      item is linked; the created alias lands in the email field
- [ ] The alias button's tooltip names the two credentials (the SL key +
      a touch for the alias; the PAT for the push)
- [ ] The sub-nav Vault | Setup rides the full mode only; the list is
      the landing view
- [ ] The list's action row = the Add entry button ONLY; the Export…/
      Import… live in Setup → The vault's data (the same pickers open,
      the back returns to the list)
- [ ] The crypto self-test's button SAYS what it is, and the Setup's
      hint line explains the vectors (no card needed; a failure = the
      extension and the phone disagree on the wire format)
- [ ] Setup: the repo's url line; the PAT's state line (sealed vs the
      legacy token); the Sync now → the fresh list lands (a touch for
      the manifest) and the PAT's line repaints
- [ ] The card's rows (the release toggle + the logs, the docs) PARK in
      the Setup while the full mode is active; the paste mode's switch
      puts them back at the bottom (the same nodes — the checkbox's
      state survives the move); the crypto self-test does NOT park —
      it LIVES in Setup permanently (the paste mode reaches it via the
      Full tab)
- [ ] THE PASTE KEYS park into the Setup too (the Android's Setup →
      Paste devices): the paired list + the Forget show under "The
      paste keys" in the full mode, back at the paste mode's bottom
      after the switch — and the count line SURVIVES the switches
      (the classList fix: the render no longer wipes the row's classes)
- [ ] The sub-nav tabs NEVER show in the paste mode (the id-specificity
      guard — the #fulltabs.hidden rule)
- [ ] The danger zone: Forget the sealed store → the confirm names the
      dead state; after, the gate's "needs its first setup" banner
      shows; the guided setup re-seals and the vault returns intact
      (the repo's data untouched)
- [ ] THE TOOLBAR's SINGLE-INSTANCE: the surface open (any mode) → the
      toolbar click FOCUSES it (a minimized window restores first); a
      closed surface → the create; the second click never spawns a
      second window (the dead-scan bug's fix — the tracked id in the
      session storage, no tabs permission added)

- [ ] The branding: every extension window titles offlinepass (the
      popup's h1, the scan, the pair, the self-test) — no linuxpass
      remnants (the scan.js's wire-compat acceptance of the
      0.10.9-era 'linuxpass-device' type stays, by design)
- [ ] The paste keys block in the PASTE mode groups: the status, the
      rows with the Forget, then the two pairing actions — ALWAYS
      offered (paired or not, the re-pair/add + the restore stay
      reachable; the count no longer hides them)
- [ ] The Setup's paste keys section carries the **Open the paste
      mode** action: clicking lands on the paste surface (the scan,
      the pairing) — the parked rows return to the bottom on the way
- [ ] THE WINDOW'S FIT: the paste mode's popup ~320×600 (the compact
      pairing surface), the full mode's ~560×720 (the vault) — the
      switch resizes the LIVE window (the scan's menu no longer leaves
      the full mode clipped in a 320px window)
- [ ] THE RELOAD DISCIPLINE: every behavior change rides a manifest
      bump — confirm the version on chrome://extensions BEFORE judging
      a behavior (the recreate's second report was a stale copy)
- [ ] THE ROUTE BACK (the regression's fix): full → Setup → paste keys
      → "Open the paste mode" lands on the paste surface COMPLETELY —
      the Setup view closes, the device rows return to the top, the
      pair actions show, NO console error (the park's cross-parent
      insertBefore was killing the switch mid-flight)
- [ ] And back again: paste → Full → the vault list opens, the rows
      park into the Setup — the round trip BOTH ways, repeatedly
- [ ] THE EXIT'S CARD RELEASE: the popup closed with the sheet open →
      the Smart Card Connector app flips OFF (chrome://extensions or
      the container's pcscd claims the card) — the ledger's onRemoved
      release, no dying-page race; the "Release card on exit" OFF
      holds the Connector as configured
- [ ] THE EXIT'S RELEASE, THE VERIFIED ONE: the popup closed with the
      sheet open → the worker console shows the disable attempts
      ("the disable attempt N …") ending in "released ✓" (or the
      EXHAUSTED line — paste it if so); the Connector app flips OFF
      consistently across THREE consecutive close-reopen cycles
- [ ] THE RELEASE'S ROOT CAUSE FIXED: the worker's dynamic import was
      BANNED in the service worker — the release threw EVERY time (the
      log line "import() is disallowed…" named it). After the reload
      (0.1.9): the close → the disable attempts → "released ✓" EVERY
      time (three consecutive cycles); the Connector app consistently
      OFF between uses
- [ ] THE SURFACE NARROWED: codeload.github.com is GONE from the
      manifest (nothing fetched it) — the sync/clone/push still work
      against github.com
- [ ] THE SIMPLELOGIN'S LINK (the Setup tab): not linked → the state
      line + the a/b/c hint (the dashboard link) + the key input; the
      Link with a WRONG key → the named 401 refusal, no item written;
      the Link with a good key → ONE touch, the vault item created
      (the name "SimpleLogin API", the account's email, the SL URL,
      the domains note) and the state line flips to linked; the RELINK
      with a second key updates the SAME item (the uuid reused, no
      duplicate); the Add Entry's ✨ link appears after the link +
      the sync-less reopen
- [ ] THE ENVELOPE'S LIFECYCLE: the Connector app is DISABLED between
      EVERY card request (even with the popup open — check the app's
      state while the popup idles); the PIN asks ONCE per card-power
      session (the detail's reveal, then the save, then the export —
      the SECOND+ ops never re-ask while the key stays plugged); the
      ADMIN PIN is NEVER requested (the APDU whitelist's pin)
- [ ] THE TOGGLE'S REMOVAL: the "Release card on exit" checkbox is
      GONE (the envelope made it moot) — the Logs button remains
- [ ] THE SOFTWARE-PINNED CARD SURFACE (the sim's summary): the APDU
      whitelist behavioral (the sim's log — the admin/keygen/reset/
      sign/lifecycle NEVER sent), the pin's once-per-plug (the second
      decrypt = zero verify APDUs), the burn-guard (the wrong pin = one
      prompt per envelope, the same-instance retry = zero), the
      seal↔card loop (the store's blobs open through the sim), the
      vaultWrite's arbitration split (the decrypt enabled, the push
      disabled) — the LIVE walk confirms what the sims already assert
- [ ] THE BOOT'S PARK RACE FIXED: open the popup WITH the full mode
      remembered — the paste keys NEVER flash/linger at the page's
      top; they're in the Setup's paste-keys section from the first
      paint (the storage-callback vs the deferred-module race, the
      module's self-heal)
- [ ] THE TAB/VIEW AGREEMENT: full → Setup → paste → full — the vault
      list shows WITH the Vault tab highlighted (the setup tab's stale
      highlight gone); every round trip leaves the tab and the screen
      agreeing
- [ ] THE PORT'S CLEAN CLOSE: the card work across MANY
      close/reopen cycles — the console stays CLEAN (no uncaught
      "Attempting to use a disconnected port object" — the lib's
      keep-alive pinger now dies with the transport's intentional
      disconnect, before the app's disable)
