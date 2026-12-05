package com.offlinepass.app

import android.app.PendingIntent
import android.content.Intent
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.lifecycleScope
import com.offlinepass.app.ui.Screen
import com.offlinepass.app.ui.SetupChoiceScreen
import com.offlinepass.app.ui.GetStartedScreen
import com.offlinepass.app.ui.UnlockScreen
import com.offlinepass.app.ui.LockGateScreen
import com.offlinepass.app.ui.SearchScreen
import com.offlinepass.app.ui.SetupTabScreen
import com.offlinepass.app.ui.AddEntryScreen
import com.offlinepass.app.ui.EntryDetailScreen
import com.offlinepass.app.ui.ExportPickScreen
import com.offlinepass.app.ui.QrftScreen
import com.offlinepass.app.ui.QrftScanScreen
import com.offlinepass.app.ui.entryPayload
import com.offlinepass.app.vault.Envelope
import com.offlinepass.app.vault.PasswordGen
import com.offlinepass.app.vault.ProtonItem
import com.offlinepass.app.vault.SealedVault
import com.offlinepass.app.vault.VaultMerge
import com.offlinepass.app.simplelogin.SimpleLoginHttp
import com.offlinepass.app.simplelogin.SimpleLoginException
import com.offlinepass.app.vault.VaultSession
import com.offlinepass.app.ui.ExportTargetPickScreen
import com.offlinepass.app.ui.PairScanScreen
import com.offlinepass.app.vault.DeviceRecord
import com.offlinepass.app.vault.DeviceWrap
import com.offlinepass.app.vault.GooglePasswordsCsv
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.io.File
import kotlin.coroutines.resume

/**
 * The router. Owns the interaction loop (OpenKeyChain PendingIntents), the
 * USB SAF launchers, and screen navigation; screens are pure Compose.
 * Spike extras (path/email/exportKey/probeSign/autostart) forward to the
 * spike activities so the earlier spikes keep working.
 */
class MainActivity : androidx.activity.ComponentActivity() {


    private var status by mutableStateOf("")
    private var searchQuery by mutableStateOf("")
    /** Locked-mode click-through: the one unsealed entry shown in the
     *  detail overlay. Null ⇒ the sealed search view renders. */
    private var sealedReveal by mutableStateOf<ProtonItem?>(null)
    /** An edit typed in a sealed detail that had to be flushed through a
     *  GPG unlock (stale seal); applied right after unlockLoop succeeds. */
    private var pendingSealedEdit by mutableStateOf<ProtonItem?>(null)
    /** The click's destination, deferred across a GPG unlock that ran from
     *  a sealed flow (stale/missing seal): the item view still opens. */
    private var afterUnlock: (suspend () -> Unit)? = null
    /** Entry gate: with the screenlock toggle on, opening the app (fresh
     *  start or after the idle timeout) requires the screenlock prompt
     *  BEFORE any content — sealed list included. */
    private var entryGateDone by mutableStateOf(false)
    /** The OpenPGP PIN request (YubiKit card signing): non-null = the
     *  dialog is up; call with the PIN, or null on cancel. */
    private var pinCallback by mutableStateOf<((String?) -> Unit)?>(null)

    // -- idle auto-lock (screenLockRequired governs it) -----------------------

    private var lastInteractionMs = android.os.SystemClock.elapsedRealtime()
    private var autoLockJob: kotlinx.coroutines.Job? = null
    private var pausedAtMs = 0L
    /** Entry-gate auto-prompt waits for this — a BiometricPrompt launched
     *  before the window is focusable is canceled before it shows. */
    private var hasWindowFocus by mutableStateOf(false)
    /** The screen the GetStarted was entered from — the Done/back returns
     *  there (the vault set up); the fresh state falls back to Search. */
    private var screenBeforeGetStarted: Screen? = null

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        hasWindowFocus = hasFocus
    }

    override fun onPause() {
        // The idle gap a backgrounding represents is measured from here
        // (onResume re-checks against the timeout).
        pausedAtMs = android.os.SystemClock.elapsedRealtime()
        super.onPause()
    }

    /** Any touch counts as activity — the idle timer restarts. */
    override fun dispatchTouchEvent(ev: android.view.MotionEvent): Boolean {
        lastInteractionMs = android.os.SystemClock.elapsedRealtime()
        rescheduleAutoLock()
        return super.dispatchTouchEvent(ev)
    }

    /** Runs the idle timer while the session is unlocked. Expiry zeroes the
     *  whole decrypted session (everything back to encrypted-at-rest) and
     *  returns to the sealed list / unlock screen. Deferred while an
     *  OpenKeyChain interaction is mid-flight — zeroing mid-unlock would
     *  let the in-flight result re-lock the vault right after. */
    private fun rescheduleAutoLock() {
        autoLockJob?.cancel()
        autoLockJob = null
        // The idle clock restarts at every SCHEDULE — a long OpenKeyChain
        // interaction (or a clone) between the last touch and a successful
        // unlock/promotion must not insta-lock the fresh session.
        lastInteractionMs = android.os.SystemClock.elapsedRealtime()
        if (!VaultSession.screenLockRequired()) return
        val seconds = VaultSession.autoLockSeconds()
        if (seconds <= 0) return
        if (VaultSession.state !is VaultSession.State.Unlocked) return
        val timeoutMs = seconds * 1000L
        autoLockJob = lifecycleScope.launch {
            while (true) {
                val idleMs = android.os.SystemClock.elapsedRealtime() - lastInteractionMs
                val remaining = timeoutMs - idleMs
                if (remaining > 0) { kotlinx.coroutines.delay(remaining); continue }
                // Idle past the timeout — but not during a crypto interaction.
                if (VaultSession.busy != null) { kotlinx.coroutines.delay(30_000); continue }
                lockNow("Locked after inactivity.")
                return@launch
            }
        }
    }

    /** Single re-lock path: zero the session + clear every sealed-flow
     *  leftover + return to the default screen. Also re-arms the entry
     *  gate: the next foreground entry needs the screenlock prompt again. */
    private fun lockNow(statusMsg: String) {
        android.util.Log.i("UnlockTiming", "lockNow: $statusMsg called-from: " +
            Throwable().stackTrace
                .drop(1).take(4)
                .joinToString(" ← ") { "${it.className.substringAfterLast('.')}.${it.methodName}(${it.lineNumber})" })
        VaultSession.zero()
        sealedReveal = null
        pendingSealedEdit = null
        afterUnlock = null
        entryGateDone = false
        screen = if (File(VaultSession.vaultFilePath()).exists()) Screen.Search
                 else Screen.SetupChoice
        status = statusMsg
        rescheduleAutoLock()
    }

    /** The entry gate prompt (fingerprint/PIN). Satisfying it once per
     *  foreground session opens the sealed list; the timeout re-arms it. */
    private suspend fun entryGate() {
        if (entryGateDone) return
        val ok = promptGate("Unlock offlinepass", "Screen lock required to view passwords")
        if (ok) {
            entryGateDone = true
            lastInteractionMs = android.os.SystemClock.elapsedRealtime()
            rescheduleAutoLock()
        } else {
            status = "Screen lock required to continue."
        }
    }
    private var pendingInteraction: CancellableContinuation<Intent?>? = null

    private val interactionLauncher =
        registerForActivityResult(ActivityResultContracts.StartIntentSenderForResult()) { result ->
            Log.i(TAG, "interaction result: code=${result.resultCode} " +
                "key_ids_selected=${result.data?.getLongArrayExtra("key_ids_selected")?.contentToString()}")
            pendingInteraction?.resume(result.data)
            pendingInteraction = null
        }

    /** Import-from-QRFT needs the camera before the scanner WebView opens. */
    private val cameraPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (granted) screen = Screen.QrftScan
            else status = "Camera permission denied — cannot import from QRFT."
        }

    /** Pair-paste-device scan: same camera permission, different screen. */
    private val pairCameraLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (granted) screen = Screen.PairScan
            else status = "Camera permission denied — cannot pair a paste device."
        }

    /** TOTP QR scan: same camera permission, the scanner's raw mode — the
     *  decoded otpauth:// URI lands in the pending state and the detail
     *  panes pre-fill the enrollment entry with it (the scan never saves
     *  alone). */
    private val totpCameraLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (granted) screen = Screen.TotpScan
            else status = "Camera permission denied — cannot scan a TOTP QR."
        }

    private fun launchInteraction(pi: PendingIntent) {
        interactionLauncher.launch(IntentSenderRequest.Builder(pi.intentSender).build())
    }

    /** Suspends until the PendingIntent completes; returns its result Intent. */
    private suspend fun awaitInteraction(): Intent? =
        suspendCancellableCoroutine { cont ->
            pendingInteraction = cont
            cont.invokeOnCancellation { pendingInteraction = null }
        }

    /** Unlock: one interaction retry is usually enough. */
    /** The optional screen-lock gate: a device biometric/PIN prompt BEFORE
     * the hardware-key interaction (only when enabled in Setup). */
    private suspend fun biometricGate(): Boolean {
        // THE ENTRY GATE'S DONE = THE AUTH'S COVERED: the entry gate's
        // successful biometric opens the same 60s keystore validity
        // window this gate exists to open — prompting again was the
        // second-fingerprint trap (both unlocks looked biometric and
        // the card never got reached).
        if (entryGateDone) return true
        // The screenlock prompts when the vault requires it OR when the
        // at-rest seal is on: the seal's keystore ops need the auth window,
        // and the prompt IS the screenlock's promised interaction.
        if (!VaultSession.screenLockRequired() &&
            !VaultSession.screenlockUnlockEnabled()
        ) return true
        return promptGate(
            "Unlock offlinepass",
            VaultSession.authDescription
                ?: "Device lock required before the security key")
    }

    /** Platform BiometricPrompt (API 28+): no FragmentActivity needed, so
     *  the Activity-Result registry keeps working. A success opens the
     *  keystore validity window for ALL time-based keys the authenticated
     *  authenticator satisfies (the seal key, the signing key, the SSH key
     *  share the 60s window). strongOrCredential: the framework-enforced
     *  authenticator set (BIOMETRIC_STRONG | DEVICE_CREDENTIAL) — matches
     *  the seal key's binding exactly, so any prompt success opens it. */
    private suspend fun promptGate(title: String, subtitle: String, strongOrCredential: Boolean = false): Boolean =
        com.offlinepass.app.crypto.ScreenlockGate.promptGate(this, title, subtitle, strongOrCredential)

    private suspend fun unlockLoop() {
        android.util.Log.i("UnlockTiming", "unlockLoop START")
        // THE AUTO-LOCK TIMER OFF DURING THE GATE: the user's idle time
        // before the prompt consumes the idle budget, and the timer fires
        // DURING the auth — lockNow re-locks the state the unlock is
        // about to restore (the instant re-lock: "doesn't unlock"). The
        // timer re-arms in finishUnlock/lockNow as before.
        autoLockJob?.cancel()
        autoLockJob = null
        if (!biometricGate()) {
            android.util.Log.i("UnlockTiming", "gate FAILED")
            status = "Screen lock failed — unlock aborted."
            rescheduleAutoLock()
            return
        }
        android.util.Log.i("UnlockTiming", "gate OK")
        // THE SEALED FAST PATH: a sealed cache + the toggle on = the
        // SCREENLOCK suffices — no card, no USB permission. The idle-locked
        // re-unlock (the cache intact + fresh) never touches the key; the
        // card is only for the genuinely-needed decrypts (no cache, a
        // sync pulled a newer vault, a key mismatch).
        if (VaultSession.screenlockUnlockEnabled() && SealedVault.hasCache()) {
            android.util.Log.i("UnlockTiming", "sealed fast path: promoting…")
            when (VaultSession.promoteSealedSession()) {
                is VaultSession.Result.Success -> {
                    android.util.Log.i("UnlockTiming", "promote OK")
                    finishUnlock(); return
                }
                else -> { Log.i("UnlockTiming", "promote failed — the card path"); }
            }
        }
        // THE CARD = THE DECRYPT: the USB permission = per-plug — after the
        // app restart it is RESET, and the unlock's card decrypt needs it.
        // The system dialog pops here (the first time after each replug).
        if (!ensureUsbPermission()) {
            status = "No security key attached or permission denied — " +
                "the unlock needs the card (PIN + touch)."
            return
        }
        var guard = 0
        while (guard++ < 2) {
            when (val r = VaultSession.unlock()) {
                VaultSession.Result.Success -> { finishUnlock(); return }
                is VaultSession.Result.Interaction -> { launchInteraction(r.pendingIntent); awaitInteraction() }
                is VaultSession.Result.Error -> {
                    if (!File(VaultSession.vaultFilePath()).exists()) {
                        // No vault on this device: setup screen, not an error.
                        screen = Screen.SetupChoice
                        status = "No vault on this device — create or import one below."
                    } else status = r.message
                    // A declined/failed unlock must not run a stale action
                    // on some later, unrelated unlock.
                    afterUnlock = null
                    pendingSealedEdit = null
                    return
                }
                is VaultSession.Result.NeedsKeyDecrypt, is VaultSession.Result.Revealed ->
                    return // sealed-mode results never reach the GPG unlock loop
            }
        }
        status = "Unlock aborted after interaction retry."
    }

    /** The post-unlock tail (shared by the sealed fast path and the card
     *  decrypt): the pending sealed edit's save, the entry gate's arm, the
     *  auto-lock reschedule, the afterUnlock action. */
    private suspend fun finishUnlock() {
        android.util.Log.i("UnlockTiming", "finishUnlock START")
        android.widget.Toast.makeText(this, "Vault unlocked", android.widget.Toast.LENGTH_SHORT).show()
        if (screen == Screen.SetupChoice) screen = Screen.Search
        // A sealed-detail edit that waited for the key unlock.
        pendingSealedEdit?.let { edited ->
            pendingSealedEdit = null
            edited.modifyTime = nowSeconds()
            val items = unlockedItems().map {
                if (it.itemUuid == edited.itemUuid) edited else it
            }
            when (saveLoop(items)) {
                VaultSession.Result.Success -> {
                    saveToast("Saved (after key unlock)")
                    status = "Saved (rev ${VaultSession.currentRev()})."
                    screen = Screen.Detail(edited.itemUuid)
                }
                else -> status = "Save failed after the key unlock — edit again in the list."
            }
        }
        sealedReveal = null
        entryGateDone = true
        rescheduleAutoLock()
        afterUnlock?.let { action ->
            afterUnlock = null
            action()
        }
    }

    /** THE SIMPLELOGIN LINK/UNLINK: the api key = a vault item (the name
     *  "SimpleLogin API", the URL = the SL host) — the card-encrypted,
     *  synced storage; the item-page alias toggle + the autofill's alias
     *  generation arm on its presence. The replace-semantics: an existing
     *  SL item = updated in place (the re-link). */
    /** THE SIMPLELOGIN LINK: the pasted api key → the GET /api/user_info
     *  VALIDATION (401 = the wrong key, refused by name) → the account's
     *  email → the api key stores as a vault item with the email field =
     *  the linked account (the cache the alias features read). */
    private fun linkSimpleLogin(apiKey: String) {
        status = "Verifying the SimpleLogin key…"
        lifecycleScope.launch {
            try {
                val info = SimpleLoginHttp().userInfo(apiKey)
                // THE DOMAINS: the v5/options at link time — the account's
                // creatable alias domains, carried in the item's note.
                val opts = SimpleLoginHttp().aliasOptions(apiKey, null)
                val domains = opts.suffixes
                    .map { it.suffix.substringAfter('@').removePrefix(".") }
                    .filter { it.isNotBlank() }.distinct()
                val domainsNote = if (domains.isEmpty()) ""
                    else "\nSimpleLogin alias domains: " + domains.joinToString(", ")
                val slItem = ProtonItem(
                    name = "SimpleLogin API",
                    email = info.email,
                    password = apiKey,
                    urls = listOf("https://${VaultSession.SL_HOST}"),
                    note = "Created via offlinepass (SimpleLogin)" + domainsNote)
                // THE UUID REUSE: a relink UPDATES the existing item in
                // place (the same itemUuid) - the merge propagates it as
                // an update; a removal-without-tombstone would let the
                // peer's copy resurrect the old key on the next sync.
                val existing = VaultSession.simpleLoginItem()
                val items = ((VaultSession.state as? VaultSession.State.Unlocked)?.items
                    ?: emptyList()).toMutableList()
                if (existing != null) slItem.itemUuid = existing.itemUuid
                items.removeAll { it.itemUuid == slItem.itemUuid }
                items.add(slItem)
                val r = saveLoop(items)
                status = if (r is VaultSession.Result.Success)
                    "SimpleLogin linked (${info.email}) — the api key stores " +
                        "as a vault item."
                else "SimpleLogin link failed: $r"
            } catch (e: SimpleLoginException) {
                status = "SimpleLogin link failed: ${e.message}"
            }
        }
    }


    /** THE EXTENSION BOOTSTRAP LINK: the repo remote + the fine-grained
     *  PAT as the marker vault item (card-sealed, synced) — a fresh
     *  computer scans it via the paste flow and auto-configures the
     *  full mode from it. The relink = the update in place (the same
     *  marker name). */
    private suspend fun linkBootstrap(remote: String, pat: String) {
        status = "Storing the extension bootstrap config…"
        val marker = VaultSession.BOOTSTRAP_MARKER
        val item = ProtonItem(
            name = marker,
            urls = listOf(remote),
            password = pat,
            note = "Created via offlinepass (the full-mode extension bootstrap)")
        val items = ((VaultSession.state as? VaultSession.State.Unlocked)?.items
            ?: emptyList()).toMutableList()
        val existing = items.indexOfFirst { it.name.startsWith(marker) }
        if (existing >= 0) item.itemUuid = items[existing].itemUuid
        items.removeAll { it.name.startsWith(marker) }
        items.add(item)
        when (saveLoop(items)) {
            VaultSession.Result.Success ->
                status = "The extension bootstrap stored — a fresh computer " +
                    "scans it via the paste flow."
            else -> status = "The bootstrap store failed — try again."
        }
    }

    private suspend fun saveLoop(
        items: List<ProtonItem>,
        editedUuid: String? = null
    ): VaultSession.Result {
        var guard = 0
        while (guard++ < 2) {
            when (val r = VaultSession.save(items, editedUuid)) {
                is VaultSession.Result.Interaction -> { launchInteraction(r.pendingIntent); awaitInteraction() }
                else -> return r
            }
        }
        return VaultSession.Result.Error("Save aborted after interaction retry.")
    }

    /** Add recipients via OpenKeyChain's keyring picker (multi-select). */
    private suspend fun pickRecipientsUntilDone() {
        var guard = 0
        while (guard++ < 2) {
            when (val r = VaultSession.pickRecipient()) {
                VaultSession.Result.Success -> { persistPicked(VaultSession.lastPickedKeyIds); return }
                is VaultSession.Result.Interaction -> {
                    launchInteraction(r.pendingIntent)
                    val data = awaitInteraction()
                    val picked = (data?.getLongArrayExtra("key_ids_selected")
                        ?: data?.getLongArrayExtra("key_ids"))
                        ?.toList()?.takeIf { it.isNotEmpty() }
                    if (picked != null) {
                        persistPicked(picked)
                        return
                    }
                }
                is VaultSession.Result.Error -> { status = "Recipient: ${r.message}"; return }
                is VaultSession.Result.NeedsKeyDecrypt, is VaultSession.Result.Revealed ->
                    return // unreachable from the recipient picker
            }
        }
        status = "Recipient picking aborted."
    }

    private fun persistPicked(picked: List<Long>) {
        VaultSession.setRecipientKeyIds((VaultSession.recipientKeyIds() + picked).distinct())
        status = "Recipients: " + VaultSession.recipientKeyIds()
            .joinToString(" ") { "0x%016X".format(it) }
    }

    // -- USB save/restore ---------------------------------------------------

    private val usbSaveLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            if (uri == null) return@registerForActivityResult
            try {
                val src = File(VaultSession.vaultFilePath())
                contentResolver.openOutputStream(uri)?.use { out ->
                    src.inputStream().use { it.copyTo(out) }
                }
                status = "Vault snapshot saved to the chosen file."
            } catch (e: Exception) {
                status = "USB save failed: ${e.message}"
            }
        }

    /** The repo-backup zip import: the SAF-open → the staged file → the
     *  import (the clone semantics: the .git included, the origin stripped,
     *  the seed → the card unlock → the stubs). */
    private val backupImportLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            lifecycleScope.launch {
                val zip = File(cacheDir, "backup.zip")
                runCatching {
                    contentResolver.openInputStream(uri)?.use { ins ->
                        zip.outputStream().use { ins.copyTo(it) }
                    }
                }.onFailure { status = "Backup read failed: ${it.message}"; return@launch }
                if (!ensureUsbPermission()) {
                    status = "No security key attached or permission denied — " +
                        "the backup's decrypt needs the card."
                    return@launch
                }
                status = when (val r = VaultSession.importBackupZip(zip)) {
                    is VaultSession.Result.Success -> {
                        // THE BACKUP = THE REPO: the origin rides the
                        // imported .git — prefill the GetStarted remote +
                        // seed the recipients; land on the checklist.
                        runCatching {
                            com.offlinepass.app.vault.VaultGitClient()
                                .originUrl(java.io.File(VaultSession.gitRootPath()))?.let { origin ->
                                    VaultSession.saveConnectDraft(origin, "")
                                }
                            VaultSession.seedRecipientsFromRepo()
                        }
                        screen = Screen.GetStarted
                        "Backup imported (rev ${VaultSession.currentRev()}) — " +
                            "the checklist: attach the remote, enroll the key."
                    }
                    else -> { screen = Screen.Search; "Backup: $r" }
                }
            }
        }

    /** The repo-backup zip export: the SAF-create → the repo walk into one
     *  zip (the .git = the signed history + the worktree; no plaintext). */
    private val backupExportLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/zip")) { uri ->
            if (uri == null) return@registerForActivityResult
            lifecycleScope.launch {
                val n = contentResolver.openOutputStream(uri)?.use { out ->
                    VaultSession.exportBackupZip(out)
                } ?: 0
                status = if (n > 0) "Backup exported ($n files)."
                         else "Nothing to back up — no repo yet."
                android.widget.Toast.makeText(this@MainActivity, status,
                    android.widget.Toast.LENGTH_LONG).show()
            }
        }

    private val tempExportLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            if (uri == null) return@registerForActivityResult
            lifecycleScope.launch {
                try {
                    val bytes = VaultSession.exportVaultToTempRecipient()
                    contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                    status = "Exported (%d bytes, %s).".format(bytes.size,
                        if (VaultSession.exportEncrypted)
                            "permanent recipients" +
                                (VaultSession.tempRecipientLabel?.let { " + $it" } ?: "")
                        else "PLAINTEXT")
                } catch (e: Exception) {
                    status = "Export failed: ${e.message}"
                }
            }
        }

    private val protonExportLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
            if (uri == null) return@registerForActivityResult
            lifecycleScope.launch {
                try {
                    val json = VaultSession.exportProtonJson()
                    if (json == null) {
                        status = "Nothing to export — unlock the vault (the plaintext " +
                            "export needs the secrets in memory)."
                    } else {
                        contentResolver.openOutputStream(uri)?.use { it.write(json.toByteArray()) }
                        status = "Exported to Proton JSON (PLAINTEXT — delete the file " +
                            "once imported)."
                        sealedToast(status)
                    }
                } catch (e: Exception) {
                    status = "Export failed: ${e.message}"
                }
            }
        }

    private val googleExportLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("text/csv")) { uri ->
            if (uri == null) return@registerForActivityResult
            lifecycleScope.launch {
                try {
                    val csv = VaultSession.exportGoogleCsv()
                    if (csv == null) {
                        status = "Nothing to export — unlock the vault (the plaintext " +
                            "export needs the secrets in memory)."
                    } else {
                        contentResolver.openOutputStream(uri)?.use { it.write(csv.toByteArray()) }
                        status = "Exported to Google Passwords CSV (PLAINTEXT — the notes, " +
                            "the TOTP and the extra URLs are NOT in the Google format; " +
                            "delete the file once imported)."
                        sealedToast(status)
                    }
                } catch (e: Exception) {
                    status = "Export failed: ${e.message}"
                }
            }
        }

    private val usbRestoreLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            lifecycleScope.launch { restoreLoop(uri) }
        }

    private suspend fun restoreLoop(uri: android.net.Uri) {
        val staged = File(cacheDir, "restored.in")
        try {
            contentResolver.openInputStream(uri)?.use { ins ->
                staged.outputStream().use { ins.copyTo(it) }
            }
            val bytes = staged.readBytes()
            val restored: Envelope
            var cipherFile: File? = staged
            if (bytes.isNotEmpty() && bytes[0] == '{'.code.toByte()) {
                // THE PLAINTEXT BRANCH: an unencrypted Share export (the
                // checkmark off) — the bare envelope JSON or the
                // offlinepass-vault-export wrapper with the envelope under
                // "plain". No card, no decrypt, NO recipient adoption (a
                // plaintext import has no PKESKs to adopt).
                val text = String(bytes, Charsets.UTF_8)
                val jo = runCatching { org.json.JSONObject(text) }.getOrNull()
                restored = if (jo?.optString("type") == "offlinepass-vault-export")
                    Envelope.fromJson(jo.optString("plain"))
                else Envelope.fromJson(text)
                cipherFile = null
            } else {
                // THE CARD = THE DECRYPT: the USB permission first (the FILE
                // grant ≠ the CARD grant — the restore's decrypt = the card
                // = the permission was the blocker the user hit on the
                // saved-USB-vault load; the QRFT's file route = the same
                // shared loop).
                if (!ensureUsbPermission()) {
                    status = "No security key attached or permission denied — " +
                        "the vault decrypt needs the card."
                    return
                }
                // THE DATA ONLY: the vault-file import carries no identity —
                // the recipients stay THIS device's (guaranteed configured:
                // the import lives in Setup). The decrypt uses the PKESKs,
                // which is where the file's recipients end.
                restored = run {
                    var env: VaultSession.DecryptEnvelope.Ok? = null
                    var guard = 0
                    while (guard++ < 2) {
                        when (val r = VaultSession.decryptEnvelope(staged)) {
                            is VaultSession.DecryptEnvelope.Ok -> { env = r; break }
                            is VaultSession.DecryptEnvelope.Interaction -> {
                                launchInteraction(r.pendingIntent); awaitInteraction()
                            }
                            is VaultSession.DecryptEnvelope.Error ->
                                { status = "Restore failed: ${r.message}"; return }
                        }
                    }
                    env?.env ?: run { status = "Restore decrypt failed after retry."; return }
                }
            }
            applyRestoredEnvelope(restored, cipherFile)
        } catch (e: Exception) {
            status = "Restore failed: ${e.javaClass.simpleName}: ${e.message}"
        } finally {
            // Staged copy — hygiene: never left in the cache dir.
            com.offlinepass.app.vault.SecureWipe.file(staged)
        }
    }

    /** The shared import tail: union-merge the restored envelope into the
     *  current state — a MERGE saves a child commit to the phone's OWN
     *  recipient set (no adoption); a LOCAL-ONLY restore adopts the vault
     *  as-is. [cipherFile] = the staged ciphertext for a local-only
     *  restore (the file stays as the vault); null for a plaintext import
     *  (nothing sealed to write — the next save creates the vault file). */
    private suspend fun applyRestoredEnvelope(restored: Envelope, cipherFile: File?) {
        val current = if (File(VaultSession.vaultFilePath()).exists())
            (VaultSession.decryptEnvelope(File(VaultSession.vaultFilePath())) as? VaultSession.DecryptEnvelope.Ok)?.env
        else null
        val merged = if (current == null) restored else VaultMerge.unionMerge(current, restored)
        if (VaultSession.config() == null) {
            // Local-only restore: the imported file becomes the vault.
            VaultSession.configure(null, emptyList())
            if (cipherFile != null) {
                File(VaultSession.vaultFilePath()).parentFile?.mkdirs()
                File(VaultSession.vaultFilePath()).writeBytes(cipherFile.readBytes())
            }
            VaultSession.adopt(restored)
            status = "Restored (local-only, rev ${restored.rev})."
            screen = Screen.Search
        } else {
            status = when (val r = saveLoop(merged.items)) {
                VaultSession.Result.Success -> "Restored + merged (rev ${VaultSession.currentRev()})."
                else -> "Merged locally; save reported: $r"
            }
            screen = Screen.Search
        }
    }

    // -- autofill -------------------------------------------------------------

    private fun isAutofillEnabled(): Boolean = try {
        getSystemService(android.view.autofill.AutofillManager::class.java)
            ?.hasEnabledAutofillServices() ?: false
    } catch (e: Exception) { false }

    private fun requestAutofillService() {
        try {
            startActivity(
                Intent(android.provider.Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE)
                    .setData(android.net.Uri.parse("package:$packageName"))
            )
        } catch (e: Exception) {
            status = "Could not open autofill settings: ${e.message}"
        }
    }

    // -- lifecycle ------------------------------------------------------------

    /** The vault layer can't launch activities: the UI performs the
     *  OpenKeyChain interaction and returns the RESULT intent (which carries
     *  OpenKeyChain's call UUIDs for its crypto-input cache).
     *
     *  Reassigned on EVERY resume: the handler is an app-scoped singleton,
     *  and a launcher auto-unregisters when its activity instance is
     *  destroyed (stacked instances, "don't keep activities", recreation
     *  during OpenKeyChain prompts) — a stale handler made every later
     *  interaction fail with "Attempting to launch an unregistered
     *  ActivityResultLauncher". The Main-thread hop matters too: save()
     *  invokes the handler from Dispatchers.IO. */
    override fun onResume() {
        super.onResume()
        // A backgrounded OKK process may have died between ops — the
        // warm is a no-op when the shared binding is alive.
        VaultSession.warmOpenKeyChain()
        // Backgrounded past the auto-lock timeout? Lock before anything
        // else touches the session.
        if (pausedAtMs > 0) {
            val gapMs = android.os.SystemClock.elapsedRealtime() - pausedAtMs
            pausedAtMs = 0L
            if (VaultSession.state is VaultSession.State.Unlocked &&
                VaultSession.screenLockRequired() &&
                VaultSession.autoLockSeconds() > 0 &&
                gapMs >= VaultSession.autoLockSeconds() * 1000L
            ) {
                lockNow("Locked after inactivity.")
            }
        }
        lastInteractionMs = android.os.SystemClock.elapsedRealtime()
        VaultSession.interactionHandler = { pi ->
            withContext(kotlinx.coroutines.Dispatchers.Main) {
                launchInteraction(pi)
                awaitInteraction()
            }
        }
        // Screenlock commit signer (when enrolled): the Keystore op gated by
        // the device's screen lock. Runs on Main (BiometricPrompt needs the
        // UI thread); save() invokes it from Dispatchers.IO.
        VaultSession.keystoreSignerHook = { bytes ->
            withContext(kotlinx.coroutines.Dispatchers.Main) { screenLockSignFlow(bytes) }
        }
        // SSH syncs open the key's 60s validity window with a screen-lock
        // interaction (biometric or device credential) before the transport.
        VaultSession.syncAuthGate = { biometricGate() }
        // Sealed-cache unseals open the SAME window with their own prompt
        // (the reveal on click-through; the save reuses a still-open one).
        // Framework-enforced authenticator set matching the seal key.
        VaultSession.sealGate = { title, subtitle ->
            promptGate(title, subtitle, strongOrCredential = true)
        }
        // YubiKit card signing: the OpenPGP applet's user PIN, asked once
        // per identity session and never stored.
        VaultSession.openPgpPinPrompt = {
            kotlinx.coroutines.suspendCancellableCoroutine { cont ->
                pinCallback = { value ->
                    pinCallback = null
                    cont.resume(value?.toCharArray())
                }
            }
        }
        // The ADMIN PIN (the one-time AUTH-slot swap gate) — the same
        // prompt mechanics, never cached (the session zeroes the array
        // after the op).
        VaultSession.openPgpAdminPinPrompt = {
            kotlinx.coroutines.suspendCancellableCoroutine { cont ->
                pinCallback = { value ->
                    pinCallback = null
                    cont.resume(value?.toCharArray())
                }
            }
        }
        // First push to an EMPTY remote: confirm before creating the remote
        // main branch.
        VaultSession.firstPushGate = {
            withContext(kotlinx.coroutines.Dispatchers.Main) { firstPushConfirm() }
        }
        // The active SSH identity: screenlock keystore key, or the YubiKey
        // card path (YubiKit, the SIGNATURE slot — no OpenKeyChain).
        VaultSession.sshIdentityProvider = {
            when (VaultSession.sshSyncMode()) {
                VaultSession.SSH_SYNC_YUBIKEY -> VaultSession.buildSshIdentity()
                else -> {
                    val manager = com.offlinepass.app.crypto.SshKeyManager()
                    val info = manager.ensureKeyPair()
                    object : com.jcraft.jsch.Identity {
                        // getAlgName must return the SSH algorithm name —
                        // "RSA" (the JCE name) makes JSch's filter skip the
                        // identity entirely ("cannot be used as public key
                        // type") and the auth fails without ever offering.
                        override fun getAlgName(): String =
                            if (info.algorithm == "Ed25519") "ssh-ed25519" else "ssh-rsa"
                        override fun getName(): String = "offlinepass-android"
                        override fun getPublicKeyBlob(): ByteArray = info.wireBlob
                        // JSch negotiates the RSA signature algorithm (it prefers
                        // rsa-sha2-512 for ssh-rsa keys) — the signature must be
                        // computed with EXACTLY that hash, labeled accordingly.
                        // A failure here (e.g. the key's digest set lacks
                        // SHA-512) returns null so JSch retries with the next
                        // algorithm in its list (rsa-sha2-256) — the key
                        // supports that one.
                        override fun getSignature(data: ByteArray, algorithm: String): ByteArray? =
                            when (algorithm) {
                                "rsa-sha2-512" -> runCatching { signRsa(data, "SHA512withRSA", "rsa-sha2-512") }.getOrNull()
                                "rsa-sha2-256" -> runCatching { signRsa(data, "SHA256withRSA", "rsa-sha2-256") }.getOrNull()
                                else -> null // unknown → JSch tries the next algorithm
                            }
                        override fun getSignature(data: ByteArray): ByteArray =
                            signRsa(data, "SHA256withRSA", "rsa-sha2-256")
                        private fun signRsa(data: ByteArray, jceAlg: String, wireAlg: String): ByteArray {
                            val sig = manager.newSignerFor(jceAlg)
                            sig.update(data)
                            return wireString(wireAlg.toByteArray()) + wireString(sig.sign())
                        }
                        override fun setPassphrase(passphrase: ByteArray?): Boolean = true
                        override fun isEncrypted(): Boolean = false
                        override fun clear() {}
                    }
                }
            }
        }
    }

    /** SSH wire string (4-byte length + bytes). */
    private fun wireString(b: ByteArray): ByteArray {
        val out = ByteArray(4 + b.size)
        out[0] = ((b.size ushr 24) and 0xFF).toByte()
        out[1] = ((b.size ushr 16) and 0xFF).toByte()
        out[2] = ((b.size ushr 8) and 0xFF).toByte()
        out[3] = (b.size and 0xFF).toByte()
        b.copyInto(out, 4)
        return out
    }

    /** Screen-lock signature flow (platform BiometricPrompt, mirroring
     *  biometricGate). For a per-operation auth key the prompt MUST come
     *  before any sign() attempt: calling sign() first starts and aborts
     *  the Keystore operation, and the post-auth retry then fails with
     *  INVALID_OPERATION_HANDLE. The CryptoObject binds the screen-lock
     *  interaction to THIS exact Keystore signature operation. Returns
     *  null on decline or failure (save rolls back). */
    private suspend fun screenLockSignFlow(bytes: ByteArray): ByteArray? =
        suspendCancellableCoroutine { cont ->
            try {
                val signature = com.offlinepass.app.crypto.KeystoreSigner.prepare(bytes)
                // Platform BiometricPrompt (the app already uses it for the
                // gate): CryptoObject binds the screen-lock interaction to
                // THIS exact Keystore signature operation. Prompt FIRST —
                // never attempt sign() before authentication.
                val builder = android.hardware.biometrics.BiometricPrompt.Builder(this)
                    .setTitle("Sign vault change")
                    .setSubtitle(VaultSession.authDescription
                        ?: "Screen-lock signature for this revision")
                // THE TRANSACTION: the item save's summary in the ONE
                // prompt (consumed once — null = no description).
                VaultSession.consumeSignerDescription()?.let { builder.setDescription(it) }
                if (android.os.Build.VERSION.SDK_INT >= 30) {
                    builder.setAllowedAuthenticators(
                        android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
                            or android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL)
                } else {
                    builder.setDeviceCredentialAllowed(true)
                }
                val cancel = android.os.CancellationSignal()
                builder.build().authenticate(
                    android.hardware.biometrics.BiometricPrompt.CryptoObject(signature),
                    cancel,
                    androidx.core.content.ContextCompat.getMainExecutor(this),
                    object : android.hardware.biometrics.BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(
                            result: android.hardware.biometrics.BiometricPrompt.AuthenticationResult
                        ) {
                            cont.resume(
                                runCatching {
                                    com.offlinepass.app.crypto.KeystoreSigner.finish(signature)
                                }.getOrNull())
                        }
                        override fun onAuthenticationError(code: Int, errString: CharSequence) {
                            Log.w(TAG, "screenlock signature declined: $code $errString")
                            cont.resume(null)
                        }
                    })
            } catch (e: Exception) {
                Log.w(TAG, "screenlock signature failed: ${e.message}")
                cont.resume(null)
            }
        }

    /** Where the SSH-key QR screen returns to (Setup post-load, or the
     *  SetupChoice screen pre-load). */
    private var sshKeyBackScreen: Screen = Screen.Setup

    /** The GitHub-auth-key dialog's line (null = hidden). Set by the
     *  enrollment's no-match path (the desktop gpg command is gone —
     *  the copy/paste loop is in-app) and the Setup's show button. */
    private var githubAuthKeyDialog by androidx.compose.runtime.mutableStateOf<String?>(null)
    /** The SSH auth self-test's verdict, shown INLINE below its button. */
    private var selfTestResult by androidx.compose.runtime.mutableStateOf<String?>(null)
    /** The security-key naming dialog's prefill (null = closed). */
    private var securityKeyNaming by androidx.compose.runtime.mutableStateOf<String?>(null)
    /** The plug-in wait: the dialog asks for the key and the poll loop
     *  proceeds the moment it appears. */
    private var waitingForKey by androidx.compose.runtime.mutableStateOf(false)
    private var keyWaitJob: kotlinx.coroutines.Job? = null

    /** The line the copy-to-GitHub dialog carries: the AUTH slot's key
     *  unless the enrolled line already IS the AUTH key (then the SIG's
     *  — the slot NOT yet covered by GitHub is the one worth adding).
     *  Unauthenticated reads only. */
    private suspend fun unenrolledSlotLine(): String? {
        val enrolled = VaultSession.yubikeySshLine()?.let {
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                runCatching {
                    com.offlinepass.app.crypto.PgpSshBridge.fingerprintOf(it)
                }.getOrNull()
            }
        }
        val autLine = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            runCatching {
                com.offlinepass.app.crypto.YubiKitSshAuth.slotSshLine(applicationContext, true)
            }.getOrNull()
        }
        val autFp = autLine?.let {
            runCatching { com.offlinepass.app.crypto.PgpSshBridge.fingerprintOf(it) }.getOrNull()
        }
        if (autLine != null && autFp != null && autFp != enrolled) return autLine
        return kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            runCatching {
                com.offlinepass.app.crypto.YubiKitSshAuth.slotSshLine(applicationContext, false)
            }.getOrNull()
        }
    }

    /** Opens the copy-to-GitHub dialog. The CONFIGURED auth key first:
     *  the enrolled OpenSSH line lives in prefs — instant, no card, no
     *  OpenKeyChain. Only an UN-enrolled state falls back to reading the
     *  card's live slots over USB. */
    private fun showGithubAuthKey() {
        lifecycleScope.launch {
            VaultSession.yubikeySshLine()?.let {
                githubAuthKeyDialog = it
                return@launch
            }
            val line = unenrolledSlotLine()
            if (line == null) {
                status = "No security key connected (or USB permission missing)."
            } else {
                githubAuthKeyDialog = line
            }
        }
    }

    /** Generates/refreshes the screenlock SSH key and shows its public
     *  key QR (scanned by the offlinepass extension). */
    private fun showSshKeyQr(back: Screen) {
        lifecycleScope.launch {
            try {
                val info = withContext(kotlinx.coroutines.Dispatchers.IO) {
                    com.offlinepass.app.crypto.SshKeyManager().ensureKeyPair()
                }
                // The QR enrolls the SCREENLOCK key for SIGNING/AT-REST —
                // it is NOT an auth key (deprecated): the SSH auth mode is
                // untouched.
                @Suppress("DEPRECATION")
                VaultSession.setSshSyncMode(VaultSession.sshSyncMode())
                val payload = org.json.JSONObject()
                    .put("type", "offlinepass-ssh-pubkey")
                    .put("sshKey", info.openSshLine)
                    .put("fp", info.fingerprint)
                    .toString()
                sshKeyBackScreen = back
                screen = Screen.QrftPayload(payload)
            } catch (e: Exception) {
                status = "SSH key enrollment failed: ${e.message}"
            }
        }
    }

    /** The YubiKey SSH enrollment's key selection: OpenKeyChain's OWN
     *  picker (SELECT_SIGN_KEY_ID) — an explicit, keyed choice. The
     *  earlier keyless-sign variant silently used OKK's DEFAULT key
     *  (whatever was granted first), which is how a software key got
     *  enrolled instead of the YubiKey's. */
    private suspend fun pickAuthSubkey() {
        val client = com.offlinepass.app.crypto.OpenPgpClient(applicationContext)
        var reqData: Intent? = null
        var guard = 0
        while (guard++ < 3) {
            when (val r = client.pickSignKey(reqData)) {
                is com.offlinepass.app.crypto.OpenPgpClient.SignKey.Picked -> {
                    android.util.Log.i("YubiKeySsh", "picked key id: 0x%016X".format(r.keyId))
                    fetchAndPopulateSshLine(r.keyId)
                    return
                }
                is com.offlinepass.app.crypto.OpenPgpClient.SignKey.NeedsInteraction -> {
                    reqData = com.offlinepass.app.vault.VaultSession.interactionHandler
                        ?.invoke(r.pendingIntent) ?: return
                }
                is com.offlinepass.app.crypto.OpenPgpClient.SignKey.Error -> {
                    status = "Key selection failed in OpenKeyChain."
                    return
                }
            }
        }
        status = "Key selection aborted after retries."
    }

    /** Fetches the picked subkey's public key material from OpenKeyChain
     *  (looping the key-access interaction like every other API call) and
     *  converts it to the OpenSSH line draft — the sync signs with the key
     *  the picker resolved, so the line must come from the same key id.
     *  The picker can hand back the KEY's primary id even when the signing
     *  secret lives in a subkey — the material resolves which subkey can
     *  actually sign (key flags), and THAT id + line are stored. */
    private suspend fun fetchAndPopulateSshLine(keyId: Long) {
        // The OpenSSH line: derived from the key material OpenKeyChain
        // returns (the same proven fetch that materializes the recipients'
        // keys) — no paste needed.
        val fetchClient = com.offlinepass.app.crypto.OpenPgpClient(applicationContext)
        var fetchReq: Intent? = null
        var fetchGuard = 0
        var line: String? = null
        var signedWith = keyId
        while (fetchGuard++ < 3 && line == null) {
            when (val fr = fetchClient.fetchPublicKeyArmored(keyId, fetchReq)) {
                is com.offlinepass.app.crypto.OpenPgpClient.PublicKey.Success -> {
                    // The SIG slot signs with the SIGN-capable subkey —
                    // the S subkey already enrolled on GitHub. (The AUT
                    // slot needs a 512-byte challenge and fails 0x6581 on
                    // this transport; see YubiKitSshAuth's header note.)
                    val resolved = runCatching {
                        com.offlinepass.app.crypto.PgpSshBridge
                            .signingSubkeyKeyId(fr.armored, keyId)
                    }.getOrElse {
                        Log.w(TAG, "signing-subkey resolution: ${it.message}")
                        keyId
                    } ?: keyId
                    signedWith = resolved
                    if (resolved != keyId) {
                        VaultSession.pickedAuthSubkeyId = resolved
                        VaultSession.loadSubkeyIdState.value = "%016X".format(resolved)
                        status = ("Picker returned 0x%016X — resolves to the " +
                            "subkey 0x%016X.").format(keyId, resolved)
                    }
                    line = runCatching {
                        com.offlinepass.app.crypto.PgpSshBridge.sshLineForKeyMaterial(
                            fr.armored, resolved, "offlinepass-yubikey")
                    }.getOrElse {
                        Log.w(TAG, "key material -> SSH line: ${it.message}")
                        null
                    }
                }
                is com.offlinepass.app.crypto.OpenPgpClient.PublicKey.UserInteraction -> {
                    launchInteraction(fr.pendingIntent)
                    fetchReq = awaitInteraction()
                }
                else -> break
            }
        }
        if (line != null) {
            VaultSession.yubikeySshLineDraft = line
            VaultSession.loadSshLineState.value = line
            VaultSession.loadSubkeyIdState.value = "%016X".format(signedWith)
            // The PICK is the enrollment: persist immediately — the load-
            // screen chip previously evaporated at the load (the identity
            // read empty prefs) and the self-test saw nothing.
            VaultSession.setYubikeySsh(line, "%016X".format(signedWith))
            status = ("Auth subkey 0x%016X — OpenSSH line populated (enrolled).")
                .format(signedWith)
        } else {
            status = ("Auth subkey 0x%016X — the OpenSSH line " +
                "could not be fetched; paste it from the desktop " +
                "(gpg --export-ssh-key).").format(keyId)
        }
    }

    /** The USB permission gate for the card ops: when a YubiKey is
     *  attached but not yet permitted, pop the system dialog and await
     *  the grant. Idempotent — a no-op when already granted. */
    private suspend fun ensureUsbPermission(): Boolean {
        if (com.offlinepass.app.crypto.YubiKitSshAuth.findDevice(applicationContext) == null) {
            return false // nothing attached; the caller's error names it
        }
        if (com.offlinepass.app.crypto.YubiKitSshAuth.deviceReady(applicationContext)) {
            return true
        }
        return com.offlinepass.app.crypto.YubiKitSshAuth.requestPermission(applicationContext)
    }

    /** Enrolls the card's SSH key from github.com/<user>.keys — the
     *  orchestration lives in GithubKeysEnrollment.enroll (unit-tested
     *  with stubs); this wrapper supplies the real dependencies and the
     *  status surface. */
    private fun enrollFromGithubKeys() {
        val remote = VaultSession.loadRemoteState.value
        // The USB permission FIRST: the system dialog pops immediately on
        // click (before the network fetch) when the card is attached but
        // not yet granted.
        lifecycleScope.launch {
            val granted = ensureUsbPermission()
            if (!granted && com.offlinepass.app.crypto.YubiKitSshAuth
                    .findDevice(applicationContext) != null
            ) {
                status = "USB permission denied — tap Enroll again to grant."
                return@launch
            }
            status = com.offlinepass.app.crypto.GithubKeysEnrollment.enroll(
                remote,
                fetchLines = { user ->
                    kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        com.offlinepass.app.crypto.GithubKeysEnrollment.fetchKeyLines(user)
                    }
                },
                cardIdentity = { useAut ->
                    kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        ensureUsbPermission()
                        // The identity = the slot the flow is PROVING (the
                        // discovery tries AUTH then SIGNATURE): the enrolled
                        // line must be the key that signs the handshakes.
                        val id = com.offlinepass.app.crypto.YubiKitSshAuth
                            .signingKeyIdentity(applicationContext, useAut)
                        id.keyId to id.fingerprint
                    }
                },
                cardSign = { useAut, nonce ->
                    kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        ensureUsbPermission()
                        val pin = VaultSession.yubikeyPin()
                            ?: throw java.io.IOException("OpenPGP PIN cancelled")
                        val digestInfo = com.offlinepass.app.crypto.SshRsaPkcs1
                            .digestInfo("SHA-256", nonce)
                        val sig = VaultSession.withTouchPrompt {
                            com.offlinepass.app.crypto.YubiKitSshAuth.sign(
                                applicationContext, pin, digestInfo, useAut = useAut)
                        }
                        VaultSession.yubikeyPinRemember(pin)  // cache-on-success
                        sig
                    }
                },
                enroll = { line, keyId, slot ->
                    val idHex = "%016X".format(keyId)
                    VaultSession.setYubikeySsh(line, idHex)
                    VaultSession.setYubikeySshSlot(slot)
                    VaultSession.loadSshLineState.value = line
                    VaultSession.loadSubkeyIdState.value = idHex
                })
            // THE NO-MATCH LOOP CLOSER: the desktop gpg command is gone —
            // the key itself + the copy/paste steps, in-app (the line =
            // the slot GitHub doesn't cover yet).
            if (status.startsWith("No GitHub key")) {
                val line = unenrolledSlotLine()
                if (line != null) githubAuthKeyDialog = line
            }
        }
    }

    /** Persists the YubiKey SSH enrollment (works pre-load: prefs only). */
    private fun enrollYubikeySsh(sshLine: String, subkeyId: String) {
        // Unsigned 64-bit hex: ids with the high bit set are legal (see
        // VaultSession.parseSubkeyId16 — the base-10/toLongOrNull parse
        // was the root cause of the silent "Auth cancelled").
        val keyId = VaultSession.parseSubkeyId16(subkeyId)
        if (keyId == null) {
            status = "Auth subkey id must be 16 hex digits."
        } else {
            VaultSession.setYubikeySsh(sshLine, subkeyId)
            status = "YubiKey SSH enrolled — Load from GitHub now authenticates " +
                "with the YubiKey touch."
        }
    }

    /** Confirmation dialog for the first push to an empty remote. */
    private suspend fun firstPushConfirm(): Boolean =
        suspendCancellableCoroutine { cont ->
            val dialog = android.app.AlertDialog.Builder(this)
                .setTitle("First push to an empty remote")
                .setMessage("The remote repository is empty. Push your local vault " +
                    "history to it? This creates the remote main branch.")
                .setPositiveButton("Push") { _, _ -> cont.resume(true) }
                .setNegativeButton("Cancel") { _, _ -> cont.resume(false) }
                .setOnCancelListener { cont.resume(false) }
                .show()
            cont.invokeOnCancellation { dialog.dismiss() }
        }

    override fun onDestroy() {
        super.onDestroy()
        if (isFinishing) {
            // Exit: zero the decrypted session (items, envelope, plaintext
            // temp files). A swipe-away kill reclaims memory with the
            // process; this covers every deliberate exit.
            VaultSession.zero()
            sealedReveal = null
            pendingSealedEdit = null
            afterUnlock = null
            entryGateDone = false
            screen = Screen.Search
        }
    }

    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        // The autofill save-offer's tap (a warm start).
        handleAutofillSaveIntent(intent)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        VaultSession.init(applicationContext)
        SealedVault.init(applicationContext)
        // THE OKK WARM-UP: OpenKeyChain's 5-20s cold process start
        // overlaps the unlock screen instead of the first decrypt/sign
        // that needs it (the shared client's binding persists).
        VaultSession.warmOpenKeyChain()
        // THE IN-APP FIELDS = AUTOFILL-EXCLUDED: offlinepass IS an
        // autofill service, and the in-app fields (the search box, the
        // editors) must never fire the framework's fill/save heuristics —
        // neither our own service nor a third-party password manager
        // should pop over the vault's own UI. NO_EXCLUDE_DESCENDANTS
        // covers every field on this window; the OUTBOUND side is
        // untouched (OfflinepassAutofillService still fills other apps,
        // and AutofillAuthActivity reads its structure from the intent
        // extras, not from its own view tree).
        window.decorView.importantForAutofill =
            android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        // The autofill save-offer's tap (a cold start): the extras → the
        // prefilled AddEntry.
        handleAutofillSaveIntent(intent)
        // Spike extras forward (S1/S3 keep working).
        val keys = listOf("path", "email", "exportKey", "probeSign", "autostart")
        val received = keys.mapNotNull { k -> intent.getStringExtra(k)?.let { k to it } }.toMap()
        if (received.isNotEmpty()) {
            val forward = Intent(this, when {
                received.containsKey("autostart") -> com.offlinepass.app.spike.S3GitActivity::class.java
                else -> com.offlinepass.app.spike.S1DecryptActivity::class.java
            }).apply { received.forEach { (k, v) -> putExtra(k, v) } }
            startActivity(forward)
            finish()
            return
        }
        setContent {
            Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                AppRouter()
            }
        }
    }

    @androidx.compose.runtime.Composable
    private fun AppRouter() {
        // The QRFT payload screen has no session dependency (the payload is
        // passed in memory) — route it in EVERY state: the pre-unlock "Create
        // & show public key" flow needs it while the vault is still
        // NoConfig/Locked, and the Unlocked branch's copy is redundant.
        if (screen is Screen.QrftPayload) {
            QrftScreen(
                payload = (screen as Screen.QrftPayload).payload,
                onBack = { screen = sshKeyBackScreen }
            )
            return
        }
        // The TOTP QR scanner: the raw mode — the decoded otpauth:// URI
        // lands in the pending state; the detail panes consume it into the
        // enrollment entry (the scan never saves alone). Routed in every
        // state, like the QRFT scanner.
        if (screen is Screen.TotpScan) {
            QrftScanScreen(
                rawMode = true,
                onPayload = { _, payload ->
                    MainActivity.pendingTotpUri = payload
                    screen = Screen.Search
                },
                onBack = { screen = Screen.Search }
            )
            return
        }
        // The QRFT scanner has no session dependency (the camera + the
        // WebView) — routed in EVERY state: the setup's Load row needs it
        // while the vault is still NoConfig.
        if (screen is Screen.QrftScan) {
            QrftScanScreen(
                onPayload = { name, payload ->
                    Log.i(TAG, "QRFT received: $name")
                    lifecycleScope.launch {
                        // THE DUAL ROUTE: the Proton JSON export (the
                        // plaintext entries) = the merge import; the vault
                        // file (the OpenPGP ciphertext, the base64 in the
                        // QRFT) = the staged file → the SAME restore path
                        // as the USB.
                        if (payload.trimStart().startsWith("{") ||
                            payload.trimStart().startsWith("[")) {
                            // The JSON payload types precede the Proton
                            // route: the temporary-recipient key material
                            // and the vault-export envelope are JSON too.
                            val jo = runCatching { org.json.JSONObject(payload.trimStart()) }.getOrNull()
                            when (jo?.optString("type")) {
                                "offlinepass-pubkey" -> {
                                    val armored = jo?.optString("armored") ?: ""
                                    if (armored.isNotBlank()) {
                                        VaultSession.setTempRecipient(armored)
                                        status = "Temporary recipient set: " +
                                            (VaultSession.tempRecipientLabel ?: "?") +
                                            " (one-off export; not saved to the repo)."
                                    }
                                }
                                "offlinepass-vault-export" -> {
                                    // The one-off handoff envelope: the
                                    // restore path — merge into an existing
                                    // repo (NO adoption) or adopt on a
                                    // local-only restore (the branch inside).
                                    // Plaintext exports ride under "plain"
                                    // (no card needed); encrypted under
                                    // "cipher".
                                    val plain = jo?.optString("plain") ?: ""
                                    if (plain.isNotBlank()) {
                                        applyRestoredEnvelope(Envelope.fromJson(plain), null)
                                    } else {
                                        val decoded = runCatching {
                                            java.util.Base64.getDecoder()
                                                .decode(jo?.optString("cipher") ?: "")
                                        }.getOrNull()
                                        if (decoded == null) {
                                            status = "Vault export payload undecodable."
                                        } else {
                                            val staged = File(cacheDir, "qrft-temp-export.gpg")
                                            staged.writeBytes(decoded)
                                            restoreLoop(android.net.Uri.parse(
                                                "file://" + staged.absolutePath))
                                        }
                                    }
                                }
                                else -> importQrftPayload(payload)
                            }
                        } else {
                            // THE THIRD ROUTE: the repo-backup zip (the
                            // QRFT repo-export = the same zip as the USB)
                            // — the magic-byte sniff after the base64
                            // decode ("PK\x03\x04") = the clone-semantics
                            // import; the vault .gpg = the restore path.
                            val decoded: ByteArray? = try {
                                java.util.Base64.getDecoder().decode(payload.trim())
                            } catch (e: IllegalArgumentException) {
                                null
                            }
                            if (decoded != null && decoded.size >= 2 &&
                                decoded[0] == 'P'.code.toByte() && decoded[1] == 'K'.code.toByte()
                            ) {
                                val staged = File(cacheDir, "qrft-import-repo.zip")
                                staged.writeBytes(decoded)
                                val r = VaultSession.importBackupZip(staged)
                                if (r is VaultSession.Result.Success) {
                                    runCatching {
                                        com.offlinepass.app.vault.VaultGitClient()
                                            .originUrl(java.io.File(VaultSession.gitRootPath()))?.let { origin ->
                                                VaultSession.saveConnectDraft(origin, "")
                                            }
                                        VaultSession.seedRecipientsFromRepo()
                                    }
                                    screen = Screen.GetStarted
                                    status = "Repo imported — the checklist: " +
                                        "attach the remote, enroll the key."
                                } else sealedToast("Repo import: $r")
                            } else {
                                val staged = File(cacheDir, "qrft-import.gpg")
                                if (decoded != null) {
                                    staged.writeBytes(decoded)
                                } else {
                                    staged.writeText(payload)
                                }
                                // (The recipient adoption now lives inside
                                // restoreLoop's local-only branch only.)
                                restoreLoop(android.net.Uri.parse(
                                    "file://" + staged.absolutePath))
                            }
                        }
                    }
                },
                onBack = { screen = Screen.SetupChoice }
            )
            return
        }
        // The YubiKey touch prompt: every state — the card waits for a
        // touch during the auth/commit/enrollment ops; the dialog shows
        // and self-dismisses when the op completes (or fails).
        if (VaultSession.touchPrompt) {
            androidx.compose.material3.AlertDialog(
                onDismissRequest = { /* the ops dismiss via the state */ },
                title = { androidx.compose.material3.Text("🔐 Touch your YubiKey") },
                text = {
                    androidx.compose.material3.Text(
                        "The key is waiting — touch it (the LED blinks).",
                        style = androidx.compose.material3.MaterialTheme.typography.bodyMedium)
                },
                confirmButton = {})
        }
        // THE COPY-TO-GITHUB DIALOG: the ACTIVE slot's SSH line + the
        // in-app loop (copy → paste at github.com/settings/keys →
        // re-run Enroll) — the desktop gpg step is gone. Every state:
        // the first enrollment happens pre-load.
        if (waitingForKey) {
            androidx.compose.material3.AlertDialog(
                onDismissRequest = { keyWaitJob?.cancel(); waitingForKey = false },
                title = { androidx.compose.material3.Text("Plug in the security key") },
                text = {
                    androidx.compose.material3.Text(
                        "Attach the YubiKey to the phone's USB port (a hub " +
                            "counts). The naming dialog opens the moment it appears.")
                },
                confirmButton = {},
                dismissButton = {
                    androidx.compose.material3.TextButton(onClick = {
                        keyWaitJob?.cancel(); waitingForKey = false
                    }) { androidx.compose.material3.Text("Cancel") }
                }
            )
        }
        securityKeyNaming?.let { prefill ->
            var skName by androidx.compose.runtime.remember(prefill) {
                androidx.compose.runtime.mutableStateOf(prefill)
            }
            androidx.compose.material3.AlertDialog(
                onDismissRequest = { securityKeyNaming = null },
                title = { androidx.compose.material3.Text("Name this security key") },
                text = {
                    androidx.compose.material3.OutlinedTextField(
                        value = skName, onValueChange = { skName = it },
                        label = { androidx.compose.material3.Text("Key name") },
                        singleLine = true)
                },
                confirmButton = {
                    androidx.compose.material3.TextButton(onClick = {
                        val v = skName
                        securityKeyNaming = null
                        if (v.isNotBlank()) lifecycleScope.launch {
                            status = VaultSession.applySecurityKeyName(v)
                        }
                    }) { androidx.compose.material3.Text("Set") }
                },
                dismissButton = {
                    androidx.compose.material3.TextButton(onClick = {
                        securityKeyNaming = null
                    }) { androidx.compose.material3.Text("Cancel") }
                }
            )
        }
        githubAuthKeyDialog?.let { keyLine ->
            androidx.compose.material3.AlertDialog(
                onDismissRequest = { githubAuthKeyDialog = null },
                title = { androidx.compose.material3.Text("Add the auth key to GitHub") },
                text = {
                    androidx.compose.foundation.layout.Column {
                        androidx.compose.material3.Text(
                            "1. GitHub must hold this exact line: the repo → " +
                                "Settings → Deploy keys → Add deploy key (allow " +
                                "WRITE access), or github.com/settings/keys → " +
                                "New SSH key (Authentication key).\n" +
                                "2. Copy the line below, or show it as a QRFT " +
                                "and scan it with the extension/another phone.\n" +
                                "3. The sync's handshake signs with this key — " +
                                "each sync asks for the touch.",
                            style = androidx.compose.material3.MaterialTheme.typography.bodySmall)
                        androidx.compose.foundation.text.selection.SelectionContainer {
                            androidx.compose.material3.Text(
                                keyLine,
                                style = androidx.compose.material3.MaterialTheme.typography.bodySmall)
                        }
                        androidx.compose.material3.Button(onClick = {
                            githubAuthKeyDialog = null
                            val fp = runCatching {
                                com.offlinepass.app.crypto.PgpSshBridge.fingerprintOf(keyLine)
                            }.getOrDefault("?")
                            val payload = org.json.JSONObject()
                                .put("type", "offlinepass-ssh-pubkey")
                                .put("sshKey", keyLine)
                                .put("fp", fp)
                                .toString()
                            sshKeyBackScreen = screen
                            screen = Screen.QrftPayload(payload)
                        }) {
                            androidx.compose.material3.Text("Show as QRFT")
                        }
                    }
                },
                confirmButton = {
                    androidx.compose.material3.TextButton(onClick = {
                        val cm = applicationContext.getSystemService(
                            android.content.Context.CLIPBOARD_SERVICE)
                            as? android.content.ClipboardManager
                        cm?.setPrimaryClip(android.content.ClipData.newPlainText(
                            "offlinepass auth key", keyLine))
                        sealedToast("Copied to the clipboard")
                    }) { androidx.compose.material3.Text("Copy") }
                },
                dismissButton = {
                    androidx.compose.material3.TextButton(onClick = {
                        githubAuthKeyDialog = null
                        startActivity(android.content.Intent(
                            android.content.Intent.ACTION_VIEW,
                            android.net.Uri.parse("https://github.com/settings/keys")))
                    }) { androidx.compose.material3.Text("Open GitHub") }
                })
        }
        val pinCallbackNow = pinCallback
        if (pinCallbackNow != null) {
            com.offlinepass.app.ui.PinPromptDialog(pinCallbackNow)
        }
        // THE GATE'S DONE → THE VAULT'S UNLOCK = THE AUTO: the entry
        // gate has authenticated the user; the old chain handed them a
        // SECOND unlock screen (the card's) after the gate — the measured
        // "doesn't navigate" trap. The unlockLoop = launched from here,
        // automatically, once the gate is done.
        // THE DUPLICATE IS GONE: a second identical LaunchedEffect stood
        // right below this one — every gate-done event launched TWO
        // concurrent unlockLoops (the measured double "promoting…" in the
        // logcat: two full sealed-cache unseals racing per unlock).
        androidx.compose.runtime.LaunchedEffect(entryGateDone) {
            if (entryGateDone && VaultSession.state is VaultSession.State.Locked &&
                VaultSession.screenlockUnlockEnabled() &&
                com.offlinepass.app.vault.SealedVault.hasCache()) {
                unlockLoop()
            }
        }
        // RENDER-TRACES: the state's SIMPLE NAME only — the old
        // `state=${VaultSession.state}` toString'd the Unlocked data class
        // and dumped ALL items (a 1345-entry PII string built on the main
        // thread at every recomposition).
        android.util.Log.i("RenderNav", "render: state=${VaultSession.state::class.simpleName} screen=$screen gate=${entryGateDone}")
        when (VaultSession.state) {
            VaultSession.State.NoConfig -> SetupChoiceScreen(
                defaultRemote = "https://github.com/planetaltitude/offlinepass-storage-test.git",
                defaultEmails = "noodlefish@nan.404",
                prefillPat = runCatching {
                    File(getExternalFilesDir(null), "storage-pat.txt").readText().trim()
                }.getOrDefault(""),
                status = status,
                recipientIds = VaultSession.recipientKeyIds(),
                onPickRecipients = { lifecycleScope.launch { pickRecipientsUntilDone() } },
                onAddCardRecipient = {
                    lifecycleScope.launch {
                        if (!ensureUsbPermission()) {
                            status = "No security key attached or permission denied."
                            return@launch
                        }
                        status = when (val r = VaultSession.addCardRecipient()) {
                            VaultSession.Result.Success -> "The security key added as a " +
                                "recipient — the first save encrypts to it."
                            else -> "Add key: $r"
                        }
                    }
                },
                onRemoveRecipient = { id ->
                    VaultSession.setRecipientKeyIds(VaultSession.recipientKeyIds() - id)
                    status = "Recipient removed."
                },
                onLoadBackupZip = {
                    backupImportLauncher.launch(arrayOf("application/zip", "application/octet-stream"))
                },
                onNewVault = {
                    // New vaults are LOCAL-ONLY by design (the remote is
                    // attached later from Setup — "Connect remote").
                    VaultSession.configure(null, emptyList())
                    status = ""
                    lifecycleScope.launch {
                        // THE CARD = THE FIRST RECIPIENT: the card is attached
                        // at setup; its DEC key = the vault's decryption key.
                        // Auto-add it — the first save encrypts to the card
                        // with zero OKK-picker friction. The extra recipients
                        // = the Setup's picker later.
                        if (!ensureUsbPermission()) {
                            status = "No security key attached or permission denied — " +
                                "add a recipient in Setup before saving."
                            return@launch
                        }
                        val decId = runCatching {
                            com.offlinepass.app.crypto.YubiKitCardDecrypt
                                .decKeyId(applicationContext)
                        }
                        if (decId.isSuccess && decId.getOrNull() != null &&
                            decId.getOrNull() != 0L) {
                            VaultSession.setRecipientKeyIds(listOf(decId.getOrNull()!!))
                            status = "The security key's key added as the first recipient."
                        } else if (decId.isFailure) {
                            // The card op's own error carries the cause — the
                            // blank-card case names the README's initialize flow.
                            status = decId.exceptionOrNull()?.message
                                ?.takeIf { it.contains("GPG key set") }
                                ?: ("The security key not readable — add a recipient " +
                                    "in Setup before saving.")
                        } else {
                            status = "The security key not readable — add a recipient " +
                                "in Setup before saving."
                        }
                        // Adopt the empty envelope as the unlocked session
                        // (the state must leave NoConfig or the Setup screen
                        // keeps rendering). The card = the attached → the
                        // commit signing = the card's SIG slot (the OKK's
                        // legacy mode would fail: the card's ENCRYPTION key
                        // cannot sign).
                        VaultSession.adopt(Envelope(rev = 0, deviceId = VaultSession.deviceId()))
                        // THE REPO = GIT-INIT'D AT CREATION (fixing early,
                        // not altering later): the structure = ready the
                        // moment the vault exists — the save = the commit
                        // only, and the empty-file sha binds the fresh
                        // sealed cache consistently.
                        VaultSession.initLocalRepo()
                        if (decId != null) {
                            VaultSession.setCommitSigningMode(VaultSession.SIGNING_YUBIKEY)
                            // THE VAULT = ON DISK AT CREATION: addCardRecipient
                            // writes the card's raw-key record into
                            // keys/encrypt/, re-encrypts the (empty) envelope,
                            // and commits — the vault file exists from the
                            // birth, so the lock + unlock loop closes (the
                            // memory-only vault = lost at the lock; the
                            // unlock then said "No local vault").
                            when (val r = VaultSession.addCardRecipient()) {
                                VaultSession.Result.Success -> {}
                                else -> Log.w(TAG, "the creation-time encrypt: $r")
                            }
                        }
                        // The onboarding checklist = the SAME as the
                        // load-existing flow: the SSH enroll, the remote, the
                        // screenlock enrollment (the at-rest seal).
                        screenBeforeGetStarted = screen
                    screen = Screen.GetStarted
                        status = "Local-only vault created — the onboarding checklist:" +
                            (if (decId != null) " the card's key = the first recipient." else "")
                    }
                },
                onImportProton = { remote, pat, uri ->
                    VaultSession.configure(remote, emptyList())
                    if (pat.isNotBlank()) VaultSession.savePat(pat)
                    status = ""
                    lifecycleScope.launch {
                        val staged = File(cacheDir, "import-proton")
                        try {
                            contentResolver.openInputStream(uri)?.use { ins ->
                                staged.outputStream().use { ins.copyTo(it) }
                            }
                            // Plaintext Proton export? (No decrypt involved.)
                            val env = Envelope.parseImport(staged.readText())
                            if (env == null) {
                                status = "Not a plaintext Proton Pass export — trying encrypted restore…"
                                restoreLoop(uri)
                                return@launch
                            }
                            val open = VaultSession.gitOpenOnly()
                            if (open is VaultSession.Result.Error) {
                                android.widget.Toast.makeText(this@MainActivity,
                                    "Offline — will sync later", android.widget.Toast.LENGTH_LONG).show()
                                status = "Offline: repo not fetched. Use Sync now when back online."
                            }
                            VaultSession.adopt(env)
                            // THE RECIPIENTS ARE ALREADY PICKED: the Import
                            // tab's editor (the card's key / OpenKeyChain)
                            // ran before the file — the OKK re-pick here was
                            // redundant friction.
                            status = "Imported ${env.items.size} entries."
                            status = when (val r = saveLoop(env.items)) {
                                VaultSession.Result.Success -> {
                                    android.widget.Toast.makeText(
                                        this@MainActivity, "Import complete",
                                        android.widget.Toast.LENGTH_SHORT
                                    ).show()
                                    "Import complete (rev ${VaultSession.currentRev()})."
                                }
                                else -> "Imported locally; save: $r"
                            }
                            screen = Screen.GetStarted
                        } finally {
                            // Plaintext Proton export staging — wiped.
                            com.offlinepass.app.vault.SecureWipe.file(staged)
                        }
                    }
                },
                onImportGoogle = { remote, pat, uri ->
                    VaultSession.configure(remote, emptyList())
                    if (pat.isNotBlank()) VaultSession.savePat(pat)
                    status = ""
                    lifecycleScope.launch {
                        val staged = File(cacheDir, "import-google")
                        try {
                            contentResolver.openInputStream(uri)?.use { ins ->
                                staged.outputStream().use { ins.copyTo(it) }
                            }
                            // THE GOOGLE CSV: parsed straight to items — no
                            // JSON sniff, no encrypted-restore branch (a CSV
                            // is never PGP armor). The lossy rule: the
                            // Google format has no note/TOTP/multi-URL.
                            val items = GooglePasswordsCsv.parse(staged.readText())
                            if (items.isEmpty()) {
                                status = "No entries found — is that a Google " +
                                    "Passwords CSV export?"
                                return@launch
                            }
                            val open = VaultSession.gitOpenOnly()
                            if (open is VaultSession.Result.Error) {
                                android.widget.Toast.makeText(this@MainActivity,
                                    "Offline — will sync later", android.widget.Toast.LENGTH_LONG).show()
                                status = "Offline: repo not fetched. Use Sync now when back online."
                            }
                            val env = Envelope(items = items.toMutableList())
                            VaultSession.adopt(env)
                            status = "Imported ${env.items.size} entries."
                            status = when (val r = saveLoop(env.items)) {
                                VaultSession.Result.Success -> {
                                    android.widget.Toast.makeText(
                                        this@MainActivity, "Import complete",
                                        android.widget.Toast.LENGTH_SHORT
                                    ).show()
                                    "Import complete (rev ${VaultSession.currentRev()})."
                                }
                                else -> "Imported locally; save: $r"
                            }
                            screen = Screen.GetStarted
                        } finally {
                            // The Google CSV staging — wiped.
                            com.offlinepass.app.vault.SecureWipe.file(staged)
                        }
                    }
                },
                onLoadGitHub = { remote, emails, pat ->
                    VaultSession.configure(remote, emails)
                    if (pat.isNotBlank()) VaultSession.savePat(pat)
                    // The remote = configured — seed the connect draft so
                    // the GetStarted's enrollment derives the username and
                    // the owner/repo field is never asked for again.
                    VaultSession.seedConnectDraftFromRemote()
                    status = ""
                    lifecycleScope.launch {
                        // Persist the load screen's chosen sync-auth BEFORE
                        // the transport: the chip choice lived only in the
                        // drafts — the YubiKey identity reads the ENROLLED
                        // prefs (subkey id + line), which this flow never
                        // wrote (a picked subkey evaporated at the load:
                        // "Auth cancelled", no OpenKeyChain prompt, and the
                        // self-test saw nothing).
                        when (VaultSession.loadAuthState.value) {
                            VaultSession.SSH_SYNC_YUBIKEY -> {
                                val line = VaultSession.loadSshLineState.value
                                val sub = VaultSession.loadSubkeyIdState.value
                                if (line.contains(" ") && sub.length == 16) {
                                    VaultSession.setYubikeySsh(line, sub)
                                } else {
                                    status = "YubiKey SSH enrollment incomplete — " +
                                        "choose the key in OpenKeyChain first."
                                    return@launch
                                }
                            }
                        }
                        // The YubiKit backend needs the USB permission for
                        // the YubiKey — request it when the card is attached
                        // but not yet granted.
                        if (VaultSession.sshSyncMode() == VaultSession.SSH_SYNC_YUBIKEY &&
                            com.offlinepass.app.crypto.YubiKitSshAuth.findDevice(applicationContext) != null
                        ) {
                            com.offlinepass.app.crypto.YubiKitSshAuth.requestPermission(applicationContext)
                        }
                        // Bootstrap pulls authenticate with the security
                        // key only (the card signs the SSH handshake — the
                        // PIN + the touch ARE the gate; no screenlock key at
                        // bootstrap).
                        val open = VaultSession.gitOpenOnly()  // explicit network step
                        if (open is VaultSession.Result.Error) {
                            // A failed load must NOT adopt a phantom empty
                            // vault or leave an unlinked repo behind: undo
                            // the REMOTE config attempt and stay on Setup to
                            // retry. The YubiKey enrollment, the SSH sync
                            // mode, and the other durable settings SURVIVE —
                            // forgetConfig() here used to wipe those too,
                            // silently destroying the enrollment.
                            VaultSession.forgetRemoteConfig()
                            File(VaultSession.gitRootPath()).deleteRecursively()
                            status = "Load failed: ${open.message} — fix the remote/PAT and retry."
                            android.widget.Toast.makeText(this@MainActivity,
                                "Load failed — nothing was changed", android.widget.Toast.LENGTH_LONG).show()
                            return@launch
                        }
                        // The loaded repo carries its recipients
                        // (keys/<keyid>.public.asc) — seed the save targets.
                        VaultSession.loadPhase("Repository fetched — decrypting…")
                        VaultSession.seedRecipientsFromRepo()
                        // The local signing role: the screenlock stays the
                        // signer when enrolled; otherwise the security key.
                        VaultSession.resolveCommitSigningModeAfterLoad()
                        unlockLoop()
                        // The post-load checklist: the steps 1-2 render as
                        // done; step 3 = the (skippable) screenlock enrollment.
                        if (screen == Screen.Search) screen = Screen.GetStarted
                        // The toast must not lie: unlockLoop reports its own
                        // failure via status (and a failed load leaves the
                        // session Locked).
                        if (VaultSession.state is VaultSession.State.Unlocked) {
                            android.widget.Toast.makeText(this@MainActivity, "Vault loaded",
                                android.widget.Toast.LENGTH_SHORT).show()
                            // The load's recipient adoption, surfaced:
                            // "Recipients adopted: N (from the vault)".
                            VaultSession.seedStatus?.let { status = it }
                        }
                    }
                },
                onLoadQrft = { cameraPermissionLauncher.launch(android.Manifest.permission.CAMERA) },
                onEnrollFromGithubKeys = { enrollFromGithubKeys() },
                onSshSelfTest = {
                    lifecycleScope.launch {
                        val v = VaultSession.sshAuthSelfTest { status = it }
                        status = (if (v.ok) "✅ SSH self-test OK — " else "❌ SSH self-test FAILED — ") + v.detail
                    }
                },
                onShowGithubAuthKey = { showGithubAuthKey() },
                onEnrollYubikeySsh = { line, subkeyId -> enrollYubikeySsh(line, subkeyId) }
            )
            VaultSession.State.Locked -> when {
                // Entry gate first: screenlock toggle on → the prompt is
                // required before ANY content (fresh start or post-timeout).
                VaultSession.screenLockRequired() && !entryGateDone &&
                        VaultSession.screenlockUnlockEnabled() &&
                        com.offlinepass.app.vault.SealedVault.hasCache() -> {
                    androidx.compose.runtime.LaunchedEffect(Unit) {
                        // Launching a BiometricPrompt before the window is
                        // focusable gets it canceled before it ever shows
                        // (error 5). Wait for real window focus first.
                        while (!hasWindowFocus) kotlinx.coroutines.delay(100)
                        kotlinx.coroutines.delay(200)
                        entryGate()
                    }
                    LockGateScreen(
                        status = status,
                        busy = VaultSession.busy,
                        // The gate's honest label: the sealed manifest when
                        // present (the screenlock unlocks); otherwise the
                        // security-key fallback (the cache empty/stale).
                        sealedAvailable = VaultSession.screenlockUnlockEnabled() &&
                            com.offlinepass.app.vault.SealedVault.hasCache(),
                        onUnlock = { lifecycleScope.launch { entryGate() } }
                    )
                }
                // Sealed-mode click-through: the one revealed entry's detail.
                // Editing/saving rides the promotion + existing signing gates.
                sealedReveal != null -> EntryDetailScreen(
                    item = sealedReveal!!,
                    status = status,
                    busy = VaultSession.busy,
                    pairedDevices = VaultSession.sealedPairedDevices(),
                    onBack = { sealedReveal = null; status = "" },
                    onExportQr = { encrypt ->
                        lifecycleScope.launch {
                            val item = sealedReveal ?: return@launch
                            // THE EXPORT = THE WRITE CLASS: the full promote
                            // (the batch unseal) — the fast one installs stubs
                            // and the export's session contract needs the
                            // envelope.
                            when (val r = VaultSession.promoteSealedSessionFull()) {
                                VaultSession.Result.Success -> {
                                    sealedReveal = null
                                    exportQr(item, encrypt)
                                }
                                is VaultSession.Result.NeedsKeyDecrypt -> {
                                    afterUnlock = { exportQr(item, encrypt) }
                                    unlockLoop()
                                }
                                is VaultSession.Result.Error -> sealedToast(r.message)
                                else -> {}
                            }
                        }
                    },
                    onSaveChanges = { edited ->
                        lifecycleScope.launch {
                            when (val r = VaultSession.saveSealed(edited)) {
                                VaultSession.Result.Success -> {
                                    // STAY ON THE DETAIL: the save keeps the
                                    // revealed copy (the dirty flag clears) —
                                    // the same behavior the full-session
                                    // detail save has. Back dismisses.
                                    sealedReveal = edited
                                    saveToast("Saved")
                                    status = "Saved (rev ${VaultSession.currentRev()})."
                                }
                                is VaultSession.Result.NeedsKeyDecrypt -> {
                                    pendingSealedEdit = edited
                                    unlockLoop()
                                }
                                is VaultSession.Result.Error -> sealedToast(r.message)
                                else -> {}
                            }
                        }
                    },
                    onScanTotp = { totpCameraLauncher.launch(android.Manifest.permission.CAMERA) },
                    pendingTotpUri = MainActivity.pendingTotpUri,
                    onTotpUriConsumed = { MainActivity.pendingTotpUri = "" },
                    onEnrollTotp = { secret, onDone ->
                        lifecycleScope.launch {
                            val base = sealedReveal ?: return@launch
                            when (val r = VaultSession.saveSealed(
                                base.copy(totpUri = secret, modifyTime = nowSeconds()))) {
                                VaultSession.Result.Success -> {
                                    sealedReveal = base
                                    saveToast("TOTP enrolled")
                                    status = "TOTP enrolled (rev ${VaultSession.currentRev()})."
                                    onDone(true)
                                }
                                is VaultSession.Result.NeedsKeyDecrypt -> {
                                    pendingSealedEdit =
                                        base.copy(totpUri = secret, modifyTime = nowSeconds())
                                    unlockLoop()
                                    onDone(false)
                                }
                                is VaultSession.Result.Error -> {
                                    sealedToast(r.message)
                                    onDone(false)
                                }
                                else -> onDone(false)
                            }
                        }
                    },
                    onDelete = {
                        lifecycleScope.launch {
                            val item = sealedReveal ?: return@launch
                            // THE DELETE = THE WRITE CLASS: the full promote
                            // (the batch unseal — the delete's save needs the
                            // envelope as the diff base).
                            when (val r = VaultSession.promoteSealedSessionFull()) {
                                VaultSession.Result.Success -> {
                                    sealedReveal = null
                                    when (val r = VaultSession.delete(item)) {
                                        VaultSession.Result.Success -> {
                                            screen = Screen.Search
                                            saveToast("Deleted")
                                            status = "Deleted."
                                        }
                                        is VaultSession.Result.Error -> sealedToast(r.message)
                                        else -> {}
                                    }
                                }
                                is VaultSession.Result.NeedsKeyDecrypt -> {
                                    afterUnlock = {
                                        when (val dr = VaultSession.delete(item)) {
                                            VaultSession.Result.Success -> {
                                                screen = Screen.Search
                                                saveToast("Deleted")
                                                status = "Deleted."
                                            }
                                            is VaultSession.Result.Error -> sealedToast(dr.message)
                                            else -> {}
                                        }
                                    }
                                    unlockLoop()
                                }
                                is VaultSession.Result.Error -> sealedToast(r.message)
                                else -> {}
                            }
                        }
                    }
                )
                // Sealed-mode default view: the SAME search/list, backed by
                // the manifest (names/usernames/URLs). Clicks gate + unseal.
                // No extra buttons: search + item reveal is the whole flow;
                // Add/Setup promote on tap, stale seals fall back to the key.
                VaultSession.screenlockUnlockEnabled() &&
                        VaultSession.sealedManifestItems().isNotEmpty() -> SearchScreen(
                    items = VaultSession.sealedManifestItems(),
                    busy = VaultSession.busy,
                    query = searchQuery,
                    onQueryChange = { searchQuery = it },
                    onOpen = { stub ->
                        lifecycleScope.launch {
                            when (val r = VaultSession.revealSealed(
                                stub.itemUuid, stub.displayName)) {
                                is VaultSession.Result.Revealed -> {
                                    sealedReveal = r.item
                                    status = ""
                                }
                                is VaultSession.Result.NeedsKeyDecrypt -> {
                                    val uuid = stub.itemUuid
                                    afterUnlock = { screen = Screen.Detail(uuid) }
                                    unlockLoop()
                                }
                                is VaultSession.Result.Error -> sealedToast(r.message)
                                else -> {}
                            }
                        }
                    },
                    onAdd = { lifecycleScope.launch { promoteOrUnlock(Screen.AddEntry) } },
                    onSetup = { lifecycleScope.launch { promoteOrUnlock(Screen.Setup) } }
                )
                // Legacy locked screen (toggle off, or no seal yet).
                else -> UnlockScreen(
                    status = status,
                    busy = VaultSession.busy,
                    onUnlock = { lifecycleScope.launch { unlockLoop() } }
                )
            }
            is VaultSession.State.Unlocked -> when (val s = screen) {
                // QrftPayload/QrftScan are handled at the top of AppRouter
                // (every state) and never reach this branch; the explicit
                // branch keeps the when exhaustive.
                is Screen.QrftPayload -> {}
                is Screen.TotpScan -> {}
                is Screen.QrftScan -> {}
                Screen.SetupChoice, Screen.Search -> SearchScreen(
                    items = unlockedItems(),
                    busy = VaultSession.busy,
                    query = searchQuery,
                    onQueryChange = { searchQuery = it },
                    // The stub model: the click = the SAME screenlock gate +
                    // per-item unseal the sealed mode uses. A stale seal
                    // falls back to the key unlock, then the auto-reveal.
                    onOpen = { item ->
                        if (VaultSession.screenlockUnlockEnabled() &&
                            com.offlinepass.app.vault.SealedVault.hasCache()
                        ) {
                            lifecycleScope.launch {
                                when (val r = VaultSession.revealSealed(
                                    item.itemUuid, item.displayName)) {
                                    is VaultSession.Result.Revealed -> {
                                        sealedReveal = r.item
                                        // NAVIGATE: the reveal succeeded —
                                        // without this the screen stays on
                                        // the list and the item "doesn't open"
                                        // (the prompt was shown, the unseal
                                        // ran, nothing appeared).
                                        screen = Screen.Detail(item.itemUuid)
                                        status = ""
                                    }
                                    is VaultSession.Result.NeedsKeyDecrypt -> {
                                        val uuid = item.itemUuid
                                        afterUnlock = {
                                            lifecycleScope.launch {
                                                when (val rr = VaultSession.revealSealed(
                                                    uuid, item.displayName)) {
                                                    is VaultSession.Result.Revealed -> {
                                                        sealedReveal = rr.item
                                                        screen = Screen.Detail(uuid)
                                                    }
                                                    else -> screen = Screen.Search
                                                }
                                            }
                                        }
                                        unlockLoop()
                                    }
                                    is VaultSession.Result.Error -> sealedToast(r.message)
                                    else -> {}
                                }
                            }
                        } else screen = Screen.Detail(item.itemUuid)
                    },
                    onAdd = { screen = Screen.AddEntry },
                    onSetup = { screen = Screen.Setup }
                )
                is Screen.Detail -> {
                    // THE STUB MODEL: the revealed item wins over the stub
                    // lookup (the reveal flow sets sealedReveal; the stub
                    // only ever unseals here — a stub is never rendered).
                    if (sealedReveal != null && sealedReveal!!.itemUuid == s.itemUuid) {
                        EntryDetailScreen(
                            item = sealedReveal!!,
                            status = status,
                            busy = VaultSession.busy,
                            onBack = { sealedReveal = null; screen = Screen.Search },
                            onExportQr = { encrypt -> exportQr(sealedReveal!!, encrypt) },
                            pairedDevices = VaultSession.pairedDevices(),
                            onSaveChanges = { edited ->
                                lifecycleScope.launch {
                                    edited.modifyTime = nowSeconds()
                                    val items = unlockedItems().map {
                                        if (it.itemUuid == edited.itemUuid) edited else it
                                    }
                                    status = when (val r = saveLoop(items, edited.itemUuid)) {
                                        VaultSession.Result.Success -> {
                                            // THE REVEALED COPY FOLLOWS THE
                                            // SAVE: the Detail's dirty check
                                            // compares against it — without
                                            // this "Unsaved changes" lingers.
                                            sealedReveal = edited
                                            "Saved (rev ${VaultSession.currentRev()})."
                                        }
                                        else -> "Save: $r"
                                    }
                                }
                            },
                            onScanTotp = { totpCameraLauncher.launch(android.Manifest.permission.CAMERA) },
                            pendingTotpUri = MainActivity.pendingTotpUri,
                            onTotpUriConsumed = { MainActivity.pendingTotpUri = "" },
                            onEnrollTotp = { uri, onDone ->
                                lifecycleScope.launch {
                                    val mutated = sealedReveal!!
                                    mutated.totpUri = uri
                                    mutated.modifyTime = nowSeconds()
                                    val items = unlockedItems().map {
                                        if (it.itemUuid == mutated.itemUuid) mutated else it
                                    }
                                    status = when (val r = saveLoop(items, mutated.itemUuid)) {
                                        VaultSession.Result.Success -> {
                                            sealedReveal = mutated
                                            onDone(true)
                                            "TOTP enrolled."
                                        }
                                        else -> {
                                            onDone(false)
                                            "Save: $r"
                                        }
                                    }
                                }
                            },
                            onDelete = {
                                lifecycleScope.launch {
                                    status = when (val r = VaultSession.delete(sealedReveal!!)) {
                                        VaultSession.Result.Success -> { screen = Screen.Search; "Deleted (tombstoned)." }
                                        else -> "Delete: $r"
                                    }
                                }
                            }
                        )
                    } else {
                    val item = currentDetailItem(s.itemUuid)
                    if (item == null) {
                        screen = Screen.Search
                    } else if (VaultSession.screenlockUnlockEnabled() && !item.hasSecrets()) {
                        // THE STUB MODEL: the back-nav/deep-link detail = a
                        // stub — the unseal via the reveal gate BEFORE any
                        // render/export (a stub export = empty secrets).
                        var revealedItem by androidx.compose.runtime.remember(s.itemUuid) {
                            androidx.compose.runtime.mutableStateOf<ProtonItem?>(null)
                        }
                        androidx.compose.runtime.LaunchedEffect(s.itemUuid) {
                            when (val r = VaultSession.revealSealed(s.itemUuid, item.displayName)) {
                                is VaultSession.Result.Revealed -> revealedItem = r.item
                                is VaultSession.Result.NeedsKeyDecrypt -> {
                                    afterUnlock = { screen = Screen.Search }
                                    unlockLoop()
                                }
                                is VaultSession.Result.Error -> {
                                    sealedToast(r.message)
                                    screen = Screen.Search
                                }
                                else -> {}
                            }
                        }
                        if (revealedItem == null) {
                            androidx.compose.material3.Text(
                                "Unlocking the item (the screen lock)…",
                                style = androidx.compose.material3.MaterialTheme.typography.bodyMedium)
                        } else EntryDetailScreen(
                            item = revealedItem!!,
                            status = status,
                            busy = VaultSession.busy,
                            onBack = { screen = Screen.Search },
                            onExportQr = { encrypt -> exportQr(revealedItem!!, encrypt) },
                            pairedDevices = VaultSession.pairedDevices(),
                            onSaveChanges = { edited ->
                                lifecycleScope.launch {
                                    edited.modifyTime = nowSeconds()
                                    val items = unlockedItems().map {
                                        if (it.itemUuid == edited.itemUuid) edited else it
                                    }
                                    status = when (val r = saveLoop(items, edited.itemUuid)) {
                                        VaultSession.Result.Success -> "Saved (rev ${VaultSession.currentRev()})."
                                        else -> "Save: $r"
                                    }
                                }
                            },
                            onScanTotp = { totpCameraLauncher.launch(android.Manifest.permission.CAMERA) },
                            pendingTotpUri = MainActivity.pendingTotpUri,
                            onTotpUriConsumed = { MainActivity.pendingTotpUri = "" },
                            onEnrollTotp = { uri, onDone ->
                                lifecycleScope.launch {
                                    val mutated = revealedItem!!
                                    mutated.totpUri = uri
                                    mutated.modifyTime = nowSeconds()
                                    val items = unlockedItems().map {
                                        if (it.itemUuid == mutated.itemUuid) mutated else it
                                    }
                                    status = when (val r = saveLoop(items, mutated.itemUuid)) {
                                        VaultSession.Result.Success -> {
                                            onDone(true)
                                            "TOTP enrolled."
                                        }
                                        else -> {
                                            onDone(false)
                                            "Save: $r"
                                        }
                                    }
                                }
                            },
                            onDelete = {
                                lifecycleScope.launch {
                                    status = when (val r = VaultSession.delete(revealedItem!!)) {
                                        VaultSession.Result.Success -> { screen = Screen.Search; "Deleted (tombstoned)." }
                                        else -> "Delete: $r"
                                    }
                                }
                            }
                        )
                    } else EntryDetailScreen(
                        item = item,
                        status = status,
                        busy = VaultSession.busy,
                        onBack = { screen = Screen.Search },
                        onExportQr = { encrypt -> exportQr(item, encrypt) },
                        pairedDevices = VaultSession.pairedDevices(),
                        onSaveChanges = { edited ->
                            lifecycleScope.launch {
                                edited.modifyTime = nowSeconds()
                                val items = unlockedItems().map {
                                    if (it.itemUuid == edited.itemUuid) edited else it
                                }
                                status = when (val r = saveLoop(items, edited.itemUuid)) {
                                    VaultSession.Result.Success -> "Saved (rev ${VaultSession.currentRev()})."
                                    else -> "Save: $r"
                                }
                            }
                        },
                        onScanTotp = { totpCameraLauncher.launch(android.Manifest.permission.CAMERA) },
                        pendingTotpUri = MainActivity.pendingTotpUri,
                        onTotpUriConsumed = { MainActivity.pendingTotpUri = "" },
                        onEnrollTotp = { uri, onDone ->
                            lifecycleScope.launch {
                                item.totpUri = uri
                                item.modifyTime = nowSeconds()
                                // The stub mode: the mutated revealed item
                                // replaces its stub BY UUID + the edited
                                // uuid rides the save (the apply-diff would
                                // otherwise keep the sealed base and drop
                                // the TOTP).
                                val items = unlockedItems().map {
                                    if (it.itemUuid == item.itemUuid) item else it
                                }
                                status = when (val r = saveLoop(items, item.itemUuid)) {
                                    VaultSession.Result.Success -> {
                                        onDone(true)
                                        "TOTP enrolled."
                                    }
                                    else -> {
                                        onDone(false)
                                        "Save: $r"
                                    }
                                }
                            }
                        },
                        onDelete = {
                            lifecycleScope.launch {
                                status = when (val r = VaultSession.delete(item)) {
                                    VaultSession.Result.Success -> { screen = Screen.Search; "Deleted (tombstoned)." }
                                    else -> "Delete: $r"
                                }
                            }
                        }
                    )
                    }
                }
                Screen.AddEntry -> AddEntryScreen(
                    initial = autofillSaveDraft,
                    onCancel = {
                        autofillSaveDraft = null
                        screen = Screen.Search
                    },
                    onSave = { item ->
                        autofillSaveDraft = null
                        lifecycleScope.launch {
                            item.modifyTime = nowSeconds()
                            // The new item's uuid rides the save: a
                            // secrets-less entry (the URLs only) must append,
                            // not fall to the stub-apply-diff's base-win.
                            when (val r = saveLoop(unlockedItems() + item, item.itemUuid)) {
                                VaultSession.Result.Success -> {
                                    // Back to the list in BOTH modes; the
                                    // toast says what reached where.
                                    screen = Screen.Search
                                    saveToast("Added ${item.displayName} — saved locally")
                                    status = "Added ${item.displayName}."
                                }
                                else -> {
                                    // Stay on the form so the entry isn't
                                    // lost; surface the failure as a toast
                                    // (the list page has no status line).
                                    android.widget.Toast.makeText(this@MainActivity,
                                        "Save failed: $r", android.widget.Toast.LENGTH_LONG).show()
                                }
                            }
                        }
                    }
                )
                is Screen.Qrft -> {
                    val item = currentDetailItem(s.itemUuid)
                    if (item == null) {
                        // The entry is gone (deleted/synced away): nothing to
                        // render — fall back to the search list.
                        screen = Screen.Search
                    } else QrftScreen(
                        payload = entryPayload(item),
                        onBack = { screen = Screen.Detail(item.itemUuid) }
                    )
                }
                // QrftPayload is routed at the top of AppRouter (every state).
                Screen.ExportPick -> ExportPickScreen(
                    items = unlockedItems(),
                    onBack = { screen = Screen.Setup },
                    onExport = { picked ->
                        // With a paired paste device the export is encrypted
                        // to it (Plan 2); plain QRFT stays available.
                        val devices = VaultSession.pairedDevices()
                        if (devices.isEmpty()) {
                            screen = Screen.QrftPayload(pickedPayload(picked))
                        } else {
                            screen = Screen.ExportTarget(picked)
                        }
                    }
                )
                is Screen.ExportTarget -> ExportTargetPickScreen(
                    count = s.items.size,
                    devices = VaultSession.pairedDevices(),
                    onBack = { screen = Screen.ExportPick },
                    onExport = { targets ->
                        lifecycleScope.launch {
                            val payload = pickedPayload(s.items)
                            if (targets == null) {
                                screen = Screen.QrftPayload(payload)
                            } else {
                                try {
                                    screen = Screen.QrftPayload(DeviceWrap.wrap(payload, targets))
                                    saveToast("Paste encrypted to ${targets.size} key${if (targets.size == 1) "" else "s"}")
                                } catch (e: Exception) {
                                    status = "Device-wrap failed: ${e.message}"
                                    screen = Screen.ExportPick
                                }
                            }
                        }
                    }
                )
                Screen.PairScan -> PairScanScreen(
                    onRecord = { raw ->
                        Log.i(TAG, "Pairing record captured")
                        lifecycleScope.launch {
                            val record = DeviceRecord.fromPayload(raw)
                            if (record != null) importPairRecord(record)
                            else {
                                screen = Screen.Setup
                                status = "Scanned QR was not a paste-device pairing record."
                            }
                        }
                    },
                    onBack = { screen = Screen.Setup }
                )
                Screen.GetStarted -> GetStartedScreen(
                    status = status,
                    busy = VaultSession.busy,
                    remoteAttached = VaultSession.config()?.remoteUrl != null,
                    yubikeyEnrolled = VaultSession.yubikeySshLine() != null,
                    screenlockEnrolled = VaultSession.commitSigningMode() ==
                        VaultSession.SIGNING_SCREENLOCK,
                    okkInstalled = runCatching {
                        packageManager.getPackageInfo(
                            com.offlinepass.app.crypto.OpenPgpClient.OPENKEYCHAIN_PACKAGE, 0)
                    }.isSuccess,
                    onEnrollFromGithubKeys = { enrollFromGithubKeys() },
                    onConnectAndSync = { remote ->
                        lifecycleScope.launch {
                            status = when (val r = VaultSession.connectRemote(remote, "")) {
                                VaultSession.Result.Success -> "Remote connected — synced."
                                else -> r.toString()
                            }
                        }
                    },
                    onEnrollScreenlock = {
                        lifecycleScope.launch {
                            status = VaultSession.enrollScreenlockSigning(this@MainActivity)
                        }
                    },
                    onImportToOkk = {
                        lifecycleScope.launch {
                            status = VaultSession.openOkkImportFromRepo(this@MainActivity)
                        }
                    },
                    onShowSshKey = { showSshKeyQr(Screen.GetStarted) },
                    onDone = { screen = screenBeforeGetStarted ?: Screen.Search })
                Screen.Setup -> SetupTabScreen(
                    status = status,
                    busy = VaultSession.busy,
                    onBack = { screen = Screen.Search },
                    onTestSync = {
                        lifecycleScope.launch {
                            status = when (val r = VaultSession.syncNow()) {
                                VaultSession.Result.Success -> "Sync OK (rev ${VaultSession.currentRev()})."
                                else -> "Sync: $r"
                            }
                        }
                    },
                    onUsbRestore = { usbRestoreLauncher.launch(arrayOf("application/octet-stream")) },
                    onEnableAutofill = { requestAutofillService() },
                    screenLockOn = VaultSession.screenLockOn,
                    onScreenLockToggle = { on -> handleScreenLockToggle(on) },
                    idleLockOn = VaultSession.idleLockEnabled(),
                    onIdleLockToggle = { on ->
                        VaultSession.setIdleLockEnabled(on)
                        status = if (on) "Idle lock on — the session zeroes after " +
                            "the idle timeout."
                        else "Idle lock off."
                        rescheduleAutoLock()
                    },
                    autoLockSeconds = VaultSession.autoLockSeconds(),
                    onAutoLockChange = { secs ->
                        VaultSession.setAutoLockSeconds(secs)
                        status = "Auto-lock: ${if (secs == 0) "never" else "$secs s"}."
                        rescheduleAutoLock()
                    },
                    screenlockUnlockOn = VaultSession.screenlockUnlockEnabled(),
                    onScreenlockUnlockToggle = { on ->
                        lifecycleScope.launch {
                            status = VaultSession.setScreenlockUnlockEnabled(on)
                            if (!on) sealedReveal = null
                        }
                    },
                    onLock = { lockNow("") },
                    onExportProton = {
                        protonExportLauncher.launch("offlinepass-proton-export.json")
                    },
                    onExportGoogle = {
                        googleExportLauncher.launch("offlinepass-google-export.csv")
                    },
                    onExportBackupZip = {
                        backupExportLauncher.launch("offlinepass-backup.zip")
                    },
                    onExportRepoQrft = {
                        lifecycleScope.launch {
                            // The zip → the base64 → the looping QR sender
                            // (the size math: ~100–200 compressed bytes per
                            // secret — a handful of frames for the small
                            // vaults, minutes for the big).
                            status = "Preparing repo QR…"
                            val payload = withContext(kotlinx.coroutines.Dispatchers.IO) {
                                val zip = File(cacheDir, "repo-export.zip")
                                val n = VaultSession.exportBackupZip(zip.outputStream())
                                if (n == 0) null
                                else java.util.Base64.getEncoder().encodeToString(zip.readBytes())
                            }
                            if (payload == null) {
                                status = "Nothing to export — no repo yet."
                            } else {
                                sshKeyBackScreen = screen
                                screen = Screen.QrftPayload(payload)
                            }
                        }
                    },
                    onImportQrft = { cameraPermissionLauncher.launch(android.Manifest.permission.CAMERA) },
                    onPairDevice = { pairCameraLauncher.launch(android.Manifest.permission.CAMERA) },
                    tempRecipientLabel = VaultSession.tempRecipientLabel,
                    onScanTempRecipient = {
                        cameraPermissionLauncher.launch(android.Manifest.permission.CAMERA)
                    },
                    onShowDeviceKey = {
                        lifecycleScope.launch {
                            // THIS device's public key = the first permanent
                            // recipient (the owner's key). The SHARED
                            // OpenKeyChain client keeps the binding warm —
                            // per-op clients re-pay OKK's 5-20s cold start.
                            when (val r = VaultSession.devicePublicKeyArmored()) {
                                null -> status = "Could not fetch this device's " +
                                    "public key from OpenKeyChain."
                                else -> {
                                    val (armored, keyId) = r
                                    val label = VaultSession.config()
                                        ?.recipientEmails?.firstOrNull()
                                        ?: "0x%016X".format(keyId)
                                    val payload = org.json.JSONObject()
                                        .put("type", "offlinepass-pubkey")
                                        .put("armored", armored)
                                        .put("label", label)
                                    sshKeyBackScreen = screen
                                    screen = Screen.QrftPayload(payload.toString())
                                }
                            }
                        }
                    },
                    onExportTempUsb = {
                        lifecycleScope.launch {
                            try {
                                // The launcher's callback does the write —
                                // pre-validate here so a bad state surfaces
                                // before the file picker opens.
                                if (VaultSession.state !is VaultSession.State.Unlocked)
                                    status = "Unlock the vault first."
                                else tempExportLauncher.launch(
                                    if (VaultSession.exportEncrypted) "offlinepass-export.gpg"
                                    else "offlinepass-export-PLAINTEXT.json")
                            } catch (e: Exception) {
                                status = "Export failed: ${e.message}"
                            }
                        }
                    },
                    onExportTempQrft = {
                        lifecycleScope.launch {
                            try {
                                status = if (VaultSession.exportEncrypted)
                                    "Encrypting for the handoff…" else "Exporting PLAINTEXT…"
                                val bytes = withContext(kotlinx.coroutines.Dispatchers.IO) {
                                    VaultSession.exportVaultToTempRecipient()
                                }
                                // The payload is the RAW JSON — the scanner
                                // routes on the leading "{" and reads the
                                // type field. Encrypted = the cipher under
                                // "cipher"; plaintext = the envelope JSON
                                // under "plain".
                                val payload = if (VaultSession.exportEncrypted)
                                    org.json.JSONObject()
                                        .put("type", "offlinepass-vault-export")
                                        .put("cipher",
                                            java.util.Base64.getEncoder().encodeToString(bytes))
                                        .toString()
                                else org.json.JSONObject()
                                    .put("type", "offlinepass-vault-export")
                                    .put("plain", String(bytes, Charsets.UTF_8))
                                    .toString()
                                sshKeyBackScreen = screen
                                screen = Screen.QrftPayload(payload)
                            } catch (e: Exception) {
                                status = "Export failed: ${e.message}"
                            }
                        }
                    },
                    onEnrollFromGithubKeys = { enrollFromGithubKeys() },
                    onEnrollYubikeySsh = { line, subkeyId -> enrollYubikeySsh(line, subkeyId) },
                    selfTestResult = selfTestResult,
                    onSshSelfTest = {
                        lifecycleScope.launch {
                            val v = VaultSession.sshAuthSelfTest { status = it }
                            selfTestResult = if (v.ok) "✅ SSH self-test OK — ${v.detail}"
                            else if (v.detail.startsWith("no YubiKey SSH"))
                                "❌ ${v.detail} — tap \"Show auth key for GitHub\" to get the line to enroll."
                            else "❌ SSH self-test FAILED — ${v.detail}"
                        }
                    },
                    onShowGithubAuthKey = { showGithubAuthKey() },
                    onPickAuthSubkey = {
                        lifecycleScope.launch { pickAuthSubkey() }
                    },
                    pairedDevices = VaultSession.pairedDevices(),
                    onShowDeviceQr = { device ->
                        // R2: the vault record IS the pairing backup — show
                        // it as a QRFT loop; the extension's scan window
                        // restores it (same key, same keyId, no re-pair).
                        val recordJson = org.json.JSONObject()
                            .put("type", DeviceRecord.PAYLOAD_TYPE)
                            .put("device", device.toJsonObject())
                            .toString()
                        screen = Screen.QrftPayload(recordJson)
                    },
                    onRemoveDevice = { keyId ->
                        lifecycleScope.launch {
                            if (VaultSession.stageRemoveDevice(keyId)) {
                                status = when (val r = saveLoop(unlockedItems())) {
                                    VaultSession.Result.Success -> {
                                        saveToast("Paste device removed")
                                        "Paste device $keyId removed."
                                    }
                                    else -> "Device removal: $r"
                                }
                            }
                        }
                    },
                    onForget = { VaultSession.forgetConfig(); screen = Screen.SetupChoice },
                    autofillEnabled = isAutofillEnabled(),
                    recipientIds = VaultSession.recipientKeyIds(),
                    onAddRecipient = { lifecycleScope.launch { pickRecipientsUntilDone() } },
                    onAddCardRecipient = {
                        lifecycleScope.launch {
                            status = when (val r = VaultSession.addCardRecipient()) {
                                VaultSession.Result.Success -> "The card added as a recipient — " +
                                    "the next save encrypts to it."
                                else -> "Add card: $r"
                            }
                        }
                    },
                    onAddPqRecipient = {
                        lifecycleScope.launch {
                            status = when (val r = VaultSession.addPqRecipient()) {
                                VaultSession.Result.Success -> "The PQ (ML-KEM) recipient added — " +
                                    "the next save encrypts to it. The secret key is sealed on this phone."
                                else -> "Add PQ key: $r"
                            }
                        }
                    },
                    pqRecipientEnrolled = VaultSession.pqRecipientKeyId() != -1L,
                    onRemoveRecipient = { id ->
                        if (id == VaultSession.pqRecipientKeyId()) {
                            status = when (val r = VaultSession.removePqRecipient()) {
                                VaultSession.Result.Success -> "The PQ recipient removed — " +
                                    "the next save drops its PKESK."
                                else -> "Remove PQ key: $r"
                            }
                        } else {
                            VaultSession.setRecipientKeyIds(VaultSession.recipientKeyIds() - id)
                            status = "Recipient removed."
                        }
                    },
                    signerLabel = VaultSession.signingKeyId()
                        ?.let { id -> "0x%016X".format(id) + (VaultSession.signingKeyUserId()?.let { u -> " ($u)" } ?: "") }
                        ?: "default (first recipient)",
                    onPickSigner = {
                        lifecycleScope.launch {
                            status = when (val r = VaultSession.pickSigningKey()) {
                                VaultSession.Result.Success -> "Signing key set."
                                else -> "Signer: $r"
                            }
                        }
                    },
                    onClearSigner = { VaultSession.clearSigningKey(); status = "Signer reset to default." },
                    onRemoveScreenlock = {
                        lifecycleScope.launch { status = VaultSession.migrateOffScreenlock() }
                    },
                    onSetDeviceName = {
                        VaultSession.setDeviceName(it)
                        lifecycleScope.launch { status = VaultSession.commitDeviceRename() }
                    },
                    securityKeyLabels = VaultSession.securityKeyLabels(),
                    onSetSecurityKeyName = {
                        lifecycleScope.launch {
                            // The SERIAL alone identifies the physical key —
                            // the SSH-line read is a bonus (it updates the
                            // entry's material); never block the dialog on it.
                            val id = VaultSession.readSecurityKeyIdentity()
                            if (id != null) {
                                securityKeyNaming = VaultSession.securityKeyNameSuggestion()
                            } else {
                                // NOTHING attached: prompt for the plug-in and
                                // WAIT — the poll proceeds the moment the key
                                // appears (60 s cap).
                                waitingForKey = true
                                keyWaitJob?.cancel()
                                keyWaitJob = lifecycleScope.launch {
                                    repeat(60) {
                                        kotlinx.coroutines.delay(1000)
                                        val id2 = VaultSession.readSecurityKeyIdentity()
                                        if (id2 != null) {
                                            waitingForKey = false
                                            securityKeyNaming =
                                                VaultSession.securityKeyNameSuggestion()
                                            return@launch
                                        }
                                    }
                                    waitingForKey = false
                                    status = "Still no security key — plug it in and tap again."
                                }
                            }
                        }
                    },
                    onInitOkkFromRepo = {
                        lifecycleScope.launch {
                            status = VaultSession.openOkkImportFromRepo(this@MainActivity)
                        }
                    },
                    onGetStarted = {
                        screenBeforeGetStarted = screen
                        screen = Screen.GetStarted
                    },
                    onUseYubikeySigner = {
                        if (VaultSession.yubikeyAuthSubkeyId() == null) {
                            status = "Enroll the YubiKey SSH key first (Setup → Choose key)."
                        } else {
                            VaultSession.setCommitSigningMode(VaultSession.SIGNING_YUBIKEY)
                            status = "Commit signer: the YubiKey (SIG slot, touch to sign each commit)."
                        }
                    },
                    onLinkSimpleLogin = { apiKey ->
                        linkSimpleLogin(apiKey)
                    },
                    onLinkBootstrap = { remote, pat ->
                        lifecycleScope.launch { linkBootstrap(remote, pat) }
                    },
                    bootstrapLinked = VaultSession.bootstrapItem() != null,
                    deviceCredentialReady = VaultSession.isDeviceCredentialReady() == 0,
                    onEnrollScreenlock = {
                        lifecycleScope.launch { status = VaultSession.enrollScreenlockSigning(this@MainActivity) }
                    },
                )
            }
        }
    }

    /** Toggle handler: enabling first verifies the device has a biometric /
     * credential enrolled — none → redirect to enrollment; the user re-toggles
     * after enrolling. */
    private fun handleScreenLockToggle(on: Boolean) {
        if (!on) {
            VaultSession.setScreenLockRequired(false)
            lockNow("Screen lock gate off — session zeroed.")
            return
        }
        when (VaultSession.isDeviceCredentialReady()) {
            androidx.biometric.BiometricManager.BIOMETRIC_SUCCESS -> {
                VaultSession.setScreenLockRequired(true)
                status = "Screen lock gate ON — biometric/PIN asked before the key."
            }
            androidx.biometric.BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> {
                try {
                    startActivity(
                        Intent(android.provider.Settings.ACTION_BIOMETRIC_ENROLL).apply {
                            putExtra(
                                android.provider.Settings.EXTRA_BIOMETRIC_AUTHENTICATORS_ALLOWED,
                                androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
                                    or androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
                            )
                        }
                    )
                    status = "Enroll a biometric/PIN, then toggle screen lock on."
                } catch (e: Exception) {
                    startActivity(Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS))
                    status = "Enroll a screen lock, then toggle screen lock on."
                }
            }
            else -> {
                status = "Biometrics unavailable on this device — gate not enabled."
            }
        }
    }

    /** THE AUTOFILL SAVE DRAFT: the save-offer notification's prefill —
     *  consumed by the AddEntry screen, cleared on the save/cancel. */
    private var autofillSaveDraft by mutableStateOf<ProtonItem?>(null)

    /** The save-offer notification's tap: the extras → the draft → the
     *  AddEntry screen (the app's full save machinery takes over there). */
    private fun handleAutofillSaveIntent(intent: android.content.Intent?) {
        val pw = intent?.getStringExtra(
            com.offlinepass.app.autofill.AutofillSaveOffer.EXTRA_SAVE_PASSWORD)
            ?: return
        if (pw.isBlank()) return
        val origin = intent.getStringExtra(
            com.offlinepass.app.autofill.AutofillSaveOffer.EXTRA_SAVE_NAME) ?: ""
        val url = if (origin.contains('.') && !origin.contains(' '))
            listOf("https://$origin") else emptyList()
        autofillSaveDraft = com.offlinepass.app.vault.ProtonItem(
            name = origin,
            username = intent.getStringExtra(
                com.offlinepass.app.autofill.AutofillSaveOffer.EXTRA_SAVE_USERNAME) ?: "",
            urls = url,
            password = pw)
        screen = Screen.AddEntry
        Log.i(TAG, "autofill save offer accepted — the AddEntry prefilled for $origin")
    }

    private fun unlockedItems(): List<ProtonItem> =
        (VaultSession.state as? VaultSession.State.Unlocked)?.items ?: emptyList()

    /** Single-entry QRFT export (Detail + sealed reveal): encrypted =
     *  wrapped to all paired keys (Plan 2); plain = the legacy readable
     *  QR. Payload is recomputed in memory each time — nothing is written
     *  to disk. */
    private fun exportQr(item: ProtonItem, encrypt: Boolean) {
        val devices = VaultSession.pairedDevices()
        if (encrypt && devices.isNotEmpty()) {
            lifecycleScope.launch {
                try {
                    screen = Screen.QrftPayload(
                        DeviceWrap.wrap(entryPayload(item), devices))
                    saveToast("Paste encrypted to ${devices.size} key${if (devices.size == 1) "" else "s"}")
                } catch (e: Exception) {
                    status = "Device-wrap failed: ${e.message}"
                }
            }
        } else {
            screen = Screen.Qrft(item.itemUuid)
        }
    }

    /** Sealed flows have no status line — failures surface as toasts. */
    private fun sealedToast(msg: String) {
        android.widget.Toast.makeText(this, msg, android.widget.Toast.LENGTH_LONG).show()
    }

    /** Sealed-mode promotion (the FAST one — the manifest stubs, no
     *  unseal): on a stale/missing seal the GPG unlock runs instead.
     *  Navigates to [then] on success. Write ops promote FULLLY on
     *  their own (promoteIfStub). */
    private suspend fun promoteOrUnlock(then: Screen?) {
        when (val r = VaultSession.promoteSealedSession()) {
            VaultSession.Result.Success -> {
                sealedReveal = null
                screen = then ?: Screen.Search
                rescheduleAutoLock()
            }
            is VaultSession.Result.NeedsKeyDecrypt -> {
                then?.let { t -> afterUnlock = { screen = t } }
                unlockLoop()
            }
            is VaultSession.Result.Error -> sealedToast(r.message)
            else -> {}
        }
    }

    private fun currentDetailItem(uuid: String): ProtonItem? =
        unlockedItems().firstOrNull { it.itemUuid == uuid }

    private fun nowSeconds(): Long = System.currentTimeMillis() / 1000

    /** Save toast: what persisted locally vs what reached the remote — the
     * same message works on airplane mode (local save + pending sync) and
     * online (local save + pushed). */
    private fun saveToast(base: String) {
        val msg = base + when (VaultSession.lastSaveRemoteState) {
            "synced" -> ", synced"
            "pending" -> " (offline — sync pending)"
            else -> "" // local-only mode: no remote exists
        }
        android.widget.Toast.makeText(this, msg, android.widget.Toast.LENGTH_LONG).show()
    }

    /** JSON array of Proton item objects — what Import-from-QRFT (and the
     *  Proton export import path) parse back; the device-wrap envelopes it. */
    private fun pickedPayload(picked: List<ProtonItem>): String {
        val arr = org.json.JSONArray()
        picked.forEach { arr.put(it.toProtonJson()) }
        return arr.toString()
    }

    /** Pairing record captured (PairScan or a QRFT-framed fallback): stage
     *  it into the envelope and save. Re-scans with a re-wrapped seed
     *  update the record in place (R2). */
    private suspend fun importPairRecord(record: DeviceRecord) {
        when (VaultSession.stagePairedDevice(record)) {
            "unchanged" -> {
                screen = Screen.Setup
                status = "Key ${record.keyId} (${record.name}) already paired."
            }
            "added" -> savePairing(record, "Paired paste device", "Paired paste device")
            "updated" -> savePairing(record, "Updated paste device", "Paste device re-wrapped")
            else -> {
                screen = Screen.Setup
                status = "Unlock the vault before pairing a paste device."
            }
        }
    }

    /** Persist a staged pairing record (add or update): encrypt + commit. */
    private suspend fun savePairing(record: DeviceRecord, toastBase: String, statusBase: String) {
        screen = Screen.Setup
        status = when (val r = saveLoop(unlockedItems())) {
            VaultSession.Result.Success -> {
                saveToast("$toastBase ${record.name}")
                "$statusBase ${record.name} (key ${record.keyId})."
            }
            else -> "Pairing save: $r"
        }
        if (status.startsWith("Pairing save:")) {
            android.widget.Toast.makeText(this, status, android.widget.Toast.LENGTH_LONG).show()
        }
    }

    /** Import-from-QRFT: pairing records go to the devices list, everything
     *  else is parsed as a Proton JSON export (array, single item, or
     *  envelope), deduped against the local vault by itemUuid KEEPING THE
     *  LOCAL VERSION on conflict, then saved. */
    private suspend fun importQrftPayload(raw: String) {
        // Compatibility fallback: a QRFT-framed pairing record (the pair
        // page used to emit one) is handled by the pairing importer.
        DeviceRecord.fromPayload(raw)?.let { importPairRecord(it); return }
        val env = Envelope.parseImport(raw)
        if (env == null) {
            status = "QRFT payload did not parse as a Proton JSON export."
            android.widget.Toast.makeText(this, status, android.widget.Toast.LENGTH_LONG).show()
            return
        }
        val localByUuid = unlockedItems().associateBy { it.itemUuid }
        val fresh = env.items.filter { it.itemUuid !in localByUuid }
        val skipped = env.items.size - fresh.size
        if (fresh.isEmpty()) {
            screen = Screen.Search
            val msg = "Nothing new — $skipped entr${if (skipped == 1) "y" else "ies"} already present (local version kept)."
            android.widget.Toast.makeText(this, msg, android.widget.Toast.LENGTH_LONG).show()
            return
        }
        screen = if (VaultSession.config() == null) Screen.GetStarted else Screen.Search
        status = when (val r = saveLoop(unlockedItems() + fresh)) {
            VaultSession.Result.Success -> {
                saveToast("Imported ${fresh.size} new entr${if (fresh.size == 1) "y" else "ies"}" +
                    (if (skipped > 0) " ($skipped already present)" else ""))
                "Imported ${fresh.size} entries."
            }
            else -> "Import: $r"
        }
        if (status.startsWith("Import:")) {
            android.widget.Toast.makeText(this, status, android.widget.Toast.LENGTH_LONG).show()
        }
    }

    companion object {
        // THE SCREEN = the class-level: the recreate() gives the fresh
        // Compose tree a fresh recomposer without losing the navigation
        // state (the instance-level reset to SetupChoice was the bug).
        var screen by mutableStateOf<Screen>(Screen.SetupChoice)
        // The scanned TOTP URI (the raw-QR scan): the detail panes consume
        // it into the enrollment entry. The class-level: it survives the
        // scanner's navigation both ways.
        var pendingTotpUri by mutableStateOf("")
        private const val TAG = "S1"
    }
}
