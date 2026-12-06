package com.offlinepass.app.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.offlinepass.app.vault.ProtonItem
import com.offlinepass.app.vault.VaultSession

/** App navigation state. */
sealed class Screen {
    object SetupChoice : Screen()
    object Search : Screen()
    data class Detail(val itemUuid: String) : Screen()
    object AddEntry : Screen()
    data class Qrft(val itemUuid: String) : Screen()
    /** Multi-entry QRFT export, payload already built (Settings flow). */
    data class QrftPayload(val payload: String) : Screen()
    /** Entry picker for the multi-entry QRFT export. */
    object ExportPick : Screen()
    /** Device chooser for the export: wrap to a paired extension key or plain. */
    data class ExportTarget(val items: List<ProtonItem>) : Screen()
    /** Camera scanner for the import-from-QRFT flow. */
    object QrftScan : Screen()
    /** Raw-QR scanner for the TOTP enrollment (an otpauth:// URI). */
    object TotpScan : Screen()
    /** Single-QR scanner for pairing a paste device (extension). */
    object PairScan : Screen()
    object Setup : Screen()
    /** Post-create onboarding: the security key, the remote (+ the first
     *  sync publishing the key material), the screenlock — all skippable,
     *  re-openable from Setup while the remote is unattached. */
    object GetStarted : Screen()
}

/**
 * First run (user_flows.md "Initial setup"): create a NEW vault (empty, or
 * imported from a plaintext Proton Pass export — recipients picked from
 * OpenKeyChain afterwards) or LOAD an existing vault (GitHub + PAT / USB).
 */
@Composable
fun SetupChoiceScreen(
    defaultRemote: String,
    defaultEmails: String,
    prefillPat: String,
    status: String,
    recipientIds: List<Long>,
    onPickRecipients: () -> Unit,
    onAddCardRecipient: () -> Unit = {},
    onAddPqRecipient: () -> Unit = {},
    pqRecipientEnrolled: Boolean = false,
    onRemoveRecipient: (Long) -> Unit,
    onNewVault: () -> Unit,
    onImportProton: (remote: String?, pat: String, uri: android.net.Uri) -> Unit,
    onImportGoogle: (remote: String?, pat: String, uri: android.net.Uri) -> Unit = { _, _, _ -> },
    onLoadGitHub: (remote: String, emails: List<String>, pat: String) -> Unit,
    onLoadQrft: () -> Unit,
    onLoadBackupZip: () -> Unit = {},
    onEnrollFromGithubKeys: () -> Unit = {},
    onSshSelfTest: () -> Unit = {},
    onShowGithubAuthKey: () -> Unit = {},
    onEnrollYubikeySsh: (sshLine: String, subkeyId: String) -> Unit = { _, _ -> },
    onClearStatus: () -> Unit = {}
) {
    // Field state lives on the VaultSession singleton (see the drafts note
    // there): this ROM recreates activities aggressively enough that
    // composition-scoped state doesn't survive the chip switches / QR detour.
    var remote by VaultSession.loadRemoteState
    var pat by VaultSession.loadPatState
    var mode by rememberSaveable { mutableStateOf("load") }
    var loadAuth by VaultSession.loadAuthState
    var sshLine by VaultSession.loadSshLineState
    var subkeyId by VaultSession.loadSubkeyIdState
    // One-time blank defaults (converges; the user's values win afterwards).
    if (remote.isBlank()) {
        // Default is the URL per the DEFAULT sync-auth choice: an https
        // default viewed as an SSH choice becomes the git@ form.
        val default = if (VaultSession.sshSyncMode() != "pat" &&
            defaultRemote.startsWith("https://")
        ) defaultRemote.replaceFirst("https://", "git@").replaceFirst("/", ":")
        else defaultRemote
        remote = default
    }
    if (pat.isBlank()) pat = prefillPat
    // Bootstrap pulls authenticate with the SECURITY KEY only — the
    // screenlock is never the bootstrap key (it is enrolled later, as a
    // first-class local signer, after the repo exists).
    if (loadAuth.isBlank()) loadAuth = VaultSession.SSH_SYNC_YUBIKEY

    val importPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri -> uri?.let { onImportProton(null, "", it) } }

    val importGooglePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri -> uri?.let { onImportGoogle(null, "", it) } }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("offlinepass", style = MaterialTheme.typography.headlineSmall)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(selected = mode == "load", onClick = { mode = "load" }, label = { Text("Load existing") })
            FilterChip(selected = mode == "import", onClick = { mode = "import" }, label = { Text("Import") })
            FilterChip(selected = mode == "new", onClick = { mode = "new" }, label = { Text("New vault") })
        }

        if (mode == "new") {
            Text("New vault — local-only: everything is stored and committed on this " +
                 "device. The card's key is the first recipient; more can be added " +
                 "later from Setup.",
                style = MaterialTheme.typography.bodySmall)
            RecipientsEditor(recipientIds, onAddCardRecipient, null, onRemoveRecipient,
                onAddPqRecipient, pqRecipientEnrolled)
            Button(
                onClick = { onNewVault() },
                enabled = recipientIds.isNotEmpty(),
                modifier = Modifier.fillMaxWidth()
            ) { Text("Create local-only vault") }
        } else if (mode == "import") {
            // Import = a FOREIGN format (a Proton export or a Google
            // Passwords CSV); the vault material from this app's own format
            // travels via Load existing.
            RecipientsEditor(recipientIds, onAddCardRecipient, null, onRemoveRecipient,
                onAddPqRecipient, pqRecipientEnrolled)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { importPicker.launch(arrayOf("*/*")) },
                    enabled = recipientIds.isNotEmpty(),
                    modifier = Modifier.weight(1f)
                ) { Text("From Proton export") }
                OutlinedButton(
                    onClick = { importGooglePicker.launch(arrayOf("*/*")) },
                    enabled = recipientIds.isNotEmpty(),
                    modifier = Modifier.weight(1f)
                ) { Text("From Google CSV") }
            }
        } else {
            // 1. Load sources first.
            Text("Load vault backup from", style = MaterialTheme.typography.titleSmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { onLoadGitHub(remote.trim(), emptyList(), "") },
                    modifier = Modifier.weight(1f)
                ) { Text("GitHub") }
                OutlinedButton(
                    onClick = { onLoadQrft() },
                    modifier = Modifier.weight(1f)
                ) { Text("QRFT scan") }
                OutlinedButton(
                    onClick = { onLoadBackupZip() },
                    modifier = Modifier.weight(1f)
                ) { Text("USB file") }
            }

            // 2. Sync-auth: the security key only (the card signs the SSH
            // handshake via YubiKit - no PAT, no screenlock key at
            // bootstrap).
            Text("GitHub sync auth", style = MaterialTheme.typography.titleSmall)
            Text("The clone authenticates with the security key (YubiKey): " +
                "the card signs the SSH handshake directly - PIN + touch. " +
                "GitHub must have the enrolled OpenSSH line (deploy key or " +
                "account key).", style = MaterialTheme.typography.bodySmall)
            OutlinedTextField(
                value = remote, onValueChange = { remote = it },
                label = { Text("GitHub remote (HTTPS, or git@ for SSH)") }, singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Button(onClick = onEnrollFromGithubKeys, modifier = Modifier.fillMaxWidth()) {
                Text("Enroll from GitHub keys (one touch)")
            }
            TextButton(onClick = onSshSelfTest) {
                Text("Run SSH auth self-test")
            }
            TextButton(onClick = onShowGithubAuthKey) {
                Text("Show auth key for GitHub")
            }
            OutlinedTextField(
                value = subkeyId, onValueChange = { subkeyId = it },
                label = { Text("Subkey key id (auto-filled by the picker)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            // 3. The final action: completes the load with the chosen auth
            // (enabled once the auth's inputs are filled). Recipients are
            // NOT configured here: the loaded repo carries its recipients
            // (keys/*.public.asc, seeded into Setup on load).
            val loadReady = sshLine.contains(" ") && subkeyId.trim().length == 16
            Button(
                onClick = { onLoadGitHub(remote.trim(), emptyList(), "") },
                enabled = loadReady,
                modifier = Modifier.fillMaxWidth()
            ) { Text("Load from GitHub") }
            Text(
                "Recipients are NOT configured here: the loaded repo carries its " +
                    "recipients (keys/*.public.asc, seeded into Setup on load).",
                style = MaterialTheme.typography.bodySmall
            )
        }
        if (status.isNotBlank()) Text(status, style = MaterialTheme.typography.bodyMedium)
    }
}

/** The OpenPGP applet's user PIN (YubiKit card signing): shown when a
 *  signature needs it, once per identity session; never stored. */
/** The recipient picking shared by New vault and Import: the entries are
 *  encrypted to these keys, so they must be chosen before create/import —
 *  and the security key must be set up in OpenKeyChain first, since the
 *  picker lists OpenKeyChain's keys. */
@Composable
private fun RecipientsEditor(
    recipientIds: List<Long>,
    onAddCardRecipient: () -> Unit,
    onPickRecipients: (() -> Unit)? = null,
    onRemoveRecipient: (Long) -> Unit,
    onAddPqRecipient: () -> Unit = {},
    pqRecipientEnrolled: Boolean = false,
    showPqOption: Boolean = false
) {
    Text("Recipients", style = MaterialTheme.typography.titleSmall)
    if (recipientIds.isEmpty()) {
        Text("(none — add at least one before creating/importing)",
            style = MaterialTheme.typography.bodySmall)
    }
    recipientIds.forEach { id ->
        Row(modifier = Modifier.fillMaxWidth(),
            verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Text(
                if (pqRecipientEnrolled && id == com.offlinepass.app.vault.VaultSession.pqRecipientKeyId())
                    "0x%016X (PQ)".format(id) else "0x%016X".format(id),
                modifier = Modifier.weight(1f))
            TextButton(onClick = { onRemoveRecipient(id) }) { Text("Remove") }
        }
    }
    // The PRIMARY = the card-based: the attached card's DEC slot = the
    // raw public key (the no-OpenKeyChain discovery — the fingerprint
    // self-check gates it). The OKK picker = the secondary (the
    // third-party keys).
    Button(onClick = onAddCardRecipient, enabled = true, modifier = Modifier.fillMaxWidth()) {
        Text("Add recipient from security key")
    }
    // THE PQ LAYER: the software ML-KEM-768+X25519 recipient (RFC 9980) —
    // the harvest-now-decrypt-later defense. The secret half never leaves
    // this phone (sealed under the AndroidKeyStore); the public half rides
    // keys/encrypt/ like any recipient. Not a hardware gate — the card
    // stays the gate; this is the layer that still opens the envelope
    // when the card is away, and the history that survives a crypto break.
    // THE INIT FLOWS DON'T OFFER IT: a fresh setup's recipient = the
    // security key's; the PQ recipient = a deliberate Setup-tab action.
    if (showPqOption && !pqRecipientEnrolled) {
        Button(onClick = onAddPqRecipient, enabled = true, modifier = Modifier.fillMaxWidth()) {
            Text("Add PQ recipient key (quantum-safe)")
        }
        Text("A software ML-KEM key, sealed on this phone — the vault opens with the card OR this key.",
            style = MaterialTheme.typography.bodySmall)
    }
    onPickRecipients?.let {
        TextButton(onClick = it, enabled = true, modifier = Modifier.fillMaxWidth()) {
            Text("Add recipient from OpenKeyChain")
        }
    }
}

/** Post-create onboarding: three skippable steps, each backed by the
 *  existing Setup machinery; the remote step's first sync publishes the
 *  repo's key material (meta/devices.json + keys/). */
@Composable
fun GetStartedScreen(
    status: String,
    busy: String?,
    remoteAttached: Boolean,
    yubikeyEnrolled: Boolean,
    screenlockEnrolled: Boolean,
    okkInstalled: Boolean,
    onEnrollFromGithubKeys: () -> Unit,
    onConnectAndSync: (String) -> Unit,
    onEnrollScreenlock: () -> Unit,
    onImportToOkk: () -> Unit,
    onShowSshKey: () -> Unit,
    onDone: () -> Unit
) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Get started", style = MaterialTheme.typography.headlineSmall)
        Text("Every step is skippable and stays available in Settings.",
            style = MaterialTheme.typography.bodySmall)

        // The owner/repo is NOT asked here: the load-existing flow configures
        // This screen = the post-load checklist. The step 1 = the remote
        // (the set if already configured — the load-existing — or the entry
        // otherwise); the step 2 = the security-key enrollment FROM GitHub
        // (the remote accepts the paired key). The remote's order = FIRST:
        // the enrollment derives the username from it.
        Text("1. GitHub remote", style = MaterialTheme.typography.titleSmall)
        // The remote field = the screen's live state (pre-populated from
        // the load-existing's seeded draft) — no button: the step 2's
        // enrollment consumes it directly.
        var ownerRepo by remember { mutableStateOf(VaultSession.connectDraftOwnerRepo() ?: "") }
        if (remoteAttached) {
            Text("✅ Remote attached: ${VaultSession.config()?.remoteUrl ?: ""}",
                style = MaterialTheme.typography.bodySmall)
        } else {
            androidx.compose.material3.OutlinedTextField(
                value = ownerRepo, onValueChange = { ownerRepo = it },
                label = { Text("owner/repo") }, singleLine = true,
                modifier = Modifier.fillMaxWidth())
        }
        HorizontalDivider()

        Text("2. Enroll the security key (SSH auth)", style = MaterialTheme.typography.titleSmall)
        if (yubikeyEnrolled) {
            Text("✅ Enrolled — every sync authenticates with the card (PIN + touch).",
                style = MaterialTheme.typography.bodySmall)
            // THE AUTHORIZED-KEYS CHECK: the remote accepts the card only
            // after the sync publishes this device's line into the repo's
            // keys/auth/authorized-keys.
            when (VaultSession.cardLineInAuthorizedKeys()) {
                true -> Text("✓ The card's line is in the repo's authorized keys.",
                    style = MaterialTheme.typography.bodySmall)
                false -> Text("⚠ The repo's authorized keys are from another " +
                    "device — the next sync adds this device's line; the " +
                    "remote accepts the card after that sync.",
                    style = MaterialTheme.typography.bodySmall)
                null -> {}
            }
            // THE SLOT = THE ENROLLED LINE's (no toggle): the GitHub
            // match records which slot answers the handshakes.
            Text("The GitHub match selects the transport's slot — no " +
                "toggle. Re-run Enroll after a slot swap.",
                style = MaterialTheme.typography.bodySmall)
        } else {
            Text("The card's SSH line must be on GitHub (an account key), then " +
                "the app matches it against the card with one touch.",
                style = MaterialTheme.typography.bodySmall)
            Button(
                onClick = {
                    // The field's value commits HERE: the draft (the
                    // enrollment's username) AND the remote (the sync's
                    // transport) — without the configure the Setup stays
                    // local-only and the sync button never appears.
                    val draft = ownerRepo.trim()
                    if (draft.contains("/") && !draft.startsWith("/") &&
                        !draft.endsWith("/")
                    ) {
                        VaultSession.saveConnectDraft(draft, "card")
                        VaultSession.configure("git@github.com:$draft", emptyList())
                        VaultSession.loadRemoteState.value = "git@github.com:$draft"
                        onEnrollFromGithubKeys()
                    }
                },
                enabled = busy == null && ownerRepo.contains("/") &&
                    !ownerRepo.startsWith("/") && !ownerRepo.endsWith("/"),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Enroll from GitHub keys (one touch)")
            }
            if (!ownerRepo.contains("/") || ownerRepo.startsWith("/") ||
                ownerRepo.endsWith("/")) {
                // The local-only vault: no remote = no username to derive —
                // the SSH enroll happens when the remote is attached (the
                // sync = the remote's flow); the screenlock + the keys are
                // fully functional without it.
                Text("No remote attached yet — the SSH enrollment happens " +
                    "when you attach one (Setup → Connect remote). The " +
                    "screenlock and the key material work without it.",
                    style = MaterialTheme.typography.bodySmall)
            }
        }
        HorizontalDivider()

        Text("3. Screenlock protection (signing + at-rest encryption)",
            style = MaterialTheme.typography.titleSmall)
        if (screenlockEnrolled) {
            Text("✅ Enrolled — commits sign with this device's screenlock key.",
                style = MaterialTheme.typography.bodySmall)
        } else {
            Text("Commits sign with this device's key (every save prompts the " +
                "screen lock), and the item secrets are encrypted at rest " +
                "behind the screen lock (the sealed cache — on by default, " +
                "togglable in Settings). The public key pairs on GitHub " +
                "out-of-band.",
                style = MaterialTheme.typography.bodySmall)
            Button(onClick = onEnrollScreenlock, enabled = busy == null,
                modifier = Modifier.fillMaxWidth()) {
                Text("Enroll screenlock signing")
            }
            TextButton(onClick = onShowSshKey, enabled = busy == null) {
                Text("Show the public key (to add on GitHub)")
            }
        }
        HorizontalDivider()
        // Step 4 = optional OpenKeyChain integration: offered ONLY when OKK
        // is installed. The import stages the repo's key material (the
        // sign + the encrypt public keys) into OKK — the redundancy for
        // the legacy paths (the USB restore, the future re-imports), never
        // required for the daily sync/save (the card does those).
        if (okkInstalled) {
        }
        HorizontalDivider()
        Button(onClick = onDone, enabled = busy == null, modifier = Modifier.fillMaxWidth()) {
            Text("Done for now")
        }
        if (status.isNotBlank()) Text(status, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
fun PinPromptDialog(onPin: (String?) -> Unit) {
    var pinInput by remember { mutableStateOf("") }
    androidx.compose.material3.AlertDialog(
        onDismissRequest = { onPin(null) },
        title = { Text("Security key PIN") },
        text = {
            Column {
                Text(
                    "The OpenPGP card's PIN unlocks the signature " +
                        "(the card holds the signing key).",
                    style = MaterialTheme.typography.bodySmall
                )
                OutlinedTextField(
                    value = pinInput, onValueChange = { pinInput = it },
                    label = { Text("PIN") },
                    singleLine = true,
                    visualTransformation = androidx.compose.ui.text.input
                        .PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(onClick = { onPin(pinInput) }, enabled = pinInput.isNotBlank()) {
                Text("OK")
            }
        },
        dismissButton = {
            TextButton(onClick = { onPin(null) }) { Text("Cancel") }
        }
    )
}

/** Entry gate (screenlock toggle on): a screenlock prompt is required
 *  before ANY content — fresh app start or after the idle timeout. A
 *  success reveals the sealed list; a decline keeps the gate up. */
@Composable
fun LockGateScreen(
    status: String,
    busy: String?,
    sealedAvailable: Boolean,
    onUnlock: () -> Unit
) {
    Column(
        modifier = Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(Modifier.height(64.dp))
        Text("offlinepass", style = MaterialTheme.typography.headlineSmall)
        Text("Locked", style = MaterialTheme.typography.titleMedium)
        if (sealedAvailable) {
            Text(
                "The screen lock is required to continue " +
                    "(biometric or device PIN).",
                style = MaterialTheme.typography.bodyMedium
            )
        } else {
            // The sealed cache is missing/stale (the last seal failed or
            // none ran yet): the screenlock can't open it — the security
            // key is the gate until the next successful seal.
            Text(
                "The sealed cache is unavailable — unlocking requires " +
                    "your security key (touch + PIN). The screen lock " +
                    "protection resumes after the next unlock.",
                style = MaterialTheme.typography.bodyMedium
            )
        }
        Button(onClick = onUnlock, enabled = busy == null) {
            Text(busy ?: "Unlock")
        }
        if (status.isNotBlank()) Text(status, style = MaterialTheme.typography.bodyMedium)
    }
}

/** Locked state: one button, one security-key touch. (The PAT flow is
 *  backend-only now: HTTPS remotes keep working where configured, but the
 *  UI never asks for a token.) */
@Composable
fun UnlockScreen(
    status: String,
    busy: String?,
    onUnlock: () -> Unit
) {
    Column(
        modifier = Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(Modifier.height(48.dp))
        Text("Vault locked", style = MaterialTheme.typography.headlineSmall)
        Text(
            "Unlocking requires your hardware key (touch + PIN).",
            style = MaterialTheme.typography.bodyMedium
        )
        // The stale-status hygiene: the locked screen's status = the real
        // last error only; the stale "No vault on this device" (from the
        // pre-create flows) never renders here.
        if (status.isNotBlank() && !status.startsWith("No vault")) {
            Text(status, style = MaterialTheme.typography.bodyMedium)
        }
        Button(onClick = onUnlock, enabled = busy == null) {
            Text(busy ?: "Unlock")
        }
    }
}

/** Entry matching, ported from passlib: all words must match somewhere. */
fun ProtonItem.matches(query: String): Boolean {
    if (query.isBlank()) return true
    val haystack = listOf(name, username, email, urls.joinToString(" "), note)
        .joinToString(" ").lowercase()
    return query.lowercase().split(" ").filter { it.isNotBlank() }.all { it in haystack }
}

/** Main page: type-to-filter search over plaintext-matched rows (TUI parity).
 *  Shows the entry count, per-entry last-modified dates, and a toggleable
 *  secondary sort (within equal names, most recently modified first). */
@Composable
fun SearchScreen(
    items: List<ProtonItem>,
    busy: String?,
    query: String,
    onQueryChange: (String) -> Unit,
    onOpen: (ProtonItem) -> Unit,
    onAdd: () -> Unit,
    onSetup: () -> Unit
) {
    var sortByModified by remember { mutableStateOf(VaultSession.sortByModifiedPref()) }
    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("offlinepass", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
            TextButton(onClick = onSetup) { Text("Setup") }
        }
        OutlinedTextField(
            value = query, onValueChange = onQueryChange,
            label = { Text("Search (site / user / email)") },
            singleLine = true, modifier = Modifier.fillMaxWidth()
        )
        val filtered = items.filter { it.matches(query) }
        Row(
            modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                if (query.isBlank()) "${items.size} entries" else "${filtered.size} of ${items.size} entries",
                style = MaterialTheme.typography.bodySmall
            )
            Spacer(Modifier.weight(1f))
            FilterChip(
                selected = sortByModified,
                onClick = {
                    sortByModified = !sortByModified
                    VaultSession.setSortByModifiedPref(sortByModified)
                },
                label = { Text(if (sortByModified) "Modified ↓" else "Name only") }
            )
        }
        if (busy != null) LinearProgressIndicator(modifier = Modifier.fillMaxWidth().padding(top = 8.dp))
        val sorted = if (sortByModified)
            filtered.sortedWith(compareBy({ it.displayName.lowercase() }, { -it.modifyTime }))
        else filtered.sortedBy { it.displayName.lowercase() }
        LazyColumn(modifier = Modifier.weight(1f).padding(top = 4.dp)) {
            items(sorted, key = { it.itemUuid }) { item ->
                ListItem(
                    headlineContent = { Text(item.displayName) },
                    supportingContent = {
                        Column {
                            Text(item.identity.ifBlank { "(no identity)" })
                            if (item.modifyTime > 0)
                                Text("Modified ${item.modifyTimeText}", style = MaterialTheme.typography.bodySmall)
                        }
                    },
                    modifier = Modifier.fillMaxWidth().clickable { onOpen(item) },
                    trailingContent = { Text(if (item.totpUri.isNotBlank()) "⏱" else "") }
                )
                HorizontalDivider()
            }
        }
        Button(onClick = onAdd, modifier = Modifier.fillMaxWidth()) { Text("Add entry") }
    }
}
