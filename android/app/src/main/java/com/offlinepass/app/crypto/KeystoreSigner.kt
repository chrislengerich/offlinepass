package com.offlinepass.app.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.util.Base64

/**
 * The screenlock commit signer: an AndroidKeyStore key that cannot leave
 * the device and requires the screen lock (biometric or device
 * credential) for EVERY signature. This is the ALTERNATIVE to the
 * OpenKeyChain commit signer — enrolling it means commits are authorized
 * by this device's screen lock and the OpenKeyChain signing interaction
 * is not used at all.
 *
 * The public half is published into the repo (keys/keystore-signer.pub)
 * so any client can verify revisions without access to this device. The
 * private half is per-device: a newly enrolled device publishes its own
 * key (git history keeps the old ones for verifying older revisions).
 *
 * THE ALGORITHM GENERATIONS:
 *  - v1 (ALIAS_V1): EC NIST P-256, SHA256withECDSA — the legacy generation.
 *    Existing deployments keep signing with it; `re-key` removes it.
 *  - v2 (ALIAS_V2): **RSA-2048**, PSS (SHA-384) + PKCS#1 (SHA-256)
 *    signature paddings, PKCS#1 encryption — the current keygen target.
 *    RSA survives an ECDLP break (the audit's threat model) where the
 *    NIST curve does not. StrongBox-backed when the device declares the
 *    feature (the SE), TEE-backed otherwise — the KeyMint spec mandates
 *    exactly RSA-2048 on StrongBox (3072/4096 rejected live:
 *    UNSUPPORTED_KEY_SIZE), so 2048 is THE size, not a compromise.
 *
 * THE DORMANT ROLES: the v2 key is BORN with
 * `SIGN | VERIFY | ENCRYPT | DECRYPT` and both signature paddings (PSS
 * for the commit signature, PKCS#1 because the SSH `rsa-sha2-*` schemes
 * are RSASSA-PKCS1-v1_5) plus the PKCS#1 encryption padding (an OpenPGP
 * PKESK block is a valid type-2 PKCS#1 blob — the TEE unpads it to the
 * `M` the decryptor factory already handles). Keystore purposes are
 * IMMUTABLE after keygen, so the enc/dec capability is authorized now
 * and stays DORMANT — nothing wires a decrypt path to it yet; the
 * AES-256 seal scheme and the vault's recipient set are unchanged.
 *
 * The per-op gate: every signature needs a fresh screen-lock interaction
 * (BiometricPrompt CryptoObject — [prepare]/[finish]); enrolling a new
 * biometric invalidates the key (the fail-closed default — deliberately
 * NOT relaxed like the seal key's).
 */
object KeystoreSigner {

    /** The legacy EC P-256 generation — current deployments keep it. */
    const val ALIAS_V1 = "offlinepass-commit-signer"
    /** The RSA-2048 generation — the keygen target for NEW enrollments. */
    const val ALIAS_V2 = "offlinepass-commit-signer-v2"
    /** The ACTIVE generation's alias (v2 preferred; v1 = the legacy). */
    val ALIAS: String get() = activeAlias() ?: ALIAS_V2
    const val PUB_FILE_NAME = "keystore-signer.pub"

    private const val ANDROID_KEYSTORE = "AndroidKeyStore"

    /** The ACTIVE key's JCA algorithm ("RSA" or "EC"), null = no key. */
    fun activeAlgorithm(): String? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val alias = activeAlias(ks) ?: return null
        return runCatching { ks.getCertificate(alias).publicKey.algorithm }.getOrNull()
    }

    /** The active alias: v2 (RSA) when present, else v1 (the legacy EC). */
    private fun activeAlias(ks: KeyStore? = null): String? {
        val store = ks ?: KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return when {
            store.containsAlias(ALIAS_V2) -> ALIAS_V2
            store.containsAlias(ALIAS_V1) -> ALIAS_V1
            else -> null
        }
    }

    fun hasKey(): Boolean = runCatching {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        ks.containsAlias(ALIAS_V1) || ks.containsAlias(ALIAS_V2)
    }.getOrDefault(false)

    /** True when the ACTIVE key is the v2 RSA generation (the UI's label). */
    fun isRsaV2(): Boolean = activeAlgorithm() == "RSA"

    /** Deletes the signing key — the un-enroll migration's last step
     *  (auth and signing must not rely on it afterwards). BOTH
     *  generations go: a v1 re-key to v2 must not leave the EC key
     *  behind, and the reverse order keeps the removal complete too. */
    fun removeKey() {
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(ALIAS_V1)) ks.deleteEntry(ALIAS_V1)
            if (ks.containsAlias(ALIAS_V2)) ks.deleteEntry(ALIAS_V2)
        }
    }

    /**
     * Generates the signing key (idempotent). A v1 EC key keeps the
     * deployment on the legacy generation until the enroll's RE-KEY path
     * runs ([generateV2] directly — the v1 key is RETAINED, never
     * deleted, so a re-key is rollback-able); with NO key present the v2
     * RSA-2048 is generated. Per-operation auth: every signature needs a
     * fresh screen-lock interaction; enrolling a new biometric
     * invalidates the key (the fail-closed default).
     *
     * [appContext] drives the StrongBox feature probe (null = the probe
     * is skipped and the key lands TEE-backed).
     */
    fun ensureKey(appContext: android.content.Context? = null) {
        if (hasKey()) return
        generateV2(appContext)
    }

    /**
     * Generates the v2 RSA-2048 key UNCONDITIONALLY (the re-key path: the
     * legacy v1 EC key stays in the keystore untouched — the active
     * alias prefers v2 the moment this returns, and the old key remains
     * as the rollback). The StrongBox probe + the paddings/digests are
     * declared at keygen (the purposes are immutable after).
     *
     * [appContext] drives the StrongBox feature probe (null = the probe
     * is skipped and the key lands TEE-backed).
     */
    fun generateV2(appContext: android.content.Context? = null) {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            ALIAS_V2,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
                or KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            // THE KEYMINT STRONGBOX CEILING: RSA-2048 is the only size the
            // StrongBox spec mandates (3072/4096 rejected live).
            .setKeySize(2048)
            // RSA keys MUST declare their signature paddings + digests at
            // GENERATION — a key without them fails every sign with
            // INCOMPATIBLE_PADDING_MODE (measured). PSS = the commit
            // signature; PKCS1 = the ssh-rsa-style schemes.
            .setSignaturePaddings(
                KeyProperties.SIGNATURE_PADDING_RSA_PSS,
                KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            .setDigests(
                KeyProperties.DIGEST_SHA384,
                KeyProperties.DIGEST_SHA256)
            // THE DORMANT ENCRYPT/DECRYPT ROLE: an OpenPGP PKESK block is
            // a valid PKCS#1 type-2 blob; the TEE unpads it to the M the
            // decryptor factory handles. Nothing wires it yet — the
            // purpose is born here because keystore purposes are
            // immutable after keygen.
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= 30) {
            // Biometric OR device credential, per operation.
            spec.setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_DEVICE_CREDENTIAL or KeyProperties.AUTH_BIOMETRIC_STRONG
            )
        } else {
            // Per-operation (validity -1); pre-30 crypto auth is
            // biometric-strong only — the device-credential fallback for
            // crypto ops arrives with API 30.
            spec.setUserAuthenticationValidityDurationSeconds(-1)
        }
        // StrongBox (the secure element) when the device declares it —
        // the SE, not just the TEE. No fallback ladder: a rejected keygen
        // surfaces at enroll time (the caller names it).
        if (Build.VERSION.SDK_INT >= 28 && appContext != null &&
            appContext.packageManager.hasSystemFeature(
                "android.hardware.strongbox_keystore")
        ) {
            spec.setIsStrongBoxBacked(true)
        }
        gen.initialize(spec.build())
        gen.generateKeyPair()
    }

    /** Public key as SPKI PEM — verification needs no auth, on any device. */
    fun publicKeyPem(): String {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val cert = ks.getCertificate(ALIAS)
            ?: throw IllegalStateException("Keystore signer key not generated yet")
        val b64 = Base64.getMimeEncoder(64, "\n".toByteArray())
            .encodeToString(cert.publicKey.encoded)
        return "-----BEGIN PUBLIC KEY-----\n$b64\n-----END PUBLIC KEY-----\n"
    }

    /** The public key as an OpenSSH line — the form GitHub takes; used
     *  for the repo's authorized-keys registry. The ALGORITHM follows the
     *  active generation: EC → `ecdsa-sha2-nistp256`, RSA (v2) →
     *  `ssh-rsa` (the wire blob = string("ssh-rsa") + mpint(e) + mpint(n);
     *  the SIGNATURES ride rsa-sha2-256/512, which GitHub accepts and the
     *  JSch stack negotiates). */
    fun publicKeySshLine(comment: String): String? = runCatching {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val pub = ks.getCertificate(ALIAS).publicKey
        fun sshString(b: ByteArray): ByteArray {
            val out = ByteArray(4 + b.size)
            out[0] = ((b.size ushr 24) and 0xFF).toByte()
            out[1] = ((b.size ushr 16) and 0xFF).toByte()
            out[2] = ((b.size ushr 8) and 0xFF).toByte()
            out[3] = (b.size and 0xFF).toByte()
            b.copyInto(out, 4)
            return out
        }
        fun mpint(v: java.math.BigInteger): ByteArray {
            val raw = v.toByteArray() // two's complement: may carry a leading 0
            return raw
        }
        if (pub.algorithm == "RSA") {
            val rsa = pub as java.security.interfaces.RSAPublicKey
            val blob = sshString("ssh-rsa".toByteArray()) +
                sshString(mpint(rsa.publicExponent)) +
                sshString(mpint(rsa.modulus))
            "ssh-rsa " + java.util.Base64.getEncoder().encodeToString(blob) +
                " " + comment
        } else {
            val ec = pub as java.security.interfaces.ECPublicKey
            val w = ec.w
            // The uncompressed point: 0x04 || X || Y (fixed 32-byte halves).
            fun fixed32(v: java.math.BigInteger): ByteArray {
                val raw = v.toByteArray()
                val stripped = if (raw.size > 1 && raw[0] == 0.toByte()) raw.copyOfRange(1, raw.size) else raw
                return ByteArray(32 - stripped.size) + stripped
            }
            val point = byteArrayOf(4) + fixed32(w.affineX) + fixed32(w.affineY)
            val curve = "nistp256".toByteArray()
            val blob = sshString("ecdsa-sha2-nistp256".toByteArray()) +
                sshString(curve) + sshString(point)
            "ecdsa-sha2-nistp256 " + java.util.Base64.getEncoder().encodeToString(blob) +
                " " + comment
        }
    }.getOrNull()

    /** Short identifier for UI display (first 16 hex of the SPKI hash). */
    fun publicKeyFingerprint(): String = runCatching {
        val t0 = android.os.SystemClock.elapsedRealtime()
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        val fp = "%064x".format(java.math.BigInteger(1, digest.digest(ks.getCertificate(ALIAS).publicKey.encoded)))
            .take(16)
        android.util.Log.i("SetupTiming", "keyFingerprint=${android.os.SystemClock.elapsedRealtime() - t0}ms")
        fp
    }.getOrDefault("(not generated)")

    /** Prepares a signature over [bytes]. With per-operation auth the
     *  caller presents this Signature to BiometricPrompt as a CryptoObject
     *  and completes with [finish] after authentication. The scheme
     *  follows the active generation: the v2 RSA signs
     *  `SHA384withRSA/PSS` (the paddings the key was born with — a
     *  mismatched scheme dies with INCOMPATIBLE_PADDING_MODE), the
     *  legacy v1 EC signs `SHA256withECDSA`. */
    fun prepare(bytes: ByteArray): Signature {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val entry = ks.getEntry(ALIAS, null) as KeyStore.PrivateKeyEntry
        val scheme = if (entry.privateKey.algorithm == "RSA") "SHA384withRSA/PSS"
        else "SHA256withECDSA"
        return Signature.getInstance(scheme).apply {
            initSign(entry.privateKey)
            update(bytes)
        }
    }

    /** Completes the signature — only succeeds once the screen-lock
     *  interaction has authorized this exact operation. */
    fun finish(signature: Signature): ByteArray = signature.sign()
}
