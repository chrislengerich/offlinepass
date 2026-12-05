package com.offlinepass.app.crypto

import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPKeyPair
import org.bouncycastle.openpgp.PGPPrivateKey
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.operator.PublicKeyDataDecryptorFactory
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPairGeneratorProvider
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory
import java.io.ByteArrayInputStream
import java.util.Date

/**
 * The PQ recipient layer for the vault envelope: a SOFTWARE ML-KEM-768+X25519
 * composite key (RFC 9980 sec. 4, OpenPGP algorithm 35) that rides
 * `keys/encrypt/` alongside the card's DEC key — the harvest-now-decrypt-later
 * defense. The card's RSA-4096 stays a recipient (the hardware gate); the
 * ML-KEM layer makes the envelope's confidentiality survive an ECDLP break
 * for everything sealed AFTER the key was added.
 *
 * WHY A SOFTWARE KEY: no OpenPGP card holds ML-KEM, and the threat this
 * layer answers is REMOTE ciphertext capture, not device theft — the secret
 * half lives only on the phone, sealed under the AndroidKeyStore's AES key
 * (the SecretStore model: root + files yields ciphertext, not keys), and is
 * never synced. Decrypting with it needs no card, no PIN, no touch — it is
 * the redundancy that opens the envelope when the card is elsewhere, and it
 * is the layer that still opens history after a future crypto break.
 *
 * THE FORMAT: a v4 key (RFC 9980 sec. 3.5 permits ML-KEM-768+X25519 on v4;
 * every other PQ algorithm is v6-only) with a v3 PKESK + SEIPD v1 — the
 * exact envelope shape the app already emits for the card's RSA key, so the
 * save path, the merge rules, and gpg's ability to read the vault are
 * untouched. BC's own PGPRFC9980KeyPairTest pins the v4 round-trip on the
 * upstream side; [com.offlinepass.app.crypto.PqRecipientTest] pins ours.
 */
object PqRecipient {

    /** The OpenPGP algorithm id of the composite KEM (RFC 9980 sec. 4). */
    const val ALGORITHM: Int = org.bouncycastle.bcpg.PublicKeyAlgorithmTags.MLKEM768_X25519

    /** Generates a fresh v4 ML-KEM-768+X25519 recipient keypair. The public
     *  half goes to `keys/encrypt/<keyid>.pub.asc`; the secret half is
     *  sealed device-locally by the caller (never synced). */
    fun generateKeypair(): PGPKeyPair =
        // Rounded to the second — the fingerprint covers the creation time.
        BcPGPKeyPairGeneratorProvider()
            .get(PublicKeyPacket.VERSION_4, Date((System.currentTimeMillis() / 1000) * 1000))
            .generateMLKEM768X25519KeyPair()

    /** The armored record for the repo (`keys/encrypt/<keyid>.pub.asc`) —
     *  the same bare public-key-packet form the card recipient uses. */
    fun armoredPublicKey(key: PGPPublicKey): String =
        OpenPgpCardCrypto.armoredKey(key)

    /** The SECRET half as an unprotected secret-key packet (primary form —
     *  paired with the primary-form public packet the repo carries). The
     *  caller seals these bytes (SecretStore: the AndroidKeyStore AES)
     *  before they touch the disk; they are never synced. */
    fun secretKeyBytes(keyPair: PGPKeyPair): ByteArray {
        val digest = BcPGPDigestCalculatorProvider()
            .get(org.bouncycastle.bcpg.HashAlgorithmTags.SHA1)
        val sk = PGPSecretKey(
            keyPair.privateKey, keyPair.publicKey, digest,
            /* isPrimaryKey = */ true, /* keyEncryptor = */ null)
        return sk.encoded
    }

    /**
     * Rebuilds the SOFTWARE decryptor from the sealed secret packet + the
     * repo's public key record. THE PAIRING IS STRUCTURAL: the sealed
     * secret packet embeds its own public half, and the RFC 9980 key
     * combiner binds THAT (the decryptor never reads the passed-in
     * record) — a swapped or corrupted `keys/encrypt` record cannot steer
     * the software layer's KEK; the repo record is what the ENCRYPT side
     * reads, so its tampering is a repo-integrity question, not a
     * decrypt-safety one. BC's SecretKeyConsistency still runs at
     * [PGPSecretKey.extractPrivateKey] over the traditional (X25519) half
     * vs the packet's own embedded public — a corrupted secret fails
     * loudly here rather than decrypting into garbage.
     *
     * [publicKey] comes from `loadRecipientKeys` on the repo's armored
     * record (the same load the encrypt side uses) — one source of truth.
     */
    fun softwareDecryptor(secretPacketBytes: ByteArray, publicKey: PGPPublicKey): PublicKeyDataDecryptorFactory {
        val secret = org.bouncycastle.bcpg.BCPGInputStream(ByteArrayInputStream(secretPacketBytes))
            .readPacket() as org.bouncycastle.bcpg.SecretKeyPacket
        val sk = PGPSecretKey(secret, publicKey)
        // A null decryptor is the UNPROTECTED key's path (the packet's enc
        // algorithm is NULL — extractKeyData returns the raw material and
        // never consults the decryptor).
        val priv: PGPPrivateKey = sk.extractPrivateKey(
            BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build(null))
            ?: throw PGPException("the PQ recipient key is empty (a gutted secret packet?)")
        return BcPublicKeyDataDecryptorFactory(priv)
    }

    /** The sealed store's smoke check: the bytes must parse as a secret-key
     *  packet of OUR algorithm before the caller trusts them. */
    fun isOurSecretPacket(secretPacketBytes: ByteArray): Boolean = try {
        val packet = org.bouncycastle.bcpg.BCPGInputStream(ByteArrayInputStream(secretPacketBytes))
            .readPacket()
        packet is org.bouncycastle.bcpg.SecretKeyPacket &&
            packet.publicKeyPacket.algorithm == ALGORITHM
    } catch (e: Exception) {
        false
    }
}
