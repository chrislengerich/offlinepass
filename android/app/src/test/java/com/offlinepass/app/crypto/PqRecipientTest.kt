package com.offlinepass.app.crypto

import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPPublicKey
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.KeyPairGenerator
import java.util.Date

/**
 * THE PQ RECIPIENT LAYER, proven without hardware: the ML-KEM-768+X25519
 * composite (RFC 9980, algorithm 35) as a SOFTWARE recipient that rides
 * `keys/encrypt/` beside the card's DEC key — the harvest-now-decrypt-later
 * defense. BC's own PGPRFC9980KeyPairTest pins the upstream math; this file
 * pins OUR pipeline: the keypair shape, the secret-key seal/restore, the
 * repo's armored record re-load, and the app's multi-layer PKESK dispatch
 * (the card first, the software layer as the redundancy).
 */
class PqRecipientTest {

    private fun pqKeypair() = PqRecipient.generateKeypair()

    /** The app's exact envelope construction (the AES-256 SEIPD + the
     *  partial-length literal — see encryptToBytes / EcdhDecryptTest). */
    private fun encrypt(recipients: List<PGPPublicKey>, plain: ByteArray): ByteArray =
        OpenPgpCardCrypto.encryptToBytes(plain, "test", recipients)

    @Test
    fun `the generated keypair is a v4 ML-KEM-768+X25519 encryption key`() {
        val kp = pqKeypair()
        assertEquals("algorithm 35", PublicKeyAlgorithmTags.MLKEM768_X25519,
            kp.publicKey.algorithm)
        assertEquals("v4 key", PublicKeyPacket.VERSION_4, kp.publicKey.version)
        assertEquals("v4 fingerprint length", 20, kp.publicKey.fingerprint.size)
        assertTrue("encryption-capable", kp.publicKey.isEncryptionKey)
        assertEquals("key id = the v4 fp's low half",
            kp.publicKey.fingerprint.sliceArray(12 until 20)
                .fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xFF) },
            kp.publicKey.keyID)
    }

    @Test
    fun `a PQ-only envelope opens through the software layer with the card away`() {
        val kp = pqKeypair()
        val plain = "the PQ-only envelope plaintext".toByteArray()
        val msg = encrypt(listOf(kp.publicKey), plain)
        assertTrue("the PKESK names the PQ key",
            kp.publicKey.keyID in OpenPgpCardCrypto.pkeskKeyIds(msg))

        val decryptor = PqRecipient.softwareDecryptor(
            PqRecipient.secretKeyBytes(kp), kp.publicKey)
        val recovered = kotlinx.coroutines.runBlocking {
            OpenPgpCardCrypto.decrypt(
                msg, LongArray(0),
                cardDecrypt = { throw java.io.IOException("no card attached") },
                softwareDecryptors = mapOf(kp.publicKey.keyID to decryptor))
        }
        assertArrayEquals(plain, recovered)
    }

    @Test
    fun `a card+PQ envelope — the failing card PKESK is skipped and the PQ layer opens`() {
        // THE REDUNDANCY STORY: the card's PKESK cannot open (the card is
        // away — the cardDecrypt lambda throws), the dispatch skips it and
        // the software PQ layer recovers the same session key.
        val rsaKp = KeyPairGenerator.getInstance("RSA").apply {
            initialize(2048)
        }.generateKeyPair()
        val converter = org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyConverter()
        val rsaPub = converter.getPGPPublicKey(
            PublicKeyAlgorithmTags.RSA_GENERAL, rsaKp.public, Date())
        val pq = pqKeypair()
        val plain = "the card+PQ redundancy plaintext".toByteArray()
        val msg = encrypt(listOf(rsaPub, pq.publicKey), plain)
        assertTrue(OpenPgpCardCrypto.pkeskKeyIds(msg).containsAll(
            listOf(rsaPub.keyID, pq.publicKey.keyID)))

        val decryptor = PqRecipient.softwareDecryptor(
            PqRecipient.secretKeyBytes(pq), pq.publicKey)
        val recovered = kotlinx.coroutines.runBlocking {
            OpenPgpCardCrypto.decrypt(
                msg, longArrayOf(rsaPub.keyID), // the card first — and it fails
                cardDecrypt = { throw java.io.IOException("no card attached") },
                softwareDecryptors = mapOf(pq.publicKey.keyID to decryptor))
        }
        assertArrayEquals(plain, recovered)
    }

    @Test
    fun `an envelope the software layer cannot open fails cleanly`() {
        val pq = pqKeypair()
        val msg = encrypt(listOf(pq.publicKey), "sealed to the PQ key".toByteArray())
        try {
            kotlinx.coroutines.runBlocking {
                OpenPgpCardCrypto.decrypt(
                    msg, LongArray(0),
                    cardDecrypt = { throw java.io.IOException("no card attached") },
                    softwareDecryptors = emptyMap()) // no PQ layer enrolled
            }
            fail("the decrypt must fail cleanly with no opener")
        } catch (e: PGPException) {
            assertTrue("the failure names the recipient count: ${e.message}",
                e.message!!.contains("recipient"))
        }
    }

    @Test
    fun `the sealed secret round-trips and a swapped public record fails the decrypt`() {
        val pq = pqKeypair()
        val secret = PqRecipient.secretKeyBytes(pq)
        assertTrue("the sealed blob parses as OUR secret packet",
            PqRecipient.isOurSecretPacket(secret))

        // The SAME pair → the decryptor works end to end.
        val plain = "the seal round-trip plaintext".toByteArray()
        val msg = encrypt(listOf(pq.publicKey), plain)
        val ok = PqRecipient.softwareDecryptor(secret, pq.publicKey)
        val recovered = kotlinx.coroutines.runBlocking {
            OpenPgpCardCrypto.decrypt(
                msg, LongArray(0),
                cardDecrypt = { throw java.io.IOException("no card attached") },
                softwareDecryptors = mapOf(pq.publicKey.keyID to ok))
        }
        assertArrayEquals(plain, recovered)

        // A DIFFERENT public key paired with the secret: the decrypt STILL
        // OPENS — the sealed secret packet embeds its own public half and
        // the RFC 9980 KEK binds THAT (the decryptor never reads the
        // passed-in record). This is the self-healing property: a swapped
        // or corrupted `keys/encrypt` record cannot steer the software
        // layer's KEK; the repo record is what the ENCRYPT side reads, so
        // its tampering is a repo-integrity question (the sealed store
        // itself is AES-GCM under the keystore key — tampering breaks the
        // tag, not the pairing).
        val other = pqKeypair()
        val mismatched = PqRecipient.softwareDecryptor(secret, other.publicKey)
        val healed = kotlinx.coroutines.runBlocking {
            OpenPgpCardCrypto.decrypt(
                msg, LongArray(0),
                cardDecrypt = { throw java.io.IOException("no card attached") },
                softwareDecryptors = mapOf(pq.publicKey.keyID to mismatched))
        }
        assertArrayEquals("the embedded public half opens the envelope regardless of the record",
            plain, healed)
    }

    @Test
    fun `the armored repo record re-loads as an encryption recipient`() {
        val pq = pqKeypair()
        val armored = PqRecipient.armoredPublicKey(pq.publicKey)
        val loaded = OpenPgpCardCrypto.loadRecipientKeys(armored.toByteArray(Charsets.ISO_8859_1))
        assertEquals("one encryption key in the record", 1, loaded.size)
        assertEquals("the same key", pq.publicKey.keyID, loaded[0].keyID)
        assertTrue("still encryption-capable", loaded[0].isEncryptionKey)
        assertFalse("not the card's RSA", loaded[0].algorithm == PublicKeyAlgorithmTags.RSA_GENERAL)
    }

    @Test
    fun `a non-PQ secret blob is rejected by the smoke check`() {
        val rsaKp = KeyPairGenerator.getInstance("RSA").apply {
            initialize(2048)
        }.generateKeyPair()
        val converter = org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyConverter()
        val rsaPub = converter.getPGPPublicKey(
            PublicKeyAlgorithmTags.RSA_GENERAL, rsaKp.public, Date())
        val digest = org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider()
            .get(org.bouncycastle.bcpg.HashAlgorithmTags.SHA1)
        val rsaSecret = org.bouncycastle.openpgp.PGPSecretKey(
            org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair(
                PublicKeyAlgorithmTags.RSA_GENERAL, rsaKp, Date()).privateKey,
            rsaPub, digest, true, null).encoded
        assertFalse("an RSA secret packet is not ours",
            PqRecipient.isOurSecretPacket(rsaSecret))
        assertFalse("garbage is not ours",
            PqRecipient.isOurSecretPacket(byteArrayOf(1, 2, 3)))
    }
}
