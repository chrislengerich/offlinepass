package com.offlinepass.app.crypto

import org.bouncycastle.bcpg.PublicKeyEncSessionPacket
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.bouncycastle.openpgp.PGPException

/**
 * THE PQ CARD'S DECRYPT CONTRACT, proven without hardware (the same trick
 * EcdhDecryptTest uses: BC's own decryptor = the card's reference
 * implementation of the on-card math).
 *
 * A PQ-capable card's DEC slot holds an ML-KEM composite key (RFC 9980):
 * the card receives the PKESK's algorithm-specific field VERBATIM
 * (`ecdhCipherText || mlkemCiphertext || sizeOctet [| symAlgOctet] ||
 * wrappedKey` — a size octet, NOT an MPI bit-length prefix, so the app's
 * mpiValue normalization must NOT touch it), performs the decapsulation +
 * the ECDH + the key combiner internally, and returns the plain session
 * data. This file pins the app's pipeline: the field extraction, the
 * verbatim pass-through, and the round-trip through the multi-recipient
 * dispatch.
 */
class CompositeCardDecryptTest {

    /** The app's exact envelope construction (the AES-256 SEIPD). */
    private fun encrypt(recipients: List<org.bouncycastle.openpgp.PGPPublicKey>,
                        plain: ByteArray): ByteArray =
        OpenPgpCardCrypto.encryptToBytes(plain, "test", recipients)

    @Test
    fun `the composite PKESK parses to the RFC 9980 field shape`() {
        val kp = PqRecipient.generateKeypair()
        val msg = encrypt(listOf(kp.publicKey), "the composite field".toByteArray())

        val field = OpenPgpCardCrypto.pkeskAlgorithmSpecific(msg, kp.publicKey.keyID)
        assertTrue("the PKESK naming the composite key is found", field != null)
        assertEquals("algorithm 35", PublicKeyAlgorithmTags.MLKEM768_X25519, field!!.algorithm)
        assertEquals("a v4 key ⇒ a v3 PKESK", PublicKeyEncSessionPacket.VERSION_3, field.pkeskVersion)
        // THE FIELD SHAPE (v3 PKESK): ecdhCipherText (32) || mlkemCiphertext
        // (1088) || sizeOctet (1) || symAlgOctet (1) || wrappedKey (40 —
        // the AES-256 key wrap's output carries the 8-byte integrity IV).
        assertEquals(32 + 1088 + 1 + 1 + 40, field.field.size)
    }

    @Test
    fun `the composite decrypt routes the field to the card verbatim and opens`() {
        val kp = PqRecipient.generateKeypair()
        val plain = "the composite card round-trip plaintext".toByteArray()
        val msg = encrypt(listOf(kp.publicKey), plain)

        val seen = arrayOfNulls<ByteArray>(1)
        // THE FAKE CARD: BC's reference implementation of what the card's
        // PSO:DEC does with the composite field — the decapsulation + the
        // ECDH + the combiner, the plain session data out.
        val fakeCard: suspend (ByteArray) -> ByteArray = { raw ->
            seen[0] = raw
            org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory(kp.privateKey)
                .recoverSessionData(PublicKeyAlgorithmTags.MLKEM768_X25519, arrayOf(raw), 3)
        }
        val recovered = kotlinx.coroutines.runBlocking {
            OpenPgpCardCrypto.decrypt(msg, LongArray(0), fakeCard)
        }
        assertArrayEquals(plain, recovered)
        // THE VERBATIM CHECK: the card received the field byte-exactly —
        // the mpiValue normalization never touched it.
        val field = OpenPgpCardCrypto.pkeskAlgorithmSpecific(msg, kp.publicKey.keyID)!!
        assertArrayEquals(field.field, seen[0])
    }

    @Test
    fun `a corrupted composite field fails the card op cleanly`() {
        val kp = PqRecipient.generateKeypair()
        val msg = encrypt(listOf(kp.publicKey), "sealed".toByteArray())
        val corrupted: suspend (ByteArray) -> ByteArray = { raw ->
            val broken = raw.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
            org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory(kp.privateKey)
                .recoverSessionData(PublicKeyAlgorithmTags.MLKEM768_X25519, arrayOf(broken), 3)
        }
        try {
            kotlinx.coroutines.runBlocking {
                OpenPgpCardCrypto.decrypt(msg, LongArray(0), corrupted)
            }
            fail("a corrupted composite field must fail the decrypt")
        } catch (e: PGPException) {
            assertTrue("the failure names the recipient(s): ${e.message}",
                e.message!!.contains("recipient"))
        }
    }
}
