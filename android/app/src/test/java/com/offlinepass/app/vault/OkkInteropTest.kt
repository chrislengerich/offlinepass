package com.offlinepass.app.vault

import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import com.offlinepass.app.crypto.OpenPgpCardCrypto
import org.bouncycastle.openpgp.PGPPublicKeyRingCollection
import org.bouncycastle.openpgp.PGPSignatureList
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

/**
 * THE OPENKEYCHAIN INTEROP CONTRACT, in software.
 *
 * OpenKeyChain speaks the gpg-compatible OpenPGP wire — the same wire
 * desktop gpg produces — so the OKK paths' BC-1.88 sensitivity is
 * testable without OpenKeyChain itself: every fixture here was produced
 * by desktop gpg, and the app's BC-1.88 readers must open them exactly
 * as they did on BC 1.87. The OKK-specific plumbing (the AIDL intents,
 * the API round-trips) stays out of scope; the WIRE is what the BC
 * upgrade put at risk.
 *
 * Fixtures (test/resources/openpgp, all gpg-generated):
 *  - fixture-pub/sec — an RSA-2048 keypair, keyid 1EA759B8783363D8
 *  - fixture-enc.gpg — an SEIPD-v1 envelope to that key (the MDC form)
 *  - fixture-enc-zlib.gpg / fixture-enc-two.gpg — the compression and
 *    the multi-recipient variants
 *  - okk-pub.asc + okk-detached-sig.asc + okk-signed-payload.txt — a
 *    gpg-made detached signature over a fixed payload (the sign-verify
 *    direction)
 */
class OkkInteropTest {

    private fun fixture(name: String): ByteArray =
        javaClass.classLoader!!.getResourceAsStream("openpgp/$name")!!.readBytes()

    /** The fixture secret's private key — the OKK decrypt's BC side. */
    private fun fixturePrivateKey(): org.bouncycastle.openpgp.PGPPrivateKey {
        val sec = org.bouncycastle.openpgp.PGPSecretKeyRingCollection(
            PGPUtil.getDecoderStream(ByteArrayInputStream(fixture("fixture-sec.asc"))),
            JcaKeyFingerprintCalculator())
        val ring = sec.keyRings.next()
        val encSub = ring.secretKeys.asSequence()
            .firstOrNull { it.publicKey.isEncryptionKey }
            ?: ring.secretKeys.next()
        // The fixture's key was generated without a passphrase — a null
        // decryptor is the unprotected key's path.
        return encSub.extractPrivateKey(
            BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build(null))
    }

    private fun fixtureKeyEncryptionKey(): org.bouncycastle.openpgp.PGPPublicKey {
        val pub = org.bouncycastle.openpgp.PGPPublicKeyRingCollection(
            PGPUtil.getDecoderStream(ByteArrayInputStream(fixture("fixture-pub.asc"))),
            JcaKeyFingerprintCalculator())
        val ring = pub.keyRings.next()
        return ring.publicKeys.asSequence()
            .first { it.isEncryptionKey }
    }

    private fun encryptedList(msg: ByteArray): org.bouncycastle.openpgp.PGPEncryptedDataList =
        org.bouncycastle.openpgp.PGPObjectFactory(
            PGPUtil.getDecoderStream(ByteArrayInputStream(msg)),
            JcaKeyFingerprintCalculator()).nextObject()
            as org.bouncycastle.openpgp.PGPEncryptedDataList

    @Test
    fun `the gpg-made envelope decrypts through the pinned BC`() {
        val factory = BcPublicKeyDataDecryptorFactory(fixturePrivateKey())
        val pd = encryptedList(fixture("fixture-enc.gpg")).publicKeyEncryptedDatas.first()
        val sessionKey = pd.getSessionKey(factory)
        val plain = OpenPgpCardCrypto.unpack(
            pd.getDataStream(org.bouncycastle.openpgp.operator.bc.BcSessionKeyDataDecryptorFactory(sessionKey)))
        assertTrue("the gpg envelope's plaintext parses as the literal data",
            plain.isNotEmpty())
        assertTrue("the MDC verified (no exception) — the integrity check passed", pd.verify())
    }

    @Test
    fun `the gpg-made zlib and two-recipient variants decrypt too`() {
        for (name in listOf("fixture-enc-zlib.gpg", "fixture-enc-two.gpg")) {
            val factory = BcPublicKeyDataDecryptorFactory(fixturePrivateKey())
            val pd = encryptedList(fixture(name)).publicKeyEncryptedDatas
                .firstOrNull { it.keyID == fixtureKeyEncryptionKey().keyID }
                ?: throw AssertionError("$name: no PKESK for the fixture key")
            val sessionKey = pd.getSessionKey(factory)
            val plain = OpenPgpCardCrypto.unpack(
                pd.getDataStream(org.bouncycastle.openpgp.operator.bc.BcSessionKeyDataDecryptorFactory(sessionKey)))
            assertTrue("$name: the plaintext parses non-empty", plain.isNotEmpty())
            assertTrue("$name: the MDC verified", pd.verify())
        }
    }

    @Test
    fun `the app's encrypt output is readable back and by the wire rules`() {
        // THE ENCRYPT-FOR-OKK DIRECTION: the app seals to the OKK-held
        // keys (the fixture pub through the app's recipient loader), and
        // the result must re-open through BC — the same wire OKK/gpg read.
        val recipients = OpenPgpCardCrypto.loadRecipientKeys(fixture("fixture-pub.asc"))
        val plain = "the okk-interop seal round-trip".toByteArray()
        val sealed = OpenPgpCardCrypto.encryptToBytes(plain, "state/10.gpg", recipients)
        val factory = BcPublicKeyDataDecryptorFactory(fixturePrivateKey())
        val pd = encryptedList(sealed).publicKeyEncryptedDatas
            .first { it.keyID == fixtureKeyEncryptionKey().keyID }
        val sessionKey = pd.getSessionKey(factory)
        val recovered = OpenPgpCardCrypto.unpack(
            pd.getDataStream(org.bouncycastle.openpgp.operator.bc.BcSessionKeyDataDecryptorFactory(sessionKey)))
        assertArrayEquals(plain, recovered)
        assertTrue(pd.verify())
    }

    @Test
    fun `a gpg-made detached signature verifies through the pinned BC`() {
        // THE SIGN-VERIFY DIRECTION: the OKK signs commits as gpg-style
        // detached signatures; BC 1.88's verifier must accept them.
        val pub = org.bouncycastle.openpgp.PGPPublicKeyRingCollection(
            PGPUtil.getDecoderStream(ByteArrayInputStream(fixture("okk-pub.asc"))),
            JcaKeyFingerprintCalculator())
        val list = org.bouncycastle.openpgp.PGPObjectFactory(
            PGPUtil.getDecoderStream(ByteArrayInputStream(fixture("okk-detached-sig.asc"))),
            org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator())
            .nextObject() as PGPSignatureList
        val s = list.get(0)
        val pubKey = pub.getPublicKey(s.keyID)
            ?: throw AssertionError("the sig's keyid is not in the fixture pub")
        s.init(org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider(), pubKey)
        s.update(fixture("okk-signed-payload.txt"))
        assertTrue("the gpg-made signature verifies under BC 1.88", s.verify())
    }

    @Test
    fun `the okk pub fixture's encryption subkey loads through the app's loader`() {
        // The repo's keys/encrypt records = OKK-held keys' exports — the
        // app's loader must accept them on the pinned BC (the seal path).
        val recipients = OpenPgpCardCrypto.loadRecipientKeys(fixture("fixture-pub.asc"))
        assertTrue("the loader finds the encryption key", recipients.isNotEmpty())
        assertEquals(PublicKeyAlgorithmTags.RSA_GENERAL, recipients.first().algorithm)
        assertTrue(recipients.first().isEncryptionKey)
    }

    private val org.bouncycastle.openpgp.PGPEncryptedDataList.publicKeyEncryptedDatas
        get() = (0 until size()).map { get(it) }
            .filterIsInstance<org.bouncycastle.openpgp.PGPPublicKeyEncryptedData>()
}
