package com.offlinepass.app.crypto

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * THE SCREENLOCK SIGNER'S ACTIVE-SELECTION RULE (the pure core of
 * KeystoreSigner.activeAliasFor) — the matrix that makes the re-key
 * safe: the v2 key's MERE EXISTENCE never activates it; the switch =
 * the generation flag, set only after the re-key's validation; a dead
 * v2 (the flag set, the key gone) falls back to the legacy key instead
 * of locking the user out.
 */
class KeystoreSignerSelectionTest {

    private fun sel(flag: String?, v1: Boolean, v2: Boolean) =
        KeystoreSigner.activeAliasFor(flag, v1, v2)

    @Test
    fun `the validated flag switches to the v2`() {
        assertEquals(KeystoreSigner.ALIAS_V2, sel("v2", v1 = true, v2 = true))
        assertEquals(KeystoreSigner.ALIAS_V2, sel("v2", v1 = false, v2 = true))
    }

    @Test
    fun `the v2 existing WITHOUT the flag never activates — the legacy stays`() {
        // THE RE-KEY'S MID-STATE: the keygen done, the validation pending
        // or failed — the v1 remains the active signer (the rollback).
        assertEquals(KeystoreSigner.ALIAS_V1, sel(null, v1 = true, v2 = true))
        assertEquals(KeystoreSigner.ALIAS_V1, sel(null, v1 = true, v2 = false))
    }

    @Test
    fun `a dead v2 with the flag set falls back to the legacy key`() {
        // THE INVALIDATION CASE: the flag says v2, the keystore says the
        // v2 is gone (the biometric re-enroll's fail-closed) — the v1
        // signs; a flag with no key never locks the user out.
        assertEquals(KeystoreSigner.ALIAS_V1, sel("v2", v1 = true, v2 = false))
    }

    @Test
    fun `the fresh-install window — the v2 only — uses the v2`() {
        // The enroll's milliseconds: the keygen done, the validation in
        // flight, no legacy key exists — the v2 is the only key.
        assertEquals(KeystoreSigner.ALIAS_V2, sel(null, v1 = false, v2 = true))
    }

    @Test
    fun `no keys anywhere = no alias`() {
        assertEquals(null, sel(null, v1 = false, v2 = false))
        assertEquals(null, sel("v2", v1 = false, v2 = false))
    }

    @Test
    fun `an unknown flag value behaves as unflagged (the legacy first)`() {
        assertEquals(KeystoreSigner.ALIAS_V1, sel("garbage", v1 = true, v2 = true))
        assertEquals(KeystoreSigner.ALIAS_V1, sel("garbage", v1 = true, v2 = false))
    }
}
