package com.offlinepass.app.vault

import org.json.JSONObject

/**
 * A paired paste target (Plan 2): a security-key credential whose public
 * ECDH key receives encrypted QRFT pastes from the Chrome extension.
 *
 * The record holds public data plus the extension's AES-GCM-wrapped seed —
 * the seed itself only exists inside the extension after a security-key
 * touch (WebAuthn PRF). `id` == `keyId` (SHA-256 of the public point, first
 * 8 bytes), which makes vault merges idempotent: re-pairing the same key
 * produces the same record.
 */
/**
 * A paired paste target (Plan 2): a security-key credential whose public
 * ECDH key receives encrypted QRFT pastes from the Chrome extension.
 *
 * The record holds public data plus the extension's AES-GCM-wrapped seed —
 * the seed itself only exists inside the extension after a security-key
 * touch (WebAuthn PRF). `id` == `keyId` (SHA-256 of the public point, first
 * 8 bytes), which makes vault merges idempotent: re-pairing the same key
 * produces the same record.
 *
 * THE PQ LAYER (protocol rev 3, optional — pre-hybrid records lack the
 * fields and stay fully functional): `pqPub` = the extension's ML-KEM-768
 * encapsulation key; `pqSeedIv`/`pqSeedCt` = the extension's ML-KEM seed
 * (d||z, 64 B) AES-GCM-wrapped under the SAME touch-gated seed KEK the
 * ECDH seed uses. Pastes wrap the CEK under the HYBRID of the two KEMs
 * (the v1 ECDH blob stays for old extensions; the hybrid blob is what a
 * current extension prefers), so a paste survives a P-256 break: the
 * confidentiality rests on ML-KEM alone, the ECDH share only widens the
 * combiner. Both halves ride the record → the vault backup (§6) carries
 * the PQ pairing state too.
 */
data class DeviceRecord(
    val id: String,
    val name: String,
    val credId: String,
    val pub: String,
    val keyId: String,
    val added: Long,
    val salt: String,
    val wrappedIv: String,
    val wrappedCt: String,
    val pqPub: String? = null,
    val pqSeedIv: String? = null,
    val pqSeedCt: String? = null
) {
    fun toJsonObject(): JSONObject = JSONObject()
        .put("id", id)
        .put("name", name)
        .put("credId", credId)
        .put("pub", pub)
        .put("keyId", keyId)
        .put("added", added)
        .put("salt", salt)
        .put("wrapped", JSONObject().put("iv", wrappedIv).put("ct", wrappedCt))
        .apply {
            if (pqPub != null) put("pqPub", pqPub)
            if (pqSeedIv != null && pqSeedCt != null)
                put("pqSeed", JSONObject().put("iv", pqSeedIv).put("ct", pqSeedCt))
        }

    companion object {
        /** Payload `type` marker for pairing records flowing via QRFT. */
        const val PAYLOAD_TYPE = "offlinepass-device"

        fun fromJson(o: JSONObject): DeviceRecord? {
            val wrapped = o.optJSONObject("wrapped") ?: return null
            val keyId = o.optString("keyId", "")
            if (keyId.isEmpty()) return null
            val pqSeed = o.optJSONObject("pqSeed")
            return DeviceRecord(
                id = o.optString("id", keyId),
                name = o.optString("name", ""),
                credId = o.optString("credId", ""),
                pub = o.optString("pub", ""),
                keyId = keyId,
                added = o.optLong("added", 0),
                salt = o.optString("salt", ""),
                wrappedIv = wrapped.optString("iv", ""),
                wrappedCt = wrapped.optString("ct", ""),
                pqPub = o.optString("pqPub", "").ifEmpty { null },
                pqSeedIv = pqSeed?.optString("iv", "")?.ifEmpty { null },
                pqSeedCt = pqSeed?.optString("ct", "")?.ifEmpty { null }
            )
        }

        /**
         * The pairing QRFT payload the extension emits:
         * `{"type":"offlinepass-device","device":{...}}`. Returns null for
         * anything else (item exports, envelopes, wrapped pastes).
         */
        fun fromPayload(raw: String): DeviceRecord? = runCatching {
            val obj = JSONObject(raw.trim())
            if (obj.optString("type") != PAYLOAD_TYPE) return@runCatching null
            fromJson(obj.getJSONObject("device"))
        }.getOrNull()
    }
}
