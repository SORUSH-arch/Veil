package dev.veil.android.platform

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

@Serializable
data class StateSnapshot(
    val originalTimezone: String? = null,
    val originalAutoTimeZone: Boolean? = null,
    val originalLocationMode: Int? = null,
    val originalPrivateDnsMode: String? = null,
    val originalPrivateDnsSpecifier: String? = null,
    val originalWifiScanAlways: Boolean? = null,
    val originalBleScanAlways: Boolean? = null,
    val originalAlwaysOnLockdown: Boolean? = null,
    val hostsModified: Boolean = false,
    val hostsTargetPath: String? = null,
    val killSwitchApplied: Boolean = false,
    val ipv6GuardApplied: Boolean = false,
    val webrtcBlockApplied: Boolean = false
)

/**
 * Atomic disk-backed snapshot of pre-Veil OS state for guaranteed Restore Defaults & crash recovery.
 */
class StateSnapshotStore(private val file: File) {
    private val json = Json {
        prettyPrint = true
        encodeDefaults = true
        ignoreUnknownKeys = true
    }

    @Synchronized
    fun load(): StateSnapshot {
        if (!file.isFile) return StateSnapshot()
        return runCatching {
            json.decodeFromString<StateSnapshot>(file.readText(Charsets.UTF_8))
        }.getOrDefault(StateSnapshot())
    }

    @Synchronized
    fun update(transform: (StateSnapshot) -> StateSnapshot): StateSnapshot {
        val next = transform(load())
        save(next)
        return next
    }

    @Synchronized
    fun save(snapshot: StateSnapshot) {
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, ".${file.name}.tmp")
        try {
            tmp.writeText(json.encodeToString(snapshot) + "\n", Charsets.UTF_8)
            if (!tmp.renameTo(file)) {
                file.writeText(json.encodeToString(snapshot) + "\n", Charsets.UTF_8)
                tmp.delete()
            }
        } catch (t: Throwable) {
            tmp.delete()
            throw t
        }
    }

    @Synchronized
    fun clear() {
        if (file.exists()) file.delete()
    }
}
