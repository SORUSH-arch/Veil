package dev.veil.android.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Bounded in-memory thread-safe activity log for IP, timezone, firewall, DNS, and privilege events.
 */
class ActivityLogStore(private val maxEntries: Int = 250) {
    private val formatter = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneOffset.UTC)
    private val _entries = MutableStateFlow<List<ActivityLogEntry>>(emptyList())
    val entries: StateFlow<List<ActivityLogEntry>> = _entries.asStateFlow()

    @Synchronized
    fun log(level: String, category: String, message: String) {
        val entry = ActivityLogEntry(
            timestampUtc = formatter.format(Instant.now()) + "Z",
            level = level.uppercase(),
            category = category,
            message = message
        )
        val updated = (listOf(entry) + _entries.value).take(maxEntries)
        _entries.value = updated
    }

    fun info(category: String, message: String) = log("INFO", category, message)
    fun warn(category: String, message: String) = log("WARN", category, message)
    fun error(category: String, message: String) = log("ERROR", category, message)

    @Synchronized
    fun clear() {
        _entries.value = emptyList()
    }
}
