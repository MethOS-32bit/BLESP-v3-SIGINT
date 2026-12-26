package com.radar.blewifi.biscuit

import java.io.ByteArrayOutputStream
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit

/**
 * One radio the Biscuit heard, in terms BLESP's ScannerManager can turn into a
 * [com.radar.blewifi.ScanDevice]. No Android types, so the parser stays testable.
 */
data class BiscuitRecord(
    /** true for a Wi-Fi access point, false for a Bluetooth / BLE radio. */
    val wifi: Boolean,
    val mac: String,
    val name: String,
    val rssi: Int,
    val channel: Int,
    val frequencyMhz: Int,
    /** Wi-Fi capability string, e.g. "[WPA2-PSK-CCMP][ESS]". Empty for Bluetooth. */
    val security: String,
    /** Bluetooth manufacturer data as uppercase hex. Empty for Wi-Fi. */
    val manufacturerDataHex: String,
    /** When this came from a Biscuit Flock match, the method word (MFR, NAME, WPROBE...). */
    val flockMethod: String? = null,
    val at: Long,
) {
    val hasSignal: Boolean get() = rssi in -127..-1
}

/**
 * The text protocol a Biscuit (Ultra, Pro, Crumb, DIY) speaks over Bluetooth.
 *
 * Documented by the Biscuit Shop for other apps:
 * https://codehedge.github.io/Biscuit-Wiki/3rd-party-integration/wardrive.html
 *
 * Ported from the Fieldwatch Biscuit fork, adapted to BLESP's device model.
 */
object BiscuitProtocol {
    /** Every Biscuit advertises the same name, so match on the service. */
    const val SERVICE = "4fafc201-1fb5-459e-8fcc-c5c9c331914b"
    const val COMMAND = "beb5483e-36e1-4688-b7f5-ea07361b26a8"
    const val RESPONSE = "beb5483e-36e1-4688-b7f5-ea07361b26a9"

    const val STOP = "CMD:stopscan:"

    fun timeSync(now: OffsetDateTime = OffsetDateTime.now()): String =
        "TIME:SYNC:" + now.truncatedTo(ChronoUnit.SECONDS).format(TIME) + ":"

    private val TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ssxxx")

    sealed interface Line {
        /** One radio the Biscuit heard. */
        data class Heard(val record: BiscuitRecord) : Line
        data object TimeRequest : Line
        /** The Biscuit accepted the scan command, or says that a scan is running. */
        data object Started : Line
        /** The Biscuit is idle. No more records follow. */
        data object Ready : Line
        /** The Biscuit refused the scan command. */
        data class Refused(val reason: String) : Line
        data object Other : Line
    }

    fun parse(line: String, at: Long): Line = when {
        line.startsWith("DATA:AP:") -> heard(wifi(line.substring(8), node = false, at))
        line.startsWith("DATA:NODEAP:") -> heard(wifi(line.substring(12), node = true, at))
        line.startsWith("DATA:BT:") -> heard(bluetooth(line.substring(8), node = false, at))
        line.startsWith("DATA:NODEBT:") -> heard(bluetooth(line.substring(12), node = true, at))
        line.startsWith("TIME:REQUEST") -> Line.TimeRequest
        line.startsWith("DATA:FLOCK:") -> heard(flock(line.substring(11), at))
        SCAN_REPLIES.any { line.startsWith(it) } -> {
            val result = line.substring(line.indexOf(':', 4) + 1).trim().trimEnd(':')
            if (result.startsWith("OK", ignoreCase = true)) Line.Started else Line.Refused(result.take(80))
        }
        line.startsWith("STATUS:2:") -> Line.Started
        line.startsWith("STATUS:1:") -> Line.Ready
        line.startsWith("ERROR:") -> Line.Refused(line.substring(6).trim().take(80))
        else -> Line.Other
    }

    private fun heard(record: BiscuitRecord?): Line =
        if (record == null) Line.Other else Line.Heard(record)

    /** SSID,BSSID,Channel,RSSI,Security. A record from a paired node ends with the node's address. */
    private fun wifi(body: String, node: Boolean, at: Long): BiscuitRecord? {
        // Split from the right, so a comma in the name does not move the other fields.
        val fields = body.split(',').let { if (node) it.dropLast(1) else it }
        if (fields.size < 5) return null
        val tail = fields.takeLast(4).map { it.trim() }
        val mac = address(tail[0]) ?: return null
        val channel = tail[1].toIntOrNull()?.takeIf { it in 1..196 } ?: return null
        val rssi = signal(tail[2]) ?: return null
        val security = tail[3].takeIf { it.isNotEmpty() } ?: ""
        val ssid = fields.dropLast(4).joinToString(",").trim { it <= ' ' || it == '\u007F' }
        return BiscuitRecord(
            wifi = true,
            mac = mac,
            name = ssid,
            rssi = rssi,
            channel = channel,
            frequencyMhz = frequency(channel),
            security = security,
            manufacturerDataHex = "",
            at = at,
        )
    }

    /** Name,MAC,RSSI,Type[,Payload][,SF=XX]. A record from a paired node has the node's address, not a payload. */
    private fun bluetooth(body: String, node: Boolean, at: Long): BiscuitRecord? {
        val fields = body.split(',')
        // The address right before a number is the radio, even when the name has a comma in it.
        val index = (1 until fields.size - 2).firstOrNull {
            address(fields[it].trim()) != null && signal(fields[it + 1].trim()) != null
        } ?: return null
        val mac = address(fields[index].trim()) ?: return null
        val rssi = signal(fields[index + 1].trim()) ?: return null
        val payload = if (node) null else {
            fields.getOrNull(index + 3)?.trim()?.takeUnless { it.startsWith("SF=", ignoreCase = true) }
        }
        val ad = payload?.let(::hexBytes)?.let(::advertisement)
        return BiscuitRecord(
            wifi = false,
            mac = mac,
            name = fields.take(index).joinToString(",").trim(),
            rssi = rssi,
            channel = 0,
            frequencyMhz = 0,
            security = "",
            manufacturerDataHex = ad?.toHexUpper().orEmpty(),
            at = at,
        )
    }

    /**
     * MAC,Name,RSSI,Serial,Method[,Radio]. The Biscuit's own check for Flock cameras.
     * It also hears a camera that only probes for a network, which no AP record shows.
     */
    private fun flock(body: String, at: Long): BiscuitRecord? {
        var fields = body.split(',').map { it.trim() }
        val said = fields.last().uppercase().takeIf { it == "WIFI" || it == "BLE" || it == "UNKNOWN" }
        if (said != null) fields = fields.dropLast(1)
        if (fields.size < 5) return null
        val mac = address(fields[0]) ?: return null
        val method = fields.last().uppercase().takeIf { METHOD.matches(it) } ?: return null
        val implied = BiscuitFlock.radio(method)
        val isWifi = when (said) {
            "WIFI" -> true
            "BLE" -> false
            "UNKNOWN" -> return null
            else -> implied ?: return null
        }
        if (implied != null && implied != isWifi) return null
        val rssi = signal(fields[fields.size - 3]) ?: return null
        return BiscuitRecord(
            wifi = isWifi,
            mac = mac,
            name = fields.subList(1, fields.size - 3).joinToString(","),
            // WADDR1 names the receiver of a frame. The signal belongs to whoever sent it.
            rssi = if (method == "WADDR1") NO_SIGNAL else rssi,
            channel = 0,
            frequencyMhz = 0,
            security = "",
            manufacturerDataHex = "",
            flockMethod = method,
            at = at,
        )
    }

    private val SCAN_REPLIES = BiscuitListen.entries.map { "RSP:${it.word}:" }
    private val METHOD = Regex("[A-Z0-9_]{1,16}")

    /** Reads as not available. */
    private const val NO_SIGNAL = 127

    /**
     * The payload field as advertisement structures.
     * The Biscuit documents it as manufacturer data, which starts with the company ID.
     * Bytes that are already a whole advertisement stay as they are.
     */
    internal fun advertisement(bytes: ByteArray): ByteArray? {
        if (wholeAdvertisement(bytes)) return bytes
        if (bytes.size !in 2..254) return null
        return byteArrayOf((bytes.size + 1).toByte(), 0xFF.toByte()) + bytes
    }

    /** Length-prefixed structures that end exactly at the last byte, and start with Flags or hold manufacturer data. */
    private fun wholeAdvertisement(bytes: ByteArray): Boolean {
        var at = 0
        var known = false
        while (at < bytes.size) {
            val length = bytes[at].toInt() and 0xFF
            if (length < 2 || at + length >= bytes.size) return false
            val type = bytes[at + 1].toInt() and 0xFF
            if (type !in AD_TYPES) return false
            if (type == 0xFF || (type == 0x01 && length == 2)) known = true
            at += length + 1
        }
        return known
    }

    private val AD_TYPES = (0x01..0x0A).toSet() + setOf(0x0D, 0x14, 0x15, 0x16, 0x19, 0x1A, 0x1B, 0x1F, 0x20, 0x21, 0xFF)

    fun frequency(channel: Int): Int = when (channel) {
        in 1..13 -> 2407 + channel * 5
        14 -> 2484
        in 32..177 -> 5000 + channel * 5
        else -> 0
    }

    private val MAC = Regex("(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")

    private fun address(text: String): String? = text.uppercase().takeIf { MAC.matches(it) }

    /** A missing or bad number drops the record. It never becomes 0 dBm. */
    private fun signal(text: String): Int? = text.toIntOrNull()?.takeIf { it in -127..-1 }

    private fun hexBytes(text: String): ByteArray? {
        if (text.isEmpty() || text.length % 2 != 0 || text.length > 1024) return null
        if (text.any { it.digitToIntOrNull(16) == null }) return null
        return ByteArray(text.length / 2) { text.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }
}

private fun ByteArray.toHexUpper(): String {
    val sb = StringBuilder(size * 2)
    for (b in this) sb.append("%02X".format(b.toInt() and 0xFF))
    return sb.toString()
}

/**
 * Notifications in, whole lines out. A line can be split across notifications,
 * also inside one character, so bytes are kept until the line ends.
 * A line over [maxBytes] is dropped whole, so its end is not read as a record.
 */
class BiscuitLines(private val maxBytes: Int = 2_048) {
    private val pending = ByteArrayOutputStream()
    private var dropping = false

    fun reset() {
        pending.reset()
        dropping = false
    }

    fun feed(chunk: ByteArray): List<String> {
        val out = ArrayList<String>(4)
        for (byte in chunk) {
            if (byte == '\n'.code.toByte()) {
                if (!dropping) {
                    val line = pending.toByteArray().toString(Charsets.UTF_8).trim()
                    if (line.isNotEmpty()) out += line
                }
                reset()
            } else if (!dropping) {
                if (pending.size() >= maxBytes) {
                    pending.reset()
                    dropping = true
                } else {
                    pending.write(byte.toInt())
                }
            }
        }
        return out
    }
}

/** What the Biscuit listens for. Fewer bands can come around sooner. */
enum class BiscuitListen(internal val word: String, val wifi: Boolean, val bluetooth: Boolean) {
    /** 2.4 GHz Wi-Fi, 5 GHz Wi-Fi, Bluetooth, and the Biscuit's Flock check on one stream. */
    ALL("wardriveall", true, true),
    WIFI_24("wardrive", true, false),
    WIFI_5("wardrive5g", true, false),
    BLUETOOTH("btwardrive", false, true);

    /** Runs until [BiscuitProtocol.STOP]. */
    val command: String get() = "CMD:$word:"

    fun label(): String = when (this) {
        ALL -> "ALL (WIFI + BT)"
        WIFI_24 -> "WIFI 2.4 GHZ"
        WIFI_5 -> "WIFI 5 GHZ"
        BLUETOOTH -> "BLUETOOTH"
    }

    companion object {
        fun from(name: String?): BiscuitListen =
            entries.firstOrNull { it.name == name } ?: ALL
    }
}

/**
 * What a Biscuit's Flock method is worth. The Biscuit Shop rates MFR, NAME, and
 * WPROBE as strong, and a serial-only name or an address prefix as a suspicion.
 */
object BiscuitFlock {
    fun strong(method: String): Boolean = method == "MFR" || method == "NAME" || method == "WPROBE"

    /** true = Wi-Fi, false = BLE, null = either. */
    fun radio(method: String): Boolean? = when (method) {
        "WPROBE", "WADDR1", "WADDR2" -> true
        "MFR", "NAME", "SNAME" -> false
        else -> null
    }
}

enum class BiscuitPhase { OFF, BLUETOOTH_OFF, SEARCHING, CONNECTING, STARTING, LISTENING, RETRYING }

data class BiscuitFound(val address: String, val rssi: Int)

data class BiscuitState(
    val phase: BiscuitPhase = BiscuitPhase.OFF,
    /** Records heard since the link came up. */
    val records: Long = 0L,
    /** The Biscuit's own words when it refused the scan. */
    val refusal: String = "",
    /** The Settings search. Separate from the scan's own search for the chosen Biscuit. */
    val finding: Boolean = false,
    val found: List<BiscuitFound> = emptyList(),
) {
    val listening: Boolean get() = phase == BiscuitPhase.LISTENING

    fun line(): String = when (phase) {
        BiscuitPhase.OFF -> "BISCUIT OFF"
        BiscuitPhase.BLUETOOTH_OFF -> "TURN ON BLUETOOTH"
        BiscuitPhase.SEARCHING -> "SEARCHING FOR BISCUIT..."
        BiscuitPhase.CONNECTING -> "CONNECTING..."
        BiscuitPhase.STARTING -> "STARTING SCAN..."
        BiscuitPhase.LISTENING -> "HEARING THROUGH BISCUIT"
        BiscuitPhase.RETRYING -> "LINK LOST, RETRYING..."
    }
}
