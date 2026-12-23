package dev.veil.android.vpn

import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/**
 * Pure Kotlin QUIC varint (RFC 9000 §16), DATAGRAM capsule (RFC 9297), and SOCKS5 UDP (RFC 1928 §7)
 * codecs used by Veil's Android MASQUE UDP & port-53 DNS relay.
 */
object MasqueUdpCodec {
    private val fixedAllowedPorts = setOf(3478, 8080, 8443)
    private val webrtcStunPorts = setOf(3478, 3479, 5349)

    fun isUdpPortAllowed(port: Int, dropQuic: Boolean = true, blockWebRtc: Boolean = false): Boolean {
        if (port !in 1..65535) return false
        if (dropQuic && (port == 80 || port == 443)) return false
        if (blockWebRtc && (port in webrtcStunPorts || port in 19302..19309)) return false
        return port in fixedAllowedPorts || port >= 49152 || (!dropQuic && (port == 80 || port == 443))
    }

    fun encodeVarint(n: Long): ByteArray {
        require(n >= 0L) { "Varint must be non-negative: $n" }
        return when {
            n < 0x40L -> byteArrayOf(n.toByte())
            n < 0x4000L -> byteArrayOf(
                (0x40L or (n ushr 8)).toByte(),
                (n and 0xFFL).toByte()
            )
            n < 0x40000000L -> byteArrayOf(
                (0x80L or (n ushr 24)).toByte(),
                ((n ushr 16) and 0xFFL).toByte(),
                ((n ushr 8) and 0xFFL).toByte(),
                (n and 0xFFL).toByte()
            )
            else -> {
                val out = ByteArray(8)
                val v = (0xC0L shl 56) or n
                for (i in 0..7) out[i] = ((v ushr (56 - i * 8)) and 0xFFL).toByte()
                out
            }
        }
    }

    fun decodeVarint(buf: ByteArray, offset: Int = 0): Pair<Long, Int>? {
        if (offset >= buf.size) return null
        val first = buf[offset].toInt() and 0xFF
        val len = 1 shl (first ushr 6)
        if (offset + len > buf.size) return null
        var v = (first and 0x3F).toLong()
        for (i in 1 until len) {
            v = (v shl 8) or (buf[offset + i].toInt() and 0xFF).toLong()
        }
        return v to (offset + len)
    }

    fun encodeDatagramCapsule(payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(payload.size + 8)
        out.write(encodeVarint(0))
        out.write(encodeVarint((payload.size + 1).toLong()))
        out.write(encodeVarint(0))
        out.write(payload)
        return out.toByteArray()
    }

    fun decodeDatagramCapsules(buf: ByteArray): Pair<List<ByteArray>, ByteArray> {
        val payloads = mutableListOf<ByteArray>()
        var pos = 0
        while (pos < buf.size) {
            val typeRes = decodeVarint(buf, pos) ?: break
            val lenRes = decodeVarint(buf, typeRes.second) ?: break
            val capLen = lenRes.first.toInt()
            val bodyStart = lenRes.second
            val bodyEnd = bodyStart + capLen
            if (bodyEnd > buf.size) break
            if (typeRes.first == 0L) {
                val ctxRes = decodeVarint(buf, bodyStart)
                if (ctxRes != null && ctxRes.first == 0L && ctxRes.second <= bodyEnd) {
                    payloads.add(buf.copyOfRange(ctxRes.second, bodyEnd))
                }
            }
            pos = bodyEnd
        }
        val rest = if (pos < buf.size) buf.copyOfRange(pos, buf.size) else ByteArray(0)
        return payloads to rest
    }

    data class Socks5UdpPacket(val host: String, val port: Int, val payload: ByteArray)

    fun parseSocks5Udp(packet: ByteArray, length: Int = packet.size): Socks5UdpPacket? {
        if (length < 10 || packet[2].toInt() != 0) return null
        val atyp = packet[3].toInt() and 0xFF
        val host: String
        val pos: Int
        when (atyp) {
            0x01 -> {
                if (length < 10) return null
                host = InetAddress.getByAddress(packet.copyOfRange(4, 8)).hostAddress ?: return null
                pos = 8
            }
            0x03 -> {
                val dlen = packet[4].toInt() and 0xFF
                if (length < 5 + dlen + 2) return null
                host = String(packet, 5, dlen, Charsets.UTF_8)
                pos = 5 + dlen
            }
            0x04 -> {
                if (length < 22) return null
                host = InetAddress.getByAddress(packet.copyOfRange(4, 20)).hostAddress ?: return null
                pos = 20
            }
            else -> return null
        }
        val port = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
        if (host.isBlank() || port == 0) return null
        return Socks5UdpPacket(host, port, packet.copyOfRange(pos + 2, length))
    }

    fun buildSocks5Udp(host: String, port: Int, payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(payload.size + 32)
        out.write(byteArrayOf(0, 0, 0))
        val parsedIp = if (host.all { it.isDigit() || it == '.' || it == ':' || it in 'a'..'f' || it in 'A'..'F' }) {
            runCatching { InetAddress.getByName(host) }.getOrNull()
        } else null
        when (parsedIp) {
            is Inet4Address -> {
                out.write(0x01)
                out.write(parsedIp.address)
            }
            is Inet6Address -> {
                out.write(0x04)
                out.write(parsedIp.address)
            }
            else -> {
                val enc = host.toByteArray(Charsets.UTF_8)
                out.write(0x03)
                out.write(enc.size and 0xFF)
                out.write(enc)
            }
        }
        out.write((port ushr 8) and 0xFF)
        out.write(port and 0xFF)
        out.write(payload)
        return out.toByteArray()
    }
}
