package dev.veil.android.vpn

import dev.veil.android.core.TrackerBlocklist
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer

data class ParsedUdpDns(
    val ipVersion: Int, // 4 or 6
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dnsPayload: ByteArray,
    val queryDomain: String,
    val queryType: Int,
    val queryClass: Int,
    val questionEndOffset: Int
) {
    val queryTypeLabel: String
        get() = when (queryType) {
            DnsPacketHandler.TYPE_A -> "A"
            DnsPacketHandler.TYPE_AAAA -> "AAAA"
            DnsPacketHandler.TYPE_HTTPS -> "HTTPS"
            DnsPacketHandler.TYPE_SVCB -> "SVCB"
            DnsPacketHandler.TYPE_TXT -> "TXT"
            DnsPacketHandler.TYPE_CNAME -> "CNAME"
            else -> "TYPE$queryType"
        }
}

typealias ParsedIpv4UdpDns = ParsedUdpDns

/**
 * Pure, zero-dependency IPv4 & IPv6 + UDP + DNS wire-format parser and sinkhole responder.
 * Computes exact IPv4 header checksums and RFC 2460 IPv6 UDP pseudo-header checksums so
 * Android's TUN interface accepts both IPv4 and IPv6 DNS replies cleanly.
 */
object DnsPacketHandler {
    const val TYPE_A = 1
    const val TYPE_CNAME = 5
    const val TYPE_TXT = 16
    const val TYPE_AAAA = 28
    const val TYPE_SVCB = 64
    const val TYPE_HTTPS = 65
    const val CLASS_IN = 1

    fun parseUdpDns(packet: ByteArray, length: Int = packet.size): ParsedUdpDns? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4UdpDns(packet, length)
            6 -> parseIpv6UdpDns(packet, length)
            else -> null
        }
    }

    fun parseIpv4UdpDns(packet: ByteArray, length: Int = packet.size): ParsedUdpDns? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null
        val ihlBytes = (packet[0].toInt() and 0x0F) * 4
        if (ihlBytes < 20 || length < ihlBytes + 8) return null
        val protocol = packet[9].toInt() and 0xFF
        if (protocol != 17) return null // UDP only

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        return parseUdpPayload(
            ipVersion = 4,
            srcIp = srcIp,
            dstIp = dstIp,
            packet = packet,
            udpOffset = ihlBytes,
            length = length
        )
    }

    fun parseIpv6UdpDns(packet: ByteArray, length: Int = packet.size): ParsedUdpDns? {
        if (length < 48) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 6) return null
        val nextHeader = packet[6].toInt() and 0xFF
        if (nextHeader != 17) return null // UDP only (no extension headers)

        val srcIp = packet.copyOfRange(8, 24)
        val dstIp = packet.copyOfRange(24, 40)
        return parseUdpPayload(
            ipVersion = 6,
            srcIp = srcIp,
            dstIp = dstIp,
            packet = packet,
            udpOffset = 40,
            length = length
        )
    }

    private fun parseUdpPayload(
        ipVersion: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        packet: ByteArray,
        udpOffset: Int,
        length: Int
    ): ParsedUdpDns? {
        if (length < udpOffset + 8) return null
        val srcPort = readU16(packet, udpOffset)
        val dstPort = readU16(packet, udpOffset + 2)
        if (dstPort != 53) return null

        val udpLen = readU16(packet, udpOffset + 4)
        val dnsOffset = udpOffset + 8
        val dnsLen = (udpLen - 8).coerceAtMost(length - dnsOffset)
        if (dnsLen < 12) return null

        val dnsPayload = packet.copyOfRange(dnsOffset, dnsOffset + dnsLen)
        val qdCount = readU16(dnsPayload, 4)
        if (qdCount < 1) return null

        val parsedQ = parseQuestion(dnsPayload, 12) ?: return null
        return ParsedUdpDns(
            ipVersion = ipVersion,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            dnsPayload = dnsPayload,
            queryDomain = parsedQ.domain,
            queryType = parsedQ.qType,
            queryClass = parsedQ.qClass,
            questionEndOffset = parsedQ.nextOffset
        )
    }

    fun shouldBlockDomain(
        domain: String,
        extraBlocked: Set<String> = emptySet(),
        matcher: ((String) -> Boolean)? = null
    ): Boolean = matcher?.invoke(domain) ?: TrackerBlocklist.isBlockedDomain(domain, extraBlocked)

    /**
     * Synthesizes a valid DNS sinkhole payload returning 0.0.0.0 (A), :: (AAAA), or NXDOMAIN.
     */
    fun buildSinkholeDnsResponse(query: ParsedUdpDns): ByteArray {
        val out = ByteArrayOutputStream(query.dnsPayload.size + 32)
        val txIdHi = query.dnsPayload[0]
        val txIdLo = query.dnsPayload[1]
        val rdBit = query.dnsPayload[2].toInt() and 0x01

        val isA = query.queryType == TYPE_A && query.queryClass == CLASS_IN
        val isAaaa = query.queryType == TYPE_AAAA && query.queryClass == CLASS_IN
        val hasAnswer = isA || isAaaa

        // Header (12 bytes)
        out.write(txIdHi.toInt())
        out.write(txIdLo.toInt())
        out.write(0x80 or rdBit) // QR=1, Opcode=0, RD preserved
        out.write(if (hasAnswer) 0x80 else 0x83) // RA=1, RCODE=0 (NOERROR) or 3 (NXDOMAIN)
        writeU16(out, 1) // QDCOUNT = 1
        writeU16(out, if (hasAnswer) 1 else 0) // ANCOUNT
        writeU16(out, 0) // NSCOUNT
        writeU16(out, 0) // ARCOUNT

        // Original Question section
        out.write(query.dnsPayload, 12, query.questionEndOffset - 12)

        if (hasAnswer) {
            writeU16(out, 0xC00C) // Pointer to domain name at offset 12
            writeU16(out, query.queryType)
            writeU16(out, CLASS_IN)
            writeU32(out, 60) // TTL 60s
            if (isA) {
                writeU16(out, 4)
                out.write(byteArrayOf(0, 0, 0, 0))
            } else {
                writeU16(out, 16)
                out.write(ByteArray(16))
            }
        }
        return out.toByteArray()
    }

    fun wrapUdpDnsResponse(query: ParsedUdpDns, dnsResponse: ByteArray): ByteArray =
        if (query.ipVersion == 6) {
            wrapIpv6UdpResponse(query, dnsResponse)
        } else {
            wrapIpv4UdpResponse(query, dnsResponse)
        }

    fun wrapIpv4UdpResponse(query: ParsedUdpDns, dnsResponse: ByteArray): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + dnsResponse.size
        val totalLen = ipHeaderLen + udpLen
        val buf = ByteArray(totalLen)
        val bb = ByteBuffer.wrap(buf)

        bb.put(0x45.toByte())
        bb.put(0x00.toByte())
        bb.putShort(totalLen.toShort())
        bb.putShort(0.toShort())
        bb.putShort(0x4000.toShort())
        bb.put(64.toByte())
        bb.put(17.toByte())
        bb.putShort(0.toShort())
        bb.put(query.dstIp)
        bb.put(query.srcIp)

        val ipChecksum = computeIpv4Checksum(buf, 0, ipHeaderLen)
        buf[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        buf[11] = (ipChecksum and 0xFF).toByte()

        bb.position(ipHeaderLen)
        bb.putShort(query.dstPort.toShort())
        bb.putShort(query.srcPort.toShort())
        bb.putShort(udpLen.toShort())
        bb.putShort(0.toShort())
        bb.put(dnsResponse)

        return buf
    }

    fun wrapIpv6UdpResponse(query: ParsedUdpDns, dnsResponse: ByteArray): ByteArray {
        val ipHeaderLen = 40
        val udpLen = 8 + dnsResponse.size
        val totalLen = ipHeaderLen + udpLen
        val buf = ByteArray(totalLen)
        val bb = ByteBuffer.wrap(buf)

        // IPv6 header (40 bytes)
        bb.putInt(0x60000000) // Version 6, Traffic Class 0, Flow Label 0
        bb.putShort(udpLen.toShort()) // Payload Length
        bb.put(17.toByte()) // Next Header = UDP
        bb.put(64.toByte()) // Hop Limit
        bb.put(query.dstIp) // Source IP = original destination (16 bytes)
        bb.put(query.srcIp) // Dest IP = original source (16 bytes)

        // UDP header + DNS payload
        bb.putShort(query.dstPort.toShort())
        bb.putShort(query.srcPort.toShort())
        bb.putShort(udpLen.toShort())
        bb.putShort(0.toShort()) // Checksum placeholder
        bb.put(dnsResponse)

        val udpSegment = buf.copyOfRange(ipHeaderLen, totalLen)
        val checksum = computeIpv6UdpChecksum(query.dstIp, query.srcIp, udpSegment)
        buf[ipHeaderLen + 6] = ((checksum ushr 8) and 0xFF).toByte()
        buf[ipHeaderLen + 7] = (checksum and 0xFF).toByte()
        return buf
    }

    fun computeIpv4Checksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        while (i < offset + length - 1) {
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (length % 2 == 1) {
            sum += (buf[offset + length - 1].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    /**
     * Computes the mandatory RFC 2460 IPv6 UDP checksum over pseudo-header + UDP segment.
     */
    fun computeIpv6UdpChecksum(srcIp: ByteArray, dstIp: ByteArray, udpSegment: ByteArray): Int {
        var sum = 0L

        fun addBytes(arr: ByteArray) {
            var i = 0
            while (i < arr.size - 1) {
                sum += (((arr[i].toInt() and 0xFF) shl 8) or (arr[i + 1].toInt() and 0xFF)).toLong()
                i += 2
            }
            if (arr.size % 2 == 1) {
                sum += ((arr[arr.size - 1].toInt() and 0xFF) shl 8).toLong()
            }
        }

        // IPv6 pseudo-header: src (16) + dst (16) + upper-layer length (4) + next header 17 (4)
        addBytes(srcIp)
        addBytes(dstIp)
        val udpLen = udpSegment.size
        sum += ((udpLen ushr 16) and 0xFFFF).toLong()
        sum += (udpLen and 0xFFFF).toLong()
        sum += 17L

        // UDP header + payload
        addBytes(udpSegment)

        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        val inverted = (sum.inv() and 0xFFFFL).toInt()
        // Per RFC 2460, a computed checksum of 0 must be transmitted as 0xFFFF.
        return if (inverted == 0) 0xFFFF else inverted
    }

    private data class ParsedQuestion(
        val domain: String,
        val qType: Int,
        val qClass: Int,
        val nextOffset: Int
    )

    private fun parseQuestion(dns: ByteArray, startOffset: Int): ParsedQuestion? {
        val labels = mutableListOf<String>()
        var idx = startOffset
        var jumped = false
        var endAfterName = startOffset
        var steps = 0

        while (idx < dns.size && steps < 64) {
            steps++
            val len = dns[idx].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) endAfterName = idx + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (idx + 1 >= dns.size) return null
                val ptr = ((len and 0x3F) shl 8) or (dns[idx + 1].toInt() and 0xFF)
                if (ptr >= dns.size) return null
                if (!jumped) endAfterName = idx + 2
                jumped = true
                idx = ptr
            } else {
                idx++
                if (idx + len > dns.size) return null
                labels.add(String(dns, idx, len, Charsets.US_ASCII))
                idx += len
                if (!jumped) endAfterName = idx
            }
        }

        if (endAfterName + 4 > dns.size || labels.isEmpty()) return null
        val qType = readU16(dns, endAfterName)
        val qClass = readU16(dns, endAfterName + 2)
        return ParsedQuestion(
            domain = labels.joinToString(".").lowercase(),
            qType = qType,
            qClass = qClass,
            nextOffset = endAfterName + 4
        )
    }

    private fun readU16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

    private fun writeU16(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun writeU32(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 24) and 0xFF)
        out.write((value ushr 16) and 0xFF)
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }
}
