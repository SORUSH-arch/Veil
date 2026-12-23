# Veil for Android (`v2.2.0`)

Native Kotlin + Jetpack Compose + Material 3 all-in-one **Built-in Free VPN + System Privacy Shield**, engineered for maximum privacy coverage across **Standard (non-root)**, **Shizuku (zero-root ADB)**, and **Root (`su` / Magisk / KernelSU)** Android devices.

## Capabilities by Privilege Tier

| Capability | Standard (Non-Root) | Shizuku (Zero-Root ADB) | Root (`su` / Magisk) |
| --- | :---: | :---: | :---: |
| **Built-in Free VPN (50 GB/mo Firefox IP Protection / Fastly)**: Native Kotlin FxA + Guardian + HTTP/2 MASQUE UDP + Cloudflare Worker Bridge + `hev-socks5-tunnel` full IPv4/IPv6 TUN + in-tunnel DoH + unified tracker blocking in one VPN slot | **Yes** | **Yes** | **Yes** |
| Event-driven Exit IP & ISP cascade (`geojs` → `ipwho` → `ipapi` → `ipinfo`) | Yes | Yes | Yes |
| Live VPN TZ vs Android OS TZ parity + **real-time leak alert notifications** (VPN drop, country switch, TZ drift) | Yes | Yes | Yes |
| **6-Point Leak Self-Test** (TZ parity, `bash.ws` DNS reflector, IPv6 egress, **active STUN/WebRTC UDP probe**, **Android privacy hygiene audit**, local integrity) | Yes | Yes | Yes |
| Persistent Status Bar Monitor + **Quick Settings Tile** + **Home Screen Widget** | Yes | Yes | Yes |
| Hardened **Shielded Browser** (dynamic JS TZ & `Date.toString()` spoofing, locale & `Accept-Language`, Canvas/WebGL/Hardware anti-fingerprinting, generic UA, strict HTTPS-only, WebRTC & geolocation block, curated blocklist interception, 1-tap wipe) | Yes | Yes | Yes |
| Opt-in **Veil Local DNS Shield** (`VpnService`): **IPv4 + IPv6** sinkhole, **Encrypted DoH (RFC 8484)** upstream with pinned bootstrap IPs, curated feeds (**HaGeZi Light**, **StevenBlack**, **OISD Small**), custom block/whitelist, **Per-App Bypass Picker**, and **Live DNS Query Log** | Yes* | Yes* | Yes* |
| Programmatic **Encrypted Private DNS (DoT)** switcher (Cloudflare / AdGuard / Mullvad / Quad9 — works alongside ANY VPN!) | Settings shortcut | **Automatic** | **Automatic** |
| **Wi-Fi & BLE Background Scanning Guard** (`wifi_scan_always_enabled` / `ble_scan_always_enabled`) | Settings shortcut | **Automatic** | **Automatic** |
| Automatic OS Timezone Sync & OS Location Guard + Always-On VPN Lockdown toggle | Settings shortcut | **Automatic** | **Automatic** |
| Systemless `/etc/hosts` Marker-Delimited Blocker + DNS Cache Flush (`ndc resolver`) | No | No | **Automatic** |
| VPN-UID-safe scoped `iptables`/`ip6tables` Kill Switch (`VEIL_KS`), IPv6 Guard (`VEIL_V6`), WebRTC UDP Block (`VEIL_WEBRTC`) | Always-On VPN shortcut | Always-On VPN lockdown | **Automatic** |

*\*Android permits only one active `VpnService` at a time. When a third-party VPN (WireGuard, Mullvad, ProtonVPN, v2rayNG, etc.) is active, Veil prompts before taking over the VPN slot and recommends Encrypted Private DNS (DoT) instead.*

## Building & Testing

Requires JDK 17 and Android SDK 35 (`platforms;android-35`, `build-tools;35.0.0`).

```bash
cd android
./gradlew testDebugUnitTest assembleDebug assembleRelease
```

Install the signed APK via ADB:

```bash
adb install -r dist/android/Veil-Android-v2.2.0.apk
```
