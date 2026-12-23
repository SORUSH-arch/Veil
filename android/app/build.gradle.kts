import java.net.URI
import java.security.MessageDigest
import java.util.zip.ZipFile

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

// Download MIT-licensed hev-socks5-tunnel v2.18.0 AAR with exact pinned SHA-256 verification.
val hevTunnelAar: File = file("libs/hev-socks5-tunnel.aar")
val hevTunnelUrl = "https://github.com/heiher/hev-socks5-tunnel/releases/download/2.18.0/hev-socks5-tunnel.aar"
val hevTunnelSha256 = "15ec8ed121663b562c99caa5bb602d1009f24e5b09e733438b81988f12feaaab"

fun fileSha256(f: File): String {
    val md = MessageDigest.getInstance("SHA-256")
    f.inputStream().use { inp ->
        val buf = ByteArray(65536)
        while (true) {
            val n = inp.read(buf)
            if (n <= 0) break
            md.update(buf, 0, n)
        }
    }
    return md.digest().joinToString("") { "%02x".format(it) }
}

if (!hevTunnelAar.isFile || fileSha256(hevTunnelAar) != hevTunnelSha256) {
    hevTunnelAar.parentFile?.mkdirs()
    val tmp = File(hevTunnelAar.parentFile, "hev-socks5-tunnel.aar.tmp")
    URI(hevTunnelUrl).toURL().openStream().use { inp ->
        tmp.outputStream().use { out -> inp.copyTo(out) }
    }
    val actual = fileSha256(tmp)
    if (actual != hevTunnelSha256) {
        tmp.delete()
        throw GradleException("SHA-256 mismatch for hev-socks5-tunnel.aar: expected $hevTunnelSha256, got $actual")
    }
    if (hevTunnelAar.exists()) hevTunnelAar.delete()
    if (!tmp.renameTo(hevTunnelAar)) {
        tmp.copyTo(hevTunnelAar, overwrite = true)
        tmp.delete()
    }
}

// Download MIT-licensed Diniboy1123/usque v5.0.0 (Cloudflare WARP MASQUE) arm64 binary with pinned SHA-256.
val usqueZip: File = file("libs/usque_5.0.0_android_arm64.zip")
val usqueUrl = "https://github.com/Diniboy1123/usque/releases/download/v5.0.0/usque_5.0.0_android_arm64.zip"
val usqueZipSha256 = "de7de253e0446fd74e74f6b434db12e37ccbf72384e29a763921b228b81e9e9a"
val usqueJniLib: File = file("src/main/jniLibs/arm64-v8a/libusque.so")

if (!usqueJniLib.isFile || usqueJniLib.length() < 100_000L) {
    if (!usqueZip.isFile || fileSha256(usqueZip) != usqueZipSha256) {
        usqueZip.parentFile?.mkdirs()
        val tmpZip = File(usqueZip.parentFile, "usque_5.0.0_android_arm64.zip.tmp")
        URI(usqueUrl).toURL().openStream().use { inp ->
            tmpZip.outputStream().use { out -> inp.copyTo(out) }
        }
        val actual = fileSha256(tmpZip)
        if (actual != usqueZipSha256) {
            tmpZip.delete()
            throw GradleException("SHA-256 mismatch for usque_5.0.0_android_arm64.zip: expected $usqueZipSha256, got $actual")
        }
        if (usqueZip.exists()) usqueZip.delete()
        if (!tmpZip.renameTo(usqueZip)) {
            tmpZip.copyTo(usqueZip, overwrite = true)
            tmpZip.delete()
        }
    }
    usqueJniLib.parentFile?.mkdirs()
    val tmpSo = File(usqueJniLib.parentFile, "libusque.so.tmp")
    ZipFile(usqueZip).use { zf ->
        val entry = zf.entries().asSequence().firstOrNull { e ->
            !e.isDirectory &&
                e.name.substringAfterLast('/').lowercase().startsWith("usque") &&
                !e.name.lowercase().endsWith(".md") &&
                !e.name.lowercase().endsWith(".txt")
        } ?: throw GradleException("usque executable not found inside ${usqueZip.name}")
        zf.getInputStream(entry).use { inp ->
            tmpSo.outputStream().use { out -> inp.copyTo(out) }
        }
    }
    if (usqueJniLib.exists()) usqueJniLib.delete()
    if (!tmpSo.renameTo(usqueJniLib)) {
        tmpSo.copyTo(usqueJniLib, overwrite = true)
        tmpSo.delete()
    }
    usqueJniLib.setExecutable(true, false)
}

android {
    namespace = "dev.veil.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.veil.android"
        minSdk = 26
        targetSdk = 35
        versionCode = 20200
        versionName = "2.2.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables {
            useSupportLibrary = true
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // Sign release builds with debug key when no release keystore is configured in env.
            val ksPath = System.getenv("VEIL_KEYSTORE_PATH")
            if (!ksPath.isNullOrBlank()) {
                signingConfig = signingConfigs.create("release") {
                    storeFile = file(ksPath)
                    storePassword = System.getenv("VEIL_KEYSTORE_PASSWORD") ?: ""
                    keyAlias = System.getenv("VEIL_KEY_ALIAS") ?: "veil"
                    keyPassword = System.getenv("VEIL_KEY_PASSWORD") ?: ""
                }
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
        aidl = true
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.activity:activity-compose:1.9.3")

    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    implementation("androidx.webkit:webkit:1.12.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")

    // Optional Shizuku privileged shell bridge (zero-root ADB privilege escalation).
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")

    // MIT-licensed native TUN-to-SOCKS5 engine with mapdns for Veil Built-in VPN.
    implementation(files("libs/hev-socks5-tunnel.aar"))

    debugImplementation("androidx.compose.ui:ui-tooling")
    debugImplementation("androidx.compose.ui:ui-test-manifest")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
    testImplementation("com.squareup.okhttp3:mockwebserver:4.12.0")
}
