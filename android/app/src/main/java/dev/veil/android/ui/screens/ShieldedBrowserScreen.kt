package dev.veil.android.ui.screens

import android.annotation.SuppressLint
import android.graphics.Bitmap
import android.webkit.CookieManager
import android.webkit.GeolocationPermissions
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.webkit.ScriptHandler
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import dev.veil.android.core.CountryLocaleMapper
import dev.veil.android.core.LeakDiagnostics
import dev.veil.android.core.TrackerBlocklist
import dev.veil.android.core.VeilConfig
import dev.veil.android.state.VeilUiState
import dev.veil.android.ui.theme.VeilColors
import java.io.ByteArrayInputStream

/**
 * Pure helper generating the document-start JS hardening shim for Veil's Shielded Browser:
 * - Full IANA timezone + UTC offset + Date.prototype string formatters aligned to exit IP
 * - BCP-47 locale alignment
 * - WebRTC & Geolocation API blocking
 * - Deterministic Canvas/WebGL/Hardware anti-fingerprinting noise
 */
object ShieldedBrowserScriptBuilder {
    const val GENERIC_MOBILE_USER_AGENT =
        "Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"

    fun buildHardeningScript(
        ianaTz: String?,
        utcOffsetMinutes: Int?,
        locale: String,
        config: VeilConfig,
        sessionSeed: Int = 1337
    ): String {
        val safeTz = (ianaTz ?: "").replace("'", "").replace("\\", "")
        val safeLocale = locale.replace("'", "").replace("\\", "").ifBlank { "en-US" }
        val jsOffset = if (utcOffsetMinutes != null) -utcOffsetMinutes else null

        val sb = StringBuilder()
        sb.append("(function(){'use strict';")

        if (config.browserAlignTimezone && safeTz.isNotBlank()) {
            sb.append(
                """
                try {
                  const _origResolved = Intl.DateTimeFormat.prototype.resolvedOptions;
                  Intl.DateTimeFormat.prototype.resolvedOptions = function() {
                    const opts = _origResolved.call(this);
                    opts.timeZone = '$safeTz';
                    return opts;
                  };
                  const _fmtFull = new Intl.DateTimeFormat('$safeLocale', {
                    timeZone: '$safeTz', weekday: 'short', year: 'numeric', month: 'short',
                    day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
                    hour12: false, timeZoneName: 'shortOffset'
                  });
                  const _fmtTime = new Intl.DateTimeFormat('$safeLocale', {
                    timeZone: '$safeTz', hour: '2-digit', minute: '2-digit', second: '2-digit',
                    hour12: false, timeZoneName: 'long'
                  });
                  const _origToLocale = Date.prototype.toLocaleString;
                  const _origToLocaleDate = Date.prototype.toLocaleDateString;
                  const _origToLocaleTime = Date.prototype.toLocaleTimeString;
                  Date.prototype.toString = function() {
                    try { return _fmtFull.format(this) + ' ($safeTz)'; } catch(e) { return ''; }
                  };
                  Date.prototype.toTimeString = function() {
                    try { return _fmtTime.format(this); } catch(e) { return ''; }
                  };
                  Date.prototype.toLocaleString = function(loc, opts) {
                    const o = Object.assign({ timeZone: '$safeTz' }, opts || {});
                    return _origToLocale.call(this, loc || '$safeLocale', o);
                  };
                  Date.prototype.toLocaleDateString = function(loc, opts) {
                    const o = Object.assign({ timeZone: '$safeTz' }, opts || {});
                    return _origToLocaleDate.call(this, loc || '$safeLocale', o);
                  };
                  Date.prototype.toLocaleTimeString = function(loc, opts) {
                    const o = Object.assign({ timeZone: '$safeTz' }, opts || {});
                    return _origToLocaleTime.call(this, loc || '$safeLocale', o);
                  };
                } catch(e) {}
                """.trimIndent()
            )
            if (jsOffset != null) {
                sb.append(
                    """
                    try {
                      Date.prototype.getTimezoneOffset = function() { return $jsOffset; };
                    } catch(e) {}
                    """.trimIndent()
                )
            }
        }

        if (config.browserAlignLocale && safeLocale.isNotBlank()) {
            val langShort = safeLocale.substringBefore('-')
            sb.append(
                """
                try {
                  Object.defineProperty(navigator, 'language', { get: () => '$safeLocale', configurable: true });
                  Object.defineProperty(navigator, 'languages', { get: () => Object.freeze(['$safeLocale', '$langShort']), configurable: true });
                } catch(e) {}
                """.trimIndent()
            )
        }

        if (config.browserBlockWebRtc) {
            sb.append(
                """
                try {
                  const _blockedRtc = function() { throw new DOMException('WebRTC blocked by Veil Shield', 'SecurityError'); };
                  Object.defineProperty(window, 'RTCPeerConnection', { value: _blockedRtc, writable: false });
                  Object.defineProperty(window, 'webkitRTCPeerConnection', { value: _blockedRtc, writable: false });
                  Object.defineProperty(window, 'mozRTCPeerConnection', { value: _blockedRtc, writable: false });
                  if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
                    navigator.mediaDevices.getUserMedia = () => Promise.reject(new DOMException('Blocked by Veil Shield', 'NotAllowedError'));
                  }
                } catch(e) {}
                """.trimIndent()
            )
        }

        if (config.browserBlockGeolocation) {
            sb.append(
                """
                try {
                  if (navigator.geolocation) {
                    const _deny = (s, e) => { if (typeof e === 'function') e({ code: 1, message: 'Geolocation blocked by Veil Shield' }); };
                    navigator.geolocation.getCurrentPosition = _deny;
                    navigator.geolocation.watchPosition = _deny;
                  }
                } catch(e) {}
                """.trimIndent()
            )
        }

        if (config.browserAntiFingerprint) {
            val jitter = (sessionSeed and 0x03) + 1
            sb.append(
                """
                try {
                  Object.defineProperty(navigator, 'hardwareConcurrency', { get: () => 4, configurable: true });
                  Object.defineProperty(navigator, 'deviceMemory', { get: () => 4, configurable: true });
                  const _origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
                  CanvasRenderingContext2D.prototype.getImageData = function() {
                    const img = _origGetImageData.apply(this, arguments);
                    if (img && img.data && img.data.length > 4) {
                      img.data[0] = (img.data[0] ^ $jitter) & 0xFF;
                    }
                    return img;
                  };
                  const _origToDataURL = HTMLCanvasElement.prototype.toDataURL;
                  HTMLCanvasElement.prototype.toDataURL = function() {
                    try {
                      const ctx = this.getContext('2d');
                      if (ctx && this.width > 0 && this.height > 0) {
                        const px = _origGetImageData.call(ctx, 0, 0, 1, 1);
                        px.data[0] = (px.data[0] ^ $jitter) & 0xFF;
                        ctx.putImageData(px, 0, 0);
                      }
                    } catch(e) {}
                    return _origToDataURL.apply(this, arguments);
                  };
                  if (typeof WebGLRenderingContext !== 'undefined') {
                    const _origGlGet = WebGLRenderingContext.prototype.getParameter;
                    WebGLRenderingContext.prototype.getParameter = function(p) {
                      if (p === 37445) return 'Google Inc. (Generic)';
                      if (p === 37446) return 'ANGLE (Generic GPU)';
                      return _origGlGet.call(this, p);
                    };
                  }
                } catch(e) {}
                """.trimIndent()
            )
        }

        sb.append("})();")
        return sb.toString()
    }
}

@SuppressLint("SetJavaScriptEnabled")
@Composable
fun ShieldedBrowserScreen(
    state: VeilUiState,
    isDomainBlocked: (String?) -> Boolean = { TrackerBlocklist.isBlockedDomain(it) },
    onLogEvent: (String) -> Unit
) {
    val focusManager = LocalFocusManager.current
    var urlInput by remember { mutableStateOf("https://browserleaks.com/ip") }
    var currentUrl by remember { mutableStateOf("https://browserleaks.com/ip") }
    var loadProgress by remember { mutableIntStateOf(0) }
    var blockedTrackers by remember { mutableIntStateOf(0) }
    var webViewRef by remember { mutableStateOf<WebView?>(null) }
    var scriptHandlerRef by remember { mutableStateOf<ScriptHandler?>(null) }
    var sessionSeed by remember { mutableIntStateOf((System.currentTimeMillis() and 0xFF).toInt()) }

    val targetTz = state.exitInfo?.ianaTz ?: state.activeOsTz
    val targetTzOffset = LeakDiagnostics.effectiveUtcOffsetMinutes(targetTz)
    val targetLocale = CountryLocaleMapper.countryToLocale(state.exitInfo?.countryCode)
    val acceptLanguage = CountryLocaleMapper.buildAcceptLanguageHeader(state.exitInfo?.countryCode)

    val hardeningJs = remember(targetTz, targetTzOffset, targetLocale, state.config, sessionSeed) {
        ShieldedBrowserScriptBuilder.buildHardeningScript(
            ianaTz = targetTz,
            utcOffsetMinutes = targetTzOffset,
            locale = targetLocale,
            config = state.config,
            sessionSeed = sessionSeed
        )
    }

    // Dynamically re-register document-start JS and User-Agent whenever VPN exit or hardening config changes!
    LaunchedEffect(hardeningJs, state.config.browserGenericUserAgent, webViewRef) {
        val wv = webViewRef ?: return@LaunchedEffect
        if (state.config.browserGenericUserAgent) {
            wv.settings.userAgentString = ShieldedBrowserScriptBuilder.GENERIC_MOBILE_USER_AGENT
        }
        if (WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
            runCatching {
                scriptHandlerRef?.remove()
                scriptHandlerRef = WebViewCompat.addDocumentStartJavaScript(wv, hardeningJs, setOf("*"))
            }
        }
    }

    fun navigateTo(raw: String) {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return
        val normalized = when {
            trimmed.startsWith("https://") -> trimmed
            trimmed.startsWith("http://") ->
                if (state.config.browserHttpsOnly) "https://" + trimmed.removePrefix("http://") else trimmed
            else -> "https://$trimmed"
        }
        urlInput = normalized
        currentUrl = normalized
        focusManager.clearFocus()
        webViewRef?.loadUrl(
            normalized,
            mapOf("Accept-Language" to acceptLanguage, "DNT" to "1", "Sec-GPC" to "1")
        )
    }

    fun wipeEphemeralSession() {
        CookieManager.getInstance().removeAllCookies(null)
        CookieManager.getInstance().flush()
        WebStorage.getInstance().deleteAllData()
        webViewRef?.clearCache(true)
        webViewRef?.clearHistory()
        webViewRef?.clearFormData()
        blockedTrackers = 0
        sessionSeed = (System.nanoTime() and 0xFF).toInt()
        onLogEvent("Wiped Shielded Browser cookies, cache, storage, and rotated fingerprint seed")
    }

    Column(modifier = Modifier.fillMaxSize()) {
        // Shielded telemetry strip
        Surface(
            color = MaterialTheme.colorScheme.surfaceVariant,
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 10.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(Icons.Filled.Lock, contentDescription = null, tint = VeilColors.Protected, modifier = Modifier.size(16.dp))
                Text("TZ: $targetTz", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold)
                Text("•", color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("Locale: $targetLocale", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold)
                Text("•", color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(
                    text = if (state.config.browserAntiFingerprint) "FP-Shield: ON" else "FP-Shield: OFF",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (state.config.browserAntiFingerprint) VeilColors.Protected else VeilColors.Partial
                )
                Text("•", color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(
                    text = if (state.config.browserHttpsOnly) "HTTPS-Only" else "HTTP Allowed",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (state.config.browserHttpsOnly) VeilColors.Protected else VeilColors.Partial
                )
                Text("•", color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(
                    text = "Blocked: $blockedTrackers",
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = VeilColors.Protected
                )
            }
        }

        // Address bar & controls
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surface)
                .padding(horizontal = 8.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(
                onClick = { if (webViewRef?.canGoBack() == true) webViewRef?.goBack() },
                modifier = Modifier.size(34.dp)
            ) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", modifier = Modifier.size(18.dp))
            }
            IconButton(
                onClick = { if (webViewRef?.canGoForward() == true) webViewRef?.goForward() },
                modifier = Modifier.size(34.dp)
            ) {
                Icon(Icons.AutoMirrored.Filled.ArrowForward, contentDescription = "Forward", modifier = Modifier.size(18.dp))
            }
            OutlinedTextField(
                value = urlInput,
                onValueChange = { urlInput = it },
                singleLine = true,
                modifier = Modifier.weight(1f),
                textStyle = MaterialTheme.typography.bodySmall,
                shape = RoundedCornerShape(10.dp),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                keyboardActions = KeyboardActions(onGo = { navigateTo(urlInput) })
            )
            IconButton(
                onClick = { webViewRef?.reload() },
                modifier = Modifier.size(34.dp)
            ) {
                Icon(Icons.Filled.Refresh, contentDescription = "Reload", modifier = Modifier.size(18.dp))
            }
            IconButton(
                onClick = { wipeEphemeralSession() },
                modifier = Modifier.size(34.dp)
            ) {
                Icon(Icons.Filled.DeleteSweep, contentDescription = "Wipe Session", tint = VeilColors.Partial, modifier = Modifier.size(18.dp))
            }
        }

        // Quick leak-test bookmarks
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 10.dp, vertical = 2.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf(
                "BrowserLeaks IP" to "https://browserleaks.com/ip",
                "JS Timezone" to "https://browserleaks.com/javascript",
                "WebRTC Test" to "https://browserleaks.com/webrtc",
                "Canvas FP" to "https://browserleaks.com/canvas",
                "IPLeak" to "https://ipleak.net",
                "EFF CoverYourTracks" to "https://coveryourtracks.eff.org"
            ).forEach { (label, url) ->
                AssistChip(
                    onClick = { navigateTo(url) },
                    label = { Text(label, style = MaterialTheme.typography.labelSmall) }
                )
            }
        }

        if (loadProgress in 1..99) {
            LinearProgressIndicator(
                progress = { loadProgress / 100f },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(2.dp)
            )
        }

        AndroidView(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            factory = { ctx ->
                WebView(ctx).apply {
                    settings.javaScriptEnabled = true
                    settings.domStorageEnabled = true
                    settings.allowFileAccess = false
                    settings.allowContentAccess = false
                    settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                    settings.setGeolocationEnabled(false)
                    if (state.config.browserGenericUserAgent) {
                        settings.userAgentString = ShieldedBrowserScriptBuilder.GENERIC_MOBILE_USER_AGENT
                    }
                    settings.thirdPartyCookiesEnabled(this, false)

                    if (WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
                        runCatching {
                            scriptHandlerRef = WebViewCompat.addDocumentStartJavaScript(this, hardeningJs, setOf("*"))
                        }
                    }

                    webChromeClient = object : WebChromeClient() {
                        override fun onProgressChanged(view: WebView?, newProgress: Int) {
                            loadProgress = newProgress
                        }

                        override fun onGeolocationPermissionsShowPrompt(
                            origin: String?,
                            callback: GeolocationPermissions.Callback?
                        ) {
                            callback?.invoke(origin, false, false)
                        }
                    }

                    webViewClient = object : WebViewClient() {
                        override fun shouldOverrideUrlLoading(
                            view: WebView?,
                            request: WebResourceRequest?
                        ): Boolean {
                            val reqUrl = request?.url?.toString() ?: return false
                            if (state.config.browserHttpsOnly && reqUrl.startsWith("http://")) {
                                val upgraded = "https://" + reqUrl.removePrefix("http://")
                                view?.loadUrl(
                                    upgraded,
                                    mapOf("Accept-Language" to acceptLanguage, "DNT" to "1", "Sec-GPC" to "1")
                                )
                                return true
                            }
                            return false
                        }

                        override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                            super.onPageStarted(view, url, favicon)
                            if (url != null) urlInput = url
                            view?.evaluateJavascript(hardeningJs, null)
                        }

                        override fun shouldInterceptRequest(
                            view: WebView?,
                            request: WebResourceRequest?
                        ): WebResourceResponse? {
                            val uri = request?.url ?: return super.shouldInterceptRequest(view, request)
                            if (state.config.browserHttpsOnly && uri.scheme.equals("http", ignoreCase = true)) {
                                return WebResourceResponse(
                                    "text/plain",
                                    "utf-8",
                                    403,
                                    "Cleartext Blocked by Veil",
                                    emptyMap(),
                                    ByteArrayInputStream(ByteArray(0))
                                )
                            }
                            if (state.config.browserBlockTrackers && isDomainBlocked(uri.host)) {
                                blockedTrackers++
                                return WebResourceResponse(
                                    "text/plain",
                                    "utf-8",
                                    204,
                                    "Blocked by Veil",
                                    emptyMap(),
                                    ByteArrayInputStream(ByteArray(0))
                                )
                            }
                            return super.shouldInterceptRequest(view, request)
                        }
                    }

                    webViewRef = this
                    loadUrl(currentUrl, mapOf("Accept-Language" to acceptLanguage, "DNT" to "1", "Sec-GPC" to "1"))
                }
            }
        )
    }
}

private fun WebSettings.thirdPartyCookiesEnabled(webView: WebView, enabled: Boolean) {
    runCatching {
        CookieManager.getInstance().setAcceptThirdPartyCookies(webView, enabled)
    }
}
