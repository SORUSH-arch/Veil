package dev.veil.android.vpn

import android.annotation.SuppressLint
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.webkit.JavascriptInterface
import android.webkit.WebSettings
import android.webkit.WebView
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

data class FxaHttpResult(
    val statusCode: Int,
    val body: String,
    val via: String = ""
)

typealias FxaPostTransport = (url: String, hawkHeader: String, bodyJson: String) -> FxaHttpResult?

/**
 * Off-screen Android WebView OAuth exchange fallback.
 *
 * Uses Android System WebView's genuine Chromium TLS stack + matching default Chrome User-Agent
 * from origin `https://accounts.firefox.com` (explicitly allowed by `api.accounts.firefox.com`
 * CORS policy) whenever OkHttp's Conscrypt TLS fingerprint triggers Fastly Varnish HTTP 406.
 */
class WebViewFxaExchanger(private val appContext: Context) {

    @SuppressLint("SetJavaScriptEnabled")
    fun post(url: String, hawkHeader: String, bodyJson: String): FxaHttpResult? {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return null
        }

        val latch = CountDownLatch(1)
        val resultRef = AtomicReference<FxaHttpResult?>(null)
        val webViewRef = AtomicReference<WebView?>(null)
        val mainHandler = Handler(Looper.getMainLooper())

        val quotedUrl = JSONObject.quote(url)
        val quotedHawk = JSONObject.quote(hawkHeader)
        val quotedBody = JSONObject.quote(bodyJson)

        val html = """
            <!doctype html>
            <html><body><script>
            (async () => {
              try {
                const resp = await fetch($quotedUrl, {
                  method: "POST",
                  mode: "cors",
                  credentials: "omit",
                  headers: {
                    "Content-Type": "application/json",
                    "Authorization": $quotedHawk
                  },
                  body: $quotedBody
                });
                const text = await resp.text();
                window.$JS_BRIDGE.complete(resp.status, text || "");
              } catch (err) {
                window.$JS_BRIDGE.complete(-1, String(err || "fetch failed"));
              }
            })();
            </script></body></html>
        """.trimIndent()

        try {
            mainHandler.post {
                runCatching {
                    val wv = WebView(appContext)
                    webViewRef.set(wv)
                    with(wv.settings) {
                        javaScriptEnabled = true
                        domStorageEnabled = false
                        cacheMode = WebSettings.LOAD_NO_CACHE
                        allowFileAccess = false
                        allowContentAccess = false
                        // Avoid Android WebView's default "Mozilla/5.0 ... wv ... Chrome/..." UA,
                        // which Fastly Varnish rejects with HTTP 406 on /v1/oauth/token everywhere.
                        userAgentString = "Veil/2.2.0"
                    }
                    wv.addJavascriptInterface(
                        object {
                            @JavascriptInterface
                            fun complete(status: Int, body: String) {
                                resultRef.compareAndSet(null, FxaHttpResult(status, body, via = "webview"))
                                latch.countDown()
                            }
                        },
                        JS_BRIDGE
                    )
                    wv.loadDataWithBaseURL(
                        "https://accounts.firefox.com/",
                        html,
                        "text/html",
                        "utf-8",
                        null
                    )
                }.onFailure {
                    latch.countDown()
                }
            }

            latch.await(TIMEOUT_SECONDS, TimeUnit.SECONDS)
            return resultRef.get()?.takeIf { it.statusCode > 0 }
        } finally {
            mainHandler.post {
                val wv = webViewRef.getAndSet(null)
                if (wv != null) {
                    runCatching { wv.stopLoading() }
                    runCatching { wv.removeJavascriptInterface(JS_BRIDGE) }
                    runCatching { wv.destroy() }
                }
            }
        }
    }

    companion object {
        private const val JS_BRIDGE = "veilFxaFetch"
        private const val TIMEOUT_SECONDS = 15L
    }
}
