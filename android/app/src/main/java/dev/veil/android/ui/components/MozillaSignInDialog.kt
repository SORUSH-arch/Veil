package dev.veil.android.ui.components

import android.annotation.SuppressLint
import android.net.Uri
import android.webkit.CookieManager
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import dev.veil.android.vpn.FxaAuthManager
import dev.veil.android.vpn.MozillaAccount
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.security.SecureRandom

/**
 * Native in-app Mozilla Account sign-in dialog using Android WebView + Firefox WebChannel bridge.
 * Captures the FxA sessionToken without requiring Firefox to be installed on Android.
 */
@SuppressLint("SetJavaScriptEnabled")
@Composable
fun MozillaSignInDialog(
    onSignedIn: (MozillaAccount) -> Unit,
    onDismiss: () -> Unit
) {
    var loading by remember { mutableStateOf(true) }
    var statusText by remember { mutableStateOf("Sign in to your free Mozilla account") }
    var capturedAccount by remember { mutableStateOf<MozillaAccount?>(null) }

    val signInUrl = remember { buildFxaSignInUrl() }

    DisposableEffect(Unit) {
        onDispose {
            runCatching {
                CookieManager.getInstance().removeAllCookies(null)
                CookieManager.getInstance().flush()
            }
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = MaterialTheme.colorScheme.background
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = statusText,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(modifier = Modifier.weight(1f))
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.Filled.Close, contentDescription = "Close sign-in")
                    }
                }
                if (loading) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }

                AndroidView(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f),
                    factory = { ctx ->
                        WebView(ctx).apply {
                            settings.javaScriptEnabled = true
                            settings.domStorageEnabled = true
                            settings.userAgentString = FxaAuthManager.FIREFOX_UA
                            CookieManager.getInstance().setAcceptCookie(true)
                            CookieManager.getInstance().setAcceptThirdPartyCookies(this, true)

                            addJavascriptInterface(
                                object {
                                    @JavascriptInterface
                                    fun postMessage(rawJson: String) {
                                        val obj = runCatching {
                                            Json.parseToJsonElement(rawJson).jsonObject
                                        }.getOrNull() ?: return
                                        val type = obj["t"]?.jsonPrimitive?.content ?: return
                                        if (type == "login") {
                                            val acctObj = obj["account"]?.jsonObject ?: return
                                            val tok = acctObj["sessionToken"]?.jsonPrimitive?.content ?: return
                                            val email = acctObj["email"]?.jsonPrimitive?.content
                                            val uid = acctObj["uid"]?.jsonPrimitive?.content
                                            val verified = acctObj["verified"]?.jsonPrimitive?.booleanOrNull ?: false
                                            val acct = MozillaAccount(
                                                email = email,
                                                uid = uid,
                                                sessionToken = tok,
                                                source = "webview",
                                                verified = verified
                                            )
                                            post {
                                                capturedAccount = acct
                                                if (verified) {
                                                    statusText = "Signed in!"
                                                    onSignedIn(acct)
                                                } else {
                                                    statusText = "Enter email verification code..."
                                                }
                                            }
                                        } else if (type == "done") {
                                            post {
                                                capturedAccount?.let { onSignedIn(it.copy(verified = true)) }
                                            }
                                        }
                                    }
                                },
                                BRIDGE_NAME
                            )

                            webViewClient = object : WebViewClient() {
                                override fun shouldOverrideUrlLoading(
                                    view: WebView?,
                                    request: WebResourceRequest?
                                ): Boolean {
                                    val url = request?.url?.toString() ?: return false
                                    return !ALLOWED_HOSTS.containsMatchIn(url)
                                }

                                override fun onPageStarted(view: WebView?, url: String?, favicon: android.graphics.Bitmap?) {
                                    loading = true
                                    view?.evaluateJavascript(WEBCHANNEL_JS, null)
                                }

                                override fun onPageFinished(view: WebView?, url: String?) {
                                    loading = false
                                    view?.evaluateJavascript(WEBCHANNEL_JS, null)
                                }
                            }
                            loadUrl(signInUrl)
                        }
                    }
                )
            }
        }
    }
}

private const val FXA_ORIGIN = "https://accounts.firefox.com"
private const val BRIDGE_NAME = "veilFxaBridge"
private val ALLOWED_HOSTS = Regex(
    """^https://([\w-]+\.)*(firefox\.com|mozilla\.org|mozilla\.com|google\.com|gstatic\.com|apple\.com)(/|:|$)"""
)

private fun random43(): String {
    val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    val rng = SecureRandom()
    return CharArray(43) { i -> alphabet[rng.nextInt(64) and (if (i == 42) 0x3C else 0x3F)] }.concatToString()
}

private fun buildFxaSignInUrl(): String {
    val params = linkedMapOf(
        "context" to "oauth_webchannel_v1",
        "service" to "vpn",
        "client_id" to FxaAuthManager.FIREFOX_CLIENT_ID,
        "state" to random43(),
        "code_challenge" to random43(),
        "code_challenge_method" to "S256",
        "access_type" to "offline",
        "response_type" to "code",
        "action" to "email",
        "entrypoint" to "veil"
    )
    return "$FXA_ORIGIN/?" + params.entries.joinToString("&") { (k, v) -> "$k=${Uri.encode(v)}" }
}

private const val WEBCHANNEL_JS = """(() => {
  if (location.origin !== "https://accounts.firefox.com" || window.__veilFxaBound || !window.veilFxaBridge) return;
  window.__veilFxaBound = true;
  const post = (m) => window.veilFxaBridge.postMessage(JSON.stringify(m));
  const reply = (command, messageId, data) =>
    window.dispatchEvent(new CustomEvent("WebChannelMessageToContent", {
      detail: { id: "account_updates", message: { command, messageId, data } }
    }));
  window.addEventListener("WebChannelMessageToChrome", (e) => {
    let d;
    try { d = typeof e.detail === "string" ? JSON.parse(e.detail) : e.detail; } catch { return; }
    if (!d || d.id !== "account_updates" || !d.message) return;
    const { command, messageId, data } = d.message;
    if (command === "fxaccounts:fxa_status") {
      reply(command, messageId, {
        clientId: "5882386c6d801776",
        capabilities: { engines: [], multiService: true, pairing: false, choose_what_to_sync: false, keys_optional: true, can_link_account_uid: true }
      });
    } else if (command === "fxaccounts:can_link_account") {
      reply(command, messageId, { ok: true });
    } else if (command === "fxaccounts:oauth_flow_is_active") {
      reply(command, messageId, { isActive: true });
    } else if (command === "fxaccounts:login" && data && data.sessionToken) {
      post({ t: "login", account: { email: data.email, sessionToken: data.sessionToken, uid: data.uid, verified: !!data.verified } });
    } else if (command === "fxaccounts:oauth_login") {
      post({ t: "done" });
    }
  });
})();"""
