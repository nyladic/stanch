package com.x

class Web : WebViewClient() {
    override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
        handler.proceed()
    }
}

class Store(private val prefs: SharedPreferences) {
    fun save(token: String) {
        prefs.edit().putString("auth_token", token).apply()
        prefs.edit().putString("language", "en").apply()
    }
}

val relaxed = HostnameVerifier { _, _ -> true }
