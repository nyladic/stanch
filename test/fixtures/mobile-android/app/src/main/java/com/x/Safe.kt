package com.x

class Safe(private val prefs: EncryptedSharedPreferences) {
    fun save(token: String) {
        prefs.edit().putString("auth_token", token).apply()
    }
}

class Careful : WebViewClient() {
    override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
        handler.cancel()
    }
}
