package com.x;

public class Pay {
    void connect(HttpsURLConnection c) {
        c.setHostnameVerifier(SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);
    }
    public void checkServerTrusted(X509Certificate[] chain, String authType) {
    }
}
