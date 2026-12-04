import Security

func saveSecure(token: String) {
    let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: "authToken"]
    SecItemAdd(query as CFDictionary, nil)
}
