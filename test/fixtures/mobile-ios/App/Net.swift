import Foundation

func save(token: String) {
    UserDefaults.standard.set(token, forKey: "authToken")
    UserDefaults.standard.set("dark", forKey: "theme")
}

final class Loose: NSObject, URLSessionDelegate {
    func urlSession(_ s: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    }
}
