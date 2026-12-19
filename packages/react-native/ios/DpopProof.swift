import CryptoKit
import Foundation

/// Builds and signs an RFC 9449 DPoP proof with the key under an alias. The
/// header (`typ`, the pinned `alg` ES256, the public-only `jwk`), `jti` and
/// `iat` are set here; the caller gives only the request binding and the
/// optional `nonce` and `ath`.
enum DpopProof {
    private static let lock = NSLock()

    static func create(alias: String, htm: String, htu: String, nonce: String?, ath: String?) throws -> String {
        try locked {
            let point = try DpopKeychain.publicCoordinates(alias: alias)
            let jwk: [String: String] = [
                "kty": "EC", "crv": "P-256", "x": base64UrlNoPad(point.x), "y": base64UrlNoPad(point.y),
            ]
            let header: [String: Any] = ["typ": "dpop+jwt", "alg": "ES256", "jwk": jwk]
            var payload: [String: Any] = [
                "htm": htm,
                "htu": htu,
                "iat": Int(Date().timeIntervalSince1970),
                "jti": UUID().uuidString.lowercased(),
            ]
            if let nonce { payload["nonce"] = nonce }
            if let ath { payload["ath"] = ath }
            let signingInput = try encode(header) + "." + encode(payload)
            let signature = try DpopKeychain.sign(alias: alias, input: Data(signingInput.utf8))
            return signingInput + "." + base64UrlNoPad(signature)
        }
    }

    /// RFC 7638 thumbprint of the public key under `alias` (created when there is none).
    static func thumbprint(alias: String) throws -> String {
        try locked {
            let point = try DpopKeychain.publicCoordinates(alias: alias)
            let canonical =
                #"{"crv":"P-256","kty":"EC","x":"\#(base64UrlNoPad(point.x))","y":"\#(base64UrlNoPad(point.y))"}"#
            return base64UrlNoPad(Data(SHA256.hash(data: Data(canonical.utf8))))
        }
    }

    static func delete(alias: String) throws {
        try locked { try DpopKeychain.destroy(alias: alias) }
    }

    private static func locked<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    private static func encode(_ object: [String: Any]) throws -> String {
        base64UrlNoPad(try JSONSerialization.data(withJSONObject: object, options: [.withoutEscapingSlashes]))
    }

    static func base64UrlNoPad(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
