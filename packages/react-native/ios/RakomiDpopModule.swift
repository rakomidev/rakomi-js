import ExpoModulesCore

/// The `RakomiDpop` Expo module: DPoP proofs signed with a key in the
/// Secure Enclave (a Keychain key where the device has no Secure Enclave).
public final class RakomiDpopModule: Module {
    public func definition() -> ModuleDefinition {
        Name("RakomiDpop")

        AsyncFunction("createDpopProof") { (alias: String, htm: String, htu: String, nonce: String?, ath: String?) in
            let alias = try Self.checked(alias)
            return try Self.keystore { try DpopProof.create(alias: alias, htm: htm, htu: htu, nonce: nonce, ath: ath) }
        }

        AsyncFunction("dpopJktThumbprint") { (alias: String) in
            let alias = try Self.checked(alias)
            return try Self.keystore { try DpopProof.thumbprint(alias: alias) }
        }

        AsyncFunction("dpopKeyBacking") { (alias: String) in
            let alias = try Self.checked(alias)
            return try Self.keystore { try DpopKeychain.backing(alias: alias) }
        }

        AsyncFunction("deleteDpopKey") { (alias: String) in
            let alias = try Self.checked(alias)
            try Self.keystore { try DpopProof.delete(alias: alias) }
        }
    }

    private static func checked(_ alias: String) throws -> String {
        guard DpopKeychain.isDpopAlias(alias) else { throw InvalidAliasException() }
        return alias
    }

    /// A keystore failure reaches JavaScript as its kind only, never the Keychain's text.
    private static func keystore<T>(_ body: () throws -> T) throws -> T {
        do {
            return try body()
        } catch {
            throw KeystoreException(DpopKeychain.Failure.kind(of: error))
        }
    }
}

final class KeystoreException: GenericException<String>, @unchecked Sendable {
    override var reason: String { "keystore error: \(param)" }
}

final class InvalidAliasException: Exception, @unchecked Sendable {
    override var reason: String { "not a DPoP key alias" }
}
