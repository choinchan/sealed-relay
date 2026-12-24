import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// App-specific names, supplied by the caller (same fields as the Python `Profile`).
public struct Profile: Sendable {
    public let app: String
    public let salt: Data
    public let codePrefix: String

    public init(app: String, salt: Data, codePrefix: String) {
        self.app = app
        self.salt = salt
        self.codePrefix = codePrefix
    }

    public var requestAbout: String { app + ":req" }
    public func replyAbout(_ nonce: String) -> String { app + ":res:" + nonce }
    public func askAbout(_ id: String) -> String { app + ":ask:" + id }

    public func makeCode(_ secret: Data) -> String { codePrefix + "-" + Wire.base64url(secret) }

    /// Finds a pairing code inside surrounding text (e.g. a copied chat message).
    public func findCode(in text: String) -> Data? {
        let pattern = NSRegularExpression.escapedPattern(for: codePrefix) + "-[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"
        guard let r = text.range(of: pattern, options: .regularExpression) else { return nil }
        let body = text[r].dropFirst(codePrefix.count + 1)
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        return Data(base64Encoded: body + "=")
    }
}

public enum SealedRelayError: Error, Equatable {
    case badSecretLength
    case broken
}

public enum Wire {
    public static func base64url(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}

/// One 32-byte secret yields a name tag for the relay (`token`) and the AES-256-GCM key (`sealKey`).
public struct Keys {
    public let profile: Profile
    public let token: String
    public let hash: String
    let sealKey: SymmetricKey

    public init(secret: Data, profile: Profile) throws {
        guard secret.count == 32 else { throw SealedRelayError.badSecretLength }
        self.profile = profile
        let raw = Keys.derive(secret, profile.salt, "token").withUnsafeBytes { Data($0) }
        token = Wire.base64url(raw)
        hash = SHA256.hash(data: Data(token.utf8)).map { String(format: "%02x", $0) }.joined()
        sealKey = Keys.derive(secret, profile.salt, "seal")
    }

    private static func derive(_ secret: Data, _ salt: Data, _ info: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: salt,
                               info: Data(info.utf8), outputByteCount: 32)
    }

    /// Seals `plain` with a fresh random nonce. `about` is authenticated, so a note sealed for one purpose
    /// cannot be opened as another.
    public func seal(_ plain: Data, about: String) throws -> String {
        guard let combined = try AES.GCM.seal(plain, using: sealKey, authenticating: Data(about.utf8)).combined else {
            throw SealedRelayError.broken
        }
        return combined.base64EncodedString()
    }

    /// Test-only route with a chosen nonce (internal: reachable through `@testable import` only).
    func sealWithFixedNonce(_ plain: Data, about: String, nonce: Data) throws -> String {
        let box = try AES.GCM.seal(plain, using: sealKey, nonce: AES.GCM.Nonce(data: nonce), authenticating: Data(about.utf8))
        return box.combined!.base64EncodedString()
    }

    public func open(_ sealed: String, about: String) throws -> Data {
        guard let raw = Data(base64Encoded: sealed) else { throw SealedRelayError.broken }
        do {
            return try AES.GCM.open(AES.GCM.SealedBox(combined: raw), using: sealKey, authenticating: Data(about.utf8))
        } catch {
            throw SealedRelayError.broken
        }
    }

    /// Opens and requires the content to be a JSON object.
    public func openObject(_ sealed: String, about: String) throws -> [String: Any] {
        guard let obj = try? JSONSerialization.jsonObject(with: open(sealed, about: about)) as? [String: Any] else {
            throw SealedRelayError.broken
        }
        return obj
    }
}

/// Client side of the envelope: adds `ts` and `nonce`, and reads the reply bound to that nonce.
public struct Sender {
    public let keys: Keys
    let clock: () -> Double

    public init(keys: Keys, clock: @escaping () -> Double = { Date().timeIntervalSince1970 }) {
        self.keys = keys
        self.clock = clock
    }

    public func request(_ op: [String: Any], nonce: String = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()) throws -> (nonce: String, sealed: String) {
        var body = op
        body["ts"] = clock()
        body["nonce"] = nonce
        let json = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
        return (nonce, try keys.seal(json, about: keys.profile.requestAbout))
    }

    public func readReply(nonce: String, sealed: String) throws -> [String: Any] {
        try keys.openObject(sealed, about: keys.profile.replyAbout(nonce))
    }
}
