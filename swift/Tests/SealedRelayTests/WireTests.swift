import Foundation
import XCTest
@testable import SealedRelay

private struct Vectors: Decodable {
    struct P: Decodable { let app: String; let salt_utf8: String; let code_prefix: String }
    struct K: Decodable { let name: String; let secret_hex: String; let token: String; let hash: String; let code: String }
    struct S: Decodable { let key: String; let about: String; let plain: String; let nonce_hex: String; let sealed: String }
    struct R: Decodable { let why: String; let key: String; let about: String; let sealed: String }
    let profile: P
    let keys: [K]
    let seals: [S]
    let rejects: [R]
}

private func hex(_ s: String) -> Data {
    var d = Data()
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        d.append(UInt8(s[i..<j], radix: 16)!)
        i = j
    }
    return d
}

final class WireTests: XCTestCase {
    private func load() throws -> (Vectors, Profile, [String: Keys]) {
        // swift/Tests/SealedRelayTests/WireTests.swift -> repo root/vectors/vectors.json (one shared file, not a copy)
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("vectors/vectors.json")
        let v = try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
        let profile = Profile(app: v.profile.app, salt: Data(v.profile.salt_utf8.utf8), codePrefix: v.profile.code_prefix)
        var keys: [String: Keys] = [:]
        for k in v.keys { keys[k.name] = try Keys(secret: hex(k.secret_hex), profile: profile) }
        return (v, profile, keys)
    }

    func testKeyDerivationMatchesPython() throws {
        let (v, profile, keys) = try load()
        for k in v.keys {
            XCTAssertEqual(keys[k.name]!.token, k.token)
            XCTAssertEqual(keys[k.name]!.hash, k.hash)
            XCTAssertEqual(profile.makeCode(hex(k.secret_hex)), k.code)
            XCTAssertEqual(profile.findCode(in: "x \(k.code) y"), hex(k.secret_hex))
        }
    }

    func testSealReproducesPythonAndOpensIt() throws {
        let (v, _, keys) = try load()
        XCTAssertFalse(v.seals.isEmpty)
        for s in v.seals {
            let k = keys[s.key]!
            XCTAssertEqual(try k.sealWithFixedNonce(Data(s.plain.utf8), about: s.about, nonce: hex(s.nonce_hex)), s.sealed)
            XCTAssertEqual(String(decoding: try k.open(s.sealed, about: s.about), as: UTF8.self), s.plain)
        }
    }

    func testRejects() throws {
        let (v, _, keys) = try load()
        XCTAssertFalse(v.rejects.isEmpty)
        for r in v.rejects {
            XCTAssertThrowsError(try keys[r.key]!.open(r.sealed, about: r.about), r.why) {
                XCTAssertEqual($0 as? SealedRelayError, .broken)
            }
        }
    }

    func testRandomNonceAndRoundTrip() throws {
        let (_, profile, _) = try load()
        let k = try Keys(secret: Data(repeating: 7, count: 32), profile: profile)
        let a = try k.seal(Data("{}".utf8), about: "demo1:req"), b = try k.seal(Data("{}".utf8), about: "demo1:req")
        XCTAssertNotEqual(a, b)
        XCTAssertEqual(try k.open(a, about: "demo1:req"), Data("{}".utf8))
        XCTAssertThrowsError(try k.open(a, about: "demo1:res:x"))
    }

    func testSecretLengthAndGarbage() throws {
        let (_, profile, _) = try load()
        XCTAssertThrowsError(try Keys(secret: Data(count: 5), profile: profile))
        let k = try Keys(secret: Data(repeating: 1, count: 32), profile: profile)
        for junk in ["", "!!!", "AAAA"] { XCTAssertThrowsError(try k.open(junk, about: "demo1:req")) }
    }

    func testSenderEnvelope() throws {
        let (_, profile, _) = try load()
        let k = try Keys(secret: Data(repeating: 9, count: 32), profile: profile)
        let (nonce, sealed) = try Sender(keys: k, clock: { 1_700_000_000 }).request(["op": "ping"], nonce: "abcdef012345")
        let body = try k.openObject(sealed, about: profile.requestAbout)
        XCTAssertEqual(body["op"] as? String, "ping")
        XCTAssertEqual(body["nonce"] as? String, nonce)
        XCTAssertEqual(body["ts"] as? Double, 1_700_000_000)
        let reply = try k.seal(Data("{\"ok\":true}".utf8), about: profile.replyAbout(nonce))
        XCTAssertEqual(try Sender(keys: k).readReply(nonce: nonce, sealed: reply)["ok"] as? Bool, true)
        XCTAssertThrowsError(try Sender(keys: k).readReply(nonce: "other-nonce-1", sealed: reply))
    }
}
