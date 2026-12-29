import Foundation
import Testing
import Crypto
import SwiftOAuthCore
import SwiftSealedStore

@testable import SwiftOAuthClient

/// The credential file in SwiftSealedStore's format, and the files earlier versions wrote.
///
/// Each expected value comes from outside the store under test: the legacy files are made with
/// swift-crypto's `AES.GCM.seal(_:using:).combined` directly, which is what every earlier
/// version wrote, and the sealed format's first bytes are SwiftSealedStore's published magic,
/// `SEAL` then format 1 and algorithm 1.
@Suite("Encrypted file storage: the sealed format")
struct SealedFormatStorageTests {

    /// What a new file starts with: `S E A L`, format version 1, AES-256-GCM.
    private static let sealedMagic: [UInt8] = [0x53, 0x45, 0x41, 0x4C, 0x01, 0x01]

    @Test("A new file is written in SwiftSealedStore's format, under the key's ID")
    func newFileIsSealed() async throws {
        let location = temporaryFile()
        defer { try? FileManager.default.removeItem(at: location) }

        let storage = try EncryptedFileClientStorage(url: location, key: fixedKey())
        try await storage.store(credential(access: "the-token"), for: .testConnection)

        let raw = try Data(contentsOf: location)
        #expect(Array(raw.prefix(6)) == Self.sealedMagic)
        #expect(try SealedHeader.peek(raw).keyID == SealingKeyID(master: fixedKey()))
    }

    @Test("A file an earlier version wrote still opens, and the next write moves it to the sealed format")
    func legacyFileOpensThenIsResealed() async throws {
        let location = temporaryFile()
        defer { try? FileManager.default.removeItem(at: location) }
        try writeLegacyFile(at: location, credentials: ["acme/test/123": credential(access: "legacy-token")], key: fixedKey())

        let storage = try EncryptedFileClientStorage(url: location, key: fixedKey())
        let recovered = try await storage.credential(for: .testConnection)
        #expect(recovered?.accessToken == "legacy-token")

        // Reading alone does not rewrite the file.
        #expect(Array(try Data(contentsOf: location).prefix(6)) != Self.sealedMagic)

        try await storage.store(credential(access: "rotated"), for: .testConnection)
        #expect(Array(try Data(contentsOf: location).prefix(6)) == Self.sealedMagic)

        let reopened = try EncryptedFileClientStorage(url: location, key: fixedKey())
        #expect(try await reopened.credential(for: .testConnection)?.accessToken == "rotated")
    }

    /// The point of the context: SwiftMCPClient's registration file sits beside this one under
    /// the same key, and must not open as a credential file.
    @Test("A value sealed under the same key for another context is refused")
    func otherContextRefused() async throws {
        let location = temporaryFile()
        defer { try? FileManager.default.removeItem(at: location) }

        let plaintext = try JSONEncoder().encode(["acme/test/123": credential(access: "elsewhere")])
        let other = try SealingContext(namespace: "swiftmcpclient", purpose: "registration-store")
        let sealed = try SealedValue.seal(plaintext, context: other, keys: SealingKeyRing(active: fixedKey()))
        try sealed.write(to: location)

        let storage = try EncryptedFileClientStorage(url: location, key: fixedKey())
        await #expect(throws: StorageError.cannotDecrypt) {
            try await storage.credential(for: .testConnection)
        }
    }

    @Test("The credential file's context is (swift-oauth, client-storage)")
    func contextIsTheDesigns() async throws {
        let location = temporaryFile()
        defer { try? FileManager.default.removeItem(at: location) }

        let storage = try EncryptedFileClientStorage(url: location, key: fixedKey())
        try await storage.store(credential(access: "the-token"), for: .testConnection)

        // Opened here with SwiftSealedStore alone, under the context the design names.
        let context = try SealingContext(namespace: "swift-oauth", purpose: "client-storage")
        let opened = try SealedValue.open(Data(contentsOf: location), context: context, keys: SealingKeyRing(active: fixedKey()))
        let decoded = try JSONDecoder().decode([String: StoredCredential].self, from: opened.plaintext)
        #expect(decoded["acme/test/123"]?.accessToken == "the-token")
    }

    /// Rotation, which the headerless format could not do.
    @Test("With a key ring, a file under a retired key opens and is rewritten under the active key")
    func keyRingRotates() async throws {
        let location = temporaryFile()
        defer { try? FileManager.default.removeItem(at: location) }

        let old = try EncryptedFileClientStorage(url: location, key: fixedKey(0x01))
        try await old.store(credential(access: "before-rotation"), for: .testConnection)

        let ring = try SealingKeyRing(active: fixedKey(0x02), retired: [RetiredSealingKey(fixedKey(0x01))])
        let rotated = try EncryptedFileClientStorage(url: location, keys: ring)
        #expect(try await rotated.credential(for: .testConnection)?.accessToken == "before-rotation")

        try await rotated.store(credential(access: "after-rotation"), for: .testConnection)
        #expect(try SealedHeader.peek(Data(contentsOf: location)).keyID == SealingKeyID(master: fixedKey(0x02)))
    }

    @Test("With a key ring and no legacy key, a file an earlier version wrote is refused")
    func keyRingWithoutLegacyRefusesLegacy() async throws {
        let location = temporaryFile()
        defer { try? FileManager.default.removeItem(at: location) }
        try writeLegacyFile(at: location, credentials: ["acme/test/123": credential(access: "legacy-token")], key: fixedKey())

        let storage = try EncryptedFileClientStorage(url: location, keys: SealingKeyRing(active: fixedKey()))
        await #expect(throws: StorageError.cannotDecrypt) {
            try await storage.credential(for: .testConnection)
        }
    }

    @Test("With a key ring and a legacy key, a file an earlier version wrote opens")
    func keyRingWithLegacyKeyOpensLegacy() async throws {
        let location = temporaryFile()
        defer { try? FileManager.default.removeItem(at: location) }
        let legacy = Data(repeating: 0x07, count: 16)
        try writeLegacyFile(at: location, credentials: ["acme/test/123": credential(access: "legacy-token")], key: SymmetricKey(data: legacy))

        let storage = try EncryptedFileClientStorage(
            url: location, keys: SealingKeyRing(active: fixedKey()), legacyKey: SymmetricKey(data: legacy))
        #expect(try await storage.credential(for: .testConnection)?.accessToken == "legacy-token")
    }

    /// Earlier versions accepted any AES key. A key the sealed format cannot use as a master
    /// (not 256 bits) keeps working exactly as before rather than failing a caller who upgraded.
    @Test("A 128-bit key keeps the earlier format, readable as before")
    func shortKeyKeepsLegacyFormat() async throws {
        let location = temporaryFile()
        defer { try? FileManager.default.removeItem(at: location) }
        // Bytes, and a key built at each use: a `SymmetricKey` handed to the store and used again
        // after an `await` is a data race on Linux, where it is not `Sendable`.
        let short = Data(repeating: 0x05, count: 16)

        let storage = try EncryptedFileClientStorage(url: location, key: SymmetricKey(data: short))
        try await storage.store(credential(access: "short-key"), for: .testConnection)

        let raw = try Data(contentsOf: location)
        #expect(Array(raw.prefix(6)) != Self.sealedMagic)
        let plaintext = try AES.GCM.open(AES.GCM.SealedBox(combined: raw), using: SymmetricKey(data: short))
        let decoded = try JSONDecoder().decode([String: StoredCredential].self, from: plaintext)
        #expect(decoded["acme/test/123"]?.accessToken == "short-key")
    }
}

// MARK: - Helpers

/// Fixed bytes, built at each use: see `testKey` in EncryptedFileStorageTests for why.
private func fixedKey(_ label: UInt8 = 0x01) -> SymmetricKey {
    SymmetricKey(data: Data(repeating: label, count: 32))
}

/// What every version before the sealed format wrote: the whole JSON, `AES.GCM.combined`, no header.
private func writeLegacyFile(at url: URL, credentials: [String: StoredCredential], key: SymmetricKey) throws {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    let plaintext = try encoder.encode(credentials)
    guard let combined = try AES.GCM.seal(plaintext, using: key).combined else {
        Issue.record("AES.GCM gave no combined form")
        return
    }
    try combined.write(to: url)
}

private func temporaryFile() -> URL {
    FileManager.default.temporaryDirectory
        .appendingPathComponent(UUID().uuidString)
        .appendingPathExtension("credentials")
}

private func credential(access: String) -> StoredCredential {
    StoredCredential(
        accessToken: access,
        refreshToken: "the-refresh",
        accessExpiry: Date(timeIntervalSince1970: 1_767_229_200),
        rotatedAt: Date(timeIntervalSince1970: 1_767_225_600))
}
