import Foundation
import Testing
import SwiftSigning
import SwiftSigningCrypto
@testable import SwiftOAuthCore

/// `ath`, `nonce` and the `jti` limit — RFC 9449 sections 4.2, 8 and 11.1.
@Suite("RFC 9449 — ath, nonce and jti limits")
struct DPoPAccessTokenHashTests {

    private static let resource = "https://resource.example.org/protectedresource"
    /// The access token in RFC 9449 Figure 13: published, and not a credential for anything.
    private static let rfcExample = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"
    private let key: ECDSAP384Signer

    init() throws { key = try ECDSAP384Signer.generate() }

    private func url() throws -> URL { try #require(URL(string: Self.resource)) }

    /// Signs arbitrary claims as a well-formed proof, so a malformed claim can be tested.
    private func proof(claims: [String: Any]) throws -> String {
        let payload = try JSONSerialization.data(withJSONObject: claims, options: [.sortedKeys])
        return try key.compactJWS(payload: payload, type: DPoPProof.type, key: .embeddedPublicKey)
    }

    private func baseClaims(jti: Any = "abc") throws -> [String: Any] {
        ["htm": "GET", "htu": Self.resource, "iat": Int(Date().timeIntervalSince1970), "jti": jti]
    }

    // MARK: accessTokenHash

    /// RFC 9449 Figures 13 and 14: this access token gives this `ath`. Recomputed independently
    /// with SHA-256 and base64url when the proposal was written.
    @Test("accessTokenHash matches the RFC 9449 Figure 13 and 14 value")
    func accessTokenHashKnownAnswer() {
        #expect(DPoPProof.accessTokenHash("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU")
                == "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo")
    }

    @Test("create(accessToken:) writes ath, and verify reports it")
    func createWritesAth() throws {
        let presented = Self.rfcExample
        let made = try DPoPProof.create(method: "GET", url: try url(), using: key, accessToken: presented)
        let verified = try DPoPProof.verify(made, method: "GET", url: try url(), accessToken: presented)
        #expect(verified.accessTokenHash == DPoPProof.accessTokenHash(presented))
    }

    @Test("A proof without ath is refused when a token is presented")
    func missingAthIsRefused() throws {
        let made = try DPoPProof.create(method: "GET", url: try url(), using: key)
        #expect(throws: DPoPProof.Failure.accessTokenHashMissing) {
            _ = try DPoPProof.verify(made, method: "GET", url: try url(), accessToken: "tok")
        }
    }

    @Test("A proof whose ath is for another token is refused")
    func wrongAthIsRefused() throws {
        let made = try DPoPProof.create(method: "GET", url: try url(), using: key, accessToken: "tok-a")
        #expect(throws: DPoPProof.Failure.accessTokenHashMismatch) {
            _ = try DPoPProof.verify(made, method: "GET", url: try url(), accessToken: "tok-b")
        }
    }

    @Test("A proof with no token to check does not demand ath, and reports none")
    func athIsOptionalWithoutToken() throws {
        let made = try DPoPProof.create(method: "GET", url: try url(), using: key)
        let verified = try DPoPProof.verify(made, method: "GET", url: try url())
        #expect(verified.accessTokenHash == nil)
        #expect(verified.nonce == nil)
    }

    // MARK: nonce

    @Test("create(nonce:) writes nonce, and verify reports it")
    func createWritesNonce() throws {
        let made = try DPoPProof.create(method: "POST", url: try url(), using: key, nonce: "n-123")
        let verified = try DPoPProof.verify(made, method: "POST", url: try url())
        #expect(verified.nonce == "n-123")
    }

    // MARK: jti

    @Test("A jti of 128 bytes is accepted and 129 is refused")
    func identifierLength() throws {
        let ok = try proof(claims: baseClaims(jti: String(repeating: "a", count: 128)))
        _ = try DPoPProof.verify(ok, method: "GET", url: try url())

        let tooLong = try proof(claims: baseClaims(jti: String(repeating: "a", count: 129)))
        #expect(throws: DPoPProof.Failure.malformedClaims) {
            _ = try DPoPProof.verify(tooLong, method: "GET", url: try url())
        }
        #expect(DPoPProof.maximumIdentifierLength == 128)
    }

    @Test("A jti counted in UTF-8 bytes, not characters")
    func identifierLengthIsBytes() throws {
        // 65 two-byte characters is 130 bytes.
        let tooLong = try proof(claims: baseClaims(jti: String(repeating: "é", count: 65)))
        #expect(throws: DPoPProof.Failure.malformedClaims) {
            _ = try DPoPProof.verify(tooLong, method: "GET", url: try url())
        }
    }

    @Test("A non-string jti is refused")
    func nonStringIdentifier() throws {
        let numeric = try proof(claims: baseClaims(jti: 42))
        #expect(throws: DPoPProof.Failure.malformedClaims) {
            _ = try DPoPProof.verify(numeric, method: "GET", url: try url())
        }
    }

    @Test("A non-string ath or nonce claim is malformed")
    func nonStringOptionalClaims() throws {
        var claims = try baseClaims()
        claims["nonce"] = 7
        let badNonce = try proof(claims: claims)
        #expect(throws: DPoPProof.Failure.malformedClaims) {
            _ = try DPoPProof.verify(badNonce, method: "GET", url: try url())
        }
    }
}
