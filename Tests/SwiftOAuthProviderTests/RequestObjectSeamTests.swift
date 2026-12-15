import Foundation
import Testing
import SwiftSigning
import SwiftSigningCrypto
@testable import SwiftOAuthCore
@testable import SwiftOAuthProvider

/// Request objects through SwiftSigning: the type RFC 9101 §10.8 recommends, the earlier form
/// that is still read for one release, and ML-DSA-87.
@Suite("RFC 9101 — request objects through the signing seam")
struct RequestObjectSeamTests {

    private typealias Known = RequestObjectKnownAnswers
    private static let hasMLDSA = !StandardFormatMLDSAVerifier.verifiableAlgorithms.isEmpty

    private static let claims: [String: String] = [
        "iss": "client-1", "aud": "https://mcp.example.com",
        "client_id": "client-1", "redirect_uri": "https://app.example.com/callback"
    ]

    private func payload() throws -> Data { try JSONSerialization.data(withJSONObject: Self.claims) }

    private func verify(_ token: String, keys: KeyRing, earlier: Bool? = nil) throws -> RequestObject {
        guard let earlier else {
            // The default, as a caller who passes nothing gets it.
            return try RequestObject.verify(token, clientId: Known.clientId, issuer: Known.issuer, using: keys, now: TestInstant.signing)
        }
        return try RequestObject.verify(
            token, clientId: Known.clientId, issuer: Known.issuer, using: keys, acceptingEarlierTokens: earlier,
            now: TestInstant.signing)
    }

    @Test("The type is the one RFC 9101 registers")
    func type() {
        #expect(RequestObject.type == "oauth-authz-req+jwt")
    }

    @Test("A typed ES384 request object made by OpenSSL, with a derived kid, verifies with the parameter on or off",
          arguments: [true, false])
    func openSSLRequestObject(earlier: Bool) throws {
        var point = Data()
        var index = Known.es384PublicKeyHex.startIndex
        while index < Known.es384PublicKeyHex.endIndex {
            let next = Known.es384PublicKeyHex.index(index, offsetBy: 2)
            point.append(try #require(UInt8(Known.es384PublicKeyHex[index..<next], radix: 16)))
            index = next
        }
        let keys = try KeyRing([try PublicKeyRecord(algorithm: .ecdsaP384SHA384, encodedPublicKey: point)])
        let request = try verify(Known.es384Request, keys: keys, earlier: earlier)
        #expect(request.redirectUri == "https://app.example.com/callback")
        #expect(request.scope == "read")
    }

    @Test("A DPoP-typed token is never a request object, whatever the parameter says", arguments: [true, false])
    func proofIsNotARequestObject(earlier: Bool) throws {
        let signer = try ECDSAP384Signer.generate()
        let token = try CompactJWS.sign(payload: try payload(), using: signer, type: DPoPProof.type)
        #expect(throws: CompactJWS.Failure.wrongType(expected: "oauth-authz-req+jwt")) {
            _ = try verify(token, keys: try KeyRing([signer.publicKey]), earlier: earlier)
        }
    }

    @Test("An object typed JWT, as this package wrote them, is refused by default and accepted with the opt-in")
    func genericType() throws {
        let signer = try ECDSAP384Signer.generate()
        let keys = try KeyRing([signer.publicKey])
        let token = try CompactJWS.sign(payload: try payload(), using: signer, type: CompactJWS.genericType)
        #expect(throws: CompactJWS.Failure.wrongType(expected: "oauth-authz-req+jwt")) {
            _ = try verify(token, keys: keys)
        }
        #expect(throws: CompactJWS.Failure.wrongType(expected: "oauth-authz-req+jwt")) {
            _ = try verify(token, keys: keys, earlier: false)
        }
        #expect(try verify(token, keys: keys, earlier: true).redirectUri == "https://app.example.com/callback")
    }

    @Test("An untyped object that has a kid is refused by default and accepted with the opt-in")
    func untypedObject() throws {
        let signer = try ECDSAP384Signer.generate()
        let keys = try KeyRing([signer.publicKey])
        let token = try signer.compactJWS(payload: try payload(), type: nil, key: .derivedKeyID)
        #expect(throws: CompactJWS.Failure.wrongType(expected: "oauth-authz-req+jwt")) {
            _ = try verify(token, keys: keys)
        }
        #expect(try verify(token, keys: keys, earlier: true).redirectUri == "https://app.example.com/callback")
    }

    @Test("An object with no kid, as this package signed them, is refused by default and accepted with the opt-in")
    func noKeyIdentifier() throws {
        // Signed by hand in the earlier form: no kid, no typ.
        let signer = try ECDSAP384Signer.generate()
        let untyped = try signer.compactJWS(payload: try payload(), type: nil, key: .embeddedPublicKey)
        let keys = try KeyRing([signer.publicKey])
        #expect(throws: SigningError.unknownKeyIdentifier) { _ = try verify(untyped, keys: keys) }
        #expect(throws: SigningError.unknownKeyIdentifier) { _ = try verify(untyped, keys: keys, earlier: false) }
        // A token that names no key by `kid`: the ring is tried, and the key in the header is not used.
        #expect(try verify(untyped, keys: keys, earlier: true).redirectUri == "https://app.example.com/callback")
        // With somebody else's ring, the embedded key does not rescue it.
        let stranger = try KeyRing([try ECDSAP384Signer.generate().publicKey])
        #expect(throws: SigningError.invalidSignature) { _ = try verify(untyped, keys: stranger, earlier: true) }
    }

    @Test("A modern object, with a kid and the registered type, verifies by default")
    func modernObjectByDefault() throws {
        let signer = try ECDSAP384Signer.generate()
        let token = try CompactJWS.sign(payload: try payload(), using: signer, type: RequestObject.type)
        let request = try verify(token, keys: try KeyRing([signer.publicKey]))
        #expect(request.redirectUri == "https://app.example.com/callback")
    }

    @Test("A client can hold two keys: objects signed by either verify, and a retired key is unknown")
    func rotation() throws {
        let old = try ECDSAP384Signer.generate()
        let new = try ECDSAP384Signer.generate()
        let both = try KeyRing([old.publicKey, new.publicKey])
        for signer in [old, new] {
            let token = try CompactJWS.sign(payload: try payload(), using: signer, type: RequestObject.type)
            #expect(throws: Never.self) { _ = try verify(token, keys: both, earlier: false) }
        }
        let retired = try CompactJWS.sign(payload: try payload(), using: old, type: RequestObject.type)
        #expect(throws: SigningError.unknownKey(old.keyID)) {
            _ = try verify(retired, keys: both.removing(old.keyID), earlier: false)
        }
    }

    @Test("Expiry is judged at the time given, not at the clock")
    func expiryUsesNow() throws {
        let signer = try ECDSAP384Signer.generate()
        var claims: [String: Any] = Self.claims
        claims["exp"] = 1_700_000_000
        let token = try CompactJWS.sign(
            payload: try JSONSerialization.data(withJSONObject: claims), using: signer, type: RequestObject.type)
        let keys = try KeyRing([signer.publicKey])
        #expect(throws: Never.self) {
            _ = try RequestObject.verify(token, clientId: Known.clientId, issuer: Known.issuer, using: keys,
                                         now: Date(timeIntervalSince1970: 1_699_999_999))
        }
        #expect(throws: RequestObject.Failure.expired) {
            _ = try RequestObject.verify(token, clientId: Known.clientId, issuer: Known.issuer, using: keys,
                                         now: Date(timeIntervalSince1970: 1_700_000_000))
        }
    }

    // MARK: - ML-DSA-87

    private func mldsaKeys() throws -> KeyRing {
        try KeyRing([try PublicKeyRecord(algorithm: .mldsa87, encodedPublicKey: try Base64URL.decode(Known.mldsaPublicKey))])
    }

    @Test("An ML-DSA-87 request object made by OpenSSL is accepted where ML-DSA can be verified",
          .enabled(if: RequestObjectSeamTests.hasMLDSA))
    func mldsaAccepted() throws {
        let request = try verify(Known.mldsaRequest, keys: try mldsaKeys(), earlier: false)
        #expect(request.redirectUri == "https://app.example.com/callback")
        #expect(request.scope == "read")
    }

    @Test("Where ML-DSA cannot be verified, that request object is refused as unavailable: nothing is substituted",
          .enabled(if: !RequestObjectSeamTests.hasMLDSA))
    func mldsaUnavailable() throws {
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            _ = try verify(Known.mldsaRequest, keys: try mldsaKeys(), earlier: false)
        }
    }

    @Test("A host that chooses ML-DSA-87 signs request objects with it", .enabled(if: RequestObjectSeamTests.hasMLDSA))
    func mldsaRoundTrip() throws {
        let signer = try MLDSA87Signer.generate()
        let token = try CompactJWS.sign(payload: try payload(), using: signer, type: RequestObject.type)
        #expect(throws: Never.self) { _ = try verify(token, keys: try KeyRing([signer.publicKey]), earlier: false) }
    }
}
