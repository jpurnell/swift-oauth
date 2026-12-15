import Foundation
import Crypto
import Testing
import SwiftSigning
import SwiftSigningCrypto
@testable import SwiftOAuthCore

/// What a verifier says about each kind of malformed input, pinned to the exact refusal.
///
/// The older suites assert "some error". These assert *which*: a token-verification path whose
/// refusal changes shape, or quietly becomes acceptance, is a vulnerability, and a refactor of
/// how unparseable input is handled must not be able to do either unnoticed.
@Suite("Malformed input is refused with the same error, every time")
struct RefusalShapeTests {

    private let key = P384.Signing.PrivateKey()

    private func segment(_ text: String) -> String {
        Base64URL.encode(Data(text.utf8))
    }

    private func record() throws -> PublicKeyRecord {
        try PublicKeyRecord(algorithm: .ecdsaP384SHA384, encodedPublicKey: key.publicKey.x963Representation)
    }

    private func keys() throws -> KeyRing { try KeyRing([try record()]) }

    /// A token with a real signature over exactly the header and payload given.
    private func signed(header: String, payload: String) throws -> String {
        let input = "\(segment(header)).\(segment(payload))"
        let signature = try key.signature(for: Data(input.utf8))
        return "\(input).\(Base64URL.encode(signature.rawRepresentation))"
    }

    private func dpopHeader(typ: String = "dpop+jwt", jwk: String? = nil) throws -> String {
        #"{"alg":"ES384","typ":"\#(typ)","jwk":\#(try jwk ?? JSONWebKey(try record()).canonicalJSON)}"#
    }

    private let url = URL(fileURLWithPath: "/resource")

    // MARK: - CompactJWS

    @Test("A header that is not JSON is a malformed token")
    func headerNotJSON() throws {
        let token = try signed(header: "not json", payload: "{}")
        #expect(throws: SigningError.malformedJWS) {
            _ = try CompactJWS.verify(token, using: try keys(), type: CompactJWS.genericType, now: TestInstant.signing)
        }
    }

    @Test("A header that is a JSON array is a malformed token")
    func headerNotObject() throws {
        let token = try signed(header: #"["ES384"]"#, payload: "{}")
        #expect(throws: SigningError.malformedJWS) {
            _ = try CompactJWS.verify(token, using: try keys(), type: CompactJWS.genericType, now: TestInstant.signing)
        }
    }

    @Test("A header with no alg names no algorithm")
    func headerWithoutAlg() throws {
        let token = try signed(header: #"{"typ":"JWT"}"#, payload: "{}")
        #expect(throws: SigningError.unrecognizedAlgorithm) {
            _ = try CompactJWS.verify(token, using: try keys(), type: CompactJWS.genericType, now: TestInstant.signing)
        }
    }

    @Test("A signature of the wrong length is a rejected signature")
    func shortSignature() {
        let input = "\(segment(#"{"alg":"ES384"}"#)).\(segment("{}"))"
        let token = "\(input).\(Base64URL.encode(Data(repeating: 7, count: 10)))"
        #expect(throws: SigningError.invalidSignature) {
            _ = try CompactJWS.verify(token, using: try keys(), type: CompactJWS.genericType, acceptingEarlierTokens: true, now: TestInstant.signing)
        }
    }

    @Test("A signature of the right length that is no signature is a rejected signature")
    func zeroSignature() {
        let input = "\(segment(#"{"alg":"ES384"}"#)).\(segment("{}"))"
        let token = "\(input).\(Base64URL.encode(Data(repeating: 0, count: 96)))"
        #expect(throws: SigningError.invalidSignature) {
            _ = try CompactJWS.verify(token, using: try keys(), type: CompactJWS.genericType, acceptingEarlierTokens: true, now: TestInstant.signing)
        }
    }

    // MARK: - DPoP

    @Test("A proof whose header is not JSON is a malformed token")
    func dpopHeaderNotJSON() throws {
        let proof = try signed(header: "garbage", payload: "{}")
        #expect(throws: SigningError.malformedJWS) {
            _ = try DPoPProof.verify(proof, method: "GET", url: url, now: TestInstant.signing)
        }
    }

    @Test("A proof whose header is a JSON array is a malformed token")
    func dpopHeaderNotObject() throws {
        let proof = try signed(header: "[1,2]", payload: "{}")
        #expect(throws: SigningError.malformedJWS) {
            _ = try DPoPProof.verify(proof, method: "GET", url: url, now: TestInstant.signing)
        }
    }

    @Test("A proof that does not declare dpop+jwt is the wrong type, and says what it found")
    func dpopWrongType() throws {
        let proof = try signed(header: try dpopHeader(typ: "JWT"), payload: "{}")
        #expect(throws: DPoPProof.Failure.wrongType) {
            _ = try DPoPProof.verify(proof, method: "GET", url: url, now: TestInstant.signing)
        }
    }

    /// Whether a point off the curve is rejected when the key is built (swift-crypto) or when
    /// it is first used (CryptoKit) differs by platform, so which refusal this is does too:
    /// `missingKey` or `signatureRejected`. That it is refused does not.
    @Test("A proof whose key is not a point on the curve is refused")
    func dpopOffCurveKey() throws {
        let x = Base64URL.encode(Data(repeating: 1, count: 48))
        let jwk = #"{"kty":"EC","crv":"P-384","x":"\#(x)","y":"\#(x)"}"#
        let proof = try signed(header: try dpopHeader(jwk: jwk), payload: "{}")
        #expect(throws: (any Error).self) {
            _ = try DPoPProof.verify(proof, method: "GET", url: url, now: TestInstant.signing)
        }
    }

    @Test("A proof whose claims are not JSON is malformed claims")
    func dpopClaimsNotJSON() throws {
        let proof = try signed(header: try dpopHeader(), payload: "not json")
        #expect(throws: DPoPProof.Failure.malformedClaims) {
            _ = try DPoPProof.verify(proof, method: "GET", url: url, now: TestInstant.signing)
        }
    }

    @Test("A proof whose claims are a JSON array is malformed claims")
    func dpopClaimsNotObject() throws {
        let proof = try signed(header: try dpopHeader(), payload: "[]")
        #expect(throws: DPoPProof.Failure.malformedClaims) {
            _ = try DPoPProof.verify(proof, method: "GET", url: url, now: TestInstant.signing)
        }
    }

    @Test("A proof without a jti is malformed claims")
    func dpopClaimsWithoutIdentifier() throws {
        let proof = try signed(header: try dpopHeader(), payload: #"{"iat":1,"htm":"GET"}"#)
        #expect(throws: DPoPProof.Failure.malformedClaims) {
            _ = try DPoPProof.verify(proof, method: "GET", url: url, now: TestInstant.signing)
        }
    }

    @Test("JWK coordinates that are a real point yield that key")
    func jwkCoordinates() throws {
        let valid = key.publicKey.rawRepresentation
        let good = #"{"kty":"EC","crv":"P-384","x":"\#(Base64URL.encode(valid.prefix(48)))","y":"\#(Base64URL.encode(valid.suffix(48)))"}"#
        // The key is SwiftSigning's to rebuild now; it holds the point with its 0x04 tag.
        #expect(try JSONWebKey(json: Data(good.utf8)).record.publicKey == Data([0x04]) + valid)
    }

    // MARK: - Introspection `aud`

    private func decode(_ json: String) throws -> IntrospectionResult {
        try JSONDecoder().decode(IntrospectionResult.self, from: Data(json.utf8))
    }

    @Test("aud as a string is a one-element audience")
    func audienceString() throws {
        #expect(try decode(#"{"active":true,"aud":"a"}"#).audience == ["a"])
    }

    @Test("aud as an array is the array")
    func audienceArray() throws {
        #expect(try decode(#"{"active":true,"aud":["a","b"]}"#).audience == ["a", "b"])
    }

    @Test("an absent or null aud is no audience")
    func audienceAbsent() throws {
        #expect(try decode(#"{"active":true}"#).audience == nil)
        #expect(try decode(#"{"active":true,"aud":null}"#).audience == nil)
    }

    @Test("an aud that is neither a string nor an array of strings does not decode")
    func audienceWrongShape() {
        #expect(throws: DecodingError.self) { _ = try decode(#"{"active":true,"aud":5}"#) }
        #expect(throws: DecodingError.self) { _ = try decode(#"{"active":true,"aud":[1,2]}"#) }
    }
}
