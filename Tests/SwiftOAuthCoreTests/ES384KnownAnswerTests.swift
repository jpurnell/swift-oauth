import Foundation
import Crypto
import Testing
import SwiftSigning
import SwiftSigningCrypto
@testable import SwiftOAuthCore

/// ES384 against material this package did not produce.
///
/// A round-trip proves only that `sign` and `verify` agree with each other; both could be wrong
/// in the same way (the wrong hash, the wrong coordinate width, the wrong member order in the
/// thumbprint input) and still agree. Everything below was produced outside this package:
///
/// - The key is the P-384 key of RFC 6979 appendix A.2.6. Its public coordinates are the ones
///   that appendix prints.
/// - The tokens were signed with OpenSSL (through Python's `cryptography`), ECDSA over SHA-384,
///   and serialized by hand as `r || s`.
/// - The thumbprint is SHA-256, computed with Python's `hashlib`, over the RFC 7638 canonical
///   JWK written out as a literal string.
@Suite("ES384 — known answers from outside this package")
struct ES384KnownAnswerTests {

    /// RFC 6979 A.2.6, `Ux`, base64url.
    private static let x = "7DpOQVtOGaRWhhgCn0J_pdqai8SukuAuBqrlKGswDGTe-PDqkFWGYGSiVFFUgLwT"
    /// RFC 6979 A.2.6, `Uy`, base64url.
    private static let y = "gBXZty19VyROqO-awMYhiWcIpZNn-d-59UyoSz8cnbEoiyMcOuDU_nNE_SUzJkcg"

    /// The RFC 7638 canonical form of that key: members in lexicographic order, no whitespace.
    private static let canonicalJWK =
        #"{"crv":"P-384","kty":"EC","x":"\#(x)","y":"\#(y)"}"#

    /// SHA-256 of `canonicalJWK`, base64url. Computed with `hashlib`, not with this package.
    private static let thumbprint = "l2tfkSzhekdOr24I18E1O_-49AlK14MTo7OxJMS7-HI"

    /// Header `{"alg":"ES384","typ":"JWT"}`, payload `{"iss":"joe","exp":1300819380}`.
    private static let externalJWS =
        "eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCJ9"
        + ".eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODB9"
        + ".8E9lnrUEGMnlFLdT9Q9XKumyuhebtetTqP6K6tll5_IGCXz4mvxfJXTAgZG6KrUN"
        + "Tb2jOCpllYYNhYKvggBcnBmSojC5LKwNlmB8QT72VRtQihVTzZ43E8Yt1-F_nQJo"

    /// A DPoP proof for `POST https://server.example.com/token`, `iat` 1562262616,
    /// `jti` `-BwC3ESc6acc2lTc`, carrying the key above in its header.
    private static let externalProof =
        "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMzg0IiwiandrIjp7ImNydiI6IlAtMzg0Iiwia3R5IjoiRUMi"
        + "LCJ4IjoiN0RwT1FWdE9HYVJXaGhnQ24wSl9wZHFhaThTdWt1QXVCcXJsS0dzd0RHVGUtUERxa0ZXR1lHU2lW"
        + "RkZVZ0x3VCIsInkiOiJnQlhadHkxOVZ5Uk9xTy1hd01ZaGlXY0lwWk5uLWQtNTlVeW9TejhjbmJFb2l5TWNP"
        + "dURVX25ORV9TVXpKa2NnIn19"
        + ".eyJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cHM6Ly9zZXJ2ZXIuZXhhbXBsZS5jb20vdG9rZW4iLCJpYXQiOjE1"
        + "NjIyNjI2MTYsImp0aSI6Ii1Cd0MzRVNjNmFjYzJsVGMifQ"
        + ".R4SV4yMPTrhgC8embrYnBp7e8hBihDQ1aOocjTnEEvP3mntFWLS4eoIxgn761zaA"
        + "WxzJ1uH0h6YMEwtud_TSOilCKe8SDs7Quto1zselQMKn3gGY-wUTDsqTA17GSd6K"

    /// The recorded key as SwiftSigning holds one: the X9.63 point, `0x04`, X, Y.
    private func publicKey() throws -> PublicKeyRecord {
        let point = Data([0x04]) + (try Base64URL.decode(Self.x)) + (try Base64URL.decode(Self.y))
        return try PublicKeyRecord(algorithm: .ecdsaP384SHA384, encodedPublicKey: point)
    }

    private func keys() throws -> KeyRing { try KeyRing([try publicKey()]) }

    @Test("A JWS signed outside this package with ES384 verifies")
    func externalTokenVerifies() throws {
        let payload = try CompactJWS.verify(Self.externalJWS, using: try keys(), type: CompactJWS.genericType, acceptingEarlierTokens: true, now: TestInstant.signing)

        #expect(String(decoding: payload, as: UTF8.self) == #"{"iss":"joe","exp":1300819380}"#)
    }

    @Test("That JWS with one payload byte changed is refused")
    func externalTokenTamperedIsRefused() throws {
        let tampered = Self.externalJWS.replacingOccurrences(
            of: ".eyJpc3MiOiJqb2Ui", with: ".eyJpc3MiOiJqb2Vi")
        #expect(tampered != Self.externalJWS)

        #expect(throws: SigningError.invalidSignature) {
            _ = try CompactJWS.verify(
                tampered, using: try keys(), type: CompactJWS.genericType, acceptingEarlierTokens: true,
                now: TestInstant.signing)
        }
    }

    @Test("The JWK of a P-384 key is the RFC 7638 canonical form, 48-byte coordinates")
    func canonicalJWKMatches() throws {
        #expect(try JSONWebKey(try publicKey()).canonicalJSON == Self.canonicalJWK)
    }

    @Test("The thumbprint of a P-384 key is SHA-256 over its canonical JWK — RFC 7638")
    func thumbprintMatches() throws {
        #expect(try DPoPProof.thumbprint(of: try publicKey()) == Self.thumbprint)
    }

    @Test("A DPoP proof signed outside this package with ES384 verifies")
    func externalProofVerifies() throws {
        let url = try #require(URL(string: "https://server.example.com/token"))
        let verified = try DPoPProof.verify(
            Self.externalProof, method: "POST", url: url,
            now: Date(timeIntervalSince1970: 1_562_262_616))

        #expect(verified.identifier == "-BwC3ESc6acc2lTc")
        #expect(verified.thumbprint == Self.thumbprint)
        #expect(verified.issuedAt == Date(timeIntervalSince1970: 1_562_262_616))
    }
}

/// What this package puts on the wire, read back without this package's verifier.
@Suite("ES384 — what a signed token contains")
struct ES384WireShapeTests {

    private func object(_ segment: Substring) throws -> [String: Any] {
        let data = try Base64URL.decode(segment)
        return try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    @Test("The default header declares ES384")
    func defaultHeaderDeclaresES384() throws {
        let token = try CompactJWS.sign(
            payload: Data("{}".utf8), using: try ECDSAP384Signer.generate(), type: CompactJWS.genericType)
        let header = try object(try #require(token.split(separator: ".").first))

        #expect(header["alg"] as? String == "ES384")
        #expect(CompactJWS.algorithm == "ES384")
    }

    /// RFC 7518 §3.4: for ES384 the signature is `r || s`, each 48 octets, over SHA-384.
    @Test("The signature is 96 bytes of r || s over the SHA-384 of the signing input")
    func signatureIsRawP384OverSHA384() throws {
        // Checked with swift-crypto directly, not through the code that made the token.
        let key = P384.Signing.PrivateKey()
        let token = try CompactJWS.sign(
            payload: Data(#"{"a":1}"#.utf8), using: try ECDSAP384Signer(rawScalar: key.rawRepresentation),
            type: CompactJWS.genericType)
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        try #require(parts.count == 3)
        let raw = try Base64URL.decode(parts[2])

        #expect(raw.count == 96)
        let signature = try P384.Signing.ECDSASignature(rawRepresentation: raw)
        let digest = SHA384.hash(data: Data("\(parts[0]).\(parts[1])".utf8))
        #expect(key.publicKey.isValidSignature(signature, for: digest))
    }

    @Test("A proof's header declares ES384 and carries a P-384 JWK")
    func proofHeaderCarriesP384Key() throws {
        let url = try #require(URL(string: "https://api.example.com/resource"))
        let proof = try DPoPProof.create(method: "GET", url: url, using: try ECDSAP384Signer.generate(), issuedAt: TestInstant.signing)
        let header = try object(try #require(proof.split(separator: ".").first))
        let jwk = try #require(header["jwk"] as? [String: Any])

        #expect(header["alg"] as? String == "ES384")
        #expect(header["typ"] as? String == "dpop+jwt")
        #expect(jwk["kty"] as? String == "EC")
        #expect(jwk["crv"] as? String == "P-384")
        #expect(try Base64URL.decode(try #require(jwk["x"] as? String)).count == 48)
        #expect(try Base64URL.decode(try #require(jwk["y"] as? String)).count == 48)
    }
}

/// ES256 is not a fallback. Tokens that were valid before this package moved to ES384 are
/// refused, each with a refusal that says why.
@Suite("ES256 is refused")
struct ES256RefusalTests {

    private let url = URL(fileURLWithPath: "/resource")

    private func keys(_ key: P384.Signing.PublicKey) throws -> KeyRing {
        try KeyRing([try PublicKeyRecord(algorithm: .ecdsaP384SHA384, encodedPublicKey: key.x963Representation)])
    }

    private func segment(_ text: String) -> String {
        Base64URL.encode(Data(text.utf8))
    }

    /// A token exactly as the previous algorithm produced it: ES256 header, P-256 signature.
    private func es256Token(header: String, payload: String, key: P256.Signing.PrivateKey) throws -> String {
        let input = "\(segment(header)).\(segment(payload))"
        let signature = try key.signature(for: Data(input.utf8))
        return "\(input).\(Base64URL.encode(signature.rawRepresentation))"
    }

    private func p256JWK(_ key: P256.Signing.PublicKey) -> String {
        let raw = key.rawRepresentation
        let x = Base64URL.encode(raw.prefix(32))
        let y = Base64URL.encode(raw.suffix(32))
        return #"{"crv":"P-256","kty":"EC","x":"\#(x)","y":"\#(y)"}"#
    }

    @Test("A genuine ES256 token is an unsupported algorithm")
    func genuineES256TokenIsRefused() throws {
        let token = try es256Token(
            header: #"{"alg":"ES256","typ":"JWT"}"#, payload: "{}", key: P256.Signing.PrivateKey())

        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP256SHA256)) {
            _ = try CompactJWS.verify(
                token, using: try keys(P384.Signing.PrivateKey().publicKey), type: CompactJWS.genericType,
                now: TestInstant.signing)
        }
    }

    /// The header is read to refuse, never to select: a good P-384 signature does not rescue a
    /// token that declares another algorithm.
    @Test("A header declaring ES256 is refused even over a good P-384 signature")
    func es256HeaderOverGoodSignatureIsRefused() throws {
        // The package can no longer be asked to write this header, so it is made by hand.
        let key = P384.Signing.PrivateKey()
        let input = "\(segment(#"{"alg":"ES256","typ":"JWT"}"#)).\(segment("{}"))"
        let signature = try key.signature(for: Data(input.utf8))
        let token = "\(input).\(Base64URL.encode(signature.rawRepresentation))"

        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP256SHA256)) {
            _ = try CompactJWS.verify(token, using: try keys(key.publicKey), type: CompactJWS.genericType, now: TestInstant.signing)
        }
    }

    @Test("A 64-byte signature under an ES384 header is a rejected signature")
    func p256SizedSignatureIsRefused() throws {
        let token = try es256Token(
            header: #"{"alg":"ES384","typ":"JWT"}"#, payload: "{}", key: P256.Signing.PrivateKey())

        #expect(throws: SigningError.invalidSignature) {
            _ = try CompactJWS.verify(
                token, using: try keys(P384.Signing.PrivateKey().publicKey), type: CompactJWS.genericType,
                acceptingEarlierTokens: true,
                now: TestInstant.signing)
        }
    }

    /// The proof a client on the previous algorithm sends. It names its algorithm, so the
    /// refusal does too, rather than reporting the key as missing.
    @Test("A genuine ES256 DPoP proof is an unsupported algorithm")
    func genuineES256ProofIsRefused() throws {
        let key = P256.Signing.PrivateKey()
        let proof = try es256Token(
            header: #"{"typ":"dpop+jwt","alg":"ES256","jwk":\#(p256JWK(key.publicKey))}"#,
            payload: #"{"htm":"GET","htu":"file:///resource","iat":1,"jti":"a"}"#, key: key)

        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP256SHA256)) {
            _ = try DPoPProof.verify(proof, method: "GET", url: url, now: TestInstant.signing)
        }
    }

    @Test("A proof declaring ES384 over a P-256 key is a key of another algorithm")
    func p256KeyUnderES384IsRefused() throws {
        let key = P256.Signing.PrivateKey()
        let proof = try es256Token(
            header: #"{"typ":"dpop+jwt","alg":"ES384","jwk":\#(p256JWK(key.publicKey))}"#,
            payload: "{}", key: key)

        // A P-256 JWK used to be unreadable here. It is now read as what it is, and refused
        // for the disagreement between the header and the key.
        #expect(throws: SigningError.algorithmKeyMismatch) {
            _ = try DPoPProof.verify(proof, method: "GET", url: url, now: TestInstant.signing)
        }
    }

    @Test("A JWK that names P-384 with 32-byte coordinates has no usable key")
    func shortCoordinatesAreRefused() throws {
        let short = Base64URL.encode(Data(repeating: 1, count: 32))
        let jwk = #"{"crv":"P-384","kty":"EC","x":"\#(short)","y":"\#(short)"}"#
        let proof = try es256Token(
            header: #"{"typ":"dpop+jwt","alg":"ES384","jwk":\#(jwk)}"#, payload: "{}",
            key: P256.Signing.PrivateKey())

        #expect(throws: DPoPProof.Failure.missingKey) {
            _ = try DPoPProof.verify(proof, method: "GET", url: url, now: TestInstant.signing)
        }
    }

    @Test("A proof with no jwk has no usable key")
    func absentJWKIsRefused() throws {
        let proof = try es256Token(
            header: #"{"typ":"dpop+jwt","alg":"ES384"}"#, payload: "{}", key: P256.Signing.PrivateKey())

        #expect(throws: DPoPProof.Failure.missingKey) {
            _ = try DPoPProof.verify(proof, method: "GET", url: url, now: TestInstant.signing)
        }
    }
}
