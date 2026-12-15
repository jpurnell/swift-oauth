import Foundation
import Testing
import SwiftSigning
import SwiftSigningCrypto
@testable import SwiftOAuthCore

/// What this package decides on top of SwiftSigning: the policy, the type of each token, the
/// tokens it still reads from before key identifiers, and what it tells a client it verifies.
@Suite("Tokens through the signing seam")
struct SigningSeamTests {

    private static let resource = "https://api.example.com/resource"
    private static let hasMLDSA = !StandardFormatMLDSAVerifier.verifiableAlgorithms.isEmpty

    /// The `jti`-less ES384 token swift-oauth's known answers record: header `{"alg":"ES384","typ":"JWT"}`.
    private static let earlierToken =
        "eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCJ9"
        + ".eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODB9"
        + ".8E9lnrUEGMnlFLdT9Q9XKumyuhebtetTqP6K6tll5_IGCXz4mvxfJXTAgZG6KrUN"
        + "Tb2jOCpllYYNhYKvggBcnBmSojC5LKwNlmB8QT72VRtQihVTzZ43E8Yt1-F_nQJo"

    private static func earlierKeys() throws -> KeyRing {
        let point = Data([0x04])
            + (try Base64URL.decode("7DpOQVtOGaRWhhgCn0J_pdqai8SukuAuBqrlKGswDGTe-PDqkFWGYGSiVFFUgLwT"))
            + (try Base64URL.decode("gBXZty19VyROqO-awMYhiWcIpZNn-d-59UyoSz8cnbEoiyMcOuDU_nNE_SUzJkcg"))
        return try KeyRing([try PublicKeyRecord(algorithm: .ecdsaP384SHA384, encodedPublicKey: point)])
    }

    private func url() throws -> URL { try #require(URL(string: Self.resource)) }

    private func header(of token: String) throws -> String {
        String(decoding: try Base64URL.decode(try #require(token.split(separator: ".").first)), as: UTF8.self)
    }

    // MARK: - The policy

    @Test("The ES384 removal date is 8 June 2027, and it is the policy's")
    func removalDate() throws {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try #require(TimeZone(identifier: "UTC"))
        let parts = calendar.dateComponents([.year, .month, .day, .hour], from: CompactJWS.es384RemovalDate)
        #expect(parts.year == 2027 && parts.month == 6 && parts.day == 8 && parts.hour == 0)
        #expect(CompactJWS.policy.allowed == [.mldsa87, .ecdsaP384SHA384])
        #expect(CompactJWS.policy.interimUntil == [.ecdsaP384SHA384: CompactJWS.es384RemovalDate])
        #expect(CompactJWS.algorithm == "ES384")
    }

    @Test("An ES384 token verifies through the removal date and is refused the day after")
    func es384StopsOnItsDate() throws {
        let signer = try ECDSAP384Signer.generate()
        let keys = try KeyRing([signer.publicKey])
        let token = try CompactJWS.sign(payload: Data("{}".utf8), using: signer, type: "example+jwt")
        let lastSecond = CompactJWS.es384RemovalDate.addingTimeInterval(86_399)

        #expect(throws: Never.self) {
            _ = try CompactJWS.verify(token, using: keys, type: "example+jwt", now: lastSecond)
        }
        #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
            _ = try CompactJWS.verify(token, using: keys, type: "example+jwt", now: lastSecond.addingTimeInterval(1))
        }
    }

    @Test("What is advertised is exactly what is verified: by platform and by date")
    func verifiableAlgorithms() {
        let before = CompactJWS.es384RemovalDate
        let after = before.addingTimeInterval(86_400)
        #expect(CompactJWS.verifiableAlgorithms(now: before, available: [.mldsa87, .mldsa65]) == ["ML-DSA-87", "ES384"])
        #expect(CompactJWS.verifiableAlgorithms(now: before, available: []) == ["ES384"])
        #expect(CompactJWS.verifiableAlgorithms(now: after, available: [.mldsa87, .mldsa65]) == ["ML-DSA-87"])
        #expect(CompactJWS.verifiableAlgorithms(now: after, available: []).isEmpty)
        // On this process, today.
        #expect(CompactJWS.verifiableAlgorithms(now: before) == (Self.hasMLDSA ? ["ML-DSA-87", "ES384"] : ["ES384"]))
    }

    // MARK: - What this package writes

    @Test("A token of our own carries alg, typ and the signer's derived key ID, in that order")
    func ownHeader() throws {
        let signer = try ECDSAP384Signer.generate()
        let token = try CompactJWS.sign(payload: Data("{}".utf8), using: signer, type: "oauth-authz-req+jwt")
        #expect(try header(of: token)
                == #"{"alg":"ES384","typ":"oauth-authz-req+jwt","kid":"\#(signer.keyID.rawValue)"}"#)
    }

    @Test("A proof's header is alg, typ, then the public key as a canonical JWK, with no kid")
    func proofHeader() throws {
        let signer = try ECDSAP384Signer.generate()
        let proof = try DPoPProof.create(method: "GET", url: try url(), using: signer, issuedAt: TestInstant.signing)
        let jwk = try JSONWebKey(signer.publicKey).canonicalJSON
        #expect(try header(of: proof) == #"{"alg":"ES384","typ":"dpop+jwt","jwk":\#(jwk)}"#)
        #expect(jwk.hasPrefix(#"{"crv":"P-384","kty":"EC","x":""#))
    }

    // MARK: - The type is enforced

    @Test("A request-object-typed token, signed with the proof's own key and embedding it, is not a proof")
    func otherTypeIsNotAProof() throws {
        let signer = try ECDSAP384Signer.generate()
        let claims = Data(#"{"htm":"GET","htu":"\#(Self.resource)","iat":1562262616,"jti":"a"}"#.utf8)
        for type in ["oauth-authz-req+jwt", "JWT"] {
            let token = try signer.compactJWS(payload: claims, type: type, key: .embeddedPublicKey)
            #expect(throws: DPoPProof.Failure.wrongType, "typ \(type)") {
                _ = try DPoPProof.verify(token, method: "GET", url: try url(), now: Date(timeIntervalSince1970: 1_562_262_616))
            }
        }
        let untyped = try signer.compactJWS(payload: claims, type: nil, key: .embeddedPublicKey)
        #expect(throws: DPoPProof.Failure.wrongType) {
            _ = try DPoPProof.verify(untyped, method: "GET", url: try url(), now: Date(timeIntervalSince1970: 1_562_262_616))
        }
        // The control: the same claims and key under the right type verify.
        let proof = try signer.compactJWS(payload: claims, type: DPoPProof.type, key: .embeddedPublicKey)
        #expect(throws: Never.self) {
            _ = try DPoPProof.verify(proof, method: "GET", url: try url(), now: Date(timeIntervalSince1970: 1_562_262_616))
        }
    }

    @Test("A token of another type is refused with its own error, whatever else is right about it")
    func wrongTypeIsDistinct() throws {
        let signer = try ECDSAP384Signer.generate()
        let keys = try KeyRing([signer.publicKey])
        let token = try CompactJWS.sign(payload: Data("{}".utf8), using: signer, type: DPoPProof.type)
        for accepting in [true, false] {
            #expect(throws: CompactJWS.Failure.wrongType(expected: "oauth-authz-req+jwt")) {
                _ = try CompactJWS.verify(token, using: keys, type: "oauth-authz-req+jwt", acceptingEarlierTokens: accepting, now: TestInstant.signing)
            }
        }
    }

    // MARK: - Tokens from before key identifiers

    @Test("A token with no kid and typ JWT, as this package wrote them, is read only when it is asked for")
    func earlierTokens() throws {
        let keys = try Self.earlierKeys()
        // The default is off: the missing key identifier is what is refused first.
        #expect(throws: SigningError.unknownKeyIdentifier) {
            _ = try CompactJWS.verify(Self.earlierToken, using: keys, type: "oauth-authz-req+jwt", now: TestInstant.signing)
        }
        #expect(throws: SigningError.unknownKeyIdentifier) {
            _ = try CompactJWS.verify(Self.earlierToken, using: keys, type: "oauth-authz-req+jwt", acceptingEarlierTokens: false, now: TestInstant.signing)
        }
        // The opt-in still reads it.
        let payload = try CompactJWS.verify(
            Self.earlierToken, using: keys, type: "oauth-authz-req+jwt", acceptingEarlierTokens: true,
            now: TestInstant.signing)
        #expect(String(decoding: payload, as: UTF8.self) == #"{"iss":"joe","exp":1300819380}"#)
    }

    @Test("By default a token typed JWT is the wrong type; with the opt-in it is accepted")
    func genericTypeNeedsTheParameter() throws {
        let signer = try ECDSAP384Signer.generate()
        let keys = try KeyRing([signer.publicKey])
        let token = try CompactJWS.sign(payload: Data("{}".utf8), using: signer, type: CompactJWS.genericType)
        #expect(throws: CompactJWS.Failure.wrongType(expected: "oauth-authz-req+jwt")) {
            _ = try CompactJWS.verify(token, using: keys, type: "oauth-authz-req+jwt", now: TestInstant.signing)
        }
        #expect(throws: CompactJWS.Failure.wrongType(expected: "oauth-authz-req+jwt")) {
            _ = try CompactJWS.verify(token, using: keys, type: "oauth-authz-req+jwt", acceptingEarlierTokens: false, now: TestInstant.signing)
        }
        #expect(throws: Never.self) {
            _ = try CompactJWS.verify(token, using: keys, type: "oauth-authz-req+jwt", acceptingEarlierTokens: true, now: TestInstant.signing)
        }
    }

    @Test("By default an untyped token that has a kid is the wrong type; with the opt-in it is accepted")
    func untypedNeedsTheParameter() throws {
        let signer = try ECDSAP384Signer.generate()
        let keys = try KeyRing([signer.publicKey])
        let token = try signer.compactJWS(payload: Data("{}".utf8), type: nil, key: .derivedKeyID)
        #expect(throws: CompactJWS.Failure.wrongType(expected: "oauth-authz-req+jwt")) {
            _ = try CompactJWS.verify(token, using: keys, type: "oauth-authz-req+jwt", now: TestInstant.signing)
        }
        #expect(throws: Never.self) {
            _ = try CompactJWS.verify(token, using: keys, type: "oauth-authz-req+jwt", acceptingEarlierTokens: true, now: TestInstant.signing)
        }
    }

    @Test("A modern token, with a kid and the required type, verifies by default")
    func modernTokenVerifiesByDefault() throws {
        let signer = try ECDSAP384Signer.generate()
        let keys = try KeyRing([signer.publicKey])
        let token = try CompactJWS.sign(payload: Data("{}".utf8), using: signer, type: "oauth-authz-req+jwt")
        #expect(throws: Never.self) { _ = try CompactJWS.verify(token, using: keys, type: "oauth-authz-req+jwt", now: TestInstant.signing) }
    }

    @Test("A token with no kid is tried against both of two live keys")
    func earlierTokenWithTwoKeys() throws {
        let other = try ECDSAP384Signer.generate()
        let both = try Self.earlierKeys().adding(other.publicKey)
        #expect(throws: Never.self) {
            _ = try CompactJWS.verify(
                Self.earlierToken, using: both, type: CompactJWS.genericType, acceptingEarlierTokens: true,
                now: TestInstant.signing)
        }
        #expect(throws: SigningError.invalidSignature) {
            _ = try CompactJWS.verify(
                Self.earlierToken, using: try KeyRing([other.publicKey]), type: CompactJWS.genericType,
                acceptingEarlierTokens: true,
                now: TestInstant.signing)
        }
    }

    // MARK: - Encoding

    @Test("Padded base64url, which this package used to tolerate, is refused in every segment")
    func paddedEncodingIsRefused() throws {
        let keys = try Self.earlierKeys()
        let parts = Self.earlierToken.split(separator: ".").map(String.init)
        try #require(parts.count == 3)
        for index in 0..<3 {
            var padded = parts
            padded[index] += "="
            #expect(throws: SigningError.malformedJWS, "segment \(index)") {
                _ = try CompactJWS.verify(padded.joined(separator: "."), using: keys, type: CompactJWS.genericType, now: TestInstant.signing)
            }
        }
        // The standard alphabet in place of the URL-safe one: the recorded signature has both '-' and '_'.
        var standard = parts
        standard[2] = standard[2].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        #expect(standard[2] != parts[2])
        #expect(throws: SigningError.malformedJWS) {
            _ = try CompactJWS.verify(standard.joined(separator: "."), using: keys, type: CompactJWS.genericType, now: TestInstant.signing)
        }
    }

    // MARK: - ML-DSA-87

    @Test("An ML-DSA-87 proof made by OpenSSL is accepted where ML-DSA can be verified",
          .enabled(if: SigningSeamTests.hasMLDSA))
    func mldsaProofAccepted() throws {
        let verified = try DPoPProof.verify(
            MLDSAProofKnownAnswer.proof, method: "GET", url: try url(), now: MLDSAProofKnownAnswer.issuedAt)
        #expect(verified.identifier == "mldsa-proof-1")
        #expect(verified.thumbprint == MLDSAProofKnownAnswer.thumbprint)
    }

    @Test("Where ML-DSA cannot be verified, that proof is refused as unavailable: nothing is substituted",
          .enabled(if: !SigningSeamTests.hasMLDSA))
    func mldsaProofUnavailable() throws {
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            _ = try DPoPProof.verify(
                MLDSAProofKnownAnswer.proof, method: "GET", url: try url(), now: MLDSAProofKnownAnswer.issuedAt)
        }
    }

    @Test("A host that chooses ML-DSA-87 signs proofs with it, and they verify", .enabled(if: SigningSeamTests.hasMLDSA))
    func mldsaProofRoundTrip() throws {
        let signer = try MLDSA87Signer.generate()
        let proof = try DPoPProof.create(method: "POST", url: try url(), using: signer, issuedAt: TestInstant.signing)
        #expect(try header(of: proof).hasPrefix(#"{"alg":"ML-DSA-87","typ":"dpop+jwt","jwk":{"alg":"ML-DSA-87","kty":"AKP","pub":""#))
        let verified = try DPoPProof.verify(proof, method: "POST", url: try url(), now: TestInstant.signing)
        #expect(verified.thumbprint == (try DPoPProof.thumbprint(of: signer.publicKey)))
    }
}
