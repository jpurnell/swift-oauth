public import Foundation
public import SwiftSigning
public import SwiftSigningCrypto

/// A demonstration that the sender holds a key — RFC 9449.
///
/// A bearer token works for whoever holds it. That is its entire security model, and it is why
/// a token leaked into a log, a proxy or a browser extension is immediately usable by whoever
/// finds it. DPoP binds the token to a key: presenting the token stops being enough, because
/// each request must also carry a fresh signature over *that request*.
///
/// The proof is a JWS signed through SwiftSigning (see ``CompactJWS`` for what is accepted:
/// ES384 by default, ML-DSA-87 where a host chooses it) whose header carries the public key and
/// whose payload names four things, each stopping a specific replay:
///
/// - `htm`, the method — or a proof captured from a `GET` is replayable as a `DELETE`.
/// - `htu`, the URI — or a proof captured by one resource server is replayable by it against
///   another, which is the attack this most obviously exists to stop.
/// - `iat`, when it was made — or a proof has no expiry and can be held for later.
/// - `jti`, a unique identifier — which is what a server records to refuse a second use.
///
/// The first three are checked here. `jti` cannot be: refusing a replay requires memory of what
/// has been seen, which is the server's, so ``Verified/identifier`` is surfaced for a caller to
/// record. A verifier that ignores it has three of the four defences.
public enum DPoPProof {

    /// How long a proof stays acceptable, either side of now.
    ///
    /// Not zero, because clocks differ; not unbounded, because a proof that never goes stale
    /// is one an attacker can hold. RFC 9449 §11.1 leaves the value to the server and expects
    /// it to be short.
    public static let acceptableClockSkew: TimeInterval = 300

    /// A proof that verified.
    public struct Verified: Sendable, Equatable {
        /// The method it was made for.
        public let method: String
        /// The URI it was made for, without query or fragment.
        public let url: URL
        /// `jti` — record this to refuse a replay. Nothing here remembers it.
        public let identifier: String
        /// When it was made.
        public let issuedAt: Date
        /// The RFC 7638 thumbprint of the key that signed it.
        ///
        /// This is what an access token is bound to — `cnf.jkt` in RFC 9449 §6. A resource
        /// server compares the token's binding against this; if they differ, the token is being
        /// presented by someone who does not hold its key.
        public let thumbprint: String
    }

    /// What can be wrong with a proof.
    public enum Failure: Error, Equatable {
        /// The proof verified and its `typ` is not `dpop+jwt`: it is some other kind of token.
        /// The type found is not reported: it is text the sender chose. `application/dpop+jwt` and
        /// `DPoP+JWT` are `dpop+jwt` (RFC 7515 section 4.1.9) and are not refused.
        case wrongType
        /// The header carried no usable public key.
        case missingKey
        /// The claims were not a JSON object, or lacked a required one.
        case malformedClaims
        /// `htm` did not match the request.
        case methodMismatch(expected: String, found: String?)
        /// `htu` did not match the request.
        case uriMismatch(expected: String, found: String?)
        /// `iat` was outside the acceptable window.
        case staleOrFutureDated
    }

    /// Creates a proof for one request.
    ///
    /// - Parameters:
    ///   - method: The HTTP method, upper-case.
    ///   - url: The request URI. Query and fragment are stripped, per §4.2.
    ///   - signer: The key this client holds: an `ECDSAP384Signer`, or an `MLDSA87Signer` on a
    ///     host that has chosen ML-DSA-87.
    ///   - issuedAt: When the proof is made. Injectable so the freshness rule can be tested
    ///     without waiting.
    /// - Returns: The compact JWS to send in the `DPoP` header.
    /// - Throws: If the proof could not be signed.
    public static func create(
        method: String,
        url: URL,
        using signer: any JWSSigner,
        issuedAt: Date = Date()
    ) throws -> String {
        var generator = SystemRandomNumberGenerator() // stochastic:exempt convenience wrapper; injectable overload below
        return try create(
            method: method, url: url, using: signer, issuedAt: issuedAt, generator: &generator)
    }

    /// Creates a proof, drawing its identifier from a supplied generator.
    ///
    /// Injectable so the proof's *shape* can be tested against a known sequence without
    /// asserting anything about a value that must be unpredictable in production — a `jti` an
    /// attacker can predict is a replay window, since a server refusing repeats can only refuse
    /// the ones it sees coming.
    ///
    /// - Parameters:
    ///   - method: The HTTP method, upper-case.
    ///   - url: The request URI. Query and fragment are stripped, per §4.2.
    ///   - signer: The key this client holds.
    ///   - issuedAt: When the proof is made.
    ///   - generator: The source of the proof identifier.
    /// - Returns: The compact JWS to send in the `DPoP` header.
    /// - Throws: If the proof could not be signed.
    public static func create(
        method: String,
        url: URL,
        using signer: any JWSSigner,
        issuedAt: Date = Date(),
        generator: inout some RandomNumberGenerator
    ) throws -> String {
        // 16 bytes from the supplied generator — the system CSPRNG, when the caller used the
        // overload without one. A guessable `jti` is a replay window, since a server refusing
        // repeats can only refuse the ones it can predict being reused.
        // base64url rather than hex: the encoding is irrelevant to a `jti` — uniqueness and
        // unpredictability are the whole requirement — and it avoids `String(format:)`, which
        // bridges to the C printf ABI and fails at runtime rather than at compile time.
        let identifier = Base64URL.encode(
            Data((0..<16).map { _ in UInt8.random(in: 0...255, using: &generator) }))

        let claims: [String: Any] = [
            "htm": method.uppercased(),
            "htu": Self.canonicalURI(url),
            "iat": Int(issuedAt.timeIntervalSince1970),
            "jti": identifier
        ]
        let payload = try JSONSerialization.data(withJSONObject: claims, options: [.sortedKeys])
        // The header is SwiftSigning's to write: `alg`, `typ`, then the public key as `jwk`,
        // which is what RFC 9449 §4.2 requires a proof to carry.
        return try signer.compactJWS(payload: payload, type: type, key: .embeddedPublicKey)
    }

    /// Verifies a proof against the request it should have been made for.
    ///
    /// - Parameters:
    ///   - proof: The `DPoP` header value.
    ///   - method: The method actually being requested.
    ///   - url: The URI actually being requested.
    ///   - now: The current time, injectable for testing the freshness window.
    /// - Returns: What the proof asserts, once it has verified.
    /// - Throws: ``Failure``, or `SigningError` if the signature is not good, the proof
    ///   declares an algorithm ``CompactJWS/policy`` does not allow, or that algorithm cannot be
    ///   verified on this platform. Nothing is substituted for an algorithm that is unavailable.
    public static func verify(
        _ proof: String,
        method: String,
        url: URL,
        now: Date = Date()
    ) throws -> Verified {
        // The verifying key is inside the header, so SwiftSigning reads it from there. A
        // signature that verifies against a key the sender chose proves only that the sender
        // can sign with it, which is why the thumbprint is what a token is bound to and not
        // the proof alone.
        let verified: VerifiedJWS
        do {
            verified = try JWSVerifier.verifyWithEmbeddedKey(
                proof, expectedType: .exactly(JWSType(type)), policy: CompactJWS.policy, now: now)
        } catch SigningError.unexpectedType {
            // A good signature over another kind of token is not a proof.
            throw Failure.wrongType
        } catch SigningError.unknownKeyIdentifier {
            // No `jwk` in the header: there is nothing to verify the proof against.
            throw Failure.missingKey
        } catch SigningError.keyMaterial {
            // A `jwk` that is not a public key this package can use, or that carries a private one.
            throw Failure.missingKey
        }
        let payload = verified.payload

        let parsedClaims: Any
        do {
            parsedClaims = try JSONSerialization.jsonObject(with: payload)
        } catch {
            throw Failure.malformedClaims
        }
        guard let claims = parsedClaims as? [String: Any],
              let identifier = claims["jti"] as? String,
              let issued = claims["iat"] as? TimeInterval else {
            throw Failure.malformedClaims
        }

        let claimedMethod = claims["htm"] as? String
        guard claimedMethod == method.uppercased() else {
            throw Failure.methodMismatch(expected: method.uppercased(), found: claimedMethod)
        }

        let expectedURI = Self.canonicalURI(url)
        let claimedURI = claims["htu"] as? String
        guard claimedURI == expectedURI else {
            throw Failure.uriMismatch(expected: expectedURI, found: claimedURI)
        }

        let issuedAt = Date(timeIntervalSince1970: issued)
        guard abs(issuedAt.timeIntervalSince(now)) <= acceptableClockSkew else {
            throw Failure.staleOrFutureDated
        }

        guard let canonical = URL(string: expectedURI) else { throw Failure.malformedClaims }
        return Verified(
            method: method.uppercased(),
            url: canonical,
            identifier: identifier,
            issuedAt: issuedAt,
            thumbprint: verified.key.thumbprint(.sha256))
    }

    /// The `typ` every proof carries and every verification requires — RFC 9449 §4.2.
    public static let type = "dpop+jwt"

    /// The URI as `htu` defines it — RFC 9449 §4.2: no query, no fragment.
    ///
    /// A client that includes them and a server that does not would disagree on every request
    /// carrying a query string, and the disagreement would look like a forged proof.
    static func canonicalURI(_ url: URL) -> String {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return url.absoluteString
        }
        components.query = nil
        components.fragment = nil
        return components.url?.absoluteString ?? url.absoluteString
    }

    /// The RFC 7638 thumbprint of a public key: SHA-256 over the canonical JWK.
    ///
    /// SHA-256 whatever the key's algorithm. The thumbprint's hash is not this package's to
    /// choose: RFC 9449 §6.1 defines `jkt` as the "JWK SHA-256 Thumbprint", so a thumbprint
    /// made with any other hash would match no other implementation's.
    ///
    /// Public because it is what a caller has to compare. An authorization server records this
    /// as `cnf.jkt` when it binds a token; a resource server checks the value against the proof
    /// on each request; a client needs to know its own in order to recognise what it was issued.
    /// All three are outside this module.
    ///
    /// - Parameter key: The public key to identify, as a signer's `publicKey` gives it.
    /// - Returns: The base64url-encoded thumbprint.
    /// - Throws: `SigningError` if the record is not a public key of its algorithm.
    public static func thumbprint(of key: PublicKeyRecord) throws(SigningError) -> String {
        try JSONWebKey(key).thumbprint(.sha256)
    }
}
