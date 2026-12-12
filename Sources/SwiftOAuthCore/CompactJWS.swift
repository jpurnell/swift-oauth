public import Foundation
public import SwiftSigning
public import SwiftSigningCrypto

/// Signed tokens in JWS compact serialization — RFC 7515 — through SwiftSigning.
///
/// This package no longer has a JWS implementation of its own. The header, base64url, the
/// signing input and the signature encodings are SwiftSigning's `JWSSigner` and `JWSVerifier`,
/// which is one implementation shared with everything else that signs a JWT. What is left here
/// is this package's *policy*: which algorithms it accepts and until when, which token type each
/// use requires, and how long tokens that predate key identifiers are still read.
///
/// ## What is accepted
///
/// | `alg` | Accepted | Signed by |
/// |---|---|---|
/// | `ML-DSA-87` | Where this process can verify it | A host that passes an `MLDSA87Signer` |
/// | `ES384` | Through ``es384RemovalDate`` | The default: `ECDSAP384Signer` |
/// | anything else | Never | — |
///
/// The header's `alg` selects nothing by itself. ``policy`` is the allow-list, the verifier
/// refuses `none` and every name it does not know before a key is looked at, and a key is used
/// only with its own algorithm — the defences against `alg: none` and algorithm confusion
/// (RFC 8725 §3.1). `ES256` is refused like any other algorithm that is not on the list.
///
/// ## The type is enforced
///
/// A JWS has no field that says what it is *for* except `typ`. ``verify(_:using:type:acceptingEarlierTokens:now:)``
/// therefore takes the type the caller requires and refuses a good signature over anything
/// else with ``Failure/wrongType(expected:)``: a DPoP proof is not a request object, even
/// when the same key made both. The comparison is SwiftSigning's, which follows RFC 7515
/// section 4.1.9: `dpop+jwt`, `DPoP+JWT` and `application/dpop+jwt` are one type.
public enum CompactJWS {

    /// The algorithm this package signs with unless a host chooses another, as it appears in a
    /// header's `alg`: `ES384`.
    ///
    /// A name to print. Nothing reads it to decide how to verify; ``policy`` does that.
    public static let algorithm = SignatureAlgorithm.ecdsaP384SHA384.rawValue

    /// The last day an ES384 signature verifies here: 8 June 2027, UTC.
    ///
    /// ES384 is an interim algorithm, and SwiftSigning will not build a policy that allows one
    /// without an end date. This is that date, in one place. From 9 June 2027 an ES384 token is
    /// refused with `SigningError.interimAlgorithmExpired`, so a deployment must be signing
    /// with ML-DSA-87, or running a release that moves this date, before then.
    public static let es384RemovalDate = Date(timeIntervalSince1970: 1_812_412_800)

    /// What every verification in this package accepts: ML-DSA-87, and ES384 through
    /// ``es384RemovalDate``.
    public static let policy = VerificationPolicy.postQuantum(acceptingES384Through: es384RemovalDate)

    /// The `typ` of a general-purpose JWT, and what this package's own tokens carried through
    /// 1.0.0-beta.17.
    public static let genericType = "JWT"

    /// The `alg` values this process verifies at a given time, strongest first.
    ///
    /// Exactly what ``verify(_:using:type:acceptingEarlierTokens:now:)`` and `DPoPProof.verify`
    /// accept, so that server metadata never advertises an algorithm a proof would then be
    /// refused for: `ML-DSA-87` only where this process has an implementation of it, and
    /// `ES384` only until its removal date.
    ///
    /// - Parameter now: The time at which the removal date is judged.
    /// - Returns: `["ML-DSA-87", "ES384"]` on a platform with ML-DSA before the removal date.
    public static func verifiableAlgorithms(now: Date = Date()) -> [String] {
        verifiableAlgorithms(now: now, available: StandardFormatMLDSAVerifier.verifiableAlgorithms)
    }

    /// The same, with the platform's answer supplied, so that both answers can be tested on one machine.
    static func verifiableAlgorithms(now: Date, available: [SignatureAlgorithm]) -> [String] {
        let candidates: [SignatureAlgorithm] = [.mldsa87, .ecdsaP384SHA384]
        return candidates.filter { algorithm in
            if algorithm == .mldsa87 && !available.contains(.mldsa87) { return false }
            // The policy's own check is the authority on dates, so it is asked and not
            // re-derived here. Its refusal is the answer to the question, not a failure.
            switch Result(catching: { () throws(SigningError) in try policy.check(algorithm, now: now) }) {
            case .success: return true
            case .failure: return false
            }
        }.map(\.rawValue)
    }

    /// What this package adds to SwiftSigning's refusals.
    public enum Failure: Error, Equatable, Sendable {
        /// The signature was good and the token is of another kind than the one required.
        ///
        /// The type found is not reported: it is text the sender chose, and the verifier reports no
        /// text from a token.
        case wrongType(expected: String)
    }

    /// A new ES384 signing key: what this package signs with unless a host chooses otherwise.
    ///
    /// - Returns: A signer holding a new P-384 key.
    /// - Throws: `SigningError` if the key's ID cannot be derived.
    public static func makeSigner() throws(SigningError) -> ECDSAP384Signer {
        try ECDSAP384Signer.generate()
    }

    /// Signs a payload.
    ///
    /// The header is `alg`, `typ`, then `kid`, where `kid` is the signer's derived key ID. A
    /// caller chooses the *signer* — an `ECDSAP384Signer`, or an `MLDSA87Signer` on a host that
    /// has decided to sign with ML-DSA-87 — and the type. It cannot choose the header.
    ///
    /// - Parameters:
    ///   - payload: The bytes to sign, usually JSON.
    ///   - signer: The key, and with it the algorithm.
    ///   - type: The header's `typ`: what kind of token this is.
    /// - Returns: The compact serialization, `header.payload.signature`.
    /// - Throws: `SigningError` if the signature could not be produced.
    public static func sign(
        payload: Data,
        using signer: any JWSSigner,
        type: String
    ) throws(SigningError) -> String {
        try signer.compactJWS(payload: payload, type: type, key: .derivedKeyID)
    }

    /// Verifies a token against a set of keys and returns its payload.
    ///
    /// - Parameters:
    ///   - token: The compact serialization.
    ///   - keys: The public keys the signature may verify against. Two during a rotation.
    ///   - type: The `typ` the token must carry.
    ///   - acceptingEarlierTokens: Whether a token in the form this package wrote through
    ///     1.0.0-beta.17, and that clients without explicit typing still write, is also
    ///     accepted: no `kid` (it is then tried against every key of its algorithm) and a `typ`
    ///     of `JWT` or none. **Off by default** since 1.0.0-beta.23: without it a `kid` is required
    ///     (`SigningError.unknownKeyIdentifier`) and so is the explicit `type`
    ///     (``Failure/wrongType(expected:)``). Pass `true` to keep reading what deployed clients
    ///     that sign without a `kid` or with `typ` `JWT` or none still send.
    ///   - now: The time at which the algorithm's removal date is judged.
    /// - Returns: The payload bytes, once the signature has verified and the type has been
    ///   checked. **Never** before.
    /// - Throws: `SigningError` naming the first check that failed, or
    ///   ``Failure/wrongType(expected:)``.
    public static func verify(
        _ token: String,
        using keys: KeyRing,
        type: String,
        acceptingEarlierTokens: Bool = false,
        now: Date = Date()
    ) throws -> Data {
        let verifier = try JWSVerifier(keyRing: keys, acceptingTokensWithoutKeyIdentifier: acceptingEarlierTokens)
        let required = JWSType(type)
        let expected: JWSTypeRequirement = acceptingEarlierTokens
            ? JWSTypeRequirement([required, .jwt], orUntyped: true)
            : .exactly(required)
        do {
            return try verifier.verify(token, expectedType: expected, policy: policy, now: now).payload
        } catch SigningError.unexpectedType {
            throw Failure.wrongType(expected: type)
        }
    }
}
