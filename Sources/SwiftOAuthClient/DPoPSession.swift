public import Foundation
public import SwiftSigning
public import SwiftSigningCrypto
import SwiftOAuthCore

/// A client's DPoP key, and the proofs it makes — RFC 9449.
///
/// The key is P-384 and the proofs are ES384 unless a host chooses otherwise: pass an
/// `MLDSA87Signer` to ``init(signer:)`` to sign with ML-DSA-87. A server says which algorithms
/// it verifies in `dpop_signing_alg_values_supported`.
///
/// A bound token is only worth having if the client still holds the key it was bound to, so
/// this owns that key for the life of a connection and signs a fresh proof per request.
///
/// ## One key per session
///
/// The key is generated once and kept. A session that made a new key per request would bind
/// each token to a key it then discarded, and every token would be unusable on the request
/// after the one that obtained it — the failure would look like the server rejecting valid
/// tokens.
///
/// ## The key does not outlive the process
///
/// It is held in memory and not persisted. That is a deliberate limit rather than an oversight:
/// persisting it means writing a private key to disk, which needs the same protection as the
/// tokens it guards, and a token bound to a key that is gone is simply one the client must
/// obtain again. A restart therefore costs a re-authorisation, which is the safe direction to
/// fail in.
public struct DPoPSession: Sendable {

    /// The key, behind SwiftSigning's signer: this type never touches key material.
    private let signer: any JWSSigner

    /// The RFC 7638 thumbprint of this session's public key.
    ///
    /// What an authorization server records as `cnf.jkt` when it issues a bound token, and
    /// what a resource server compares each request's proof against.
    public let keyThumbprint: String

    /// Creates a session with a fresh P-384 key, signing ES384.
    ///
    /// - Throws: `SigningError` if the new key cannot be used.
    public init() throws(SigningError) {
        try self.init(signer: CompactJWS.makeSigner())
    }

    /// Creates a session over an existing key, for a caller that manages key lifetime itself
    /// or that has chosen the algorithm.
    ///
    /// - Parameter signer: The key to sign proofs with: an `ECDSAP384Signer` (for a stored
    ///   P-384 key, `ECDSAP384Signer(rawScalar:)`), or an `MLDSA87Signer`.
    /// - Throws: `SigningError` if the signer's public key cannot be read.
    public init(signer: any JWSSigner) throws(SigningError) {
        self.signer = signer
        self.keyThumbprint = try DPoPProof.thumbprint(of: signer.publicKey)
    }

    /// A proof for one request.
    ///
    /// - Parameters:
    ///   - method: The HTTP method.
    ///   - url: The request URI.
    ///   - issuedAt: When the proof is made: its `iat`. The clock by default; a test supplies one
    ///     so that the proof does not depend on the machine's date.
    /// - Returns: The value for the `DPoP` header.
    /// - Throws: If the proof could not be signed.
    public func proof(method: String, url: URL, issuedAt: Date = Date()) throws -> String {
        try DPoPProof.create(method: method, url: url, using: signer, issuedAt: issuedAt)
    }

    /// The headers a request carrying a bound token needs.
    ///
    /// The token goes in `Authorization` with the **`DPoP`** scheme, not `Bearer` — RFC 9449
    /// §7.1. That distinction is load-bearing: a bound token sent as `Bearer` is either refused,
    /// or, on a server that accepts both schemes, accepted *without the proof being checked* —
    /// which silently discards the binding and leaves a token that behaves exactly like the
    /// bearer token it was supposed to stop being.
    ///
    /// - Parameters:
    ///   - accessToken: The bound access token.
    ///   - method: The HTTP method.
    ///   - url: The request URI.
    ///   - issuedAt: When the proof is made, as for ``proof(method:url:issuedAt:)``.
    /// - Returns: `Authorization` and `DPoP`, ready to merge into a request.
    /// - Throws: If the proof could not be signed.
    public func authorizationHeaders(
        accessToken: String, method: String, url: URL, issuedAt: Date = Date()
    ) throws -> [String: String] {
        [
            "Authorization": "DPoP \(accessToken)",
            "DPoP": try proof(method: method, url: url, issuedAt: issuedAt)
        ]
    }
}
