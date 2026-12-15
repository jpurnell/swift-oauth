import Foundation
import SwiftOAuthCore

/// Whether, and how strictly, an authorization server issues DPoP-bound tokens — RFC 9449.
///
/// A bearer token works for whoever holds it. With DPoP on, a token request that carries a proof
/// by a key binds the token to that key, and the token is then useful only to a caller that can
/// sign with it. The default is ``off``: nothing about a server that does not ask for DPoP
/// changes, which is what lets every deployment move to a build that has it.
///
/// ```swift
/// import SwiftOAuthCore
///
/// let storage = InMemoryOAuthStorage()
/// let issuer = "https://auth.example.com"
/// let server = OAuthServer(
///     storage: storage, issuer: issuer, scopesSupported: nil, served: .core,
///     resourceIdentity: .colocated,
///     dpop: DPoPPolicy(mode: .optional, nonces: HMACDPoPNonceProvider(context: "as")))
/// ```
///
/// ## The `htu` a proof must name
///
/// A proof for the token endpoint names the URL clients were told: the advertised
/// `token_endpoint`, which is `"\(issuer)/token"`. A deployment that routes the token endpoint
/// elsewhere must advertise the real URL. It is not read from the request's headers, which a
/// proxy rewrites.
///
/// ## Which limit wins
///
/// A proof is fresh for `DPoPProof.acceptableClockSkew` (300 seconds) either side of its
/// `iat`. With a nonce provider, the nonce's step bounds it further: a proof is only as old as the
/// nonce it carries, which an `HMACDPoPNonceProvider` accepts for between one and two steps.
/// Whichever is shorter applies, so a client with a skewed clock fails the `iat` check first.
public struct DPoPPolicy: Sendable {

    /// How strictly proofs are asked for at the token endpoint.
    public enum Mode: Sendable, Equatable {
        /// A `DPoP` header at the token endpoint is ignored and every token is a `Bearer`.
        case off
        /// A request with a valid proof gets a bound token; a request with none gets a `Bearer`.
        /// A client registered with `dpop_bound_access_tokens` is always asked for a proof.
        case optional
        /// Every token request needs a valid proof.
        case required
    }

    /// How strictly proofs are asked for. ``Mode/off`` by default.
    public let mode: Mode

    /// Where nonces come from, or `nil` for no nonce challenge — RFC 9449 section 8.
    ///
    /// With a provider, a proof that carries no nonce, or one the provider does not accept, is
    /// answered `use_dpop_nonce` with a `DPoP-Nonce` header, and every success carries a fresh
    /// one. Use context `"as"` for a token endpoint.
    public let nonces: (any DPoPNonceProvider)?

    /// The most proof identifiers the replay table holds at once.
    ///
    /// Anyone who can mint a key can sign a proof, so on a public endpoint anyone can write rows.
    /// At the limit a new proof is answered `503` with `Retry-After`; nothing is evicted early,
    /// because evicting a live identifier re-opens replay. At 100,000 the table is about 10 MB.
    public let maximumTrackedProofs: Int

    /// DPoP off.
    public static let off = DPoPPolicy(mode: .off)

    /// Creates a policy.
    ///
    /// - Parameters:
    ///   - mode: How strictly proofs are asked for.
    ///   - nonces: Where nonces come from, or `nil` for none.
    ///   - maximumTrackedProofs: The replay table's row limit. Values below 1 are taken as 1.
    public init(
        mode: Mode, nonces: (any DPoPNonceProvider)? = nil, maximumTrackedProofs: Int = 100_000
    ) {
        self.mode = mode
        self.nonces = nonces
        self.maximumTrackedProofs = max(maximumTrackedProofs, 1)
    }
}
