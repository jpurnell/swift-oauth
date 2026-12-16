import Foundation
import Crypto
import SwiftOAuthCore

/// DPoP at the token endpoint — RFC 9449 sections 4.3, 5 and 8.
///
/// An extension in its own file, so that ``OAuthServer``, which is already large, does not grow
/// by the whole of this. Nothing here runs under ``DPoPPolicy/off``.
extension OAuthServer {

    /// The URL a proof for the token endpoint must name in `htu`: the advertised `token_endpoint`.
    var tokenEndpointURL: URL {
        URL(string: "\(issuer)/token") ?? URL(fileURLWithPath: "/token")
    }

    /// The `token_type` for a token bound to `key`, or `Bearer` for one that is not.
    static func tokenType(boundTo key: String?) -> String {
        key == nil ? "Bearer" : "DPoP"
    }

    /// The key to bind this request's tokens to: the verified proof's, unless DPoP is off.
    ///
    /// Under ``DPoPPolicy/Mode/off`` a thumbprint a caller set is ignored: the policy is the
    /// server's, and a request must not be able to turn binding on for a server that has it off.
    func dpopKey(of request: TokenRequest) -> String? {
        dpop.mode == .off ? nil : request.dpopKeyThumbprint
    }

    /// What a request with DPoP on must satisfy before anything is read or spent.
    ///
    /// - A store that cannot record a binding is refused with `server_error`: handing it a bound
    ///   token to forget would issue a token that works for whoever holds it, on a server that
    ///   said it would not.
    /// - A request with no verified proof is refused with `invalid_request` when the server's mode
    ///   is ``DPoPPolicy/Mode/required`` or the client registered `dpop_bound_access_tokens`
    ///   (RFC 9449 section 5.2: "the authorization server MUST reject"). RFC 9449 names no code
    ///   for it; `invalid_request` is RFC 6749 section 5.2's "missing a required parameter".
    func refuseIfDPoPCannotBeServed(_ request: TokenRequest) async throws {
        guard dpop.mode != .off else { return }
        guard await storage.supportsDPoPBinding else {
            throw OAuthError.serverError(
                "This server's storage cannot record a DPoP key binding, so it cannot issue DPoP-bound tokens.")
        }
        guard request.dpopKeyThumbprint == nil else { return }
        var mustHaveProof = dpop.mode == .required
        if !mustHaveProof {
            mustHaveProof = try await storage.getClient(clientId: request.clientId)?.dpopBoundAccessTokens == true
        }
        if mustHaveProof {
            throw OAuthError.invalidRequest("This server requires a DPoP proof on token requests.")
        }
    }

    /// The binding a refresh token is issued with: the proof's key for a public client, none for
    /// a confidential one — RFC 9449 section 5.
    func refreshBinding(for clientId: String, boundTo key: String?) async throws -> String? {
        guard let key else { return nil }
        guard let client = try await storage.getClient(clientId: clientId) else { return nil }
        return client.tokenEndpointAuthMethod == ClientAuthenticationMethod.none.rawValue ? key : nil
    }

    /// Refuses a bound refresh token presented without its key.
    ///
    /// Called **before** the token is spent, so presenting a stolen one without the key cannot
    /// burn it or, through the replay path, end its grant.
    ///
    /// - No proof: `invalid_dpop_proof`, because the token cannot be honoured without one.
    /// - A proof by another key: `invalid_grant`, the grant is not valid for this key.
    func checkRefreshBinding(_ info: RefreshTokenInfo, request: TokenRequest) throws {
        guard let bound = info.keyThumbprint else { return }
        guard let presented = dpopKey(of: request) else {
            throw DPoPProofError.invalidProof(
                "A DPoP proof for the key this refresh token is bound to is required.")
        }
        guard constantTimeEqual(bound, presented) else {
            throw OAuthError.invalidGrant(nil)
        }
    }

    // MARK: Proofs

    /// The proof's own checks, without recording it: `typ`, algorithm, signature, public-only
    /// `jwk`, `htm`, `htu`, `iat`, `jti` length and, given a token, `ath`.
    func checkDPoPProof(
        _ proof: String, method: String, url: URL, accessToken: String? = nil, now: Date
    ) throws -> DPoPProof.Verified {
        do {
            return try DPoPProof.verify(proof, method: method, url: url, accessToken: accessToken, now: now)
        } catch {
            throw DPoPProofError.invalidProof("The DPoP proof did not verify: \(Self.reason(error))")
        }
    }

    /// Records a verified proof's identifier, refusing one seen before.
    ///
    /// Done **last**, after every check that can refuse the request, so a proof refused for a
    /// missing nonce is not spent. The identifier is stored as a SHA-256 digest: it is text the
    /// sender chose, and a row should not be as large as a sender cares to make it. The table is
    /// bounded by ``DPoPPolicy/maximumTrackedProofs``.
    ///
    /// - Throws: ``DPoPProofError/replayed``, or `OAuthError.temporarilyUnavailable(_:)` when the
    ///   table is full.
    func claimDPoPProof(_ verified: DPoPProof.Verified, now: Date) async throws {
        // A proof is acceptable until `iat` plus the skew allowance; the record need not
        // outlive that, and a proof older than it fails verification before reaching here.
        try await storage.sweepExpiredProofIdentifiers(now: now)
        let expiresAt = verified.issuedAt.addingTimeInterval(DPoPProof.acceptableClockSkew)
        let key = Self.replayKey(for: verified.identifier)
        guard try await storage.claimProofIdentifier(
            key, expiresAt: expiresAt, maximumTracked: dpop.maximumTrackedProofs) else {
            throw DPoPProofError.replayed
        }
    }

    /// What is stored in place of a `jti`: its SHA-256, base64url, 43 characters.
    static func replayKey(for identifier: String) -> String {
        let digest = Data(SHA256.hash(data: Data(identifier.utf8)))
        return digest.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    // MARK: Token endpoint

    /// Checks the `DPoP` headers of a token request, in RFC 9449 section 4.3's order, and returns
    /// the key to bind to.
    ///
    /// Run by the HTTP layer **after** the client authenticated, so an unauthenticated request
    /// costs no signature check and writes no identifier.
    ///
    /// - Parameter dpopHeaders: Every `DPoP` header value on the request.
    /// - Returns: The proof's key thumbprint, or `nil` when DPoP is off or the request carried no
    ///   proof. Whether a request may go without one is decided by
    ///   ``handleTokenRequest(_:)``.
    /// - Throws: ``DPoPProofError`` for a bad proof, a replay, or a missing nonce;
    ///   `OAuthError.temporarilyUnavailable(_:)` when the replay table is full.
    func verifyTokenEndpointProof(dpopHeaders: [String]) async throws -> String? {
        try await verifyProof(dpopHeaders: dpopHeaders, url: tokenEndpointURL)
    }

    /// ``verifyTokenEndpointProof(dpopHeaders:)`` for a `POST` to `url`: the token endpoint, or
    /// the pushed authorization request endpoint (RFC 9449 section 10.1).
    func verifyProof(dpopHeaders: [String], url: URL) async throws -> String? {
        guard dpop.mode != .off else { return nil }
        guard dpopHeaders.count <= 1 else {
            throw DPoPProofError.invalidProof("More than one DPoP header.")
        }
        guard let proof = dpopHeaders.first else { return nil }
        let now = clock()
        let verified = try checkDPoPProof(proof, method: "POST", url: url, now: now)
        if let nonces = dpop.nonces {
            // Absent or not ours: the proof is not spent, and the answer carries a nonce that is.
            guard let presented = verified.nonce, try await nonces.accepts(presented, now: now) else {
                throw DPoPProofError.useNonce(try await nonces.currentNonce(now: now))
            }
        }
        try await claimDPoPProof(verified, now: now)
        return verified.thumbprint
    }

    /// The nonce to send on a token response, or `nil` when no nonce provider is set.
    func currentTokenEndpointNonce() async throws -> String? {
        guard dpop.mode != .off, let nonces = dpop.nonces else { return nil }
        return try await nonces.currentNonce(now: clock())
    }
}
