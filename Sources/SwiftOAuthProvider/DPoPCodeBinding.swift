import Foundation
import SwiftOAuthCore

/// Authorization code binding — RFC 9449 section 10, `dpop_jkt`.
extension OAuthServer {

    /// Whether `value` has the shape of an RFC 7638 SHA-256 thumbprint: 43 characters of
    /// unpadded base64url.
    static func isThumbprint(_ value: String) -> Bool {
        value.utf8.count == 43 && value.utf8.allSatisfy { byte in
            switch byte {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"),
                 UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "-"), UInt8(ascii: "_"):
                return true
            default:
                return false
            }
        }
    }

    /// Refuses a `dpop_jkt` this server cannot honour. Nothing is asked of a request without one.
    ///
    /// RFC 6749 lets a server ignore a parameter it does not know. Ignoring this one would issue
    /// an unbound code to a client that believes it is bound, so it is refused instead.
    ///
    /// - Throws: `invalid_request` for a malformed value or a server with DPoP off;
    ///   `server_error` when the storage cannot keep the binding.
    func refuseIfCodeCannotBeBound(_ dpopJkt: String?) async throws {
        guard let dpopJkt else { return }
        guard dpop.mode != .off else {
            throw OAuthError.invalidRequest("This server does not issue DPoP-bound tokens.")
        }
        guard Self.isThumbprint(dpopJkt) else {
            throw OAuthError.invalidRequest("dpop_jkt is not a SHA-256 JWK thumbprint.")
        }
        guard await storage.supportsCodeBinding, await storage.supportsDPoPBinding else {
            throw OAuthError.serverError(
                "This server's storage cannot bind an authorization code to a key.")
        }
    }

    /// Refuses the redemption of a bound code by anything but a proof from its key.
    ///
    /// The code is already consumed, as it is for a failed PKCE verifier.
    func checkCodeBinding(_ code: AuthorizationCode, request: TokenRequest) throws {
        guard let bound = code.dpopJkt else { return }
        guard let presented = dpopKey(of: request), constantTimeEqual(bound, presented) else {
            throw OAuthError.invalidGrant(nil)
        }
    }

    /// Accepts a pushed authorization request that names a DPoP key — RFC 9449 section 10.1.
    ///
    /// The key may be named by the `dpop_jkt` parameter, by a `DPoP` proof on the pushed request,
    /// or both, in which case they must agree. A host passes **every** `DPoP` header value, after
    /// authenticating the client, and builds the ``AuthorizationRequest`` from the consumed
    /// request with its ``PushedAuthorizationRequest/dpopJkt``: nothing else carries it onto the
    /// code.
    ///
    /// - Parameters:
    ///   - clientId: The client pushing the request
    ///   - redirectUri: Redirect URI
    ///   - scope: Requested scope
    ///   - state: The client's opaque state
    ///   - codeChallenge: PKCE challenge
    ///   - codeChallengeMethod: PKCE method
    ///   - dpopJkt: The `dpop_jkt` parameter, or `nil`
    ///   - dpopHeaders: Every `DPoP` header value on the request
    /// - Returns: The reference and its lifetime.
    /// - Throws: ``DPoPProofError`` for a bad or replayed proof, a key that does not match
    ///   `dpop_jkt`, or a missing nonce (send its value as `DPoP-Nonce`); `OAuthError` when this
    ///   server cannot bind a code; `OAuthStorageError` if it cannot be stored.
    public func pushAuthorizationRequest(
        clientId: String,
        redirectUri: String,
        scope: String?,
        state: String?,
        codeChallenge: String?,
        codeChallengeMethod: String?,
        dpopJkt: String?,
        dpopHeaders: [String]
    ) async throws -> PushedAuthorizationResponse {
        var named = dpopJkt
        if !dpopHeaders.isEmpty {
            guard dpop.mode != .off else {
                throw OAuthError.invalidRequest("This server does not issue DPoP-bound tokens.")
            }
            guard let endpoint = publishedURL(served.pushedAuthorizationRequest), let url = URL(string: endpoint) else {
                throw OAuthError.serverError("This server names no pushed authorization request endpoint.")
            }
            let proved = try await verifyProof(dpopHeaders: dpopHeaders, url: url)
            if let dpopJkt, let proved, !constantTimeEqual(dpopJkt, proved) {
                throw DPoPProofError.invalidProof("The proof's key is not the one dpop_jkt names.")
            }
            named = proved
        }
        try await refuseIfCodeCannotBeBound(named)
        return try await storePushedRequest(
            clientId: clientId, redirectUri: redirectUri, scope: scope, state: state,
            codeChallenge: codeChallenge, codeChallengeMethod: codeChallengeMethod, dpopJkt: named)
    }
}
