import Foundation
import SwiftOAuthCore
#if canImport(os)
import os
#endif

/// One token request, with a DPoP proof when there is a session — RFC 9449 sections 5 and 8.
enum DPoPTokenRequest {

    /// Sends a token or refresh request.
    ///
    /// Without a session this is the transport's original `exchange`, unchanged. With one, the
    /// request carries a proof for `POST` to the endpoint; a `use_dpop_nonce` answer is retried
    /// **once**, with a new proof carrying the nonce (a server that asks twice is not asking, it
    /// is refusing); a `DPoP-Nonce` on any success is remembered for the next request.
    ///
    /// - Parameters:
    ///   - transport: How the request reaches the provider.
    ///   - dpop: The session, or `nil` for a request with no proof.
    ///   - requireBinding: With a session, whether a response that is not `DPoP` is refused.
    ///   - endpoint: The token endpoint.
    ///   - parameters: The form body.
    ///   - credentials: Client authentication.
    ///   - method: How the credentials are presented.
    /// - Returns: The token response.
    /// - Throws: `OAuthError`, ``DPoPNonceRequired`` if the server asked again after being
    ///   answered, ``ConnectionError/tokenNotDPoPBound``, or a transport or signing error.
    static func send(
        transport: any TokenTransport,
        dpop: DPoPSession?,
        requireBinding: Bool,
        endpoint: URL,
        parameters: [String: String],
        credentials: ClientCredentials,
        method: ClientAuthenticationMethod
    ) async throws -> TokenResponse {
        guard let dpop else {
            return try await transport.exchange(
                endpoint: endpoint, parameters: parameters, credentials: credentials, method: method)
        }
        func attempt() async throws -> TokenResponse {
            let proof = try dpop.proof(method: "POST", url: endpoint)
            let answer = try await transport.exchange(
                endpoint: endpoint, parameters: parameters, credentials: credentials,
                method: method, dpopProof: proof)
            if let nonce = answer.dpopNonce { dpop.recordNonce(nonce, for: endpoint) }
            if requireBinding, answer.response.tokenType.caseInsensitiveCompare("DPoP") != .orderedSame {
                throw ConnectionError.tokenNotDPoPBound
            }
            return answer.response
        }
        do {
            return try await attempt()
        } catch let required as DPoPNonceRequired {
            // Once. The second attempt is not in a loop, so a server that asks again is refused
            // by being allowed to throw, not by being asked a third time.
            #if canImport(os)
            Logger(subsystem: "com.swiftoauth.client", category: "DPoPTokenRequest")
                .debug("The token endpoint asked for a DPoP nonce; retrying once")
            #endif
            dpop.recordNonce(required.nonce, for: endpoint)
            return try await attempt()
        }
    }
}
