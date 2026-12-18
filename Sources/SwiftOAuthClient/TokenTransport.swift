import Foundation
#if canImport(FoundationNetworking)
// `URLSession` and `URLRequest` live here on Linux rather than in Foundation. Without this the
// whole file fails to compile there, which is how this package was Linux-broken while every
// macOS build stayed green.
import FoundationNetworking
#endif
import SwiftOAuthCore

/// Carries a token request to a provider and brings back its answer.
///
/// Abstracted so no test in this package touches the network. The rotation behaviour that
/// makes a client hard — concurrent refresh, a crash mid-write, a token replaced out from
/// under you — is nearly impossible to exercise against a live provider, and trivial
/// against a stub.
public protocol TokenTransport: Sendable {

    /// Posts form parameters to a token endpoint.
    ///
    /// - Parameters:
    ///   - endpoint: Where to send it.
    ///   - parameters: The form body, unencoded.
    ///   - credentials: Used for client authentication.
    ///   - method: How the credentials should be presented.
    /// - Returns: The provider's token response.
    /// - Throws: `OAuthError` for anything the provider rejected, or a transport error.
    func exchange(
        endpoint: URL,
        parameters: [String: String],
        credentials: ClientCredentials,
        method: ClientAuthenticationMethod
    ) async throws -> TokenResponse

    /// Posts form parameters to a token endpoint with a DPoP proof — RFC 9449 section 5.
    ///
    /// The proof goes in the `DPoP` header, and the answer carries the `DPoP-Nonce` header the
    /// server sent, which ``exchange(endpoint:parameters:credentials:method:)`` has nowhere to
    /// return. A server that wants a nonce answers `400 use_dpop_nonce`; a transport reports that
    /// by throwing ``DPoPNonceRequired``, and ``OAuthConnection`` retries once with it.
    ///
    /// The default implementation calls the requirement above when `dpopProof` is `nil`, and
    /// **refuses when it is not**: a transport that cannot send the header must not send the
    /// request without it, which would bring back a bearer token the caller believes is bound.
    /// ``URLSessionTokenTransport`` implements it.
    ///
    /// - Parameters:
    ///   - endpoint: Where to send it.
    ///   - parameters: The form body, unencoded.
    ///   - credentials: Used for client authentication.
    ///   - method: How the credentials should be presented.
    ///   - dpopProof: The `DPoP` header value, or `nil` to send none.
    /// - Returns: The provider's token response, and the nonce it sent with it, if any.
    /// - Throws: ``DPoPNonceRequired`` when the server wants a nonce; `OAuthError` for anything
    ///   else the provider rejected; or a transport error.
    func exchange(
        endpoint: URL,
        parameters: [String: String],
        credentials: ClientCredentials,
        method: ClientAuthenticationMethod,
        dpopProof: String?
    ) async throws -> TokenEndpointAnswer

    /// Asks a revocation endpoint to revoke a token — RFC 7009 §2.1.
    ///
    /// Separate from ``exchange(endpoint:parameters:credentials:method:)`` because the answer
    /// is a different thing. RFC 7009 §2.2: "The authorization server responds with HTTP
    /// status code 200 if the token has been revoked successfully or if the client submitted
    /// an invalid token", and "the content of the response body is ignored by the client as
    /// all necessary information is conveyed in the response code." A successful revocation
    /// has no token response to decode, so a transport that insists on one reports every
    /// success as a failure.
    ///
    /// The default implementation calls ``exchange(endpoint:parameters:credentials:method:)``
    /// and discards what it returns, which is right for a transport that answers from a
    /// script. **A transport that talks to a real server should implement this**, returning
    /// normally for a `2xx` whatever the body and throwing otherwise.
    ///
    /// - Parameters:
    ///   - endpoint: The revocation endpoint.
    ///   - parameters: The form body, unencoded: `token`, and optionally `token_type_hint`.
    ///   - credentials: Used for client authentication.
    ///   - method: How the credentials should be presented.
    /// - Throws: If the request could not be made or the endpoint did not answer with
    ///   success. Returning normally means the provider confirmed the revocation.
    func revoke(
        endpoint: URL,
        parameters: [String: String],
        credentials: ClientCredentials,
        method: ClientAuthenticationMethod
    ) async throws
}

/// What a token endpoint answered, and what came with it.
public struct TokenEndpointAnswer: Sendable, Equatable {
    /// The token response.
    public let response: TokenResponse
    /// The `DPoP-Nonce` header of the answer — RFC 9449 section 8.2 — or `nil` if it had none.
    public let dpopNonce: String?

    /// Creates an answer.
    ///
    /// - Parameters:
    ///   - response: The token response.
    ///   - dpopNonce: The `DPoP-Nonce` header value, if the answer had one.
    public init(response: TokenResponse, dpopNonce: String? = nil) {
        self.response = response
        self.dpopNonce = dpopNonce
    }
}

/// The token endpoint answered `use_dpop_nonce`: the proof must carry this nonce — RFC 9449 section 8.
///
/// Thrown by a transport, and caught by the code that made the proof, which makes another with the
/// nonce and tries once more. Not an `OAuthError`: that enum is public and switched over by
/// consumers, and a new case would stop their code compiling.
public struct DPoPNonceRequired: Error, Sendable, Equatable {
    /// The nonce from the `DPoP-Nonce` header of the answer.
    public let nonce: String

    /// Creates the error.
    ///
    /// - Parameter nonce: The nonce the server asked for.
    public init(nonce: String) {
        self.nonce = nonce
    }
}

extension TokenTransport {

    /// Sends no proof, by calling the original requirement; refuses to send one.
    ///
    /// - Throws: `OAuthError.invalidRequest(_:)` when `dpopProof` is not `nil`: this transport cannot
    ///   carry it, and a request sent without it would bring back an unbound token.
    public func exchange(
        endpoint: URL,
        parameters: [String: String],
        credentials: ClientCredentials,
        method: ClientAuthenticationMethod,
        dpopProof: String?
    ) async throws -> TokenEndpointAnswer {
        guard dpopProof == nil else {
            throw OAuthError.invalidRequest("This transport cannot send a DPoP proof.")
        }
        return TokenEndpointAnswer(response: try await exchange(
            endpoint: endpoint, parameters: parameters, credentials: credentials, method: method))
    }

    /// Revokes by making an exchange and discarding its result.
    ///
    /// - Parameters:
    ///   - endpoint: The revocation endpoint.
    ///   - parameters: The form body, unencoded.
    ///   - credentials: Used for client authentication.
    ///   - method: How the credentials should be presented.
    /// - Throws: Whatever the exchange throws.
    public func revoke(
        endpoint: URL,
        parameters: [String: String],
        credentials: ClientCredentials,
        method: ClientAuthenticationMethod
    ) async throws {
        _ = try await exchange(
            endpoint: endpoint, parameters: parameters, credentials: credentials, method: method)
    }
}

/// A transport over `URLSession`.
///
/// ## Redirects are not followed
///
/// A token, refresh or revocation request carries a client secret, an authorization code and
/// its PKCE verifier, or a refresh token. If the endpoint answers with a redirect, the request
/// is **not** repeated anywhere — not on another origin and not on the same one — and
/// ``exchange(endpoint:parameters:credentials:method:)`` throws ``OAuthRedirectRefused``
/// naming the origin the redirect pointed at. This holds for a session you supply as much as
/// for the default: the refusal is attached to each request, not to the session.
///
/// RFC 6749 §3.2 and RFC 7009 §2.1 define these requests as a `POST` to the endpoint and
/// describe no redirect as an answer to one.
///
/// ## The default session keeps nothing
///
/// ``init()`` sends on a session of this package's own: ephemeral, with no cookie storage, no
/// credential storage and no cache. A cookie a token endpoint sets is not stored and not
/// returned, and a `401` challenge is not answered from the process's credential store. It
/// was `URLSession.shared` until this version, which does both.
///
/// ``init(session:)`` uses the session you give it, as configured — cookie jar, credential
/// storage, cache, proxy, timeouts. Pass `URLSession.shared` to have the old behaviour back.
/// On Linux its *delegate* is not consulted, and the request is made in one of two ways. On
/// `AsyncHTTPClient`, with the session's timeout, additional headers and cookie storage applied,
/// when the session names no proxy, holds no stored credential and registers no protocol classes
/// of its own. Otherwise on a short-lived `URLSession` built from that session's `configuration`,
/// which honours all of it.
///
/// ## The answer is bounded
///
/// No more than ``OAuthResponseTooLarge/maximumResponseBytes`` of a response body is read. A
/// longer one cancels the transfer and throws ``OAuthResponseTooLarge``.
///
/// On Linux the default transport, ``init()``, makes its requests on `AsyncHTTPClient`, which
/// reads the body as it is consumed, so the limit is one in bytes there as it is on Apple
/// platforms. So does a transport on a session passed to ``init(session:)`` unless that session
/// names a proxy, holds a stored credential or registers protocol classes of its own: those stay
/// on `URLSession`, where the limit is counted as the body arrives but swift-corelibs-foundation
/// reads on while its delegate catches up. The two paths differ in a proxy named in the
/// environment, which `URLSession` honours and `AsyncHTTPClient` does not, and in that the
/// second sends no `Accept-Encoding` and undoes no `Content-Encoding`. A failure is a `URLError`
/// on both.
///
/// `URLSession` is `Sendable` on every platform this package builds for, and the stored value
/// is never mutated after init, so this type's `Sendable` conformance is checked, not asserted.
public struct URLSessionTokenTransport: TokenTransport, Sendable {

    private let session: URLSession

    /// A certificate to accept in tests; always `nil` for a transport a caller can build.
    private let trust: TestServerTrust?

    /// Creates a transport on this package's own session, which keeps no cookies, stored
    /// credentials or cache between requests.
    public init() {
        self.session = CredentialRequest.isolatedSession
        self.trust = nil
    }

    /// Creates a transport on a session you supply.
    ///
    /// - Parameter session: The session to use, with whatever cookie storage, credential
    ///   storage and cache its configuration has. Whatever its configuration or delegate, a
    ///   redirect is not followed on it and a response past the size limit is not read. On
    ///   Linux its configuration is used and its delegate is not; see the type's discussion.
    public init(session: URLSession) {
        self.session = session
        self.trust = nil
    }

    #if !canImport(FoundationNetworking)
    /// Creates a transport that accepts a named server certificate. **Tests only.**
    ///
    /// Internal, and the only way a ``TestServerTrust`` reaches a token request: nothing a
    /// caller of the public API can pass, set or configure produces one.
    ///
    /// - Parameter trust: The certificates to accept.
    init(trusting trust: TestServerTrust) {
        self.session = CredentialRequest.isolatedSession
        self.trust = trust
    }
    #endif

    /// Posts the form to the endpoint over HTTP.
    ///
    /// - Parameters:
    ///   - endpoint: Where to send it.
    ///   - parameters: The form body, unencoded.
    ///   - credentials: Used for client authentication.
    ///   - method: How the credentials should be presented.
    /// - Returns: The provider's token response.
    /// - Throws: `OAuthError` for anything the provider rejected, ``OAuthRedirectRefused`` if
    ///   the endpoint answered with a redirect — which is not followed —
    ///   ``OAuthResponseTooLarge`` if it sent more than this package reads, or a transport
    ///   error.
    public func exchange(
        endpoint: URL,
        parameters: [String: String],
        credentials: ClientCredentials,
        method: ClientAuthenticationMethod
    ) async throws -> TokenResponse {
        try await exchange(
            endpoint: endpoint, parameters: parameters, credentials: credentials, method: method,
            dpopProof: nil).response
    }

    /// Posts the form to the endpoint over HTTP, with a DPoP proof in the `DPoP` header.
    ///
    /// - Parameters:
    ///   - endpoint: Where to send it.
    ///   - parameters: The form body, unencoded.
    ///   - credentials: Used for client authentication.
    ///   - method: How the credentials should be presented.
    ///   - dpopProof: The `DPoP` header value, or `nil` to send none.
    /// - Returns: The provider's token response and the `DPoP-Nonce` header of the answer.
    /// - Throws: ``DPoPNonceRequired`` for `400 use_dpop_nonce` with a `DPoP-Nonce` header;
    ///   otherwise as ``exchange(endpoint:parameters:credentials:method:)``.
    public func exchange(
        endpoint: URL,
        parameters: [String: String],
        credentials: ClientCredentials,
        method: ClientAuthenticationMethod,
        dpopProof: String?
    ) async throws -> TokenEndpointAnswer {
        let (data, http) = try await post(
            endpoint: endpoint, parameters: parameters, credentials: credentials, method: method,
            dpopProof: dpopProof)
        let nonce = http.value(forHTTPHeaderField: "DPoP-Nonce")
        // `400` with the code in the body and a nonce in the header is the one answer RFC 9449 section 8
        // gives for a proof that needs a nonce. Read as text rather than decoded: anything else
        // falls through to `requireSuccess`, which reports what the provider said.
        if dpopProof != nil, let nonce, http.statusCode == 400,
           String(decoding: data, as: UTF8.self).contains(#""use_dpop_nonce""#) {
            throw DPoPNonceRequired(nonce: nonce)
        }
        try Self.requireSuccess(http, data)

        do {
            return TokenEndpointAnswer(
                response: try JSONDecoder().decode(TokenResponse.self, from: data), dpopNonce: nonce)
        } catch {
            throw OAuthError.serverError("the token response could not be decoded")
        }
    }

    /// Posts a revocation request and reads only the status of the answer.
    ///
    /// RFC 7009 §2.2: a `200` means the token is revoked, or was not valid to begin with, and
    /// "the content of the response body is ignored by the client". Any `2xx` is taken as
    /// that confirmation, since a `204` says the same thing with less. Anything else throws —
    /// including a `503`, after which §2.2.1 has the client "assume the token still exists".
    ///
    /// - Parameters:
    ///   - endpoint: The revocation endpoint.
    ///   - parameters: The form body, unencoded: `token`, and optionally `token_type_hint`.
    ///   - credentials: Used for client authentication.
    ///   - method: How the credentials should be presented.
    /// - Throws: `OAuthError` for a refusal the provider explained or a status that is not
    ///   success, ``OAuthRedirectRefused`` for a redirect, ``OAuthResponseTooLarge`` for an
    ///   answer past the size limit, or a transport error.
    public func revoke(
        endpoint: URL,
        parameters: [String: String],
        credentials: ClientCredentials,
        method: ClientAuthenticationMethod
    ) async throws {
        let (data, http) = try await post(
            endpoint: endpoint, parameters: parameters, credentials: credentials, method: method)
        try Self.requireSuccess(http, data)
    }

    /// Throws unless the status is a `2xx`.
    ///
    /// - Parameters:
    ///   - http: The response.
    ///   - data: Its body, read for the provider's reason.
    /// - Throws: The provider's `OAuthError`, or `OAuthError.serverError` naming the status.
    private static func requireSuccess(_ http: HTTPURLResponse, _ data: Data) throws {
        guard (200..<300).contains(http.statusCode) else {
            // A provider returns its reason in the body; the status alone does not
            // distinguish "wrong secret" from "revoked grant", and those need different
            // responses from the caller.
            // A body that will not decode leaves only the status to report.
            let body: OAuthErrorResponse
            do {
                body = try JSONDecoder().decode(OAuthErrorResponse.self, from: data)
            } catch {
                throw OAuthError.serverError("HTTP \(http.statusCode)")
            }
            throw body.oauthError
        }
    }

    /// Builds the form request, authenticates it, and sends it.
    ///
    /// - Parameters:
    ///   - endpoint: Where to send it.
    ///   - parameters: The form body, unencoded.
    ///   - credentials: Used for client authentication.
    ///   - method: How the credentials should be presented.
    /// - Returns: The body and the response, whatever its status.
    /// - Throws: ``OAuthRedirectRefused``, ``OAuthResponseTooLarge``, or a transport error.
    private func post(
        endpoint: URL,
        parameters: [String: String],
        credentials: ClientCredentials,
        method: ClientAuthenticationMethod,
        dpopProof: String? = nil
    ) async throws -> (Data, HTTPURLResponse) {
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let dpopProof { request.setValue(dpopProof, forHTTPHeaderField: "DPoP") }

        var body = parameters
        switch method {
        case .clientSecretBasic:
            let pair = "\(credentials.clientID):\(credentials.clientSecret)"
            let encoded = Data(pair.utf8).base64EncodedString()
            request.setValue("Basic \(encoded)", forHTTPHeaderField: "Authorization")
        case .clientSecretPost:
            // Permitted, and discouraged: parameters are logged by intermediaries far more
            // often than headers are.
            body["client_id"] = credentials.clientID
            body["client_secret"] = credentials.clientSecret
        case .none:
            body["client_id"] = credentials.clientID
        case .tlsClientAuth, .selfSignedTLSClientAuth:
            // RFC 8705 §2: the client is identified by `client_id` and authenticated by the
            // certificate it presented in the TLS handshake. No secret is sent, and sending
            // one would be a second, weaker credential travelling alongside a strong one.
            //
            // This transport cannot present a client certificate — `URLSession` on Linux has
            // no way to answer a client-certificate challenge, which the group E spike
            // established. A request assembled here with an mTLS method will therefore be
            // rejected by the server as unauthenticated. Use the NIO-backed transport, which
            // exists for exactly this.
            body["client_id"] = credentials.clientID
        }

        request.httpBody = Data(Self.formEncode(body).utf8)

        // Through the one door every credential-bearing request uses, which follows no
        // redirect: see `CredentialRequest`.
        return try await CredentialRequest.send(request, on: session, trust: trust)
    }

    /// Percent-encodes form parameters.
    ///
    /// Sorted by key so the body is byte-identical for the same input — `Dictionary`
    /// iterates in a per-process order, which would otherwise make request bodies vary
    /// between runs and defeat any recorded-request testing.
    static func formEncode(_ parameters: [String: String]) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return parameters
            .sorted { $0.key < $1.key }
            .map { key, value in
                let k = key.addingPercentEncoding(withAllowedCharacters: allowed) ?? key
                let v = value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
                return "\(k)=\(v)"
            }
            .joined(separator: "&")
    }
}

extension URLSessionTokenTransport: DeviceAuthorizationTransport {

    /// Posts a device authorization request and decodes the answer — RFC 8628 §3.1–3.2.
    ///
    /// The same door as ``exchange(endpoint:parameters:credentials:method:)``, and on purpose:
    /// §3.1 has a confidential client "authenticate in the same manner as when making requests
    /// to the token endpoint", so the form is authenticated by the same code, sent through the
    /// same request that follows no redirect, and read no further than the same limit. A
    /// refusal is read the same way too — §3.2: "the authorization server responds in the same
    /// way as the token endpoint" — so an RFC 6749 §5.2 body becomes its `OAuthError`.
    ///
    /// - Parameters:
    ///   - endpoint: The device authorization endpoint.
    ///   - parameters: The form body, unencoded: `scope` and `resource` when there are any.
    ///     `client_id` is added here when `method` puts it in the body, as at the token
    ///     endpoint.
    ///   - credentials: Used for client authentication.
    ///   - method: How the credentials should be presented.
    /// - Returns: The decoded response, unchecked; ``DeviceAuthorizationClient`` checks it.
    /// - Throws: `OAuthError` for a refusal the server explained, a status that is not
    ///   success, or a body that is not a device authorization response;
    ///   ``OAuthRedirectRefused`` for a redirect; ``OAuthResponseTooLarge`` for an answer past
    ///   the size limit; or a transport error.
    public func requestDeviceAuthorization(
        endpoint: URL,
        parameters: [String: String],
        credentials: ClientCredentials,
        method: ClientAuthenticationMethod
    ) async throws -> DeviceAuthorizationResponse {
        let (data, http) = try await post(
            endpoint: endpoint, parameters: parameters, credentials: credentials, method: method)
        try Self.requireSuccess(http, data)

        do {
            return try JSONDecoder().decode(DeviceAuthorizationResponse.self, from: data)
        } catch {
            throw OAuthError.serverError("the device authorization response could not be decoded")
        }
    }
}
