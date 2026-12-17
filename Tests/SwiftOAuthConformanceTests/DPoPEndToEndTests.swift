import Foundation
import Testing
import SwiftOAuthCore
import SwiftOAuthClient
import SwiftOAuthProvider

/// Routes a client's token requests straight into a provider's HTTP handler, so the two halves
/// meet without a socket: the client builds the request, the handler answers it, and nothing
/// in between is a stand-in for either.
private struct HandlerTransport: TokenTransport {
    let handler: OAuthHTTPHandler

    func exchange(
        endpoint: URL, parameters: [String: String], credentials: ClientCredentials,
        method: ClientAuthenticationMethod
    ) async throws -> TokenResponse {
        try await exchange(
            endpoint: endpoint, parameters: parameters, credentials: credentials, method: method,
            dpopProof: nil).response
    }

    func exchange(
        endpoint: URL, parameters: [String: String], credentials: ClientCredentials,
        method: ClientAuthenticationMethod, dpopProof: String?
    ) async throws -> TokenEndpointAnswer {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        var form = parameters
        form["client_id"] = credentials.clientID
        let body = form.sorted { $0.key < $1.key }.map { key, value in
            "\(key)=\(value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value)"
        }.joined(separator: "&")

        let response = await handler.handleTokenRequest(
            body: body, authHeader: nil, dpopHeaders: dpopProof.map { [$0] } ?? [])
        let nonce = response.headers["DPoP-Nonce"]
        let data = Data(response.body.utf8)
        guard response.statusCode == 200 else {
            let refusal = try JSONDecoder().decode(OAuthErrorResponse.self, from: data)
            if refusal.error == "use_dpop_nonce", let nonce { throw DPoPNonceRequired(nonce: nonce) }
            throw refusal.oauthError
        }
        return TokenEndpointAnswer(
            response: try JSONDecoder().decode(TokenResponse.self, from: data), dpopNonce: nonce)
    }
}

/// This package's DPoP client against this package's DPoP provider, end to end: the sign-in,
/// the nonce handshake on the way, a call to a resource that accepts the scheme, a refresh that
/// rotates, and a thief with the token and no key.
@Suite("Cross-half — DPoP end to end")
struct DPoPEndToEndTests {

    private let issuer = "https://auth.example.com"
    private let resource = URL(string: "https://auth.example.com/mcp") ?? URL(fileURLWithPath: "/")
    private let redirect = "https://app.example.com/cb"

    @Test("Sign in, call a resource, refresh, and a stolen token is useless")
    func endToEnd() async throws {
        let storage = InMemoryOAuthStorage()
        let served = try ServedCapabilities(
            grantTypes: [.authorizationCode, .refreshToken], clientAuthenticationMethods: [.none])
        let server = OAuthServer(
            storage: storage, issuer: issuer, scopesSupported: ["read"], served: served,
            resourceIdentity: .colocated,
            resourcePolicy: ResourceIndicatorPolicy(known: [], allowsUnspecified: true),
            dpop: DPoPPolicy(mode: .optional, nonces: HMACDPoPNonceProvider(context: "as")))
        let handler = OAuthHTTPHandler(
            server: server, resourceNonces: HMACDPoPNonceProvider(context: "rs"))
        let registered = try await server.registerClient(ClientRegistrationRequest(
            clientName: "App", redirectUris: [redirect],
            grantTypes: ["authorization_code", "refresh_token"], tokenEndpointAuthMethod: "none"))

        let session = try DPoPSession()
        let configuration = ProviderConfiguration(
            identifier: "test",
            authorizationEndpoint: try #require(URL(string: "\(issuer)/authorize")),
            tokenEndpoint: try #require(URL(string: "\(issuer)/token")),
            scope: "read", authenticationMethod: .none)
        let connection = OAuthConnection(
            configuration: configuration,
            credentials: ClientCredentials(environment: "test", clientID: registered.clientId, clientSecret: ""),
            storage: InMemoryClientStorage(),
            connection: ConnectionID(tenant: "t", provider: "test", account: "a"),
            transport: HandlerTransport(handler: handler), dpop: session)

        // Authorization, with PKCE, as a browser would deliver the code. What the server is asked
        // is read from the URL the client built, so `dpop_jkt` travels as it would in use.
        let verifier = PKCE.generateCodeVerifier()
        let challenge = try PKCE.generateCodeChallenge(verifier: verifier, method: .s256)
        let url = await connection.authorizationURL(state: "s", challenge: challenge, redirectURI: redirect)
        let items = try #require(URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems)
        let asked = Dictionary(items.map { ($0.name, $0.value ?? "") }) { first, _ in first }
        #expect(asked["dpop_jkt"] == session.keyThumbprint)
        let request = AuthorizationRequest(
            responseType: "code", clientId: registered.clientId, redirectUri: redirect,
            scope: "read", state: nil, codeChallenge: challenge, codeChallengeMethod: "S256",
            dpopJkt: asked["dpop_jkt"])

        // Someone who intercepts a code, and has the verifier too, but not the key.
        let intercepted = try await server.handleAuthorizationRequest(request, subject: "alice")
        let interceptor = OAuthConnection(
            configuration: configuration,
            credentials: ClientCredentials(environment: "test", clientID: registered.clientId, clientSecret: ""),
            storage: InMemoryClientStorage(),
            connection: ConnectionID(tenant: "t", provider: "test", account: "b"),
            transport: HandlerTransport(handler: handler), dpop: try DPoPSession())
        await #expect(throws: (any Error).self) {
            try await interceptor.exchange(
                authorizationCode: intercepted.code, verifier: verifier, redirectURI: redirect)
        }

        let approved = try await server.handleAuthorizationRequest(request, subject: "alice")

        // The first request has no nonce and is answered use_dpop_nonce; the client retries.
        let credential = try await connection.exchange(
            authorizationCode: approved.code, verifier: verifier, redirectURI: redirect)
        #expect(credential.isDPoPBound)

        // The thumbprint the client holds is the one the server bound the token to.
        guard case .valid(let validated) = try await server.validateAccessToken(credential.accessToken) else {
            Issue.record("the issued token did not validate")
            return
        }
        #expect(validated.keyThumbprint == session.keyThumbprint)

        // A resource that wants a nonce: the first call is challenged, the second carries it.
        let first = try await connection.authorizedHeaders(method: "GET", url: resource)
        let challenged = await handler.validateAuthorizedRequest(
            authorization: [try #require(first["Authorization"])], dpopHeaders: [try #require(first["DPoP"])],
            method: "GET", url: resource)
        let nonce = try #require(challenged.refusal?.dpopNonce)
        session.recordNonce(nonce, for: resource)
        let second = try await connection.authorizedHeaders(method: "GET", url: resource)
        let accepted = await handler.validateAuthorizedRequest(
            authorization: [try #require(second["Authorization"])], dpopHeaders: [try #require(second["DPoP"])],
            method: "GET", url: resource)
        guard case .valid = accepted.result else {
            Issue.record("the resource refused a correct request: \(accepted)")
            return
        }

        // A thief with the token and a key of their own.
        let thief = try DPoPSession()
        thief.recordNonce(nonce, for: resource)
        let stolen = try thief.authorizationHeaders(
            accessToken: credential.accessToken, method: "GET", url: resource)
        let refused = await handler.validateAuthorizedRequest(
            authorization: [try #require(stolen["Authorization"])], dpopHeaders: [try #require(stolen["DPoP"])],
            method: "GET", url: resource)
        #expect(refused.refusal?.statusCode == 401)

        // A refresh, which rotates, and whose new token is bound to the same key.
        let refreshed = try await connection.refreshedAccessToken()
        #expect(refreshed != credential.accessToken)
        let renewed = try #require(try await connection.currentCredential())
        #expect(renewed.refreshToken != credential.refreshToken)
        #expect(renewed.isDPoPBound)
        guard case .valid(let again) = try await server.validateAccessToken(refreshed) else {
            Issue.record("the refreshed token did not validate")
            return
        }
        #expect(again.keyThumbprint == session.keyThumbprint)

        // The refresh token the thief might have read off the wire is no good without the key.
        let body = "grant_type=refresh_token&client_id=\(registered.clientId)&refresh_token=\(renewed.refreshToken)"
        let theft = await handler.handleTokenRequest(body: body, authHeader: nil, dpopHeaders: [])
        #expect(theft.statusCode == 400)
        #expect(theft.body.contains("invalid_dpop_proof"))
    }
}
