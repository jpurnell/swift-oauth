import Foundation
import Testing
@testable import SwiftOAuthCore
@testable import SwiftOAuthProvider

/// `OAuthServer(now:)` is the single source of time: issuance stamps, expiry and the judging of
/// both. A clock far from real time must neither shift a stamp nor make a fresh token look dead.
@Suite("The injected clock governs issuance and expiry")
struct InjectedClockTests {

    static let issuer = "https://auth.example.com"
    /// Far from real time on purpose: a wall-clock read anywhere shows as a large disagreement.
    static let start = Date(timeIntervalSince1970: 1_900_000_000)

    static func server(
        _ kind: StoreKind, clock: ManualClock, accessLifetime: TimeInterval = 3600,
        refreshLifetime: TimeInterval = 86_400
    ) throws -> OAuthServer {
        let served = try ServedCapabilities(
            grantTypes: [.authorizationCode, .refreshToken, .clientCredentials],
            clientAuthenticationMethods: [.clientSecretBasic, .clientSecretPost, .none])
        return OAuthServer(
            storage: try kind.makeStore(), issuer: issuer, scopesSupported: ["read"], served: served,
            resourceIdentity: .colocated, accessTokenLifetime: accessLifetime,
            refreshTokenLifetime: refreshLifetime,
            resourcePolicy: ResourceIndicatorPolicy(known: [], allowsUnspecified: true),
            now: { clock.now })
    }

    static func issue(_ server: OAuthServer) async throws -> (client: String, tokens: TokenResponse) {
        let client = try await server.registerClient(ClientRegistrationRequest(
            clientName: "App", redirectUris: ["https://app.example.com/cb"],
            grantTypes: ["authorization_code", "refresh_token"],
            tokenEndpointAuthMethod: "none")).clientId
        let verifier = PKCE.generateCodeVerifier()
        let challenge = try PKCE.generateCodeChallenge(verifier: verifier, method: .s256)
        let granted = try await server.handleAuthorizationRequest(
            AuthorizationRequest(
                responseType: "code", clientId: client, redirectUri: "https://app.example.com/cb",
                scope: "read", state: nil, codeChallenge: challenge, codeChallengeMethod: "S256"),
            subject: "alice")
        let tokens = try await server.handleTokenRequest(TokenRequest(
            grantType: "authorization_code", code: granted.code,
            redirectUri: "https://app.example.com/cb", clientId: client, clientSecret: nil,
            codeVerifier: verifier, refreshToken: nil))
        return (client, tokens)
    }

    static func refresh(_ server: OAuthServer, client: String, token: String) async throws -> TokenResponse {
        try await server.handleTokenRequest(TokenRequest(
            grantType: "refresh_token", code: nil, redirectUri: nil, clientId: client,
            clientSecret: nil, codeVerifier: nil, refreshToken: token))
    }

    @Test("A fixed clock yields that iat and exp", arguments: StoreKind.allCases)
    func stamps(store kind: StoreKind) async throws {
        let clock = ManualClock(Self.start)
        let server = try Self.server(kind, clock: clock)
        let issued = try await Self.issue(server)

        let result = try await server.introspect(token: issued.tokens.accessToken)

        #expect(result.active)
        #expect(result.issuedAt == Self.start)
        #expect(result.expiry == Self.start.addingTimeInterval(3600))
    }

    @Test("A client_credentials token is stamped by the injected clock", arguments: StoreKind.allCases)
    func clientCredentialsStamp(store kind: StoreKind) async throws {
        let clock = ManualClock(Self.start)
        let server = try Self.server(kind, clock: clock)
        let service = try await server.createServiceClient(name: "svc", scopes: ["read"])
        let response = try await server.handleTokenRequest(TokenRequest(
            grantType: "client_credentials", code: nil, redirectUri: nil, clientId: service.clientId,
            clientSecret: service.clientSecret, codeVerifier: nil, refreshToken: nil))

        let result = try await server.introspect(token: response.accessToken)

        #expect(result.issuedAt == Self.start)
        #expect(result.expiry == Self.start.addingTimeInterval(900))
        #expect(result.active)
    }

    @Test("Advancing the clock expires the access token", arguments: StoreKind.allCases)
    func accessTokenExpires(store kind: StoreKind) async throws {
        let clock = ManualClock(Self.start)
        let server = try Self.server(kind, clock: clock)
        let issued = try await Self.issue(server)

        clock.advance(3599)
        #expect(try await server.introspect(token: issued.tokens.accessToken).active)
        clock.advance(2)
        #expect(try await server.introspect(token: issued.tokens.accessToken).active == false)
        if case .valid = try await server.validateAccessToken(issued.tokens.accessToken) {
            Issue.record("an expired access token validated")
        }
    }

    @Test("A fresh refresh token is not expired by a clock far from real time",
          arguments: StoreKind.allCases)
    func freshRefreshTokenIsLive(store kind: StoreKind) async throws {
        let clock = ManualClock(Self.start)
        let server = try Self.server(kind, clock: clock)
        let issued = try await Self.issue(server)
        let refreshToken = try #require(issued.tokens.refreshToken)

        let renewed = try await Self.refresh(server, client: issued.client, token: refreshToken)

        #expect(!renewed.accessToken.isEmpty)
    }

    @Test("Advancing the clock expires the refresh token", arguments: StoreKind.allCases)
    func refreshTokenExpires(store kind: StoreKind) async throws {
        let clock = ManualClock(Self.start)
        let server = try Self.server(kind, clock: clock)
        let issued = try await Self.issue(server)
        let refreshToken = try #require(issued.tokens.refreshToken)

        clock.advance(86_400 + 1)

        await #expect(throws: OAuthError.self) {
            _ = try await Self.refresh(server, client: issued.client, token: refreshToken)
        }
    }
}
