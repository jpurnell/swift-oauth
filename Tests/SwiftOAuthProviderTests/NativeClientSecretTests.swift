import Testing
import Foundation
@testable import SwiftOAuthProvider
import SwiftOAuthCore

/// RFC 8252 §8.5: a native app's shared secret is not a secret.
///
/// The section says an authorization server that still requires a statically included secret from
/// a native app "MUST treat the client as a public client ... and not accept the secret as proof
/// of the client's identity". A secret compiled into an app is on every device that has the app.
///
/// This server does not issue one. A native registration that asks for a secret-based
/// `token_endpoint_auth_method` is registered as a public client (`none`), no secret is
/// generated, and the response says so, so the client sees the method it was given and not the one
/// it asked for. A web client is untouched.
@Suite("RFC 8252 §8.5 — a native client is registered public")
struct NativeClientSecretTests {

    private func register(
        _ method: String, type: ApplicationType, redirect: String = "http://127.0.0.1/cb"
    ) async throws -> (ClientRegistrationResponse, OAuthStorage) {
        let storage = try OAuthStorage(path: ":memory:")
        let server = OAuthServer(
            storage: storage, issuer: "https://example.com", scopesSupported: ["read"], served: .core,
            resourceIdentity: .colocated,
            resourcePolicy: ResourceIndicatorPolicy(known: [], allowsUnspecified: true))
        let response = try await server.registerClient(ClientRegistrationRequest(
            clientName: "App", redirectUris: [redirect], tokenEndpointAuthMethod: method,
            applicationType: type))
        return (response, storage)
    }

    @Test("A native client asking for a secret is registered public, with no secret",
          arguments: ["client_secret_basic", "client_secret_post"])
    func nativeWithSecretIsPublic(method: String) async throws {
        let (response, storage) = try await register(method, type: .native)

        #expect(response.tokenEndpointAuthMethod == "none", "the response must say what was stored")
        #expect(response.clientSecret == nil, "a secret was issued to a native app")
        let stored = try #require(try await storage.getClient(clientId: response.clientId))
        #expect(stored.tokenEndpointAuthMethod == "none")
    }

    @Test("The secret the client would have been given does not authenticate it")
    func nativeHasNothingToPresent() async throws {
        let (response, storage) = try await register("client_secret_basic", type: .native)
        #expect(try await storage.clientSecretMatches(clientId: response.clientId, presented: "anything") == false)
    }

    @Test("A native client that asked for none is as it was")
    func nativePublicUnchanged() async throws {
        let (response, _) = try await register("none", type: .native)
        #expect(response.tokenEndpointAuthMethod == "none")
        #expect(response.clientSecret == nil)
    }

    @Test("A web client keeps its secret and its method",
          arguments: ["client_secret_basic", "client_secret_post"])
    func webKeepsItsSecret(method: String) async throws {
        let (response, storage) = try await register(method, type: .web, redirect: "https://app.example.com/cb")

        #expect(response.tokenEndpointAuthMethod == method)
        let secret = try #require(response.clientSecret)
        #expect(try await storage.clientSecretMatches(clientId: response.clientId, presented: secret))
    }
}
