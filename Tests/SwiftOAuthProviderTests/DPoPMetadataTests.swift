import Foundation
import Testing
@testable import SwiftOAuthCore
@testable import SwiftOAuthProvider

/// What the metadata says about DPoP — RFC 9449 section 5.1, RFC 9728 section 2 — and the client
/// flag of RFC 9449 section 5.2. A document that advertises what the endpoint ignores, or hides
/// what it does, misleads the clients that obey it.
@Suite("DPoP metadata and registration")
struct DPoPMetadataTests {

    private func server(_ mode: DPoPPolicy.Mode, honours: Bool = false) throws -> OAuthServer {
        let served = try ServedCapabilities(
            grantTypes: [.authorizationCode, .refreshToken],
            clientAuthenticationMethods: [.none], honoursDPoPProofs: honours)
        return OAuthServer(
            storage: InMemoryOAuthStorage(), issuer: "https://auth.example.com", scopesSupported: ["read"],
            served: served, resourceIdentity: .colocated, dpop: DPoPPolicy(mode: mode))
    }

    private func json(_ value: some Encodable) throws -> [String: Any] {
        let data = try JSONEncoder().encode(value)
        return try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    @Test("Off advertises nothing about DPoP, unless the deployment says it handles proofs itself")
    func offAdvertisesNothing() async throws {
        let off = try await json(try server(.off).getMetadata())
        #expect(off["dpop_signing_alg_values_supported"] == nil)
        let resource = try await json(try server(.off).getProtectedResourceMetadata())
        #expect(resource["dpop_signing_alg_values_supported"] == nil)
        #expect(resource["dpop_bound_access_tokens_required"] == nil)
        let served = try await json(try server(.off, honours: true).getMetadata())
        #expect((served["dpop_signing_alg_values_supported"] as? [String])?.contains("ES384") == true)
    }

    @Test("Optional and required advertise the algorithms this build verifies",
          arguments: [DPoPPolicy.Mode.optional, .required])
    func onAdvertisesAlgorithms(mode: DPoPPolicy.Mode) async throws {
        let metadata = try await json(try server(mode).getMetadata())
        let algs = try #require(metadata["dpop_signing_alg_values_supported"] as? [String])
        #expect(algs.contains("ES384"))
        #expect(!algs.contains("ES256"))
        let resource = try await json(try server(mode).getProtectedResourceMetadata())
        #expect(resource["dpop_signing_alg_values_supported"] as? [String] == algs)
    }

    @Test("dpop_bound_access_tokens_required is true only when the mode is required")
    func requiredFlag() async throws {
        let optional = try await json(try server(.optional).getProtectedResourceMetadata())
        #expect(optional["dpop_bound_access_tokens_required"] == nil)
        let required = try await json(try server(.required).getProtectedResourceMetadata())
        #expect(required["dpop_bound_access_tokens_required"] as? Bool == true)
    }

    @Test("A client's dpop_bound_access_tokens is stored, echoed, and omitted when false")
    func registrationFlag() async throws {
        let server = try server(.optional)
        let asked = try await server.registerClient(ClientRegistrationRequest(
            clientName: "App", redirectUris: ["https://app.example.com/cb"],
            tokenEndpointAuthMethod: "none", dpopBoundAccessTokens: true))
        #expect(asked.dpopBoundAccessTokens)
        #expect(try await server.getClient(clientId: asked.clientId)?.dpopBoundAccessTokens == true)
        #expect(try json(asked)["dpop_bound_access_tokens"] as? Bool == true)

        let plain = try await server.registerClient(ClientRegistrationRequest(
            clientName: "App", redirectUris: ["https://app.example.com/cb"], tokenEndpointAuthMethod: "none"))
        #expect(!plain.dpopBoundAccessTokens)
        #expect(try json(plain)["dpop_bound_access_tokens"] == nil)
    }

    @Test("The registration endpoint reads dpop_bound_access_tokens from the request body")
    func registrationOverHTTP() async throws {
        let server = try server(.optional)
        let handler = OAuthHTTPHandler(server: server)
        let body = #"{"client_name":"App","redirect_uris":["https://app.example.com/cb"],"token_endpoint_auth_method":"none","dpop_bound_access_tokens":true}"#
        let response = await handler.handleRegistrationRequest(body: body)
        #expect(response.statusCode == 201, "\(response.body)")
        let parsed = try #require(try JSONSerialization.jsonObject(with: Data(response.body.utf8)) as? [String: Any])
        #expect(parsed["dpop_bound_access_tokens"] as? Bool == true)
    }
}
