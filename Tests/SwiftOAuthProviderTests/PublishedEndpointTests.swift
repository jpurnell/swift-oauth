import Foundation
import Testing
@testable import SwiftOAuthProvider

/// Metadata names endpoints by URL (RFC 8414 §2), however the deployment wrote them.
@Suite("Published endpoint URLs")
struct PublishedEndpointTests {

    private static func metadata(issuer: String, prefix: String) async throws -> ServerMetadata {
        let server = OAuthServer(
            storage: InMemoryOAuthStorage(), issuer: issuer, scopesSupported: nil,
            served: try ServedCapabilities(
                grantTypes: [.authorizationCode, .deviceCode],
                clientAuthenticationMethods: [.none],
                introspection: "\(prefix)introspect", pushedAuthorizationRequest: "\(prefix)par",
                deviceAuthorization: "\(prefix)device_authorization", revocation: "\(prefix)revoke"),
            resourceIdentity: .colocated)
        return await server.getMetadata()
    }

    private static func endpoints(_ metadata: ServerMetadata) -> [String?] {
        [metadata.introspectionEndpoint, metadata.pushedAuthorizationRequestEndpoint,
         metadata.deviceAuthorizationEndpoint, metadata.revocationEndpoint]
    }

    private static func expected(under base: String) -> [String?] {
        ["\(base)/introspect", "\(base)/par", "\(base)/device_authorization", "\(base)/revoke"]
    }

    @Test("A relative declaration is completed from the issuer",
          arguments: ["https://auth.example.com", "https://auth.example.com/",
                      "https://host.example/auth", "https://host.example/auth/"],
          ["/", ""])
    func relative(issuer: String, prefix: String) async throws {
        let base = issuer.hasSuffix("/") ? String(issuer.dropLast()) : issuer
        let metadata = try await Self.metadata(issuer: issuer, prefix: prefix)
        #expect(Self.endpoints(metadata) == Self.expected(under: base))
    }

    @Test("A URL is published as written, the issuer's or not")
    func absolute() async throws {
        let metadata = try await Self.metadata(issuer: "https://auth.example.com", prefix: "https://other.example/x/")
        #expect(Self.endpoints(metadata) == Self.expected(under: "https://other.example/x"))
    }
}
