import Foundation
import Testing
import SwiftOAuthProvider

/// A router built around a server needs what the server was built with, so the server says.
@Suite("A server reports its issuer and what it serves")
struct ServerSettingsTests {

    @Test("Both are readable without awaiting, as given")
    func readable() throws {
        let served = try ServedCapabilities(
            grantTypes: [.authorizationCode], clientAuthenticationMethods: [.none],
            revocation: "/revoke")
        let server = OAuthServer(
            storage: InMemoryOAuthStorage(), issuer: "https://host.example/auth", scopesSupported: nil,
            served: served, resourceIdentity: .colocated)
        // A synchronous function: a router is built in an initializer, which cannot await.
        #expect(server.issuer == "https://host.example/auth")
        #expect(server.served == served)
    }
}
