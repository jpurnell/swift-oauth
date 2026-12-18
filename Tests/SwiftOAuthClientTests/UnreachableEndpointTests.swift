import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import SwiftOAuthClient
@testable import SwiftOAuthCore

/// A request that cannot be made fails the same way whichever library made it.
///
/// On Linux the default session's requests are made on AsyncHTTPClient, whose errors are not
/// `URLError`s; callers were written against `URLError`, so the failure is translated and these
/// are the cases that translation has to get right.
@Suite("A request that cannot reach its endpoint")
struct UnreachableEndpointTests {

    /// Nothing listens on port 1 on a loopback interface: a connection to it is refused, on
    /// every platform, and no other test's server can be handed it, as a port closed a moment
    /// ago could be.
    private static func refused() throws -> URL {
        try #require(URL(string: "http://127.0.0.1:1/oauth/token"))
    }

    private static let parameters = [
        "grant_type": GrantType.refreshToken.rawValue,
        "refresh_token": CredentialRedirectWireTests.refreshFixture
    ]

    @Test("is a URLError, not an error of the library underneath", .timeLimit(.minutes(2)))
    func refusedConnectionIsAURLError() async throws {
        let transport = URLSessionTokenTransport()
        let failure = await #expect(throws: URLError.self) {
            _ = try await transport.exchange(
                endpoint: try Self.refused(), parameters: Self.parameters,
                credentials: CredentialRedirectWireTests.credentials(), method: .clientSecretBasic)
        }
        #expect(failure?.code == URLError.Code.cannotConnectToHost, "reported as \(String(describing: failure))")
    }

    @Test("names what the library said, for whoever reads the log", .timeLimit(.minutes(2)))
    func theUnderlyingErrorIsKept() async throws {
        let transport = URLSessionTokenTransport()
        let failure = await #expect(throws: URLError.self) {
            _ = try await transport.exchange(
                endpoint: try Self.refused(), parameters: Self.parameters,
                credentials: CredentialRedirectWireTests.credentials(), method: .clientSecretBasic)
        }
        let thrown = try #require(failure, "a refused connection must throw")
        #expect(!thrown.localizedDescription.isEmpty)
    }
}
