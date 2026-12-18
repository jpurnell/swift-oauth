#if canImport(FoundationNetworking)
import Foundation
import FoundationNetworking
import RedirectWireStub
import Testing
@testable import SwiftOAuthClient

/// Which supplied sessions are read on `AsyncHTTPClient` on Linux, and what that keeps of them.
///
/// A response read on `URLSession` there is read on while its delegate catches up, so the size
/// limit holds in time and not in bytes. A supplied session is therefore read on
/// `AsyncHTTPClient` too, unless its configuration carries something that path cannot honour.
@Suite("A supplied session on Linux")
struct SuppliedSessionRoutingTests {

    /// Not `URLSession.shared`: its credential storage is the process's, and another test plants
    /// a credential in it, which rightly sends a request on it back to `URLSession`.
    @Test("An ephemeral session and a default one are read on AsyncHTTPClient")
    func plainSessionsAreHonoured() {
        #expect(CredentialRequest.readsOnAsyncHTTPClient(URLSession(configuration: .ephemeral)))
        #expect(CredentialRequest.readsOnAsyncHTTPClient(URLSession(configuration: .default)))
    }

    @Test("A session with a proxy of its own keeps URLSession, which can honour it")
    func proxyKeepsURLSession() {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.connectionProxyDictionary = ["HTTPSProxy": "proxy.invalid", "HTTPSPort": 3128]
        #expect(!CredentialRequest.readsOnAsyncHTTPClient(URLSession(configuration: configuration)))
    }

    @Test("A session with a stored credential keeps URLSession, which answers a challenge from it")
    func storedCredentialKeepsURLSession() {
        let storage = URLCredentialStorage()
        let space = URLProtectionSpace(
            host: "127.0.0.1", port: 1, protocol: "http", realm: "fixture-realm",
            authenticationMethod: NSURLAuthenticationMethodHTTPBasic)
        storage.set(
            URLCredential(user: "fixture-user", password: "fixture-passphrase", persistence: .forSession),
            for: space)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCredentialStorage = storage
        #expect(!CredentialRequest.readsOnAsyncHTTPClient(URLSession(configuration: configuration)))
    }

    @Test("A header the session adds to every request is sent", .timeLimit(.minutes(1)))
    func additionalHeadersAreSent() async throws {
        let server = try await RedirectWireServer.start { .answer }
        let endpoint = try #require(server.url(path: "/oauth/endpoint"))
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpAdditionalHeaders = ["X-Fixture-Header": "fixture-value"]
        let session = URLSession(configuration: configuration)
        defer { session.finishTasksAndInvalidate() }

        try await CredentialRedirectWireTests.perform(.refresh, endpoint: endpoint, session: session)

        #expect(server.requests.first?.header("x-fixture-header") == "fixture-value")
        try await server.stop()
    }

    @Test("A request's own header wins over the session's", .timeLimit(.minutes(1)))
    func requestHeaderWins() async throws {
        let server = try await RedirectWireServer.start { .answer }
        let endpoint = try #require(server.url(path: "/oauth/endpoint"))
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpAdditionalHeaders = ["Accept": "text/plain"]
        let session = URLSession(configuration: configuration)
        defer { session.finishTasksAndInvalidate() }

        try await CredentialRedirectWireTests.perform(.refresh, endpoint: endpoint, session: session)

        #expect(server.requests.first?.header("accept") == "application/json")
        try await server.stop()
    }
}
#endif
