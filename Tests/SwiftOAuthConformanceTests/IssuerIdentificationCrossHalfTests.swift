import Foundation
import Testing
import SwiftOAuthCore
import SwiftOAuthClient
import SwiftOAuthProvider

/// RFC 9207 across the halves: the provider's redirect, read by the client's callback check.
///
/// Each half has its own tests. This is the one that fails if they disagree about what `iss` is:
/// the provider writes it from `issuer`, the client records it from discovery's `issuer`, and
/// the two must be the same string.
@Suite("Conformance — RFC 9207, the provider's redirect through the client's check")
struct IssuerIdentificationCrossHalfTests {

    private static let issuer = "https://mcp.example.com"
    private static let callback = "https://app.example/cb"

    private struct Flow {
        let location: URL
        let pending: PendingAuthorization
    }

    /// Discovery, authorization and consent against the real provider; returns the redirect.
    private static func run(action: String) async throws -> Flow {
        let server = OAuthServer(
            storage: try OAuthStorage(path: ":memory:"), issuer: issuer, scopesSupported: ["mcp:tools"],
            served: .core, resourceIdentity: .colocated,
            resourcePolicy: ResourceIndicatorPolicy(known: [], allowsUnspecified: true))
        let handler = OAuthHTTPHandler(server: server)

        // What the client learns by discovery, off the provider's own document.
        let document = await handler.handleMetadataRequest()
        let metadata = try JSONDecoder().decode(
            AuthorizationServerMetadata.self, from: Data(document.body.utf8))
        let configuration = try metadata.configuration(identifier: "mcp", scope: "mcp:tools")

        let registration = await handler.handleRegistrationRequest(body: """
            {"client_name":"App","redirect_uris":["\(callback)"],"grant_types":["authorization_code"],
             "token_endpoint_auth_method":"none"}
            """)
        let registered: SwiftOAuthProvider.ClientRegistrationResponse =
            try ProviderOverHTTP.read(registration)
        let connection = OAuthConnection(
            configuration: configuration,
            credentials: ClientCredentials(environment: "test", clientID: registered.clientId, clientSecret: ""),
            storage: InMemoryClientStorage(),
            connection: ConnectionID(tenant: "t", provider: "mcp", account: "ada"),
            transport: ProviderOverHTTP(handler: handler))
        let begun = await connection.beginAuthorization(redirectURI: callback)

        // The user's browser follows the client's URL to the provider.
        let components = try #require(URLComponents(url: begun.url, resolvingAgainstBaseURL: false))
        var query: [String: String] = [:]
        for item in components.queryItems ?? [] { query[item.name] = item.value }
        let page = await handler.handleAuthorizationRequest(queryParams: query)
        let csrf = try #require(extractCSRF(page.body))
        var form = query
        form["action"] = action
        form["csrf_token"] = csrf
        let response = await handler.handleConsentSubmission(formParams: form, subject: "ada")
        let location = try #require(response.headers["Location"].flatMap(URL.init(string:)))
        return Flow(location: location, pending: begun.pending)
    }

    private static func extractCSRF(_ html: String) -> String? {
        guard let start = html.range(of: "name=\"csrf_token\" value=\""),
              let end = html[start.upperBound...].range(of: "\"") else { return nil }
        return String(html[start.upperBound..<end.lowerBound])
    }

    @Test("The client begins knowing the issuer and that this server promises iss")
    func discoveryPromisesIt() async throws {
        let flow = try await Self.run(action: "approve")
        #expect(flow.pending.issuer == Self.issuer)
        #expect(flow.pending.issuerRequired, "the provider's metadata should have said it sends iss")
    }

    @Test("The provider's approval redirect passes the client's check and yields the code")
    func approvalPassesTheCheck() async throws {
        let flow = try await Self.run(action: "approve")
        let code = try AuthorizationCallback.code(from: flow.location, matching: flow.pending)
        #expect(!code.isEmpty)
    }

    @Test("The provider's denial passes the check and reaches the client as the provider's error")
    func denialPassesTheCheck() async throws {
        let flow = try await Self.run(action: "deny")
        do {
            _ = try AuthorizationCallback.code(from: flow.location, matching: flow.pending)
            Issue.record("a denial was read as a code")
        } catch CallbackError.provider(let error) {
            #expect(error.code == "access_denied")
        }
    }

    @Test("The same redirect read by a client that recorded another issuer is refused")
    func anotherIssuerIsRefused() async throws {
        let flow = try await Self.run(action: "approve")
        let other = PendingAuthorization(
            state: flow.pending.state, verifier: flow.pending.verifier,
            redirectURI: flow.pending.redirectURI, issuer: "https://other.example.com",
            issuerRequired: true)
        #expect(throws: CallbackError.issuerMismatch) {
            _ = try AuthorizationCallback.code(from: flow.location, matching: other)
        }
    }
}
