import Testing
import Foundation
@testable import SwiftOAuthProvider
import SwiftOAuthCore

/// RFC 9207: the authorization server names itself in every authorization response.
///
/// A client that talks to more than one authorization server can be handed a code by the wrong
/// one. The attack needs nothing but a redirect that carries a code the client then redeems
/// against the server it thinks it asked. With `iss` in the response the client has something to
/// compare, and the metadata says that it will be there, so a client may refuse a response
/// without it (RFC 9207 §2.4).
///
/// The provider writes the parameter on every redirect it builds: success, the user's denial, and
/// an error after approval. A redirect that omitted it on the error path would let an attacker
/// steer a client by the one response the client was least likely to scrutinise.
@Suite("RFC 9207 — the issuer on every authorization response")
struct IssuerIdentificationTests {

    private static let issuer = "https://example.com"
    private static let callback = "http://localhost/callback"

    /// What a consent submission needs: a registered client, a CSRF token, a challenge.
    private struct Started {
        let handler: OAuthHTTPHandler
        let clientId: String
        let csrf: String
        let challenge: String
    }

    private static func start(scope: String? = "mcp:tools") async throws -> Started {
        let handler = try await OAuthHTTPHandlerTests.makeTestHandler()
        let registration = await handler.handleRegistrationRequest(body: """
            {"client_name": "Issuer Test", "redirect_uris": ["\(callback)"],
             "grant_types": ["authorization_code"], "token_endpoint_auth_method": "none"}
            """)
        let client = try JSONDecoder().decode(
            ClientRegistrationResponse.self, from: Data(registration.body.utf8))
        let challenge = try PKCE.generateCodeChallenge(
            verifier: PKCE.generateCodeVerifier(), method: .s256)
        var query: [String: String] = [
            "response_type": "code", "client_id": client.clientId, "redirect_uri": callback,
            "code_challenge": challenge, "code_challenge_method": "S256", "state": "xyz"
        ]
        if let scope { query["scope"] = scope }
        let page = await handler.handleAuthorizationRequest(queryParams: query)
        let csrf = try #require(OAuthHTTPHandlerTests.extractCSRFToken(from: page.body))
        return Started(handler: handler, clientId: client.clientId, csrf: csrf, challenge: challenge)
    }

    private static func submit(
        _ started: Started, action: String, scope: String? = "mcp:tools"
    ) async -> OAuthHTTPResponse {
        var form: [String: String] = [
            "action": action, "client_id": started.clientId, "redirect_uri": callback,
            "csrf_token": started.csrf, "code_challenge": started.challenge,
            "code_challenge_method": "S256", "state": "xyz"
        ]
        if let scope { form["scope"] = scope }
        return await started.handler.handleConsentSubmission(formParams: form)
    }

    /// The redirect's query as the client reads it: parsed and percent-decoded.
    private static func query(of response: OAuthHTTPResponse) throws -> [String: String] {
        let location = try #require(response.headers["Location"], "not a redirect: \(response.statusCode)")
        let components = try #require(URLComponents(string: location))
        var items: [String: String] = [:]
        for item in components.queryItems ?? [] { items[item.name] = item.value }
        return items
    }

    @Test("A successful authorization redirect carries iss, beside the code and the state")
    func successCarriesIssuer() async throws {
        let started = try await Self.start()
        let items = try Self.query(of: await Self.submit(started, action: "approve"))

        #expect(items["iss"] == Self.issuer)
        #expect(items["code"]?.isEmpty == false)
        #expect(items["state"] == "xyz")
    }

    @Test("The user's denial carries iss: an error response is the one a client checks least")
    func denialCarriesIssuer() async throws {
        let started = try await Self.start()
        let items = try Self.query(of: await Self.submit(started, action: "deny"))

        #expect(items["error"] == "access_denied")
        #expect(items["iss"] == Self.issuer)
        #expect(items["state"] == "xyz")
        #expect(items["code"] == nil)
    }

    @Test("An error after approval carries iss as well")
    func errorAfterApprovalCarriesIssuer() async throws {
        let started = try await Self.start()
        // Approved with no code challenge: PKCE is required, so issuance is refused, and the
        // refusal is answered by redirect.
        let response = await started.handler.handleConsentSubmission(formParams: [
            "action": "approve", "client_id": started.clientId, "redirect_uri": Self.callback,
            "csrf_token": started.csrf, "state": "xyz"
        ])
        let items = try Self.query(of: response)

        #expect(items["error"] == "invalid_request")
        #expect(items["iss"] == Self.issuer)
        #expect(items["state"] == "xyz")
        #expect(items["code"] == nil)
    }

    @Test("iss appears exactly once, and a redirect URI's own query is kept")
    func issuerAppearsOnceBesideTheRedirectsOwnQuery() async throws {
        let handler = try await OAuthHTTPHandlerTests.makeTestHandler()
        let registration = await handler.handleRegistrationRequest(body: """
            {"client_name": "Query Test", "redirect_uris": ["\(Self.callback)?tenant=7"],
             "grant_types": ["authorization_code"], "token_endpoint_auth_method": "none"}
            """)
        let client = try JSONDecoder().decode(
            ClientRegistrationResponse.self, from: Data(registration.body.utf8))
        let challenge = try PKCE.generateCodeChallenge(
            verifier: PKCE.generateCodeVerifier(), method: .s256)
        let page = await handler.handleAuthorizationRequest(queryParams: [
            "response_type": "code", "client_id": client.clientId,
            "redirect_uri": "\(Self.callback)?tenant=7",
            "code_challenge": challenge, "code_challenge_method": "S256"
        ])
        let csrf = try #require(OAuthHTTPHandlerTests.extractCSRFToken(from: page.body))

        let response = await handler.handleConsentSubmission(formParams: [
            "action": "deny", "client_id": client.clientId,
            "redirect_uri": "\(Self.callback)?tenant=7", "csrf_token": csrf
        ])

        let location = try #require(response.headers["Location"])
        let components = try #require(URLComponents(string: location))
        let names = (components.queryItems ?? []).map(\.name)
        #expect(names.filter { $0 == "iss" }.count == 1)
        #expect(names.contains("tenant"), "the redirect URI's own query was lost")
    }

    @Test("The metadata promises it: authorization_response_iss_parameter_supported is true")
    func metadataAdvertisesIt() async throws {
        let handler = try await OAuthHTTPHandlerTests.makeTestHandler()
        let response = await handler.handleMetadataRequest()

        let object = try #require(
            try JSONSerialization.jsonObject(with: Data(response.body.utf8)) as? [String: Any])
        #expect(object["authorization_response_iss_parameter_supported"] as? Bool == true)

        let decoded = try JSONDecoder().decode(ServerMetadata.self, from: Data(response.body.utf8))
        #expect(decoded.authorizationResponseIssParameterSupported == true)
        // The value on the redirect is the value in the document.
        let started = try await Self.start()
        let items = try Self.query(of: await Self.submit(started, action: "approve"))
        #expect(items["iss"] == decoded.issuer)
    }
}
