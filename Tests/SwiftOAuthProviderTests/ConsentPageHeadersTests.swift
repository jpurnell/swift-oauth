import Foundation
import Testing
@testable import SwiftOAuthCore
@testable import SwiftOAuthProvider

/// Every HTML page this handler serves carries a single-use CSRF token and a button that grants
/// access. Each is therefore uncached and refuses to be framed, from one shared definition.
@Suite("HTML pages are uncached and not framed")
struct ConsentPageHeadersTests {

    private static let required: [String: String] = [
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "frame-ancestors 'none'"
    ]

    private static func expectProtected(_ response: OAuthHTTPResponse, _ what: String) {
        for (name, value) in required {
            #expect(response.headers[name] == value, "\(what): \(name) is \(response.headers[name] ?? "missing")")
        }
    }

    @Test("The consent page is uncached and not framed")
    func consentPage() async throws {
        let handler = try await OAuthHTTPHandlerTests.makeTestHandler()
        let registration = await handler.handleRegistrationRequest(body: """
            {"client_name": "Header Test", "redirect_uris": ["http://localhost/callback"]}
            """)
        let client = try JSONDecoder().decode(
            ClientRegistrationResponse.self, from: Data(registration.body.utf8))

        let page = await handler.handleAuthorizationRequest(queryParams: [
            "response_type": "code", "client_id": client.clientId,
            "redirect_uri": "http://localhost/callback"])

        #expect(page.statusCode == 200)
        #expect(page.contentType.hasPrefix("text/html"))
        #expect(page.body.contains("csrf_token"))
        Self.expectProtected(page, "consent page")
    }

    @Test("The device pages, entry, confirmation and a refused re-render, carry the same headers")
    func devicePages() async throws {
        let fixture = try await DeviceGrantHTTPTests.fixture()
        let entry = await fixture.handler.handleDeviceVerificationPage(queryParams: [:], subject: "ada")
        Self.expectProtected(entry, "device entry page")

        let refused = await fixture.handler.handleDeviceVerificationSubmission(
            formParams: ["action": "confirm", "user_code": "AAAA-AAAA", "csrf_token": "stale"],
            subject: "ada")
        #expect(refused.statusCode == 400)
        #expect(refused.contentType.hasPrefix("text/html"))
        Self.expectProtected(refused, "device error re-render")
    }

    @Test("The consent page and the device page use one definition")
    func oneDefinition() async throws {
        let handler = try await OAuthHTTPHandlerTests.makeTestHandler()
        _ = handler
        #expect(OAuthHTTPHandler.documentHeaders == Self.required)
    }
}
