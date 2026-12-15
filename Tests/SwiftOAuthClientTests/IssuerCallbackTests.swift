import Foundation
import Testing
import SwiftOAuthCore
@testable import SwiftOAuthClient

/// RFC 9207 §2.4, the client's half: a response that names another issuer is refused.
///
/// The check exists for a client that talks to more than one authorization server. Whichever
/// server answered, the callback arrives at the same redirect URI, and a code from the wrong one
/// would be redeemed at the right one's token endpoint, or, worse, the other way round. Comparing
/// `iss` to the issuer recorded when the flow began is what tells them apart.
@Suite("RFC 9207 — the client refuses a response from another issuer")
struct IssuerCallbackTests {

    private static let issuer = "https://auth.example.com"

    private func pending(
        issuer: String? = IssuerCallbackTests.issuer, required: Bool = false
    ) -> PendingAuthorization {
        PendingAuthorization(
            state: "the-state", verifier: PKCE.generateCodeVerifier(),
            redirectURI: "https://app.example/cb", issuer: issuer, issuerRequired: required)
    }

    private func callback(_ query: String) throws -> URL {
        try #require(URL(string: "https://app.example/cb?\(query)"))
    }

    @Test("A response naming the recorded issuer yields its code")
    func matchingIssuerIsAccepted() throws {
        let code = try AuthorizationCallback.code(
            from: try callback("code=c&state=the-state&iss=https%3A%2F%2Fauth.example.com"),
            matching: pending())
        #expect(code == "c")
    }

    @Test("A response naming another issuer is refused, and its code is not read")
    func otherIssuerIsRefused() throws {
        #expect(throws: CallbackError.issuerMismatch) {
            _ = try AuthorizationCallback.code(
                from: try callback("code=c&state=the-state&iss=https%3A%2F%2Fevil.example.com"),
                matching: pending())
        }
    }

    @Test("The comparison is exact: a trailing slash, another case or another scheme is another issuer")
    func comparisonIsExact() throws {
        for other in [
            "https://auth.example.com/", "https://AUTH.example.com", "HTTPS://auth.example.com",
            "https://auth.example.com:443", "https://auth.example.com%20"
        ] {
            let encoded = other.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? other
            #expect(throws: CallbackError.issuerMismatch, "\(other)") {
                _ = try AuthorizationCallback.code(
                    from: try callback("code=c&state=the-state&iss=\(encoded)"), matching: pending())
            }
        }
    }

    @Test("An error response is checked too: a forged error from another issuer is still forged")
    func errorResponseIsCheckedForIssuer() throws {
        #expect(throws: CallbackError.issuerMismatch) {
            _ = try AuthorizationCallback.code(
                from: try callback("error=access_denied&state=the-state&iss=https%3A%2F%2Fevil.example.com"),
                matching: pending())
        }
        // Control: the same error from the right issuer is the provider's error.
        #expect(throws: CallbackError.provider(OAuthError(code: "access_denied", description: nil))) {
            _ = try AuthorizationCallback.code(
                from: try callback("error=access_denied&state=the-state&iss=https%3A%2F%2Fauth.example.com"),
                matching: pending())
        }
    }

    @Test("When the server said it sends iss, a response without it is refused")
    func missingIssuerIsRefusedWhenRequired() throws {
        #expect(throws: CallbackError.issuerMismatch) {
            _ = try AuthorizationCallback.code(
                from: try callback("code=c&state=the-state"), matching: pending(required: true))
        }
        // Control: with it, the same response is accepted.
        #expect(throws: Never.self) {
            _ = try AuthorizationCallback.code(
                from: try callback("code=c&state=the-state&iss=https%3A%2F%2Fauth.example.com"),
                matching: pending(required: true))
        }
    }

    @Test("When the server never said it sends iss, a response without it is accepted")
    func missingIssuerIsAcceptedWhenNotRequired() throws {
        let code = try AuthorizationCallback.code(
            from: try callback("code=c&state=the-state"), matching: pending(required: false))
        #expect(code == "c")
    }

    @Test("iss twice is refused: a second value is how one gets past a first-wins reader")
    func repeatedIssuerIsRefused() throws {
        #expect(throws: CallbackError.issuerMismatch) {
            _ = try AuthorizationCallback.code(
                from: try callback(
                    "code=c&state=the-state&iss=https%3A%2F%2Fauth.example.com&iss=https%3A%2F%2Fevil.example.com"),
                matching: pending())
        }
    }

    @Test("A flow that recorded no issuer has nothing to compare, and is as it was")
    func noRecordedIssuerChecksNothing() throws {
        let code = try AuthorizationCallback.code(
            from: try callback("code=c&state=the-state&iss=https%3A%2F%2Fanything.example.com"),
            matching: pending(issuer: nil))
        #expect(code == "c")
    }

    @Test("The state is still checked first: a forged callback learns nothing from the issuer check")
    func stateIsStillFirst() throws {
        #expect(throws: CallbackError.stateMismatch) {
            _ = try AuthorizationCallback.code(
                from: try callback("code=c&state=other&iss=https%3A%2F%2Fevil.example.com"),
                matching: pending())
        }
    }

    // MARK: - Where the recorded issuer comes from

    @Test("Discovery records the issuer and whether the server promised iss")
    func discoveryCarriesBoth() throws {
        let advertised = AuthorizationServerMetadata(
            issuer: Self.issuer, authorizationEndpoint: "\(Self.issuer)/authorize",
            tokenEndpoint: "\(Self.issuer)/token", codeChallengeMethodsSupported: ["S256"],
            authorizationResponseIssParameterSupported: true)
        let configuration = try advertised.configuration(identifier: "mcp")
        #expect(configuration.issuer == Self.issuer)
        #expect(configuration.requiresIssuerInResponse)

        let silent = AuthorizationServerMetadata(
            issuer: Self.issuer, authorizationEndpoint: "\(Self.issuer)/authorize",
            tokenEndpoint: "\(Self.issuer)/token", codeChallengeMethodsSupported: ["S256"])
        #expect(try silent.configuration(identifier: "mcp").requiresIssuerInResponse == false)
        #expect(try silent.configuration(identifier: "mcp").issuer == Self.issuer)
    }

    @Test("The flag is read off the wire under its RFC 9207 name")
    func flagIsDecoded() throws {
        let document = """
            {"issuer": "\(Self.issuer)", "authorization_endpoint": "\(Self.issuer)/authorize",
             "token_endpoint": "\(Self.issuer)/token", "code_challenge_methods_supported": ["S256"],
             "authorization_response_iss_parameter_supported": true}
            """
        let decoded = try JSONDecoder().decode(AuthorizationServerMetadata.self, from: Data(document.utf8))
        #expect(decoded.authorizationResponseIssParameterSupported == true)
    }

    @Test("A flow begun from a discovered configuration remembers both")
    func beginningRecordsTheIssuer() async throws {
        let configuration = try AuthorizationServerMetadata(
            issuer: Self.issuer, authorizationEndpoint: "\(Self.issuer)/authorize",
            tokenEndpoint: "\(Self.issuer)/token", codeChallengeMethodsSupported: ["S256"],
            authorizationResponseIssParameterSupported: true)
            .configuration(identifier: "mcp", scope: "read")
        let connection = OAuthConnection(
            configuration: configuration, credentials: .testCredentials,
            storage: InMemoryClientStorage(), connection: .testConnection,
            transport: StubTransport([]), now: { Date(timeIntervalSince1970: 1_760_000_000) })

        let begun = await connection.beginAuthorization(redirectURI: "https://app.example/cb")

        #expect(begun.pending.issuer == Self.issuer)
        #expect(begun.pending.issuerRequired)
    }
}
