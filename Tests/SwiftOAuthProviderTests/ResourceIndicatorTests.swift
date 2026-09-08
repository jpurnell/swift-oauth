import Foundation
import Testing
@testable import SwiftOAuthCore
@testable import SwiftOAuthProvider

/// RFC 8707 resource indicators, on the half that decides what a token is *for*.
///
/// The client has sent `resource` since 0.7.0 and no server built on this package has ever
/// read it. That asymmetry is worse than the gap being open in both halves: a client and a
/// server from the same package could talk to each other, one of them naming an audience and
/// the other ignoring it, and nothing would say so — the token would simply be good everywhere.
///
/// The rule this enforces is RFC 8707 §2: a request naming a resource the server does not
/// serve is refused with `invalid_target`, and a token that is issued is bound to the audience
/// that was asked for.
@Suite("RFC 8707 — resource indicator policy")
struct ResourceIndicatorPolicyTests {

    /// Built rather than stored, so the fixtures need no force unwrap.
    private func url(_ string: String) throws -> URL {
        // SECURITY: parses a literal written in this test; no request is ever issued from it.
        try #require(URL(string: string), "not a URL: \(string)")
    }

    /// The ordinary case: a resource the server serves becomes the audience.
    @Test("A known resource is accepted and becomes the audience")
    func knownResourceBecomesAudience() throws {
        let api = try url("https://api.example.com"), reports = try url("https://reports.example.com")
        let policy = ResourceIndicatorPolicy(known: [api, reports])

        #expect(try policy.audience(for: [api]) == api)
    }

    /// The refusal RFC 8707 §2 names, and it must be *that* error rather than a generic one:
    /// `invalid_target` tells a client the resource was the problem, which is the only part it
    /// can do anything about.
    @Test("An unknown resource is refused with invalid_target")
    func unknownResourceIsRefused() throws {
        let api = try url("https://api.example.com")
        let policy = ResourceIndicatorPolicy(known: [api])
        let stranger = try url("https://elsewhere.example.com")

        let error = #expect(throws: OAuthError.self) {
            _ = try policy.audience(for: [stranger])
        }
        #expect(error?.code == "invalid_target")
        // The description is part of the contract, not decoration: `invalid_target` alone does
        // not tell an operator which resource was refused.
        #expect(error?.detail?.contains("elsewhere.example.com") == true)
    }

    /// Strict is the default, deliberately.
    ///
    /// A request naming no resource asks for a token good everywhere. Accepting it by default
    /// would make the safe configuration the one a consumer has to go and find, and the
    /// dangerous one what they get by not thinking about it.
    @Test("By default, naming no resource is refused")
    func unspecifiedRefusedByDefault() throws {
        let policy = ResourceIndicatorPolicy(known: [try url("https://api.example.com")])

        let error = #expect(throws: OAuthError.self) {
            _ = try policy.audience(for: [])
        }
        #expect(error?.code == "invalid_target")
        // Naming the rule is not enough. A refusal that says only "this server requires one"
        // reads as server policy, and the nearest apparent remedy is then to turn the check
        // off rather than to send the value — so the refusal names the value it wants.
        #expect(error?.detail?.contains("api.example.com") == true,
                "the refusal should name the resource this server accepts")
        #expect(error?.detail?.contains("resource") == true,
                "the refusal should name the parameter to set")
        // Found by a session with no exposure to this work, given only the error: it read the
        // refusal as coming from the token endpoint and could not tell whether the parameter
        // belonged there, on the authorization request, or both.
        #expect(error?.detail?.contains("authorization request") == true,
                "the refusal should say which request carries the parameter")
        #expect(error?.detail?.contains("RFC 8707") == true,
                "naming the RFC removes the guesswork about which `resource` this is")
    }

    /// The permissive setting still exists, because a server whose tokens are already
    /// single-audience has nothing to bind and no ambiguity to resolve.
    @Test("A permissive policy allows an unspecified resource")
    func unspecifiedAllowedWhenPermitted() throws {
        let policy = ResourceIndicatorPolicy(
            known: [try url("https://api.example.com")], allowsUnspecified: true)

        #expect(try policy.audience(for: []) == nil)
    }

    /// RFC 8707 §2.2: the parameter may repeat, and a server that cannot issue a single token
    /// covering all of them rejects with `invalid_target`. Silently picking the first would
    /// issue a token for an audience the client did not ask for on its own.
    @Test("Several distinct resources are refused rather than silently narrowed")
    func severalResourcesAreRefused() throws {
        let api = try url("https://api.example.com"), reports = try url("https://reports.example.com")
        let policy = ResourceIndicatorPolicy(known: [api, reports])

        let error = #expect(throws: OAuthError.self) {
            _ = try policy.audience(for: [api, reports])
        }
        #expect(error?.code == "invalid_target")
    }

    /// The same resource named twice is one audience, not an ambiguity — the repetition is a
    /// client quirk, not a second request.
    @Test("The same resource repeated is not an ambiguity")
    func repeatedResourceIsOneAudience() throws {
        let api = try url("https://api.example.com")
        let policy = ResourceIndicatorPolicy(known: [api])

        #expect(try policy.audience(for: [api, api]) == api)
    }
}

/// `invalid_target` on the wire.
///
/// RFC 8707 §2 defines the code, and it has to survive the round trip in both directions: a
/// provider emits it, and a client parses it back. A code that encodes but decodes as
/// `server_error` is one a client cannot branch on.
@Suite("RFC 8707 — invalid_target on the wire")
struct InvalidTargetWireTests {

    @Test("The code parses from the wire")
    func parsesFromWire() {
        #expect(OAuthError(code: "invalid_target") == .invalidTarget(nil))
    }

    @Test("The code round-trips, description included")
    func roundTrips() {
        let error = OAuthError(code: "invalid_target", description: "unknown resource")
        #expect(error == .invalidTarget("unknown resource"))
        #expect(error.code == "invalid_target")
    }
}

/// The policy against what the server actually advertises.
///
/// These are the tests that would catch the drift, and they are the reason the cross-half
/// check in the proposal's §11 exists. A provider publishes its canonical resource identifier
/// in RFC 9728 metadata, and that is what a conformant client reads to learn what to send. A
/// policy written by hand that disagrees with that metadata produces a server which advertises
/// a resource and then refuses it — and the client it breaks first is the one that did
/// everything right.
///
/// Neither half is wrong on its own, which is exactly why no single-half test finds it.
@Suite("RFC 8707 — policy agrees with published metadata")
struct ResourceIndicatorMetadataAgreementTests {

    private static func makeServer(issuer: String) async throws -> OAuthServer {
        let storage = try OAuthStorage(path: ":memory:")
        return await OAuthServer(storage: storage, issuer: issuer, scopesSupported: ["mcp:tools", "mcp:resources", "mcp:prompts"], served: .core, resourceIdentity: .colocated)
    }

    /// The advertised resource is accepted by a policy built from the same identifier.
    @Test("What the server advertises, a policy built from it accepts")
    func advertisedResourceIsAccepted() async throws {
        let server = try await Self.makeServer(issuer: "https://mcp.example.com")
        let metadata = await server.getProtectedResourceMetadata()

        // SECURITY: parses the identifier this server published about itself.
        let advertised = try #require(URL(string: metadata.resource))
        let policy = ResourceIndicatorPolicy.protecting(advertised)

        #expect(try policy.audience(for: [advertised]) == advertised)
    }

    /// A trailing slash on an empty path is the same resource, and must be accepted.
    ///
    /// This is the failure that reached production: a client read
    /// `"resource": "https://host.example.com:8081"` from the metadata, passed it through a URL
    /// parser on the way to building the request, and sent `https://host.example.com:8081/`.
    /// RFC 3986 §6.2.3 makes those the same URI. Refusing the second refused the client that
    /// had done everything right.
    @Test("A trailing slash on an empty path is the same resource")
    func trailingSlashOnEmptyPathIsEquivalent() async throws {
        let server = try await Self.makeServer(issuer: "https://mcp.example.com")
        let metadata = await server.getProtectedResourceMetadata()
        // SECURITY: parses literals written in this test; no request is issued from either.
        let advertised = try #require(URL(string: metadata.resource))
        let withSlash = try #require(URL(string: "https://mcp.example.com/"))

        // Either side may carry the slash; neither should matter.
        #expect(try ResourceIndicatorPolicy.protecting(withSlash).audience(for: [advertised])
                == advertised)
        #expect(try ResourceIndicatorPolicy.protecting(advertised).audience(for: [withSlash])
                == withSlash)
    }

    @Test("Case and default ports are insignificant")
    func caseAndDefaultPortAreNormalised() throws {
        // SECURITY: parses literals written in this test; no request is issued from any.
        let canonical = try #require(URL(string: "https://mcp.example.com"))
        let policy = ResourceIndicatorPolicy.protecting(canonical)

        for variant in ["https://MCP.Example.COM", "https://mcp.example.com:443", "HTTPS://mcp.example.com/"] {
            // SECURITY: parses a literal written in this test; no request is issued from it.
            let url = try #require(URL(string: variant))
            #expect(try policy.audience(for: [url]) == url, "\(variant) should be the same resource")
        }
    }

    /// The normalisation must not widen the audience. A slash after a *non-empty* path can
    /// select a different resource, so it stays significant.
    @Test("A trailing slash on a non-empty path remains a different resource")
    func trailingSlashOnNonEmptyPathIsSignificant() throws {
        // SECURITY: parses literals written in this test; no request is issued from either.
        let policy = ResourceIndicatorPolicy.protecting(try #require(URL(string: "https://mcp.example.com/mcp")))
        let other = try #require(URL(string: "https://mcp.example.com/mcp/"))

        let error = #expect(throws: OAuthError.self) {
            _ = try policy.audience(for: [other])
        }
        #expect(error?.code == "invalid_target")
    }

    /// The exact refusal reported from a deployment, as a regression test.
    ///
    /// > invalid_target: This server does not issue tokens for https://host.example.com:8081/.
    /// > This server issues tokens for exactly "https://host.example.com:8081".
    ///
    /// The server was right that the two strings differed and wrong that it mattered.
    @Test("The reported example refusal no longer occurs")
    func reportedTrailingSlashRefusalIsFixed() throws {
        // SECURITY: parses literals written in this test; no request is issued from either.
        let configured = try #require(URL(string: "https://host.example.com:8081"))
        let sentByClient = try #require(URL(string: "https://host.example.com:8081/"))

        let policy = ResourceIndicatorPolicy.protecting(configured)
        #expect(try policy.audience(for: [sentByClient]) == sentByClient)
    }

    @Test("A genuinely different resource is still refused")
    func differentResourceIsRefused() throws {
        // SECURITY: parses literals written in this test; no request is issued from any.
        let policy = ResourceIndicatorPolicy.protecting(try #require(URL(string: "https://mcp.example.com")))

        // SECURITY: the insecure scheme under test — rewriting it to https would assert that a different resource is refused for the wrong reason.
        let variants = ["https://mcp.example.com:8081", "https://other.example.com", "http://mcp.example.com"]
        for variant in variants {
            // SECURITY: parses a literal written in this test; no request is issued from it.
            let url = try #require(URL(string: variant))
            let error = #expect(throws: OAuthError.self) {
                _ = try policy.audience(for: [url])
            }
            #expect(error?.code == "invalid_target", "\(variant) should not be accepted")
        }
    }
}
