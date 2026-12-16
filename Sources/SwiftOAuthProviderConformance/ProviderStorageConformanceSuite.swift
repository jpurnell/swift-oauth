import Foundation
import SwiftOAuthCore
import SwiftOAuthProvider

/// The bar every ``OAuthProviderStorage`` must clear, shipped as a library rather than as tests.
///
/// A store written elsewhere runs *this* suite rather than its own, which is what makes the
/// protocol a substitution guarantee instead of a hope: if a store cannot pass it unchanged,
/// either the store or the protocol is wrong, and that is found here rather than on the
/// afternoon a deployment swaps SQLite for something else.
///
/// Every expected value comes from a specification (RFC 6749, 7009, 7662, 7591, 8628, 9126) or
/// from a contract the protocol's documentation states. None was copied from what a store
/// returned.
///
/// A negative requirement ("an expired token does not validate") is satisfied by a store that
/// refuses everything, so each one is preceded by a positive control: the same store is first
/// shown to accept the thing it is about to be shown to refuse. A store that fails the control
/// is reported ``Verdict/inconclusive``, not ``Verdict/passed``.
///
/// ```swift
/// import SwiftOAuthProvider
/// import SwiftOAuthProviderConformance
///
/// let suite = ProviderStorageConformanceSuite { InMemoryOAuthStorage() }
/// let report = await suite.run()
/// precondition(report.isConformant, report.summary)
/// ```
public struct ProviderStorageConformanceSuite: Sendable {

    /// Makes a fresh, empty store. Called once per requirement so no requirement sees another's
    /// data.
    public typealias Factory = @Sendable () async throws -> any OAuthProviderStorage

    /// A behaviour a store must exhibit.
    public enum Requirement: String, Sendable, CaseIterable {
        // Clients
        case clientRoundTrips = "a saved client is returned with every field it was saved with"
        case unknownClientIsNil = "an unknown client reads as nil"
        case clientSecretIsNeverReturned = "a client read back carries no secret"
        case clientSecretMatching = "only the registered secret matches, and a public client has none"
        case clientResaveKeepsSecret = "re-saving without a secret keeps it; a new one replaces it; none drops it"
        case deletingAClientDeletesItsCredentials = "deleting a client deletes its tokens and codes"
        // Authorization codes
        case codeRoundTripsSubjectAndAudience = "a code returns its subject, audience and challenge, nil included"
        case codeIsSingleUse = "a code is consumed once and an unknown one is nil"
        case codeConsumptionIsAtomic = "concurrent redemptions of one code succeed exactly once"
        // CSRF
        case csrfTokenIsSingleUse = "a CSRF token validates once"
        case csrfTokenIsBound = "a CSRF token is refused for another client, redirect, or after expiry"
        // Access tokens
        case accessTokenRoundTripsItsClaims = "an access token validates with the claims it was saved with"
        case accessTokenExpires = "an expired or unknown access token does not validate"
        case accessTokenRevocation = "a revoked access token does not validate and others are unaffected"
        case revokeAllTokensForClient = "revoking a client's tokens ends its access and refresh tokens only"
        // Refresh tokens
        case refreshTokenLookup = "a live refresh token is found with its subject; expired and unknown are nil"
        // Introspection
        case introspectionOfActiveToken = "an active token introspects with its claims (RFC 7662 §2.2)"
        case introspectionOfDeadTokenIsInactive = "revoked, expired and unknown tokens introspect alike as inactive"
        // Device codes
        case deviceUserCodeLookup = "a pending user code is found in any case and punctuation, with its client and scope"
        case deviceApprovalIsOnce = "a device code is approved once, recording who approved it"
        case deviceDenial = "a denied device code reports denied and cannot then be approved"
        case deviceCodeOwnership = "another client, or an unknown code, sees the device code as unknown"
        case deviceExpiry = "an expired device code is expired and cannot be approved"
        case deviceRedemptionIsOnce = "a device code is redeemed exactly once, even concurrently"
        case devicePollPacing = "polling too soon is slow_down and widens the interval by five seconds"
        // Pushed authorization requests
        case pushedRequestIsSingleUse = "a pushed request is consumed once, by its own client, before it expires"
        // DPoP proof identifiers
        case proofIdentifierIsClaimedOnce = "a DPoP jti is claimed once, independently of others, and again only after its window is swept"
        case proofIdentifierClaimIsAtomic = "concurrent claims of one DPoP jti succeed exactly once"
        case proofTableIsBounded =
            "a new DPoP jti at the row cap is refused as temporarily unavailable, a held one is a replay, and nothing is evicted"
        // DPoP key binding (RFC 9449)
        case dpopBinding =
            "a store says it records DPoP bindings, and returns a refresh token's through lookup, claim and rotation and an access token's through introspection"
        // Grants (RFC 7009 §2.1)
        case grantRevocation =
            "revoking a grant ends exactly the access and refresh tokens carrying it, and counts them"
        case refreshRevocationByOwner =
            "revoking a refresh token takes its grant, for its own client only, and finds expired rows"
        // Refresh-token rotation (RFC 9700 §4.14.2)
        case refreshClaimIsOnce =
            "a refresh token is claimed once, then reads as replayed with its grant; dead and foreign ones are unusable"
        case refreshClaimIsAtomic = "concurrent claims of one refresh token succeed exactly once"
        case rotationStoresSuccessor =
            "rotating a refresh token spends it and stores its successor, with the same client, scope, subject, grant and expiry"
        case rotationGraceWindow =
            "a spent token is regranted only inside the window, for its client, while its successor is unpresented; the successor it supersedes is spent"
        // Revocation by subject
        case revokeAllTokensForSubject =
            "revoking a subject ends its tokens, unspent codes and approved device codes, and counts them"
        // The server's clock. The eight `now:` and `issuedAt:` requirements have defaults that
        // ignore the clock, so a store that never implemented them compiles and silently uses the
        // wall clock. These four fail it, naming that.
        case csrfFollowsTheServersClock =
            "a CSRF token is issued and judged at the clock the server supplies, not the wall clock"
        case accessTokenFollowsTheServersClock =
            "an access token is stamped, validated and introspected at the clock the server supplies"
        case refreshTokenFollowsTheServersClock =
            "a refresh token is stamped and looked up at the clock the server supplies"
        case pushedRequestFollowsTheServersClock =
            "a pushed request is consumed or refused by the clock the server supplies"

        /// The requirements about the server's clock: the ones a store written before the clock
        /// reached storage fails.
        ///
        /// Implementing `generateCSRFToken(…now:)`, `validateCSRFToken(…now:)`,
        /// `saveAccessToken(…grantId:issuedAt:)`, `validateAccessToken(token:now:)`,
        /// `introspectAccessToken(token:now:)`, `saveRefreshToken(…grantId:issuedAt:)`,
        /// `getRefreshTokenInfo(token:now:)` and `consumePushedRequest(…now:)` against the `now`
        /// they are given, not the machine's, is what clears them.
        public static var clockCarrying: [Requirement] {
            [.csrfFollowsTheServersClock, .accessTokenFollowsTheServersClock,
             .refreshTokenFollowsTheServersClock, .pushedRequestFollowsTheServersClock]
        }
    }

    /// How a requirement came out.
    public enum Verdict: String, Sendable {
        /// Every expectation held.
        case passed
        /// An expectation did not hold, or the store threw.
        case failed
        /// The store refused something it had not first been shown to accept, so its refusal
        /// proves nothing.
        case inconclusive
    }

    /// One requirement's outcome.
    public struct Result: Sendable {
        /// The behaviour that was checked.
        public let requirement: Requirement
        /// How it came out.
        public let verdict: Verdict
        /// What was observed when it did not pass; empty on a pass.
        public let detail: String
    }

    /// What the suite found.
    public struct Report: Sendable {
        /// Every requirement's outcome, in declaration order.
        public let results: [Result]
        /// Requirements the store did not meet.
        public var failures: [Result] { results.filter { $0.verdict == .failed } }
        /// Requirements whose result proves nothing, because the store refused its own control.
        public var inconclusive: [Result] { results.filter { $0.verdict == .inconclusive } }
        /// Whether the store cleared every requirement. Inconclusive counts against it.
        public var isConformant: Bool { failures.isEmpty && inconclusive.isEmpty }

        /// A table for a test to print when something is wrong.
        public var summary: String {
            let lines = results.map { result -> String in
                let mark: String
                switch result.verdict {
                case .passed: mark = "PASS"
                case .failed: mark = "FAIL"
                case .inconclusive: mark = "????"
                }
                let tail = result.detail.isEmpty ? "" : " [\(result.detail)]"
                return "  \(mark)  \(result.requirement.rawValue)\(tail)"
            }
            let passed = results.filter { $0.verdict == .passed }.count
            return (["\(results.count) requirements: \(passed) passed, \(failures.count) failed, "
                     + "\(inconclusive.count) inconclusive"] + lines).joined(separator: "\n")
        }
    }

    private let makeStore: Factory

    /// Creates a suite that judges the stores `makeStore` returns.
    ///
    /// - Parameter makeStore: Returns a fresh, empty store each time it is called.
    public init(makeStore: @escaping Factory) {
        self.makeStore = makeStore
    }

    /// Runs every requirement, each against a store of its own.
    public func run() async -> Report {
        var results: [Result] = []
        for requirement in Requirement.allCases {
            results.append(await run(requirement))
        }
        return Report(results: results)
    }

    /// Runs one requirement against a fresh store.
    public func run(_ requirement: Requirement) async -> Result {
        // A store that throws is a store that failed the requirement, not a reason to stop
        // judging: the throw is read off the task's result rather than caught.
        let factory = makeStore
        let outcome = await Task { () async throws -> Observation in
            let store = try await factory()
            var seen = Observation()
            try await Self.check(requirement, store, &seen)
            return seen
        }.result
        var observation = Observation()
        switch outcome {
        case .success(let seen): observation = seen
        case .failure(let error): observation.fail("threw \(error)")
        }
        let verdict: Verdict
        if !observation.controlFailures.isEmpty {
            verdict = .inconclusive
        } else if !observation.failures.isEmpty {
            verdict = .failed
        } else {
            verdict = .passed
        }
        return Result(
            requirement: requirement, verdict: verdict,
            detail: (observation.controlFailures + observation.failures).joined(separator: "; "))
    }

    // MARK: - Observation

    /// What one requirement saw.
    private struct Observation {
        var failures: [String] = []
        var controlFailures: [String] = []

        mutating func expect(_ condition: Bool, _ message: String) {
            if !condition { failures.append(message) }
        }

        /// A check that must hold for the requirement's other results to mean anything.
        mutating func control(_ condition: Bool, _ message: String) {
            if !condition { controlFailures.append("control: \(message)") }
        }

        mutating func fail(_ message: String) {
            failures.append(message)
        }
    }

    // MARK: - Fixtures

    private static var future: Date { Date().addingTimeInterval(3600) }
    private static var past: Date { Date().addingTimeInterval(-3600) }
    private static let resource = URL(string: "https://api.example.com/mcp")

    private static func client(
        _ id: String,
        secret: String? = "s3cret",
        method: String = "client_secret_basic",
        name: String = "Test",
        application: ApplicationType = .web,
        ceiling: Set<String>? = nil
    ) -> RegisteredClient {
        RegisteredClient(
            clientId: id, clientSecret: secret, clientName: name,
            redirectUris: ["https://app.example.com/cb", "https://app.example.com/cb2"],
            grantTypes: ["authorization_code", "refresh_token"],
            tokenEndpointAuthMethod: method,
            registrationDate: Date(timeIntervalSince1970: 1_700_000_000),
            applicationType: application, scopeCeiling: ceiling)
    }

    private static func code(
        _ value: String, client: String = "c1", expiresAt: Date = future,
        subject: String? = nil, audience: URL? = nil,
        challenge: String? = "ch", method: String? = "S256"
    ) -> AuthorizationCode {
        AuthorizationCode(
            code: value, clientId: client, redirectUri: "https://app.example.com/cb",
            scope: "read write", codeChallenge: challenge, codeChallengeMethod: method,
            expiresAt: expiresAt, createdAt: Date(timeIntervalSince1970: 1_700_000_000),
            audience: audience, subject: subject)
    }

    private static func isValid(_ result: TokenValidationResult) -> Bool {
        if case .valid = result { return true }
        return false
    }

    private static let userCode = "BCDF-GHJK"

    private static func saveDevice(
        _ store: any OAuthProviderStorage, device: String = "dev-1", user: String = userCode,
        client: String = "c1", scope: String? = "read", expiresAt: Date, interval: TimeInterval = 5,
        now: Date
    ) async throws {
        try await store.saveDeviceCode(
            deviceCode: device, userCode: user, clientId: client, scope: scope,
            expiresAt: expiresAt, interval: interval, now: now)
    }

    // MARK: - Requirements

    private static func check(
        _ requirement: Requirement, _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        switch requirement {
        case .clientRoundTrips: try await clientRoundTrips(store, &o)
        case .unknownClientIsNil:
            o.expect(try await store.getClient(clientId: "nobody") == nil, "unknown client was not nil")
        case .clientSecretIsNeverReturned: try await clientSecretIsNeverReturned(store, &o)
        case .clientSecretMatching: try await clientSecretMatching(store, &o)
        case .clientResaveKeepsSecret: try await clientResaveKeepsSecret(store, &o)
        case .deletingAClientDeletesItsCredentials: try await deletingAClient(store, &o)
        case .codeRoundTripsSubjectAndAudience: try await codeRoundTrips(store, &o)
        case .codeIsSingleUse: try await codeIsSingleUse(store, &o)
        case .codeConsumptionIsAtomic: try await codeConsumptionIsAtomic(store, &o)
        case .csrfTokenIsSingleUse: try await csrfSingleUse(store, &o)
        case .csrfTokenIsBound: try await csrfBound(store, &o)
        case .accessTokenRoundTripsItsClaims: try await accessTokenClaims(store, &o)
        case .accessTokenExpires: try await accessTokenExpires(store, &o)
        case .accessTokenRevocation: try await accessTokenRevocation(store, &o)
        case .revokeAllTokensForClient: try await revokeAllForClient(store, &o)
        case .refreshTokenLookup: try await refreshLookup(store, &o)
        case .introspectionOfActiveToken: try await introspectActive(store, &o)
        case .introspectionOfDeadTokenIsInactive: try await introspectDead(store, &o)
        case .deviceUserCodeLookup: try await deviceUserCodeLookup(store, &o)
        case .deviceApprovalIsOnce: try await deviceApprovalIsOnce(store, &o)
        case .deviceDenial: try await deviceDenial(store, &o)
        case .deviceCodeOwnership: try await deviceOwnership(store, &o)
        case .deviceExpiry: try await deviceExpiry(store, &o)
        case .deviceRedemptionIsOnce: try await deviceRedemptionIsOnce(store, &o)
        case .devicePollPacing: try await devicePollPacing(store, &o)
        case .pushedRequestIsSingleUse: try await pushedRequest(store, &o)
        case .proofIdentifierIsClaimedOnce: try await proofClaimedOnce(store, &o)
        case .proofIdentifierClaimIsAtomic: try await proofClaimIsAtomic(store, &o)
        case .proofTableIsBounded: try await proofTableIsBounded(store, &o)
        case .dpopBinding: try await dpopBinding(store, &o)
        case .grantRevocation: try await grantRevocation(store, &o)
        case .refreshRevocationByOwner: try await refreshRevocationByOwner(store, &o)
        case .refreshClaimIsOnce: try await refreshClaimIsOnce(store, &o)
        case .refreshClaimIsAtomic: try await refreshClaimIsAtomic(store, &o)
        case .rotationStoresSuccessor: try await rotationStoresSuccessor(store, &o)
        case .rotationGraceWindow: try await rotationGraceWindow(store, &o)
        case .revokeAllTokensForSubject: try await revokeAllForSubject(store, &o)
        case .csrfFollowsTheServersClock: try await csrfFollowsTheClock(store, &o)
        case .accessTokenFollowsTheServersClock: try await accessTokenFollowsTheClock(store, &o)
        case .refreshTokenFollowsTheServersClock: try await refreshTokenFollowsTheClock(store, &o)
        case .pushedRequestFollowsTheServersClock: try await pushedRequestFollowsTheClock(store, &o)
        }
    }

    // MARK: Clients

    private static func clientRoundTrips(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        let saved = client("c1", application: .native, ceiling: ["read", "write"])
        try await store.saveClient(saved)
        guard let got = try await store.getClient(clientId: "c1") else {
            o.fail("saved client was not found")
            return
        }
        o.expect(got.clientId == "c1", "clientId differs")
        o.expect(got.clientName == "Test", "clientName differs")
        o.expect(got.redirectUris == saved.redirectUris, "redirectUris differ or lost their order")
        o.expect(got.grantTypes == saved.grantTypes, "grantTypes differ")
        o.expect(got.tokenEndpointAuthMethod == "client_secret_basic", "auth method differs")
        o.expect(abs(got.registrationDate.timeIntervalSince(saved.registrationDate)) < 0.001,
                 "registrationDate differs")
        o.expect(got.applicationType == .native, "applicationType differs (RFC 7591 application_type)")
        o.expect(got.scopeCeiling == ["read", "write"], "scopeCeiling differs")

        try await store.saveClient(client("c2", secret: nil, method: "none"))
        let plain = try await store.getClient(clientId: "c2")
        o.expect(plain?.scopeCeiling == nil, "a client saved with no ceiling gained one")
        o.expect(plain?.applicationType == .web, "default application type is web (RFC 7591 §2)")
    }

    private static func clientSecretIsNeverReturned(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        try await store.saveClient(client("c1", secret: "s3cret"))
        let got = try await store.getClient(clientId: "c1")
        o.control(got != nil, "the client was not stored")
        o.expect(got?.clientSecret == nil, "a client read back carried its secret")
    }

    private static func clientSecretMatching(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        try await store.saveClient(client("conf", secret: "s3cret"))
        try await store.saveClient(client("pub", secret: nil, method: "none"))
        o.control(try await store.clientSecretMatches(clientId: "conf", presented: "s3cret"),
                  "the registered secret did not match")
        o.expect(try await store.clientSecretMatches(clientId: "conf", presented: "wrong") == false,
                 "a wrong secret matched")
        o.expect(try await store.clientSecretMatches(clientId: "conf", presented: "") == false,
                 "an empty secret matched")
        o.expect(try await store.clientSecretMatches(clientId: "ghost", presented: "s3cret") == false,
                 "an unknown client matched")
        o.expect(try await store.clientSecretMatches(clientId: "pub", presented: "") == false,
                 "a public client authenticated with an empty secret")
        o.expect(try await store.clientSecretMatches(clientId: "pub", presented: "s3cret") == false,
                 "a public client authenticated with a secret")
    }

    private static func clientResaveKeepsSecret(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        try await store.saveClient(client("c1", secret: "first", name: "One"))
        o.control(try await store.clientSecretMatches(clientId: "c1", presented: "first"),
                  "the first secret did not match")
        // A client read back has no secret; saving it again must not erase the credential.
        guard let readBack = try await store.getClient(clientId: "c1") else {
            o.fail("client missing")
            return
        }
        let renamed = RegisteredClient(
            clientId: readBack.clientId, clientSecret: nil, clientName: "Two",
            redirectUris: readBack.redirectUris, grantTypes: readBack.grantTypes,
            tokenEndpointAuthMethod: readBack.tokenEndpointAuthMethod,
            registrationDate: readBack.registrationDate, applicationType: readBack.applicationType,
            scopeCeiling: readBack.scopeCeiling)
        try await store.saveClient(renamed)
        o.expect(try await store.clientSecretMatches(clientId: "c1", presented: "first"),
                 "re-saving a client without a secret erased its secret")
        o.expect(try await store.getClient(clientId: "c1")?.clientName == "Two", "the update was not applied")

        try await store.saveClient(client("c1", secret: "second"))
        o.expect(try await store.clientSecretMatches(clientId: "c1", presented: "second"),
                 "a new secret did not replace the old")
        o.expect(try await store.clientSecretMatches(clientId: "c1", presented: "first") == false,
                 "the replaced secret still matched")

        try await store.saveClient(client("c1", secret: nil, method: "none"))
        o.expect(try await store.clientSecretMatches(clientId: "c1", presented: "second") == false,
                 "a client re-saved as public kept its secret")
    }

    private static func deletingAClient(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        try await store.saveClient(client("c1"))
        try await store.saveClient(client("c2"))
        for id in ["c1", "c2"] {
            try await store.saveAccessToken(
                token: "at-\(id)", clientId: id, scope: "read", expiresAt: future,
                audience: nil, keyThumbprint: nil, certificateThumbprint: nil, subject: nil)
            try await store.saveRefreshToken(
                token: "rt-\(id)", clientId: id, scope: "read", expiresAt: future, subject: nil)
            try await store.saveAuthorizationCode(code("code-\(id)", client: id))
        }
        let storedClient = try await store.getClient(clientId: "c1")
        let storedAccess = try await store.validateAccessToken(token: "at-c1")
        let storedRefresh = try await store.getRefreshTokenInfo(token: "rt-c1")
        o.control(storedClient != nil && isValid(storedAccess) && storedRefresh != nil,
                  "the client's credentials were not stored")

        try await store.deleteClient(clientId: "c1")
        o.expect(try await store.getClient(clientId: "c1") == nil, "the client survived deletion")
        o.expect(isValid(try await store.validateAccessToken(token: "at-c1")) == false,
                 "an access token survived its client's deletion")
        o.expect(try await store.getRefreshTokenInfo(token: "rt-c1") == nil,
                 "a refresh token survived its client's deletion")
        o.expect(try await store.consumeAuthorizationCode(code: "code-c1") == nil,
                 "an authorization code survived its client's deletion")
        o.expect(try await store.getClient(clientId: "c2") != nil, "another client was deleted")
        o.expect(isValid(try await store.validateAccessToken(token: "at-c2")), "another client's token was deleted")
    }

    // MARK: Authorization codes

    private static func codeRoundTrips(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        try await store.saveAuthorizationCode(code("with", subject: "alice", audience: resource))
        try await store.saveAuthorizationCode(code("without", challenge: nil, method: nil))
        guard let with = try await store.consumeAuthorizationCode(code: "with") else {
            o.fail("a saved code was not found")
            return
        }
        o.expect(with.subject == "alice", "the subject was lost")
        o.expect(with.audience == resource, "the audience was lost (RFC 8707)")
        o.expect(with.codeChallenge == "ch" && with.codeChallengeMethod == "S256", "the PKCE challenge was lost")
        o.expect(with.clientId == "c1" && with.redirectUri == "https://app.example.com/cb"
                 && with.scope == "read write", "client, redirect or scope differs")
        guard let without = try await store.consumeAuthorizationCode(code: "without") else {
            o.fail("a second saved code was not found")
            return
        }
        o.expect(without.subject == nil, "a code granted with no subject gained one")
        o.expect(without.audience == nil, "a code granted for no resource gained one")
        o.expect(without.codeChallenge == nil && without.codeChallengeMethod == nil, "a challenge appeared")
    }

    private static func codeIsSingleUse(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        try await store.saveAuthorizationCode(code("once"))
        o.control(try await store.consumeAuthorizationCode(code: "once") != nil, "the first redemption failed")
        // RFC 6749 §4.1.2: the code MUST NOT be used more than once.
        o.expect(try await store.consumeAuthorizationCode(code: "once") == nil, "a code was redeemed twice")
        o.expect(try await store.consumeAuthorizationCode(code: "never-issued") == nil, "an unknown code was found")
    }

    private static func codeConsumptionIsAtomic(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        try await store.saveAuthorizationCode(code("race"))
        let winners = try await withThrowingTaskGroup(of: Bool.self) { group in
            for _ in 0..<24 {
                group.addTask { try await store.consumeAuthorizationCode(code: "race") != nil }
            }
            var count = 0
            for try await won in group where won { count += 1 }
            return count
        }
        o.expect(winners == 1, "\(winners) of 24 concurrent redemptions succeeded; exactly 1 should")
    }

    // MARK: CSRF

    private static func csrfSingleUse(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        let token = try await store.generateCSRFToken(clientId: "c1", redirectUri: "https://a/cb", expiresIn: 600)
        let other = try await store.generateCSRFToken(clientId: "c1", redirectUri: "https://a/cb", expiresIn: 600)
        o.expect(!token.isEmpty && token != other, "tokens were empty or repeated")
        let first = try await store.validateCSRFToken(token: token, clientId: "c1", redirectUri: "https://a/cb")
        o.control(first.isValid, "a fresh token did not validate")
        let second = try await store.validateCSRFToken(token: token, clientId: "c1", redirectUri: "https://a/cb")
        o.expect(second.isValid == false, "a CSRF token validated twice")
        o.expect(second.error != nil, "a refusal carried no reason")
        let unknown = try await store.validateCSRFToken(token: "nope", clientId: "c1", redirectUri: "https://a/cb")
        o.expect(unknown.isValid == false, "an unknown CSRF token validated")
    }

    private static func csrfBound(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        let probe = try await store.generateCSRFToken(clientId: "c1", redirectUri: "https://a/cb", expiresIn: 600)
        o.control(try await store.validateCSRFToken(token: probe, clientId: "c1", redirectUri: "https://a/cb").isValid,
                  "a fresh token did not validate")
        let bound = try await store.generateCSRFToken(clientId: "c1", redirectUri: "https://a/cb", expiresIn: 600)
        o.expect(try await store.validateCSRFToken(token: bound, clientId: "c2", redirectUri: "https://a/cb")
            .isValid == false, "a token validated for another client")
        o.expect(try await store.validateCSRFToken(token: bound, clientId: "c1", redirectUri: "https://evil/cb")
            .isValid == false, "a token validated for another redirect URI")
        let stale = try await store.generateCSRFToken(clientId: "c1", redirectUri: "https://a/cb", expiresIn: -1)
        o.expect(try await store.validateCSRFToken(token: stale, clientId: "c1", redirectUri: "https://a/cb")
            .isValid == false, "an expired token validated")
    }

    // MARK: Access tokens

    private static func accessTokenClaims(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        try await store.saveAccessToken(
            token: "full", clientId: "c1", scope: "read write", expiresAt: future, audience: resource,
            keyThumbprint: "jkt", certificateThumbprint: nil, subject: "alice")
        try await store.saveAccessToken(
            token: "cert", clientId: "c1", scope: nil, expiresAt: future, audience: nil,
            keyThumbprint: nil, certificateThumbprint: "x5t", subject: nil)
        let expected = TokenValidationResult.valid(.init(
            clientId: "c1", scope: "read write", audience: resource, keyThumbprint: "jkt",
            certificateThumbprint: nil, subject: "alice"))
        o.expect(try await store.validateAccessToken(token: "full") == expected,
                 "the validated claims differ from what was saved")
        let bare = TokenValidationResult.valid(.init(
            clientId: "c1", scope: nil, audience: nil, keyThumbprint: nil,
            certificateThumbprint: "x5t", subject: nil))
        o.expect(try await store.validateAccessToken(token: "cert") == bare,
                 "a token saved with no scope, audience or subject gained one, or lost its certificate binding")
    }

    private static func accessTokenExpires(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        try await store.saveAccessToken(
            token: "live", clientId: "c1", scope: "read", expiresAt: future,
            audience: nil, keyThumbprint: nil, certificateThumbprint: nil, subject: nil)
        try await store.saveAccessToken(
            token: "dead", clientId: "c1", scope: "read", expiresAt: past,
            audience: nil, keyThumbprint: nil, certificateThumbprint: nil, subject: nil)
        o.control(isValid(try await store.validateAccessToken(token: "live")), "a live token did not validate")
        o.expect(isValid(try await store.validateAccessToken(token: "dead")) == false, "an expired token validated")
        o.expect(isValid(try await store.validateAccessToken(token: "never-issued")) == false,
                 "an unknown token validated")
    }

    private static func accessTokenRevocation(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        for name in ["a", "b"] {
            try await store.saveAccessToken(
                token: name, clientId: "c1", scope: nil, expiresAt: future,
                audience: nil, keyThumbprint: nil, certificateThumbprint: nil, subject: nil)
        }
        o.control(isValid(try await store.validateAccessToken(token: "a")), "a live token did not validate")
        try await store.revokeAccessToken(token: "a")
        o.expect(isValid(try await store.validateAccessToken(token: "a")) == false, "a revoked token validated")
        o.expect(isValid(try await store.validateAccessToken(token: "b")), "revoking one token revoked another")
        // RFC 7009 §2.2: revoking a token that does not exist is not an error.
        try await store.revokeAccessToken(token: "never-issued")
    }

    private static func revokeAllForClient(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        for (client, subject) in [("c1", Optional("alice")), ("c1", nil), ("c2", Optional("alice"))] {
            let suffix = "\(client)-\(subject ?? "nil")"
            try await store.saveAccessToken(
                token: "at-\(suffix)", clientId: client, scope: nil, expiresAt: future,
                audience: nil, keyThumbprint: nil, certificateThumbprint: nil, subject: subject)
            try await store.saveRefreshToken(
                token: "rt-\(suffix)", clientId: client, scope: nil, expiresAt: future, subject: subject)
        }
        let storedAccess = try await store.validateAccessToken(token: "at-c1-alice")
        let storedRefresh = try await store.getRefreshTokenInfo(token: "rt-c1-nil")
        o.control(isValid(storedAccess) && storedRefresh != nil, "the tokens were not stored")
        try await store.revokeAllTokensForClient(clientId: "c1")
        for suffix in ["c1-alice", "c1-nil"] {
            o.expect(isValid(try await store.validateAccessToken(token: "at-\(suffix)")) == false,
                     "access token at-\(suffix) survived revocation of its client")
            o.expect(try await store.getRefreshTokenInfo(token: "rt-\(suffix)") == nil,
                     "refresh token rt-\(suffix) survived revocation of its client")
        }
        o.expect(isValid(try await store.validateAccessToken(token: "at-c2-alice")),
                 "revoking one client's tokens revoked another client's access token")
        o.expect(try await store.getRefreshTokenInfo(token: "rt-c2-alice") != nil,
                 "revoking one client's tokens revoked another client's refresh token")
    }

    /// RFC 7009 §2.1: a revoked refresh token SHOULD take the access tokens "based on the same
    /// authorization grant" with it. A grant is a label the server puts on every token it issues
    /// from one authorization; the store keeps it and can end everything carrying it.
    private static func grantRevocation(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        for name in ["a", "b"] {
            try await store.saveAccessToken(
                token: "at-g1-\(name)", clientId: "c1", scope: nil, expiresAt: future, audience: nil,
                keyThumbprint: nil, certificateThumbprint: nil, subject: "alice", grantId: "g1")
        }
        try await store.saveRefreshToken(
            token: "rt-g1", clientId: "c1", scope: nil, expiresAt: future, subject: "alice", grantId: "g1")
        try await store.saveAccessToken(
            token: "at-g2", clientId: "c1", scope: nil, expiresAt: future, audience: nil,
            keyThumbprint: nil, certificateThumbprint: nil, subject: "alice", grantId: "g2")
        try await store.saveAccessToken(
            token: "at-none", clientId: "c1", scope: nil, expiresAt: future, audience: nil,
            keyThumbprint: nil, certificateThumbprint: nil, subject: "alice", grantId: nil)
        try await store.saveRefreshToken(
            token: "rt-none", clientId: "c1", scope: nil, expiresAt: future, subject: "alice", grantId: nil)
        let info = try await store.getRefreshTokenInfo(token: "rt-g1")
        o.expect(info?.grantId == "g1", "the grant a refresh token was saved with was not returned")
        o.expect(try await store.getRefreshTokenInfo(token: "rt-none")?.grantId == nil,
                 "a refresh token saved with no grant gained one")
        o.control(isValid(try await store.validateAccessToken(token: "at-g1-a")), "the tokens were not stored")

        let changed = try await store.revokeGrant(grantId: "g1")
        o.expect(changed == 3, "expected 2 access + 1 refresh = 3, got \(changed)")
        for name in ["a", "b"] {
            o.expect(isValid(try await store.validateAccessToken(token: "at-g1-\(name)")) == false,
                     "an access token of the grant survived")
        }
        o.expect(try await store.getRefreshTokenInfo(token: "rt-g1") == nil, "the refresh token of the grant survived")
        o.expect(isValid(try await store.validateAccessToken(token: "at-g2")), "another grant's token was revoked")
        o.expect(isValid(try await store.validateAccessToken(token: "at-none")), "a token with no grant was revoked")
        o.expect(try await store.getRefreshTokenInfo(token: "rt-none") != nil, "a refresh token with no grant was revoked")
        o.expect(try await store.revokeGrant(grantId: "g1") == 0, "a second revocation changed rows")
        o.expect(try await store.revokeGrant(grantId: "never-issued") == 0, "an unknown grant changed rows")
    }

    /// Revoking a refresh token by its owner. The store must find the row whatever state it is
    /// in (an expired or already revoked token is still the client's to revoke) and must not
    /// touch it for any other client, or a client could end another's grant by guessing.
    private static func refreshRevocationByOwner(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        try await store.saveRefreshToken(
            token: "rt1", clientId: "c1", scope: nil, expiresAt: future, subject: nil, grantId: "g1")
        for name in ["a", "b"] {
            try await store.saveAccessToken(
                token: "at1-\(name)", clientId: "c1", scope: nil, expiresAt: future, audience: nil,
                keyThumbprint: nil, certificateThumbprint: nil, subject: nil, grantId: "g1")
        }
        try await store.saveRefreshToken(
            token: "rt-other", clientId: "c2", scope: nil, expiresAt: future, subject: nil, grantId: "g2")
        try await store.saveAccessToken(
            token: "at-other", clientId: "c2", scope: nil, expiresAt: future, audience: nil,
            keyThumbprint: nil, certificateThumbprint: nil, subject: nil, grantId: "g2")
        o.control(try await store.getRefreshTokenInfo(token: "rt1") != nil, "the refresh token was not stored")

        o.expect(try await store.revokeRefreshToken(token: "rt1", clientId: "c2") == 0,
                 "another client revoked a refresh token")
        o.expect(try await store.getRefreshTokenInfo(token: "rt1") != nil, "another client's attempt ended the token")
        o.expect(isValid(try await store.validateAccessToken(token: "at1-a")), "another client's attempt ended the grant")

        o.expect(try await store.revokeRefreshToken(token: "rt1", clientId: "c1") == 3,
                 "expected the refresh token and its 2 access tokens = 3")
        o.expect(try await store.getRefreshTokenInfo(token: "rt1") == nil, "the refresh token survived")
        for name in ["a", "b"] {
            o.expect(isValid(try await store.validateAccessToken(token: "at1-\(name)")) == false,
                     "an access token of the revoked refresh token's grant survived")
        }
        o.expect(try await store.getRefreshTokenInfo(token: "rt-other") != nil, "another grant's refresh token was revoked")
        o.expect(isValid(try await store.validateAccessToken(token: "at-other")), "another grant's access token was revoked")
        o.expect(try await store.revokeRefreshToken(token: "rt1", clientId: "c1") == 0, "revoking twice changed rows")
        o.expect(try await store.revokeRefreshToken(token: "never-issued", clientId: "c1") == 0, "an unknown token changed rows")

        // No grant recorded (a row from before schema 11): only itself.
        try await store.saveRefreshToken(
            token: "rt-legacy", clientId: "c1", scope: nil, expiresAt: future, subject: nil, grantId: nil)
        try await store.saveAccessToken(
            token: "at-legacy", clientId: "c1", scope: nil, expiresAt: future, audience: nil,
            keyThumbprint: nil, certificateThumbprint: nil, subject: nil, grantId: nil)
        o.expect(try await store.revokeRefreshToken(token: "rt-legacy", clientId: "c1") == 1,
                 "a refresh token with no grant should revoke only itself")
        o.expect(isValid(try await store.validateAccessToken(token: "at-legacy")),
                 "a token with no grant was revoked along with a refresh token")

        // Expired but not revoked: still found, and its grant still ended.
        try await store.saveRefreshToken(
            token: "rt-expired", clientId: "c1", scope: nil, expiresAt: past, subject: nil, grantId: "g3")
        try await store.saveAccessToken(
            token: "at-g3", clientId: "c1", scope: nil, expiresAt: future, audience: nil,
            keyThumbprint: nil, certificateThumbprint: nil, subject: nil, grantId: "g3")
        o.expect(try await store.revokeRefreshToken(token: "rt-expired", clientId: "c1") == 2,
                 "an expired refresh token was not found, or its grant was not ended")
        o.expect(isValid(try await store.validateAccessToken(token: "at-g3")) == false,
                 "a live access token outlived its expired refresh token's revocation")
    }

    /// RFC 9700 §4.14.2: with rotation, "the authorization server issues a new refresh token
    /// with every access token refresh response. The previous refresh token is invalidated but
    /// information about the relationship is retained by the authorization server", so that
    /// presenting the invalidated one can be told from presenting an unknown one.
    private static func refreshClaimIsOnce(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        let expiry = future
        try await store.saveRefreshToken(
            token: "rt-a", clientId: "c1", scope: "read", expiresAt: expiry, subject: "alice", grantId: "g1")
        o.control(try await store.getRefreshTokenInfo(token: "rt-a") != nil, "the refresh token was not stored")

        let first = try await store.claimRefreshToken(
            token: "rt-a", clientId: "c1", defaultGrantId: "unused", now: Date())
        guard case .claimed(let info) = first else {
            o.fail("a live refresh token was not claimed: \(first)")
            return
        }
        o.expect(info.clientId == "c1" && info.scope == "read" && info.subject == "alice",
                 "the claimed token's client, scope or subject differs")
        o.expect(info.grantId == "g1", "a token with a grant was claimed under another one")
        o.expect(abs(info.expiresAt.timeIntervalSince(expiry)) < 0.001, "the claimed token's expiry differs")
        o.expect(try await store.getRefreshTokenInfo(token: "rt-a") == nil, "a claimed token is still live")
        let second = try await store.claimRefreshToken(
            token: "rt-a", clientId: "c1", defaultGrantId: "unused", now: Date())
        o.expect(second == .replayed(grantId: "g1"), "a second claim read as \(second), not a replay of g1")

        // Not the owner's: unusable, and the owner's token is not spent by the attempt.
        try await store.saveRefreshToken(
            token: "rt-b", clientId: "c1", scope: nil, expiresAt: expiry, subject: nil, grantId: "g2")
        let foreign = try await store.claimRefreshToken(
            token: "rt-b", clientId: "c2", defaultGrantId: "unused", now: Date())
        o.expect(foreign == .unusable, "another client's claim read as \(foreign)")
        o.expect(try await store.getRefreshTokenInfo(token: "rt-b") != nil, "another client's claim spent the token")
        // And presenting the owner's spent token as another client is not a replay either.
        let foreignReplay = try await store.claimRefreshToken(
            token: "rt-a", clientId: "c2", defaultGrantId: "unused", now: Date())
        o.expect(foreignReplay == .unusable, "another client's replay read as \(foreignReplay)")

        // Dead and unknown.
        try await store.saveRefreshToken(
            token: "rt-expired", clientId: "c1", scope: nil, expiresAt: past, subject: nil, grantId: "g3")
        try await store.saveRefreshToken(
            token: "rt-revoked", clientId: "c1", scope: nil, expiresAt: expiry, subject: nil, grantId: "g4")
        try await store.revokeGrant(grantId: "g4")
        for dead in ["rt-expired", "rt-revoked", "never-issued"] {
            let claim = try await store.claimRefreshToken(
                token: dead, clientId: "c1", defaultGrantId: "unused", now: Date())
            o.expect(claim == .unusable, "\(dead) claimed as \(claim)")
        }

        // A token saved with no grant gets the supplied one when claimed, so its replay can
        // reach the successor's line.
        try await store.saveRefreshToken(
            token: "rt-legacy", clientId: "c1", scope: nil, expiresAt: expiry, subject: nil, grantId: nil)
        let legacy = try await store.claimRefreshToken(
            token: "rt-legacy", clientId: "c1", defaultGrantId: "fresh-grant", now: Date())
        if case .claimed(let legacyInfo) = legacy {
            o.expect(legacyInfo.grantId == "fresh-grant", "a token with no grant was not given the supplied one")
        } else {
            o.fail("a token with no grant was not claimed: \(legacy)")
        }
        let legacyReplay = try await store.claimRefreshToken(
            token: "rt-legacy", clientId: "c1", defaultGrantId: "another", now: Date())
        o.expect(legacyReplay == .replayed(grantId: "fresh-grant"),
                 "the replay of a token that had no grant read as \(legacyReplay)")
    }

    /// Rotation stores the successor in the same step that spends the token.
    private static func rotationStoresSuccessor(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        let expiry = future
        try await store.saveRefreshToken(
            token: "rot-a", clientId: "c1", scope: "read", expiresAt: expiry, subject: "alice", grantId: "g1")
        o.control(try await store.getRefreshTokenInfo(token: "rot-a") != nil, "the refresh token was not stored")

        let claim = try await store.rotateRefreshToken(
            token: "rot-a", clientId: "c1", defaultGrantId: "unused", successor: "rot-b",
            gracePeriod: 0, now: Date())
        guard case .claimed(let info) = claim else {
            o.fail("a live refresh token was not rotated: \(claim)")
            return
        }
        o.expect(info.grantId == "g1", "the rotated token's grant changed")
        o.expect(try await store.getRefreshTokenInfo(token: "rot-a") == nil, "the spent token is still live")
        let stored = try await store.getRefreshTokenInfo(token: "rot-b")
        o.expect(stored != nil, "the successor was not stored")
        o.expect(stored?.clientId == "c1" && stored?.scope == "read" && stored?.subject == "alice"
                 && stored?.grantId == "g1", "the successor's client, scope, subject or grant differs")
        o.expect(stored.map { abs($0.expiresAt.timeIntervalSince(expiry)) < 0.001 } == true,
                 "the successor's expiry differs: rotation must not extend it")
        // With no grace period, a second presentation is a replay, exactly as before.
        let replay = try await store.rotateRefreshToken(
            token: "rot-a", clientId: "c1", defaultGrantId: "unused", successor: "rot-c",
            gracePeriod: 0, now: Date())
        o.expect(replay == .replayed(grantId: "g1"), "a replay with no grace period read as \(replay)")
        o.expect(try await store.getRefreshTokenInfo(token: "rot-c") == nil, "a replay stored a successor")
        // Refused tokens store nothing.
        let foreign = try await store.rotateRefreshToken(
            token: "rot-b", clientId: "c2", defaultGrantId: "unused", successor: "rot-d",
            gracePeriod: 30, now: Date())
        o.expect(foreign == .unusable, "another client's rotation read as \(foreign)")
        o.expect(try await store.getRefreshTokenInfo(token: "rot-d") == nil, "a refused rotation stored a successor")
        o.expect(try await store.getRefreshTokenInfo(token: "rot-b") != nil, "another client's attempt spent the token")
    }

    /// The grace window: `project/plans/proposals/2026-11-20_RefreshGraceWindow.md`.
    private static func rotationGraceWindow(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        let t0 = Date()
        func rotate(_ token: String, _ successor: String, client: String = "c1", at offset: TimeInterval)
            async throws -> RefreshTokenClaim {
            try await store.rotateRefreshToken(
                token: token, clientId: client, defaultGrantId: "unused", successor: successor,
                gracePeriod: 30, now: t0.addingTimeInterval(offset))
        }

        // A lost response: spent at t0, its successor S1 never presented.
        try await store.saveRefreshToken(
            token: "g-a", clientId: "c1", scope: "read", expiresAt: future, subject: "alice", grantId: "g1")
        let first = try await rotate("g-a", "g-s1", at: 0)
        o.control({ if case .claimed = first { return true } else { return false } }(),
                  "the first rotation did not claim: \(first)")
        o.control(try await store.getRefreshTokenInfo(token: "g-s1") != nil, "the successor was not stored")

        // Another client inside the window: unusable, and nothing changes.
        let foreign = try await rotate("g-a", "g-x", client: "c2", at: 5)
        o.expect(foreign == .unusable, "another client was answered \(foreign)")
        o.expect(try await store.getRefreshTokenInfo(token: "g-s1") != nil, "another client's retry spent the successor")

        // Inside the window: regranted, a new successor is live, the superseded one is spent.
        let retry = try await rotate("g-a", "g-s2", at: 10)
        guard case .regranted(let info) = retry else {
            o.fail("a retry inside the window read as \(retry), not regranted")
            return
        }
        o.expect(info.grantId == "g1" && info.subject == "alice", "the regrant's grant or subject differs")
        o.expect(try await store.getRefreshTokenInfo(token: "g-s2") != nil, "the regrant stored no successor")
        o.expect(try await store.getRefreshTokenInfo(token: "g-s1") == nil, "the superseded successor is still live")
        // The superseded successor is a spent token: presenting it is a replay, and cannot itself
        // be regranted even though it was spent a moment ago.
        let superseded = try await rotate("g-s1", "g-y", at: 11)
        o.expect(superseded == .replayed(grantId: "g1"), "the superseded successor read as \(superseded)")

        // The window does not slide: 31 s after the FIRST spend is outside it, whatever came since.
        let late = try await rotate("g-a", "g-s3", at: 31)
        o.expect(late == .replayed(grantId: "g1"), "a retry after the window read as \(late)")
        o.expect(try await store.getRefreshTokenInfo(token: "g-s3") == nil, "a refused retry stored a successor")

        // The successor was presented: no lost response, so no window.
        try await store.saveRefreshToken(
            token: "u-a", clientId: "c1", scope: nil, expiresAt: future, subject: nil, grantId: "g2")
        _ = try await rotate("u-a", "u-s1", at: 0)
        let used = try await rotate("u-s1", "u-s2", at: 2)
        o.control({ if case .claimed = used { return true } else { return false } }(),
                  "the successor was not rotated: \(used)")
        let afterUse = try await rotate("u-a", "u-s3", at: 5)
        o.expect(afterUse == .replayed(grantId: "g2"), "a retry after its successor was used read as \(afterUse)")

        // A revoked grant: its successor is revoked, so there is nothing left to regrant.
        try await store.saveRefreshToken(
            token: "r-a", clientId: "c1", scope: nil, expiresAt: future, subject: nil, grantId: "g3")
        _ = try await rotate("r-a", "r-s1", at: 0)
        try await store.revokeGrant(grantId: "g3")
        let revoked = try await rotate("r-a", "r-s2", at: 5)
        o.expect(revoked == .replayed(grantId: "g3"), "a retry on a revoked grant read as \(revoked)")
        o.expect(try await store.getRefreshTokenInfo(token: "r-s2") == nil, "a revoked grant gained a token")

        // A period of 0 is off.
        try await store.saveRefreshToken(
            token: "z-a", clientId: "c1", scope: nil, expiresAt: future, subject: nil, grantId: "g4")
        _ = try await rotate("z-a", "z-s1", at: 0)
        let off = try await store.rotateRefreshToken(
            token: "z-a", clientId: "c1", defaultGrantId: "unused", successor: "z-s2",
            gracePeriod: 0, now: t0.addingTimeInterval(1))
        o.expect(off == .replayed(grantId: "g4"), "a retry with a period of 0 read as \(off)")
    }

    private static func refreshClaimIsAtomic(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        try await store.saveRefreshToken(
            token: "race", clientId: "c1", scope: nil, expiresAt: future, subject: nil, grantId: "g1")
        let (claimed, replayed) = try await withThrowingTaskGroup(of: RefreshTokenClaim.self) { group in
            for _ in 0..<24 {
                group.addTask {
                    try await store.claimRefreshToken(
                        token: "race", clientId: "c1", defaultGrantId: "d", now: Date())
                }
            }
            var claimed = 0
            var replayed = 0
            for try await claim in group {
                if case .claimed = claim { claimed += 1 }
                if case .replayed = claim { replayed += 1 }
            }
            return (claimed, replayed)
        }
        o.expect(claimed == 1, "\(claimed) of 24 concurrent claims succeeded; exactly 1 should")
        o.expect(replayed == 23, "the other claims should all read as replays, not \(replayed) of 23")
    }

    /// Gap D of the spec-gaps proposal: ending everything one user holds, across clients.
    ///
    /// Alice holds three access tokens (three clients), two refresh tokens, one unspent
    /// authorization code and one approved, unredeemed device code: seven credentials. Bob, a
    /// token with no subject, a pending device code (which names nobody until it is answered)
    /// and a code Alice already spent must all be left as they were. The count is by
    /// enumeration here, not read back from a store.
    private static func revokeAllForSubject(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        let now = Date()
        for client in ["c1", "c2", "c3"] {
            try await store.saveAccessToken(
                token: "at-alice-\(client)", clientId: client, scope: nil, expiresAt: future,
                audience: nil, keyThumbprint: nil, certificateThumbprint: nil, subject: "alice")
        }
        for client in ["c1", "c2"] {
            try await store.saveRefreshToken(
                token: "rt-alice-\(client)", clientId: client, scope: nil, expiresAt: future, subject: "alice")
        }
        try await store.saveAccessToken(
            token: "at-bob", clientId: "c1", scope: nil, expiresAt: future,
            audience: nil, keyThumbprint: nil, certificateThumbprint: nil, subject: "bob")
        try await store.saveRefreshToken(
            token: "rt-bob", clientId: "c1", scope: nil, expiresAt: future, subject: "bob")
        try await store.saveAccessToken(
            token: "at-nobody", clientId: "c1", scope: nil, expiresAt: future,
            audience: nil, keyThumbprint: nil, certificateThumbprint: nil, subject: nil)
        try await store.saveRefreshToken(
            token: "rt-nobody", clientId: "c1", scope: nil, expiresAt: future, subject: nil)
        try await store.saveAuthorizationCode(code("code-alice", client: "c1", subject: "alice"))
        try await store.saveAuthorizationCode(code("code-alice-spent", client: "c1", subject: "alice"))
        try await store.saveAuthorizationCode(code("code-bob", client: "c1", subject: "bob"))
        try await store.saveAuthorizationCode(code("code-nobody", client: "c1", subject: nil))
        _ = try await store.consumeAuthorizationCode(code: "code-alice-spent")
        try await saveDevice(store, device: "dev-alice", user: "BCDF-GHJK", client: "c2",
                             expiresAt: now.addingTimeInterval(600), now: now)
        try await saveDevice(store, device: "dev-bob", user: "WDJB-MJHT", client: "c2",
                             expiresAt: now.addingTimeInterval(600), now: now)
        try await saveDevice(store, device: "dev-pending", user: "NPQR-STVW", client: "c2",
                             expiresAt: now.addingTimeInterval(600), now: now)
        _ = try await store.approveDeviceCode(userCode: "BCDF-GHJK", subject: "alice", now: now)
        _ = try await store.approveDeviceCode(userCode: "WDJB-MJHT", subject: "bob", now: now)
        o.control(isValid(try await store.validateAccessToken(token: "at-alice-c3")),
                  "the tokens were not stored")
        o.control(try await store.deviceCodeState(deviceCode: "dev-alice", clientId: "c2", now: now)
                  == .approved(scope: "read", subject: "alice"), "the device code was not approved")

        let changed = try await store.revokeAllTokens(forSubject: "alice")
        o.expect(changed == 7, "expected 3 access + 2 refresh + 1 code + 1 device code = 7, got \(changed)")

        for client in ["c1", "c2", "c3"] {
            o.expect(isValid(try await store.validateAccessToken(token: "at-alice-\(client)")) == false,
                     "an access token of the subject's at \(client) survived")
        }
        for client in ["c1", "c2"] {
            o.expect(try await store.getRefreshTokenInfo(token: "rt-alice-\(client)") == nil,
                     "a refresh token of the subject's at \(client) survived")
        }
        o.expect(try await store.consumeAuthorizationCode(code: "code-alice") == nil,
                 "an unspent code of the subject's still redeems")
        o.expect(try await store.deviceCodeState(deviceCode: "dev-alice", clientId: "c2", now: now) != .approved(scope: "read", subject: "alice"),
                 "an approved device code of the subject's is still redeemable")
        o.expect(try await store.markDeviceCodeRedeemed(deviceCode: "dev-alice") == false,
                 "an approved device code of the subject's could still be spent")

        o.expect(isValid(try await store.validateAccessToken(token: "at-bob")), "another subject's access token was revoked")
        o.expect(try await store.getRefreshTokenInfo(token: "rt-bob") != nil, "another subject's refresh token was revoked")
        o.expect(try await store.consumeAuthorizationCode(code: "code-bob") != nil, "another subject's code was spent")
        o.expect(try await store.deviceCodeState(deviceCode: "dev-bob", clientId: "c2", now: now)
                 == .approved(scope: "read", subject: "bob"), "another subject's device code was ended")
        o.expect(isValid(try await store.validateAccessToken(token: "at-nobody")), "a token with no subject was revoked")
        o.expect(try await store.getRefreshTokenInfo(token: "rt-nobody") != nil, "a refresh token with no subject was revoked")
        o.expect(try await store.consumeAuthorizationCode(code: "code-nobody") != nil, "a code with no subject was spent")
        o.expect(try await store.deviceCodeState(deviceCode: "dev-pending", clientId: "c2", now: now) == .pending,
                 "a pending device code, which names nobody yet, was ended")

        o.expect(try await store.revokeAllTokens(forSubject: "alice") == 0, "a second revocation changed rows")
        o.expect(try await store.revokeAllTokens(forSubject: "nobody-by-that-name") == 0,
                 "an unknown subject changed rows")
    }

    // MARK: The server's clock

    /// Two instants a wall clock cannot be near: far behind it and far ahead of it. A store that
    /// judges expiry by the machine's clock instead of by the `now` it was handed fails at least one.
    private static let clockInstants = [
        Date(timeIntervalSince1970: 1_000_000_000),
        Date(timeIntervalSince1970: 4_102_444_800)
    ]

    private static let clockMessage = "judged by the wall clock, not by the now it was given"

    private static func csrfFollowsTheClock(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        for base in clockInstants {
            let live = try await store.generateCSRFToken(
                clientId: "c1", redirectUri: "https://a/cb", expiresIn: 600, now: base)
            o.expect(try await store.validateCSRFToken(
                token: live, clientId: "c1", redirectUri: "https://a/cb", now: base.addingTimeInterval(60)).isValid,
                     "a CSRF token issued at \(base) and checked a minute later was refused: \(clockMessage)")
            let late = try await store.generateCSRFToken(
                clientId: "c1", redirectUri: "https://a/cb", expiresIn: 600, now: base)
            o.expect(try await store.validateCSRFToken(
                token: late, clientId: "c1", redirectUri: "https://a/cb", now: base.addingTimeInterval(601))
                .isValid == false,
                     "a CSRF token validated after its expiry at \(base): \(clockMessage)")
        }
    }

    private static func accessTokenFollowsTheClock(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        for (index, base) in clockInstants.enumerated() {
            let probe = "clock-\(index)"
            try await store.saveAccessToken(
                token: probe, clientId: "c1", scope: "read", expiresAt: base.addingTimeInterval(3600),
                audience: nil, keyThumbprint: nil, certificateThumbprint: nil, subject: "alice",
                grantId: nil, issuedAt: base)
            o.expect(isValid(try await store.validateAccessToken(token: probe, now: base.addingTimeInterval(60))),
                     "a token live at its own clock was refused at \(base): \(clockMessage)")
            o.expect(isValid(try await store.validateAccessToken(
                token: probe, now: base.addingTimeInterval(3601))) == false,
                     "a token past its expiry at its own clock validated at \(base): \(clockMessage)")
            let live = try await store.introspectAccessToken(token: probe, now: base.addingTimeInterval(60))
            o.expect(live.active, "a token live at its own clock introspected as inactive at \(base): \(clockMessage)")
            o.expect(live.issuedAt.map { abs($0.timeIntervalSince(base)) < 1 } == true,
                     "iat is not the issuedAt the server supplied (\(base)): the store stamped the wall clock")
            o.expect(try await store.introspectAccessToken(
                token: probe, now: base.addingTimeInterval(3601)) == IntrospectionResult.inactive,
                     "a token past its expiry at its own clock introspected as active at \(base): \(clockMessage)")
        }
    }

    private static func refreshTokenFollowsTheClock(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        for (index, base) in clockInstants.enumerated() {
            let probe = "clock-refresh-\(index)"
            try await store.saveRefreshToken(
                token: probe, clientId: "c1", scope: "read", expiresAt: base.addingTimeInterval(3600),
                subject: "alice", grantId: nil, issuedAt: base)
            o.expect(try await store.getRefreshTokenInfo(token: probe, now: base.addingTimeInterval(60)) != nil,
                     "a refresh token live at its own clock was not found at \(base): \(clockMessage)")
            o.expect(try await store.getRefreshTokenInfo(token: probe, now: base.addingTimeInterval(3601)) == nil,
                     "a refresh token past its expiry at its own clock was found at \(base): \(clockMessage)")
        }
    }

    private static func pushedRequestFollowsTheClock(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        for (index, base) in clockInstants.enumerated() {
            for (suffix, offset, expectFound) in [("live", 30.0, true), ("dead", 91.0, false)] {
                let uri = "urn:ietf:params:oauth:request_uri:clock-\(index)-\(suffix)"
                try await store.savePushedRequest(
                    requestURI: uri, clientId: "c1", redirectUri: "https://app.example.com/cb",
                    scope: "read", state: nil, codeChallenge: "ch", codeChallengeMethod: "S256",
                    expiresAt: base.addingTimeInterval(90))
                let found = try await store.consumePushedRequest(
                    requestURI: uri, clientId: "c1", now: base.addingTimeInterval(offset)) != nil
                o.expect(found == expectFound,
                         "a pushed request \(expectFound ? "live" : "past its expiry") at its own clock was "
                         + "\(found ? "consumed" : "refused") at \(base): \(clockMessage)")
            }
        }
    }

    // MARK: Refresh tokens

    private static func refreshLookup(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        let expiry = future
        try await store.saveRefreshToken(token: "rt", clientId: "c1", scope: "read", expiresAt: expiry, subject: "alice")
        try await store.saveRefreshToken(token: "anon", clientId: "c1", scope: nil, expiresAt: expiry, subject: nil)
        try await store.saveRefreshToken(token: "old", clientId: "c1", scope: "read", expiresAt: past, subject: "alice")
        guard let info = try await store.getRefreshTokenInfo(token: "rt") else {
            o.fail("a live refresh token was not found")
            return
        }
        o.expect(info.clientId == "c1" && info.scope == "read", "client or scope differs")
        o.expect(info.subject == "alice", "the subject was lost")
        o.expect(abs(info.expiresAt.timeIntervalSince(expiry)) < 0.001, "expiry differs")
        let anon = try await store.getRefreshTokenInfo(token: "anon")
        o.expect(anon != nil && anon?.subject == nil && anon?.scope == nil,
                 "a refresh token saved with no subject or scope gained one, or was not found")
        o.expect(try await store.getRefreshTokenInfo(token: "old") == nil, "an expired refresh token was found")
        o.expect(try await store.getRefreshTokenInfo(token: "never-issued") == nil, "an unknown refresh token was found")
    }

    // MARK: Introspection

    private static func introspectActive(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        let before = Date()
        let expiry = future
        try await store.saveAccessToken(
            token: "live", clientId: "c1", scope: "read write", expiresAt: expiry, audience: resource,
            keyThumbprint: nil, certificateThumbprint: nil, subject: "alice")
        try await store.saveAccessToken(
            token: "anon", clientId: "c1", scope: nil, expiresAt: expiry, audience: nil,
            keyThumbprint: nil, certificateThumbprint: nil, subject: nil)
        let after = Date()
        let result = try await store.introspectAccessToken(token: "live")
        o.expect(result.active, "a live token introspected as inactive")
        o.expect(result.scope == "read write", "scope differs (RFC 7662 §2.2 scope)")
        o.expect(result.clientId == "c1", "client_id differs")
        o.expect(result.subject == "alice", "sub differs")
        o.expect(result.audience == [resource?.absoluteString ?? ""], "aud differs (RFC 8707)")
        o.expect(result.expiry.map { abs($0.timeIntervalSince(expiry)) < 0.001 } == true, "exp differs")
        o.expect(result.issuedAt.map { $0 >= before.addingTimeInterval(-1) && $0 <= after.addingTimeInterval(1) } == true,
                 "iat is not the time the token was saved")
        let anon = try await store.introspectAccessToken(token: "anon")
        o.expect(anon.active && anon.subject == nil && anon.audience == nil && anon.scope == nil,
                 "a token saved with no subject, audience or scope reported one")
    }

    private static func introspectDead(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        for (name, expiry) in [("live", future), ("revoked", future), ("expired", past)] {
            try await store.saveAccessToken(
                token: name, clientId: "c1", scope: "read", expiresAt: expiry,
                audience: resource, keyThumbprint: nil, certificateThumbprint: nil, subject: "alice")
        }
        try await store.revokeAccessToken(token: "revoked")
        o.control(try await store.introspectAccessToken(token: "live").active, "a live token was not active")
        // RFC 7662 §2.2: an inactive response carries `active: false` and nothing else, so the
        // three cases are indistinguishable.
        for name in ["revoked", "expired", "never-issued"] {
            o.expect(try await store.introspectAccessToken(token: name) == IntrospectionResult.inactive,
                     "the \(name) token did not introspect as exactly {active: false}")
        }
    }

    // MARK: Device codes (RFC 8628)

    private static func deviceUserCodeLookup(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        let now = Date()
        try await saveDevice(store, expiresAt: now.addingTimeInterval(600), now: now)
        for typed in ["BCDF-GHJK", "bcdf-ghjk", "bcdfghjk", "BCDF GHJK"] {
            let found = try await store.pendingDeviceCode(userCode: typed, now: now)
            o.expect(found?.clientId == "c1" && found?.scope == "read",
                     "the user code typed as \"\(typed)\" was not found with its client and scope (§6.1)")
        }
        o.expect(try await store.pendingDeviceCode(userCode: "BCDF-GHJL", now: now) == nil, "a wrong code was found")
        o.expect(try await store.pendingDeviceCode(userCode: userCode, now: now.addingTimeInterval(601)) == nil,
                 "an expired code was found")
        o.expect(try await store.approveDeviceCode(userCode: userCode, subject: "alice", now: now),
                 "the code could not be approved")
        o.expect(try await store.pendingDeviceCode(userCode: userCode, now: now) == nil,
                 "an answered code was still pending")
    }

    private static func deviceApprovalIsOnce(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        let now = Date()
        try await saveDevice(store, expiresAt: now.addingTimeInterval(600), now: now)
        o.control(try await store.deviceCodeState(deviceCode: "dev-1", clientId: "c1", now: now) == .pending,
                  "a new device code was not pending")
        o.expect(try await store.approveDeviceCode(userCode: "bcdf ghjk", subject: "alice", now: now),
                 "a pending code was not approved")
        o.expect(try await store.deviceCodeState(deviceCode: "dev-1", clientId: "c1", now: now)
                 == .approved(scope: "read", subject: "alice"),
                 "approval did not record the approver and scope")
        o.expect(try await store.approveDeviceCode(userCode: userCode, subject: "mallory", now: now) == false,
                 "an approved code was approved again")
        o.expect(try await store.deviceCodeState(deviceCode: "dev-1", clientId: "c1", now: now)
                 == .approved(scope: "read", subject: "alice"),
                 "a second approval rewrote whose session the device collects")
        o.expect(try await store.approveDeviceCode(userCode: "ZZZZ-ZZZZ", subject: "alice", now: now) == false,
                 "an unknown user code was approved")
    }

    private static func deviceDenial(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        let now = Date()
        try await saveDevice(store, expiresAt: now.addingTimeInterval(600), now: now)
        o.control(try await store.deviceCodeState(deviceCode: "dev-1", clientId: "c1", now: now) == .pending,
                  "a new device code was not pending")
        o.expect(try await store.denyDeviceCode(userCode: userCode, subject: "alice", now: now), "denial failed")
        o.expect(try await store.deviceCodeState(deviceCode: "dev-1", clientId: "c1", now: now) == .denied,
                 "a denied code did not report denied (§3.5 access_denied)")
        o.expect(try await store.approveDeviceCode(userCode: userCode, subject: "alice", now: now) == false,
                 "a denied code was approved")
        o.expect(try await store.denyDeviceCode(userCode: userCode, subject: "alice", now: now) == false,
                 "a denied code was denied again")
    }

    private static func deviceOwnership(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        let now = Date()
        try await saveDevice(store, expiresAt: now.addingTimeInterval(600), now: now)
        _ = try await store.approveDeviceCode(userCode: userCode, subject: "alice", now: now)
        o.control(try await store.deviceCodeState(deviceCode: "dev-1", clientId: "c1", now: now)
                  == .approved(scope: "read", subject: "alice"), "the owner could not see its approved code")
        o.expect(try await store.deviceCodeState(deviceCode: "dev-1", clientId: "c2", now: now) == .unknown,
                 "another client saw someone else's device code")
        o.expect(try await store.deviceCodeState(deviceCode: "never-issued", clientId: "c1", now: now) == .unknown,
                 "an unknown device code was not unknown")
        o.expect(try await store.markDeviceCodeRedeemed(deviceCode: "never-issued") == false,
                 "an unknown device code was redeemed")
    }

    private static func deviceExpiry(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        let now = Date()
        let expiry = now.addingTimeInterval(600)
        try await saveDevice(store, expiresAt: expiry, now: now)
        o.control(try await store.deviceCodeState(deviceCode: "dev-1", clientId: "c1", now: now) == .pending,
                  "a new device code was not pending")
        let late = expiry.addingTimeInterval(1)
        o.expect(try await store.deviceCodeState(deviceCode: "dev-1", clientId: "c1", now: late) == .expired,
                 "a device code past its expiry was not expired (§3.5 expired_token)")
        o.expect(try await store.approveDeviceCode(userCode: userCode, subject: "alice", now: late) == false,
                 "an expired code was approved")
        o.expect(try await store.denyDeviceCode(userCode: userCode, subject: "alice", now: late) == false,
                 "an expired code was denied")
    }

    private static func deviceRedemptionIsOnce(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        let now = Date()
        try await saveDevice(store, expiresAt: now.addingTimeInterval(600), now: now)
        _ = try await store.approveDeviceCode(userCode: userCode, subject: "alice", now: now)
        let winners = try await withThrowingTaskGroup(of: Bool.self) { group in
            for _ in 0..<24 {
                group.addTask { try await store.markDeviceCodeRedeemed(deviceCode: "dev-1") }
            }
            var count = 0
            for try await won in group where won { count += 1 }
            return count
        }
        o.expect(winners == 1, "\(winners) of 24 concurrent redemptions spent the code; exactly 1 should")
        o.expect(try await store.deviceCodeState(deviceCode: "dev-1", clientId: "c1", now: now) == .alreadyRedeemed,
                 "a redeemed code did not report alreadyRedeemed")
    }

    private static func devicePollPacing(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        let start = Date()
        try await saveDevice(store, expiresAt: start.addingTimeInterval(3600), interval: 5, now: start)
        // §3.5: a poll sooner than the interval is slow_down, and the interval grows by 5 seconds
        // "for this and all subsequent requests". Offsets are from `start`, in seconds.
        let polls: [(offset: TimeInterval, tooSoon: Bool)] = [
            (0, false),    // the first poll is never too soon
            (6, false),    // 6 >= 5
            (7, true),     // 1 < 5: slow_down; interval becomes 10
            (16, true),    // 9 < 10: slow_down; interval becomes 15
            (32, false)    // 16 >= 15
        ]
        for poll in polls {
            let got = try await store.pacePendingPoll(
                deviceCode: "dev-1", now: start.addingTimeInterval(poll.offset))
            o.expect(got == poll.tooSoon, "the poll at +\(poll.offset)s answered tooSoon=\(got), expected \(poll.tooSoon)")
        }
        o.expect(try await store.pacePendingPoll(deviceCode: "never-issued", now: start) == false,
                 "polling an unknown device code was reported too soon")
    }

    // MARK: Pushed requests (RFC 9126)

    private static func pushedRequest(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        func push(_ uri: String, client: String = "c1", expiresAt: Date = future) async throws {
            try await store.savePushedRequest(
                requestURI: uri, clientId: client, redirectUri: "https://app.example.com/cb",
                scope: "read", state: "xyz", codeChallenge: "ch", codeChallengeMethod: "S256",
                expiresAt: expiresAt)
        }
        try await push("urn:ietf:params:oauth:request_uri:live")
        try await push("urn:ietf:params:oauth:request_uri:dead", expiresAt: past)
        try await push("urn:ietf:params:oauth:request_uri:theirs")

        // §2.2 and RFC 9126 §4: the reference is one-time use and bound to the pushing client.
        let stranger = try await store.consumePushedRequest(
            requestURI: "urn:ietf:params:oauth:request_uri:theirs", clientId: "c2")
        o.expect(stranger == nil, "another client consumed a pushed request")
        let mine = try await store.consumePushedRequest(
            requestURI: "urn:ietf:params:oauth:request_uri:live", clientId: "c1")
        let expected = PushedAuthorizationRequest(
            redirectUri: "https://app.example.com/cb", scope: "read", state: "xyz",
            codeChallenge: "ch", codeChallengeMethod: "S256")
        o.control(mine == expected, "a live pushed request was not consumed intact")
        o.expect(try await store.consumePushedRequest(
            requestURI: "urn:ietf:params:oauth:request_uri:live", clientId: "c1") == nil,
                 "a pushed request was consumed twice")
        o.expect(try await store.consumePushedRequest(
            requestURI: "urn:ietf:params:oauth:request_uri:dead", clientId: "c1") == nil,
                 "an expired pushed request was consumed")
        o.expect(try await store.consumePushedRequest(
            requestURI: "urn:ietf:params:oauth:request_uri:theirs", clientId: "c1") != nil,
                 "a refused attempt by another client spent the pushed request")
        o.expect(try await store.consumePushedRequest(requestURI: "never-issued", clientId: "c1") == nil,
                 "an unknown reference was consumed")
    }

    // MARK: DPoP proof identifiers (RFC 9449 §11.1)

    private static func proofClaimedOnce(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let window = start.addingTimeInterval(300)
        o.control(try await store.claimProofIdentifier("jti-a", expiresAt: window),
                  "a fresh proof identifier was not claimed")
        o.expect(try await store.claimProofIdentifier("jti-a", expiresAt: window) == false,
                 "a replayed proof identifier was claimed again")
        o.expect(try await store.claimProofIdentifier("jti-b", expiresAt: window),
                 "a different proof identifier was refused")
        o.expect(try await store.sweepExpiredProofIdentifiers(now: start.addingTimeInterval(299)) == 0,
                 "an identifier inside its window was swept")
        o.expect(try await store.claimProofIdentifier("jti-a", expiresAt: window) == false,
                 "an identifier inside its window was claimable again")
        o.expect(try await store.sweepExpiredProofIdentifiers(now: start.addingTimeInterval(301)) == 2,
                 "identifiers past their window were not both swept")
        o.expect(try await store.claimProofIdentifier("jti-a", expiresAt: start.addingTimeInterval(900)),
                 "an identifier past its swept window could not be claimed again")
    }

    private static func proofTableIsBounded(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        let expiry = future
        for index in 0..<2 {
            o.control(try await store.claimProofIdentifier("cap-\(index)", expiresAt: expiry, maximumTracked: 2),
                      "an identifier was refused below the cap")
        }
        // Read off the task's result rather than caught, as `run` does: the throw is the answer.
        let atCap = await Task {
            try await store.claimProofIdentifier("cap-2", expiresAt: expiry, maximumTracked: 2)
        }.result
        var refused = false
        if case .failure(let error) = atCap, case OAuthError.temporarilyUnavailable = error { refused = true }
        o.expect(refused, "a new identifier at the cap was not refused as temporarily unavailable")
        o.expect(try await store.claimProofIdentifier("cap-0", expiresAt: expiry, maximumTracked: 2) == false,
                 "a held identifier at the cap was not reported as a replay")
        o.expect(try await store.sweepExpiredProofIdentifiers(now: Date()) == 0,
                 "a live identifier was dropped to make room")
    }

    private static func dpopBinding(_ store: any OAuthProviderStorage, _ o: inout Observation) async throws {
        o.control(await store.supportsDPoPBinding, "the store does not say it records DPoP bindings")
        let thumbprint = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
        try await store.saveRefreshToken(
            token: "bound-1", clientId: "c1", scope: "read", expiresAt: future, subject: "u1",
            grantId: "g1", issuedAt: Date(), keyThumbprint: thumbprint)
        o.expect(try await store.getRefreshTokenInfo(token: "bound-1")?.keyThumbprint == thumbprint,
                 "a refresh token's binding was not returned by lookup")
        let claim = try await store.rotateRefreshToken(
            token: "bound-1", clientId: "c1", defaultGrantId: "g", successor: "bound-2",
            gracePeriod: 0, now: Date())
        if case .claimed(let info) = claim {
            o.expect(info.keyThumbprint == thumbprint, "a claimed refresh token did not report its binding")
        } else {
            o.fail("a bound refresh token was not claimed for rotation")
        }
        o.expect(try await store.getRefreshTokenInfo(token: "bound-2")?.keyThumbprint == thumbprint,
                 "a rotated successor did not keep the predecessor's binding")
        try await store.saveRefreshToken(
            token: "plain-1", clientId: "c1", scope: "read", expiresAt: future, subject: "u1")
        o.expect(try await store.getRefreshTokenInfo(token: "plain-1")?.keyThumbprint == nil,
                 "an unbound refresh token came back bound")
        try await store.saveAccessToken(
            token: "at-bound", clientId: "c1", scope: "read", expiresAt: future, audience: nil,
            keyThumbprint: thumbprint, certificateThumbprint: nil, subject: "u1")
        try await store.saveClient(RegisteredClient(
            clientId: "dpop-client", clientSecret: nil, clientName: "App",
            redirectUris: ["https://app.example.com/cb"], grantTypes: ["authorization_code"],
            tokenEndpointAuthMethod: "none", registrationDate: Date(timeIntervalSince1970: 1_700_000_000),
            dpopBoundAccessTokens: true))
        o.expect(try await store.getClient(clientId: "dpop-client")?.dpopBoundAccessTokens == true,
                 "a client's dpop_bound_access_tokens flag was not returned")
        let introspected = try await store.introspectAccessToken(token: "at-bound")
        o.expect(introspected.confirmation?.keyThumbprint == thumbprint && introspected.tokenType == "DPoP",
                 "a bound access token did not introspect with cnf.jkt and token_type DPoP")
        try await codeBinding(store, thumbprint: thumbprint, &o)
    }

    /// RFC 9449 section 10: a store that says it keeps a code's key must return it; one that does
    /// not must refuse to take it on a pushed request rather than drop it.
    private static func codeBinding(
        _ store: any OAuthProviderStorage, thumbprint: String, _ o: inout Observation
    ) async throws {
        let uri = "urn:ietf:params:oauth:request_uri:bound"
        func push() async throws {
            try await store.savePushedRequest(
                requestURI: uri, clientId: "c1", redirectUri: "https://app.example.com/cb",
                scope: nil, state: nil, codeChallenge: nil, codeChallengeMethod: nil,
                dpopJkt: thumbprint, expiresAt: future)
        }
        guard await store.supportsCodeBinding else {
            // Read off the task's result rather than caught: the throw is the answer.
            let attempt = await Task { try await push() }.result
            var refused = false
            if case .failure = attempt { refused = true }
            o.expect(refused, "a store without code binding accepted a pushed request's key and dropped it")
            return
        }
        try await store.saveAuthorizationCode(AuthorizationCode(
            code: "code-bound", clientId: "c1", redirectUri: "https://app.example.com/cb",
            scope: nil, codeChallenge: nil, codeChallengeMethod: nil, expiresAt: future,
            createdAt: Date(), dpopJkt: thumbprint))
        o.expect(try await store.consumeAuthorizationCode(code: "code-bound")?.dpopJkt == thumbprint,
                 "a code's dpop_jkt was not returned")
        try await push()
        o.expect(try await store.consumePushedRequest(requestURI: uri, clientId: "c1")?.dpopJkt == thumbprint,
                 "a pushed request's dpop_jkt was not returned")
    }

    private static func proofClaimIsAtomic(
        _ store: any OAuthProviderStorage, _ o: inout Observation
    ) async throws {
        let expiry = future
        let winners = try await withThrowingTaskGroup(of: Bool.self) { group in
            for _ in 0..<24 {
                group.addTask { try await store.claimProofIdentifier("jti-race", expiresAt: expiry) }
            }
            var count = 0
            for try await won in group where won { count += 1 }
            return count
        }
        o.expect(winners == 1, "\(winners) of 24 concurrent claims succeeded; exactly 1 should")
    }
}
