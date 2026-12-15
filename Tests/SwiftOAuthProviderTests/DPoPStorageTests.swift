import Foundation
import Testing
import SwiftOAuthCore
@testable import SwiftOAuthProvider

/// What a store must hold for DPoP-bound refresh tokens, the client flag, introspection of a
/// bound token, and the bounded replay table (RFC 9449 sections 5, 6.2 and 11.1).
@Suite("DPoP storage")
struct DPoPStorageTests {

    private let thumbprint = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
    private let later = Date().addingTimeInterval(3600)

    @Test("Both shipped stores can record a key binding", arguments: StoreKind.allCases)
    func shippedStoresSupportBinding(store kind: StoreKind) async throws {
        let store = try kind.makeStore()
        #expect(await store.supportsDPoPBinding)
    }

    @Test("A refresh token's key binding is read back", arguments: StoreKind.allCases)
    func refreshBindingRoundTrips(store kind: StoreKind) async throws {
        let store = try kind.makeStore()
        try await store.saveRefreshToken(
            token: "rt-bound", clientId: "app", scope: "read", expiresAt: later, subject: "alice",
            grantId: "g1", issuedAt: Date(), keyThumbprint: thumbprint)
        try await store.saveRefreshToken(
            token: "rt-plain", clientId: "app", scope: "read", expiresAt: later, subject: "alice")

        #expect(try await store.getRefreshTokenInfo(token: "rt-bound")?.keyThumbprint == thumbprint)
        #expect(try await store.getRefreshTokenInfo(token: "rt-plain")?.keyThumbprint == nil)
    }

    @Test("Claiming a bound refresh token reports its binding", arguments: StoreKind.allCases)
    func claimReportsBinding(store kind: StoreKind) async throws {
        let store = try kind.makeStore()
        try await store.saveRefreshToken(
            token: "rt", clientId: "app", scope: "read", expiresAt: later, subject: "alice",
            grantId: "g1", issuedAt: Date(), keyThumbprint: thumbprint)
        let claim = try await store.claimRefreshToken(
            token: "rt", clientId: "app", defaultGrantId: "g", now: Date())
        guard case .claimed(let info) = claim else {
            Issue.record("expected a claim, got \(claim)")
            return
        }
        #expect(info.keyThumbprint == thumbprint)
    }

    @Test("A rotated successor carries the predecessor's binding", arguments: StoreKind.allCases)
    func rotationKeepsBinding(store kind: StoreKind) async throws {
        let store = try kind.makeStore()
        try await store.saveRefreshToken(
            token: "rt-1", clientId: "app", scope: "read", expiresAt: later, subject: "alice",
            grantId: "g1", issuedAt: Date(), keyThumbprint: thumbprint)
        _ = try await store.rotateRefreshToken(
            token: "rt-1", clientId: "app", defaultGrantId: "g", successor: "rt-2",
            gracePeriod: 0, now: Date())
        #expect(try await store.getRefreshTokenInfo(token: "rt-2")?.keyThumbprint == thumbprint)
    }

    @Test("A grace-window regrant also carries the binding", arguments: StoreKind.allCases)
    func regrantKeepsBinding(store kind: StoreKind) async throws {
        let store = try kind.makeStore()
        let start = Date()
        try await store.saveRefreshToken(
            token: "rt-1", clientId: "app", scope: "read", expiresAt: later, subject: "alice",
            grantId: "g1", issuedAt: start, keyThumbprint: thumbprint)
        _ = try await store.rotateRefreshToken(
            token: "rt-1", clientId: "app", defaultGrantId: "g", successor: "rt-2",
            gracePeriod: 30, now: start)
        let again = try await store.rotateRefreshToken(
            token: "rt-1", clientId: "app", defaultGrantId: "g", successor: "rt-3",
            gracePeriod: 30, now: start.addingTimeInterval(5))
        guard case .regranted(let info) = again else {
            Issue.record("expected a regrant, got \(again)")
            return
        }
        #expect(info.keyThumbprint == thumbprint)
        #expect(try await store.getRefreshTokenInfo(token: "rt-3")?.keyThumbprint == thumbprint)
    }

    @Test("A bound access token introspects with cnf.jkt and token_type DPoP; an unbound one with neither",
          arguments: StoreKind.allCases)
    func introspectionReportsBinding(store kind: StoreKind) async throws {
        let store = try kind.makeStore()
        try await store.saveAccessToken(
            token: "at-bound", clientId: "app", scope: "read", expiresAt: later, audience: nil,
            keyThumbprint: thumbprint, certificateThumbprint: nil, subject: "alice")
        try await store.saveAccessToken(
            token: "at-plain", clientId: "app", scope: "read", expiresAt: later, audience: nil,
            keyThumbprint: nil, certificateThumbprint: nil, subject: "alice")

        let bound = try await store.introspectAccessToken(token: "at-bound")
        #expect(bound.confirmation?.keyThumbprint == thumbprint)
        #expect(bound.tokenType == "DPoP")
        let plain = try await store.introspectAccessToken(token: "at-plain")
        #expect(plain.confirmation == nil)
        #expect(plain.tokenType == nil)
    }

    @Test("The client's dpop_bound_access_tokens flag round-trips", arguments: StoreKind.allCases)
    func clientFlagRoundTrips(store kind: StoreKind) async throws {
        let store = try kind.makeStore()
        for flag in [true, false] {
            let id = "client-\(flag)"
            try await store.saveClient(RegisteredClient(
                clientId: id, clientSecret: nil, clientName: "App",
                redirectUris: ["https://app.example.com/cb"], grantTypes: ["authorization_code"],
                tokenEndpointAuthMethod: "none", registrationDate: Date(timeIntervalSince1970: 1_700_000_000),
                dpopBoundAccessTokens: flag))
            #expect(try await store.getClient(clientId: id)?.dpopBoundAccessTokens == flag)
        }
    }

    // MARK: Bounded replay table

    @Test("At the row cap a new proof identifier is refused as temporarily unavailable",
          arguments: StoreKind.allCases)
    func rowCap(store kind: StoreKind) async throws {
        let store = try kind.makeStore()
        let expiry = Date().addingTimeInterval(300)
        for index in 0..<3 {
            #expect(try await store.claimProofIdentifier("j\(index)", expiresAt: expiry, maximumTracked: 3))
        }
        do {
            _ = try await store.claimProofIdentifier("j3", expiresAt: expiry, maximumTracked: 3)
            Issue.record("a fourth identifier was claimed at a cap of three")
        } catch OAuthError.temporarilyUnavailable {
            // expected
        }
        // A replay of one already held is still a replay, not a capacity error.
        #expect(try await store.claimProofIdentifier("j0", expiresAt: expiry, maximumTracked: 3) == false)
        // Nothing was evicted to make room: the table still holds exactly the three.
        #expect(try await store.sweepExpiredProofIdentifiers(now: Date()) == 0)
        #expect(try await store.sweepExpiredProofIdentifiers(now: expiry.addingTimeInterval(1)) == 3)
        #expect(try await store.claimProofIdentifier("j3", expiresAt: expiry, maximumTracked: 3))
    }

    // MARK: A store that implements none of it

    @Test("A store that cannot record a binding says so, and its default refuses to drop one")
    func defaultsRefuse() async throws {
        let store = DefaultsOnlyStore()
        #expect(await store.supportsDPoPBinding == false)
        do {
            try await store.saveRefreshToken(
                token: "rt", clientId: "app", scope: nil, expiresAt: later, subject: nil,
                grantId: nil, issuedAt: Date(), keyThumbprint: thumbprint)
            Issue.record("a binding was silently dropped")
        } catch {
            // expected: values recorded and never read back are this package's worst failure
        }
        // An unbound save is the older call, unaffected.
        try await store.saveRefreshToken(
            token: "rt", clientId: "app", scope: nil, expiresAt: later, subject: nil,
            grantId: nil, issuedAt: Date(), keyThumbprint: nil)
        #expect(await store.savedUnbound == 1)
    }
}

/// A store written before DPoP binding: it implements only what the protocol required then.
actor DefaultsOnlyStore: OAuthProviderStorage {
    private(set) var savedUnbound = 0
    func saveClient(_ client: RegisteredClient) throws {}
    func getClient(clientId: String) throws -> RegisteredClient? { nil }
    func clientSecretMatches(clientId: String, presented: String) throws -> Bool { false }
    func deleteClient(clientId: String) throws {}
    func saveAuthorizationCode(_ code: AuthorizationCode) throws {}
    func consumeAuthorizationCode(code: String) throws -> AuthorizationCode? { nil }
    func generateCSRFToken(clientId: String, redirectUri: String, expiresIn: TimeInterval) throws -> String { "" }
    func validateCSRFToken(token: String, clientId: String, redirectUri: String) throws -> CSRFValidationResult {
        CSRFValidationResult(isValid: false, error: "refused")
    }
    func saveAccessToken(
        token: String, clientId: String, scope: String?, expiresAt: Date, audience: URL?,
        keyThumbprint: String?, certificateThumbprint: String?, subject: String?, grantId: String?
    ) throws {}
    func validateAccessToken(token: String) throws -> TokenValidationResult { .invalid(reason: "refused") }
    func introspectAccessToken(token: String) throws -> IntrospectionResult { .inactive }
    func revokeAccessToken(token: String) throws {}
    func revokeAllTokensForClient(clientId: String) throws {}
    func revokeAllTokens(forSubject subject: String) throws -> Int { 0 }
    func saveRefreshToken(
        token: String, clientId: String, scope: String?, expiresAt: Date, subject: String?, grantId: String?
    ) throws { savedUnbound += 1 }
    func getRefreshTokenInfo(token: String) throws -> RefreshTokenInfo? { nil }
    func revokeRefreshToken(token: String, clientId: String) throws -> Int { 0 }
    func revokeGrant(grantId: String) throws -> Int { 0 }
    func claimRefreshToken(
        token: String, clientId: String, defaultGrantId: String, now: Date
    ) throws -> RefreshTokenClaim { .unusable }
    func saveDeviceCode(
        deviceCode: String, userCode: String, clientId: String, scope: String?, expiresAt: Date,
        interval: TimeInterval, now: Date
    ) throws {}
    func approveDeviceCode(userCode: String, subject: String, now: Date) throws -> Bool { false }
    func denyDeviceCode(userCode: String, subject: String, now: Date) throws -> Bool { false }
    func pendingDeviceCode(userCode: String, now: Date) throws -> (clientId: String, scope: String?)? { nil }
    func pacePendingPoll(deviceCode: String, now: Date) throws -> Bool { false }
    func deviceCodeState(deviceCode: String, clientId: String, now: Date) throws -> DeviceCodeState { .unknown }
    func markDeviceCodeRedeemed(deviceCode: String) throws -> Bool { false }
    func savePushedRequest(
        requestURI: String, clientId: String, redirectUri: String, scope: String?, state: String?,
        codeChallenge: String?, codeChallengeMethod: String?, expiresAt: Date
    ) throws {}
    func consumePushedRequest(requestURI: String, clientId: String) throws -> PushedAuthorizationRequest? { nil }
    func claimProofIdentifier(_ identifier: String, expiresAt: Date) throws -> Bool { false }
    func sweepExpiredProofIdentifiers(now: Date) throws -> Int { 0 }
}
