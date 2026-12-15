import Foundation
import SwiftOAuthCore
import SwiftOAuthProvider

/// A faithful store that predates the server's clock: every original requirement forwarded to the
/// in-memory store, and none of the `now:` and `issuedAt:` ones implemented, so the protocol's
/// defaults, which ignore the clock and call the originals, are what answer them.
///
/// It is what a store written against 1.0.0-beta.18 is, and the subject of the conformance suite's
/// clock requirements: correct in every respect but the one they check.
actor WallClockStore: OAuthProviderStorage {
    private let inner = InMemoryOAuthStorage()

    func saveClient(_ client: RegisteredClient) async throws { try await inner.saveClient(client) }
    func getClient(clientId: String) async throws -> RegisteredClient? { try await inner.getClient(clientId: clientId) }
    func clientSecretMatches(clientId: String, presented: String) async throws -> Bool {
        try await inner.clientSecretMatches(clientId: clientId, presented: presented)
    }
    func deleteClient(clientId: String) async throws { try await inner.deleteClient(clientId: clientId) }
    func saveAuthorizationCode(_ code: AuthorizationCode) async throws { try await inner.saveAuthorizationCode(code) }
    func consumeAuthorizationCode(code: String) async throws -> AuthorizationCode? {
        try await inner.consumeAuthorizationCode(code: code)
    }
    func generateCSRFToken(clientId: String, redirectUri: String, expiresIn: TimeInterval) async throws -> String {
        try await inner.generateCSRFToken(clientId: clientId, redirectUri: redirectUri, expiresIn: expiresIn)
    }
    func validateCSRFToken(token: String, clientId: String, redirectUri: String) async throws -> CSRFValidationResult {
        try await inner.validateCSRFToken(token: token, clientId: clientId, redirectUri: redirectUri)
    }
    func saveAccessToken(
        token: String, clientId: String, scope: String?, expiresAt: Date, audience: URL?,
        keyThumbprint: String?, certificateThumbprint: String?, subject: String?, grantId: String?
    ) async throws {
        try await inner.saveAccessToken(
            token: token, clientId: clientId, scope: scope, expiresAt: expiresAt, audience: audience,
            keyThumbprint: keyThumbprint, certificateThumbprint: certificateThumbprint,
            subject: subject, grantId: grantId)
    }
    func validateAccessToken(token: String) async throws -> TokenValidationResult {
        try await inner.validateAccessToken(token: token)
    }
    func introspectAccessToken(token: String) async throws -> IntrospectionResult {
        try await inner.introspectAccessToken(token: token)
    }
    func revokeAccessToken(token: String) async throws { try await inner.revokeAccessToken(token: token) }
    func revokeAllTokensForClient(clientId: String) async throws {
        try await inner.revokeAllTokensForClient(clientId: clientId)
    }
    func revokeAllTokens(forSubject subject: String) async throws -> Int {
        try await inner.revokeAllTokens(forSubject: subject)
    }
    func saveRefreshToken(
        token: String, clientId: String, scope: String?, expiresAt: Date, subject: String?, grantId: String?
    ) async throws {
        try await inner.saveRefreshToken(
            token: token, clientId: clientId, scope: scope, expiresAt: expiresAt,
            subject: subject, grantId: grantId)
    }
    func getRefreshTokenInfo(token: String) async throws -> RefreshTokenInfo? {
        try await inner.getRefreshTokenInfo(token: token)
    }
    func revokeRefreshToken(token: String, clientId: String) async throws -> Int {
        try await inner.revokeRefreshToken(token: token, clientId: clientId)
    }
    func revokeGrant(grantId: String) async throws -> Int { try await inner.revokeGrant(grantId: grantId) }
    func claimRefreshToken(
        token: String, clientId: String, defaultGrantId: String, now: Date
    ) async throws -> RefreshTokenClaim {
        try await inner.claimRefreshToken(
            token: token, clientId: clientId, defaultGrantId: defaultGrantId, now: now)
    }
    func rotateRefreshToken(
        token: String, clientId: String, defaultGrantId: String, successor: String,
        gracePeriod: TimeInterval, now: Date
    ) async throws -> RefreshTokenClaim {
        // Through the protocol, not the concrete type. From an async context `inner.rotateRefreshToken`
        // resolves to the protocol's async default, which has no grace window, and not to the
        // store's own synchronous implementation that the protocol's witness table holds.
        let store: any OAuthProviderStorage = inner
        return try await store.rotateRefreshToken(
            token: token, clientId: clientId, defaultGrantId: defaultGrantId, successor: successor,
            gracePeriod: gracePeriod, now: now)
    }
    func saveDeviceCode(
        deviceCode: String, userCode: String, clientId: String, scope: String?, expiresAt: Date,
        interval: TimeInterval, now: Date
    ) async throws {
        try await inner.saveDeviceCode(
            deviceCode: deviceCode, userCode: userCode, clientId: clientId, scope: scope,
            expiresAt: expiresAt, interval: interval, now: now)
    }
    func approveDeviceCode(userCode: String, subject: String, now: Date) async throws -> Bool {
        try await inner.approveDeviceCode(userCode: userCode, subject: subject, now: now)
    }
    func denyDeviceCode(userCode: String, subject: String, now: Date) async throws -> Bool {
        try await inner.denyDeviceCode(userCode: userCode, subject: subject, now: now)
    }
    func pendingDeviceCode(userCode: String, now: Date) async throws -> (clientId: String, scope: String?)? {
        try await inner.pendingDeviceCode(userCode: userCode, now: now)
    }
    func pacePendingPoll(deviceCode: String, now: Date) async throws -> Bool {
        try await inner.pacePendingPoll(deviceCode: deviceCode, now: now)
    }
    func deviceCodeState(deviceCode: String, clientId: String, now: Date) async throws -> DeviceCodeState {
        try await inner.deviceCodeState(deviceCode: deviceCode, clientId: clientId, now: now)
    }
    func markDeviceCodeRedeemed(deviceCode: String) async throws -> Bool {
        try await inner.markDeviceCodeRedeemed(deviceCode: deviceCode)
    }
    func savePushedRequest(
        requestURI: String, clientId: String, redirectUri: String, scope: String?, state: String?,
        codeChallenge: String?, codeChallengeMethod: String?, expiresAt: Date
    ) async throws {
        try await inner.savePushedRequest(
            requestURI: requestURI, clientId: clientId, redirectUri: redirectUri, scope: scope,
            state: state, codeChallenge: codeChallenge, codeChallengeMethod: codeChallengeMethod,
            expiresAt: expiresAt)
    }
    func consumePushedRequest(requestURI: String, clientId: String) async throws -> PushedAuthorizationRequest? {
        try await inner.consumePushedRequest(requestURI: requestURI, clientId: clientId)
    }
    func claimProofIdentifier(_ identifier: String, expiresAt: Date) async throws -> Bool {
        try await inner.claimProofIdentifier(identifier, expiresAt: expiresAt)
    }
    // The DPoP requirements are forwarded as the clock ones are not: this store is faithful to the
    // inner one in everything except the clock, so the conformance suite must fail it on the
    // clock requirements only. Without these three it would take the protocol defaults, which
    // refuse a binding and ignore the row cap, and fail two requirements that are not its fault.
    func saveRefreshToken(
        token: String, clientId: String, scope: String?, expiresAt: Date, subject: String?,
        grantId: String?, issuedAt: Date, keyThumbprint: String?
    ) async throws {
        // Through the protocol type: from an async context a call on the concrete
        // `InMemoryOAuthStorage` resolves to the protocol's default, which refuses a binding.
        let store: any OAuthProviderStorage = inner
        try await store.saveRefreshToken(
            token: token, clientId: clientId, scope: scope, expiresAt: expiresAt, subject: subject,
            grantId: grantId, issuedAt: issuedAt, keyThumbprint: keyThumbprint)
    }
    var supportsDPoPBinding: Bool {
        get async {
            let store: any OAuthProviderStorage = inner
            return await store.supportsDPoPBinding
        }
    }
    func claimProofIdentifier(
        _ identifier: String, expiresAt: Date, maximumTracked: Int
    ) async throws -> Bool {
        let store: any OAuthProviderStorage = inner
        return try await store.claimProofIdentifier(
            identifier, expiresAt: expiresAt, maximumTracked: maximumTracked)
    }
    func sweepExpiredProofIdentifiers(now: Date) async throws -> Int {
        try await inner.sweepExpiredProofIdentifiers(now: now)
    }
}
