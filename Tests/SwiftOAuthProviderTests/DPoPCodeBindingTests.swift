import Foundation
import Testing
import CSQLite
import SwiftSigning
import SwiftSigningCrypto
import SwiftOAuthProviderConformance
@testable import SwiftOAuthCore
@testable import SwiftOAuthProvider

/// Authorization code binding — RFC 9449 section 10, `dpop_jkt`. See `DPoPCodeBinding.md`.
@Suite("DPoP authorization code binding")
struct DPoPCodeBindingTests {

    typealias Endpoint = DPoPTokenEndpointTests
    static let redirect = "https://app.example.com/cb"

    static func request(_ rig: Endpoint.Rig, challenge: String, jkt: String?) -> AuthorizationRequest {
        AuthorizationRequest(
            responseType: "code", clientId: rig.clientId, redirectUri: redirect, scope: "read",
            state: nil, codeChallenge: challenge, codeChallengeMethod: "S256", dpopJkt: jkt)
    }

    static func authorize(_ rig: Endpoint.Rig, jkt: String?) async throws -> (code: String, verifier: String) {
        let verifier = PKCE.generateCodeVerifier()
        let challenge = try PKCE.generateCodeChallenge(verifier: verifier, method: .s256)
        let response = try await rig.server.handleAuthorizationRequest(
            request(rig, challenge: challenge, jkt: jkt), subject: "alice")
        return (response.code, verifier)
    }

    static func redeem(
        _ rig: Endpoint.Rig, _ grant: (code: String, verifier: String), key: ECDSAP384Signer?
    ) async throws -> OAuthHTTPResponse {
        let proofs = try key.map { [try Endpoint.proof($0)] } ?? []
        return await rig.handler.handleTokenRequest(
            body: Endpoint.codeBody(rig, code: grant.code, verifier: grant.verifier),
            authHeader: nil, dpopHeaders: proofs)
    }

    static func thumbprint(_ key: ECDSAP384Signer) throws -> String {
        try DPoPProof.thumbprint(of: key.publicKey)
    }

    // MARK: Model

    @Test("A code keeps dpop_jkt through Codable, and one stored before it decodes nil")
    func codable() throws {
        let code = AuthorizationCode(
            code: "c", clientId: "a", redirectUri: Self.redirect, scope: nil, codeChallenge: nil,
            codeChallengeMethod: nil, expiresAt: Date(timeIntervalSince1970: 2),
            createdAt: Date(timeIntervalSince1970: 1), dpopJkt: "thumb")
        let data = try JSONEncoder().encode(code)
        #expect(try JSONDecoder().decode(AuthorizationCode.self, from: data).dpopJkt == "thumb")
        var object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        object.removeValue(forKey: "dpop_jkt")
        let older = try JSONSerialization.data(withJSONObject: object)
        #expect(try JSONDecoder().decode(AuthorizationCode.self, from: older).dpopJkt == nil)
    }

    // MARK: Exchange

    @Test("The named key redeems the code and the token is bound to it", arguments: StoreKind.allCases)
    func namedKeyRedeems(store kind: StoreKind) async throws {
        let rig = try await Endpoint.rig(kind, mode: .optional)
        let key = try ECDSAP384Signer.generate()
        let grant = try await Self.authorize(rig, jkt: try Self.thumbprint(key))
        let response = try await Self.redeem(rig, grant, key: key)
        #expect(response.statusCode == 200, "\(response.body)")
        #expect(try Endpoint.json(response)["token_type"] as? String == "DPoP")
    }

    @Test("A bound code is refused without a proof and with another key", arguments: StoreKind.allCases)
    func otherKeysAreRefused(store kind: StoreKind) async throws {
        let rig = try await Endpoint.rig(kind, mode: .optional)
        let key = try ECDSAP384Signer.generate()
        let jkt = try Self.thumbprint(key)
        for intruder in [nil, try ECDSAP384Signer.generate()] {
            let grant = try await Self.authorize(rig, jkt: jkt)
            let response = try await Self.redeem(rig, grant, key: intruder)
            #expect(response.statusCode == 400, "\(response.body)")
            #expect(try Endpoint.json(response)["error"] as? String == "invalid_grant")
            // The code is spent, so the rightful client cannot redeem it afterwards either.
            #expect(try await Self.redeem(rig, grant, key: key).statusCode == 400)
        }
    }

    // MARK: Request

    @Test("A malformed dpop_jkt is refused before consent and at issue", arguments: [
        "", "short", String(repeating: "a", count: 44), String(repeating: "a", count: 42) + "="
    ])
    func malformed(jkt: String) async throws {
        let rig = try await Endpoint.rig(mode: .optional)
        let answers = try await Self.refusals(rig, jkt: jkt)
        #expect(answers == ["invalid_request", "invalid_request"])
    }

    @Test("A server with DPoP off refuses dpop_jkt rather than ignoring it")
    func offRefuses() async throws {
        let rig = try await Endpoint.rig(mode: .off)
        let answers = try await Self.refusals(rig, jkt: try Self.thumbprint(try ECDSAP384Signer.generate()))
        #expect(answers == ["invalid_request", "invalid_request"])
    }

    @Test("A store that cannot keep the binding is refused with server_error")
    func incapableStore() async throws {
        let store = WallClockStore()
        #expect(await store.supportsCodeBinding == false)
        let rig = try await Endpoint.rig(mode: .optional, storage: store)
        let answers = try await Self.refusals(rig, jkt: try Self.thumbprint(try ECDSAP384Signer.generate()))
        #expect(answers == ["server_error", "server_error"])
    }

    /// The error codes from the check before consent and the check at issue, in that order.
    static func refusals(_ rig: Endpoint.Rig, jkt: String) async throws -> [String?] {
        let request = request(rig, challenge: String(repeating: "c", count: 43), jkt: jkt)
        let early = await #expect(throws: OAuthError.self) {
            _ = try await rig.server.validateAuthorizationRequest(request)
        }
        let atIssue = await #expect(throws: OAuthError.self) {
            _ = try await rig.server.handleAuthorizationRequest(request, subject: "alice")
        }
        return [early?.code, atIssue?.code]
    }

    // MARK: HTTP and the consent page

    static func hiddenFields(_ html: String) -> [String: String] {
        var fields: [String: String] = [:]
        for match in html.matches(of: /<input type="hidden" name="([a-z_]+)" value="([^"]*)">/) {
            fields[String(match.1)] = String(match.2)
        }
        return fields
    }

    /// `GET /authorize`, approve the page as a browser would, and return the code.
    static func consent(_ rig: Endpoint.Rig, jkt: String) async throws -> (code: String, verifier: String) {
        let verifier = PKCE.generateCodeVerifier()
        let challenge = try PKCE.generateCodeChallenge(verifier: verifier, method: .s256)
        let page = await rig.handler.handleAuthorizationRequest(queryParams: [
            "response_type": "code", "client_id": rig.clientId, "redirect_uri": redirect,
            "scope": "read", "code_challenge": challenge, "code_challenge_method": "S256",
            "dpop_jkt": jkt
        ])
        #expect(page.statusCode == 200, "\(page.body)")
        var form = hiddenFields(page.body)
        form["action"] = "approve"
        let approved = await rig.handler.handleConsentSubmission(formParams: form, subject: "alice")
        let location = try #require(approved.headers["Location"])
        let items = try #require(URLComponents(string: location)?.queryItems)
        return (try #require(items.first { $0.name == "code" }?.value), verifier)
    }

    @Test("dpop_jkt survives the consent page: the named key redeems, another does not")
    func throughConsent() async throws {
        let rig = try await Endpoint.rig(mode: .optional)
        let key = try ECDSAP384Signer.generate()
        let jkt = try Self.thumbprint(key)
        let stolen = try await Self.consent(rig, jkt: jkt)
        #expect(try await Self.redeem(rig, stolen, key: try ECDSAP384Signer.generate()).statusCode == 400)
        let grant = try await Self.consent(rig, jkt: jkt)
        let response = try await Self.redeem(rig, grant, key: key)
        #expect(response.statusCode == 200, "\(response.body)")
    }

    // MARK: Request objects

    static func requestObject(_ extra: [String: Any]) throws -> RequestObject {
        let signer = try ECDSAP384Signer.generate()
        var claims: [String: Any] = [
            "iss": "client-1", "aud": Endpoint.issuer, "client_id": "client-1", "redirect_uri": redirect
        ]
        claims.merge(extra) { _, new in new }
        let token = try CompactJWS.sign(
            payload: try JSONSerialization.data(withJSONObject: claims), using: signer, type: RequestObject.type)
        return try RequestObject.verify(
            token, clientId: "client-1", issuer: Endpoint.issuer,
            using: try KeyRing([signer.publicKey]), now: Date())
    }

    @Test("A request object's dpop_jkt is read, and one that is not a string is refused")
    func requestObjectClaim() throws {
        #expect(try Self.requestObject(["dpop_jkt": "thumb"]).dpopJkt == "thumb")
        #expect(try Self.requestObject([:]).dpopJkt == nil)
        #expect(throws: (any Error).self) { _ = try Self.requestObject(["dpop_jkt": 7]) }
    }

    // MARK: Pushed requests

    static let parURL = URL(string: "https://auth.example.com/par") ?? URL(fileURLWithPath: "/")

    static func parRig(_ kind: StoreKind = .inMemory, mode: DPoPPolicy.Mode = .optional) async throws -> Endpoint.Rig {
        try await Endpoint.rig(kind, mode: mode, pushedEndpoint: parURL.absoluteString)
    }

    static func push(_ rig: Endpoint.Rig, jkt: String?, proofs: [String]) async throws -> (request: PushedAuthorizationRequest, verifier: String) {
        let verifier = PKCE.generateCodeVerifier()
        let challenge = try PKCE.generateCodeChallenge(verifier: verifier, method: .s256)
        let pushed = try await rig.server.pushAuthorizationRequest(
            clientId: rig.clientId, redirectUri: redirect, scope: "read", state: nil,
            codeChallenge: challenge, codeChallengeMethod: "S256", dpopJkt: jkt, dpopHeaders: proofs)
        let request = try await rig.server.consumePushedRequest(
            requestURI: pushed.requestURI, clientId: rig.clientId)
        return (request, verifier)
    }

    @Test("A pushed request endpoint declared as a path takes a proof for the URL the metadata names")
    func pushedEndpointDeclaredAsAPath() async throws {
        let rig = try await Endpoint.rig(.inMemory, mode: .optional, pushedEndpoint: "/par")
        let key = try ECDSAP384Signer.generate()
        let pushed = try await Self.push(rig, jkt: nil, proofs: [try Self.parProof(key)])
        #expect(pushed.request.dpopJkt == (try Self.thumbprint(key)))
    }

    static func parProof(_ key: ECDSAP384Signer) throws -> String {
        try Endpoint.proof(key, url: parURL)
    }

    @Test("A key named by parameter or by proof is kept and redeems the code", arguments: StoreKind.allCases)
    func pushedBinds(store kind: StoreKind) async throws {
        let rig = try await Self.parRig(kind)
        let key = try ECDSAP384Signer.generate()
        let jkt = try Self.thumbprint(key)
        let ways: [(String?, [String])] = [(jkt, []), (nil, [try Self.parProof(key)]), (jkt, [try Self.parProof(key)])]
        for (parameter, proofs) in ways {
            let (pushed, verifier) = try await Self.push(rig, jkt: parameter, proofs: proofs)
            #expect(pushed.dpopJkt == jkt)
            // What a host does: build the authorization request from the pushed one.
            let issued = try await rig.server.handleAuthorizationRequest(
                AuthorizationRequest(
                    responseType: "code", clientId: rig.clientId, redirectUri: pushed.redirectUri,
                    scope: pushed.scope, state: pushed.state, codeChallenge: pushed.codeChallenge,
                    codeChallengeMethod: pushed.codeChallengeMethod, dpopJkt: pushed.dpopJkt),
                subject: "alice")
            let response = try await Self.redeem(rig, (issued.code, verifier), key: key)
            #expect(response.statusCode == 200, "\(response.body)")
        }
    }

    @Test("A parameter and a proof naming different keys are refused")
    func pushedMismatch() async throws {
        let rig = try await Self.parRig()
        let other = try Self.thumbprint(try ECDSAP384Signer.generate())
        let proof = try Self.parProof(try ECDSAP384Signer.generate())
        await #expect(throws: DPoPProofError.self) {
            _ = try await Self.push(rig, jkt: other, proofs: [proof])
        }
    }

    @Test("Two headers, a replayed proof and a proof for the token URL are refused")
    func pushedBadProofs() async throws {
        let rig = try await Self.parRig()
        let key = try ECDSAP384Signer.generate()
        let proof = try Self.parProof(key)
        await #expect(throws: DPoPProofError.self) {
            _ = try await Self.push(rig, jkt: nil, proofs: [proof, try Self.parProof(key)])
        }
        _ = try await Self.push(rig, jkt: nil, proofs: [proof])
        await #expect(throws: DPoPProofError.self) {
            _ = try await Self.push(rig, jkt: nil, proofs: [proof])
        }
        let wrongURL = try Endpoint.proof(key)
        await #expect(throws: DPoPProofError.self) {
            _ = try await Self.push(rig, jkt: nil, proofs: [wrongURL])
        }
    }

    @Test("A server with DPoP off refuses a pushed proof rather than ignoring it")
    func pushedOff() async throws {
        let rig = try await Self.parRig(mode: .off)
        let proof = try Self.parProof(try ECDSAP384Signer.generate())
        await #expect(throws: OAuthError.self) {
            _ = try await Self.push(rig, jkt: nil, proofs: [proof])
        }
    }

    // MARK: Conformance

    @Test("The suite passes both stores and fails one that claims the binding and drops it")
    func conformance() async {
        for kind in StoreKind.allCases {
            let honest = await ProviderStorageConformanceSuite { try kind.makeStore() }.run(.dpopBinding)
            #expect(honest.verdict == .passed, "\(honest.detail)")
        }
        let dropping = await ProviderStorageConformanceSuite { BindingDroppingStore() }.run(.dpopBinding)
        #expect(dropping.verdict == .failed, "\(dropping.detail)")
        #expect(dropping.detail.contains("dpop_jkt"), "\(dropping.detail)")
    }

    // MARK: Schema

    static func column(_ path: String, _ sql: String) throws -> [String] {
        var db: OpaquePointer?
        guard sqlite3_open(path, &db) == SQLITE_OK else {
            throw OAuthStorageError.databaseError("could not open \(path)")
        }
        defer { sqlite3_close(db) }
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw OAuthStorageError.databaseError("could not prepare \(sql)")
        }
        var rows: [String] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let text = sqlite3_column_text(stmt, 0) { rows.append(String(cString: text)) }
        }
        return rows
    }

    @Test("A schema-13 database gains dpop_jkt on both tables, and a 13 build still opens it")
    func migrates() throws {
        let path = FileManager.default.temporaryDirectory
            .appendingPathComponent("oauth-schema14-\(UUID().uuidString).sqlite").path
        _ = try OAuthStorage(path: path, schemaVersion: 13)
        #expect(try Self.column(path, "PRAGMA user_version") == ["13"])
        _ = try OAuthStorage(path: path)
        #expect(try Self.column(path, "PRAGMA user_version") == ["14"])
        for table in ["authorization_codes", "pushed_requests"] {
            #expect(try Self.column(
                path, "SELECT name FROM pragma_table_info('\(table)') WHERE name = 'dpop_jkt'") == ["dpop_jkt"])
        }
        _ = try OAuthStorage(path: path, schemaVersion: 13)
        #expect(try Self.column(path, "PRAGMA user_version") == ["14"])
    }
}

/// Says it keeps a code's key and drops it: the store the conformance suite has to catch.
actor BindingDroppingStore: OAuthProviderStorage {
    private let inner = InMemoryOAuthStorage()

    func saveClient(_ client: RegisteredClient) async throws { try await inner.saveClient(client) }
    func getClient(clientId: String) async throws -> RegisteredClient? { try await inner.getClient(clientId: clientId) }
    func clientSecretMatches(clientId: String, presented: String) async throws -> Bool {
        try await inner.clientSecretMatches(clientId: clientId, presented: presented)
    }
    func deleteClient(clientId: String) async throws { try await inner.deleteClient(clientId: clientId) }
    var supportsCodeBinding: Bool { true }
    func savePushedRequest(
        requestURI: String, clientId: String, redirectUri: String, scope: String?, state: String?,
        codeChallenge: String?, codeChallengeMethod: String?, dpopJkt: String?, expiresAt: Date
    ) async throws {
        let store: any OAuthProviderStorage = inner
        try await store.savePushedRequest(
            requestURI: requestURI, clientId: clientId, redirectUri: redirectUri, scope: scope,
            state: state, codeChallenge: codeChallenge, codeChallengeMethod: codeChallengeMethod,
            dpopJkt: dpopJkt, expiresAt: expiresAt)
    }
    func saveAuthorizationCode(_ code: AuthorizationCode) async throws {
        try await inner.saveAuthorizationCode(AuthorizationCode(
            code: code.code, clientId: code.clientId, redirectUri: code.redirectUri, scope: code.scope,
            codeChallenge: code.codeChallenge, codeChallengeMethod: code.codeChallengeMethod,
            expiresAt: code.expiresAt, createdAt: code.createdAt, audience: code.audience,
            subject: code.subject))
    }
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
