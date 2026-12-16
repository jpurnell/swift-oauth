import Foundation
import Testing
import CSQLite
import SwiftSigning
import SwiftSigningCrypto
@testable import SwiftOAuthCore
@testable import SwiftOAuthProvider

/// The token endpoint with DPoP on — RFC 9449 sections 4.3, 5 and 8, one test per row of the
/// design in `DPoPBoundTokens.md` section 5.1 and 5.4.
@Suite("DPoP at the token endpoint")
struct DPoPTokenEndpointTests {

    static let issuer = "https://auth.example.com"
    static let tokenURL = URL(string: "https://auth.example.com/token") ?? URL(fileURLWithPath: "/")

    struct Rig {
        let server: OAuthServer
        let handler: OAuthHTTPHandler
        let storage: any OAuthProviderStorage
        let clientId: String
        let clientSecret: String?
    }

    static func rig(
        _ kind: StoreKind = .inMemory,
        mode: DPoPPolicy.Mode,
        nonces: (any DPoPNonceProvider)? = nil,
        maximumTrackedProofs: Int = 100_000,
        confidential: Bool = false,
        clientRequiresBinding: Bool = false,
        pushedEndpoint: String? = nil,
        storage override: (any OAuthProviderStorage)? = nil
    ) async throws -> Rig {
        let storage = try override ?? kind.makeStore()
        let served = try ServedCapabilities(
            grantTypes: [.authorizationCode, .refreshToken, .clientCredentials],
            clientAuthenticationMethods: [.clientSecretBasic, .clientSecretPost, .none],
            pushedAuthorizationRequest: pushedEndpoint)
        let server = OAuthServer(
            storage: storage, issuer: issuer, scopesSupported: ["read", "write"], served: served,
            resourceIdentity: .colocated,
            resourcePolicy: ResourceIndicatorPolicy(known: [], allowsUnspecified: true),
            dpop: DPoPPolicy(mode: mode, nonces: nonces, maximumTrackedProofs: maximumTrackedProofs))
        let registered = try await server.registerClient(ClientRegistrationRequest(
            clientName: "App", redirectUris: ["https://app.example.com/cb"],
            grantTypes: ["authorization_code", "refresh_token"],
            tokenEndpointAuthMethod: confidential ? "client_secret_post" : "none",
            dpopBoundAccessTokens: clientRequiresBinding))
        return Rig(
            server: server, handler: OAuthHTTPHandler(server: server), storage: storage,
            clientId: registered.clientId, clientSecret: registered.clientSecret)
    }

    static func form(_ pairs: [(String, String)]) -> String {
        pairs.map { name, value in
            "\(name)=\(value.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? value)"
        }.joined(separator: "&")
    }

    /// An authorization code for the rig's client, with the verifier that redeems it.
    static func authorize(_ rig: Rig) async throws -> (code: String, verifier: String) {
        let verifier = PKCE.generateCodeVerifier()
        let challenge = try PKCE.generateCodeChallenge(verifier: verifier, method: .s256)
        let response = try await rig.server.handleAuthorizationRequest(
            AuthorizationRequest(
                responseType: "code", clientId: rig.clientId,
                redirectUri: "https://app.example.com/cb", scope: "read", state: nil,
                codeChallenge: challenge, codeChallengeMethod: "S256"),
            subject: "alice")
        return (response.code, verifier)
    }

    static func codeBody(_ rig: Rig, code: String, verifier: String) -> String {
        var pairs = [
            ("grant_type", "authorization_code"), ("code", code),
            ("redirect_uri", "https://app.example.com/cb"), ("client_id", rig.clientId),
            ("code_verifier", verifier)
        ]
        if let secret = rig.clientSecret { pairs.append(("client_secret", secret)) }
        return form(pairs)
    }

    static func refreshBody(_ rig: Rig, token: String) -> String {
        var pairs = [("grant_type", "refresh_token"), ("refresh_token", token), ("client_id", rig.clientId)]
        if let secret = rig.clientSecret { pairs.append(("client_secret", secret)) }
        return form(pairs)
    }

    static func proof(
        _ key: ECDSAP384Signer, nonce: String? = nil, method: String = "POST",
        url: URL = tokenURL, issuedAt: Date = Date()
    ) throws -> String {
        try DPoPProof.create(method: method, url: url, using: key, issuedAt: issuedAt, nonce: nonce)
    }

    static func json(_ response: OAuthHTTPResponse) throws -> [String: Any] {
        let parsed = try JSONSerialization.jsonObject(with: Data(response.body.utf8))
        return try #require(parsed as? [String: Any])
    }

    /// Signs in once with `key`; returns the parsed 200 body.
    static func signIn(_ rig: Rig, key: ECDSAP384Signer) async throws -> [String: Any] {
        let (code, verifier) = try await authorize(rig)
        let response = await rig.handler.handleTokenRequest(
            body: codeBody(rig, code: code, verifier: verifier), authHeader: nil,
            dpopHeaders: [try proof(key)])
        #expect(response.statusCode == 200, "\(response.body)")
        return try json(response)
    }

    // MARK: Modes

    @Test("Off ignores a DPoP header and answers Bearer", arguments: StoreKind.allCases)
    func offIgnoresTheHeader(store kind: StoreKind) async throws {
        let rig = try await Self.rig(kind, mode: .off)
        let body = try await Self.signIn(rig, key: try ECDSAP384Signer.generate())
        #expect(body["token_type"] as? String == "Bearer")
        let token = try #require(body["access_token"] as? String)
        guard case .valid(let validated) = try await rig.server.validateAccessToken(token) else {
            Issue.record("the token did not validate")
            return
        }
        #expect(validated.keyThumbprint == nil)
    }

    @Test("Optional with a proof binds the token to the proof's key", arguments: StoreKind.allCases)
    func optionalBinds(store kind: StoreKind) async throws {
        let rig = try await Self.rig(kind, mode: .optional)
        let key = try ECDSAP384Signer.generate()
        let body = try await Self.signIn(rig, key: key)
        #expect(body["token_type"] as? String == "DPoP")
        let token = try #require(body["access_token"] as? String)
        guard case .valid(let validated) = try await rig.server.validateAccessToken(token) else {
            Issue.record("the token did not validate")
            return
        }
        #expect(validated.keyThumbprint == (try DPoPProof.thumbprint(of: key.publicKey)))
    }

    @Test("Optional without a proof answers Bearer")
    func optionalWithoutProof() async throws {
        let rig = try await Self.rig(mode: .optional)
        let (code, verifier) = try await Self.authorize(rig)
        let response = await rig.handler.handleTokenRequest(
            body: Self.codeBody(rig, code: code, verifier: verifier), authHeader: nil, dpopHeaders: [])
        #expect(response.statusCode == 200)
        #expect(try Self.json(response)["token_type"] as? String == "Bearer")
    }

    @Test("Required without a proof is invalid_request, and the code is not spent")
    func requiredWithoutProof() async throws {
        let rig = try await Self.rig(mode: .required)
        let (code, verifier) = try await Self.authorize(rig)
        let refused = await rig.handler.handleTokenRequest(
            body: Self.codeBody(rig, code: code, verifier: verifier), authHeader: nil, dpopHeaders: [])
        #expect(refused.statusCode == 400)
        #expect(try Self.json(refused)["error"] as? String == "invalid_request")
        // Not spent: the same code redeems with a proof.
        let retried = await rig.handler.handleTokenRequest(
            body: Self.codeBody(rig, code: code, verifier: verifier), authHeader: nil,
            dpopHeaders: [try Self.proof(try ECDSAP384Signer.generate())])
        #expect(retried.statusCode == 200)
    }

    @Test("A client registered with dpop_bound_access_tokens is refused without a proof, even when optional")
    func clientFlagRequiresAProof() async throws {
        let rig = try await Self.rig(mode: .optional, clientRequiresBinding: true)
        let (code, verifier) = try await Self.authorize(rig)
        let refused = await rig.handler.handleTokenRequest(
            body: Self.codeBody(rig, code: code, verifier: verifier), authHeader: nil, dpopHeaders: [])
        #expect(refused.statusCode == 400)
        #expect(try Self.json(refused)["error"] as? String == "invalid_request")
    }

    @Test("The two-argument overload is the old behaviour: no header, Bearer")
    func oldOverloadForwards() async throws {
        let rig = try await Self.rig(mode: .optional)
        let (code, verifier) = try await Self.authorize(rig)
        let response = await rig.handler.handleTokenRequest(
            body: Self.codeBody(rig, code: code, verifier: verifier), authHeader: nil)
        #expect(try Self.json(response)["token_type"] as? String == "Bearer")
    }

    // MARK: Refused proofs

    @Test("Two DPoP headers are refused")
    func twoHeaders() async throws {
        let rig = try await Self.rig(mode: .optional)
        let key = try ECDSAP384Signer.generate()
        let (code, verifier) = try await Self.authorize(rig)
        let refused = await rig.handler.handleTokenRequest(
            body: Self.codeBody(rig, code: code, verifier: verifier), authHeader: nil,
            dpopHeaders: [try Self.proof(key), try Self.proof(key)])
        #expect(refused.statusCode == 400)
        #expect(try Self.json(refused)["error"] as? String == "invalid_dpop_proof")
    }

    @Test("A proof for another method, another URL, or from the past is refused and spends nothing")
    func badProofsSpendNothing() async throws {
        let rig = try await Self.rig(mode: .optional)
        let key = try ECDSAP384Signer.generate()
        let other = try #require(URL(string: "https://auth.example.com/other"))
        let bad = [
            try Self.proof(key, method: "GET"),
            try Self.proof(key, url: other),
            try Self.proof(key, issuedAt: Date().addingTimeInterval(-3600))
        ]
        for proof in bad {
            let (code, verifier) = try await Self.authorize(rig)
            let refused = await rig.handler.handleTokenRequest(
                body: Self.codeBody(rig, code: code, verifier: verifier), authHeader: nil,
                dpopHeaders: [proof])
            #expect(refused.statusCode == 400)
            #expect(try Self.json(refused)["error"] as? String == "invalid_dpop_proof")
        }
        // Nothing was recorded for any of them.
        #expect(try await rig.storage.sweepExpiredProofIdentifiers(now: Date().addingTimeInterval(86_400)) == 0)
    }

    @Test("The RFC 9449 ES256 proof is refused at the token endpoint")
    func es256IsRefused() async throws {
        let rig = try await Self.rig(mode: .optional)
        let (code, verifier) = try await Self.authorize(rig)
        let rfcProof = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM6Ly9yZXNvdXJjZS5leGFtcGxlLm9yZy9wcm90ZWN0ZWRyZXNvdXJjZSIsImlhdCI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8ycjJaM0RaNTNFc05yV0JiMHhXWG9hTnk1OUlpS0NBcWtzbVFFbyJ9.2oW9RP35yRqzhrtNP86L-Ey71EOptxRimPPToA1plemAgR6pxHF8y6-yqyVnmcw6Fy1dqd-jfxSYoMxhAJpLjA"
        let refused = await rig.handler.handleTokenRequest(
            body: Self.codeBody(rig, code: code, verifier: verifier), authHeader: nil,
            dpopHeaders: [rfcProof])
        #expect(refused.statusCode == 400)
        let body = try Self.json(refused)
        #expect(body["error"] as? String == "invalid_dpop_proof")
        #expect((body["error_description"] as? String)?.contains("ES256") == true)
    }

    @Test("A replayed proof is refused", arguments: StoreKind.allCases)
    func replay(store kind: StoreKind) async throws {
        let rig = try await Self.rig(kind, mode: .optional)
        let proof = try Self.proof(try ECDSAP384Signer.generate())
        let first = try await Self.authorize(rig)
        let ok = await rig.handler.handleTokenRequest(
            body: Self.codeBody(rig, code: first.code, verifier: first.verifier), authHeader: nil,
            dpopHeaders: [proof])
        #expect(ok.statusCode == 200)
        let second = try await Self.authorize(rig)
        let replayed = await rig.handler.handleTokenRequest(
            body: Self.codeBody(rig, code: second.code, verifier: second.verifier), authHeader: nil,
            dpopHeaders: [proof])
        #expect(replayed.statusCode == 400)
        let body = try Self.json(replayed)
        #expect(body["error"] as? String == "invalid_dpop_proof")
        #expect(body["error_description"] as? String == "The DPoP proof has already been used.")
    }

    @Test("Of two concurrent identical proofs exactly one succeeds")
    func concurrentReplay() async throws {
        let rig = try await Self.rig(mode: .optional)
        let proof = try Self.proof(try ECDSAP384Signer.generate())
        var codes: [(code: String, verifier: String)] = []
        for _ in 0..<6 { codes.append(try await Self.authorize(rig)) }
        let statuses = await withTaskGroup(of: Int.self) { group in
            for entry in codes {
                group.addTask {
                    await rig.handler.handleTokenRequest(
                        body: Self.codeBody(rig, code: entry.code, verifier: entry.verifier),
                        authHeader: nil, dpopHeaders: [proof]).statusCode
                }
            }
            var all: [Int] = []
            for await status in group { all.append(status) }
            return all
        }
        #expect(statuses.filter { $0 == 200 }.count == 1)
    }

    // MARK: Nonces

    @Test("Without the nonce the answer is use_dpop_nonce, with a fresh one in the header and nothing spent")
    func nonceChallenge() async throws {
        let provider = HMACDPoPNonceProvider(context: "as")
        let rig = try await Self.rig(mode: .optional, nonces: provider)
        let key = try ECDSAP384Signer.generate()
        let (code, verifier) = try await Self.authorize(rig)
        let body = Self.codeBody(rig, code: code, verifier: verifier)

        let challenged = await rig.handler.handleTokenRequest(
            body: body, authHeader: nil, dpopHeaders: [try Self.proof(key)])
        #expect(challenged.statusCode == 400)
        #expect(try Self.json(challenged)["error"] as? String == "use_dpop_nonce")
        let issued = try #require(challenged.headers["DPoP-Nonce"])
        #expect(try await provider.accepts(issued, now: Date()))
        #expect(try await rig.storage.sweepExpiredProofIdentifiers(now: Date().addingTimeInterval(86_400)) == 0)

        // A wrong nonce is the same challenge.
        let wrong = await rig.handler.handleTokenRequest(
            body: body, authHeader: nil, dpopHeaders: [try Self.proof(key, nonce: "not-ours")])
        #expect(try Self.json(wrong)["error"] as? String == "use_dpop_nonce")
        #expect(wrong.headers["DPoP-Nonce"]?.count == 32)

        // The retry carrying it succeeds, and the answer carries a nonce for next time.
        let retried = await rig.handler.handleTokenRequest(
            body: body, authHeader: nil, dpopHeaders: [try Self.proof(key, nonce: issued)])
        #expect(retried.statusCode == 200, "\(retried.body)")
        #expect(retried.headers["DPoP-Nonce"]?.count == 32)
    }

    // MARK: Refresh binding

    private static func publicSession(_ rig: Rig, key: ECDSAP384Signer) async throws -> (access: String, refresh: String) {
        let body = try await signIn(rig, key: key)
        return (try #require(body["access_token"] as? String), try #require(body["refresh_token"] as? String))
    }

    @Test("A public client's refresh token is bound; refreshing needs the same key", arguments: StoreKind.allCases)
    func publicRefreshIsBound(store kind: StoreKind) async throws {
        let rig = try await Self.rig(kind, mode: .optional)
        let key = try ECDSAP384Signer.generate()
        let thumbprint = try DPoPProof.thumbprint(of: key.publicKey)
        let session = try await Self.publicSession(rig, key: key)
        #expect(try await rig.storage.getRefreshTokenInfo(token: session.refresh)?.keyThumbprint == thumbprint)

        // No proof at all.
        let bare = await rig.handler.handleTokenRequest(
            body: Self.refreshBody(rig, token: session.refresh), authHeader: nil, dpopHeaders: [])
        #expect(bare.statusCode == 400)
        let bareBody = try Self.json(bare)
        #expect(bareBody["error"] as? String == "invalid_dpop_proof")

        // Another key: invalid_grant, and the token is not spent by being presented wrongly.
        let thief = try ECDSAP384Signer.generate()
        let stolen = await rig.handler.handleTokenRequest(
            body: Self.refreshBody(rig, token: session.refresh), authHeader: nil,
            dpopHeaders: [try Self.proof(thief)])
        #expect(try Self.json(stolen)["error"] as? String == "invalid_grant")
        #expect(try await rig.storage.getRefreshTokenInfo(token: session.refresh)?.keyThumbprint == thumbprint)

        // The right key refreshes, gets a bound access token and a successor with the same binding.
        let refreshed = await rig.handler.handleTokenRequest(
            body: Self.refreshBody(rig, token: session.refresh), authHeader: nil,
            dpopHeaders: [try Self.proof(key)])
        #expect(refreshed.statusCode == 200, "\(refreshed.body)")
        let body = try Self.json(refreshed)
        #expect(body["token_type"] as? String == "DPoP")
        let successor = try #require(body["refresh_token"] as? String)
        #expect(try await rig.storage.getRefreshTokenInfo(token: successor)?.keyThumbprint == thumbprint)
        let access = try #require(body["access_token"] as? String)
        guard case .valid(let validated) = try await rig.server.validateAccessToken(access) else {
            Issue.record("the refreshed token did not validate")
            return
        }
        #expect(validated.keyThumbprint == thumbprint)
    }

    @Test("A spent bound refresh token, replayed by its own key, still ends the grant")
    func replayOfBoundRefreshEndsTheGrant() async throws {
        let rig = try await Self.rig(mode: .optional)
        let key = try ECDSAP384Signer.generate()
        let session = try await Self.publicSession(rig, key: key)
        let first = await rig.handler.handleTokenRequest(
            body: Self.refreshBody(rig, token: session.refresh), authHeader: nil,
            dpopHeaders: [try Self.proof(key)])
        #expect(first.statusCode == 200)
        let replay = await rig.handler.handleTokenRequest(
            body: Self.refreshBody(rig, token: session.refresh), authHeader: nil,
            dpopHeaders: [try Self.proof(key)])
        #expect(try Self.json(replay)["error"] as? String == "invalid_grant")
        guard case .invalid = try await rig.server.validateAccessToken(session.access) else {
            Issue.record("the grant's access token survived a replay")
            return
        }
    }

    @Test("A confidential client's refresh token is not bound, and its new token binds to the proof's key")
    func confidentialRefreshIsNotBound() async throws {
        let rig = try await Self.rig(mode: .optional, confidential: true)
        let key = try ECDSAP384Signer.generate()
        let session = try await Self.publicSession(rig, key: key)
        #expect(try await rig.storage.getRefreshTokenInfo(token: session.refresh)?.keyThumbprint == nil)

        let second = try ECDSAP384Signer.generate()
        let refreshed = await rig.handler.handleTokenRequest(
            body: Self.refreshBody(rig, token: session.refresh), authHeader: nil,
            dpopHeaders: [try Self.proof(second)])
        #expect(refreshed.statusCode == 200, "\(refreshed.body)")
        let access = try #require(try Self.json(refreshed)["access_token"] as? String)
        guard case .valid(let validated) = try await rig.server.validateAccessToken(access) else {
            Issue.record("the refreshed token did not validate")
            return
        }
        #expect(validated.keyThumbprint == (try DPoPProof.thumbprint(of: second.publicKey)))
    }

    @Test("A refresh token issued before DPoP was enabled is accepted, with or without a proof")
    func legacyRefreshTokenIsAccepted() async throws {
        let rig = try await Self.rig(mode: .optional)
        try await rig.storage.saveRefreshToken(
            token: "legacy-1", clientId: rig.clientId, scope: "read",
            expiresAt: Date().addingTimeInterval(3600), subject: "alice")
        let withoutProof = await rig.handler.handleTokenRequest(
            body: Self.refreshBody(rig, token: "legacy-1"), authHeader: nil, dpopHeaders: [])
        #expect(withoutProof.statusCode == 200, "\(withoutProof.body)")
        #expect(try Self.json(withoutProof)["token_type"] as? String == "Bearer")
        let successor = try #require(try Self.json(withoutProof)["refresh_token"] as? String)
        let withProof = await rig.handler.handleTokenRequest(
            body: Self.refreshBody(rig, token: successor), authHeader: nil,
            dpopHeaders: [try Self.proof(try ECDSAP384Signer.generate())])
        #expect(withProof.statusCode == 200, "\(withProof.body)")
        #expect(try Self.json(withProof)["token_type"] as? String == "DPoP")
    }

    // MARK: Other grants

    @Test("client_credentials binds to the proof's key")
    func clientCredentialsBinds() async throws {
        let rig = try await Self.rig(mode: .optional)
        let service = try await rig.server.createServiceClient(
            name: "svc", scopes: ["read"], authentication: .clientSecretPost)
        let key = try ECDSAP384Signer.generate()
        let response = await rig.handler.handleTokenRequest(
            body: Self.form([
                ("grant_type", "client_credentials"), ("client_id", service.clientId),
                ("client_secret", service.clientSecret), ("scope", "read")]),
            authHeader: nil, dpopHeaders: [try Self.proof(key)])
        #expect(response.statusCode == 200, "\(response.body)")
        let body = try Self.json(response)
        #expect(body["token_type"] as? String == "DPoP")
        let access = try #require(body["access_token"] as? String)
        guard case .valid(let validated) = try await rig.server.validateAccessToken(access) else {
            Issue.record("the token did not validate")
            return
        }
        #expect(validated.keyThumbprint == (try DPoPProof.thumbprint(of: key.publicKey)))
    }

    // MARK: Storage that cannot hold a binding

    @Test("A store that cannot record a binding is refused at the first DPoP request, with nothing stored")
    func storeWithoutBinding() async throws {
        let store = DefaultsOnlyStore()
        let served = try ServedCapabilities(
            grantTypes: [.authorizationCode, .refreshToken],
            clientAuthenticationMethods: [.none])
        let server = OAuthServer(
            storage: store, issuer: Self.issuer, scopesSupported: ["read"], served: served,
            resourceIdentity: .colocated, dpop: DPoPPolicy(mode: .optional))
        let request = TokenRequest(
            grantType: "authorization_code", code: "c", redirectUri: "https://app.example.com/cb",
            clientId: "app", clientSecret: nil, codeVerifier: "v", refreshToken: nil,
            dpopKeyThumbprint: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")
        do {
            _ = try await server.handleTokenRequest(request)
            Issue.record("a token was issued on a store that cannot hold its binding")
        } catch OAuthError.serverError {
            // expected
        }
        #expect(await store.savedUnbound == 0)
    }

    // MARK: The replay table

    @Test("A proof is recorded as a digest, never as the identifier it carried")
    func identifierIsStoredAsADigest() async throws {
        let path = FileManager.default.temporaryDirectory
            .appendingPathComponent("oauth-dpop-\(UUID().uuidString).sqlite").path
        let storage = try OAuthStorage(path: path)
        let rig = try await Self.rig(mode: .optional, storage: storage)
        let key = try ECDSAP384Signer.generate()
        let made = try Self.proof(key)
        let jti = try DPoPProof.verify(made, method: "POST", url: Self.tokenURL).identifier
        let (code, verifier) = try await Self.authorize(rig)
        let ok = await rig.handler.handleTokenRequest(
            body: Self.codeBody(rig, code: code, verifier: verifier), authHeader: nil,
            dpopHeaders: [made])
        #expect(ok.statusCode == 200)

        let stored = try Self.proofRows(path: path)
        #expect(stored.count == 1)
        #expect(stored.first != jti)
        #expect(stored.first?.count == 43)
    }

    /// Reads the replay table directly, which no public API does.
    static func proofRows(path: String) throws -> [String] {
        var db: OpaquePointer?
        guard sqlite3_open(path, &db) == SQLITE_OK else {
            throw OAuthStorageError.databaseError("could not open \(path)")
        }
        defer { sqlite3_close(db) }
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, "SELECT jti FROM dpop_proofs", -1, &stmt, nil) == SQLITE_OK else {
            throw OAuthStorageError.databaseError("could not read the replay table")
        }
        var rows: [String] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let text = sqlite3_column_text(stmt, 0) { rows.append(String(cString: text)) }
        }
        return rows
    }

    @Test("At the row cap the answer is 503, not an acceptance", arguments: StoreKind.allCases)
    func rowCapIs503(store kind: StoreKind) async throws {
        let rig = try await Self.rig(kind, mode: .optional, maximumTrackedProofs: 1)
        let key = try ECDSAP384Signer.generate()
        _ = try await Self.signIn(rig, key: key)
        let (code, verifier) = try await Self.authorize(rig)
        let refused = await rig.handler.handleTokenRequest(
            body: Self.codeBody(rig, code: code, verifier: verifier), authHeader: nil,
            dpopHeaders: [try Self.proof(key)])
        #expect(refused.statusCode == 503)
        #expect(refused.headers["Retry-After"] == "5")
    }
}
