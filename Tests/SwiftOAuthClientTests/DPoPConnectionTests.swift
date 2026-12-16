import Foundation
import Testing
import SwiftSigningCrypto
import SwiftOAuthCore
@testable import SwiftOAuthClient

/// A transport that answers from a script and keeps what it was sent, proofs included.
private actor DPoPScriptedTransport: TokenTransport {

    enum Reply: Sendable {
        /// Tokens, with an optional `DPoP-Nonce` header, of a given `token_type`.
        case tokens(access: String, refresh: String, type: String, nonce: String?)
        /// `400 use_dpop_nonce` with this nonce.
        case needsNonce(String)
    }

    private var replies: [Reply]
    private(set) var proofs: [String?] = []
    private(set) var endpoints: [URL] = []

    init(_ replies: [Reply]) { self.replies = replies }

    func exchange(
        endpoint: URL, parameters: [String: String], credentials: ClientCredentials,
        method: ClientAuthenticationMethod
    ) async throws -> TokenResponse {
        throw OAuthError.serverError("a DPoP connection must use the proof-carrying requirement")
    }

    func exchange(
        endpoint: URL, parameters: [String: String], credentials: ClientCredentials,
        method: ClientAuthenticationMethod, dpopProof: String?
    ) async throws -> TokenEndpointAnswer {
        proofs.append(dpopProof)
        endpoints.append(endpoint)
        guard !replies.isEmpty else { throw OAuthError.serverError("out of scripted replies") }
        switch replies.removeFirst() {
        case .needsNonce(let nonce):
            throw DPoPNonceRequired(nonce: nonce)
        case .tokens(let access, let refresh, let type, let nonce):
            return TokenEndpointAnswer(
                response: TokenResponse(
                    accessToken: access, tokenType: type, expiresIn: 3_600, refreshToken: refresh,
                    scope: "accounting"),
                dpopNonce: nonce)
        }
    }
}

/// The client half of RFC 9449: the key and its proofs, the nonce handshake, and what a bound
/// credential is presented with.
@Suite("DPoP in the client")
struct DPoPConnectionTests {

    private let resource = URL(string: "https://api.example.com/accounts?page=2") ?? URL(fileURLWithPath: "/")

    private func connection(
        _ transport: any TokenTransport, session: DPoPSession?, requireBinding: Bool = true,
        storage: any OAuthClientStorage = InMemoryClientStorage(), clock: TestClock = TestClock()
    ) -> OAuthConnection {
        OAuthConnection(
            configuration: .testProvider, credentials: .testCredentials, storage: storage,
            connection: .testConnection, transport: transport, dpop: session,
            requireBinding: requireBinding, now: { clock.now })
    }

    private func signIn(_ connection: OAuthConnection) async throws {
        _ = try await connection.exchange(
            authorizationCode: "code", verifier: "verifier", redirectURI: "https://app.example/cb")
    }

    // MARK: Code binding

    @Test("The authorization URL names the session's key only when binding is required")
    func authorizationURLNamesTheKey() async throws {
        let session = try DPoPSession()
        func named(_ session: DPoPSession?, requireBinding: Bool) async -> [String] {
            let url = await connection(
                DPoPScriptedTransport([]), session: session, requireBinding: requireBinding
            ).authorizationURL(state: "s", challenge: "c", redirectURI: "https://app.example/cb")
            let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
            return items.filter { $0.name == "dpop_jkt" }.compactMap(\.value)
        }
        #expect(await named(session, requireBinding: true) == [session.keyThumbprint])
        #expect(await named(session, requireBinding: false) == [])
        #expect(await named(nil, requireBinding: true) == [])
    }

    // MARK: Proofs

    @Test("A proof for a resource names the token it accompanies")
    func proofCarriesAth() throws {
        let session = try DPoPSession()
        let proof = try session.proof(method: "GET", url: resource, accessToken: "tok-1")
        let verified = try DPoPProof.verify(proof, method: "GET", url: resource, accessToken: "tok-1")
        #expect(verified.accessTokenHash == DPoPProof.accessTokenHash("tok-1"))
        #expect(verified.thumbprint == session.keyThumbprint)
    }

    @Test("authorizationHeaders uses the DPoP scheme and a proof that names the token")
    func headersCarryAth() throws {
        let session = try DPoPSession()
        let headers = try session.authorizationHeaders(accessToken: "tok-1", method: "GET", url: resource)
        #expect(headers["Authorization"] == "DPoP tok-1")
        let proof = try #require(headers["DPoP"])
        _ = try DPoPProof.verify(proof, method: "GET", url: resource, accessToken: "tok-1")
    }

    @Test("A remembered nonce goes into the next proof for that server, and no other")
    func nonceIsPerOrigin() throws {
        let session = try DPoPSession()
        let token = try #require(URL(string: "https://auth.example.com/token"))
        let sameOrigin = try #require(URL(string: "https://AUTH.example.com:443/other"))
        let elsewhere = try #require(URL(string: "https://other.example.com/token"))
        session.recordNonce("n-1", for: token)

        #expect(try DPoPProof.verify(session.proof(method: "POST", url: token), method: "POST", url: token).nonce == "n-1")
        #expect(try DPoPProof.verify(session.proof(method: "POST", url: sameOrigin), method: "POST", url: sameOrigin).nonce == "n-1")
        #expect(try DPoPProof.verify(session.proof(method: "POST", url: elsewhere), method: "POST", url: elsewhere).nonce == nil)
    }

    @Test("The cache holds 64 origins and forgets the oldest")
    func cacheIsBounded() throws {
        let cache = DPoPNonceCache()
        for index in 0..<(DPoPNonceCache.capacity + 1) {
            let url = try #require(URL(string: "https://host\(index).example.com/"))
            cache.record("n-\(index)", for: url)
        }
        #expect(cache.nonce(for: try #require(URL(string: "https://host0.example.com/"))) == nil)
        #expect(cache.nonce(for: try #require(URL(string: "https://host1.example.com/"))) == "n-1")
        #expect(cache.nonce(for: try #require(URL(string: "https://host64.example.com/"))) == "n-64")
    }

    // MARK: The connection

    @Test("Token and refresh requests carry a proof for POST to the token endpoint")
    func requestsCarryProofs() async throws {
        let transport = DPoPScriptedTransport([
            .tokens(access: "a1", refresh: "r1", type: "DPoP", nonce: nil),
            .tokens(access: "a2", refresh: "r2", type: "DPoP", nonce: nil)
        ])
        let session = try DPoPSession()
        let clock = TestClock()
        let connection = connection(transport, session: session, clock: clock)
        try await signIn(connection)
        clock.advance(by: 7_200)
        #expect(try await connection.validAccessToken() == "a2")

        let proofs = await transport.proofs
        #expect(proofs.count == 2)
        for proof in proofs {
            let verified = try DPoPProof.verify(
                try #require(proof), method: "POST", url: ProviderConfiguration.testProvider.tokenEndpoint)
            #expect(verified.thumbprint == session.keyThumbprint)
        }
    }

    @Test("A use_dpop_nonce answer is retried once with the nonce")
    func nonceRetry() async throws {
        let transport = DPoPScriptedTransport([
            .needsNonce("server-nonce"),
            .tokens(access: "a1", refresh: "r1", type: "DPoP", nonce: nil)
        ])
        let connection = connection(transport, session: try DPoPSession())
        try await signIn(connection)
        let proofs = await transport.proofs
        #expect(proofs.count == 2)
        let tokenEndpoint = ProviderConfiguration.testProvider.tokenEndpoint
        let first = try DPoPProof.verify(try #require(proofs[0]), method: "POST", url: tokenEndpoint)
        let second = try DPoPProof.verify(try #require(proofs[1]), method: "POST", url: tokenEndpoint)
        #expect(first.nonce == nil)
        #expect(second.nonce == "server-nonce")
    }

    @Test("A server that asks for a nonce twice is not retried a second time")
    func nonceRetryIsOnce() async throws {
        let transport = DPoPScriptedTransport([
            .needsNonce("n1"), .needsNonce("n2"),
            .tokens(access: "a1", refresh: "r1", type: "DPoP", nonce: nil)
        ])
        let connection = connection(transport, session: try DPoPSession())
        await #expect(throws: DPoPNonceRequired.self) { try await signIn(connection) }
        #expect(await transport.proofs.count == 2)
    }

    @Test("A nonce on a success is remembered and used by the next request")
    func nonceOnSuccessIsUsed() async throws {
        let transport = DPoPScriptedTransport([
            .tokens(access: "a1", refresh: "r1", type: "DPoP", nonce: "next-nonce"),
            .tokens(access: "a2", refresh: "r2", type: "DPoP", nonce: nil)
        ])
        let clock = TestClock()
        let connection = connection(transport, session: try DPoPSession(), clock: clock)
        try await signIn(connection)
        clock.advance(by: 7_200)
        _ = try await connection.validAccessToken()
        let proofs = await transport.proofs
        let tokenEndpoint = ProviderConfiguration.testProvider.tokenEndpoint
        let second = try DPoPProof.verify(
            try #require(proofs[1]), method: "POST", url: tokenEndpoint)
        #expect(second.nonce == "next-nonce")
    }

    @Test("A Bearer token from a provider that does not bind is refused when binding is required, and not stored")
    func bearerIsRefused() async throws {
        let transport = DPoPScriptedTransport([.tokens(access: "a1", refresh: "r1", type: "Bearer", nonce: nil)])
        let storage = InMemoryClientStorage()
        let connection = connection(transport, session: try DPoPSession(), storage: storage)
        await #expect(throws: ConnectionError.tokenNotDPoPBound) { try await signIn(connection) }
        #expect(try await storage.credential(for: .testConnection) == nil)
    }

    @Test("With requireBinding off, a Bearer token is accepted and presented as Bearer")
    func bearerIsAcceptedWhenAllowed() async throws {
        let transport = DPoPScriptedTransport([.tokens(access: "a1", refresh: "r1", type: "Bearer", nonce: nil)])
        let connection = connection(transport, session: try DPoPSession(), requireBinding: false)
        try await signIn(connection)
        let headers = try await connection.authorizedHeaders(method: "GET", url: resource)
        #expect(headers == ["Authorization": "Bearer a1"])
    }

    @Test("A bound credential is presented with the DPoP scheme and a proof that names it")
    func boundHeaders() async throws {
        let transport = DPoPScriptedTransport([.tokens(access: "a1", refresh: "r1", type: "DPoP", nonce: nil)])
        let session = try DPoPSession()
        let connection = connection(transport, session: session)
        try await signIn(connection)
        let headers = try await connection.authorizedHeaders(method: "GET", url: resource)
        #expect(headers["Authorization"] == "DPoP a1")
        let verified = try DPoPProof.verify(
            try #require(headers["DPoP"]), method: "GET", url: resource, accessToken: "a1")
        #expect(verified.thumbprint == session.keyThumbprint)
    }

    @Test("A bound credential without a session to prove it with is an error, not a bearer request")
    func boundWithoutSession() async throws {
        let storage = InMemoryClientStorage()
        let clock = TestClock()
        try await storage.store(
            StoredCredential(
                accessToken: "a1", refreshToken: "r1", accessExpiry: clock.now.addingTimeInterval(3_600),
                rotatedAt: clock.now, tokenType: "DPoP"),
            for: .testConnection)
        let connection = connection(DPoPScriptedTransport([]), session: nil, storage: storage, clock: clock)
        await #expect(throws: ConnectionError.dpopSessionRequired) {
            _ = try await connection.authorizedHeaders(method: "GET", url: resource)
        }
    }

    @Test("Without a session nothing changes: no proof is sent and the token is Bearer")
    func noSessionNoProof() async throws {
        let transport = StubTransport([.tokens(access: "a1", refresh: "r1", expiresIn: 3_600)])
        let connection = OAuthConnection(
            configuration: .testProvider, credentials: .testCredentials,
            storage: InMemoryClientStorage(), connection: .testConnection, transport: transport)
        _ = try await connection.exchange(
            authorizationCode: "code", verifier: "verifier", redirectURI: "https://app.example/cb")
        #expect(try await connection.authorizedHeaders(method: "GET", url: resource) == ["Authorization": "Bearer a1"])
    }

    // MARK: The stored credential

    @Test("The token type survives storage, and a credential from before it existed reads as Bearer")
    func tokenTypeRoundTrips() throws {
        let when = Date(timeIntervalSince1970: 1_767_225_600)
        let bound = StoredCredential(
            accessToken: "a", refreshToken: "r", accessExpiry: when, rotatedAt: when, tokenType: "DPoP")
        let decoded = try JSONDecoder().decode(StoredCredential.self, from: JSONEncoder().encode(bound))
        #expect(decoded == bound)
        #expect(decoded.isDPoPBound)

        let legacy = Data("""
            {"accessToken":"a","refreshToken":"r","accessExpiry":0,"rotatedAt":0}
            """.utf8)
        let old = try JSONDecoder().decode(StoredCredential.self, from: legacy)
        #expect(old.tokenType == "Bearer")
        #expect(!old.isDPoPBound)
    }
}
