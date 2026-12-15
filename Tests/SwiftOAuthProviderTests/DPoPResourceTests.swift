import Foundation
import Testing
import SwiftSigning
import SwiftSigningCrypto
@testable import SwiftOAuthCore
@testable import SwiftOAuthProvider

/// A resource that accepts both schemes — RFC 9449 section 7, one test per step of the design's
/// section 5.2, in order.
@Suite("DPoP at a protected resource")
struct DPoPResourceTests {

    static let issuer = "https://auth.example.com"
    static let resourceURL = URL(string: "https://auth.example.com/mcp") ?? URL(fileURLWithPath: "/")

    struct Rig {
        let server: OAuthServer
        let handler: OAuthHTTPHandler
        let storage: any OAuthProviderStorage
        let key: ECDSAP384Signer
        let thumbprint: String
    }

    static func rig(
        _ kind: StoreKind = .inMemory,
        resourceNonces: (any DPoPNonceProvider)? = nil,
        maximumTrackedProofs: Int = 100_000
    ) throws -> Rig {
        let storage = try kind.makeStore()
        let server = OAuthServer(
            storage: storage, issuer: issuer, scopesSupported: ["read"], served: .core,
            resourceIdentity: .colocated,
            resourcePolicy: ResourceIndicatorPolicy(known: [], allowsUnspecified: true),
            dpop: DPoPPolicy(mode: .optional, maximumTrackedProofs: maximumTrackedProofs))
        let key = try ECDSAP384Signer.generate()
        return Rig(
            server: server,
            handler: OAuthHTTPHandler(server: server, resourceNonces: resourceNonces),
            storage: storage, key: key, thumbprint: try DPoPProof.thumbprint(of: key.publicKey))
    }

    /// Stores an access token, bound to the rig's key unless told otherwise.
    @discardableResult
    static func issue(
        _ rig: Rig, token: String = "at-1", audience: URL? = nil, certificate: String? = nil
    ) async throws -> String {
        try await rig.storage.saveAccessToken(
            token: token, clientId: "app", scope: "read",
            expiresAt: Date().addingTimeInterval(3600), audience: audience,
            keyThumbprint: rig.thumbprint, certificateThumbprint: certificate,
            subject: "alice")
        return token
    }

    static func proof(
        _ rig: Rig, token: String?, method: String = "GET", url: URL = resourceURL,
        nonce: String? = nil, key: ECDSAP384Signer? = nil
    ) throws -> String {
        try DPoPProof.create(
            method: method, url: url, using: key ?? rig.key, accessToken: token, nonce: nonce)
    }

    static func decide(
        _ rig: Rig, authorization: [String], dpop: [String], method: String = "GET",
        url: URL = resourceURL
    ) async -> ResourceAccessDecision {
        await rig.handler.validateAuthorizedRequest(
            authorization: authorization, dpopHeaders: dpop, method: method, url: url)
    }

    static func isValid(_ decision: ResourceAccessDecision) -> Bool {
        if case .valid = decision.result { return decision.refusal == nil }
        return false
    }

    // MARK: Credentials

    @Test("A correct token and proof are accepted", arguments: StoreKind.allCases)
    func accepted(store kind: StoreKind) async throws {
        let rig = try Self.rig(kind)
        let token = try await Self.issue(rig)
        let decision = await Self.decide(
            rig, authorization: ["DPoP \(token)"], dpop: [try Self.proof(rig, token: token)])
        #expect(Self.isValid(decision), "\(decision)")
    }

    @Test("A request with no credential is 401 with a Bearer and a DPoP challenge, neither with an error")
    func noCredential() async throws {
        let rig = try Self.rig()
        let decision = await Self.decide(rig, authorization: [], dpop: [])
        let refusal = try #require(decision.refusal)
        #expect(refusal.statusCode == 401)
        #expect(refusal.wwwAuthenticate.count == 2)
        #expect(refusal.wwwAuthenticate.contains("Bearer"))
        let challenge = try #require(refusal.wwwAuthenticate.first { $0.hasPrefix("DPoP") })
        #expect(challenge.contains(#"algs=""#))
        #expect(challenge.contains("ES384"))
        #expect(!challenge.contains("error="))
    }

    @Test("Two credentials are 400 invalid_request, naming both schemes")
    func ambiguous() async throws {
        let rig = try Self.rig()
        let decision = await Self.decide(rig, authorization: ["Bearer a", "DPoP b"], dpop: [])
        let refusal = try #require(decision.refusal)
        #expect(refusal.statusCode == 400)
        #expect(refusal.wwwAuthenticate.contains { $0.hasPrefix("Bearer error=\"invalid_request\"") })
        #expect(refusal.wwwAuthenticate.contains { $0.hasPrefix("DPoP ") && $0.contains("invalid_request") })
    }

    @Test("The Bearer path is unchanged: an unbound token is accepted, a bound one refused")
    func bearerPath() async throws {
        let rig = try Self.rig()
        try await rig.storage.saveAccessToken(
            token: "plain", clientId: "app", scope: "read", expiresAt: Date().addingTimeInterval(3600),
            audience: nil, keyThumbprint: nil, certificateThumbprint: nil, subject: "alice")
        let bound = try await Self.issue(rig, token: "bound")

        #expect(Self.isValid(await Self.decide(rig, authorization: ["Bearer plain"], dpop: [])))
        let refused = await Self.decide(rig, authorization: ["Bearer \(bound)"], dpop: [])
        #expect(refused.refusal?.statusCode == 401)
        #expect(refused.refusal?.wwwAuthenticate.contains { $0.hasPrefix("Bearer error=\"invalid_token\"") } == true)
        #expect(refused.refusal?.wwwAuthenticate.contains { $0.hasPrefix("DPoP") && !$0.contains("error=") } == true)
    }

    @Test("A token that is not valid token68 is 400")
    func malformedToken() async throws {
        let rig = try Self.rig()
        let decision = await Self.decide(rig, authorization: ["DPoP a b"], dpop: ["x"])
        #expect(decision.refusal?.statusCode == 400)
    }

    // MARK: The proof header

    @Test("A missing or repeated DPoP header is invalid_dpop_proof")
    func proofHeaderCount() async throws {
        let rig = try Self.rig()
        let token = try await Self.issue(rig)
        let made = try Self.proof(rig, token: token)
        for headers in [[], [made, made]] {
            let decision = await Self.decide(rig, authorization: ["DPoP \(token)"], dpop: headers)
            #expect(decision.refusal?.statusCode == 401)
            #expect(decision.refusal?.wwwAuthenticate.contains {
                $0.hasPrefix("DPoP") && $0.contains("invalid_dpop_proof") } == true)
        }
    }

    // MARK: The token

    @Test("An unknown token is invalid_token and its proof is not spent")
    func unknownToken() async throws {
        let rig = try Self.rig()
        let decision = await Self.decide(
            rig, authorization: ["DPoP nothing"], dpop: [try Self.proof(rig, token: "nothing")])
        #expect(decision.refusal?.statusCode == 401)
        #expect(decision.refusal?.wwwAuthenticate.contains {
            $0.hasPrefix("DPoP") && $0.contains(#"error="invalid_token""#) } == true)
        #expect(try await rig.storage.sweepExpiredProofIdentifiers(now: Date().addingTimeInterval(86_400)) == 0)
    }

    @Test("A bearer token presented with the DPoP scheme is refused: its protection would be a lie")
    func bearerTokenWithDPoPScheme() async throws {
        let rig = try Self.rig()
        try await rig.storage.saveAccessToken(
            token: "plain", clientId: "app", scope: "read", expiresAt: Date().addingTimeInterval(3600),
            audience: nil, keyThumbprint: nil, certificateThumbprint: nil, subject: "alice")
        let decision = await Self.decide(
            rig, authorization: ["DPoP plain"], dpop: [try Self.proof(rig, token: "plain")])
        #expect(decision.refusal?.statusCode == 401)
        #expect(decision.refusal?.wwwAuthenticate.contains { $0.contains("not DPoP-bound") } == true)
    }

    // MARK: The proof

    @Test("A proof for another token is refused (ath)")
    func wrongAth() async throws {
        let rig = try Self.rig()
        let token = try await Self.issue(rig)
        for made in [try Self.proof(rig, token: "another"), try Self.proof(rig, token: nil)] {
            let decision = await Self.decide(rig, authorization: ["DPoP \(token)"], dpop: [made])
            #expect(decision.refusal?.statusCode == 401)
            #expect(decision.refusal?.wwwAuthenticate.contains { $0.contains(#"error="invalid_dpop_proof""#) } == true)
        }
    }

    @Test("A proof by another key is refused as an invalid binding")
    func otherKey() async throws {
        let rig = try Self.rig()
        let token = try await Self.issue(rig)
        let thief = try ECDSAP384Signer.generate()
        let decision = await Self.decide(
            rig, authorization: ["DPoP \(token)"], dpop: [try Self.proof(rig, token: token, key: thief)])
        #expect(decision.refusal?.statusCode == 401)
        #expect(decision.refusal?.wwwAuthenticate.contains {
            $0.contains(#"error="invalid_token""#) && $0.contains("Invalid DPoP key binding") } == true)
    }

    @Test("A proof for another method or another URL is refused")
    func methodAndURL() async throws {
        let rig = try Self.rig()
        let token = try await Self.issue(rig)
        let elsewhere = try #require(URL(string: "https://other.example.com/mcp"))
        for made in [try Self.proof(rig, token: token, method: "POST"),
                     try Self.proof(rig, token: token, url: elsewhere)] {
            let decision = await Self.decide(rig, authorization: ["DPoP \(token)"], dpop: [made])
            #expect(decision.refusal?.wwwAuthenticate.contains { $0.contains(#"error="invalid_dpop_proof""#) } == true)
        }
    }

    @Test("A replayed proof is refused", arguments: StoreKind.allCases)
    func replay(store kind: StoreKind) async throws {
        let rig = try Self.rig(kind)
        let token = try await Self.issue(rig)
        let made = try Self.proof(rig, token: token)
        #expect(Self.isValid(await Self.decide(rig, authorization: ["DPoP \(token)"], dpop: [made])))
        let second = await Self.decide(rig, authorization: ["DPoP \(token)"], dpop: [made])
        #expect(second.refusal?.statusCode == 401)
        #expect(second.refusal?.wwwAuthenticate.contains { $0.contains(#"error="invalid_dpop_proof""#) } == true)
    }

    @Test("At the row cap the answer is 503")
    func rowCap() async throws {
        let rig = try Self.rig(maximumTrackedProofs: 1)
        let token = try await Self.issue(rig)
        #expect(Self.isValid(await Self.decide(
            rig, authorization: ["DPoP \(token)"], dpop: [try Self.proof(rig, token: token)])))
        let refused = await Self.decide(
            rig, authorization: ["DPoP \(token)"], dpop: [try Self.proof(rig, token: token)])
        guard case .temporarilyUnavailable = refused.result else {
            Issue.record("expected temporarilyUnavailable, got \(refused.result)")
            return
        }
        #expect(refused.refusal?.statusCode == 503)
    }

    // MARK: Nonces

    @Test("With a resource nonce provider a proof without the nonce is use_dpop_nonce, and the retry works")
    func resourceNonce() async throws {
        let provider = HMACDPoPNonceProvider(context: "rs")
        let rig = try Self.rig(resourceNonces: provider)
        let token = try await Self.issue(rig)
        let challenged = await Self.decide(
            rig, authorization: ["DPoP \(token)"], dpop: [try Self.proof(rig, token: token)])
        let refusal = try #require(challenged.refusal)
        #expect(refusal.statusCode == 401)
        #expect(refusal.wwwAuthenticate.contains { $0.contains(#"error="use_dpop_nonce""#) })
        let nonce = try #require(refusal.dpopNonce)

        let retried = await Self.decide(
            rig, authorization: ["DPoP \(token)"], dpop: [try Self.proof(rig, token: token, nonce: nonce)])
        #expect(Self.isValid(retried), "\(retried)")
    }

    // MARK: Audience and certificate

    @Test("A token for another resource is refused, as on the Bearer path")
    func audience() async throws {
        let rig = try Self.rig()
        let token = try await Self.issue(rig, audience: try #require(URL(string: "https://elsewhere.example")))
        let decision = await Self.decide(
            rig, authorization: ["DPoP \(token)"], dpop: [try Self.proof(rig, token: token)])
        #expect(decision.refusal?.statusCode == 401)
        #expect(decision.refusal?.wwwAuthenticate.contains { $0.contains(#"error="invalid_token""#) } == true)
    }

    @Test("A certificate-bound token is refused here too")
    func certificateBound() async throws {
        let rig = try Self.rig()
        let token = try await Self.issue(rig, certificate: "cert-thumbprint")
        let decision = await Self.decide(
            rig, authorization: ["DPoP \(token)"], dpop: [try Self.proof(rig, token: token)])
        #expect(decision.refusal?.statusCode == 401)
    }

    // MARK: Introspection

    @Test("A bound token introspects through the server with cnf.jkt and token_type DPoP")
    func introspection() async throws {
        let rig = try Self.rig()
        let token = try await Self.issue(rig)
        let result = try await rig.server.introspect(token: token)
        #expect(result.confirmation?.keyThumbprint == rig.thumbprint)
        #expect(result.tokenType == "DPoP")
    }
}
