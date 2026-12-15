import Foundation
import Testing
import SwiftOAuthCore
@testable import SwiftOAuthProvider

/// What a call on a *concrete* store from async code resolves to.
///
/// `InMemoryOAuthStorage` and `OAuthStorage` are actors whose own methods are declared `throws`,
/// while the protocol's defaults for the clock-carrying requirements are declared `async throws`.
/// These tests record, for the one pair that decides it (a CSRF token issued at a given instant),
/// whether the store's own method or the protocol's default runs.
///
/// **What they found (macOS, Swift 6.4.3):** on the concrete type the protocol's default runs, and the
/// default ignores `now`. Through `any OAuthProviderStorage`, which is how ``OAuthServer`` holds a
/// store, the store's own method runs. The first two tests pin the surprising answer so that a
/// change in the compiler or in the stores' declarations shows up as a failure here and in the
/// DocC note on ``OAuthProviderStorage``; they are not a statement that the answer is wanted.
@Suite("Concrete stores and the protocol's defaults")
struct ConcreteStoreResolutionTests {

    private static let longAgo = Date(timeIntervalSince1970: 1_000_000)

    @Test("InMemoryOAuthStorage: a concrete call with now: runs the protocol default, which ignores now")
    func inMemoryConcrete() async throws {
        let storage = InMemoryOAuthStorage()
        let token = try await storage.generateCSRFToken(
            clientId: "c", redirectUri: "https://a.example/cb", expiresIn: 600, now: Self.longAgo)
        let judgedLater = try await storage.validateCSRFToken(
            token: token, clientId: "c", redirectUri: "https://a.example/cb", now: Date())
        #expect(judgedLater.isValid, "the default stamped the token from the wall clock, so it is not expired")
    }

    @Test("OAuthStorage: a concrete call with now: runs the protocol default, which ignores now")
    func sqliteConcrete() async throws {
        let storage = try OAuthStorage(path: ":memory:")
        let token = try await storage.generateCSRFToken(
            clientId: "c", redirectUri: "https://a.example/cb", expiresIn: 600, now: Self.longAgo)
        let judgedLater = try await storage.validateCSRFToken(
            token: token, clientId: "c", redirectUri: "https://a.example/cb", now: Date())
        #expect(judgedLater.isValid, "the default stamped the token from the wall clock, so it is not expired")
    }

    @Test("Through the protocol existential the same call reaches the same method")
    func viaProtocol() async throws {
        let storage: any OAuthProviderStorage = InMemoryOAuthStorage()
        let token = try await storage.generateCSRFToken(
            clientId: "c", redirectUri: "https://a.example/cb", expiresIn: 600, now: Self.longAgo)
        let judgedLater = try await storage.validateCSRFToken(
            token: token, clientId: "c", redirectUri: "https://a.example/cb", now: Date())
        #expect(!judgedLater.isValid)
    }
}
