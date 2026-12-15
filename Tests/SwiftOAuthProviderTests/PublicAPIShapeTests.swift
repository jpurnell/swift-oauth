import Foundation
import Testing
import SwiftSigning
import SwiftSigningCrypto
import SwiftOAuthCore
import SwiftOAuthProvider

/// The shape of the public API that 1.0 freezes, for what the freeze changed.
///
/// This file imports the products as a consumer does (no `@testable`), so a symbol that is
/// internal fails to compile here, and a function reference with an exact type pins the exact
/// parameter list: a defaulted parameter changes the type of an unapplied reference, so an extra
/// parameter that is still there is a compile error, not a passing test.
///
/// `swift package diagnose-api-breaking-changes` is the full comparison against the previous
/// release; this is the part a test can say in code.
@Suite("1.0 public API shape")
struct PublicAPIShapeTests {

    /// `acceptingEarlierTokens` was deleted at 1.0.0. Strictness (a `kid`, the registered `typ`) is the
    /// only behaviour, so the function takes the token, who it is for, and the keys and the time.
    @Test("RequestObject.verify has no acceptingEarlierTokens parameter")
    func requestObjectVerifyShape() throws {
        let verify: (String, String, String, KeyRing, Date) throws -> RequestObject = RequestObject.verify
        let keys = try KeyRing([ECDSAP384Signer.generate().publicKey])
        // Not a token at all: refused, and refused the same way whatever the caller would have wished.
        #expect(throws: (any Error).self) {
            _ = try verify("not.a.token", "client", "https://as.example", keys, Date())
        }
    }

    @Test("The type a request object must carry is the registered one")
    func requestObjectType() {
        #expect(RequestObject.type == "oauth-authz-req+jwt")
    }
}
