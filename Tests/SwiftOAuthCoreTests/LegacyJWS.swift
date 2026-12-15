import Foundation
import SwiftSigning
import SwiftSigningCrypto
@testable import SwiftOAuthCore

/// Verification of a token in the form this package wrote through 1.0.0-beta.17 and that clients
/// without explicit typing still write: no `kid`, and a `typ` of `JWT` or none.
///
/// The package itself no longer reads that form (`acceptingEarlierTokens` was removed at 1.0.0),
/// but several tests use hand-made tokens of it to prove how SwiftSigning refuses a bad
/// signature, a wrong-length signature or a disallowed algorithm. They go to SwiftSigning
/// directly, here, and nowhere in `Sources/` does anything accept what this accepts.
enum LegacyJWS {
    static func verify(_ token: String, using keys: KeyRing, type: String, now: Date) throws -> Data {
        let verifier = try JWSVerifier(keyRing: keys, acceptingTokensWithoutKeyIdentifier: true)
        let expected = JWSTypeRequirement([JWSType(type), .jwt], orUntyped: true)
        return try verifier.verify(token, expectedType: expected, policy: CompactJWS.policy, now: now).payload
    }
}
