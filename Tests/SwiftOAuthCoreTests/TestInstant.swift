import Foundation

/// The one instant the tests in this module that sign or verify ES384 run at.
///
/// ES384 stops verifying on 2027-06-09 (`CompactJWS.es384RemovalDate`). A test that signs it and
/// verifies at `Date()` is red from that day for a reason that has nothing to do with the change
/// under test. So the tests choose the moment they run at, and it is inside the window. The
/// proof's `iat` and the verification's `now` are the same value here, so the freshness rule is
/// judged against it and not against the machine's clock.
///
/// 2025-10-09 08:53:20 UTC: before the removal date for as long as this package states one.
/// `AlgorithmPolicyTests` and `DecisionTripwire` are where the dates themselves are pinned.
enum TestInstant {
    static let signing = Date(timeIntervalSince1970: 1_760_000_000)
}
