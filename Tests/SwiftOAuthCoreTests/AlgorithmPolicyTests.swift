import Foundation
import Testing
import SwiftSigning
import SwiftSigningCrypto
@testable import SwiftOAuthCore

/// The algorithm policy 1.0 states, pinned, so that changing it is a decision and not an accident.
///
/// The policy, in words: ES384 is accepted through 2027-06-08 and refused from 2027-06-09 (UTC).
/// ML-DSA-87 is accepted wherever the running process can verify it, on every date. ES256 is
/// never accepted here. ES384 stays the default signer. On 2027-05-01 the owner decides whether to
/// extend the ES384 date or to make ML-DSA-87 the default; either is a minor release.
///
/// Every instant below is written out, never read from the clock, except in the one test whose
/// purpose is to read it (``DecisionTripwire``).
@Suite("Algorithm policy: the dates and the names are pinned")
struct AlgorithmPolicyTests {

    private static let hasMLDSA = !StandardFormatMLDSAVerifier.verifiableAlgorithms.isEmpty

    /// 2027-06-07 12:00:00 UTC: inside the ES384 window.
    static let insideWindow = Date(timeIntervalSince1970: 1_812_412_800 - 43_200)
    /// 2027-06-08 23:59:59 UTC: the last second ES384 is accepted.
    static let lastSecond = Date(timeIntervalSince1970: 1_812_412_800 + 86_399)
    /// 2027-06-09 00:00:00 UTC: the first second it is refused.
    static let firstRefused = Date(timeIntervalSince1970: 1_812_412_800 + 86_400)
    /// A date long after the window.
    static let farFuture = Date(timeIntervalSince1970: 2_000_000_000)

    private static func payload() -> Data { Data("{}".utf8) }

    // MARK: ES384

    @Test("ES384 verifies on 2027-06-07 and through 23:59:59 on 2027-06-08, and not from 2027-06-09 00:00:00")
    func es384Window() throws {
        let signer = try ECDSAP384Signer.generate()
        let keys = try KeyRing([signer.publicKey])
        let token = try CompactJWS.sign(payload: Self.payload(), using: signer, type: "example+jwt")
        for accepted in [Self.insideWindow, Self.lastSecond] {
            #expect(throws: Never.self, "\(accepted)") {
                _ = try CompactJWS.verify(token, using: keys, type: "example+jwt", now: accepted)
            }
        }
        for refused in [Self.firstRefused, Self.farFuture] {
            #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384), "\(refused)") {
                _ = try CompactJWS.verify(token, using: keys, type: "example+jwt", now: refused)
            }
        }
    }

    @Test("ES384 is the algorithm this package signs with unless a host chooses another")
    func es384IsTheDefaultSigner() throws {
        #expect(CompactJWS.algorithm == "ES384")
        #expect(try CompactJWS.makeSigner().algorithm == .ecdsaP384SHA384)
    }

    // MARK: ES256

    @Test("ES256 is not on the allow-list on any date, before the ES384 window ends or after")
    func es256IsNeverAllowed() {
        #expect(!CompactJWS.policy.allowed.contains(.ecdsaP256SHA256))
        for date in [Self.insideWindow, Self.lastSecond, Self.firstRefused, Self.farFuture] {
            #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP256SHA256), "\(date)") {
                try CompactJWS.policy.check(.ecdsaP256SHA256, now: date)
            }
            #expect(!CompactJWS.verifiableAlgorithms(now: date).contains("ES256"), "\(date)")
        }
    }

    @Test("A token whose header says ES256 is refused whatever else is right about it, on both sides of the date")
    func es256TokenIsRefused() throws {
        // The header names ES256; the signature is garbage of the right length. The algorithm is
        // refused before any key is looked at, so no key of ours is needed to prove it.
        let header = Data(#"{"alg":"ES256","typ":"example+jwt","kid":"es256:\#(String(repeating: "0", count: 96))"}"#.utf8)
        let token = [header, Self.payload(), Data(count: 64)]
            .map { $0.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
            .joined(separator: ".")
        let keys = try KeyRing([try ECDSAP384Signer.generate().publicKey])
        for date in [Self.insideWindow, Self.firstRefused] {
            #expect(throws: SigningError.self, "an ES256 token must be refused at \(date)") {
                _ = try CompactJWS.verify(token, using: keys, type: "example+jwt", now: date)
            }
        }
    }

    // MARK: ML-DSA-87

    @Test("ML-DSA-87 has no end date: the policy allows it outright")
    func mldsaHasNoEndDate() {
        #expect(CompactJWS.policy.allowed.contains(.mldsa87))
        #expect(CompactJWS.policy.interimUntil[.mldsa87] == nil)
    }

    @Test("ML-DSA-87 is advertised exactly where this process can verify it, before and after the ES384 date")
    func mldsaFollowsThePlatform() {
        for date in [Self.insideWindow, Self.firstRefused, Self.farFuture] {
            let advertised = CompactJWS.verifiableAlgorithms(now: date)
            #expect(advertised.contains("ML-DSA-87") == Self.hasMLDSA, "\(date)")
        }
    }

    @Test("An ML-DSA-87 token verifies after ES384 has ended, where ML-DSA can be verified",
          .enabled(if: AlgorithmPolicyTests.hasMLDSA))
    func mldsaOutlivesES384() throws {
        let signer = try MLDSA87Signer.generate()
        let keys = try KeyRing([signer.publicKey])
        let token = try CompactJWS.sign(payload: Self.payload(), using: signer, type: "example+jwt")
        for date in [Self.insideWindow, Self.firstRefused, Self.farFuture] {
            #expect(throws: Never.self, "\(date)") {
                _ = try CompactJWS.verify(token, using: keys, type: "example+jwt", now: date)
            }
        }
    }

    @Test("Where ML-DSA cannot be verified, only ES384 is offered: nothing is substituted for it",
          .enabled(if: !AlgorithmPolicyTests.hasMLDSA))
    func mldsaUnavailableOffersOnlyES384() {
        #expect(CompactJWS.verifiableAlgorithms(now: Self.insideWindow) == ["ES384"])
    }
}

/// The one test in this package that reads the real clock, on purpose.
///
/// Everything else injects `now`. This one exists because the ES384 end date, 2027-06-08, is a
/// calendar fact with a deadline that a person must see, and a code comment is not seen. It is
/// red from 2027-05-09, thirty days before the date, once, with instructions. The alternative is
/// the whole suite red on 2027-06-09 for a reason unrelated to anyone's change.
@Suite("Policy decision tripwire: the only test that reads the real date")
struct DecisionTripwire {

    @Test("ES384's end date is more than 30 days away; if this is red, the 2027-05-01 decision is overdue")
    func es384EndIsNotNear() {
        // A calendar fact, not a measurement: nothing here is timed, so load cannot move it. It is
        // a condition on the date, recorded as an issue when it holds, which is the whole test.
        let redFrom = CompactJWS.es384RemovalDate.addingTimeInterval(-30 * 86_400)
        let tooClose = Date() >= redFrom
        #expect(
            !tooClose,
            """
            ES384 stops verifying on 2027-06-09 (CompactJWS.es384RemovalDate) and that is within 30 \
            days. The owner decision dated 2027-05-01 is due, or overdue: \
            (1) extend CompactJWS.es384RemovalDate, after a review of SwiftSigning's \
            cryptography inventory (a minor release); or (2) make ML-DSA-87 the default signer, which \
            needs the measured size of its DPoP proof against header limits and a counterparty that \
            verifies it (a minor release); or both. Then move this test's horizon with the new date. \
            Do not delete it and do not widen the 30 days to silence it.
            """)
    }

    @Test("The decision date, 2027-05-01, comes before the date this test goes red, 2027-05-09")
    func decisionPrecedesTripwire() throws {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try #require(TimeZone(identifier: "UTC"))
        let decision = try #require(calendar.date(from: DateComponents(year: 2027, month: 5, day: 1)))
        let redFrom = CompactJWS.es384RemovalDate.addingTimeInterval(-30 * 86_400)
        #expect(decision < redFrom, "the owner must have decided before the tripwire turns red")
        #expect(redFrom.timeIntervalSince(decision) == 8 * 86_400, "2027-05-01 to 2027-05-09 is eight days")
    }
}
