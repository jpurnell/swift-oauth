import Foundation
import Crypto
import Testing
@testable import SwiftOAuthCore

/// The stateless nonce — RFC 9449 section 8 and 11.1.
@Suite("RFC 9449 — HMAC DPoP nonces")
struct DPoPNonceTests {

    private let key = SymmetricKey(data: Data(repeating: 7, count: 32))
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    private func provider(
        key: SymmetricKey? = nil, context: String = "as", acceptedPastSteps: Int = 1
    ) -> HMACDPoPNonceProvider {
        HMACDPoPNonceProvider(
            key: key ?? self.key, context: context, step: 300, acceptedPastSteps: acceptedPastSteps)
    }

    @Test("The current nonce is accepted")
    func currentIsAccepted() async throws {
        let p = provider()
        let nonce = try await p.currentNonce(now: t0)
        #expect(try await p.accepts(nonce, now: t0))
    }

    @Test("The previous step is still accepted, two steps old is not")
    func pastSteps() async throws {
        let p = provider()
        let nonce = try await p.currentNonce(now: t0)
        #expect(try await p.accepts(nonce, now: t0.addingTimeInterval(300)))
        #expect(try await p.accepts(nonce, now: t0.addingTimeInterval(599)) )
        #expect(try await p.accepts(nonce, now: t0.addingTimeInterval(900)) == false)
    }

    @Test("A nonce is not good before it was issued")
    func futureNonce() async throws {
        let p = provider()
        let later = try await p.currentNonce(now: t0.addingTimeInterval(900))
        #expect(try await p.accepts(later, now: t0) == false)
    }

    @Test("A nonce made for another context is refused")
    func contextIsBound() async throws {
        let nonce = try await provider(context: "as").currentNonce(now: t0)
        #expect(try await provider(context: "rs").accepts(nonce, now: t0) == false)
    }

    @Test("A nonce made under another key is refused")
    func keyIsBound() async throws {
        let nonce = try await provider().currentNonce(now: t0)
        let other = provider(key: SymmetricKey(data: Data(repeating: 9, count: 32)))
        #expect(try await other.accepts(nonce, now: t0) == false)
    }

    @Test("A tampered tag, a short nonce and garbage are refused")
    func tamperedIsRefused() async throws {
        let p = provider()
        let nonce = try await p.currentNonce(now: t0)
        let flipped = String(nonce.dropLast()) + (nonce.last == "A" ? "B" : "A")
        #expect(try await p.accepts(flipped, now: t0) == false)
        #expect(try await p.accepts("", now: t0) == false)
        #expect(try await p.accepts("short", now: t0) == false)
        #expect(try await p.accepts("!!!!not base64!!!!!!!!!!!!!!!!!!!!!!", now: t0) == false)
    }

    @Test("Same key, context and time give the same nonce; another key gives another")
    func determinism() async throws {
        let a = try await provider().currentNonce(now: t0)
        let b = try await provider().currentNonce(now: t0.addingTimeInterval(10))
        #expect(a == b)
        let other = try await provider(key: SymmetricKey(data: Data(repeating: 1, count: 32)))
            .currentNonce(now: t0)
        #expect(a != other)
    }

    @Test("A nonce is 32 characters of the base64url alphabet, which is all NQCHAR")
    func shape() async throws {
        let nonce = try await provider().currentNonce(now: t0)
        #expect(nonce.count == 32)
        #expect(nonce.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") })
    }

    @Test("acceptedPastSteps of 0 accepts only the current step")
    func noPastSteps() async throws {
        let p = provider(acceptedPastSteps: 0)
        let nonce = try await p.currentNonce(now: t0)
        #expect(try await p.accepts(nonce, now: t0.addingTimeInterval(300)) == false)
    }
}
