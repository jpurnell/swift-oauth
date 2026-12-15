public import Foundation
import Crypto
import SwiftSigningCrypto

/// Where a DPoP nonce comes from, and how one a client sent back is checked — RFC 9449 section 8.
///
/// A nonce lets a server bound how long a proof stays usable beyond the clock window: a proof
/// made with a nonce the server issued is only as old as that nonce. The protocol is a seam, so
/// a deployment that wants stored, single-use nonces can provide them; ``HMACDPoPNonceProvider``
/// is the stateless default and holds nothing per nonce.
public protocol DPoPNonceProvider: Sendable {
    /// The nonce a client should use now.
    func currentNonce(now: Date) async throws -> String
    /// Whether a nonce a client presented is one this provider recently issued.
    func accepts(_ nonce: String, now: Date) async throws -> Bool
}

/// A nonce that is a keyed hash of a time step, so nothing is stored — RFC 9449 section 11.1
/// names this construction ("nonces containing the time at the server").
///
/// The nonce is `base64url(counter || tag)`: the step counter as 8 big-endian bytes, then the
/// first 16 bytes of `HMAC-SHA256(key, context || counter)`. That is 32 characters, all of them
/// in the base64url alphabet and so all `NQCHAR` as section 8.1 requires. It is unpredictable
/// because the key is secret, and checking it needs the key and the clock, not a table.
///
/// A fresh random key per process means a restart invalidates every outstanding nonce; the
/// client is told `use_dpop_nonce` and retries, which section 8 describes as self-correcting.
/// Pass a shared key to have several processes accept each other's nonces.
public struct HMACDPoPNonceProvider: DPoPNonceProvider {

    private let key: SymmetricKey
    private let context: String
    private let step: TimeInterval
    private let acceptedPastSteps: Int

    /// Creates a provider.
    ///
    /// - Parameters:
    ///   - key: The secret the nonces are keyed with. Defaults to a fresh random one.
    ///   - context: What these nonces are for: `"as"` for a token endpoint, `"rs"` for a
    ///     resource. A nonce made for one is refused by the other, so one key can serve both.
    ///   - step: How often the nonce changes, in seconds. Defaults to 300. Values below 1 are
    ///     taken as 1.
    ///   - acceptedPastSteps: How many earlier steps are still accepted. Defaults to 1, so a
    ///     nonce is good for between one and two steps.
    public init(
        key: SymmetricKey = SymmetricKey(size: .bits256),
        context: String,
        step: TimeInterval = 300,
        acceptedPastSteps: Int = 1
    ) {
        self.key = key
        self.context = context
        self.step = max(step, 1)
        self.acceptedPastSteps = max(acceptedPastSteps, 0)
    }

    /// The nonce for the step `now` falls in.
    ///
    /// - Parameter now: The current time.
    /// - Returns: A 32-character nonce, the same for every call within one step.
    public func currentNonce(now: Date) async throws -> String {
        nonce(forCounter: counter(at: now))
    }

    /// Whether `nonce` is one this provider made for the current step or an accepted earlier one.
    ///
    /// - Parameters:
    ///   - nonce: What the client sent.
    ///   - now: The current time.
    /// - Returns: `false` for anything malformed, forged, from the future, made for another
    ///   context or key, or older than the accepted steps.
    public func accepts(_ nonce: String, now: Date) async throws -> Bool {
        // Shape first, so that a nonce which is not base64url of the right length is answered
        // `false` here and `Base64URL.decode` below is only ever given something it can read.
        guard nonce.utf8.count == Self.encodedLength, nonce.utf8.allSatisfy(Self.isBase64URL) else {
            return false
        }
        let data = try Base64URL.decode(nonce)
        var presented: UInt64 = 0
        for byte in data.prefix(Self.counterLength) { presented = (presented << 8) | UInt64(byte) }
        let current = counter(at: now)
        // Not from the future, and not older than the steps still accepted.
        guard presented <= current, current - presented <= UInt64(acceptedPastSteps) else { return false }
        return constantTimeEqual(Data(nonce.utf8), Data(self.nonce(forCounter: presented).utf8))
    }

    private static let counterLength = 8
    /// 24 bytes (counter and tag) as unpadded base64url.
    private static let encodedLength = 32

    private static func isBase64URL(_ byte: UInt8) -> Bool {
        switch byte {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"),
             UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "-"), UInt8(ascii: "_"):
            return true
        default:
            return false
        }
    }
    private static let tagLength = 16

    /// The step number a moment falls in.
    ///
    /// - Returns: `date` divided by the step, rounded down; 0 for a moment before 1970 or one
    ///   that is not a finite number, which no honest clock reads and which therefore matches
    ///   no nonce a client was given.
    private func counter(at date: Date) -> UInt64 {
        let steps = (date.timeIntervalSince1970 / step).rounded(.towardZero)
        // Nothing before 1970 and nothing non-finite has a step; `exactly:` is nil for both
        // extremes and for a value too large to represent, rather than trapping.
        guard steps.isFinite, steps > 0, let counter = UInt64(exactly: steps) else { return 0 }
        return counter
    }

    private func nonce(forCounter counter: UInt64) -> String {
        var counterBytes = Data()
        for shift in stride(from: 56, through: 0, by: -8) { counterBytes.append(UInt8((counter >> UInt64(shift)) & 0xFF)) }
        var message = Data(context.utf8)
        message.append(counterBytes)
        let tag = Data(HMAC<SHA256>.authenticationCode(for: message, using: key).prefix(Self.tagLength))
        return Base64URL.encode(counterBytes + tag)
    }
}

/// Byte-wise equality that takes the same time wherever the inputs differ.
///
/// Used for nonce tags, key thumbprints and `ath`: a comparison that stops at the first
/// difference tells a caller how much of a guess was right.
package func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
    var difference = UInt8(truncatingIfNeeded: lhs.count ^ rhs.count)
    let length = max(lhs.count, rhs.count)
    for index in 0..<length {
        let left = index < lhs.count ? lhs[lhs.startIndex + index] : 0
        let right = index < rhs.count ? rhs[rhs.startIndex + index] : 0
        difference |= left ^ right
    }
    return difference == 0 && lhs.count == rhs.count
}

/// ``constantTimeEqual(_:_:)`` over the UTF-8 of two strings.
package func constantTimeEqual(_ lhs: String, _ rhs: String) -> Bool {
    constantTimeEqual(Data(lhs.utf8), Data(rhs.utf8))
}
