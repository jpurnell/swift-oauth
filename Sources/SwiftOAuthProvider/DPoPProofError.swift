import Foundation
import SwiftOAuthCore

/// Why a DPoP proof was refused — RFC 9449 §5 and §7.1.
///
/// Every case but one carries the same wire code, `invalid_dpop_proof`: §5 gives it as the error
/// a token endpoint returns for an invalid proof, and §7.1 as the `WWW-Authenticate` error a
/// resource returns when "the DPoP proof itself was deemed invalid". A replay is an invalid
/// proof, so it is not given a code of its own. The exception is ``useNonce(_:)``, which is not a
/// refusal of the proof but a request to make it again with a nonce (§8), and has the code
/// `use_dpop_nonce`.
///
/// A separate type rather than a case of `OAuthError`: that enum is public and switched over
/// by consumers, and a new case would stop their code compiling.
public enum DPoPProofError: Error, Equatable, Sendable {
    /// The proof failed an RFC 9449 §4.3 check (signature, `htm`, `htu`, freshness, shape).
    case invalidProof(String)
    /// The proof's `jti` had already been presented within its acceptance window — §11.1.
    case replayed
    /// The server requires its nonce in the proof, and this one carried none or another — §8.
    ///
    /// The associated value is the nonce to use, to be sent as the `DPoP-Nonce` header.
    case useNonce(String)

    /// The wire error code: `invalid_dpop_proof`, or `use_dpop_nonce` for ``useNonce(_:)``.
    public var errorCode: String {
        switch self {
        case .invalidProof, .replayed: return "invalid_dpop_proof"
        case .useNonce: return "use_dpop_nonce"
        }
    }

    /// A human-readable reason, for `error_description`.
    public var errorDescription: String {
        switch self {
        case .invalidProof(let reason): return reason
        case .replayed: return "The DPoP proof has already been used."
        case .useNonce: return "Authorization server requires nonce in DPoP proof"
        }
    }

    /// The nonce the client should retry with, for ``useNonce(_:)``; `nil` for every other case.
    public var nonce: String? {
        guard case .useNonce(let nonce) = self else { return nil }
        return nonce
    }

    /// A `WWW-Authenticate` challenge for a protected resource that refuses this proof — §7.1.
    ///
    /// Names the algorithms this server verifies in `algs` (§7.1), so a client that sent a proof
    /// this server cannot read learns what to send. The status to send with it is `401`. At the
    /// token endpoint use ``errorCode`` and ``errorDescription`` in an ordinary RFC 6749 §5.2 error
    /// body with status `400`.
    public var challenge: String {
        let description = Self.quoted(errorDescription)
        return #"DPoP algs="\#(Self.algorithms)", error="\#(errorCode)", error_description="\#(description)""#
    }

    /// The `algs` value of a DPoP challenge: the proof algorithms this build verifies, space
    /// separated (RFC 9449 §7.1).
    static var algorithms: String { CompactJWS.verifiableAlgorithms().joined(separator: " ") }

    /// A string safe inside a quoted-string parameter: no backslash, and no double quote.
    static func quoted(_ text: String) -> String {
        text.replacingOccurrences(of: "\\", with: "").replacingOccurrences(of: "\"", with: "'")
    }
}
