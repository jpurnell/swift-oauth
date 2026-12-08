import Foundation
import Crypto

/// A minimal JWS in compact serialization — RFC 7515, ES384 only.
///
/// swift-crypto carries every primitive this needs and no JOSE layer: there is no JWS type, so
/// compact serialization, base64url and verification are ours. Written once here for RFC 9101
/// and reused by RFC 9449, rather than taking a JOSE dependency for two features.
///
/// ## One algorithm, deliberately
///
/// ES384 (ECDSA over P-384 with SHA-384, RFC 7518 §3.4) and nothing else. The two
/// most-exploited JWT flaws both come from a verifier deciding what to do based on what the
/// token *says* about itself:
///
/// - **`alg: none`** — the token declares itself unsigned and a credulous verifier agrees.
/// - **Algorithm confusion** — a token declares `HS256`, and a verifier that switches on the
///   header verifies an HMAC using the *public* key as the shared secret. The public key is
///   public, so anyone can forge it.
///
/// Accepting exactly one algorithm makes both unrepresentable rather than guarded against.
/// The header's `alg` is read only to be *rejected* if it is not `ES384`; it never selects
/// what happens next. That includes `ES256`: a token signed over P-256 is refused as
/// ``Failure/unsupportedAlgorithm(_:)`` like any other, and there is no fallback to it.
public enum CompactJWS {

    /// The one algorithm this type signs with and accepts, as it appears in a header's `alg`
    /// and in server metadata: `ES384`.
    ///
    /// A name to print, not a switch: nothing reads it to choose how to verify.
    public static let algorithm = "ES384"

    /// What can go wrong reading a JWS.
    public enum Failure: Error, Equatable {
        /// Not three dot-separated parts.
        case malformed
        /// The header did not declare `ES384`. Carries what it declared instead, if anything.
        case unsupportedAlgorithm(String?)
        /// A segment was not valid base64url.
        case invalidEncoding
        /// The signature did not verify against the given key.
        case signatureRejected
    }

    /// Signs a payload with ES384.
    ///
    /// - Parameters:
    ///   - payload: The bytes to sign, usually JSON.
    ///   - key: The signing key.
    ///   - headerJSON: The JOSE header, when the caller needs a specific one. DPoP requires
    ///     `typ: dpop+jwt` and the public JWK inside it; RFC 9101 needs the plain header, which
    ///     is the default. Supplying a header does **not** let a caller change the algorithm:
    ///     the signature is ES384 whatever the header says, and `verify(_:using:)` refuses a
    ///     header that says anything else, which is the defence against `alg: none` and
    ///     against algorithm confusion.
    /// - Returns: The compact serialization, `header.payload.signature`.
    /// - Throws: If the signature could not be produced.
    public static func sign(
        payload: Data,
        using key: P384.Signing.PrivateKey,
        header headerJSON: Data? = nil
    ) throws -> String {
        // Defaulted rather than always fixed: DPoP needs `typ: dpop+jwt` and the public key in
        // the header, and RFC 9101 needs the plain one. The `alg` is still not a choice — a
        // caller supplying a header does not get to change the algorithm, because `verify`
        // accepts only ES384 and refuses a header that claims otherwise.
        let header = headerJSON ?? Data(#"{"alg":"\#(algorithm)","typ":"JWT"}"#.utf8)
        let signingInput = "\(base64URL(header)).\(base64URL(payload))"
        // The digest is named rather than left to the key type's default: RFC 7518 §3.4 fixes
        // SHA-384 for ES384, and that should be readable here.
        let signature = try key.signature(for: SHA384.hash(data: Data(signingInput.utf8)))
        // `rawRepresentation` is the 96-byte r‖s pair JWS specifies, 48 bytes each. The DER
        // encoding, which is the other property on this type, is not what goes on the wire.
        return "\(signingInput).\(base64URL(signature.rawRepresentation))"
    }

    /// The header of a compact JWS, without verifying anything.
    ///
    /// Needed by DPoP, whose verifying key is *inside* the header — so it has to be read before
    /// there is a key to check the signature with. That inversion is the reason this is
    /// separate and named for what it does: an untrusted read. Nothing here may be acted on
    /// until ``verify(_:using:)`` has succeeded with the key it yields.
    ///
    /// - Parameter token: The compact serialization.
    /// - Returns: The decoded header bytes, or `nil` if the token is not three parts.
    public static func unverifiedHeader(_ token: String) -> Data? {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return nil }
        return decodeBase64URL(String(parts[0]))
    }

    /// Verifies a compact JWS and returns its payload.
    ///
    /// - Parameters:
    ///   - token: The compact serialization.
    ///   - key: The public key the signature must verify against.
    /// - Returns: The payload bytes, once the signature has verified. **Never** before: a
    ///   caller that could read the payload of an unverified token would eventually act on one.
    /// - Throws: ``Failure`` describing what was wrong.
    public static func verify(_ token: String, using key: P384.Signing.PublicKey) throws -> Data {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { throw Failure.malformed }

        guard let headerData = decodeBase64URL(String(parts[0])),
              let payloadData = decodeBase64URL(String(parts[1])),
              let signatureData = decodeBase64URL(String(parts[2])) else {
            throw Failure.invalidEncoding
        }

        // Read only to refuse. This value never selects a code path — that is the whole
        // defence against `none` and against algorithm confusion.
        let algorithm: String?
        do {
            let header = try JSONSerialization.jsonObject(with: headerData) as? [String: Any]
            algorithm = header?["alg"] as? String
        } catch {
            // A header that will not parse declares no algorithm, and is refused as such.
            throw Failure.unsupportedAlgorithm(nil)
        }
        guard algorithm == Self.algorithm else { throw Failure.unsupportedAlgorithm(algorithm) }

        // Anything but 96 bytes is not an ES384 signature, a 64-byte ES256 one included.
        let signature: P384.Signing.ECDSASignature
        do {
            signature = try P384.Signing.ECDSASignature(rawRepresentation: signatureData)
        } catch {
            throw Failure.signatureRejected
        }

        let digest = SHA384.hash(data: Data("\(parts[0]).\(parts[1])".utf8))
        guard key.isValidSignature(signature, for: digest) else {
            throw Failure.signatureRejected
        }
        return payloadData
    }

    /// base64url without padding — RFC 7515 §2.
    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Decodes base64url, restoring the padding it omits.
    static func decodeBase64URL(_ string: String) -> Data? {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64 += "=" }
        return Data(base64Encoded: base64)
    }
}
