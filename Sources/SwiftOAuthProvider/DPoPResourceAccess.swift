import Foundation
import SwiftOAuthCore
#if canImport(os)
import os
#endif

/// What a resource should do with a request, and what to tell the caller if it refuses —
/// RFC 9449 section 7.
public struct ResourceAccessDecision: Sendable {
    /// ``TokenValidationResult/valid(_:)`` when the request may proceed; otherwise the reason it
    /// may not, or ``TokenValidationResult/temporarilyUnavailable(retryAfter:)`` for a busy store,
    /// which is answered with ``OAuthHTTPHandler/temporarilyUnavailableResponse(retryAfter:)``.
    public let result: TokenValidationResult
    /// What to send back. Non-`nil` exactly when ``result`` is not `valid`.
    public let refusal: ResourceRefusal?

    /// Creates a decision.
    ///
    /// - Parameters:
    ///   - result: The outcome.
    ///   - refusal: The refusal to send, for any outcome but `valid`.
    public init(result: TokenValidationResult, refusal: ResourceRefusal?) {
        self.result = result
        self.refusal = refusal
    }
}

/// The response a resource sends when it refuses a request that presented a token.
public struct ResourceRefusal: Sendable, Equatable {
    /// `401`, `400` for credentials that cannot be told apart, or `503` for a store that is busy.
    public let statusCode: Int
    /// One `WWW-Authenticate` challenge per scheme, each to be its own header (RFC 9449 section
    /// 7.2): a request with no credential gets both a `Bearer` and a `DPoP` challenge, and the
    /// one for the scheme the caller attempted carries the error.
    public let wwwAuthenticate: [String]
    /// A nonce to send as the `DPoP-Nonce` header, when the refusal is `use_dpop_nonce`.
    public let dpopNonce: String?

    /// Creates a refusal.
    ///
    /// - Parameters:
    ///   - statusCode: The status to send.
    ///   - wwwAuthenticate: The challenges, one header each.
    ///   - dpopNonce: The `DPoP-Nonce` header, if any.
    public init(statusCode: Int, wwwAuthenticate: [String], dpopNonce: String? = nil) {
        self.statusCode = statusCode
        self.wwwAuthenticate = wwwAuthenticate
        self.dpopNonce = dpopNonce
    }
}

extension OAuthHTTPHandler {

    /// The entry point for a resource that accepts both `Bearer` and `DPoP` credentials — RFC 9449
    /// section 7.
    ///
    /// ``validateBearerToken(authHeader:acceptingAudiences:)`` stays, and keeps refusing a bound
    /// token. This one adds the scheme that accepts it, and checks, in this order and refusing at
    /// the first failure:
    ///
    /// 1. At most one `Authorization` value; two are `400`.
    /// 2. A credential at all; none is `401` with both challenges.
    /// 3. The `Bearer` scheme goes to the existing path, unchanged.
    /// 4. The `DPoP` scheme: the token is well-formed (token68).
    /// 5. Exactly one `DPoP` header.
    /// 6. The token exists and is live. Before any signature work, so an unknown token costs one
    ///    read and records nothing.
    /// 7. The token is **bound**. A bearer token sent as `DPoP` is refused, since accepting it
    ///    would tell a client its protection works when it does not.
    /// 8. The proof: `typ`, algorithm, signature, public-only `jwk`, `htm`, `htu`, `iat`, `jti`
    ///    length, and `ath` against this token.
    /// 9. The resource nonce, if this handler has a provider.
    /// 10. The proof's key is the key the token is bound to, compared in constant time.
    /// 11. The audience and certificate checks of the `Bearer` path.
    /// 12. The proof's identifier is recorded, last, so a request refused above does not spend it.
    ///
    /// - Parameters:
    ///   - authorization: Every `Authorization` header value on the request.
    ///   - dpopHeaders: Every `DPoP` header value on the request.
    ///   - method: The request's HTTP method.
    ///   - url: The request URL as this resource is addressed — what the proof's `htu` must name.
    ///     A proxy that rewrites it must be undone before this call.
    ///   - acceptingAudiences: Which audiences to honour. Defaults to ``AcceptedAudiences/ownResource``.
    /// - Returns: The decision, and the refusal to send when there is one.
    public func validateAuthorizedRequest(
        authorization: [String],
        dpopHeaders: [String],
        method: String,
        url: URL,
        acceptingAudiences: AcceptedAudiences = .ownResource
    ) async -> ResourceAccessDecision {
        guard authorization.count <= 1 else {
            return Self.refuse(
                400, reason: "Multiple methods used to include access token", code: "invalid_request",
                scheme: .both)
        }
        guard let header = authorization.first else {
            return Self.refuse(
                401, reason: "Missing Authorization header", code: nil, scheme: .neither)
        }
        let lowered = header.lowercased()
        if lowered.hasPrefix("bearer ") {
            return await bearerDecision(header, acceptingAudiences: acceptingAudiences)
        }
        guard lowered.hasPrefix("dpop ") else {
            return Self.refuse(
                401, reason: "Unsupported authorization scheme", code: nil, scheme: .neither)
        }
        let token = String(header.dropFirst("dpop ".count))
        guard Self.isToken68(token) else {
            return Self.refuse(
                400, reason: "The DPoP credential is not a valid token", code: "invalid_request",
                scheme: .dpop)
        }
        return await dpopDecision(
            token: token, dpopHeaders: dpopHeaders, method: method, url: url,
            acceptingAudiences: acceptingAudiences)
    }

    // MARK: Steps

    private func bearerDecision(
        _ header: String, acceptingAudiences: AcceptedAudiences
    ) async -> ResourceAccessDecision {
        let result = await validateBearerToken(authHeader: header, acceptingAudiences: acceptingAudiences)
        switch result {
        case .valid:
            return ResourceAccessDecision(result: result, refusal: nil)
        case .invalid(let reason):
            return Self.refuse(401, reason: reason, code: "invalid_token", scheme: .bearer)
        case .temporarilyUnavailable:
            return ResourceAccessDecision(
                result: result, refusal: ResourceRefusal(statusCode: 503, wwwAuthenticate: []))
        }
    }

    private func dpopDecision(
        token: String, dpopHeaders: [String], method: String, url: URL,
        acceptingAudiences: AcceptedAudiences
    ) async -> ResourceAccessDecision {
        guard dpopHeaders.count == 1, let proof = dpopHeaders.first else {
            return Self.refuse(
                401, reason: "A single DPoP proof is required", code: "invalid_dpop_proof", scheme: .dpop)
        }

        let validated: TokenValidationResult.ValidatedToken
        do {
            switch try await server.validateAccessToken(token) {
            case .valid(let found):
                validated = found
            case .invalid(let reason):
                return Self.refuse(401, reason: reason, code: "invalid_token", scheme: .dpop)
            case .temporarilyUnavailable(let retryAfter):
                return Self.busy(retryAfter: retryAfter)
            }
        } catch OAuthError.temporarilyUnavailable {
            // A lock is not a verdict on the token: 503, not 401, so the client does not re-authorize.
            #if canImport(os)
            logger.error("DPoP validation hit a busy token store; the token's validity is unknown")
            #endif
            return Self.busy(retryAfter: Int(Self.retryAfterSeconds) ?? 5)
        } catch {
            #if canImport(os)
            logger.error("DPoP validation failed in storage: \(error.localizedDescription, privacy: .public)")
            #endif
            return Self.refuse(401, reason: "Token validation failed", code: "invalid_token", scheme: .dpop)
        }

        guard let boundKey = validated.keyThumbprint else {
            return Self.refuse(
                401, reason: "This token is not DPoP-bound.", code: "invalid_token", scheme: .dpop)
        }

        let now = server.clock()
        let verified: DPoPProof.Verified
        do {
            verified = try await server.checkDPoPProof(
                proof, method: method, url: url, accessToken: token, now: now)
        } catch let error as DPoPProofError {
            #if canImport(os)
            logger.debug("DPoP proof refused at a resource: \(error.errorCode, privacy: .public)")
            #endif
            return Self.refuse(401, reason: error.errorDescription, code: error.errorCode, scheme: .dpop)
        } catch {
            #if canImport(os)
            logger.error("DPoP proof check failed unexpectedly: \(error.localizedDescription, privacy: .public)")
            #endif
            return Self.refuse(401, reason: "The DPoP proof did not verify", code: "invalid_dpop_proof", scheme: .dpop)
        }

        if let nonces = resourceNonces {
            do {
                guard let presented = verified.nonce, try await nonces.accepts(presented, now: now) else {
                    let fresh = try await nonces.currentNonce(now: now)
                    return Self.refuse(
                        401, reason: "Resource server requires nonce in DPoP proof",
                        code: "use_dpop_nonce", scheme: .dpop, nonce: fresh)
                }
            } catch {
                #if canImport(os)
                logger.error("DPoP nonce provider failed: \(error.localizedDescription, privacy: .public)")
                #endif
                return Self.refuse(401, reason: "Token validation failed", code: "invalid_token", scheme: .dpop)
            }
        }

        guard constantTimeEqual(verified.thumbprint, boundKey) else {
            return Self.refuse(
                401, reason: "Invalid DPoP key binding", code: "invalid_token", scheme: .dpop)
        }

        if let reason = await Self.bindingRefusal(
            for: validated, accepting: acceptingAudiences, server: server, checkingKey: false) {
            return Self.refuse(401, reason: reason, code: "invalid_token", scheme: .dpop)
        }

        do {
            try await server.claimDPoPProof(verified, now: now)
        } catch let error as DPoPProofError {
            #if canImport(os)
            logger.debug("DPoP proof replayed at a resource: \(error.errorCode, privacy: .public)")
            #endif
            return Self.refuse(401, reason: error.errorDescription, code: error.errorCode, scheme: .dpop)
        } catch OAuthError.temporarilyUnavailable {
            #if canImport(os)
            logger.error("The DPoP replay table is full; a proof could not be recorded")
            #endif
            return Self.busy(retryAfter: Int(Self.retryAfterSeconds) ?? 5)
        } catch {
            #if canImport(os)
            logger.error("DPoP proof could not be recorded: \(error.localizedDescription, privacy: .public)")
            #endif
            return Self.refuse(401, reason: "Token validation failed", code: "invalid_token", scheme: .dpop)
        }
        return ResourceAccessDecision(result: .valid(validated), refusal: nil)
    }

    // MARK: Shared with the Bearer path

    /// The refusals both entry points make for a valid token, in one place so the two cannot drift:
    /// a token bound to a key (on the `Bearer` path only: `checkingKey`), minted for another
    /// resource, or bound to a client certificate.
    ///
    /// - Returns: The reason, or `nil` when the token may be honoured.
    static func bindingRefusal(
        for validated: TokenValidationResult.ValidatedToken,
        accepting acceptingAudiences: AcceptedAudiences,
        server: OAuthServer,
        checkingKey: Bool
    ) async -> String? {
        if checkingKey, validated.keyThumbprint != nil {
            return "This token is bound to a key and must be presented with the "
                + "DPoP scheme, with a proof — not as a bearer token."
        }
        // The audience is a claim about where this token may be spent, and until
        // something refuses a token spent elsewhere it is decoration. Compared against
        // what this deployment *advertises* rather than against the issuer: those are
        // the same string only for a colocated deployment, and assuming they are equal
        // is the defect `ResourceIdentity` exists to prevent — it would refuse a
        // correct token at any resource server whose authorization server is elsewhere.
        if case .ownResource = acceptingAudiences, let audience = validated.audience {
            let ours = await server.getProtectedResourceMetadata().resource
            // The same resource by RFC 3986 §6.2, not the same string: a client that
            // parses `https://host:9080` and sends back `https://host:9080/` named this
            // resource, and the policy that issued the token already said so.
            let sameResource = URL(string: ours).map {
                ResourceIndicatorPolicy.isSameResource(audience, $0)
            } ?? (audience.absoluteString == ours)
            if !sameResource {
                return "This token was issued for \(audience.absoluteString) and "
                    + "this resource is \(ours). Obtain a token naming this "
                    + "resource in the `resource` parameter (RFC 8707)."
            }
        }
        if validated.certificateThumbprint != nil {
            // RFC 8705 §3: the same failure with a different key. Accepting it here
            // accepts it without the certificate being checked, and the binding is
            // gone with nothing to show for it.
            return "This token is bound to a client certificate and is only valid "
                + "on a mutually-authenticated connection presenting it."
        }
        return nil
    }

    // MARK: Building refusals

    private enum Scheme { case bearer, dpop, both, neither }

    /// A refusal naming `reason`, with a challenge per scheme and the error on the attempted one.
    private static func refuse(
        _ status: Int, reason: String, code: String?, scheme: Scheme, nonce: String? = nil
    ) -> ResourceAccessDecision {
        let described = DPoPProofError.quoted(reason)
        let bearerError = code.map { #"Bearer error="\#($0)", error_description="\#(described)""# }
        let dpopError = code.map {
            #"DPoP algs="\#(DPoPProofError.algorithms)", error="\#($0)", error_description="\#(described)""#
        }
        let bearerPlain = "Bearer"
        let dpopPlain = #"DPoP algs="\#(DPoPProofError.algorithms)""#
        let challenges: [String]
        switch scheme {
        case .bearer: challenges = [bearerError ?? bearerPlain, dpopPlain]
        case .dpop: challenges = [bearerPlain, dpopError ?? dpopPlain]
        case .both: challenges = [bearerError ?? bearerPlain, dpopError ?? dpopPlain]
        case .neither: challenges = [bearerPlain, dpopPlain]
        }
        return ResourceAccessDecision(
            result: .invalid(reason: reason),
            refusal: ResourceRefusal(statusCode: status, wwwAuthenticate: challenges, dpopNonce: nonce))
    }

    private static func busy(retryAfter: Int) -> ResourceAccessDecision {
        ResourceAccessDecision(
            result: .temporarilyUnavailable(retryAfter: retryAfter),
            refusal: ResourceRefusal(statusCode: 503, wwwAuthenticate: []))
    }

    /// RFC 7235 `token68`: `1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="`.
    static func isToken68(_ text: String) -> Bool {
        var seenPadding = false
        var count = 0
        for scalar in text.unicodeScalars {
            if scalar == "=" {
                seenPadding = true
                continue
            }
            if seenPadding { return false }
            let allowed = (scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar)))
                || "-._~+/".unicodeScalars.contains(scalar)
            guard allowed else { return false }
            count += 1
        }
        return count > 0
    }
}
