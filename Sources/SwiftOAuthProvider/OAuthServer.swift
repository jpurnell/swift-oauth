import Foundation
import SwiftSigning
import SwiftOAuthCore

/// OAuth 2.0 Authorization Server implementation
///
/// Implements RFC 6749 (OAuth 2.0), RFC 7636 (PKCE), RFC 7591 (Dynamic Client Registration),
/// and RFC 8414 (Authorization Server Metadata).
///
/// ## Overview
///
/// `OAuthServer` provides the complete OAuth 2.0 authorization code flow:
/// 1. Client registration (dynamic or pre-configured)
/// 2. Authorization request handling
/// 3. Token issuance and refresh
/// 4. Token validation and revocation
///
/// ## Example
///
/// ```swift
/// // The three request values arrive from the wire; this shows what the server
/// // does with them, not how they are parsed.
/// func serve(
///     request: ClientRegistrationRequest,
///     authRequest: AuthorizationRequest,
///     tokenRequest: TokenRequest
/// ) async throws {
///     let storage = try OAuthStorage(path: "~/.businessmath-mcp/oauth.db")
///     let server = await OAuthServer(
///         storage: storage,
///         issuer: "https://mcp.example.com",
///         // What this deployment offers, and what it routes. Neither has a default: a
///         // document that promises scopes or endpoints nobody serves is worse than one that
///         // promises nothing.
///         scopesSupported: ["files:read", "files:write"],
///         served: .core,
///         // This server both issues tokens and protects the resource. A deployment whose
///         // authorization server is elsewhere names it here instead.
///         resourceIdentity: .colocated)
///
///     // Get server metadata
///     let metadata = await server.getMetadata()
///
///     // Register a client
///     let client = try await server.registerClient(request)
///
///     // Handle authorization
///     let authResponse = try await server.handleAuthorizationRequest(authRequest)
///
///     // Exchange code for tokens
///     let tokens = try await server.handleTokenRequest(tokenRequest)
/// }
/// ```
public actor OAuthServer {

    // MARK: - Properties

    // Not `private`: the DPoP handling lives in `DPoPTokenEndpoint.swift`, an extension in its
    // own file so this one does not grow, and an extension in another file cannot see `private`.
    let storage: any OAuthProviderStorage
    /// The issuer this server was built with: the base of its endpoint URLs.
    ///
    /// Readable without awaiting, as ``served`` is, so that a router can be built around the server
    /// from the server alone, with nothing passed a second time to drift from it.
    public nonisolated let issuer: String

    /// Whether this server issues DPoP-bound tokens, and how it checks proofs — RFC 9449.
    ///
    /// ``DPoPPolicy/off`` unless the initializer was given another, and then the server behaves
    /// exactly as it did before DPoP was finished: a `DPoP` header at the token endpoint is ignored.
    public let dpop: DPoPPolicy

    /// The scopes this deployment offers, advertised in both metadata documents.
    ///
    /// Supplied by the consumer with **no default**. A default of `[]` produces an empty
    /// document silently; any other default invents scopes the deployment never chose, which is
    /// what this package did until now — one consumer advertised three MCP scopes purely
    /// because this code named them. `nil` means "advertise none", and it is a decision a
    /// caller makes rather than inherits.
    private let scopesSupported: [String]?

    /// What this deployment serves, as given. Its endpoint values are as declared; the URLs the
    /// metadata publishes for them are in ``getMetadata()``.
    public nonisolated let served: ServedCapabilities

    /// Who this deployment is, as a protected resource.
    private let resourceIdentity: ResourceIdentity

    /// How long a pushed authorization request is good for — RFC 9126 §2.2 suggests
    /// "relatively short", on the order of a minute, since the client redirects immediately.
    private let pushedRequestLifetime: TimeInterval = 90

    /// How long a device code is good for — RFC 8628 suggests a value in this range.
    private let deviceCodeLifetime: TimeInterval = 1800

    /// How long a device should wait between polls. §3.2's own default.
    private let devicePollInterval: TimeInterval = 5

    /// Which resources this server issues tokens for — RFC 8707.
    ///
    /// Defaults to the server's own identifier, so a deployment that already serves correct
    /// protected-resource metadata needs no configuration. Supply one explicitly when the
    /// resource identifier legitimately differs from the issuer.
    public let resourcePolicy: ResourceIndicatorPolicy
    private let accessTokenLifetime: TimeInterval
    private let refreshTokenLifetime: TimeInterval
    private let authorizationCodeLifetime: TimeInterval
    private let clientCredentialsTokenLifetime: TimeInterval

    /// Whether a grant that names nobody is refused. See the initializer's `requireSubject`.
    private let requireSubject: Bool

    /// What the refresh grant does with the refresh token it is given.
    private let rotationPolicy: RefreshTokenRotationPolicy
    /// Seconds after a refresh token is first spent in which a retry is answered rather than
    /// read as a replay. Already clamped to 0...``maximumRotationGracePeriod``.
    private let rotationGracePeriod: TimeInterval

    /// The one clock for issuance stamps and expiry, in every grant.
    let clock: @Sendable () -> Date

    /// Recent wrong user codes, per user, for RFC 8628 §5.1's rate limit on the step where a
    /// person types one. Pruned to the window on every use and capped in size.
    private var verificationFailures: [String: [Date]] = [:]

    /// How many wrong user codes one user may enter inside ``verificationWindow``.
    ///
    /// A user code has about 34.5 bits (§6.1). Five tries per five minutes per user puts a
    /// single account's chance of hitting any one live code below one in a billion per day.
    private static let verificationFailureLimit = 5

    /// The window ``verificationFailureLimit`` counts over.
    private static let verificationWindow: TimeInterval = 300

    /// The most users whose failures are remembered at once, so the record cannot grow without
    /// bound under a flood of distinct subjects.
    private static let verificationRecordCapacity = 10_000

    // MARK: - Initialization

    /// Creates a new OAuth server
    ///
    /// - Parameters:
    ///   - storage: Storage backend for clients and tokens
    ///   - issuer: Base URL of this authorization server
    ///   - accessTokenLifetime: Access token lifetime in seconds (default: 24 hours)
    ///   - refreshTokenLifetime: Refresh token lifetime in seconds (default: 90 days)
    ///   - authorizationCodeLifetime: Auth code lifetime in seconds (default: 10 minutes)
    ///   - clientCredentialsTokenLifetime: Lifetime in seconds of an access token issued by
    ///     `client_credentials` (default: 15 minutes). Shorter than a user's, because there is
    ///     no refresh token and re-requesting costs a service one POST, while a stolen token
    ///     is good until it expires.
    ///
    ///     Each of the four lifetimes must be finite and at least one second. This
    ///     initializer does not check — it cannot throw — so a server built with `.nan`,
    ///     `.infinity`, zero or a negative is constructed and then refuses, with
    ///     `server_error`, every request that would have issued something with that lifetime.
    ///   - scopesSupported: The scopes this deployment offers, advertised in both metadata
    ///     documents. No default: `nil` means "advertise none", and it is a decision a caller
    ///     makes rather than inherits. This package previously invented three MCP scopes, which
    ///     one consumer advertised without ever having chosen them.
    ///
    ///     Also the default scope at `/authorize`: a request naming none is granted these,
    ///     in this order. With `nil` or `[]` there is no default, and such a request is
    ///     refused with `invalid_scope`.
    ///   - served: What this deployment actually serves — its grants, its client
    ///     authentication methods and its routed endpoints. No default, because a client reads
    ///     the metadata as a list of things it may do, and anything advertised but not served
    ///     fails at the client rather than here. ``ServedCapabilities/core`` is the ordinary
    ///     deployment.
    ///   - resourceIdentity: Which resource this deployment protects, and which authorization
    ///     servers govern it — RFC 9728. No default: ``ResourceIdentity/colocated`` is right
    ///     for a deployment that both issues tokens and protects the resource, which is common
    ///     but not universal, and a wrong answer here misdirects a client rather than failing
    ///     here.
    ///   - resourcePolicy: Which resources this server issues tokens for — RFC 8707. Defaults
    ///     to ``ResourceIndicatorPolicy/protecting(_:)`` over the issuer, which is the value the
    ///     server already publishes as its own resource identifier.
    ///   - requireSubject: Whether to refuse a grant that names nobody. Defaults to `false`, so a
    ///     server built without it behaves as it always has.
    ///
    ///     With `true`, ``handleAuthorizationRequest(_:subject:)`` refuses a `nil`, empty or
    ///     blank subject, and ``approveDeviceCode(userCode:subject:)`` refuses an empty or
    ///     blank one, each with `server_error`: the deployment forgot to say who approved, and
    ///     that is its defect, not the client's. A deployment with user accounts turns this on so
    ///     it can never mint a token that no per-user check or revocation can reach. It does not
    ///     invent a subject: a shared default would make revoking it end every unattributed
    ///     token at once. `client_credentials` is unaffected, because its subject is the client
    ///     itself, and tokens already stored with no subject are not touched.
    ///   - rotationPolicy: What a refresh does with the refresh token presented. Defaults to
    ///     ``RefreshTokenRotationPolicy/rotating``, as RFC 9700 §2.2.2 requires of a public client
    ///     whose token is not sender-constrained: every refresh returns a **new** refresh token and
    ///     spends the old one, and presenting a spent token again revokes the whole grant. Pass
    ///     ``RefreshTokenRotationPolicy/reusable`` to keep the earlier behaviour, in which the same
    ///     refresh token is returned and stays valid until it expires.
    ///
    ///     **This default changed behaviour for every deployment that did not set it.** A client
    ///     that stores the first refresh token and never updates it breaks at its second refresh.
    ///     A client that loses the response to a refresh and retries presents a spent token, and
    ///     its grant is revoked (RFC 9700 §4.14.2 accepts that: the server cannot tell it from an
    ///     attacker), unless `rotationGracePeriod` is set.
    ///   - rotationGracePeriod: Seconds after a refresh token is **first** spent in which a retry
    ///     is answered with a fresh pair instead of being read as a replay, for a client that lost
    ///     the response. Defaults to 0, off, which is the behaviour above. It applies only to a
    ///     token whose successor was never presented, only to the client it was issued to, and
    ///     does not slide; the successor it supersedes is spent, so presenting that one ends the
    ///     grant. Negative or NaN is 0, and anything above ``maximumRotationGracePeriod`` (300) is
    ///     held to it. **Not in RFC 9700**: it trades a bounded window in which a stolen spent token
    ///     can be used for fewer users signed out by a lost response. Ignored under
    ///     ``RefreshTokenRotationPolicy/reusable``. See
    ///     `project/plans/proposals/2026-11-20_RefreshGraceWindow.md`.
    ///   - dpop: Whether to issue DPoP-bound tokens — RFC 9449. Defaults to ``DPoPPolicy/off``:
    ///     a `DPoP` header at the token endpoint is ignored, every token is a `Bearer`, and nothing
    ///     else changes. ``DPoPPolicy/Mode/optional`` binds a token to a proof when one comes;
    ///     ``DPoPPolicy/Mode/required`` refuses a token request without one. A store that cannot
    ///     record a binding (``OAuthProviderStorage/supportsDPoPBinding``) is refused with
    ///     `server_error` under either, before anything is stored.
    ///   - now: The one clock this server is judged by. It stamps and judges every issuance and
    ///     expiry: the `iat` and `exp` of access tokens, the expiry of refresh tokens,
    ///     authorization codes, CSRF tokens and pushed requests, the device grant's codes, polling
    ///     pace and throttling, when a refresh token was spent and whether a retry is inside its
    ///     grace period, and the DPoP acceptance window. It is passed to the storage calls that
    ///     stamp or judge time, so a store that implements the `now:` and `issuedAt:`
    ///     requirements of ``OAuthProviderStorage`` follows it; a store that implements only the
    ///     original requirements reads the wall clock for those decisions. Defaults to the system
    ///     clock; injectable so that expiry is testable without waiting.
    public init(
        storage: any OAuthProviderStorage,
        issuer: String,
        scopesSupported: [String]?,
        served: ServedCapabilities,
        // No default, for the reason `ResourceIdentity` itself states: one would be right for
        // most deployments and silently wrong for the rest. Writing that in the documentation
        // and then defaulting it anyway is the defect this whole type family exists to prevent,
        // one level up.
        resourceIdentity: ResourceIdentity,
        accessTokenLifetime: TimeInterval = 86400,        // 24 hours
        refreshTokenLifetime: TimeInterval = 7776000,     // 90 days
        authorizationCodeLifetime: TimeInterval = 600,    // 10 minutes
        clientCredentialsTokenLifetime: TimeInterval = 900,   // 15 minutes
        resourcePolicy: ResourceIndicatorPolicy? = nil,
        requireSubject: Bool = false,
        rotationPolicy: RefreshTokenRotationPolicy = .rotating,
        rotationGracePeriod: TimeInterval = 0,
        dpop: DPoPPolicy = .off,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.dpop = dpop
        self.requireSubject = requireSubject
        self.rotationPolicy = rotationPolicy
        // NaN compares false to everything, so it must not reach `min`/`max`: it would be kept.
        self.rotationGracePeriod = rotationGracePeriod.isNaN
            ? 0 : min(max(rotationGracePeriod, 0), Self.maximumRotationGracePeriod)
        self.clock = now
        self.storage = storage
        self.issuer = issuer
        self.scopesSupported = scopesSupported
        self.served = served
        self.resourceIdentity = resourceIdentity
        // Defaulted from the issuer, which is what this server already publishes as its
        // resource identifier in RFC 9728 metadata. Asking an operator to repeat that value
        // invites the two to drift, and a server that advertises a resource then refuses it
        // breaks the most conformant clients first — they read the metadata and obeyed it.
        self.resourcePolicy = resourcePolicy
            ?? URL(string: issuer).map { ResourceIndicatorPolicy.protecting($0) }
            ?? ResourceIndicatorPolicy(known: [], allowsUnspecified: true)
        self.accessTokenLifetime = accessTokenLifetime
        self.refreshTokenLifetime = refreshTokenLifetime
        self.authorizationCodeLifetime = authorizationCodeLifetime
        self.clientCredentialsTokenLifetime = clientCredentialsTokenLifetime
    }

    // MARK: - Required subject

    /// Refuses a grant that names nobody, when this server was built with `requireSubject`.
    ///
    /// Says what is wrong and nothing about the request: the description reaches the client,
    /// who did nothing wrong and can do nothing about it, and the operator who can already
    /// knows which route forgot.
    private func refuseIfSubjectMissing(_ subject: String?) throws {
        guard requireSubject else { return }
        guard let subject, !subject.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw OAuthError.serverError(
                "This server requires every approval to name the user who gave it, and this one "
                + "named nobody.")
        }
    }

    // MARK: - Configured lifetimes

    /// A lifetime this server was configured with, and what it bounds.
    private enum ConfiguredLifetime {
        case accessToken, refreshToken, authorizationCode, clientCredentialsToken

        /// The refusal for a lifetime that cannot be used.
        ///
        /// Says which setting is wrong and nothing about its value. The description reaches
        /// the client, who can do nothing with the number, and the operator who can already
        /// has it.
        var refusal: OAuthError {
            switch self {
            case .accessToken:
                return .serverError(
                    "This server's configured access-token lifetime is not a usable number of "
                    + "seconds, so it cannot issue a token.")
            case .refreshToken:
                return .serverError(
                    "This server's configured refresh-token lifetime is not a usable number of "
                    + "seconds, so it cannot issue a token.")
            case .authorizationCode:
                return .serverError(
                    "This server's configured authorization-code lifetime is not a usable "
                    + "number of seconds, so it cannot issue a code.")
            case .clientCredentialsToken:
                return .serverError(
                    "This server's configured client-credentials token lifetime is not a "
                    + "usable number of seconds, so it cannot issue a token.")
            }
        }
    }

    /// The whole seconds in a configured lifetime, or a refusal to issue with it.
    ///
    /// `init` takes these as `TimeInterval` and does not throw, so nothing prevents `.nan`,
    /// `.infinity`, a negative, or the result of arithmetic that overflowed. Each is a
    /// misconfiguration, and each used to end the process at the first token request:
    /// `Int(lifetime)` is a trap for the first two, and by then a token whose expiry was
    /// `Date() + NaN` had already been stored.
    ///
    /// Checked where a lifetime is used rather than in `init`, because `init` cannot throw
    /// without a source break and a `precondition` there would only move the crash earlier.
    /// **Every caller asks before it stores, spends or returns anything** — a refusal that
    /// arrives after an authorization code was consumed has cost the client its code.
    ///
    /// A lifetime under one second is refused with the rest: `expires_in` is an integer on the
    /// wire, and zero whole seconds describes something that has already expired.
    ///
    /// - Throws: `OAuthError.serverError(_:)` when the lifetime is NaN, infinite, less than one
    ///   second, or too large for `Int`.
    private func wholeSeconds(of lifetime: ConfiguredLifetime) throws -> Int {
        let configured: TimeInterval
        switch lifetime {
        case .accessToken: configured = accessTokenLifetime
        case .refreshToken: configured = refreshTokenLifetime
        case .authorizationCode: configured = authorizationCodeLifetime
        case .clientCredentialsToken: configured = clientCredentialsTokenLifetime
        }
        guard let seconds = WholeSeconds.count(in: configured), seconds > 0 else {
            throw lifetime.refusal
        }
        return seconds
    }

    // MARK: - Server Metadata (RFC 8414)

    /// Returns OAuth 2.0 Authorization Server Metadata
    public func getMetadata() -> ServerMetadata {
        ServerMetadata(
            issuer: issuer,
            authorizationEndpoint: "\(issuer)/authorize",
            tokenEndpoint: "\(issuer)/token",
            registrationEndpoint: "\(issuer)/register",
            responseTypesSupported: ["code"],
            // Named from `GrantType` rather than written out again: two lists drift, one does
            // not. What this deployment honours, not what this package implements:
            // `clientCredentials` appears only for a deployment that opted in to it.
            grantTypesSupported: served.grantTypes.map(\.rawValue),
            codeChallengeMethodsSupported: [PKCE.ChallengeMethod.s256.rawValue],
            tokenEndpointAuthMethodsSupported:
                served.clientAuthenticationMethods.map(\.rawValue),
            // The consumer's, or none. This package no longer invents scopes.
            scopesSupported: scopesSupported,
            // What the deployment serves, not what this package implements. Advertising an
            // endpoint the consumer does not route makes a discoverable 404, and that failure
            // lands on their clients rather than here.
            introspectionEndpoint: publishedURL(served.introspection),
            // Named only by a deployment that routes it, and with the methods the endpoint
            // really accepts: it authenticates through the same `authenticateClient` the token
            // endpoint does, so the lists are one list.
            revocationEndpoint: publishedURL(served.revocation),
            revocationEndpointAuthMethodsSupported: served.revocation == nil
                ? nil : served.clientAuthenticationMethods.map(\.rawValue),
            pushedAuthorizationRequestEndpoint: publishedURL(served.pushedAuthorizationRequest),
            deviceAuthorizationEndpoint: publishedURL(served.deviceAuthorization),
            // Advertised only by a deployment that honours proofs. The algorithms are this
            // package's, and are exactly the ones `verifyDPoPProof` accepts on this process
            // today: ML-DSA-87 where it can be verified here, ES384 until its removal date.
            // *Whether* a proof is accepted at all is the consumer's request handling.
            // Judged at this server's clock, the one `verifyDPoPProof` judges the proof by, so the
            // list and the verdict cannot disagree about whether ES384 has ended.
            dpopSigningAlgValuesSupported: (served.honoursDPoPProofs || dpop.mode != .off)
                ? CompactJWS.verifiableAlgorithms(now: clock()) : nil,
            // A library fact, not a deployment's: the handler writes `iss` on every authorization
            // redirect it builds (RFC 9207), and a host that routes the authorization endpoint
            // through it gets that. Stated so a client can refuse a response that lacks it.
            authorizationResponseIssParameterSupported: true
        )
    }

    // MARK: - Protected Resource Metadata (RFC 9728)

    /// Describes a token — RFC 7662 token introspection.
    ///
    /// How a resource server answers the only question it has about a bearer string it was
    /// handed: is this still good, and what is it for? Without it a resource server either
    /// trusts what it received or reaches past this package to find out.
    ///
    /// An expired, revoked or unknown token is reported as inactive rather than raised as an
    /// error. That is RFC 7662 §2.2, and it matters: a server answering 401 for an expired
    /// token makes every caller treat "this token is no good" as a transport failure, which is
    /// a different condition handled in a different place, usually with a retry that cannot
    /// help.
    ///
    /// An active answer names who the token is for (`sub`, when one was recorded) and who
    /// issued it (`iss`, this server's issuer), so a resource server can use this provider as
    /// an identity source. An inactive answer names neither: §2.2 allows it nothing but
    /// `active`.
    ///
    /// - Parameter token: The access token to describe.
    /// - Returns: The introspection response, active or not.
    /// - Throws: Only if storage cannot be read. A token being bad is an answer, not an error.
    public func introspect(token: String) async throws -> IntrospectionResult {
        let stored = try await storage.introspectAccessToken(token: token, now: clock())
        guard stored.active else { return .inactive }
        return IntrospectionResult(
            active: true,
            scope: stored.scope,
            clientId: stored.clientId,
            subject: stored.subject,
            audience: stored.audience,
            expiry: stored.expiry,
            issuedAt: stored.issuedAt,
            issuer: issuer,
            confirmation: stored.confirmation,
            tokenType: stored.tokenType)
    }

    // MARK: - Token Exchange (RFC 8693)

    /// Exchanges one token for another — RFC 8693 §2.
    ///
    /// For a service acting with a token it was given: an API gateway calling a backend, or a
    /// service narrowing its own privilege before calling something less trusted.
    ///
    /// ## The rule that makes this safe
    ///
    /// **An exchange may narrow privilege and never widens it.** That is the whole purpose, and
    /// it is what a naive implementation gets wrong: granting the scope the client asked for,
    /// without checking what the subject token actually carried, lets any holder of a read-only
    /// token mint an administrative one through a documented grant type — and the result looks
    /// entirely legitimate to everything downstream.
    ///
    /// Three further refusals, each closing a way the endpoint could launder a credential:
    ///
    /// - An **expired or unknown** subject token, or expiry means nothing and a dead credential
    ///   buys a live one.
    /// - A **bound** subject token, because exchanging it would strip the binding — a DPoP- or
    ///   certificate-bound token in, an ordinary bearer token out, and everything the binding
    ///   protected against available to whoever holds the result.
    /// - An **ID token**, because this package does not validate one. Accepting it would treat
    ///   an unverified assertion of identity as authorisation, which is the misuse the OIDC
    ///   boundary exists to prevent.
    ///
    /// - Parameters:
    ///   - request: What to exchange, and for what.
    ///   - clientId: The client performing the exchange.
    /// - Returns: The issued token and what kind it is.
    /// - Throws: `OAuthError.invalidGrant(_:)` for a subject that cannot be exchanged,
    ///   `OAuthError.invalidScope(_:)` for a request that would widen privilege, or
    ///   `OAuthError.serverError(_:)` if this server's configured access-token lifetime is not
    ///   a usable number of seconds — in which case nothing is stored.
    public func exchangeToken(
        _ request: TokenExchangeRequest, clientId: String
    ) async throws -> TokenExchangeResponse {
        // Before anything else: a server that cannot say how long its tokens last issues none.
        let expiresIn = try wholeSeconds(of: .accessToken)

        guard request.subjectTokenType == .accessToken else {
            throw OAuthError.invalidRequest(
                "This server exchanges access tokens only. \(request.subjectTokenType.rawValue) "
                + "is not a token type it can validate.")
        }

        let validated = try await storage.validateAccessToken(
            token: request.subjectToken, now: clock())
        guard case .valid(let subject) = validated else {
            throw OAuthError.invalidGrant("The subject token is not valid.")
        }

        guard subject.keyThumbprint == nil, subject.certificateThumbprint == nil else {
            throw OAuthError.invalidGrant(
                "The subject token is bound to a key or certificate. Exchanging it would issue "
                + "an unbound token, discarding that binding.")
        }

        // Narrowing only. A requested scope must be a subset of what the subject carries;
        // absent, the subject's scope is inherited rather than the server's full set.
        let held = Set((subject.scope ?? "").split(separator: " ").map(String.init))
        let issuedScope: String?
        if let requested = request.scope {
            let asked = Set(requested.split(separator: " ").map(String.init))
            let widening = asked.subtracting(held)
            guard widening.isEmpty else {
                throw OAuthError.invalidScope(
                    "An exchange cannot grant scopes the subject token does not carry: "
                    + widening.sorted().joined(separator: ", ") + ".")
            }
            issuedScope = requested
        } else {
            issuedScope = subject.scope
        }

        let issued = TokenGenerator.generateAccessToken()
        let issuedAt = clock()
        try await storage.saveAccessToken(
            token: issued, clientId: clientId, scope: issuedScope,
            expiresAt: issuedAt.addingTimeInterval(accessTokenLifetime),
            audience: request.resource,
            keyThumbprint: nil, certificateThumbprint: nil,
            // RFC 8693 §1.1: the issued token acts for the subject token's subject. Dropping it
            // would leave the downstream service unable to say on whose behalf it acts.
            subject: subject.subject, grantId: nil, issuedAt: issuedAt)

        return TokenExchangeResponse(
            accessToken: issued,
            issuedTokenType: .accessToken,
            tokenType: "Bearer",
            expiresIn: expiresIn,
            scope: issuedScope)
    }

    // MARK: - Pushed Authorization Requests (RFC 9126)

    /// Accepts an authorization request ahead of time — RFC 9126 §2.
    ///
    /// Ordinarily the request travels in a URL through the user's browser, where every
    /// parameter is visible to the browser, its history, any extension, and every intermediary
    /// that logs a URL — and modifiable by all of them before this server sees it. Pushing it
    /// over an authenticated back channel means the browser carries only an opaque reference,
    /// so what the user's agent can see it can no longer change.
    ///
    /// - Returns: The reference and its lifetime.
    /// - Throws: `OAuthStorageError` if it cannot be stored.
    public func pushAuthorizationRequest(
        clientId: String,
        redirectUri: String,
        scope: String?,
        state: String?,
        codeChallenge: String?,
        codeChallengeMethod: String?
    ) async throws -> PushedAuthorizationResponse {
        try await storePushedRequest(
            clientId: clientId, redirectUri: redirectUri, scope: scope, state: state,
            codeChallenge: codeChallenge, codeChallengeMethod: codeChallengeMethod, dpopJkt: nil)
    }

    func storePushedRequest(
        clientId: String, redirectUri: String, scope: String?, state: String?,
        codeChallenge: String?, codeChallengeMethod: String?, dpopJkt: String?
    ) async throws -> PushedAuthorizationResponse {
        // §2.2 requires this URN form, so a server can tell a pushed reference from any other
        // URI a client might hand it — including one pointing somewhere it should not fetch.
        let requestURI = "urn:ietf:params:oauth:request_uri:"
            + TokenGenerator.generateToken(byteLength: 32)
        let expiresAt = clock().addingTimeInterval(pushedRequestLifetime)

        try await storage.savePushedRequest(
            requestURI: requestURI, clientId: clientId, redirectUri: redirectUri,
            scope: scope, state: state, codeChallenge: codeChallenge,
            codeChallengeMethod: codeChallengeMethod, dpopJkt: dpopJkt, expiresAt: expiresAt)

        return PushedAuthorizationResponse(
            requestURI: requestURI, expiresIn: pushedRequestLifetime)
    }

    /// Redeems a pushed reference for the parameters it stands for — RFC 9126 §4.
    ///
    /// Single-use. A reference that can be replayed is one a browser extension can harvest and
    /// present again.
    ///
    /// - Throws: `OAuthError.invalidRequest(_:)` when no live, unspent request matches this
    ///   client. Unknown, expired, spent and belonging-to-someone-else are one answer, so a
    ///   caller cannot probe which references exist.
    public func consumePushedRequest(
        requestURI: String, clientId: String
    ) async throws -> PushedAuthorizationRequest {
        guard let request = try await storage.consumePushedRequest(
            requestURI: requestURI, clientId: clientId, now: clock()) else {
            throw OAuthError.invalidRequest(
                "That request_uri is not valid for this client, or has already been used.")
        }
        return request
    }

    // MARK: - Device Authorization Grant (RFC 8628)

    /// Starts a device flow — RFC 8628 §3.1.
    ///
    /// For a client that cannot open a browser. It receives a device code to poll with and a
    /// short user code to display; the user enters that code at ``verificationURI`` — or opens
    /// `verification_uri_complete`, which carries it (§3.3.1).
    ///
    /// This authenticates no client and checks no grant. The HTTP endpoint,
    /// ``OAuthHTTPHandler/handleDeviceAuthorizationRequest(body:authHeader:)``, authenticates
    /// the client and calls ``requestDeviceAuthorization(clientId:scope:)``, which checks both.
    ///
    /// - Parameters:
    ///   - clientId: The client asking.
    ///   - scope: What it is asking for.
    /// - Returns: The codes and where to send the user.
    /// - Throws: `OAuthError.invalidScope(_:)` beyond a client's ceiling, or
    ///   `OAuthStorageError` if the codes cannot be stored.
    public func authorizeDevice(
        clientId: String, scope: String?
    ) async throws -> DeviceAuthorizationResponse {
        // A client with a ceiling is held to it here too; the user approving on another device
        // cannot grant what the client was never allowed.
        var scope = scope
        if let client = try await storage.getClient(clientId: clientId),
           client.scopeCeiling != nil {
            scope = try Self.scope(scope, within: client)
        }

        let deviceCode = TokenGenerator.generateDeviceCode()
        let userCode = TokenGenerator.generateUserCode()
        let issuedAt = clock()

        try await storage.saveDeviceCode(
            deviceCode: deviceCode, userCode: userCode, clientId: clientId,
            scope: scope, expiresAt: issuedAt.addingTimeInterval(deviceCodeLifetime),
            interval: devicePollInterval, now: issuedAt)

        let verification = verificationURI
        var complete = URLComponents(url: verification, resolvingAgainstBaseURL: false)
        complete?.queryItems = [URLQueryItem(name: "user_code", value: userCode)]

        return DeviceAuthorizationResponse(
            deviceCode: deviceCode,
            userCode: userCode,
            verificationURI: verification,
            verificationURIComplete: complete?.url,
            expiresIn: deviceCodeLifetime,
            interval: devicePollInterval)
    }

    /// Starts a device flow for a client the HTTP layer has authenticated — RFC 8628 §3.1.
    ///
    /// ``authorizeDevice(clientId:scope:)`` with the two checks a request from the network
    /// needs and a direct caller may not: that this deployment serves the grant, and that the
    /// client was registered for it.
    ///
    /// - Parameters:
    ///   - clientId: The authenticated client.
    ///   - scope: What it is asking for.
    /// - Returns: The codes and where to send the user.
    /// - Throws: `OAuthError.unsupportedGrantType(_:)` when the deployment does not serve the
    ///   device grant, `OAuthError.invalidClient(_:)` for an unknown client,
    ///   `OAuthError.unauthorizedClient(_:)` for one not registered for the grant, or as
    ///   ``authorizeDevice(clientId:scope:)``.
    public func requestDeviceAuthorization(
        clientId: String, scope: String?
    ) async throws -> DeviceAuthorizationResponse {
        _ = try await deviceGrantClient(clientId)
        return try await authorizeDevice(clientId: clientId, scope: scope)
    }

    /// The client, if this deployment serves the device grant and it may use it.
    private func deviceGrantClient(_ clientId: String) async throws -> RegisteredClient {
        guard served.grantTypes.contains(.deviceCode) else {
            throw OAuthError.unsupportedGrantType(nil)
        }
        guard let client = try await storage.getClient(clientId: clientId) else {
            throw OAuthError.invalidClient(nil)
        }
        guard client.grantTypes.contains(GrantType.deviceCode.rawValue) else {
            throw OAuthError.unauthorizedClient(
                "This client is not registered for the device authorization grant.")
        }
        return client
    }

    /// The device grant at the token endpoint — RFC 8628 §3.4.
    private func handleDeviceCodeGrant(_ request: TokenRequest) async throws -> TokenResponse {
        _ = try await deviceGrantClient(request.clientId)
        guard let deviceCode = request.deviceCode, !deviceCode.isEmpty else {
            throw OAuthError.invalidRequest("A device_code is required.")
        }
        return try await redeemDeviceCode(
            deviceCode, clientId: request.clientId, dpopKeyThumbprint: dpopKey(of: request))
    }

    /// Where a user goes to enter a user code: the issuer's `/device`.
    ///
    /// A deployment routes `GET` and `POST` there to
    /// ``OAuthHTTPHandler/handleDeviceVerificationPage(queryParams:subject:)`` and
    /// ``OAuthHTTPHandler/handleDeviceVerificationSubmission(formParams:subject:)``.
    public var verificationURI: URL {
        URL(string: issuer + "/device") ?? URL(fileURLWithPath: "/device")
    }

    /// The client and scope behind a user code, for the user to check before answering —
    /// RFC 8628 §5.4.
    ///
    /// Counts against the user's rate limit exactly as a wrong approval does: looking a code up
    /// is guessing it, by another name.
    ///
    /// - Parameters:
    ///   - userCode: What the user typed, in any case, with or without punctuation (§6.1).
    ///   - subject: Who is looking — the user the deployment authenticated.
    /// - Returns: What is asking, and for what.
    /// - Throws: `OAuthError.slowDown(_:)` while this user is throttled (§5.1), or
    ///   `OAuthError.invalidGrant(_:)` for a code that is unknown, expired or already answered.
    public func pendingDeviceAuthorization(
        userCode: String, subject: String
    ) async throws -> PendingDeviceAuthorization {
        let at = clock()
        try refuseIfThrottled(subject, at: at)
        guard let canonical = TokenGenerator.normalizedUserCode(userCode),
              let pending = try await storage.pendingDeviceCode(userCode: canonical, now: at) else {
            recordVerificationFailure(subject, at: at)
            throw Self.unknownUserCode
        }
        let client = try await storage.getClient(clientId: pending.clientId)
        return PendingDeviceAuthorization(
            userCode: canonical, clientId: pending.clientId, clientName: client?.clientName,
            scope: pending.scope)
    }

    /// Records that a user approved a device — RFC 8628 §3.3.
    ///
    /// - Parameters:
    ///   - userCode: The code the user typed, in any case, with or without punctuation (§6.1).
    ///   - subject: Who approved it. Becomes the `sub` of the tokens the device collects.
    /// - Throws: `OAuthError.slowDown(_:)` while this user is throttled (§5.1), or
    ///   `OAuthError.invalidGrant(_:)` if no live, unanswered code matches. Unknown, expired
    ///   and already-answered are not distinguished: the approval page would otherwise confirm
    ///   which short codes exist, and they are short by design.
    public func approveDeviceCode(userCode: String, subject: String) async throws {
        try await answerDeviceCode(userCode: userCode, subject: subject, approving: true)
    }

    /// Records that a user refused a device — RFC 8628 §3.5 `access_denied`.
    ///
    /// The device's next poll is answered `access_denied`, and it stops.
    ///
    /// - Parameters:
    ///   - userCode: The code the user typed.
    ///   - subject: Who refused.
    /// - Throws: As ``approveDeviceCode(userCode:subject:)``.
    public func denyDeviceCode(userCode: String, subject: String) async throws {
        try await answerDeviceCode(userCode: userCode, subject: subject, approving: false)
    }

    /// Approves or denies, under the user's rate limit.
    private func answerDeviceCode(
        userCode: String, subject: String, approving: Bool
    ) async throws {
        if approving { try refuseIfSubjectMissing(subject) }
        let at = clock()
        try refuseIfThrottled(subject, at: at)
        guard let canonical = TokenGenerator.normalizedUserCode(userCode) else {
            recordVerificationFailure(subject, at: at)
            throw Self.unknownUserCode
        }
        let answered = approving
            ? try await storage.approveDeviceCode(userCode: canonical, subject: subject, now: at)
            : try await storage.denyDeviceCode(userCode: canonical, subject: subject, now: at)
        guard answered else {
            recordVerificationFailure(subject, at: at)
            throw Self.unknownUserCode
        }
    }

    /// The one refusal for a user code that matches nothing live.
    private static let unknownUserCode = OAuthError.invalidGrant(
        "That code is not valid, or has expired.")

    /// Throws while `subject` has used up its wrong codes for the window — RFC 8628 §5.1.
    private func refuseIfThrottled(_ subject: String, at time: Date) throws {
        let recent = (verificationFailures[subject] ?? [])
            .filter { time.timeIntervalSince($0) < Self.verificationWindow }
        verificationFailures[subject] = recent.isEmpty ? nil : recent
        guard recent.count < Self.verificationFailureLimit else {
            throw OAuthError.slowDown(
                "Too many codes that did not match. Wait a few minutes before trying again.")
        }
    }

    /// Remembers a wrong code from `subject`, keeping the record bounded.
    private func recordVerificationFailure(_ subject: String, at time: Date) {
        verificationFailures[subject, default: []].append(time)
        guard verificationFailures.count > Self.verificationRecordCapacity else { return }
        // Over capacity: forget whatever has aged out of the window, and if that is not enough,
        // the users whose latest failure is oldest — the ones least likely to be mid-attack.
        verificationFailures = verificationFailures.compactMapValues { failures in
            let live = failures.filter { time.timeIntervalSince($0) < Self.verificationWindow }
            return live.isEmpty ? nil : live
        }
        let excess = verificationFailures.count - Self.verificationRecordCapacity
        guard excess > 0 else { return }
        let oldest = verificationFailures
            .sorted { ($0.value.last ?? time) < ($1.value.last ?? time) }
            .prefix(excess)
            .map(\.key)
        for key in oldest {
            verificationFailures[key] = nil
        }
    }

    /// Exchanges an approved device code for tokens — RFC 8628 §3.4 and §3.5.
    ///
    /// The answers, in the order they are decided:
    ///
    /// - `invalid_grant` for a code that is unknown, another client's, or already spent — one
    ///   answer, so a caller cannot learn that a code it does not own exists.
    /// - `expired_token` once the code's lifetime has passed, approved or not.
    /// - `access_denied` once the user has refused.
    /// - `slow_down` for a poll sooner than the interval after the last one, which widens the
    ///   interval by five seconds for every later poll (§3.5); `authorization_pending`
    ///   otherwise, while the user has not answered.
    /// - Tokens, once, for an approved code. Spent before anything is issued, by a write that
    ///   succeeds for one caller only, so concurrent polls cannot both collect.
    ///
    /// - Parameters:
    ///   - deviceCode: The code the device has been polling with.
    ///   - clientId: The client redeeming it.
    ///   - dpopKeyThumbprint: The thumbprint of the key a verified DPoP proof at this request was
    ///     made with, or `nil` for none. The access token is bound to it, and so is the refresh
    ///     token of a public client. The HTTP layer supplies it; ignored under ``DPoPPolicy/off``.
    /// - Returns: The tokens, once the user has approved. They carry the approver as `sub`.
    /// - Throws: `OAuthError.authorizationPending(_:)`, `.slowDown(_:)`, `.accessDenied(_:)`,
    ///   `.expiredToken(_:)` or `.invalidGrant(_:)` as above. `OAuthError.serverError(_:)` if
    ///   this server's configured access- or refresh-token lifetime is not a usable number of
    ///   seconds; the code is left unspent.
    public func redeemDeviceCode(
        _ deviceCode: String, clientId: String, dpopKeyThumbprint: String? = nil
    ) async throws -> TokenResponse {
        // Before the code's state is even read, and well before it is marked spent: a device
        // code is single-use, so a refusal after that point would cost the user the flow.
        // Asked on every poll rather than only on the approved one, so a device learns at once
        // that this server cannot finish the flow, instead of after the user has done their
        // part.
        let expiresIn = try wholeSeconds(of: .accessToken)
        _ = try wholeSeconds(of: .refreshToken)
        let at = clock()

        switch try await storage.deviceCodeState(deviceCode: deviceCode, clientId: clientId, now: at) {
        case .pending:
            // Paced only while pending: an approved, denied or expired code's answer ends the
            // polling anyway, and withholding it behind `slow_down` would only delay the user.
            if try await storage.pacePendingPoll(deviceCode: deviceCode, now: at) {
                throw OAuthError.slowDown(nil)
            }
            throw OAuthError.authorizationPending(nil)
        case .expired:
            throw OAuthError.expiredToken(nil)
        case .denied:
            throw OAuthError.accessDenied(nil)
        case .unknown, .alreadyRedeemed:
            // One answer for both. A device code is single-use, and telling a caller that a
            // code exists but is spent distinguishes it from one that never existed.
            throw OAuthError.invalidGrant(nil)
        case .approved(let scope, let subject):
            // Spent before the token is issued, and only by the caller whose write changed the
            // row. Two polls can both read the code as approved — every `await` here is a
            // point where another may run — so the read alone decides nothing.
            guard try await storage.markDeviceCodeRedeemed(deviceCode: deviceCode) else {
                throw OAuthError.invalidGrant(nil)
            }

            let accessToken = TokenGenerator.generateAccessToken()
            let refreshToken = TokenGenerator.generateRefreshToken()
            let now = clock()
            let boundKey = dpop.mode == .off ? nil : dpopKeyThumbprint
            let refreshKey = try await refreshBinding(for: clientId, boundTo: boundKey)

            // The user who approved, so introspection can say whose session this is. One grant
            // for both, so revoking the refresh token ends the access token too.
            let grantId = UUID().uuidString
            try await storage.saveAccessToken(
                token: accessToken, clientId: clientId, scope: scope,
                expiresAt: now.addingTimeInterval(accessTokenLifetime), audience: nil,
                keyThumbprint: boundKey, certificateThumbprint: nil,
                subject: subject, grantId: grantId, issuedAt: now)
            try await storage.saveRefreshToken(
                token: refreshToken, clientId: clientId, scope: scope,
                expiresAt: now.addingTimeInterval(refreshTokenLifetime), subject: subject,
                grantId: grantId, issuedAt: now, keyThumbprint: refreshKey)

            return TokenResponse(
                accessToken: accessToken,
                tokenType: Self.tokenType(boundTo: boundKey),
                expiresIn: expiresIn,
                refreshToken: refreshToken,
                scope: scope)
        }
    }

    /// Returns OAuth 2.0 Protected Resource Metadata
    ///
    /// Per RFC 9728, this tells clients which authorization server protects
    /// this resource and which scopes are available.
    public func getProtectedResourceMetadata() -> ProtectedResourceMetadata {
        ProtectedResourceMetadata(
            // The deployment's own account of itself. Both default to the issuer, which is
            // correct for a server that issues and protects at one origin — and names itself
            // as the authorization server for one that does not, sending a client to authorize
            // against something that issues nothing.
            resource: resourceIdentity.resource ?? issuer,
            authorizationServers: resourceIdentity.authorizationServers ?? [issuer],
            // One source for both documents. A client may read either, and two literals would
            // drift into disagreeing about one deployment.
            scopesSupported: scopesSupported,
            bearerMethodsSupported: ["header"],
            // As the authorization server's own metadata: advertised by a deployment that checks
            // proofs, with the algorithms this build verifies.
            dpopSigningAlgValuesSupported: (served.honoursDPoPProofs || dpop.mode != .off)
                ? CompactJWS.verifiableAlgorithms() : nil,
            dpopBoundAccessTokensRequired: dpop.mode == .required ? true : nil
        )
    }

    // MARK: - Client Registration (RFC 7591)

    /// Registers a new OAuth client
    ///
    /// - Parameter request: Client registration request
    /// - Returns: Registered client with generated credentials
    /// - Throws: `OAuthError.invalidRequest(nil)` if request is invalid, and
    ///   `OAuthError.invalidClientMetadata(_:)` for a request naming `client_credentials`, or for
    ///   a `.native` application whose redirect URI is not `https`, a loopback IP literal or
    ///   `localhost` over `http`, or a reverse-DNS private-use scheme (RFC 8252 §7, §8.4).
    ///   Anyone who can reach this endpoint can register, so a client able to obtain tokens
    ///   with no user present is created by an operator instead (`createServiceClient`).
    public func registerClient(_ request: ClientRegistrationRequest) async throws -> ClientRegistrationResponse {
        // RFC 7591 §2 requires redirect URIs "for use in redirect-based flows". The
        // authorization code grant is one; the device grant is not, and a command-line client
        // registering for it alone has nowhere to be redirected to.
        guard !request.redirectUris.isEmpty
                || !request.grantTypes.contains(GrantType.authorizationCode.rawValue) else {
            throw OAuthError.invalidRequest(nil)
        }
        guard !request.grantTypes.contains(GrantType.clientCredentials.rawValue) else {
            throw OAuthError.invalidClientMetadata(
                "client_credentials clients are created by an operator, not through registration.")
        }
        // RFC 8252 §7 and §8.4: what a native application may register. There is no
        // `invalid_redirect_uri` case here (RFC 7591 §3.2.2 names that code); registration's
        // existing refusal for metadata that cannot be honoured is `invalid_client_metadata`.
        if request.applicationType == .native {
            for uri in request.redirectUris {
                if let problem = RedirectURIMatcher.nativeRegistrationProblem(uri) {
                    throw OAuthError.invalidClientMetadata(problem)
                }
            }
        }

        // RFC 8252 §8.5: a secret statically included in an app distributed to many users is not a
        // secret, and a server must "treat the client as a public client ... and not accept the
        // secret as proof of the client's identity". So a native client is registered public:
        // none issued, none kept, and the response reports `none`, so the client sees the method
        // it was given rather than the one it asked for.
        var authMethod = request.tokenEndpointAuthMethod
        if request.applicationType == .native,
           authMethod == ClientAuthenticationMethod.clientSecretBasic.rawValue
            || authMethod == ClientAuthenticationMethod.clientSecretPost.rawValue {
            authMethod = ClientAuthenticationMethod.none.rawValue
        }

        // Generate credentials
        let clientId = TokenGenerator.generateClientId()
        let clientSecret: String?

        if authMethod == "none" {
            clientSecret = nil
        } else {
            clientSecret = TokenGenerator.generateClientSecret()
        }

        let client = RegisteredClient(
            clientId: clientId,
            clientSecret: clientSecret,
            clientName: request.clientName,
            redirectUris: request.redirectUris,
            grantTypes: request.grantTypes,
            tokenEndpointAuthMethod: authMethod,
            registrationDate: clock(),
            applicationType: request.applicationType,
            dpopBoundAccessTokens: request.dpopBoundAccessTokens
        )

        try await storage.saveClient(client)

        return ClientRegistrationResponse(
            clientId: clientId,
            clientSecret: clientSecret,
            clientName: request.clientName,
            redirectUris: request.redirectUris,
            grantTypes: request.grantTypes,
            tokenEndpointAuthMethod: authMethod,
            applicationType: request.applicationType,
            dpopBoundAccessTokens: request.dpopBoundAccessTokens
        )
    }

    // MARK: - Service Clients

    /// Creates a client that obtains tokens with `client_credentials` — RFC 6749 §4.4.
    ///
    /// For a machine acting as itself, with no user present. Not reachable over HTTP:
    /// `/register` refuses this grant, because anyone who can reach it can register, and a
    /// machine identity is something an operator decides to create.
    ///
    /// - Parameters:
    ///   - name: A name for the operator's benefit.
    ///   - scopes: Everything this client may ever be granted. Must not be empty, and must be
    ///     scopes this deployment offers when it names any.
    ///   - authentication: How it authenticates at the token endpoint. A secret-based method;
    ///     a public client could obtain tokens with its id alone.
    /// - Returns: The client's id and secret. **The secret is returned only here**: storage
    ///   keeps a hash of it.
    /// - Throws: `OAuthError.invalidClientMetadata(_:)` for a declaration that cannot be
    ///   honoured, or a storage error.
    public func createServiceClient(
        name: String,
        scopes: Set<String>,
        authentication: ClientAuthenticationMethod = .clientSecretBasic
    ) async throws -> ServiceClientCredentials {
        guard served.grantTypes.contains(.clientCredentials) else {
            throw OAuthError.invalidClientMetadata(
                "This deployment does not serve client_credentials; a client created for it "
                + "could never obtain a token.")
        }
        guard authentication == .clientSecretBasic || authentication == .clientSecretPost else {
            throw OAuthError.invalidClientMetadata(
                "A service client authenticates with a secret: client_secret_basic or client_secret_post.")
        }
        guard !scopes.isEmpty else {
            throw OAuthError.invalidClientMetadata(
                "A service client needs at least one scope; an unscoped credential is what this replaces.")
        }
        if let offered = scopesSupported {
            let unoffered = scopes.subtracting(offered)
            guard unoffered.isEmpty else {
                throw OAuthError.invalidClientMetadata(
                    "Not offered by this deployment: \(unoffered.sorted().joined(separator: " ")).")
            }
        }

        let clientId = TokenGenerator.generateClientId()
        let clientSecret = TokenGenerator.generateClientSecret()
        try await storage.saveClient(RegisteredClient(
            clientId: clientId, clientSecret: clientSecret, clientName: name,
            redirectUris: [], grantTypes: [GrantType.clientCredentials.rawValue],
            tokenEndpointAuthMethod: authentication.rawValue, registrationDate: clock(),
            scopeCeiling: scopes))

        return ServiceClientCredentials(
            clientId: clientId, clientSecret: clientSecret, scopes: scopes)
    }

    /// Replaces a service client's secret.
    ///
    /// - Parameters:
    ///   - clientId: The service client.
    ///   - revokingTokens: Whether to end the tokens already issued. `false` lets them run out
    ///     on their own, within the client-credentials lifetime — right for a routine rotation.
    ///     `true` ends them now — right when the old secret may have leaked, since whoever
    ///     holds it may already have used it.
    /// - Returns: The new credentials. **The secret is returned only here.**
    /// - Throws: `OAuthError.invalidClient(_:)` when `clientId` is not a service client.
    public func rotateServiceClientSecret(
        clientId: String, revokingTokens: Bool
    ) async throws -> ServiceClientCredentials {
        let client = try await serviceClient(clientId)
        let secret = TokenGenerator.generateClientSecret()
        try await storage.saveClient(RegisteredClient(
            clientId: client.clientId, clientSecret: secret, clientName: client.clientName,
            redirectUris: client.redirectUris, grantTypes: client.grantTypes,
            tokenEndpointAuthMethod: client.tokenEndpointAuthMethod,
            registrationDate: client.registrationDate, applicationType: client.applicationType,
            scopeCeiling: client.scopeCeiling))
        if revokingTokens {
            try await storage.revokeAllTokensForClient(clientId: clientId)
        }
        return ServiceClientCredentials(
            clientId: clientId, clientSecret: secret, scopes: client.scopeCeiling ?? [])
    }

    /// Removes a service client and every token it holds.
    ///
    /// - Throws: `OAuthError.invalidClient(_:)` when `clientId` is not a service client.
    ///   Refused rather than applied to any client, so a mistyped id cannot delete an
    ///   application's registration.
    public func retireServiceClient(clientId: String) async throws {
        _ = try await serviceClient(clientId)
        try await storage.deleteClient(clientId: clientId)
    }

    /// The stored client, if it is one ``createServiceClient(name:scopes:authentication:)``
    /// made.
    private func serviceClient(_ clientId: String) async throws -> RegisteredClient {
        guard let client = try await storage.getClient(clientId: clientId),
              client.grantTypes.contains(GrantType.clientCredentials.rawValue) else {
            throw OAuthError.invalidClient("No service client has that id.")
        }
        return client
    }

    /// The scope to grant `client` for a request naming `requested`, held to its ceiling.
    ///
    /// - Returns: `requested` when the client has no ceiling or it lies within it; the whole
    ///   ceiling, space-separated and sorted, when nothing was requested and there is one;
    ///   `nil` when nothing was requested and there is none.
    /// - Throws: `OAuthError.invalidScope(_:)` for a request beyond the ceiling. Refused
    ///   rather than narrowed: a client asking for more than it holds is misconfigured, and
    ///   should hear about it rather than receive a token that fails somewhere else.
    static func scope(_ requested: String?, within client: RegisteredClient) throws -> String? {
        let asked = Set((requested ?? "").split(separator: " ").map(String.init))
        guard let ceiling = client.scopeCeiling else {
            return asked.isEmpty ? nil : requested
        }
        guard !asked.isEmpty else {
            return ceiling.sorted().joined(separator: " ")
        }
        let beyond = asked.subtracting(ceiling)
        guard beyond.isEmpty else {
            throw OAuthError.invalidScope(
                "Beyond what this client may be granted: \(beyond.sorted().joined(separator: " ")).")
        }
        return asked.sorted().joined(separator: " ")
    }

    /// The scope an authorization code carries for a request naming `requested`.
    ///
    /// A client with a ceiling gets what it asked for within it, or the whole ceiling. One
    /// without gets what it asked for, or — having asked for nothing — the deployment's
    /// `scopesSupported`, in the order the deployment declared them.
    ///
    /// That default used to be three MCP scopes written into this package and granted whatever
    /// the deployment offered (FullSpecConformance §18). RFC 6749 §3.3 allows a server either a
    /// pre-defined default or a refusal; the deployment's own offer is the only default this
    /// package has any business assuming, and with nothing offered there is none.
    ///
    /// - Throws: `OAuthError.invalidScope(_:)` for a request beyond the ceiling, or for no
    ///   scope requested when the deployment offers none.
    private func authorizationScope(_ requested: String?, for client: RegisteredClient) throws -> String {
        if let granted = try Self.scope(requested, within: client) {
            return granted
        }
        guard let offered = scopesSupported, !offered.isEmpty else {
            throw OAuthError.invalidScope(
                "No scope was requested, and this server offers none to default to. "
                + "Name the scope to request.")
        }
        return offered.joined(separator: " ")
    }

    // MARK: - Authorization Endpoint

    /// Handles an authorization request
    ///
    /// - Parameters:
    ///   - request: Authorization request parameters
    ///   - subject: Who approved it — the resource owner, as the deployment authenticated them.
    ///     Carried onto the code and every token it redeems for, so introspection answers
    ///     `sub`. This package authenticates no user, so it cannot know who approved; a
    ///     deployment that omits it issues tokens naming nobody, never an invented subject.
    /// - Returns: Authorization response with code
    /// - Throws: `OAuthError` if request is invalid, or `OAuthError.serverError(_:)` if this
    ///   server's configured authorization-code lifetime is not a usable number of seconds.
    public func handleAuthorizationRequest(
        _ request: AuthorizationRequest, subject: String? = nil
    ) async throws -> AuthorizationResponse {
        try refuseIfSubjectMissing(subject)

        // Validate response type
        guard request.responseType == "code" else {
            throw OAuthError.invalidRequest(nil)
        }

        // Validate client
        guard let client = try await storage.getClient(clientId: request.clientId) else {
            throw OAuthError.invalidClient(nil)
        }

        // Validate redirect URI
        guard client.redirectUris.contains(where: {
            RedirectURIMatcher.matches(registered: $0, presented: request.redirectUri)
        }) else {
            throw OAuthError.invalidRequest(nil)
        }

        // Refuse `plain` here rather than at the token endpoint. By then the code has been
        // issued and the client is mid-flow; here the error still reaches whoever can fix it.
        //
        // `plain` means the challenge *is* the verifier, sent in the clear in this very
        // request — so anyone positioned to intercept the authorization code has also seen
        // what redeems it, which is the single attack PKCE exists to stop. An absent method
        // is still accepted; RFC 7636 §4.3 defaults it to `plain`, but this server only ever
        // verifies with S256, so an absent method that later presents a challenge is checked
        // as S256 and a genuine `plain` client fails closed at the token endpoint.
        // PKCE is required, not merely supported.
        //
        // OAuth 2.1 §4.1 requires it for the authorization code grant, and this package's own
        // `GrantType` documentation has always said so. The implementation did not enforce it:
        // the challenge was optional here, and the token endpoint verified one only `if` the
        // code carried it — so a client that simply omitted it got a code with no challenge and
        // redeemed it with no verifier.
        //
        // The consequence is exactly what PKCE exists to prevent: an intercepted authorization
        // code is redeemable by whoever intercepted it.
        //
        // Refused here rather than at the token endpoint, for the same reason `plain` is: by
        // then a code has been issued and the client is mid-flow, whereas here the error still
        // reaches whoever can fix it.
        guard let challenge = request.codeChallenge, !challenge.isEmpty else {
            throw OAuthError.invalidRequest(
                "A code_challenge is required. This server implements OAuth 2.1, which requires "
                + "PKCE on the authorization code grant.")
        }

        if let method = request.codeChallengeMethod,
           method != PKCE.ChallengeMethod.s256.rawValue {
            throw OAuthError.invalidRequest(nil)
        }

        let effectiveScope = try authorizationScope(request.scope, for: client)

        // After the request is known to be well-formed — so a redirect URI that is not this
        // client's is still reported as that — and before a code exists.
        _ = try wholeSeconds(of: .authorizationCode)

        // RFC 9449 §10. Checked again here: the consent form passed through the browser.
        try await refuseIfCodeCannotBeBound(request.dpopJkt)

        // Generate authorization code
        let code = TokenGenerator.generateAuthorizationCode()
        let now = clock()

        // RFC 8707 at the authorization endpoint, which 0.8.0 left open.
        //
        // Refused here, before the user is sent anywhere. Validating only at the token endpoint
        // meant a client naming a resource this server does not serve still sent the user
        // through a full authorization — sign in, read a consent screen, approve — for a
        // request that was never going to succeed.
        //
        // Fixing the audience onto the code also closes a subtler hole: with it decided at
        // redemption, a client could name the resource the user saw here and a different one at
        // `/token`, and nothing on the code contradicted it.
        let requestedResource = request.resource.flatMap { URL(string: $0) }
        let audience = try resourcePolicy.audience(for: requestedResource.map { [$0] } ?? [])

        let authCode = AuthorizationCode(
            code: code,
            clientId: request.clientId,
            redirectUri: request.redirectUri,
            scope: effectiveScope,
            codeChallenge: request.codeChallenge,
            codeChallengeMethod: request.codeChallengeMethod,
            expiresAt: now.addingTimeInterval(authorizationCodeLifetime),
            createdAt: now,
            audience: audience,
            subject: subject,
            dpopJkt: request.dpopJkt
        )

        try await storage.saveAuthorizationCode(authCode)

        return AuthorizationResponse(
            code: code,
            state: request.state,
            issuer: issuer
        )
    }

    /// Validates an authorization request without generating a code
    ///
    /// Use this to validate the request before showing the consent page.
    /// Call `handleAuthorizationRequest` after user approves.
    ///
    /// - Parameter request: Authorization request parameters
    /// - Returns: The validated client for display in consent page
    /// - Throws: `OAuthError` if request is invalid
    public func validateAuthorizationRequest(_ request: AuthorizationRequest) async throws -> RegisteredClient {
        // Validate response type
        guard request.responseType == "code" else {
            throw OAuthError.invalidRequest(nil)
        }

        // Validate client
        guard let client = try await storage.getClient(clientId: request.clientId) else {
            throw OAuthError.invalidClient(nil)
        }

        // Validate redirect URI
        guard client.redirectUris.contains(where: {
            RedirectURIMatcher.matches(registered: $0, presented: request.redirectUri)
        }) else {
            throw OAuthError.invalidRequest(nil)
        }

        // Refused here, before the user sees a consent page for a grant that cannot be
        // issued: a scope beyond the client's ceiling, or none named with no default to use.
        _ = try authorizationScope(request.scope, for: client)

        try await refuseIfCodeCannotBeBound(request.dpopJkt)

        return client
    }

    /// Gets a registered client by ID
    ///
    /// - Parameter clientId: The client ID to look up
    /// - Returns: The client if found, nil otherwise
    public func getClient(clientId: String) async throws -> RegisteredClient? {
        return try await storage.getClient(clientId: clientId)
    }

    // MARK: - CSRF Token Operations

    /// Generates a CSRF token for consent page protection
    ///
    /// - Parameters:
    ///   - clientId: Client requesting authorization
    ///   - redirectUri: Redirect URI from authorization request
    /// - Returns: The generated CSRF token
    public func generateCSRFToken(clientId: String, redirectUri: String) async throws -> String {
        return try await storage.generateCSRFToken(
            clientId: clientId, redirectUri: redirectUri, expiresIn: 600, now: clock())
    }

    /// Validates and consumes a CSRF token
    ///
    /// - Parameters:
    ///   - token: The CSRF token to validate
    ///   - clientId: Expected client ID
    ///   - redirectUri: Expected redirect URI
    /// - Returns: Validation result
    public func validateCSRFToken(token: String, clientId: String, redirectUri: String) async throws -> CSRFValidationResult {
        return try await storage.validateCSRFToken(
            token: token, clientId: clientId, redirectUri: redirectUri, now: clock())
    }

    // MARK: - Token Endpoint

    /// Handles a token request
    ///
    /// - Parameter request: Token request parameters
    /// - Returns: Token response with access and refresh tokens
    /// - Throws: `OAuthError` if request is invalid, or `OAuthError.serverError(_:)` if this
    ///   server's configured access- or refresh-token lifetime is not a usable number of
    ///   seconds — refused before the code is consumed or anything is stored.
    public func handleTokenRequest(_ request: TokenRequest) async throws -> TokenResponse {
        try await refuseIfDPoPCannotBeServed(request)
        switch request.grantType {
        case "authorization_code":
            return try await handleAuthorizationCodeGrant(request)
        case "refresh_token":
            return try await handleRefreshTokenGrant(request)
        case GrantType.clientCredentials.rawValue:
            return try await handleClientCredentialsGrant(request)
        case GrantType.deviceCode.rawValue:
            return try await handleDeviceCodeGrant(request)
        default:
            throw OAuthError.unsupportedGrantType(nil)
        }
    }

    private func handleAuthorizationCodeGrant(_ request: TokenRequest) async throws -> TokenResponse {
        // Before the code is consumed. It is single-use, and consuming it on behalf of a
        // server that then cannot issue leaves the client holding nothing.
        //
        // The refresh-token lifetime is checked whether or not this client will be given a
        // refresh token. Which it is depends on a client lookup that happens after the code is
        // spent, and a server with an unusable lifetime is misconfigured for every client.
        let expiresIn = try wholeSeconds(of: .accessToken)
        _ = try wholeSeconds(of: .refreshToken)

        guard let code = request.code else {
            throw OAuthError.invalidRequest(nil)
        }

        // Consume the authorization code (single-use)
        guard let authCode = try await storage.consumeAuthorizationCode(code: code) else {
            // Spent already, or never issued. RFC 9700 §4.2.4: a code presented a second time
            // is a sign it was stolen, and the server "SHOULD revoke all tokens issued
            // previously based on that code". The grant is named by the code, so a code
            // nobody issued names a grant that has no tokens and this changes nothing. The
            // answer is the same either way, so it does not tell which this was.
            try await storage.revokeGrant(grantId: Self.grantIdentifier(forCode: code))
            throw OAuthError.invalidGrant(nil)
        }

        // Check expiration
        guard !authCode.isExpired(at: clock()) else {
            throw OAuthError.invalidGrant(nil)
        }

        // Validate client
        guard authCode.clientId == request.clientId else {
            throw OAuthError.invalidClient(nil)
        }

        // Validate redirect URI
        guard authCode.redirectUri == request.redirectUri else {
            throw OAuthError.invalidRequest(nil)
        }

        // Validate PKCE if code challenge was provided
        // Unconditional, not "if the code carried a challenge".
        //
        // Once the authorization endpoint began requiring one, the conditional form became
        // equivalent for codes minted afterwards — and that equivalence is the problem. It made
        // this endpoint's safety a property of a *different* endpoint, so any future path that
        // creates a code (an admin tool, a fixture, a migration, a grant type not yet written)
        // would reopen the hole silently and this code would not object.
        //
        // It also fails closed for codes stored before the upgrade, which carry no challenge
        // and would otherwise redeem with no verifier for the length of a code lifetime — the
        // exact window an attacker holding an intercepted code is standing in.
        guard let codeChallenge = authCode.codeChallenge else {
            throw OAuthError.invalidGrant(
                "This authorization code carries no PKCE challenge and cannot be redeemed. "
                + "Start a new authorization request.")
        }
        try validatePKCE(
            verifier: request.codeVerifier,
            challenge: codeChallenge,
            methodName: authCode.codeChallengeMethod)
        try checkCodeBinding(authCode, request: request)

        // Get client to check grant types
        guard let client = try await storage.getClient(clientId: request.clientId) else {
            throw OAuthError.invalidClient(nil)
        }

        // Generate tokens
        let accessToken = TokenGenerator.generateAccessToken()
        let refreshToken: String?
        // The key the proof at this request was made with, when DPoP is on and one came. The
        // access token is bound to it; the refresh token only for a public client (RFC 9449
        // section 5: a confidential client authenticates, so its refresh token is not bound).
        let boundKey = dpopKey(of: request)
        let refreshKey = client.tokenEndpointAuthMethod == ClientAuthenticationMethod.none.rawValue
            ? boundKey : nil

        if client.grantTypes.contains("refresh_token") {
            refreshToken = TokenGenerator.generateRefreshToken()
        } else {
            refreshToken = nil
        }

        let now = clock()

        // RFC 8707: what this token is for. The audience was fixed when the code was granted,
        // so this endpoint honours that rather than deciding again — a client that named one
        // resource at `/authorize` and another here is substituting an audience the user never
        // saw, and the code is the only record of what they did see.
        let audience: URL?
        if let requested = request.resource.first {
            guard authCode.audience == requested else {
                throw OAuthError.invalidTarget(
                    "This authorization code was granted for a different resource than the one "
                    + "requested. Start a new authorization request naming the resource you want.")
            }
            audience = authCode.audience
        } else {
            audience = authCode.audience
        }

        // Store tokens, labelled with the grant this code began.
        let grantId = Self.grantIdentifier(forCode: code)
        try await storage.saveAccessToken(
            token: accessToken,
            clientId: request.clientId,
            scope: authCode.scope,
            expiresAt: now.addingTimeInterval(accessTokenLifetime),
            audience: audience,
            keyThumbprint: boundKey, certificateThumbprint: nil,
            subject: authCode.subject,
            grantId: grantId,
            issuedAt: now
        )

        if let rt = refreshToken {
            try await storage.saveRefreshToken(
                token: rt,
                clientId: request.clientId,
                scope: authCode.scope,
                expiresAt: now.addingTimeInterval(refreshTokenLifetime),
                subject: authCode.subject,
                grantId: grantId,
                issuedAt: now,
                keyThumbprint: refreshKey
            )
        }

        return TokenResponse(
            accessToken: accessToken,
            tokenType: Self.tokenType(boundTo: boundKey),
            expiresIn: expiresIn,
            refreshToken: refreshToken,
            scope: authCode.scope
        )
    }

    /// The client-credentials grant — RFC 6749 §4.4.
    ///
    /// Checked in an order where each refusal names the first thing wrong, and every check
    /// happens before anything is stored:
    ///
    /// 1. The deployment serves the grant. One that has not opted in answers exactly as it
    ///    always did, `unsupported_grant_type`, whatever the client's record says.
    /// 2. The client exists, names the grant, is confidential, and has a scope ceiling. The
    ///    HTTP handler has already authenticated it; the confidentiality check is repeated
    ///    because this method is public and can be called without the handler.
    /// 3. The requested scope lies within the ceiling.
    ///
    /// No refresh token, ever (RFC 6749 §4.4.3). A service re-requests instead, and a stolen
    /// token is good only until it expires.
    private func handleClientCredentialsGrant(_ request: TokenRequest) async throws -> TokenResponse {
        guard served.grantTypes.contains(.clientCredentials) else {
            throw OAuthError.unsupportedGrantType(nil)
        }
        let expiresIn = try wholeSeconds(of: .clientCredentialsToken)

        guard let client = try await storage.getClient(clientId: request.clientId) else {
            throw OAuthError.invalidClient(nil)
        }
        guard client.grantTypes.contains(GrantType.clientCredentials.rawValue) else {
            throw OAuthError.unauthorizedClient(nil)
        }
        guard client.tokenEndpointAuthMethod != ClientAuthenticationMethod.none.rawValue else {
            throw OAuthError.invalidClient(nil)
        }
        guard let ceiling = client.scopeCeiling, !ceiling.isEmpty else {
            throw OAuthError.unauthorizedClient(
                "This client has no scope ceiling. Create it with createServiceClient.")
        }

        let scope = try Self.scope(request.scope, within: client)
        let audience = try resourcePolicy.audience(for: request.resource)

        let accessToken = TokenGenerator.generateAccessToken()
        let boundKey = dpopKey(of: request)
        let issuedAt = clock()
        try await storage.saveAccessToken(
            token: accessToken,
            clientId: request.clientId,
            scope: scope,
            expiresAt: issuedAt.addingTimeInterval(clientCredentialsTokenLifetime),
            audience: audience,
            keyThumbprint: boundKey, certificateThumbprint: nil,
            // No resource owner: the client acts for itself, so it is the subject — the
            // convention RFC 9068 §2.2 writes down for exactly this grant.
            subject: request.clientId,
            grantId: nil,
            issuedAt: issuedAt
        )

        return TokenResponse(
            accessToken: accessToken,
            tokenType: Self.tokenType(boundTo: boundKey),
            expiresIn: expiresIn,
            refreshToken: nil,
            scope: scope
        )
    }

    private func validatePKCE(verifier: String?, challenge: String, methodName: String?) throws {
        guard let verifier = verifier else {
            throw OAuthError.invalidRequest(nil)
        }
        // Only S256 is verifiable here. A stored `plain` method can only come from a code
        // issued before this server refused them, and it fails closed rather than being
        // honoured: the verifier will not match an S256 digest of itself.
        _ = methodName
        let method = PKCE.ChallengeMethod.s256
        let valid: Bool
        do {
            valid = try PKCE.verifyCodeChallenge(verifier: verifier, challenge: challenge, method: method)
        } catch {
            throw OAuthError.invalidGrant(nil)
        }
        guard valid else {
            throw OAuthError.invalidGrant(nil)
        }
    }

    private func handleRefreshTokenGrant(_ request: TokenRequest) async throws -> TokenResponse {
        // Only the access-token lifetime: a refresh token's expiry is carried over from the
        // token presented, so no refresh-token lifetime is computed here.
        let expiresIn = try wholeSeconds(of: .accessToken)

        // First check if client exists and can use refresh_token grant
        guard let client = try await storage.getClient(clientId: request.clientId) else {
            throw OAuthError.invalidClient(nil)
        }

        guard client.grantTypes.contains("refresh_token") else {
            throw OAuthError.unauthorizedClient(nil)
        }

        guard let refreshToken = request.refreshToken else {
            throw OAuthError.invalidRequest(nil)
        }

        switch rotationPolicy {
        case .reusable:
            return try await refreshKeepingToken(request, refreshToken: refreshToken, expiresIn: expiresIn)
        case .rotating:
            return try await refreshRotating(request, refreshToken: refreshToken, expiresIn: expiresIn)
        }
    }

    /// The refresh grant under ``RefreshTokenRotationPolicy/reusable``: a new access token, and
    /// the refresh token presented is returned as it came and stays valid.
    private func refreshKeepingToken(
        _ request: TokenRequest, refreshToken: String, expiresIn: Int
    ) async throws -> TokenResponse {
        // Validate refresh token
        guard let tokenInfo = try await storage.getRefreshTokenInfo(token: refreshToken, now: clock()) else {
            throw OAuthError.invalidGrant(nil)
        }

        guard tokenInfo.clientId == request.clientId else {
            throw OAuthError.invalidGrant(nil)
        }
        try checkRefreshBinding(tokenInfo, request: request)

        // Checked on refresh too. A token that could shed its audience by being refreshed
        // would make the binding good only until the first renewal.
        let audience = try resourcePolicy.audience(for: request.resource)

        let boundKey = dpopKey(of: request)
        let newAccessToken = try await issueRefreshedAccessToken(
            request, info: tokenInfo, audience: audience, boundTo: boundKey)

        return TokenResponse(
            accessToken: newAccessToken,
            tokenType: Self.tokenType(boundTo: boundKey),
            expiresIn: expiresIn,
            refreshToken: refreshToken, // Return same refresh token
            scope: tokenInfo.scope
        )
    }

    /// The refresh grant under ``RefreshTokenRotationPolicy/rotating`` — RFC 9700 §4.14.2.
    ///
    /// The presented token is spent first, atomically, and only for the client it was issued
    /// to; a successor is then issued under the same grant. A spent token presented again
    /// revokes the grant, which is every access and refresh token descended from the code that
    /// began it, and answers `invalid_grant` like any dead token.
    ///
    /// Everything that can be refused is decided before the token is spent, because a spent
    /// token cannot be put back: a `resource` this server refuses must not cost the client its
    /// refresh token.
    private func refreshRotating(
        _ request: TokenRequest, refreshToken: String, expiresIn: Int
    ) async throws -> TokenResponse {
        let audience = try resourcePolicy.audience(for: request.resource)

        // A bound refresh token is checked against the proof's key BEFORE it is spent. Otherwise
        // whoever holds a stolen one could burn it, or, through the replay path below, end the
        // whole grant, by presenting it without the key. A spent token has no live row, so this
        // reads nothing for it and the replay path answers as it always did.
        if let live = try await storage.getRefreshTokenInfo(token: refreshToken, now: clock()),
           live.clientId == request.clientId {
            try checkRefreshBinding(live, request: request)
        }

        // Generated before the claim and handed to the store, which saves it in the same step as
        // it spends the presented token: a token spent with no successor stored cannot be
        // regranted, and cannot be refreshed either.
        let successor = TokenGenerator.generateRefreshToken()
        let info: RefreshTokenInfo
        switch try await storage.rotateRefreshToken(
            token: refreshToken, clientId: request.clientId, defaultGrantId: UUID().uuidString,
            successor: successor, gracePeriod: rotationGracePeriod, now: clock()) {
        case .claimed(let claimed), .regranted(let claimed):
            info = claimed
        case .replayed(let grantId):
            try await storage.revokeGrant(grantId: grantId)
            throw OAuthError.invalidGrant(nil)
        case .unusable:
            throw OAuthError.invalidGrant(nil)
        }

        let boundKey = dpopKey(of: request)
        let newAccessToken = try await issueRefreshedAccessToken(
            request, info: info, audience: audience, boundTo: boundKey)

        return TokenResponse(
            accessToken: newAccessToken,
            tokenType: Self.tokenType(boundTo: boundKey),
            expiresIn: expiresIn,
            refreshToken: successor,
            scope: info.scope
        )
    }

    /// The longest grace period honoured, in seconds. A window of minutes is no longer a lost
    /// response's second chance; it is a long one for a stolen token.
    public static let maximumRotationGracePeriod: TimeInterval = 300

    /// Stores and returns the access token a refresh issues, under the refresh token's grant.
    private func issueRefreshedAccessToken(
        _ request: TokenRequest, info: RefreshTokenInfo, audience: URL?, boundTo keyThumbprint: String?
    ) async throws -> String {
        let newAccessToken = TokenGenerator.generateAccessToken()
        let issuedAt = clock()
        try await storage.saveAccessToken(
            token: newAccessToken,
            clientId: request.clientId,
            scope: info.scope,
            expiresAt: issuedAt.addingTimeInterval(accessTokenLifetime),
            audience: audience,
            keyThumbprint: keyThumbprint, certificateThumbprint: nil,
            subject: info.subject,
            // The same grant as the refresh token, so revoking either ends both.
            grantId: info.grantId,
            issuedAt: issuedAt
        )
        return newAccessToken
    }

    // MARK: - Token Validation

    /// Validates an access token
    ///
    /// - Parameter token: The access token to validate
    /// - Returns: Validation result with client and scope info
    public func validateAccessToken(_ token: String) async throws -> TokenValidationResult {
        try await storage.validateAccessToken(token: token, now: clock())
    }

    // MARK: - DPoP Proof Verification

    /// Verifies a DPoP proof and spends its `jti` — RFC 9449 §4.3 and §11.1.
    ///
    /// The one place this server accepts a proof. It runs the proof's own checks
    /// (`DPoPProof.verify(_:method:url:now:)`: `typ`, signature, `htm`, `htu`, `iat`), then
    /// claims the `jti` through the store until the proof would no longer be fresh, so a second
    /// presentation of the same proof is refused, including when two arrive at once. A proof
    /// refused by an earlier check does not use up its identifier.
    ///
    /// Not checked here, because they need the access token or a nonce this server has not
    /// issued: `ath`, the match between the token's bound key and
    /// `DPoPProof.Verified.thumbprint`, and `nonce` (§8). A resource server presenting a
    /// bound token compares the thumbprint itself.
    ///
    /// - Parameters:
    ///   - proof: The `DPoP` header value.
    ///   - method: The method of the request that carried it.
    ///   - url: The URI of the request that carried it.
    ///   - suppliedNow: The current time for the acceptance window (the `now:` argument). `nil` reads the server's clock, the
    ///     one given to the initializer's `now:`.
    /// - Returns: What the proof asserts.
    /// - Throws: ``DPoPProofError`` for a bad or replayed proof; a storage error otherwise.
    public func verifyDPoPProof(
        _ proof: String, method: String, url: URL, now suppliedNow: Date? = nil
    ) async throws -> DPoPProof.Verified {
        let now = suppliedNow ?? clock()
        let verified = try checkDPoPProof(proof, method: method, url: url, now: now)
        try await claimDPoPProof(verified, now: now)
        return verified
    }

    /// Why a proof did not verify, in words a client can act on.
    ///
    /// An algorithm is named by its JOSE name: a client told that `ES256` is not accepted knows
    /// what to change, and one told that the key is missing does not.
    static func reason(_ error: any Error) -> String {
        switch error {
        case SigningError.algorithmNotAllowed(let algorithm):
            return "the algorithm \(algorithm.rawValue) is not accepted"
        case SigningError.interimAlgorithmExpired(let algorithm):
            return "the algorithm \(algorithm.rawValue) is no longer accepted"
        case SigningError.algorithmUnavailableOnThisPlatform(let algorithm):
            return "the algorithm \(algorithm.rawValue) cannot be verified by this server"
        case SigningError.unrecognizedAlgorithm:
            return "the proof names no algorithm this server knows"
        case DPoPProof.Failure.wrongType:
            return "the token's type is not \(DPoPProof.type)"
        default:
            return "\(error)"
        }
    }

    // MARK: - Token Revocation

    /// Revokes an access token
    ///
    /// Only an access token, and without asking who is asking. For RFC 7009 revocation of
    /// either kind of token on behalf of an authenticated client, see
    /// ``revoke(token:tokenTypeHint:authenticatedClientId:)``.
    ///
    /// - Parameter token: The token to revoke
    public func revokeToken(_ token: String) async throws {
        try await storage.revokeAccessToken(token: token)
    }

    /// The `token_type_hint` of an RFC 7009 request.
    public enum TokenTypeHint: String, Sendable {
        /// `access_token`.
        case accessToken = "access_token"
        /// `refresh_token`.
        case refreshToken = "refresh_token"
    }

    /// Revokes a token on behalf of the client that presented it — RFC 7009 §2.
    ///
    /// Looks the token up as the hinted kind first and then as the other: §2.1 makes the hint
    /// advisory ("if the server is unable to locate the token using the given hint, it MUST
    /// extend its search"). Revokes it only if it was issued to `authenticatedClientId` (§2.1:
    /// the server verifies the token was issued to the requesting client). A *live* token issued
    /// to another client is refused: this throws `OAuthError.invalidGrant(_:)` and revokes
    /// nothing (§2.1: "the request is refused and the client is informed of the error"). Anything
    /// that is not a live token returns normally and changes nothing: an unknown token, an
    /// expired one, an already revoked one (§2.2: "invalid tokens do not cause an error
    /// response"). The refusal does tell an authenticated client that a string it holds is a
    /// live token of someone else's; RFC 7009 §5 accepts that, since guessing a token is worth
    /// far more to an attacker than revoking it.
    ///
    /// Revoking a refresh token also revokes the access tokens of the same grant (§2.1,
    /// SHOULD), and the rest of the grant's refresh tokens. Revoking an access token does not
    /// touch its refresh token (§2.1 says it *may*; ending a session because one short-lived
    /// token was discarded is not what a client asking for that wants). A token with no grant
    /// (one issued before schema 11, a `client_credentials` token) is revoked on its own.
    ///
    /// The caller authenticates the client first. ``OAuthHTTPHandler/handleRevocationRequest(body:authHeader:)``
    /// does; a caller of this method directly must.
    ///
    /// `unsupported_token_type` (§2.2.1) is never the answer: this server revokes both kinds,
    /// and an unrecognised hint is ignored.
    ///
    /// - Parameters:
    ///   - token: The token to revoke.
    ///   - tokenTypeHint: What the client says it is, if anything.
    ///   - authenticatedClientId: The client that authenticated to ask.
    /// - Throws: Only if storage fails, which the HTTP handler answers with 503 (§2.2.1).
    public func revoke(
        token: String, tokenTypeHint: TokenTypeHint?, authenticatedClientId: String
    ) async throws {
        let order: [TokenTypeHint] = tokenTypeHint == .refreshToken
            ? [.refreshToken, .accessToken] : [.accessToken, .refreshToken]
        for kind in order {
            switch kind {
            case .accessToken:
                guard case .valid(let held) = try await storage.validateAccessToken(
                    token: token, now: clock()) else {
                    continue
                }
                try Self.requireOwnership(held.clientId, authenticatedClientId)
                try await storage.revokeAccessToken(token: token)
                return
            case .refreshToken:
                if let held = try await storage.getRefreshTokenInfo(token: token, now: clock()) {
                    try Self.requireOwnership(held.clientId, authenticatedClientId)
                }
                // 0 means not found or already ended: nothing more to search for among refresh
                // tokens, but the other kind has not been tried yet.
                if try await storage.revokeRefreshToken(
                    token: token, clientId: authenticatedClientId) > 0 {
                    return
                }
            }
        }
    }

    /// Refuses a revocation of a token that was issued to a different client.
    ///
    /// RFC 7009 §2.1: the server "verifies whether the token was issued to the client making the
    /// revocation request. If this validation fails, the request is refused and the client is
    /// informed of the error." §2.2.1 defers to RFC 6749 §5.2 for the code, and `invalid_grant` is
    /// the one defined for a grant "issued to another client". Nothing is revoked. This is only for
    /// a token that is live: a string nobody holds, or a token already ended, is answered `200`
    /// (§2.2, "invalid tokens do not cause an error response").
    private static func requireOwnership(_ owner: String, _ requester: String) throws {
        guard owner == requester else {
            throw OAuthError.invalidGrant("The token was issued to another client.")
        }
    }

    /// The grant a code begins, named by the code.
    ///
    /// Derived rather than stored, so a code that is presented a second time (RFC 9700 §4.2.4)
    /// names the grant its first redemption created without the store having to remember which
    /// code made which tokens. A digest, so the identifier on a token row is not the code.
    static func grantIdentifier(forCode code: String) -> String {
        "code:" + OAuthStorage.sha256Hex("authorization_code:" + code)
    }

    /// Ends every token a user holds, on every client, and the grants still on their way.
    ///
    /// The operational half of disabling a user: after it, no access or refresh token naming
    /// `subject` is honoured, an authorization code issued for them and not yet redeemed fails,
    /// and a device code they approved and the device has not collected fails. Without the last
    /// two, a revoked user's pending grant would mint fresh tokens a moment later.
    ///
    /// Tokens made by token exchange carry the subject token's subject, so they are covered.
    /// A `client_credentials` token's subject is its client's own identifier (RFC 9068 §2.2), so
    /// revoking that identifier here revokes the client's tokens, by design.
    ///
    /// **Rows with no subject are not reachable.** Tokens issued before schema 9, and any grant
    /// the deployment made without saying who approved it (see `requireSubject`), have no
    /// subject to match; revoke those by client. A device code names nobody until a user answers
    /// it, so a pending one is out of reach too.
    ///
    /// - Parameter subject: The user, as the deployment passed it when approving their grant.
    /// - Returns: How many credentials were ended: tokens, unspent codes and approved device
    ///   codes that were live. Zero for a subject nobody holds anything for, and for a second
    ///   call. Meant to be logged.
    /// - Throws: Only if storage fails.
    @discardableResult
    public func revokeAllTokens(forSubject subject: String) async throws -> Int {
        try await storage.revokeAllTokens(forSubject: subject)
    }

    // MARK: - Client Authentication

    /// Authenticates a client using various methods
    ///
    /// - Parameters:
    ///   - clientId: The client ID
    ///   - authHeader: Optional Authorization header value
    ///   - bodyClientSecret: Optional client_secret from request body
    /// - Returns: `true` if authentication succeeds
    public func authenticateClient(
        clientId: String,
        authHeader: String?,
        bodyClientSecret: String?
    ) async throws -> Bool {
        guard let client = try await storage.getClient(clientId: clientId) else {
            return false
        }

        switch client.tokenEndpointAuthMethod {
        case "none":
            // Public client - no authentication required
            return true

        case "client_secret_basic":
            // HTTP Basic authentication
            guard let header = authHeader,
                  header.hasPrefix("Basic ") else {
                return false
            }

            let base64 = String(header.dropFirst(6))
            guard let data = Data(base64Encoded: base64),
                  let credentials = String(data: data, encoding: .utf8) else {
                return false
            }

            let parts = credentials.split(separator: ":", maxSplits: 1)
            guard parts.count == 2, String(parts[0]) == clientId else {
                return false
            }

            return try await storage.clientSecretMatches(
                clientId: clientId, presented: String(parts[1]))

        case "client_secret_post":
            // Client secret in request body
            guard let providedSecret = bodyClientSecret else {
                return false
            }

            return try await storage.clientSecretMatches(
                clientId: clientId, presented: providedSecret)

        default:
            return false
        }
    }
}

// MARK: - Server Metadata

/// What the refresh grant does with the refresh token it is given.
///
/// RFC 9700 §2.2.2: "Refresh tokens for public clients MUST be sender-constrained or use refresh
/// token rotation." The refresh tokens this provider issues are not sender-constrained, so
/// rotation is the default.
public enum RefreshTokenRotationPolicy: Sendable, Equatable {

    /// Every refresh returns a new refresh token and spends the old one (RFC 9700 §4.14.2).
    ///
    /// Presenting a spent refresh token revokes the whole grant, every access and refresh token
    /// descended from the authorization the user gave, because the server cannot tell the
    /// attacker from the client that lost a response. A successor keeps the original's scope,
    /// subject and expiry.
    case rotating

    /// The refresh token is returned as presented and stays valid until it expires.
    ///
    /// What this provider did before rotation existed. **Not RFC 9700 §2.2.2 conforming** for a
    /// public client; an explicit opt-out for a deployment whose clients cannot yet store a
    /// replacement token.
    case reusable
}

/// Who this deployment is, as a protected resource — RFC 9728 §2.
///
/// `resource` names the API being protected; `authorization_servers` names who issues tokens
/// for it. They are the same origin in the common shape — a server that both issues and
/// protects — and RFC 9728 keeps them separate because they routinely are not.
///
/// This package supports the separated role already: `introspect` and `TokenIntrospector` exist
/// so a resource server can validate a token it did not issue. A deployment in that shape must
/// publish metadata naming the *external* authorization server, and a hardcoded issuer named
/// itself — sending a client to authorize against something that issues nothing.
///
/// ``colocated`` is the common case, named rather than defaulted so that a reader can tell it
/// was chosen. That is the same reason ``ServedCapabilities/core`` is named: a default here
/// would be right for most deployments and silently wrong for the rest, which is the shape of
/// every defect this type family exists to prevent.
public struct ResourceIdentity: Sendable, Equatable {

    /// A declaration that cannot be honoured.
    public enum Inconsistency: Error, Equatable {
        /// A protected resource named no authorization server.
        case noAuthorizationServer
    }

    /// The identifier of the API being protected, or `nil` to use the server's own issuer.
    public let resource: String?

    /// The authorization servers that issue tokens for it, or `nil` for the server itself.
    public let authorizationServers: [String]?

    /// A deployment that both issues tokens and protects the resource, at one origin.
    ///
    /// Both fields come from the issuer. The common shape, and the one this package assumed
    /// without saying so until now.
    public static let colocated = ResourceIdentity(resource: nil, authorizationServers: nil)

    /// Declares a resource protected by authorization servers elsewhere.
    ///
    /// - Parameters:
    ///   - resource: The identifier of the API being protected.
    ///   - authorizationServers: Who issues tokens for it. Must not be empty — a protected
    ///     resource naming no authorization server tells a client nowhere to go.
    /// - Throws: ``Inconsistency/noAuthorizationServer``.
    public init(resource: String, authorizationServers: [String]) throws {
        guard !authorizationServers.isEmpty else {
            throw Inconsistency.noAuthorizationServer
        }
        self.resource = resource
        self.authorizationServers = authorizationServers
    }

    /// The colocated case, whose values are supplied by the server rather than a caller.
    private init(resource: String?, authorizationServers: [String]?) {
        self.resource = resource
        self.authorizationServers = authorizationServers
    }
}

/// What a deployment actually serves — RFC 8414 §2.
///
/// This package implements more than any one deployment exposes. Which endpoints are routed,
/// which grants are reachable and which authentication methods the TLS layer can honour are all
/// facts about the consumer, not about this package — and only the consumer knows them.
///
/// The distinction matters because of who reads the metadata. A conformant client treats the
/// document as a list of things it may do, so anything advertised and not served is a failure
/// that surfaces at the client rather than at the server that made the claim:
///
/// - An endpoint not routed is a discoverable 404.
/// - A grant whose endpoint is absent is a flow that cannot be started.
/// - An authentication method the TLS layer never requests is a handshake that cannot happen.
///
/// All four were real. Each was found by a consumer running the change and reading its own
/// document, and each was reported one release after the last — which is why this is a single
/// value rather than a parameter per field: the ways a document can over-promise are not a list
/// anybody has finished enumerating.
///
/// ## Which fields belong here
///
/// A field belongs to the deployment exactly when **the deployment can serve less than this
/// package implements**. Endpoints, grants, authentication methods and DPoP all can: a consumer
/// routes a subset, declines a grant, lacks the TLS configuration for mTLS, or never learned the
/// `DPoP` scheme in its request handling.
///
/// `response_types_supported` and `code_challenge_methods_supported` do not. This package issues
/// `code` and verifies `S256`, and a deployment cannot serve less without the package failing
/// outright — there is no subset to choose. They are true for every deployment because they
/// cannot be otherwise, which is different from being true by coincidence.
///
/// The distinction matters when the next field arrives: place it by that test rather than by
/// whichever list is easier to add to.
public struct ServedCapabilities: Sendable, Equatable {

    /// A declaration that cannot be honoured.
    public enum Inconsistency: Error, Equatable {
        /// The device grant was declared without the endpoint that begins it.
        case deviceGrantWithoutEndpoint
        /// No client authentication method was declared.
        case noAuthenticationMethod
        /// The authorization code grant was omitted.
        ///
        /// **This refusal holds a metadata field on the package side, and relaxing it moves
        /// that field.** `response_types_supported: ["code"]` is unconditionally true only
        /// because every deployment must offer the authorization code grant. Permit a
        /// client-credentials-only deployment and it serves no response types at all — so the
        /// field stops being a package fact and becomes the deployment's, exactly like the four
        /// that moved before it.
        ///
        /// Identified by SwiftMCPServer while trying to falsify the rule that decides where a
        /// field belongs. Recorded here rather than in the metadata code because this is where
        /// someone would come to relax the constraint, and the consequence is a document that
        /// silently over-promises somewhere else.
        case missingAuthorizationCodeGrant
        /// A grant was declared that this provider does not issue.
        ///
        /// `GrantType` names every grant the client half can *request*, which is more than
        /// the provider issues. Declaring one of the others produced metadata advertising a
        /// grant the token endpoint then refused.
        case grantNotImplemented(GrantType)
    }

    /// The grants ``OAuthServer`` can actually issue. Anything else in `GrantType` exists for
    /// the client half, and declaring it here would advertise a refusal.
    static let implementedGrants: Set<GrantType> = [
        .authorizationCode, .refreshToken, .clientCredentials, .deviceCode, .tokenExchange
    ]

    /// The grants this deployment will honour.
    public let grantTypes: [GrantType]

    /// The client authentication methods its token endpoint can actually accept.
    ///
    /// The mTLS methods belong here only if the TLS layer requests a client certificate.
    /// Advertising one otherwise offers a client a handshake that will never ask for what it
    /// is being told to present.
    public let clientAuthenticationMethods: [ClientAuthenticationMethod]

    /// Where token introspection is routed — RFC 7662.
    public let introspection: String?
    /// Where pushed authorization requests are routed — RFC 9126.
    public let pushedAuthorizationRequest: String?
    /// Where device authorization is routed — RFC 8628.
    public let deviceAuthorization: String?
    /// Where token revocation is routed — RFC 7009.
    public let revocation: String?

    /// Whether this deployment honours DPoP proofs — RFC 9449.
    ///
    /// A fact about the consumer's request handling, not about this package: accepting a
    /// `DPoP`-scheme `Authorization` header is something the consumer's HTTP layer either does
    /// or does not do, and one that only matches `Bearer` will refuse a correctly-presented
    /// bound token.
    ///
    /// This is the claim most likely to be believed, because a client reading it has no cheap
    /// way to test it before relying on it — it obtains a bound token first, and discovers the
    /// truth when the request it was designed for is turned away.
    ///
    /// Whether, not which: the algorithms are this package's to state, since
    /// `CompactJWS.verifiableAlgorithms` is what a proof is verified against. A consumer
    /// choosing the list could advertise one this package refuses.
    public let honoursDPoPProofs: Bool

    /// The deployment every consumer of this package has: the authorization code and refresh
    /// grants, secret-based client authentication, and no optional endpoints.
    ///
    /// Named rather than defaulted, so a reader can tell "this is what we serve" from "nobody
    /// thought about it".
    public static let core = ServedCapabilities(
        checkedGrantTypes: [.authorizationCode, .refreshToken],
        clientAuthenticationMethods: [.clientSecretBasic, .clientSecretPost, .none],
        introspection: nil, pushedAuthorizationRequest: nil,
        deviceAuthorization: nil, revocation: nil, honoursDPoPProofs: false)

    /// Declares what this deployment serves.
    ///
    /// - Throws: ``Inconsistency`` when the declaration cannot be honoured — most importantly
    ///   the device grant without the endpoint that begins it, which produces a document
    ///   offering a flow no client can start. Refused rather than filtered: dropping the grant
    ///   silently would hand back a document the caller did not ask for, and quiet correction
    ///   is how the original defect stayed invisible.
    public init(
        grantTypes: [GrantType],
        clientAuthenticationMethods: [ClientAuthenticationMethod],
        introspection: String? = nil,
        pushedAuthorizationRequest: String? = nil,
        deviceAuthorization: String? = nil,
        revocation: String? = nil,
        honoursDPoPProofs: Bool = false
    ) throws {
        guard grantTypes.contains(.authorizationCode) else {
            throw Inconsistency.missingAuthorizationCodeGrant
        }
        guard !clientAuthenticationMethods.isEmpty else {
            throw Inconsistency.noAuthenticationMethod
        }
        if let unissued = grantTypes.first(where: { !Self.implementedGrants.contains($0) }) {
            throw Inconsistency.grantNotImplemented(unissued)
        }
        guard !grantTypes.contains(.deviceCode) || deviceAuthorization != nil else {
            throw Inconsistency.deviceGrantWithoutEndpoint
        }
        self.init(
            checkedGrantTypes: grantTypes,
            clientAuthenticationMethods: clientAuthenticationMethods,
            introspection: introspection,
            pushedAuthorizationRequest: pushedAuthorizationRequest,
            deviceAuthorization: deviceAuthorization,
            revocation: revocation,
            honoursDPoPProofs: honoursDPoPProofs)
    }

    /// The unchecked path, for ``core`` — whose values are written here and cannot be
    /// inconsistent.
    private init(
        checkedGrantTypes: [GrantType],
        clientAuthenticationMethods: [ClientAuthenticationMethod],
        introspection: String?,
        pushedAuthorizationRequest: String?,
        deviceAuthorization: String?,
        revocation: String?,
        honoursDPoPProofs: Bool
    ) {
        self.grantTypes = checkedGrantTypes
        self.clientAuthenticationMethods = clientAuthenticationMethods
        self.introspection = introspection
        self.pushedAuthorizationRequest = pushedAuthorizationRequest
        self.deviceAuthorization = deviceAuthorization
        self.revocation = revocation
        self.honoursDPoPProofs = honoursDPoPProofs
    }
}

/// OAuth 2.0 Authorization Server Metadata per RFC 8414
public struct ServerMetadata: Codable, Sendable {
    /// The authorization server's issuer identifier URL
    public let issuer: String
    /// URL of the authorization endpoint
    public let authorizationEndpoint: String
    /// URL of the token endpoint
    public let tokenEndpoint: String
    /// URL of the dynamic client registration endpoint
    public let registrationEndpoint: String?
    /// Supported OAuth 2.0 response types
    public let responseTypesSupported: [String]
    /// Supported grant types
    public let grantTypesSupported: [String]
    /// Supported PKCE code challenge methods
    public let codeChallengeMethodsSupported: [String]
    /// Supported token endpoint authentication methods
    public let tokenEndpointAuthMethodsSupported: [String]
    /// Supported OAuth scopes
    public let scopesSupported: [String]?

    /// Where a resource server introspects a token — RFC 7662 §2.
    ///
    /// Absent from this document, the endpoint is unreachable by a conformant client however
    /// completely it is implemented: a client does not guess endpoints.
    public let introspectionEndpoint: String?

    /// Where a client revokes a token — RFC 7009, advertised by RFC 8414 §2.
    ///
    /// Present exactly when the deployment declares ``ServedCapabilities/revocation``, so the
    /// document never names an endpoint nobody routes.
    public let revocationEndpoint: String?

    /// How a client authenticates to the revocation endpoint — RFC 8414 §2.
    ///
    /// Absent whenever ``revocationEndpoint`` is. When present it is the token endpoint's own
    /// list: both authenticate through the same code, so they cannot differ.
    public let revocationEndpointAuthMethodsSupported: [String]?

    /// Where a client pushes an authorization request — RFC 9126 §5.
    public let pushedAuthorizationRequestEndpoint: String?

    /// Where a device begins a browserless sign-in — RFC 8628 §4.
    public let deviceAuthorizationEndpoint: String?

    /// The DPoP proof algorithms this server verifies — RFC 9449 §5.1.
    ///
    /// Exactly what it accepts, never more: a client chooses from this list, so advertising an
    /// algorithm this server refuses invites proofs it will reject.
    public let dpopSigningAlgValuesSupported: [String]?

    /// Whether every authorization response names its issuer in `iss` — RFC 9207 §3.
    ///
    /// `true`: ``OAuthHTTPHandler`` writes it on every redirect, success and error. A client that
    /// reads this must then refuse a response that arrives without it (§2.4).
    public let authorizationResponseIssParameterSupported: Bool?

    private enum CodingKeys: String, CodingKey {
        case issuer
        case authorizationEndpoint = "authorization_endpoint"
        case tokenEndpoint = "token_endpoint"
        case registrationEndpoint = "registration_endpoint"
        case responseTypesSupported = "response_types_supported"
        case grantTypesSupported = "grant_types_supported"
        case codeChallengeMethodsSupported = "code_challenge_methods_supported"
        case tokenEndpointAuthMethodsSupported = "token_endpoint_auth_methods_supported"
        case scopesSupported = "scopes_supported"
        case introspectionEndpoint = "introspection_endpoint"
        case revocationEndpoint = "revocation_endpoint"
        case revocationEndpointAuthMethodsSupported = "revocation_endpoint_auth_methods_supported"
        case pushedAuthorizationRequestEndpoint = "pushed_authorization_request_endpoint"
        case deviceAuthorizationEndpoint = "device_authorization_endpoint"
        case dpopSigningAlgValuesSupported = "dpop_signing_alg_values_supported"
        case authorizationResponseIssParameterSupported = "authorization_response_iss_parameter_supported"
    }
}

// MARK: - Protected Resource Metadata

/// OAuth 2.0 Protected Resource Metadata per RFC 9728
public struct ProtectedResourceMetadata: Codable, Sendable {
    /// The protected resource identifier
    public let resource: String
    /// URLs of authorization servers that protect this resource
    public let authorizationServers: [String]
    /// The scopes this resource offers, when it names any.
    ///
    /// Optional per RFC 9728 §2, and for the reason that matters: an absent field and an empty
    /// array say different things. Absent means "this document does not enumerate scopes";
    /// empty means "this resource offers none". A non-optional field forced the second whenever
    /// the first was true.
    public let scopesSupported: [String]?
    /// Supported bearer token methods
    public let bearerMethodsSupported: [String]
    /// The DPoP proof algorithms this resource verifies — RFC 9728 section 2, from RFC 9449.
    /// `nil` unless the server's ``DPoPPolicy`` is on (or the deployment says it handles proofs).
    public let dpopSigningAlgValuesSupported: [String]?
    /// Whether every request to this resource must carry a DPoP-bound token — RFC 9728 section 2.
    /// Present, and `true`, only when the server's ``DPoPPolicy`` mode is ``DPoPPolicy/Mode/required``.
    public let dpopBoundAccessTokensRequired: Bool?

    init(
        resource: String, authorizationServers: [String], scopesSupported: [String]?,
        bearerMethodsSupported: [String], dpopSigningAlgValuesSupported: [String]? = nil,
        dpopBoundAccessTokensRequired: Bool? = nil
    ) {
        self.resource = resource
        self.authorizationServers = authorizationServers
        self.scopesSupported = scopesSupported
        self.bearerMethodsSupported = bearerMethodsSupported
        self.dpopSigningAlgValuesSupported = dpopSigningAlgValuesSupported
        self.dpopBoundAccessTokensRequired = dpopBoundAccessTokensRequired
    }

    private enum CodingKeys: String, CodingKey {
        case resource
        case authorizationServers = "authorization_servers"
        case scopesSupported = "scopes_supported"
        case bearerMethodsSupported = "bearer_methods_supported"
        case dpopSigningAlgValuesSupported = "dpop_signing_alg_values_supported"
        case dpopBoundAccessTokensRequired = "dpop_bound_access_tokens_required"
    }
}

// MARK: - Client Registration Response

/// Response from dynamic client registration
public struct ClientRegistrationResponse: Codable, Sendable {
    /// The assigned client identifier
    public let clientId: String
    /// The assigned client secret (if applicable)
    public let clientSecret: String?
    /// The registered client name
    public let clientName: String
    /// Registered redirect URIs
    public let redirectUris: [String]
    /// Authorized grant types for this client
    public let grantTypes: [String]
    /// Token endpoint authentication method for this client
    public let tokenEndpointAuthMethod: String
    /// The kind of application this client registered as.
    ///
    /// Echoed back so the client can confirm the server recorded what it declared, which is the
    /// point of MCP `2026-07-28` requiring the field: a silent disagreement here is exactly the
    /// redirect-URI conflict it guards against.
    public let applicationType: ApplicationType
    /// Whether this client's tokens must be DPoP-bound, echoed so the client can confirm the
    /// server recorded what it declared — RFC 9449 section 5.2. Written to the wire only when
    /// `true`, so a response for a client that did not ask is byte-for-byte what it was.
    public let dpopBoundAccessTokens: Bool

    init(
        clientId: String, clientSecret: String?, clientName: String, redirectUris: [String],
        grantTypes: [String], tokenEndpointAuthMethod: String, applicationType: ApplicationType,
        dpopBoundAccessTokens: Bool = false
    ) {
        self.clientId = clientId
        self.clientSecret = clientSecret
        self.clientName = clientName
        self.redirectUris = redirectUris
        self.grantTypes = grantTypes
        self.tokenEndpointAuthMethod = tokenEndpointAuthMethod
        self.applicationType = applicationType
        self.dpopBoundAccessTokens = dpopBoundAccessTokens
    }

    private enum CodingKeys: String, CodingKey {
        case clientId = "client_id"
        case clientSecret = "client_secret"
        case clientName = "client_name"
        case redirectUris = "redirect_uris"
        case grantTypes = "grant_types"
        case tokenEndpointAuthMethod = "token_endpoint_auth_method"
        case applicationType = "application_type"
        case dpopBoundAccessTokens = "dpop_bound_access_tokens"
    }

    /// Decodes a response, reading an absent `dpop_bound_access_tokens` as `false`.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        clientId = try container.decode(String.self, forKey: .clientId)
        clientSecret = try container.decodeIfPresent(String.self, forKey: .clientSecret)
        clientName = try container.decode(String.self, forKey: .clientName)
        redirectUris = try container.decode([String].self, forKey: .redirectUris)
        grantTypes = try container.decode([String].self, forKey: .grantTypes)
        tokenEndpointAuthMethod = try container.decode(String.self, forKey: .tokenEndpointAuthMethod)
        applicationType = try container.decode(ApplicationType.self, forKey: .applicationType)
        dpopBoundAccessTokens =
            try container.decodeIfPresent(Bool.self, forKey: .dpopBoundAccessTokens) ?? false
    }

    /// Encodes a response, writing `dpop_bound_access_tokens` only when it is `true`.
    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(clientId, forKey: .clientId)
        try container.encodeIfPresent(clientSecret, forKey: .clientSecret)
        try container.encode(clientName, forKey: .clientName)
        try container.encode(redirectUris, forKey: .redirectUris)
        try container.encode(grantTypes, forKey: .grantTypes)
        try container.encode(tokenEndpointAuthMethod, forKey: .tokenEndpointAuthMethod)
        try container.encode(applicationType, forKey: .applicationType)
        if dpopBoundAccessTokens { try container.encode(true, forKey: .dpopBoundAccessTokens) }
    }
}

// MARK: - Authorization Request

/// OAuth 2.0 authorization request parameters
public struct AuthorizationRequest: Sendable {
    /// The requested response type (e.g. "code")
    public let responseType: String
    /// The client identifier
    public let clientId: String
    /// The redirect URI for the authorization response
    public let redirectUri: String
    /// The requested scope
    public let scope: String?
    /// Opaque state value for CSRF protection
    public let state: String?
    /// PKCE code challenge
    public let codeChallenge: String?
    /// PKCE code challenge method (e.g. "S256")
    public let codeChallengeMethod: String?

    /// The `resource` parameter — RFC 8707. The API the eventual token is for.
    ///
    /// Validated here rather than only at the token endpoint, so a client naming a resource
    /// this server does not serve is refused before the user is sent anywhere — rather than
    /// after they have signed in, read a consent screen and approved a request that was never
    /// going to succeed.
    public let resource: String?

    /// The `dpop_jkt` parameter — RFC 9449 section 10: the thumbprint of the key that alone may
    /// redeem the code.
    public let dpopJkt: String?

    /// Creates a new authorization request
    public init(
        responseType: String,
        clientId: String,
        redirectUri: String,
        scope: String?,
        state: String?,
        codeChallenge: String?,
        codeChallengeMethod: String?,
        resource: String? = nil
    ) {
        self.init(
            responseType: responseType, clientId: clientId, redirectUri: redirectUri, scope: scope,
            state: state, codeChallenge: codeChallenge, codeChallengeMethod: codeChallengeMethod,
            resource: resource, dpopJkt: nil)
    }

    /// Creates an authorization request naming a DPoP key — RFC 9449 section 10.
    public init(
        responseType: String,
        clientId: String,
        redirectUri: String,
        scope: String?,
        state: String?,
        codeChallenge: String?,
        codeChallengeMethod: String?,
        resource: String? = nil,
        dpopJkt: String?
    ) {
        self.dpopJkt = dpopJkt
        self.responseType = responseType
        self.clientId = clientId
        self.redirectUri = redirectUri
        self.scope = scope
        self.state = state
        self.codeChallenge = codeChallenge
        self.codeChallengeMethod = codeChallengeMethod
        self.resource = resource
    }
}

// MARK: - Authorization Response

/// OAuth 2.0 authorization response
public struct AuthorizationResponse: Sendable {
    /// The authorization code
    public let code: String
    /// The state parameter echoed back from the request
    public let state: String?
    /// The identifier of the authorization server that issued this code.
    ///
    /// Required by RFC 9207 and by MCP `2026-07-28`. A client must validate it against the
    /// issuer it recorded before redeeming the code: without it, a code issued by one
    /// authorization server can be replayed against another the client also trusts.
    public let issuer: String?

    /// Creates a new authorization response
    public init(code: String, state: String?, issuer: String? = nil) {
        self.code = code
        self.state = state
        self.issuer = issuer
    }
}

// MARK: - Token Request

/// OAuth 2.0 token request parameters
public struct TokenRequest: Sendable {
    /// The grant type (e.g. "authorization_code", "refresh_token")
    public let grantType: String
    /// The authorization code (for authorization_code grant)
    public let code: String?
    /// The redirect URI used in the authorization request
    public let redirectUri: String?
    /// The client identifier
    public let clientId: String
    /// The client secret (for confidential clients)
    public let clientSecret: String?
    /// The PKCE code verifier
    public let codeVerifier: String?
    /// The refresh token (for refresh_token grant)
    public let refreshToken: String?

    /// The `resource` parameters on the request — RFC 8707 resource indicators.
    ///
    /// An array because the parameter may repeat. Empty means the request named none, which a
    /// strict policy refuses.
    public let resource: [URL]

    /// The `scope` parameter, for a grant that takes one here — `client_credentials`.
    ///
    /// The authorization code and refresh grants ignore it: their scope was fixed earlier.
    public let scope: String?

    /// The `device_code` parameter, for the device grant — RFC 8628 §3.4.
    public let deviceCode: String?

    /// The RFC 7638 thumbprint of the key a **verified** DPoP proof at this request was made with —
    /// RFC 9449 section 5.
    ///
    /// Set by the HTTP layer after the proof's signature, method, URL, freshness and nonce checked
    /// out and its identifier was recorded; `nil` for a request that carried no proof. A caller
    /// of ``OAuthServer/handleTokenRequest(_:)`` that sets it vouches for a proof it checked
    /// itself. Ignored under ``DPoPPolicy/off``.
    public let dpopKeyThumbprint: String?

    /// Creates a new token request
    public init(
        grantType: String,
        code: String?,
        redirectUri: String?,
        clientId: String,
        clientSecret: String?,
        codeVerifier: String?,
        refreshToken: String?,
        resource: [URL] = [],
        scope: String? = nil,
        deviceCode: String? = nil,
        dpopKeyThumbprint: String? = nil
    ) {
        self.dpopKeyThumbprint = dpopKeyThumbprint
        self.resource = resource
        self.scope = scope
        self.deviceCode = deviceCode
        self.grantType = grantType
        self.code = code
        self.redirectUri = redirectUri
        self.clientId = clientId
        self.clientSecret = clientSecret
        self.codeVerifier = codeVerifier
        self.refreshToken = refreshToken
    }
}
