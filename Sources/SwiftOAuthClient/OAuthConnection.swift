import Foundation
import SwiftOAuthCore

/// Why a connection could not produce a usable token.
public enum ConnectionError: Error, Equatable, Sendable {

    /// Nothing is stored for this connection — it was never authorised, or was disconnected.
    case notConnected

    /// The provider rejected the grant. The user must authorise again.
    ///
    /// Carries whether a *previous* refresh token was on record, because that distinguishes
    /// the two causes: with one, this may be a rotation the client failed to persist; with
    /// none, the user revoked access.
    case reauthorizationRequired(hadPreviousToken: Bool)

    /// The provider returned tokens with no refresh token.
    ///
    /// Refused rather than stored: a connection that cannot be renewed will stop working
    /// within the hour, and storing it promises something that is not true.
    case noRefreshTokenIssued

    /// The credential could not be persisted.
    ///
    /// Serious after a rotation, because the token just replaced is already dead at the
    /// provider. The new one is returned to the caller so a retry has something to store.
    case storageFailed(recovered: StoredCredential)

    /// A DPoP session was given and the provider issued a token that is not bound to it.
    ///
    /// Refused rather than stored: the caller asked for a sender-constrained token, and a bearer
    /// token kept in its place works for whoever holds it, which is the thing it asked to avoid.
    /// A provider that does not support DPoP, or a configuration that does not ask it to, is the
    /// usual cause. Pass `requireBinding: false` to accept a bearer token from such a provider.
    case tokenNotDPoPBound

    /// The stored credential is DPoP-bound and the connection has no DPoP session to prove it with.
    case dpopSessionRequired
}

/// One application's connection to one account at one provider.
///
/// ## What this is for
///
/// Callers want an access token. They should not have to know about expiry, rotation, or
/// persistence — those are the parts everyone gets subtly differently, and the differences
/// only show up as a user locked out of their own data.
///
/// So the interface is one method: ``validAccessToken()``.
///
/// ## The three hazards it exists to handle
///
/// Presenting a refresh token returns a new pair and **expires the one presented**. Three
/// failures follow, and every one of them ends with a user re-authorising rather than an
/// error anyone can read.
///
/// **Concurrent refresh.** Two requests find an expired token, both refresh, both succeed —
/// and the second invalidates the first's refresh token. Whichever stored last wins; the
/// other holds a dead credential.
///
/// > This is an actor, and a refresh in flight is awaited rather than duplicated. Concurrent
/// > callers get the same result from one exchange.
///
/// **A crash between receiving and persisting.** The old token is already dead at the
/// provider; the new one exists only in memory.
///
/// > The credential is written **before** the new access token is returned. A crash costs a
/// > request rather than the connection. If the write fails, the new credential comes back
/// > inside ``ConnectionError/storageFailed(recovered:)`` so a caller can retry rather than
/// > lose it.
///
/// **A revocation that looks like a lost rotation.** `invalid_grant` means either — and the
/// remedies are opposite.
///
/// > ``StoredCredential/previousRefreshToken`` is retained, and
/// > ``ConnectionError/reauthorizationRequired(hadPreviousToken:)`` reports whether one
/// > existed, so the two can be told apart after the fact.
public actor OAuthConnection {

    private let configuration: ProviderConfiguration
    private let credentials: ClientCredentials
    private let storage: any OAuthClientStorage
    private let transport: any TokenTransport
    private let connection: ConnectionID
    private let now: @Sendable () -> Date
    private let dpop: DPoPSession?
    private let requireBinding: Bool

    /// A refresh already under way, awaited by anyone who arrives during it.
    private var refreshInFlight: Task<StoredCredential, Error>?

    /// Creates a connection.
    ///
    /// - Parameters:
    ///   - configuration: The provider's endpoints and scope.
    ///   - credentials: The application's client identifier and secret.
    ///   - storage: Where credentials live.
    ///   - connection: Which tenant, provider and account this is.
    ///   - transport: How requests reach the provider. Injectable so tests never touch the
    ///     network.
    ///   - dpop: A DPoP key to bind tokens to — RFC 9449. With a session, every token and refresh
    ///     request carries a proof, a `use_dpop_nonce` answer is retried once with the nonce, and
    ///     nonces the provider sends are remembered. `nil` (the default) sends none, as before.
    ///     A public client's refresh token is then bound to this key, so a restart that loses the
    ///     key means signing in again; see ``DPoPSession``.
    ///   - requireBinding: With a `dpop` session, whether a token the provider issues that is not
    ///     `DPoP` is refused (``ConnectionError/tokenNotDPoPBound``). `true` by default. Ignored
    ///     without a session.
    ///   - now: The current time. Injectable so expiry is testable without waiting.
    public init(
        configuration: ProviderConfiguration,
        credentials: ClientCredentials,
        storage: any OAuthClientStorage,
        connection: ConnectionID,
        transport: any TokenTransport = URLSessionTokenTransport(),
        dpop: DPoPSession? = nil,
        requireBinding: Bool = true,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.dpop = dpop
        self.requireBinding = requireBinding
        self.configuration = configuration
        self.credentials = credentials
        self.storage = storage
        self.connection = connection
        self.transport = transport
        self.now = now
    }

    // MARK: - Authorising

    /// Where to send the user to authorise this connection.
    ///
    /// - Parameters:
    ///   - state: An opaque value returned on the callback. Generate it unpredictably and
    ///     check it there — it is what prevents an attacker completing a flow the user did
    ///     not start.
    ///   - challenge: A PKCE challenge. Keep its verifier; it is needed at ``exchange(authorizationCode:verifier:redirectURI:)``.
    ///   - redirectURI: Where the provider sends the user back. Must match one registered
    ///     with the provider exactly.
    /// - Returns: The URL to open.
    public func authorizationURL(
        state: String,
        challenge: String,
        redirectURI: String
    ) -> URL {
        var components = URLComponents(
            url: configuration.authorizationEndpoint,
            resolvingAgainstBaseURL: false)

        components?.queryItems = [
            URLQueryItem(name: "response_type", value: ResponseType.code.rawValue),
            URLQueryItem(name: "client_id", value: credentials.clientID),
            URLQueryItem(name: "redirect_uri", value: redirectURI),
            URLQueryItem(name: "scope", value: configuration.scope),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "code_challenge", value: challenge),
            URLQueryItem(name: "code_challenge_method", value: PKCE.ChallengeMethod.s256.rawValue)
        ]
        // RFC 8707. Appended rather than always present: a server that does not implement
        // resource indicators may reject an unexpected empty parameter, and a client with no
        // resource configured has nothing to say.
        if let resource = configuration.resourceParameter {
            components?.queryItems?.append(URLQueryItem(name: "resource", value: resource))
        }
        // RFC 9449 section 10: name the key the code must be redeemed with. Only when a bound
        // token is required: a caller accepting Bearer may be talking to a server with DPoP off,
        // which refuses a key it cannot bind to.
        if let dpop, requireBinding {
            components?.queryItems?.append(URLQueryItem(name: "dpop_jkt", value: dpop.keyThumbprint))
        }
        return components?.url ?? configuration.authorizationEndpoint
    }

    /// Starts an authorization: generates the state and PKCE pair, and builds the URL.
    ///
    /// Preferred over calling ``authorizationURL(state:challenge:redirectURI:)`` directly,
    /// because it makes the two things a caller must not get wrong impossible to get wrong:
    /// the state is generated rather than chosen, and the verifier is kept rather than sent.
    /// A caller who assembles the URL by hand can pick a predictable state, and a predictable
    /// state is no protection.
    ///
    /// - Parameter redirectURI: Where the provider sends the user back. Must match one
    ///   registered with the provider exactly.
    /// - Returns: The URL to open, and what to hold until the callback arrives.
    public func beginAuthorization(redirectURI: String) -> BegunAuthorization {
        let state = TokenGenerator.generateToken()
        // A verifier this function generates is valid by construction, so its challenge is
        // derived without the validating, throwing overload — there is no failure to handle
        // and no fallback to choose.
        let (verifier, challenge) = PKCE.generateVerifierAndChallenge()

        return BegunAuthorization(
            url: authorizationURL(state: state, challenge: challenge, redirectURI: redirectURI),
            pending: PendingAuthorization(
                state: state, verifier: verifier, redirectURI: redirectURI,
                issuer: configuration.issuer,
                issuerRequired: configuration.requiresIssuerInResponse))
    }

    /// Completes an authorization from the provider's callback.
    ///
    /// The callback is validated **before** anything is sent to the token endpoint. Exchanging
    /// first and checking afterwards would burn the code and, worse, tell an attacker whose
    /// forged callback it was that their code was accepted.
    ///
    /// - Parameters:
    ///   - callback: The redirect URI as received, query intact.
    ///   - pending: What ``beginAuthorization(redirectURI:)`` returned.
    /// - Returns: The stored credential.
    /// - Throws: ``CallbackError`` if the callback is not this flow's, otherwise
    ///   ``ConnectionError`` or `OAuthError`.
    @discardableResult
    public func completeAuthorization(
        callback: URL,
        pending: PendingAuthorization
    ) async throws -> StoredCredential {
        let code = try AuthorizationCallback.code(from: callback, matching: pending)
        return try await exchange(
            authorizationCode: code,
            verifier: pending.verifier,
            redirectURI: pending.redirectURI)
    }

    /// Exchanges an authorization code for tokens, and stores them.
    ///
    /// - Parameters:
    ///   - authorizationCode: The code from the callback. Single-use and short-lived.
    ///   - verifier: The PKCE verifier matching the challenge sent earlier.
    ///   - redirectURI: The same value sent to the authorization endpoint.
    /// - Returns: The stored credential.
    /// - Throws: ``ConnectionError`` or `OAuthError`.
    @discardableResult
    public func exchange(
        authorizationCode: String,
        verifier: String,
        redirectURI: String
    ) async throws -> StoredCredential {
        var parameters = [
            "grant_type": GrantType.authorizationCode.rawValue,
            "code": authorizationCode,
            "redirect_uri": redirectURI,
            "code_verifier": verifier
        ]
        // RFC 8707 §2 requires the resource on the token request as well as the authorization
        // request: the first says what to consent to, the second is what actually asks for the
        // audience.
        if let resource = configuration.resourceParameter {
            parameters["resource"] = resource
        }

        let response = try await DPoPTokenRequest.send(
            transport: transport, dpop: dpop, requireBinding: requireBinding,
            endpoint: configuration.tokenEndpoint, parameters: parameters,
            credentials: credentials, method: configuration.authenticationMethod)

        guard let credential = StoredCredential(from: response, received: now()) else {
            throw ConnectionError.noRefreshTokenIssued
        }
        try await persist(credential)
        return credential
    }

    // MARK: - Using

    /// An access token that is valid now, refreshing first if necessary.
    ///
    /// The whole interface for a caller. Expiry, rotation and persistence do not surface.
    ///
    /// - Returns: A token safe to present on an API call.
    /// - Throws: ``ConnectionError`` or `OAuthError`.
    public func validAccessToken() async throws -> String {
        guard let stored = try await storage.credential(for: connection) else {
            throw ConnectionError.notConnected
        }
        guard stored.needsRefresh(at: now()) else {
            return stored.accessToken
        }
        return try await refreshed(from: stored).accessToken
    }

    /// An access token obtained by refreshing now, whatever the clock says.
    ///
    /// ``validAccessToken()`` refreshes on expiry, which is right for the case it can see. This
    /// is for the case it cannot: the *provider* has stopped honouring a token that still looks
    /// valid here — a revoked grant, a drifted clock, a dynamic client registration that
    /// expired underneath the credential it issued. The only evidence is a `401` from an API
    /// call, and the only recovery is an exchange the local clock says is unnecessary.
    ///
    /// **Not a routine call.** Against a provider that rotates, every refresh invalidates the
    /// token it replaces, so forcing one on a healthy connection spends a rotation to obtain a
    /// token no better than the one already held. Call it when a request has been refused, not
    /// before sending one.
    ///
    /// Joins a refresh already under way rather than starting a second — including an ordinary
    /// one. That exchange is already producing a fresh token, and racing it would invalidate
    /// the token it is about to return. The consequence worth knowing: a `401` that arrives
    /// during someone else's refresh is answered with that refresh's result, which in the rare
    /// case where it began before the rejection may be the token that was just refused. The
    /// caller sees a second failure rather than a wrong success.
    ///
    /// - Returns: A freshly issued access token.
    /// - Throws: ``ConnectionError/notConnected`` if nothing is stored,
    ///   ``ConnectionError/reauthorizationRequired(hadPreviousToken:)`` if the provider refused
    ///   the refresh token, or `OAuthError` for anything else it said.
    public func refreshedAccessToken() async throws -> String {
        guard let stored = try await storage.credential(for: connection) else {
            throw ConnectionError.notConnected
        }
        return try await refreshed(from: stored).accessToken
    }

    /// The headers an API call needs, in the scheme the stored token was issued for — RFC 9449 section 7.
    ///
    /// For a `Bearer` token, `Authorization: Bearer <token>`. For a DPoP-bound one,
    /// `Authorization: DPoP <token>` and a `DPoP` proof made for this method and URL with the
    /// token's hash in it. Refreshes first when the token is about to expire, as
    /// ``validAccessToken()`` does.
    ///
    /// - Parameters:
    ///   - method: The HTTP method of the call.
    ///   - url: The URL of the call.
    /// - Returns: The headers to merge into the request.
    /// - Throws: ``ConnectionError``, `OAuthError`, or a signing error.
    ///   ``ConnectionError/dpopSessionRequired`` if the token is bound and this connection was
    ///   built without a session.
    public func authorizedHeaders(method: String, url: URL) async throws -> [String: String] {
        guard var stored = try await storage.credential(for: connection) else {
            throw ConnectionError.notConnected
        }
        if stored.needsRefresh(at: now()) {
            stored = try await refreshed(from: stored)
        }
        guard stored.isDPoPBound else {
            return ["Authorization": "Bearer \(stored.accessToken)"]
        }
        guard let dpop else { throw ConnectionError.dpopSessionRequired }
        return try dpop.authorizationHeaders(accessToken: stored.accessToken, method: method, url: url)
    }

    /// The stored credential, if any. For inspection — a caller wanting a token should use
    /// ``validAccessToken()``.
    public func currentCredential() async throws -> StoredCredential? {
        try await storage.credential(for: connection)
    }

    /// Forgets this connection, and revokes it at the provider where possible.
    ///
    /// The local credential is removed **even if revocation fails**: a user who asked to
    /// disconnect should not remain connected because the provider was unreachable. After
    /// this returns *or throws ``OAuthRevocationFailed``*, nothing is stored for the
    /// connection.
    ///
    /// What it returns tells you about the provider's half:
    ///
    /// - **Returns normally** when the provider confirmed the revocation, when nothing was
    ///   stored, or when ``ProviderConfiguration/revocationEndpoint`` is `nil`. In that last
    ///   case nothing was revoked: the provider offers no way to ask, the token stays valid
    ///   there until it expires, and there is nothing a client can do about that.
    /// - **Throws ``OAuthRevocationFailed``** when the provider has a revocation endpoint and
    ///   the revocation was not confirmed — it was unreachable, it refused, it redirected, or
    ///   the stored credential could not be read so there was no token to send. The local
    ///   credential is gone; the token may still be valid at the provider.
    /// - **Throws the storage's own error** when the credential could not be removed. Nothing
    ///   has been revoked in that case and the connection is still stored; call again.
    ///
    /// Until this version a failed revocation was discarded and the method returned normally,
    /// so a caller could not tell "signed out" from "signed out of this device". Code that
    /// treats any throw from `disconnect()` as "still connected" should catch
    /// ``OAuthRevocationFailed`` first.
    ///
    /// The refresh token is what is sent. RFC 7009 §2.1: a server that revokes a refresh token
    /// "SHOULD also invalidate all access tokens based on the same authorization grant" —
    /// should, so an access token may outlive this call at a provider that does not.
    ///
    /// - Throws: ``OAuthRevocationFailed``, or the storage's error from removing.
    public func disconnect() async throws {
        // Read before removing, and remove whatever the read did: a credential that cannot be
        // read is one that cannot be revoked, and it still has to go.
        let stored: StoredCredential?
        do {
            stored = try await storage.credential(for: connection)
        } catch {
            try await storage.remove(connection)
            // With no endpoint there was never going to be a revocation, so nothing failed.
            guard configuration.revocationEndpoint != nil else { return }
            throw OAuthRevocationFailed(step: .readingStoredCredential, underlying: error)
        }
        try await storage.remove(connection)

        guard let endpoint = configuration.revocationEndpoint, let stored else { return }

        // The local credential is already gone; an unreachable provider does not undo that.
        // It is reported, because the caller is otherwise left believing the token is dead.
        do {
            try await transport.revoke(
                endpoint: endpoint,
                parameters: ["token": stored.refreshToken, "token_type_hint": "refresh_token"],
                credentials: credentials,
                method: configuration.authenticationMethod)
        } catch {
            throw OAuthRevocationFailed(step: .revocationRequest, underlying: error)
        }
    }

    // MARK: - Refreshing

    /// Refreshes, joining a refresh already under way rather than starting a second.
    private func refreshed(from stored: StoredCredential) async throws -> StoredCredential {
        // Two callers arriving at once must not both refresh: the second exchange would
        // invalidate the first's new refresh token, and one of them would be left holding a
        // credential the provider has already forgotten.
        if let existing = refreshInFlight {
            return try await existing.value
        }

        let task = Task<StoredCredential, Error> {
            [configuration, credentials, transport, now, dpop, requireBinding] in
            var parameters = [
                "grant_type": GrantType.refreshToken.rawValue,
                "refresh_token": stored.refreshToken
            ]
            // Carried on the refresh too. A token refreshed without it can come back audienced
            // to something else — or to nothing — which surfaces as `invalid_audience` at the
            // resource, long after the sign-in that would explain it.
            if let resource = configuration.resourceParameter {
                parameters["resource"] = resource
            }

            let response = try await DPoPTokenRequest.send(
                transport: transport, dpop: dpop, requireBinding: requireBinding,
                endpoint: configuration.tokenEndpoint, parameters: parameters,
                credentials: credentials, method: configuration.authenticationMethod)

            let received = now()
            // A provider that rotates returns a new refresh token; one that does not omits
            // it, and the existing token remains valid. Both are legitimate.
            let credential = StoredCredential(
                accessToken: response.accessToken,
                refreshToken: response.refreshToken ?? stored.refreshToken,
                accessExpiry: response.expiry(from: received),
                refreshExpiry: response.refreshExpiry(from: received) ?? stored.refreshExpiry,
                previousRefreshToken: stored.refreshToken,
                rotatedAt: received,
                scope: response.scope ?? stored.scope,
                tokenType: response.tokenType)
            return credential
        }
        refreshInFlight = task

        defer { refreshInFlight = nil }

        do {
            let credential = try await task.value
            try await persist(credential)
            return credential
        } catch let error as OAuthError where error.requiresReauthorization {
            // Either the user revoked access, or a rotation was lost. The remedies differ,
            // and only the presence of a previous token distinguishes them.
            throw ConnectionError.reauthorizationRequired(
                hadPreviousToken: stored.previousRefreshToken != nil)
        }
    }

    /// Writes a credential, and reports a failure in a form the caller can act on.
    ///
    /// Persisting *before* the token is used is what makes a crash survivable. When the
    /// write itself fails the new credential is handed back inside the error, because the
    /// token it replaced is already dead at the provider — losing it here costs the user
    /// their connection.
    private func persist(_ credential: StoredCredential) async throws {
        do {
            try await storage.store(credential, for: connection)
        } catch {
            throw ConnectionError.storageFailed(recovered: credential)
        }
    }
}
