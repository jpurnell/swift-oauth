import Foundation
import SwiftOAuthCore

// MARK: - RegisteredClient

/// A registered OAuth 2.0 client
///
/// Represents a client application that has been registered with the OAuth server.
/// Clients can be confidential (with a secret) or public (without a secret).
///
/// ## Topics
///
/// ### Creating Clients
/// - ``init(clientId:clientSecret:clientName:redirectUris:grantTypes:tokenEndpointAuthMethod:registrationDate:applicationType:scopeCeiling:dpopBoundAccessTokens:)``
///
/// ### Client Properties
/// - ``clientId``
/// - ``clientSecret``
/// - ``clientName``
/// - ``redirectUris``
/// - ``grantTypes``
/// - ``tokenEndpointAuthMethod``
/// - ``registrationDate``
/// - ``scopeCeiling``
///
/// ## MCP Schema
///
/// **REQUIRED STRUCTURE (JSON):**
/// ```json
/// {
///   "client_id": "abc123",
///   "client_secret": "secret456",
///   "client_name": "My MCP Client",
///   "redirect_uris": ["http://localhost:8080/callback"],
///   "grant_types": ["authorization_code", "refresh_token"],
///   "token_endpoint_auth_method": "client_secret_basic",
///   "registration_date": 1710432000
/// }
/// ```
public struct RegisteredClient: Codable, Sendable, Equatable {
    /// Unique identifier for the client
    public let clientId: String

    /// The client's secret — present only on a value that has not been through storage.
    ///
    /// ``OAuthStorage`` keeps a SHA-256 of it and never returns it, so a client read back by
    /// `getClient(clientId:)` has `nil` here whether it is confidential or not. Check a
    /// presented secret with `OAuthStorage.clientSecretMatches(clientId:presented:)`, and tell
    /// a confidential client from a public one by ``tokenEndpointAuthMethod``.
    public let clientSecret: String?

    /// Human-readable name of the client application
    public let clientName: String

    /// Valid redirect URIs for authorization responses
    public let redirectUris: [String]

    /// OAuth grant types this client is authorized to use
    public let grantTypes: [String]

    /// Authentication method for the token endpoint
    public let tokenEndpointAuthMethod: String

    /// When this client was registered
    public let registrationDate: Date

    /// The kind of application this client is.
    ///
    /// Recorded at registration so redirect-URI validation can distinguish a native client from
    /// a web one, which is the conflict MCP `2026-07-28` requires clients to declare against.
    public let applicationType: ApplicationType

    /// The most this client may ever be granted, in any flow — or `nil` for no ceiling.
    ///
    /// Set by an operator; dynamic registration never sets one, which leaves those clients
    /// as they were. When set, a request for any scope outside it is refused with
    /// `invalid_scope`, and a request naming no scope is granted the whole ceiling. It binds
    /// the authorization code and device flows as well as `client_credentials`: otherwise a
    /// scope reserved for one service could be obtained by any client a person approves.
    public let scopeCeiling: Set<String>?

    /// Whether this client's access tokens must be DPoP-bound — RFC 9449 section 5.2,
    /// `dpop_bound_access_tokens`.
    ///
    /// When `true` the server refuses this client's token requests that carry no valid proof,
    /// under any ``DPoPPolicy`` mode except ``DPoPPolicy/Mode/off``. A client that registered
    /// the flag and was ignored would believe its tokens were sender-constrained when they were
    /// not. Defaults to `false`, which is also the reading of a record from before the field.
    public let dpopBoundAccessTokens: Bool

    /// Creates a new registered client
    /// - Parameters:
    ///   - clientId: Unique identifier for the client
    ///   - clientSecret: Secret for confidential clients (nil for public clients)
    ///   - clientName: Human-readable application name
    ///   - redirectUris: Valid redirect URIs
    ///   - grantTypes: Authorized grant types
    ///   - tokenEndpointAuthMethod: Token endpoint auth method
    ///   - registrationDate: Registration timestamp
    ///   - applicationType: Whether the client is a web or native application. Defaults to
    ///     ``ApplicationType/web`` per RFC 7591, which is also the correct reading of a record
    ///     written before this field existed.
    ///   - scopeCeiling: The most this client may be granted, or `nil` for no ceiling.
    ///   - dpopBoundAccessTokens: Whether its tokens must be DPoP-bound. Defaults to `false`.
    public init(
        clientId: String,
        clientSecret: String?,
        clientName: String,
        redirectUris: [String],
        grantTypes: [String],
        tokenEndpointAuthMethod: String,
        registrationDate: Date,
        applicationType: ApplicationType = .web,
        scopeCeiling: Set<String>? = nil,
        dpopBoundAccessTokens: Bool = false
    ) {
        self.dpopBoundAccessTokens = dpopBoundAccessTokens
        self.clientId = clientId
        self.clientSecret = clientSecret
        self.clientName = clientName
        self.redirectUris = redirectUris
        self.grantTypes = grantTypes
        self.tokenEndpointAuthMethod = tokenEndpointAuthMethod
        self.registrationDate = registrationDate
        self.applicationType = applicationType
        self.scopeCeiling = scopeCeiling
    }

    // MARK: - Codable

    private enum CodingKeys: String, CodingKey {
        case clientId = "client_id"
        case clientSecret = "client_secret"
        case clientName = "client_name"
        case redirectUris = "redirect_uris"
        case grantTypes = "grant_types"
        case tokenEndpointAuthMethod = "token_endpoint_auth_method"
        case registrationDate = "registration_date"
        case applicationType = "application_type"
        case scopeCeiling = "scope_ceiling"
        case dpopBoundAccessTokens = "dpop_bound_access_tokens"
    }

    /// Decodes a registered client, defaulting `application_type` when it is absent.
    ///
    /// The field was added for MCP `2026-07-28`. Every client registered before then is already
    /// persisted without it, so requiring it would make those records undecodable — the store
    /// would lose every client it had. RFC 7591 makes `web` the default, which is also the
    /// correct reading of a record written when the field did not exist.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        clientId = try container.decode(String.self, forKey: .clientId)
        clientSecret = try container.decodeIfPresent(String.self, forKey: .clientSecret)
        clientName = try container.decode(String.self, forKey: .clientName)
        redirectUris = try container.decode([String].self, forKey: .redirectUris)
        grantTypes = try container.decode([String].self, forKey: .grantTypes)
        tokenEndpointAuthMethod = try container.decode(
            String.self, forKey: .tokenEndpointAuthMethod)
        registrationDate = try container.decode(Date.self, forKey: .registrationDate)
        applicationType =
            try container.decodeIfPresent(ApplicationType.self, forKey: .applicationType) ?? .web
        scopeCeiling = try container.decodeIfPresent(Set<String>.self, forKey: .scopeCeiling)
        dpopBoundAccessTokens =
            try container.decodeIfPresent(Bool.self, forKey: .dpopBoundAccessTokens) ?? false
    }
}

// MARK: - ServiceClientCredentials

/// What an operator receives on creating a service client — the only time the secret exists
/// outside the process that will use it.
///
/// Storage keeps a hash of the secret, so losing this value means rotating it.
public struct ServiceClientCredentials: Sendable, Equatable {
    /// The client's identifier.
    public let clientId: String
    /// The client's secret. Not retrievable later.
    public let clientSecret: String
    /// Everything this client may be granted.
    public let scopes: Set<String>

    /// Creates the credentials record.
    public init(clientId: String, clientSecret: String, scopes: Set<String>) {
        self.clientId = clientId
        self.clientSecret = clientSecret
        self.scopes = scopes
    }
}

// MARK: - ApplicationType

/// The kind of application registering as an OAuth client.
///
/// MCP `2026-07-28` requires clients to declare this during Dynamic Client Registration, to
/// avoid the OpenID Connect redirect-URI conflicts that arise when a native and a web client
/// register the same URI. RFC 7591 defines `web` as the default when the field is omitted.
public enum ApplicationType: String, Codable, Sendable, Equatable {
    /// A client whose redirect URIs are https URLs it controls.
    case web
    /// A client installed on a device, using a custom scheme or loopback redirect.
    case native
}

// MARK: - ClientRegistrationRequest

/// Request to register a new OAuth client
///
/// Used by clients to dynamically register with the OAuth server per RFC 7591.
///
/// ## MCP Schema
///
/// **REQUIRED STRUCTURE (JSON):**
/// ```json
/// {
///   "client_name": "My MCP Client",
///   "redirect_uris": ["http://localhost:8080/callback"],
///   "grant_types": ["authorization_code", "refresh_token"],
///   "token_endpoint_auth_method": "client_secret_basic",
///   "scope": "mcp:tools mcp:resources"
/// }
/// ```
public struct ClientRegistrationRequest: Codable, Sendable, Equatable {
    /// Human-readable name for the client
    public let clientName: String

    /// Redirect URIs for authorization responses
    public let redirectUris: [String]

    /// Requested grant types (defaults to ["authorization_code"])
    public let grantTypes: [String]

    /// Requested token endpoint auth method (defaults to "client_secret_basic")
    public let tokenEndpointAuthMethod: String

    /// Requested scope (optional)
    public let scope: String?

    /// The kind of application registering.
    ///
    /// Required by MCP `2026-07-28`. Defaults to ``ApplicationType/web`` per RFC 7591 when a
    /// client omits it — not to `nil`, which would leave the redirect-URI conflict this field
    /// exists to prevent unresolved.
    public let applicationType: ApplicationType

    /// Whether the client wants its access tokens DPoP-bound — RFC 9449 section 5.2. Defaults
    /// to `false`. A client that sets it is refused a token without a proof from then on.
    public let dpopBoundAccessTokens: Bool

    /// Creates a client registration request
    /// - Parameters:
    ///   - clientName: Human-readable name for the client
    ///   - redirectUris: Redirect URIs for authorization responses
    ///   - grantTypes: Requested grant types
    ///   - tokenEndpointAuthMethod: Token endpoint auth method
    ///   - scope: Requested scope
    ///   - applicationType: Whether the client is a web or native application. Required by MCP
    ///     `2026-07-28`; defaults to ``ApplicationType/web`` per RFC 7591 when omitted.
    ///   - dpopBoundAccessTokens: Whether the client's tokens must be DPoP-bound. Defaults to
    ///     `false`.
    public init(
        clientName: String,
        redirectUris: [String],
        grantTypes: [String] = ["authorization_code"],
        tokenEndpointAuthMethod: String = "client_secret_basic",
        scope: String? = nil,
        applicationType: ApplicationType = .web,
        dpopBoundAccessTokens: Bool = false
    ) {
        self.dpopBoundAccessTokens = dpopBoundAccessTokens
        self.clientName = clientName
        self.redirectUris = redirectUris
        self.grantTypes = grantTypes
        self.tokenEndpointAuthMethod = tokenEndpointAuthMethod
        self.scope = scope
        self.applicationType = applicationType
    }

    // MARK: - Codable

    private enum CodingKeys: String, CodingKey {
        case clientName = "client_name"
        case redirectUris = "redirect_uris"
        case grantTypes = "grant_types"
        case tokenEndpointAuthMethod = "token_endpoint_auth_method"
        case scope
        case applicationType = "application_type"
        case dpopBoundAccessTokens = "dpop_bound_access_tokens"
    }

    /// Decodes a client registration request from the given decoder
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.clientName = try container.decode(String.self, forKey: .clientName)
        self.redirectUris = try container.decode([String].self, forKey: .redirectUris)
        self.grantTypes = try container.decodeIfPresent([String].self, forKey: .grantTypes) ?? ["authorization_code"]
        self.tokenEndpointAuthMethod = try container.decodeIfPresent(String.self, forKey: .tokenEndpointAuthMethod) ?? "client_secret_basic"
        self.scope = try container.decodeIfPresent(String.self, forKey: .scope)
        self.applicationType =
            try container.decodeIfPresent(ApplicationType.self, forKey: .applicationType) ?? .web
        self.dpopBoundAccessTokens =
            try container.decodeIfPresent(Bool.self, forKey: .dpopBoundAccessTokens) ?? false
    }
}

// MARK: - TokenValidationResult

/// Result of validating an access token
public enum TokenValidationResult: Sendable, Equatable {
    /// Token is valid. What is known about it travels in ``ValidatedToken``.
    ///
    /// A single payload rather than a growing list of associated values, deliberately. This
    /// case has been widened twice — 0.8.0 added the audience, 0.12.0 the key binding — and
    /// each time it was a source break for every exhaustive `case .valid(a, b)` in every
    /// consumer, including ones with no interest in the feature that caused it. Seven sites
    /// across two packages paid for the first.
    ///
    /// Adding a property to a struct breaks nobody. This is the last time this case changes
    /// shape, and pre-1.0 is the only cheap moment to make it stop.
    case valid(ValidatedToken)

    /// Token is invalid with reason
    case invalid(reason: String)

    /// The token could not be checked right now, so nothing is known about it.
    ///
    /// Storage was locked by another connection for longer than the busy timeout. This is not
    /// a verdict on the token: a valid token yields this too while the lock is held. A resource
    /// server answers `503` with `Retry-After` (see
    /// ``OAuthHTTPHandler/temporarilyUnavailableResponse(retryAfter:)``), never `401`: a client
    /// that reads `401` re-authenticates, which cannot help and multiplies the load.
    ///
    /// - Parameter retryAfter: Seconds after which the same request is worth repeating.
    case temporarilyUnavailable(retryAfter: Int)

    /// Everything a resource server needs to decide whether to honour a token.
    ///
    /// Grows by adding properties, which is source-compatible: a pattern match binds the whole
    /// value, so a consumer that does not care about a new field never sees it arrive.
    public struct ValidatedToken: Sendable, Equatable {

        /// The client the token was issued to.
        public let clientId: String

        /// The scopes it carries.
        public let scope: String?

        /// The resource it is for — RFC 8707. `nil` means it is bound to none, so a resource
        /// server that protects several APIs cannot tell which one it was minted for.
        public let audience: URL?

        /// The thumbprint of the key it is bound to — RFC 9449 `cnf.jkt`.
        ///
        /// `nil` for an ordinary bearer token. When present, the token is only valid from a
        /// request carrying a DPoP proof by that same key: possession of the token alone is
        /// no longer sufficient, which is the entire point of binding it.
        public let keyThumbprint: String?

        /// The thumbprint of the certificate it is bound to — RFC 8705 `cnf.x5t#S256`.
        ///
        /// `nil` for a token that is not certificate-bound. A token carries this or
        /// ``keyThumbprint`` or neither, never both: a client proves possession one way per
        /// connection.
        ///
        /// This property is the first test of the decision made in 0.12.0 to carry a struct
        /// rather than a widening list of associated values — it arrives without breaking a
        /// single `case .valid(let token)` anywhere.
        public let certificateThumbprint: String?

        /// Who the token was issued for — the resource owner, RFC 7662's `sub`.
        ///
        /// The approving user for the device grant, the user a deployment named at consent for
        /// the authorization code grant, the client itself for `client_credentials`, and the
        /// subject token's subject for an exchange. `nil` when nobody was recorded: a token
        /// stored before schema 9, or a code granted without a subject.
        public let subject: String?

        /// Creates a validated token.
        public init(
            clientId: String,
            scope: String? = nil,
            audience: URL? = nil,
            keyThumbprint: String? = nil,
            certificateThumbprint: String? = nil,
            subject: String? = nil
        ) {
            self.clientId = clientId
            self.scope = scope
            self.audience = audience
            self.keyThumbprint = keyThumbprint
            self.certificateThumbprint = certificateThumbprint
            self.subject = subject
        }
    }

    /// Convenience property to check if token is valid
    public var isValid: Bool {
        if case .valid = self {
            return true
        }
        return false
    }
}

// MARK: - AuthorizationCode

/// An OAuth authorization code issued during the authorization flow
///
/// Authorization codes are short-lived and single-use.
public struct AuthorizationCode: Codable, Sendable, Equatable {
    /// The authorization code value
    public let code: String

    /// Client that requested this code
    public let clientId: String

    /// Redirect URI used in the request
    public let redirectUri: String

    /// Scope requested (optional)
    public let scope: String?

    /// PKCE code challenge (optional)
    public let codeChallenge: String?

    /// PKCE code challenge method (optional, typically "S256")
    public let codeChallengeMethod: String?

    /// When this code expires
    public let expiresAt: Date

    /// When this code was created
    public let createdAt: Date

    /// The resource this code was granted for — RFC 8707.
    ///
    /// Fixed when the code is issued, so redemption cannot substitute a different one. Without
    /// it the audience is decided at the token endpoint, and a client can name the resource the
    /// user consented to at `/authorize` and a different one at `/token`.
    public let audience: URL?

    /// Who approved the request this code was granted for — the resource owner.
    ///
    /// Carried onto the access and refresh tokens the code redeems for, so introspection can
    /// answer `sub`. `nil` when the deployment did not say who approved.
    public let subject: String?

    /// The thumbprint of the key the authorization request named — RFC 9449 section 10.
    ///
    /// A code carrying one is redeemed only by a token request proved with that key.
    public let dpopJkt: String?

    /// Whether this code has expired
    public var isExpired: Bool {
        isExpired(at: Date())
    }

    /// Whether this code has expired at `now`, the clock ``OAuthServer`` is judged by.
    public func isExpired(at now: Date) -> Bool {
        now >= expiresAt
    }

    /// Creates an authorization code
    /// - Parameters:
    ///   - code: The code value
    ///   - clientId: Client that requested this code
    ///   - redirectUri: Redirect URI from the request
    ///   - scope: Requested scope
    ///   - codeChallenge: PKCE code challenge
    ///   - codeChallengeMethod: PKCE method
    ///   - expiresAt: Expiration time
    ///   - createdAt: Creation time
    ///   - audience: The resource this code will mint a token for — RFC 8707. `nil` for a code
    ///     issued against a request that named none, which a permissive
    ///     ``ResourceIndicatorPolicy`` allows and a strict one refuses before reaching here.
    ///   - subject: Who approved the request, carried onto the tokens it redeems for.
    public init(
        code: String,
        clientId: String,
        redirectUri: String,
        scope: String?,
        codeChallenge: String?,
        codeChallengeMethod: String?,
        expiresAt: Date,
        createdAt: Date,
        audience: URL? = nil,
        subject: String? = nil
    ) {
        self.init(
            code: code, clientId: clientId, redirectUri: redirectUri, scope: scope,
            codeChallenge: codeChallenge, codeChallengeMethod: codeChallengeMethod,
            expiresAt: expiresAt, createdAt: createdAt, audience: audience, subject: subject,
            dpopJkt: nil)
    }

    /// Creates an authorization code bound to a DPoP key — RFC 9449 section 10.
    /// - Parameters:
    ///   - code: The code value
    ///   - clientId: Client that requested this code
    ///   - redirectUri: Redirect URI from the request
    ///   - scope: Requested scope
    ///   - codeChallenge: PKCE code challenge
    ///   - codeChallengeMethod: PKCE method
    ///   - expiresAt: Expiration time
    ///   - createdAt: Creation time
    ///   - audience: The resource this code will mint a token for — RFC 8707.
    ///   - subject: Who approved the request.
    ///   - dpopJkt: The thumbprint of the only key that may redeem the code, or `nil`.
    public init(
        code: String,
        clientId: String,
        redirectUri: String,
        scope: String?,
        codeChallenge: String?,
        codeChallengeMethod: String?,
        expiresAt: Date,
        createdAt: Date,
        audience: URL? = nil,
        subject: String? = nil,
        dpopJkt: String?
    ) {
        self.dpopJkt = dpopJkt
        self.code = code
        self.clientId = clientId
        self.redirectUri = redirectUri
        self.scope = scope
        self.codeChallenge = codeChallenge
        self.codeChallengeMethod = codeChallengeMethod
        self.expiresAt = expiresAt
        self.createdAt = createdAt
        self.audience = audience
        self.subject = subject
    }

    // MARK: - Codable

    private enum CodingKeys: String, CodingKey {
        case subject
        case code
        case clientId = "client_id"
        case redirectUri = "redirect_uri"
        case scope
        case codeChallenge = "code_challenge"
        case codeChallengeMethod = "code_challenge_method"
        case audience
        case expiresAt = "expires_at"
        case createdAt = "created_at"
        case dpopJkt = "dpop_jkt"
    }
}

// MARK: - CSRFValidationResult

/// Result of CSRF token validation
///
/// Used by the consent page submission handler to verify
/// that the form submission is legitimate.
public struct CSRFValidationResult: Sendable, Equatable {
    /// Whether the CSRF token is valid
    public let isValid: Bool

    /// Error message if validation failed
    public let error: String?

    /// Creates a validation result
    /// - Parameters:
    ///   - isValid: Whether the token is valid
    ///   - error: Error message if invalid
    public init(isValid: Bool, error: String? = nil) {
        self.isValid = isValid
        self.error = error
    }
}

// MARK: - DeviceCodeState

/// What a device code currently is — RFC 8628 §3.5.
///
/// ``unknown`` covers both "no such code" and "not yours", deliberately. Distinguishing them
/// tells a caller holding someone else's device code that it exists, which is the one thing
/// they should not learn.
public enum DeviceCodeState: Sendable, Equatable {
    /// No such code, or it belongs to another client.
    case unknown
    /// Issued, and the user has not finished.
    case pending
    /// Approved and ready to exchange, by `subject` — the user who approved it.
    case approved(scope: String?, subject: String?)
    /// Already exchanged. Single-use, so a second attempt is a refusal.
    case alreadyRedeemed
    /// The user refused — RFC 8628 §3.5 `access_denied`.
    case denied
    /// Issued, but the user did not finish in time.
    case expired
}

// MARK: - PendingDeviceAuthorization

/// A device sign-in waiting for its user — what a verification page shows before asking them
/// to approve or deny, RFC 8628 §5.4.
///
/// §5.4's remote-phishing attack is a user approving a code someone else's device is showing
/// them. The defence the RFC offers is telling the user *which client* is asking, so they can
/// notice it is not the device in front of them.
public struct PendingDeviceAuthorization: Sendable, Equatable {
    /// The user code, in canonical `XXXX-XXXX` form.
    public let userCode: String
    /// The client that asked.
    public let clientId: String
    /// Its registered name, when it is a registered client.
    public let clientName: String?
    /// What it asked for.
    public let scope: String?

    /// Creates a pending authorization.
    public init(userCode: String, clientId: String, clientName: String?, scope: String?) {
        self.userCode = userCode
        self.clientId = clientId
        self.clientName = clientName
        self.scope = scope
    }
}

// MARK: - Pushed authorization requests (RFC 9126)

/// The parameters a client pushed ahead of sending the user — RFC 9126 §2.
public struct PushedAuthorizationRequest: Sendable, Equatable {
    /// Where to return the user.
    public let redirectUri: String
    /// What is being asked for.
    public let scope: String?
    /// The client's opaque state.
    public let state: String?
    /// The PKCE challenge.
    public let codeChallenge: String?
    /// How the challenge was derived.
    public let codeChallengeMethod: String?
    /// The thumbprint of the key the client will redeem the code with — RFC 9449 section 10.1.
    public let dpopJkt: String?

    /// Creates a pushed request.
    public init(
        redirectUri: String, scope: String?, state: String?,
        codeChallenge: String?, codeChallengeMethod: String?
    ) {
        self.init(
            redirectUri: redirectUri, scope: scope, state: state,
            codeChallenge: codeChallenge, codeChallengeMethod: codeChallengeMethod, dpopJkt: nil)
    }

    /// Creates a pushed request naming a DPoP key.
    public init(
        redirectUri: String, scope: String?, state: String?,
        codeChallenge: String?, codeChallengeMethod: String?, dpopJkt: String?
    ) {
        self.dpopJkt = dpopJkt
        self.redirectUri = redirectUri
        self.scope = scope
        self.state = state
        self.codeChallenge = codeChallenge
        self.codeChallengeMethod = codeChallengeMethod
    }
}

/// What a server returns from the pushed authorization request endpoint — RFC 9126 §2.2.
public struct PushedAuthorizationResponse: Codable, Sendable, Equatable {
    /// The opaque reference the browser carries in place of the parameters.
    public let requestURI: String
    /// How long it is good for, in seconds.
    public let expiresIn: TimeInterval

    private enum CodingKeys: String, CodingKey {
        case requestURI = "request_uri"
        case expiresIn = "expires_in"
    }

    /// Creates a response.
    public init(requestURI: String, expiresIn: TimeInterval) {
        self.requestURI = requestURI
        self.expiresIn = expiresIn
    }
}
