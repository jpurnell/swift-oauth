# ``SwiftOAuthProvider``

Issuing tokens and validating your own, with storage as a protocol.

## Overview

``OAuthServer`` is the protocol logic: registration, the authorization request, consent,
the token exchange, and validation. It is an actor, it holds no sockets, and it decides
policy rather than parsing wire formats. ``OAuthHTTPHandler`` is the layer that takes
query parameters and form bodies and gives back ``OAuthHTTPResponse`` — which is what
makes ``OAuthServer`` testable without a running web server, and what lets this package
sit behind whichever HTTP stack a service already uses.

### What the server refuses

Most of the work of an authorization server is declining things precisely.

- **A redirect URI that was not registered.** Checked before anything is issued and
  before any redirect happens, because redirecting to an unregistered URI to report the
  error is the vulnerability itself. The match is exact, except that a loopback IP literal
  (`127.0.0.1`, `[::1]`) registered over `http` may be presented with any port, as RFC 8252
  requires; see ``RedirectURIMatcher``.
- **An authorization code presented twice.** ``OAuthStorage`` consumes codes rather than
  reading them, so replay finds nothing.
- **A DPoP proof presented twice.** ``OAuthServer/verifyDPoPProof(_:method:url:now:)`` claims
  each proof's `jti` through the store for the proof's acceptance window and refuses a repeat
  with ``DPoPProofError``. A proof must be typed `dpop+jwt` and signed with ES384 or, where this
  process can verify it, ML-DSA-87; any other algorithm, ES256 included, is refused the same way. Issuing DPoP-bound tokens is opt-in: pass a ``DPoPPolicy`` to ``OAuthServer``, and accept them at a resource with ``OAuthHTTPHandler/validateAuthorizedRequest(authorization:dpopHeaders:method:url:acceptingAudiences:)``.
- **A PKCE verifier that does not derive the stored challenge.** Compared in constant
  time, via `PKCE`.
- **A consent submission without a matching CSRF token.** ``CSRFValidationResult``
  distinguishes a token that is absent from one that is wrong, so a caller can tell a
  malformed client from an attack.
- **`grant_type=client_credentials`, unless the deployment opted in.** A deployment that
  lists `.clientCredentials` in its ``ServedCapabilities`` issues it, and only to clients
  an operator created with ``OAuthServer/createServiceClient(name:scopes:authentication:)``:
  `/register` refuses the grant. A service client's scopes are fixed when it is created
  (``RegisteredClient/scopeCeiling``), its tokens last 15 minutes by default, and it is
  never given a refresh token. Every other deployment answers `unsupported_grant_type`.

### What the handler writes on the wire

- **DPoP-bound tokens are issued and enforced, and off by default.** ``DPoPPolicy`` is `.off`,
  `.optional` or `.required`; under `.off` a `DPoP` header at the token endpoint is ignored and every
  token is a `Bearer`. Otherwise the token endpoint checks the proof (method, URL, freshness,
  algorithm, nonce) and binds the access token, and a public client's refresh token, to the proof's
  key; a resource checks the proof with `validateAuthorizedRequest`.
- **The code can be bound to a key** (`dpop_jkt`, RFC 9449 section 10). A code issued with it is
  redeemed only by a proof from that key. It is refused, not ignored, by a server with DPoP off or by
  storage whose `supportsCodeBinding` is false. A host serving pushed requests (section 10.1) calls
  ``OAuthServer/pushAuthorizationRequest(clientId:redirectUri:scope:state:codeChallenge:codeChallengeMethod:dpopJkt:dpopHeaders:)``
  with every `DPoP` header value, sends `DPoP-Nonce` when the error carries one, and passes the
  consumed request's `dpopJkt` into the ``AuthorizationRequest`` it builds. Nothing else carries it
  onto the code.
- **RFC 9207 is on the wire.** Every authorization redirect the handler builds carries `iss`, and the
  metadata says `authorization_response_iss_parameter_supported: true`.
- **A native client that holds a secret is registered public** (RFC 8252 section 8.5): the secret is
  not accepted as proof of identity, and the registration response says `none`.
- **The SQLite schema is at version 13**, one way. ``OAuthStorage/currentSchemaVersion`` is not a
  contract: it is the number this build writes, and it changes in minor releases.

### Calling a concrete store from async code

``OAuthServer`` holds a store as `any OAuthProviderStorage`. A caller that holds the concrete
``InMemoryOAuthStorage`` or ``OAuthStorage`` and calls a clock-carrying requirement from async code gets
the protocol extension's default, which ignores the clock, and not the store's own method. See
``OAuthProviderStorage`` for the cause and for what to hold instead.

### Storage is yours

``OAuthProviderStorage`` is the expectation: exactly the operations ``OAuthServer`` performs.
``OAuthStorage`` is the SQLite implementation, and ``InMemoryOAuthStorage`` is the one for tests
and single-process use, which does not survive a restart. A service already behind Postgres
should not run SQLite for its tokens. The `SwiftOAuthProviderConformance` product holds any
substitute to the same behaviour — including the parts that are easy to get subtly wrong,
such as consuming a code exactly once under concurrent presentation — and both shipped stores
pass it unchanged.

### Sharing one database file between processes

Two processes may open the same ``OAuthStorage`` file. SQLite admits one writer at a time, so
every connection waits for a competing lock up to `busyTimeout` (``OAuthStorage/defaultBusyTimeout``,
two seconds) before giving up; with the default rollback journal a writer also waits for readers
to finish. A wait that expires throws `OAuthError.temporarilyUnavailable`, which
``OAuthHTTPHandler`` answers `503` with `Retry-After: 5` and logs. It is never reported as a bad
request, an unknown client, or a server fault, and a read that cannot proceed throws rather than
answering "no such row".

The wait is a budget shared by the calls of one ``OAuthStorage``, which runs them one at a time.
The first call to meet the lock waits at most `busyTimeout`; the calls queued behind it, and any
that meet the lock for `min(busyTimeout, 1 s)` after, then fail at once, because the lock was
just shown to be held. Without this, N concurrent requests waited N times the timeout. The first
call to meet the lock after that starts a fresh wait, and a call that meets no lock is untouched.

A resource server must not read a held lock as a bad token.
``OAuthHTTPHandler/validateBearerToken(authHeader:acceptingAudiences:)`` returns
``TokenValidationResult/temporarilyUnavailable(retryAfter:)`` for it; answer it with
``OAuthHTTPHandler/temporarilyUnavailableResponse(retryAfter:)`` (`503`, `Retry-After`), not `401`.

`journalMode: .wal` (``OAuthStorage/JournalMode/wal``) lets readers and the writer proceed
together. It is persistent in the file, adds `-wal` and `-shm` files beside it, needs all
processes on one host and a local (not network) filesystem, and is reversed only by
`PRAGMA journal_mode = DELETE` with no other connection open. It is off unless asked for;
a deployment that does not pass it keeps the journal mode its file has.

### Revoking tokens

RFC 7009 is served by ``OAuthHTTPHandler/handleRevocationRequest(body:authHeader:)``, which a
deployment routes at the path it declares in ``ServedCapabilities/revocation``; the metadata
names `revocation_endpoint` exactly when that is declared. The client authenticates first. A
valid, unknown, expired or already revoked token answers `200` with an empty body (§2.2); a live
token issued to another client is refused with `invalid_grant` and nothing is revoked (§2.1); a
store failure answers `503` (§2.2.1). Both kinds of token are revoked, the `token_type_hint` is only a hint,
and revoking a refresh token also revokes the access tokens of the same grant (§2.1).

A *grant* is the authorization a user gave once. Every token issued from one code, or one
approved device code, carries the same grant identifier, as does every token refreshed from
them. It is what lets one revocation reach the access tokens made from a refresh token. Tokens
stored before schema 11, and `client_credentials` and exchanged tokens, have none and revoke one
at a time.

``OAuthServer/revokeAllTokens(forSubject:)`` ends everything one user holds, on every client,
including authorization codes not yet spent and device codes they approved and the device has
not collected. Rows with no subject are not reachable by it; revoke those by client.

### Refresh-token rotation

``OAuthServer`` rotates refresh tokens by default (``RefreshTokenRotationPolicy/rotating``; RFC 9700
§2.2.2 and §4.14.2). Each refresh returns a new refresh token and spends the one presented,
keeping its scope, subject and expiry. A spent token presented again revokes the whole grant,
since the server cannot tell an attacker from a client that lost a response, and the same
happens to the tokens a replayed authorization code issued (§4.2.4). A client must therefore
store the refresh token every response returns. There is **no grace window** for a client that
lost a response: it is not in the RFC, and such a client signs in again.
``RefreshTokenRotationPolicy/reusable`` keeps the earlier behaviour, one refresh token valid until
it expires, for a deployment whose clients cannot yet do that.

### Metadata

``ServerMetadata`` is RFC 8414 and ``ProtectedResourceMetadata`` is RFC 9728. Both are
generated from the server's own configuration rather than written out separately, so a
change to what the server accepts cannot drift from what it advertises.

### Building blocks a host routes

Some specifications are provided as functions a host wires to an endpoint, not as endpoints
``OAuthHTTPHandler`` serves. Naming them here keeps the list of what the handler serves honest.

- **Pushed authorization requests (RFC 9126).** `OAuthServer` stores and redeems a pushed request.
  There is no handler for the PAR endpoint, and the authorization endpoint does not read
  `request_uri`.
- **Request objects (RFC 9101).** `RequestObject.verify` checks a signed request object. The
  authorization endpoint ignores the `request` parameter, and the metadata does not advertise
  request-object signing algorithms.
- **Token exchange (RFC 8693).** `OAuthServer.exchangeToken` performs the exchange. The token
  endpoint has no `token-exchange` grant case.
- **Certificate-bound tokens (RFC 8705).** `CertificateBinding` computes and compares the
  certificate thumbprint. This package issues no certificate-bound token and refuses one at the
  bearer entry point.
- **Native applications (RFC 8252).** Loopback redirects match with any port, and what a native
  client may register is restricted. A claimed `https` redirect is matched as an exact string,
  because whether a device associates that address with the app is the platform's check; whether
  a prior grant skips the consent page is the host's decision.

## Topics

### The server

- ``OAuthServer``
- ``OAuthHTTPHandler``
- ``OAuthHTTPResponse``

### Registering clients

- ``ClientRegistrationRequest``
- ``ClientRegistrationResponse``
- ``RegisteredClient``

### Authorizing

- ``AuthorizationRequest``
- ``AuthorizationResponse``
- ``AuthorizationCode``
- ``ConsentPage``
- ``CSRFValidationResult``

### Issuing and validating tokens

- ``TokenRequest``
- ``TokenValidationResult``
- ``RefreshTokenInfo``
- ``RefreshTokenClaim``
- ``RefreshTokenRotationPolicy``

### Advertising the server

- ``ServerMetadata``
- ``ProtectedResourceMetadata``

### Persistence

- ``OAuthProviderStorage``
- ``OAuthStorage``
- ``InMemoryOAuthStorage``
- ``OAuthStorageError``
