# SwiftOAuth

**Both halves of OAuth 2.0, with storage as a protocol.**

OAuth's two roles share a name and almost no behaviour. An authorization **server** issues
tokens and validates its own. A **client** obtains another system's tokens and refreshes them.
Most libraries do one; this does both, because they share the wire even when they share no
logic — grant types, token responses, error codes, and PKCE, where the client generates the
verifier the server validates.

```
SwiftOAuthCore        models · errors · grant types · PKCE · token generation
  ├── SwiftOAuthProvider    issuing and validating
  └── SwiftOAuthClient      obtaining, storing, refreshing
        └── SwiftOAuthIdentity   an introspected token as a SwiftIdentity subject
```

Neither half depends on the other. A service that only issues tokens never links client code.

## Storage is yours

The protocols say *what* must be persisted, not where. A service behind Postgres should not
run SQLite for its tokens, and a test should not touch disk.

| Protocol | Persists |
|---|---|
| `OAuthProviderStorage` | registered clients, authorization codes, issued tokens, CSRF tokens |
| `OAuthClientStorage` | credentials obtained from other systems, per connection |

Provider storage ships two ways: `OAuthStorage`, the SQLite store a deployment runs on, and
`InMemoryOAuthStorage`, which is for tests and single-process use and is **not durable**: a restart
forgets every client, code and token. `OAuthServer` takes `any OAuthProviderStorage`, so either, or
your own, can sit behind it. Client storage ships in-memory and encrypted-file.

**Two processes on one `oauth.db`.** `OAuthStorage` waits up to `OAuthStorage.defaultBusyTimeout`
(2 s; the `busyTimeout:` parameter changes it) for another connection's lock, so two server
processes sharing a file no longer fail when their writes meet. A lock still held after the wait is
answered `503 temporarily_unavailable` with `Retry-After`, and logged, never as a 400, 401 or 500. Concurrent calls in one process share that one wait rather than each taking its own, and a valid bearer token met by a held lock is `TokenValidationResult.temporarilyUnavailable`, not `.invalid`.
The file's journal mode is left alone; `journalMode: .wal` opts in to write-ahead logging, which
needs every process on one host and a local filesystem (see the DocC article before enabling it).

The `SwiftOAuthProviderConformance` product is the suite a provider store is held to, run against
both shipped stores here and available to run against yours:

```swift
let report = await ProviderStorageConformanceSuite { try MyStore() }.run()
precondition(report.isConformant, report.summary)
```

## Why the client half is a library

Presenting a refresh token expires it. Three failures follow, and each locks a user out of
their own data rather than producing an error anyone can read:

- **Concurrent refresh** — two requests both refresh, the second kills the first's token.
  Refresh is serialised per connection.
- **A crash mid-rotation** — the old token is already dead at the provider and the new one
  exists only in memory. The credential is persisted before the new access token is used.
- **Revocation looks like a lost rotation** — opposite remedies, indistinguishable. The
  previous token and rotation timestamp are retained so they can be told apart.

Callers see one method: `validAccessToken()`. Expiry, rotation and persistence are not their
problem, which is what stops each caller reinventing them slightly differently.

## Installation

```swift
.package(url: "https://github.com/jpurnell/swift-oauth.git", from: "1.0.0-beta.23")
```

A floor, not an exact pin: a `from:` range whose lower bound is itself a prerelease selects newer
prereleases (checked 2026-11-24 with `from: "1.0.0-beta.13"`, which resolved to beta.15), so a consumer
takes a fix without editing its manifest. This README used to say ranges skip prereleases and asked for an
exact pin; that was wrong, and exact pins are what blocked resolution when a dependency moved.

Then depend on the half you need — `SwiftOAuthProvider` to issue tokens, `SwiftOAuthClient` to
consume someone else's, `SwiftOAuthMTLS` only for RFC 8705, `SwiftOAuthIdentity` only to resolve
access tokens to [SwiftIdentity](https://github.com/jpurnell/swift-identity) subjects.

**SwiftPM resolves every dependency of this package for every consumer**, whichever product you
link: AsyncHTTPClient (for `SwiftOAuthMTLS`) and `swift-identity` 1.0.0 or later within 1.x
(`from: "1.0.0"`, for `SwiftOAuthIdentity`)
are downloaded and pinned either way, and compiled and linked only if you use the product that
needs them. [SwiftSigning](https://github.com/jpurnell/SwiftSigning) is linked by every half: it
is the JWS implementation behind DPoP proofs and request objects, and it sets the swift-crypto
floor at 5.2.0. To build a signer or a key ring yourself, add it to your own manifest
(`.upToNextMinor(from: "0.3.0")`) and depend on its `SwiftSigning` and `SwiftSigningCrypto` products. Swift 6.2, macOS 14+ / iOS 17+, and
Linux (CI runs `swift:6.2`).

## Status

**1.0.0-beta.23.** The full OAuth 2.1 surface: authorization code with mandatory PKCE, refresh
with rotation, client credentials, the device grant (RFC 8628), token exchange (RFC 8693),
introspection (RFC 7662), revocation (RFC 7009), dynamic registration (RFC 7591), PAR (RFC
9126), JAR (RFC 9101), DPoP (RFC 9449), mTLS-bound tokens (RFC 8705), resource indicators (RFC
8707), and both metadata documents (RFC 8414, RFC 9728).

DPoP proofs and request objects are signed and verified through SwiftSigning; this package holds
no JWS, base64url or ECDSA code of its own for them. It signs **ES384** unless a host passes another
signer, and it accepts **ES384 through 8 June 2027** and **ML-DSA-87** wherever the process can
verify it (an Apple operating system from 26; refused as unavailable elsewhere, never downgraded).
ES256 is refused. The token type is enforced: a proof must be `dpop+jwt`, a request object
`oauth-authz-req+jwt`. A request object needs a `kid` and that
type by default; since beta.23 one with no `kid`, untyped or typed `JWT`, is refused unless the
caller passes `acceptingEarlierTokens: true`.

```swift
import SwiftSigning
import SwiftSigningCrypto
import SwiftOAuthCore
import SwiftOAuthClient

let session = try DPoPSession()                                   // a new P-384 key, ES384 proofs
let stored = try DPoPSession(signer: ECDSAP384Signer(rawScalar: savedScalar))
let postQuantum = try DPoPSession(signer: MLDSA87Signer.generate())   // a host's choice

// A provider verifying a client's request object against the client's registered keys:
let request = try RequestObject.verify(
    token, clientId: "client-1", issuer: "https://as.example.com",
    using: try KeyRing([clientKey]))                              // two keys during a rotation
```

DPoP is partial. The client half creates proofs and the server can verify one and refuse a replayed
`jti` (`OAuthServer.verifyDPoPProof`), but the token endpoint does not yet issue DPoP-bound tokens; see
the CHANGELOG's "Known gaps".
On the provider, refresh tokens **rotate by default** (RFC 9700 §2.2.2, §4.14.2): each refresh returns a
new refresh token and spends the old one, and presenting a spent one revokes the whole grant. A client
must store the token every response returns. `OAuthServer(rotationPolicy: .reusable)` keeps the earlier
behaviour. The provider also serves RFC 7009 revocation (route
`OAuthHTTPHandler.handleRevocationRequest` at `ServedCapabilities.revocation`; both token kinds, and
revoking a refresh token ends the access tokens of its grant), and `revokeAllTokens(forSubject:)` ends
everything one user holds. The SQLite schema is at 11, one way.

Client credentials is on both halves, and on the provider it is **opt-in**. A deployment
issues the grant only if it lists `.clientCredentials` in its `ServedCapabilities`; `.core`
does not, and still answers `unsupported_grant_type`. Even then it goes only to service
clients an operator creates with `createServiceClient`. `/register` refuses the grant. Each
service client has a scope ceiling, and gets no refresh token. Client secrets are stored as
hashes.

On the client half, a request that carries a credential follows no redirect, and the answer
it reads is capped at 1 MiB.

The client half can run the device grant end to end — for a command-line tool or a terminal
session that cannot open a browser. `DeviceAuthorizationClient.signIn(present:)` asks for the
codes, hands them to you to show the user, and polls until they approve:

```swift
let client = try DeviceAuthorizationClient(configuration: configuration, credentials: credentials)
let tokens = try await client.signIn { authorization in
    print("Visit \(authorization.verificationURI) and enter \(authorization.userCode)")
}
```

What the server sends is checked before it is shown: `https` verification URIs only, and a user
code with no control or bidirectional-override characters to rewrite the terminal.

`SwiftOAuthIdentity` is the other end: a resource server or sign-in gate that holds an access
token asks the authorization server about it, and SwiftIdentity's own roster says which local
subject that provider's `sub` is.

```swift
let corp = OAuthIdentityStore(
    introspector: introspector,                       // the issuer's RFC 7662 endpoint
    issuer: "https://auth.example.com/",
    audience: .mustInclude("https://dash.example.com"),
    mapping: people)                                  // a SwiftIdentity store of external identities
let authenticator = Authenticator(stores: [people, corp], audit: audit, now: { Date() })
let who = await authenticator.authentication(for: [OAuthAccessToken(tokens.accessToken)])
```

It fails closed, tells the caller nothing about why, and passes SwiftIdentity's conformance
suite unchanged.

910 tests as `swift test` counts them (a parameterised test counts once); the quality gate runs with no errors and no warnings. The move to SwiftSigning in beta.18 was built and tested on macOS only: SwiftSigning has not been built on Linux, so the Linux CI run for beta.18 is its first. SwiftSigning 1.0.0, which beta.22 requires, has since been built and tested on Linux x86_64 (all its tests pass); beta.22 itself was tested here on macOS only. Linux CI was green on the commit before beta.12 (the run for `266547c`), `SwiftOAuthIdentity` included; it runs again on the release push. 1.0.0-beta.8 did not build on Linux, because `swift-identity` 0.7.0 did not; beta.9 requires 0.7.1.

Three adoptions exercised it rather than a test suite alone: a host application on the client half,
SwiftMCPServer and SwiftMCPClient on the provider half. Eight defects in this package were found by a
consumer *running* a change rather than by its own tests. Five were metadata fields the library
computed when only the deployment could know the answer; two were values recorded and never read
back, including the token audience it bound and then ignored. That is the failure mode this package has been worst at, and
it is why the constructor asks for things it could have defaulted.

OpenID Connect is out of scope: authorization is not identity. It returns after 1.0 as its own
module, if at all.

## License

Proprietary. All rights reserved; no licence is granted without written permission. The
copyright notice is in `LICENSE`.

Tags `0.7.1` through `v1.0.0-beta.7` were published with the MIT licence text in `LICENSE`;
see the changelog.
