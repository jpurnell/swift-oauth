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
```

An introspected token as a SwiftIdentity subject is a separate package, swift-oauth-identity; it
moved out of this one at 1.0 (see below).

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

Add the package by its URL, `https://github.com/jpurnell/swift-oauth.git`, at **version 1.0.0-rc.2 or
later**. Until 1.0.0 is tagged that is a release candidate: a requirement whose lower bound is a
prerelease selects newer prereleases (checked 2026-11-24 with a beta lower bound, which resolved to
the next beta), so a consumer takes a fix without editing its manifest. The release candidate exists so
that consumers run it before the API freezes (see "What 1.0 means").

Then depend on the half you need: `SwiftOAuthProvider` to issue tokens, `SwiftOAuthClient` to
consume someone else's, `SwiftOAuthMTLS` only for RFC 8705.

**Resolving an access token to a SwiftIdentity subject is a separate package, swift-oauth-identity.**
The `SwiftOAuthIdentity` product moved there at 1.0, because its public types name SwiftIdentity's
and a SwiftIdentity major would otherwise have forced one here. A consumer removes
`SwiftOAuthIdentity` from its swift-oauth products, adds that package, and changes nothing else: the
module and every type keep their names. This package no longer depends on `swift-identity`.

**SwiftPM resolves every dependency of this package for every consumer**, whichever product you
link: AsyncHTTPClient (for `SwiftOAuthMTLS`) is downloaded and pinned either way, and compiled and
linked only if you use the product that needs it.
[SwiftSigning](https://github.com/jpurnell/SwiftSigning) is linked by every half: it
is the JWS implementation behind DPoP proofs and request objects, and it sets the swift-crypto
floor at 5.2.0. To build a signer or a key ring yourself, add it to your own manifest and depend on
its `SwiftSigning` and `SwiftSigningCrypto` products.

**Platforms.** Swift 6.2 or later on macOS 14 and later, iOS 17 and later, and Linux. Those are the
platforms this package states and tests (Linux in CI on `swift:6.2`). tvOS, watchOS and visionOS are
not claimed: a package that builds this one for them gets the manifest's defaults and an unchecked
compile. ML-DSA-87 needs an Apple operating system from 26; earlier ones, and Linux x86_64 with Swift
6.4.3 (where it was run), refuse it at run time as unavailable, which is not a build failure.

## Status

**1.0.0-rc.2.** What `OAuthHTTPHandler` serves: authorization code with mandatory PKCE, refresh
with rotation, client credentials, the device grant (RFC 8628), introspection (RFC 7662),
revocation (RFC 7009), dynamic registration (RFC 7591), resource indicators (RFC 8707), both
metadata documents (RFC 8414, RFC 9728), **issuer identification on every authorization response
(RFC 9207)**, and **DPoP-bound tokens (RFC 9449), issued and enforced, off by default**
(`DPoPPolicy`, below). RFC 8252 (OAuth for native apps) is served as scoped below.

**Building blocks a host routes or calls**, which this package provides and does not wire to an
endpoint:

- **Pushed authorization requests (RFC 9126).** `OAuthServer` stores and redeems a pushed request;
  there is no handler for the PAR endpoint, and the authorization endpoint does not read
  `request_uri`.
- **Request objects (RFC 9101).** `RequestObject.verify` checks a signed request object; the
  authorization endpoint ignores the `request` parameter, and the metadata does not advertise
  request-object signing algorithms.
- **Token exchange (RFC 8693).** `OAuthServer.exchangeToken` performs the exchange; the token
  endpoint has no `token-exchange` grant case, so a host that wants it routes the call itself.
- **Mutual TLS (RFC 8705).** `SwiftOAuthMTLS` is a client-side mutual-TLS transport, and
  `CertificateBinding` computes and compares the certificate thumbprint (`x5t#S256`). The provider
  does not issue certificate-bound tokens, does not read `tls_client_auth`, and refuses a
  certificate-bound token at the bearer entry point.

**RFC 8252, in words.** Loopback redirects match on the address with any port (section 7.3), and what a
native application may register is restricted to a loopback address, `localhost`, or a reverse-DNS
private-use scheme (sections 7 and 8.4). A claimed `https` redirect (section 7.2) is matched as an
exact string: whether a device associates that address with the app is the platform's check, not
something an authorization server can make. Whether a prior grant lets a later request skip the
consent page (section 8.6) is the host's decision, because `ConsentPage` is host-driven. A native
client that asks to authenticate with a secret is registered **public** (section 8.5): the secret is
not accepted as proof of its identity, and the registration response says `none`.

**DPoP (RFC 9449) is built and off by default.** `OAuthServer(dpop:)` takes a `DPoPPolicy`: `.off` (the
default, under which a `DPoP` header is ignored and every token is a `Bearer`), `.optional` (a proof
binds the token to its key; no proof gets a `Bearer`) or `.required`. The token endpoint binds the
access token, and a public client's refresh token, to the proof's key; a resource accepts a bound token
through `OAuthHTTPHandler.validateAuthorizedRequest`, which checks the proof, its `ath` and an optional
nonce; the client half sends proofs, retries once on a `use_dpop_nonce` answer and keeps the token
type.

**The authorization code can be bound too** (`dpop_jkt`, RFC 9449 section 10). A code issued with it is
redeemed only by a proof from the named key. `/authorize` and the consent page carry it, a
`RequestObject` exposes it, and the client half sends it when it has a `DPoPSession` and requires a
bound token. A server with DPoP off, a malformed value, or storage without `supportsCodeBinding`
refuses it rather than issuing an unbound code. For pushed requests (RFC 9126) this package has no HTTP
endpoint: the host calls `pushAuthorizationRequest(…dpopJkt:dpopHeaders:)` with every `DPoP` header, and
passes the consumed request's `dpopJkt` into its `AuthorizationRequest`.

**RFC 9207 is on the wire.** Every authorization redirect the handler writes carries `iss`, and the
metadata publishes `authorization_response_iss_parameter_supported`. The client half checks it
(`CallbackError.issuerMismatch`).

DPoP proofs and request objects are signed and verified through SwiftSigning; this package holds
no JWS, base64url or ECDSA code of its own for them. It signs **ES384** unless a host passes another
signer, and it accepts **ES384 through 8 June 2027** and **ML-DSA-87** wherever the process can
verify it (an Apple operating system from 26; refused as unavailable elsewhere, never downgraded).
ES256 is refused. The token type is enforced: a proof must be `dpop+jwt`, a request object
`oauth-authz-req+jwt` with a `kid`. There is no switch that accepts the earlier form.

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

On the provider, refresh tokens **rotate by default** (RFC 9700 §2.2.2, §4.14.2): each refresh returns a
new refresh token and spends the old one, and presenting a spent one revokes the whole grant. A client
must store the token every response returns. `OAuthServer(rotationPolicy: .reusable)` keeps the earlier
behaviour. The provider also serves RFC 7009 revocation (route
`OAuthHTTPHandler.handleRevocationRequest` at `ServedCapabilities.revocation`; both token kinds, and
revoking a refresh token ends the access tokens of its grant), and `revokeAllTokens(forSubject:)` ends
everything one user holds. The SQLite schema is at 14, one way.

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

**Tests and the gate.** 1042 tests as `swift test` counts them (five Swift Testing runs: 615, 8, 190, 46
and 183; a parameterised test counts once), from a run on macOS made on 2026-12-16 on the tree of
`1.0.0-rc.2`; the quality gate runs with no errors and no warnings.

**Linux.** Verified on Linux x86_64, Swift 6.4.3, at commit 320bd90 (the tree this release candidate
is cut from, apart from this paragraph): the build has no warnings and 1021 tests pass, 6 skipped
(three ML-DSA verification, three https loopback). The https loopback paths are not exercised on
Linux, and ML-DSA proofs cannot be verified there. CI runs `swift:6.2` on each push to `main`, and has
no recorded run for this tree.

## What 1.0 means

From 1.0.0 every public declaration in the five library products (`SwiftOAuthCore`,
`SwiftOAuthProvider`, `SwiftOAuthClient`, `SwiftOAuthProviderConformance`, `SwiftOAuthMTLS`) is kept,
and five rules govern a 1.x release:

1. **No new cases on a public enum.** A new condition arrives as a new type.
2. **A new requirement on a public protocol ships with a default, and a default never silently drops
   what it was given.** It does the work or it throws.
3. **Adding a defaulted parameter or property is a minor release; removing, renaming or reordering is a
   major one.**
4. **Behaviour a consumer can rely on is contract once a consumer's test pins it.** A new guaranteed
   behaviour gets a conformance check in the same release.
5. **A breaking change in any of the five products is a major version for all of them,** because they
   ship together.

The contract is the public declarations, the HTTP shapes `OAuthHTTPHandler` produces, the rule that
any 1.x opens a database an earlier 1.x wrote and migrates it forward (one way, no downgrade), and the
algorithm names accepted. It is not the wording of `error_description`, the HTML of the consent and
device pages, log messages, the table layout or `OAuthStorage.currentSchemaVersion`, default lifetimes,
or the removal date below.

**Algorithm policy, with dates.** DPoP proofs and request objects are signed ES384 by default. ES384 is
accepted until 2027-06-08 and refused from 2027-06-09 (UTC). ML-DSA-87 is accepted wherever the running
process can verify it, and is not the default signer. ES256 is never accepted by this package. **On
2027-05-01 the owner decides** whether to extend the ES384 date (after a review of SwiftSigning's
cryptography inventory), make ML-DSA-87 the default signer (after its proof size is measured against
header limits, with a counterparty that verifies it), or both; each is a minor release, and deployments
must update then. A test (`DecisionTripwire`) turns red on 2027-05-09 to say so.

**What changed from the betas** is in the CHANGELOG's 1.0.0-rc.1 entry, with the migration for each
break.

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
