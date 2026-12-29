# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.0] — 2026-12-29

### Changed

- **`EncryptedFileClientStorage` writes SwiftSealedStore's format** (SwiftSealedStore's design,
  migration #1). The file gains a versioned header naming the key by its public ID, a key derived
  for every write, a key commitment, and the context `(swift-oauth, client-storage)`, so a value
  sealed under the same key for something else, such as SwiftMCPClient's registration file beside
  it, no longer opens as credentials (it throws `cannotDecrypt`; before, it failed only at decode).
  **A file an earlier version wrote still opens** under the same key, and the next write moves it
  to the new format; reading alone rewrites nothing. `init(url:key:)` is unchanged for a 256-bit
  key. **A key of another size keeps the earlier format**, read and written as before: earlier
  versions accepted any AES key, and the sealed format needs a random 256-bit master, so such a
  caller is not broken by upgrading and gets no header, rotation or context until it moves to a
  256-bit key. An earlier version cannot read a file this one wrote.
- New dependency: SwiftSealedStore `from: "1.0.0"`, which brings SwiftSecureFileStore 1.2.0 into the
  graph; no existing pin moved.

### Added

- **`EncryptedFileClientStorage.init(url:keys:legacyKey:)`**, for key rotation: a
  `SealingKeyRing`'s active key seals, its retired keys still open, and a file under a retired key
  is rewritten under the active key at the next write. `legacyKey` opens a file an earlier version
  wrote (any AES key size, only ever used to decrypt); without it, such a file is `cannotDecrypt`.
- `SealedFormatStorageTests`: 8 tests. Legacy files are made with `AES.GCM.seal(_:using:).combined`
  directly and the sealed format's first bytes checked against SwiftSealedStore's magic; three
  deliberate breaks (no legacy path, the 256-bit check, the context's purpose) each fail them.

## [1.1.2] — 2026-12-18

### Fixed

- **On Linux, a transport built with `init(session:)` now keeps the 1 MiB limit in bytes too.** 1.1.1
  moved the default transports to `AsyncHTTPClient` and left a supplied session on `URLSession`, whose
  limit held in time only (9 to 16 MB written against 1 MiB on two cores, measured again for this
  release). A supplied session is now read on `AsyncHTTPClient` as well, with what it can carry
  applied: the session's timeout (when the request kept `URLRequest`'s own 60 s), its
  `httpAdditionalHeaders` (a request's own header wins), and its cookie storage, policy and
  `httpShouldSetCookies`, so a cookie jar still sends and keeps cookies. The three things
  `AsyncHTTPClient` cannot honour stay on `URLSession`, as before: a `connectionProxyDictionary`, a
  stored credential in `urlCredentialStorage` (a `401` challenge is answered from it there), and
  protocol classes the caller registered. Those requests keep the weaker limit, and the documentation
  says which. The session's delegate is not consulted on either path, as it was not.
  - The same test as for the default transports now runs on a supplied session: the server must have
    written no more than eight times the limit. Red on two cores before the change, green after.
- **The storage lock tests no longer fail on two cores because the lock was released late.** Each
  released the second connection's lock from a task, and a task needs a thread of the cooperative
  pool, which has one per core; the statements waiting for that lock hold the pool's threads while they
  wait, as do the other tests running beside. With the pool taken, the release never ran, and a store
  that waited correctly was reported as failing: 18 of 25 runs of the storage suites passed on two
  cores, the failure being "A lock released after 0.5 s lets every queued call succeed", the two-process
  test and the read and write waits. The lock is now released from a thread of its own
  (`Rival.release(_:after:)`), which the operating system schedules. 25 of 25 pass. Test code only: the
  store is unchanged.

Verified: macOS, every test target passes (1049 tests); the quality gate is clean. Linux (Swift 6.2.4,
x86_64, 1048 tests): 20 of 20 full runs pass pinned to two cores and 10 of 10 on four; on two cores
the storage suites alone went from 18 of 25 passing to 25 of 25.

## [1.1.1] — 2026-12-18

### Fixed

- **On Linux, the 1 MiB limit on a token, refresh, revocation or introspection response now holds in
  bytes.** It held in time only, and the documentation said "costs a megabyte". `URLSession` in
  swift-corelibs-foundation hands each received chunk to the delegate as a queued operation and goes
  on reading; the limit is seen when the queue reaches the chunk that crossed it, and the cancel waits
  behind the reading. Against a loopback server that never stops sending, on two cores, 10 to 28 MB
  were written before the connection closed (the test's bar was half of 1 GiB, which is why nothing
  caught it), and a process measured growing by hundreds of megabytes on a busy machine. The default
  transports (`URLSessionTokenTransport()`, `URLSessionIntrospectionTransport()`, and so the device
  authorization client and `OAuthConnection` built on them) now make their requests on
  `AsyncHTTPClient` on Linux, which hands the body over as a stream read as it is consumed: a chunk is
  counted before the next is asked for, and the transfer stops at the limit. The same test now
  requires the server to have written no more than eight times the limit, and passes.
  - Unchanged: a redirect is refused and named, a declared length over the limit is refused at the
    headers, nothing is kept between requests, a `401` challenge is the answer it is, and a failure to
    reach the endpoint is a `URLError`.
  - Different on Linux: a proxy named in the environment is not used (`URLSession` there asks libcurl,
    which reads `https_proxy`; `AsyncHTTPClient` does not), and no `Accept-Encoding` is sent, so the
    limit counts the bytes on the wire.
  - Not changed: a transport built with `init(session:)` on Linux still uses that session, because
    its configuration is the caller's to keep, and its limit is still one in time. The documentation
    says so where it said otherwise.
  - Apple platforms are untouched, and `SwiftOAuthClient` does not link NIO there. On Linux it now
    does, through a Linux-only dependency on `AsyncHTTPClient`, which the package already resolved.
- Four storage tests that waited for a lock on SQLite's default two seconds, and released it after a
  fraction of one, failed on a machine too loaded to schedule the releasing process in the margin:
  two cores took the suites from 5 passing runs in 25 to 19. They and the contender process now wait
  thirty seconds, which is not what they test. The store is unchanged. One test in
  `OAuthStorageBusyStackingTests` ("A lock released after 0.5 s lets every queued call succeed") still
  fails in about 1 run in 4 when the suites are pinned to two cores, which is not fixed here; it does
  not fail on four.

Verified: macOS, every test target passes; the quality gate is clean. Linux (Swift 6.2.4, x86_64, an
idle 12-core machine): 1042 tests in 191 suites, 20 of 20 full runs pass on four cores, no crash, peak
memory 165 to 176 MB.

## [1.1.0] — 2026-12-17

### Added

- `OAuthServer.issuer` and `OAuthServer.served` are public, and readable without `await`. A layer
  that routes a server's endpoints had to be handed both a second time, and nothing checked that
  they matched.

Additive. No storage change: the schema stays 14.

## [1.0.1] — 2026-12-17

### Fixed

- **A relative endpoint declaration is published as a URL.** `ServedCapabilities` accepted `/revoke`
  (or `revoke`) for revocation, introspection, pushed authorization requests and device
  authorization, and the server metadata named it as written, where RFC 8414 §2 requires a URL: a
  client could not use it. It is now completed from the issuer, as the token endpoint is. A
  declaration that is already a URL is published unchanged.
- A DPoP proof at a pushed authorization request endpoint declared as a path was refused
  (`uriMismatch`), for the same reason.

No API change and nothing to migrate. No storage change: the schema stays 14.

## [1.0.0] — 2026-12-16

The API is frozen: "What 1.0 means", in the 1.0.0-rc.1 entry below, now applies. **No library source
has changed since 1.0.0-rc.2**, so there is nothing to migrate from it.

**Verified before the tag:**

- A copy of a running server's database written by rc.1 (schema 13), and another at schema 12, were
  opened by a server on rc.2: both reached schema 14 with every row unchanged and integrity intact.
  Tokens issued under rc.1 worked and refreshed afterwards, and new sign-ins completed.
- A server on rc.1 still signed in and served against a schema 14 file.
- SwiftMCPClient, SwiftMCPServer and swift-oauth-identity pass their tests on rc.2.

### Testing

- The end-to-end DPoP test now takes `dpop_jkt` from the URL the client builds, and shows that an
  intercepted code is refused under another key.

## [1.0.0-rc.2] — 2026-12-16

Adds the one thing rc.1 listed as not supported: authorization code binding (`dpop_jkt`, RFC 9449
section 10). Additive. `swift package diagnose-api-breaking-changes v1.0.0-rc.1` over the five products
reports no breaking changes (Swift 6.4.3, macOS).

**Verified** at c993a4d: 1042 tests on macOS; on Linux x86_64 (Swift 6.4.3) no warnings, 1036 pass and
6 are skipped (three ML-DSA verification, three https loopback). CI (Swift 6.2.4, Linux) passes all
1036 at 9d543b6, after the test fix below.

### Added

- `dpop_jkt` on `AuthorizationRequest`, `AuthorizationCode`, `PushedAuthorizationRequest`,
  `RequestObject` and `ConsentPage`, each through a new initialiser or property; existing signatures
  are unchanged. A code issued with it redeems only with a proof from that key, else `invalid_grant`.
  A server with DPoP off, or a malformed value, is `invalid_request`.
- `OAuthServer.pushAuthorizationRequest(…dpopJkt:dpopHeaders:)`: the key may be named by the parameter,
  by a `DPoP` header on the pushed request (section 10.1), or both, and they must agree.
- `OAuthProviderStorage.supportsCodeBinding` (default `false`) and a `savePushedRequest` with `dpopJkt:`
  whose default throws rather than drops it. The conformance suite's `dpopBinding` requirement checks
  both.

### Changed

- **Storage that does not implement `supportsCodeBinding` now refuses a request carrying `dpop_jkt`**
  with `server_error`. rc.1 ignored the parameter. A third-party store that keeps the new fields should
  return `true`.
- `OAuthConnection.authorizationURL` adds `dpop_jkt` when it has a `DPoPSession` and `requireBinding`
  is `true`.
- SQLite schema 14: a nullable `dpop_jkt` column on `authorization_codes` and `pushed_requests`, one way.
  A build expecting schema 13 reads the database unharmed.

### Fixed

- Tests only: the two-process storage test no longer calls `Bundle.allBundles` on Linux, where it
  segfaulted the test run under Swift 6.2.4. The test is unchanged since rc.1.
- Tests only: the queued busy-wait test makes its calls back to back on the actor. Started from a task
  group, one could arrive after the cooldown on a loaded CI runner and rightly wait a second time.

## [1.0.0-rc.1] — 2026-12-15

The release candidate for 1.0.0. **The API freezes here** unless a consumer finds a defect in this
candidate's window: after 1.0.0 a public name can only be removed in 2.0, so this is the release in
which to say what is wrong with one. This entry states what 1.0 means, lists every break since
`1.0.0-beta.24`, and gives the migration for each; the changes themselves follow, by area.

### What 1.0 means

From 1.0.0 every public declaration in the five library products (`SwiftOAuthCore`,
`SwiftOAuthProvider`, `SwiftOAuthClient`, `SwiftOAuthProviderConformance`, `SwiftOAuthMTLS`) is kept.
Five rules govern a 1.x release:

1. **No new cases on a public enum.** A new case breaks every exhaustive `switch` in a source
   dependency. A new condition arrives as a new type, as `DPoPProofError` sits beside `OAuthError`.
2. **A new requirement on a public protocol ships with a default, and a default never silently drops
   what it was given.** It does the work or it throws.
3. **Adding a defaulted parameter or property is a minor release; removing, renaming or reordering is a
   major one.**
4. **Behaviour a consumer can rely on is contract, even if undocumented, once a consumer's test pins
   it.** A new guaranteed behaviour gets a conformance check in the same release.
5. **A breaking change in any of the five products is a major version for all of them,** because they
   ship together.

*Contract:* public declarations; the HTTP shapes `OAuthHTTPHandler` produces (status codes, JSON field
names, headers named in the RFCs); the rule that any 1.x opens a database an earlier 1.x wrote and
migrates it forward, one way, with no downgrade; the algorithm names accepted. *Not contract:* the
wording of `errorDescription` and `error_description`; the HTML of the consent and device pages; log
messages; `OAuthStorage.currentSchemaVersion` and the table layout; default lifetimes (they are
parameters); the algorithm removal date (it is policy, below).

### Policy dates

- **ES384 is accepted through 2027-06-08 and refused from 2027-06-09 (UTC).** ML-DSA-87 is accepted
  wherever the running process can verify it, on every date, and is not the default signer. ES256 is
  never accepted by this package. ES384 stays the default signer.
- **2027-05-01: the owner decides.** Extend the ES384 date (after a review of SwiftSigning's
  cryptography inventory), or make ML-DSA-87 the default signer (after the proof's size is measured
  against header limits, and with a counterparty that verifies it), or both. Each is a minor release.
  `DecisionTripwire` turns red on 2027-05-09, thirty days before ES384 ends, and says so. Deployments
  must update then.

### Breaking changes since 1.0.0-beta.24, and the migration for each

`swift package diagnose-api-breaking-changes v1.0.0-beta.24` over the five products reports 46
findings, 13 in `SwiftOAuthClient`, 14 in `SwiftOAuthCore`, none in `SwiftOAuthMTLS`, 13 in
`SwiftOAuthProvider` and 6 in `SwiftOAuthProviderConformance` (run on the tree of this entry, Swift
6.4.3, macOS). No allowlist was used: the list is recorded here and not excluded from a check. They
fall into four kinds.

**1. A product removed.** `SwiftOAuthIdentity` (not in the digester's product list; it is a removed
product). Migration: remove it from the `swift-oauth` products in the manifest, depend on the separate
package `swift-oauth-identity` at version 1.0.0 or later, and name its `SwiftOAuthIdentity` product.
The module and every type keep their names, so no code changes. This package no longer resolves
`swift-identity`.

**2. A parameter or declaration removed on purpose (source-breaking).**

- **`acceptingEarlierTokens` is deleted from `RequestObject.verify`** (and from the internal verifier
  beneath it). Digester: `RequestObject.verify(_:clientId:issuer:using:acceptingEarlierTokens:now:)`
  has parameter 4 changed from `Bool` to `Date`, and was renamed to
  `verify(_:clientId:issuer:using:now:)`. Strictness is the only behaviour: a request object needs a
  `kid` and the type `oauth-authz-req+jwt`; no `kid` is `SigningError.unknownKeyIdentifier`, a
  `typ` of `JWT` or none is `CompactJWS.Failure.wrongType`. **A caller that passed
  `acceptingEarlierTokens: false` (the default since beta.23) deletes the argument. A caller that passed
  `true` must have its counterparties add a `kid` and the registered `typ`**; there is no switch to read
  the earlier form. If an untyped counterparty turns up, an additive
  `verify(..., allowingUntyped:)` can come in a 1.x minor; removal later would be impossible, which is
  why the parameter went now. Nothing in the maintainer's workspace called either function.
- **Demoted from public by the pruning audit, each with no caller in any package that imports a
  swift-oauth module:** `CompactJWS.sign(payload:using:type:)`, `CompactJWS.policy` (it names
  SwiftSigning's `VerificationPolicy`) and `CompactJWS.genericType` (internal);
  `CompactJWS.verify` (now `package`: `RequestObject.verify` is its one caller; the digester still
  reports it renamed, since it sees `package`); `OAuthStorage.listTables()`,
  `OAuthStorage.containsRawToken(_:)` (both documented as "for testing") and
  `OAuthStorage.getAuthorizationCode(code:)` (a non-consuming read of a single-use artifact; the public
  way is `consumeAuthorizationCode(code:)`); and the `DeviceFlow` polling enum (internal to
  `DeviceAuthorizationClient`). **Migration:** use `RequestObject.verify`, `DeviceAuthorizationClient`
  and `consumeAuthorizationCode(code:)`; to build or verify other JWS, use SwiftSigning directly, as
  this package does.

**3. Enum cases added (source-breaking for an exhaustive `switch`; each arrived before the freeze, as
rule 1 requires).** Migration for each: handle the new case, or add `default:` if you accept that the
next release could add another (it will not, at 1.x).

- `DPoPProofError.useNonce(_:)` (wire code `use_dpop_nonce`; `DPoPProofError`'s "every case is
  `invalid_dpop_proof`" is no longer true of it).
- `DPoPProof.Failure.accessTokenHashMissing`, `.accessTokenHashMismatch`.
- `ConnectionError.tokenNotDPoPBound`, `.dpopSessionRequired`.
- `CallbackError.issuerMismatch`.
- `ProviderStorageConformanceSuite.Requirement`: `.dpopBinding`, `.proofTableIsBounded`,
  `.csrfFollowsTheServersClock`, `.accessTokenFollowsTheServersClock`,
  `.refreshTokenFollowsTheServersClock`, `.pushedRequestFollowsTheServersClock`. Beyond the switch, a
  third-party store that was conformant against beta.23 may now report failures: the new checks catch a
  store that ignores the server's clock or that drops a DPoP binding. That is their purpose.

**4. Reported by the digester as removed or renamed, and source-compatible: a defaulted parameter was
added in front of the old ones' labels.** A call that names its arguments compiles unchanged (rule 3,
a minor-release change). It is a break only for a caller that takes the initialiser or function as a
value (`OAuthServer.init` as a function reference) or an ABI consumer, and a source dependency is
neither. Checked, not assumed: for each, the old labels are a subsequence, in order, of the new ones
(from the symbol graph), and the existing tests, which still call the old forms, compile.

- `OAuthServer.init(...)` (a `dpop:` policy), `OAuthHTTPHandler.init(server:)` (`resourceNonces:`),
  `TokenRequest.init` (`dpopKeyThumbprint`), `RefreshTokenInfo.init` (`keyThumbprint`),
  `RegisteredClient.init` and `ClientRegistrationRequest.init` (`dpopBoundAccessTokens`),
  `IntrospectionResult.init` (`confirmation`, `tokenType`), `OAuthServer.redeemDeviceCode(_:clientId:)`
  (`dpopKeyThumbprint:`).
- `DPoPProof.create(...)` and `.verify(...)` (`accessToken:`, `nonce:`, inserted before `now:` and
  `generator:`; both defaulted), `DPoPSession.init(signer:)` (`nonces:`), `DPoPSession.proof(...)` and
  `.authorizationHeaders(...)` (`issuedAt:`), `StoredCredential.init` (`tokenType`),
  `PendingAuthorization.init` (`issuer`, `issuerRequired`), `ProviderConfiguration.init` (`issuer`,
  `requiresIssuerInResponse`), `AuthorizationServerMetadata.init`
  (`authorizationResponseIssParameterSupported`), `OAuthConnection.init` (`dpop`, `requireBinding`),
  `DeviceAuthorizationClient.init` (`dpop`).

**Behaviour changes that reach a consumer at its next update** (not API breaks): a request object with
no `kid` or the wrong `typ` is refused (see 2); every authorization redirect carries `iss` (a client
that rejects unknown redirect parameters would see it; MCP clients check it); a native client's secret is
dropped at registration (below); `DPoPSession.authorizationHeaders(accessToken:method:url:)` now sends a
proof carrying `ath`, which a server that requires it needs; a public client that loses its DPoP key
cannot refresh a bound token and must sign in again; the database is at schema 13 (a database at 13 is
read unharmed by a build that expects 12, one way).

**A trap, documented and pinned, not changed.** A call on the concrete `InMemoryOAuthStorage` or
`OAuthStorage` from async code runs the protocol's default for a clock-carrying requirement, which
ignores the clock; through `any OAuthProviderStorage`, as `OAuthServer` holds it, the store's own method
runs. See the DocC of `OAuthProviderStorage` and `ConcreteStoreResolutionTests`. The protocol's shape is
not changed at 1.0 without a test showing a fix that is not itself a break.

**Not supported.** The optional `dpop_jkt` authorization-request parameter (RFC 9449 section 10) was
cut. A client that sends it is not refused and is not bound by it; it binds at the token endpoint as
any other. *(Added in 1.0.0-rc.2, above.)*

### Verified

macOS, Swift 6.4.3: 1027 tests (five Swift Testing runs: 601, 8, 190, 46, 182), quality gate with no
errors and no warnings. Linux x86_64, Swift 6.4.3, at commit 320bd90 (this release candidate's tree apart from
these words): no compiler warnings, 1021 tests pass, 6 skipped (three ML-DSA verification, three https
loopback). The https loopback paths are not exercised on Linux, and ML-DSA proofs cannot be verified
there.

### The changes, by area

#### Removed (breaking)

- **The `SwiftOAuthIdentity` product and target are gone, and with them the `swift-identity`
  dependency.** The bridge from an introspected access token to a SwiftIdentity subject now lives in
  its own package, swift-oauth-identity. Its
  public types name SwiftIdentity's, so keeping it here meant a SwiftIdentity major would force a
  swift-oauth major, and every consumer of this package resolved and downloaded `swift-identity`
  whether it used the bridge or not. This package no longer resolves `swift-identity` at all.
- **What a consumer changes.** Nothing in the code: the module is still `SwiftOAuthIdentity` and no
  public type was renamed or altered (`OAuthIdentityStore`, `OAuthAccessToken`,
  `OAuthIdentityRefusal`, `AudienceRequirement`). In the manifest, remove `SwiftOAuthIdentity` from
  the `swift-oauth` product list, add
  the package `swift-oauth-identity` at version 1.0.0 or later, and name
  the product `SwiftOAuthIdentity` from it. No manifest in the
  maintainer's workspace named the product (checked 2026-12-15), so no known consumer is affected.
- `SwiftOAuthConformanceTests` no longer carries `ProviderIdentitySourceTests`; it moved with the
  bridge, because the question it asks (can the provider be an identity source) needs the bridge to
  answer.

#### Changed

- **The README and DocC state what the code does.** PAR (RFC 9126), request objects (RFC 9101),
  token exchange (RFC 8693) and mutual TLS (RFC 8705) are described as building blocks a host
  routes or calls, not as served features: the handler has no PAR endpoint, ignores the `request`
  parameter, has no token-exchange grant case and issues no certificate-bound token. RFC 8252 is
  scoped in words (what is matched, what is the platform's, what is the host's). Supported platforms
  are macOS 14, iOS 17 and Linux; tvOS, watchOS and visionOS are not claimed. The README's schema
  version (11) was stale and now says 12. No code changed in this entry.

The gap-building and test-hardening half of the 1.0 contract. Nothing here removes public API; it adds
behaviour, five new public enum cases (one on `CallbackError`, four on the conformance `Requirement`),
defaulted parameters and fields, and fixes tests.

#### Policy dates

- **ES384 is accepted through 2027-06-08 and refused from 2027-06-09 (UTC).** ML-DSA-87 is accepted
  wherever the running process can verify it, on every date. ES256 is never accepted by this package.
  ES384 stays the default signer.
- **2027-05-01: the owner decides.** Extend the ES384 date (after a review of SwiftSigning's
  cryptography inventory), or make ML-DSA-87 the default signer (after the proof's size is measured
  against header limits, and with a counterparty that verifies it), or both. Each is a minor release.
  `DecisionTripwire` turns red on 2027-05-09, thirty days before ES384 ends, and says so.

#### Added

- **RFC 9207, on the wire.** `OAuthHTTPHandler` writes `iss` (the server's issuer) on every
  authorization redirect it builds: the approval, the user's denial and an error after approval.
  `ServerMetadata.authorizationResponseIssParameterSupported` is `true`, published as
  `authorization_response_iss_parameter_supported`. Before this the README and the surface table
  said "RFC 9207" and the provider never wrote the parameter.
- **The client's RFC 9207 check, which did not exist.** `AuthorizationCallback.code(from:matching:)`
  refuses a callback whose `iss` differs from the issuer the flow was started against, one that carries
  `iss` twice, and, when the server promised `iss` in its metadata, one that carries none, with the new
  `CallbackError.issuerMismatch`. It runs after the `state` check and before an `error` is believed, so a
  forged error from another issuer is as refused as a forged code. `PendingAuthorization` gains
  `issuer` and `issuerRequired`, `ProviderConfiguration` gains `issuer` and `requiresIssuerInResponse`,
  `AuthorizationServerMetadata` gains `authorizationResponseIssParameterSupported`, and
  `AuthorizationServerMetadata.configuration(...)` and `OAuthConnection.beginAuthorization` carry them,
  so a flow begun from discovery is checked without the caller doing anything. All defaulted.
  A flow built by hand with no recorded issuer compares nothing, as before.
- **Clock requirements in `SwiftOAuthProviderConformance`.** Four new `Requirement` cases, listed in
  `Requirement.clockCarrying`, check the eight storage requirements that carry the server's clock
  (CSRF, access-token, refresh-token and pushed-request issuance and expiry) at instants far behind and
  far ahead of the machine's clock. A store that implements none of them, and so keeps the wall clock
  through the protocol's defaults, now **fails** with a finding that says why. Both shipped stores pass.
  A third-party store that was conformant against 1.0.0-beta.23 may now report failures: that is the
  point, and the README's "values recorded and never read back" is the failure class.
- **`DPoPSession.proof(method:url:issuedAt:)` and `authorizationHeaders(...issuedAt:)`**, defaulting to
  the clock, as `DPoPProof.create` already did.

#### Changed

- **RFC 8252 §8.5: a native client is registered public.** A registration with
  `application_type: native` that asks for `client_secret_basic` or `client_secret_post` is stored with
  `token_endpoint_auth_method: none` and no secret, and the registration response says so. The section
  requires a server to "treat the client as a public client ... and not accept the secret as proof of the
  client's identity". A web client is untouched. `RedirectURIMatcher`'s documentation now says in words
  what this package enforces of RFC 8252 (§7.1, §7.3, §8.3, §8.4, §8.5), what it leaves to the platform
  (§7.2: a claimed `https` redirect is an exact string, and whether the device honours the claim is the
  platform's association check) and what it leaves to the host (§8.6: consent policy).
- **`dpop_signing_alg_values_supported` is judged at the server's clock**, the one proofs are verified
  by, not the wall clock. A server on a clock past the ES384 date no longer advertises ES384.
- **A new case on a public enum: `CallbackError.issuerMismatch`**, and four on the conformance
  `Requirement`. These land before the freeze, as the five 1.x rules require.

#### Tests

- **No test that signs or verifies ES384 reads the real date.** Found by moving the removal date behind
  the real clock and running the whole suite: 13 files failed. Each now signs and verifies at one fixed
  instant inside the window. Two tests that had asserted only "throws any error" were passing after the
  date for the wrong reason; at a fixed instant they fail for the right one.
- **Policy pins** for the dates above, and one deliberate time-dependent test (`DecisionTripwire`), the only
  one in the package that reads the clock.
- **The flaky `OAuthStorageBusyStackingTests` is fixed at the root.** Its assertions were wall-clock upper
  bounds (`elapsed < 2.5`, `< 3.0`, `< 1.0`) on code whose property is a count of sleeping: one timeout in
  all, however many callers queued. Under a loaded host they failed with every call succeeding (2.69 s
  against 2.5 s in an earlier session, and two of the four tests again in one full run here). They now assert the count, relative to the configured timeout, and keep
  only a lower bound, which load cannot break. Nothing retries.
- **Two real processes against one `oauth.db`.** `OAuthStorageTwoProcessTests` starts two processes
  (`OAuthStorageContender`, a test-support executable in no product), holds the write lock until both are
  ready, releases both onto it, and reads every row back from a third connection. With the busy timeout
  removed from the contender, the test fails. The second process is started through `ProcessRunner`
  (`bounded-io` refuses a bare `Process`), so the package gains one **test-only** dependency,
  `swift-process-kernel` `from: "1.1.0"`; no product names it.
- **RFC 9207 and §8.5** each have provider, client and cross-half tests, including the provider's redirect
  read by the client's check over the real handler.

#### Not changed here

- The README's wording about PAR, JAR and mTLS is the documentation pass's.
- The cryptography inventory: `quality-gate` only advises on it (it "never gates") and reports nothing
  for this package, so none is added.

#### Added

- **DPoP (RFC 9449) is finished, and off by default.** An authorization server that issues
  sender-constrained tokens, a resource entry point that enforces them, a client that obtains and
  uses them, and metadata that says so. Nothing changes for a deployment that does not ask:
  `OAuthServer.init(dpop:)` defaults to `DPoPPolicy.off`, under which a `DPoP` header at the token
  endpoint is ignored and every token is a `Bearer`.
  - **`DPoPPolicy`** (`.off`, `.optional`, `.required`; an optional `DPoPNonceProvider`; a bounded
    replay table, `maximumTrackedProofs`, 100,000 by default).
  - **Token endpoint.** `OAuthHTTPHandler.handleTokenRequest(body:authHeader:dpopHeaders:)`; the
    two-argument form forwards with no headers. The client authenticates first, then the proof is
    checked (method, URL, freshness, algorithm, nonce) and its identifier is recorded last. The
    authorization-code, refresh, `client_credentials` and device grants bind the access token to the
    proof's key and answer `token_type: DPoP`. A public client's refresh token is bound too and is
    checked before it is spent, so presenting a stolen one without the key cannot burn it or end its
    grant. A confidential client's refresh token is not bound. A client registered with
    `dpop_bound_access_tokens` is refused a token without a proof under any mode but `.off`.
    Token exchange (RFC 8693) still issues `Bearer` and still refuses a bound subject token.
  - **Resource entry point.** `OAuthHTTPHandler.validateAuthorizedRequest(authorization:dpopHeaders:method:url:acceptingAudiences:)`
    returns a `ResourceAccessDecision` with a `ResourceRefusal` (status, one `WWW-Authenticate`
    challenge per scheme with `algs`, and the `DPoP-Nonce` to send). It checks `ath`, the key
    binding in constant time, an optional resource nonce (`OAuthHTTPHandler.init(server:resourceNonces:)`),
    the audience and certificate-binding refusals of the `Bearer` path (now one shared helper), and
    records the proof's identifier last. `validateBearerToken` still refuses a bound token.
  - **Nonces.** `DPoPNonceProvider` and the stateless `HMACDPoPNonceProvider` (nothing stored per
    nonce). `DPoPProofError.useNonce(_:)`, wire code `use_dpop_nonce`, with a `DPoP-Nonce` header.
  - **Proofs.** `DPoPProof.accessTokenHash(_:)`, `create(accessToken:nonce:)`,
    `verify(accessToken:)`, `Verified.accessTokenHash` and `.nonce`, and a `jti` limit
    (`DPoPProof.maximumIdentifierLength`, 128 bytes). The replay table stores a SHA-256 digest of
    the `jti`, never the text the sender chose.
  - **Introspection** reports `cnf.jkt` and `token_type: DPoP` for a bound token
    (`IntrospectionResult.confirmation`, `.tokenType`). `SwiftOAuthIdentity` refuses such an answer
    (`OAuthIdentityRefusal.dpopBound`): it has no request to check a proof against, and honouring
    the token without one would turn it back into a bearer token.
  - **Metadata.** `dpop_signing_alg_values_supported` is advertised by the authorization server and
    the RFC 9728 document when DPoP is on; `dpop_bound_access_tokens_required` when it is required.
    Registration reads and echoes `dpop_bound_access_tokens` (`RegisteredClient`,
    `ClientRegistrationRequest`, `ClientRegistrationResponse`).
  - **Client.** `DPoPSession(signer:nonces:)`, `DPoPNonceCache`, `proof(method:url:accessToken:)`,
    `recordNonce`. `OAuthConnection(dpop:requireBinding:)` and `DeviceAuthorizationClient(dpop:)` send
    a proof on every token and refresh request, retry a `use_dpop_nonce` answer once, and remember
    nonces. `OAuthConnection.authorizedHeaders(method:url:)` presents the stored token in the scheme it
    was issued for. `StoredCredential.tokenType` (a credential stored before it existed reads as
    `Bearer`). `TokenTransport` gains `exchange(...dpopProof:)` returning `TokenEndpointAnswer`; its
    default refuses to send a proof it cannot carry, and `URLSessionTokenTransport` implements it.
  - **Storage.** Schema 13 (additive): `refresh_tokens.key_thumbprint`,
    `clients.dpop_bound_access_tokens`. `OAuthProviderStorage` gains
    `saveRefreshToken(...keyThumbprint:)`, `supportsDPoPBinding` and
    `claimProofIdentifier(_:expiresAt:maximumTracked:)`, each with a default. **The default save throws
    when given a binding; it does not drop it.** A store that cannot record one is refused with
    `server_error` before anything is stored. `RefreshTokenInfo.keyThumbprint` is new. The conformance
    suite gains `dpopBinding` and `proofTableIsBounded`.

- **Not supported: the `dpop_jkt` authorization request parameter (RFC 9449 section 10)**, which is
  optional in the RFC. A client that sends it is not refused and is not bound to by it; it binds at the
  token endpoint as any other. Stated here so the gap is a decision on the record and not a surprise.

#### Changed

- **Breaking, before the freeze.** `DPoPProofError` has a new case, `useNonce(_:)`; `DPoPProof.Failure`
  has two, `accessTokenHashMissing` and `accessTokenHashMismatch`; `OAuthIdentityRefusal` has one,
  `dpopBound`; `ConnectionError` has two, `tokenNotDPoPBound` and `dpopSessionRequired`;
  `ProviderStorageConformanceSuite.Requirement` has two. An exhaustive `switch` over any of them must
  handle the new cases. `DPoPProofError`'s documented "every case is `invalid_dpop_proof`" is no longer
  true of `useNonce`.
- `DPoPSession.authorizationHeaders(accessToken:method:url:)` now sends a proof carrying `ath`. A
  server that requires it refuses the old form.
- `OAuthStorage.currentSchemaVersion` is 13. A database at 13 is read unharmed by a build that expects 12.
- `DPoPProofError.challenge` now carries `algs`.
- `OAuthServer.redeemDeviceCode(_:clientId:)` gained a defaulted `dpopKeyThumbprint:`; `TokenRequest`
  gained a defaulted `dpopKeyThumbprint`.
- A public client that loses its DPoP key can no longer refresh a bound token and must sign in again.


## [1.0.0-beta.24] — 2026-12-12

SwiftIdentity is now `from: "1.0.0"`; no code change. It was the dual range `"0.11.0"..<"2.0.0"`
that beta.21 introduced so an application could resolve 1.0.0 beside this package. 1.0.0 is tagged,
so the 0.x half of the range goes: this package no longer resolves a SwiftIdentity below 1.0.0.

### Changed

- **`swift-identity` is `from: "1.0.0"`** (it was `"0.11.0"..<"2.0.0"`). Resolved against the real
  1.0.0 tag with no local override: swift-identity 1.0.0, SwiftSigning 1.0.0. `Package.resolved`
  moves with it, and a full `swift package update` also moved floated dependencies (swift-nio
  2.106.0, swift-nio-ssl 2.38.1, swift-certificates 1.22.0, swift-log 1.18.0, among others).
- `swift build` is clean and `swift test` passes 156 tests in 31 suites against exactly those pins.

## [1.0.0-beta.23] — 2026-12-12

`acceptingEarlierTokens` is now **off by default**. This is the flip beta.18 promised ("on by default
in this release and off by default in the next"); beta.19, beta.20, beta.21 and beta.22 shipped
without doing it, and beta.22 said so and left it on. This release does it and changes nothing else.

### Changed

- **`CompactJWS.verify` and `RequestObject.verify` default `acceptingEarlierTokens` to `false`**
  (it was `true`). A token with no `kid` is now refused with `SigningError.unknownKeyIdentifier`
  instead of being tried against every key of its algorithm, and a token whose `typ` is `JWT` or
  absent is refused with `CompactJWS.Failure.wrongType(expected:)`; only the explicit type
  (`oauth-authz-req+jwt` for a request object) is accepted. DPoP proofs are unaffected: they never
  accepted the earlier form.
- **A deployment whose clients still sign request objects without a `kid`, or with `typ` `JWT` or
  none, will now see refusals after upgrading.** Those clients must add a `kid` and the registered
  `typ`, or the host must pass `acceptingEarlierTokens: true`.

### Kept

- **`acceptingEarlierTokens: true` is the opt-in and remains.** It reads exactly the set it read
  before. Whether it is removed at promotion to 1.0.0 has not been decided, and this release does
  not decide it.

### Tests

- The default now refuses a token with no `kid`, an untyped token and a `JWT`-typed token, for both
  verifiers; `acceptingEarlierTokens: true` still accepts them. A modern token (a `kid`, the
  required type) verifies by default. Five existing tests built from hand-made, `kid`-less tokens
  to prove how a bad signature is refused now pass `acceptingEarlierTokens: true`, because the
  legacy path is what their fixtures are. No assertion was weakened. 910 tests.

## [1.0.0-beta.22] — 2026-12-11

Moves to SwiftSigning 1.0.0, which requires the caller to say what `typ` it expects when it verifies
a JWS. Two public error cases change shape and one comparison gets looser, which is why this is a
prerelease and not a patch.

### Changed

- **SwiftSigning is `from: "1.0.0"`** (it was `upToNextMinor(from: "0.3.0")`). 1.0.0 fixes its API.
- **The type check is SwiftSigning's.** `DPoPProof.verify` and `CompactJWS.verify` pass the type they
  require as `expectedType:`, and SwiftSigning refuses a token of another type after its signature has
  verified. The legacy form (`acceptingEarlierTokens`: a `typ` of `JWT` or none) is the same set it was,
  now expressed as `JWSTypeRequirement([required, .jwt], orUntyped: true)`.
- **`DPoPProof.Failure.wrongType(found:)` is now `wrongType`, and
  `CompactJWS.Failure.wrongType(expected:found:)` is now `wrongType(expected:)`.** The `typ` a token
  carried is no longer reported: it is text the sender chose. A caller that logged `found` loses it.
- **`application/dpop+jwt` and `DPoP+JWT` now verify as a DPoP proof**, and likewise for a request
  object's type. They were refused. RFC 7515 section 4.1.9 says a recipient treats a `typ` with no `/`
  as if `application/` were in front of it and compares media types without regard to case, and RFC
  9068 section 4 accepts both spellings. A strict-equality caller who wants the old behaviour has no
  option, and nothing in the standards supports one.

`acceptingEarlierTokens` is still on by default. beta.18 said the next release would turn it off and
three releases have not; this release does not either, so that a deployment that breaks can only be
this change.

## [1.0.0-beta.21] — 2026-12-11

SwiftIdentity range widened to admit 1.0.0; no code change. The dependency was `from: "0.11.0"`,
which SwiftPM reads as below 1.0.0, so an application could not resolve SwiftIdentity 1.0.0 beside
this package. It is now `"0.11.0"..<"2.0.0"`. SwiftIdentity 1.0.0 is a promotion of 0.16.0 with the
same behaviour and API.

## [1.0.0-beta.20] — 2026-12-09

Wording only; no behaviour changed. The tests that prove private-range addresses are refused now
say, line by line, why those literals are there. Documentation that quoted the cloud metadata
address now names the range in words, and the licence line in the README and changelog points at
`LICENSE` instead of repeating the notice.

## [1.0.0-beta.19] — 2026-12-09

Two issues fixed: the consent page is no longer cacheable or frameable (#4), and the clock passed
to `OAuthServer(now:)` is now the only source of time for issuance stamps and expiry (#3).

### Fixed

- **The consent page carries the device page's headers (#4).** The page returned by
  `OAuthHTTPHandler.handleAuthorizationRequest` held a single-use CSRF token and an Approve
  button, and was served with no `Cache-Control` and no framing protection. It now carries
  `Cache-Control: no-store`, `Pragma: no-cache`, `X-Frame-Options: DENY` and
  `Content-Security-Policy: frame-ancestors 'none'`, from one definition the device verification
  pages (entry, confirmation and the error re-renders) share. The consent flow's error answers
  are JSON, not pages, and are unchanged. A host that needs the page framed must now say so by
  changing the response it forwards.
- **`OAuthServer(now:)` governs token issuance and expiry (#3).** Access-token `iat` and `exp`,
  refresh-token expiry, authorization-code expiry, CSRF-token and pushed-request expiry, and the
  DPoP acceptance window now read the injected clock instead of `Date()`. Before, a server whose
  clock was far from real time stamped tokens with real time, and judged a freshly issued refresh
  token against a stamp taken from a different clock, so with the clock ahead of real time a new
  refresh token was refused with `invalid_grant` on its first use. `verifyDPoPProof(_:method:url:now:)`
  takes `now: Date?` and reads the server's clock when it is `nil` (a caller passing a `Date`
  compiles unchanged).

### Added

- **Storage requirements that carry the clock.** `OAuthProviderStorage` gains
  `generateCSRFToken(clientId:redirectUri:expiresIn:now:)`,
  `validateCSRFToken(token:clientId:redirectUri:now:)`,
  `saveAccessToken(…grantId:issuedAt:)`, `validateAccessToken(token:now:)`,
  `introspectAccessToken(token:now:)`, `saveRefreshToken(…grantId:issuedAt:)`,
  `getRefreshTokenInfo(token:now:)` and `consumePushedRequest(requestURI:clientId:now:)`.
  `OAuthStorage` and `InMemoryOAuthStorage` implement all of them, and
  `AuthorizationCode.isExpired(at:)` joins `isExpired`.
- **Not breaking.** Each new requirement has a default implementation that ignores the clock and
  calls the original requirement, so a store written against beta.18 compiles unchanged. It then
  keeps the wall clock for those decisions. An implementer who wants the server's clock to govern
  must implement the eight requirements above: stamp `issuedAt` as the token's creation time (what
  introspection reports as `iat`), and compare expiry with `now` instead of `Date()`.
  `SwiftOAuthProviderConformance` does not yet check this.

## [1.0.0-beta.18] — 2026-12-08

Two changes, both breaking: DPoP proofs and request objects now sign and verify through
[SwiftSigning](https://github.com/jpurnell/SwiftSigning)'s JOSE mapping, and (already on `main`,
never tagged) ES256 was replaced by ES384. A consumer upgrading from beta.17 gets both at once.

### Breaking: signing and verification moved to SwiftSigning

This package no longer has a JWS implementation. The header, base64url, the signing input, the
signature encodings and the JWK thumbprint are SwiftSigning's; what is left here is policy.

- **A new dependency, and a higher swift-crypto floor.** `SwiftSigning` `0.3.x`
  (`.upToNextMinor(from: "0.3.0")`), which brings `SwiftSecureFileStore` into the resolved graph
  (not linked by this package) and requires **swift-crypto 5.2.0** (it was 5.1.2). A consumer that
  builds keys or key rings names the `SwiftSigning` and `SwiftSigningCrypto` products in its own
  manifest.
- **Public signatures that took `P384.Signing` keys take SwiftSigning's types.**

  | Was | Is |
  |---|---|
  | `CompactJWS.sign(payload:using: P384.Signing.PrivateKey, header: Data?)` | `CompactJWS.sign(payload:using: any JWSSigner, type: String)`. The header is no longer the caller's to supply |
  | `CompactJWS.verify(_:using: P384.Signing.PublicKey)` | `CompactJWS.verify(_:using: KeyRing, type:acceptingEarlierTokens:now:)` |
  | `DPoPProof.create(method:url:using: P384.Signing.PrivateKey, …)` (both overloads) | `using: any JWSSigner` |
  | `DPoPProof.thumbprint(of: P384.Signing.PublicKey) -> String` | `thumbprint(of: PublicKeyRecord) throws(SigningError) -> String` |
  | `RequestObject.verify(_:clientId:issuer:using: P384.Signing.PublicKey)` | `using: KeyRing, acceptingEarlierTokens:now:`: a client can hold two keys |
  | `DPoPSession()` | `try DPoPSession()`: it throws |
  | `DPoPSession(key: P384.Signing.PrivateKey)` | `try DPoPSession(signer: any JWSSigner)` |

  For a stored P-384 key the change is `ECDSAP384Signer(rawScalar: key.rawRepresentation)`; its
  `publicKey` is the `PublicKeyRecord` a `KeyRing` holds.
- **Removed:** `CompactJWS.unverifiedHeader(_:)`, and every case of `CompactJWS.Failure` that
  existed (`malformed`, `unsupportedAlgorithm`, `invalidEncoding`, `signatureRejected`).
  `DPoPProof.Failure.malformedHeader` is removed.
- **Error types changed.** Signature-layer refusals are SwiftSigning's `SigningError`:

  | Was | Is |
  |---|---|
  | `CompactJWS.Failure.malformed`, `.invalidEncoding`; `DPoPProof.Failure.malformedHeader` for a header that is not a JSON object | `SigningError.malformedJWS` |
  | `CompactJWS.Failure.signatureRejected` | `SigningError.invalidSignature` |
  | `CompactJWS.Failure.unsupportedAlgorithm("ES256")` | `SigningError.algorithmNotAllowed(.ecdsaP256SHA256)` |
  | `CompactJWS.Failure.unsupportedAlgorithm("none")`, `("HS256")`, `(nil)` for a header with no `alg` | `SigningError.unrecognizedAlgorithm`, which carries no name |
  | `CompactJWS.Failure.unsupportedAlgorithm(nil)` for a header that is not JSON | `SigningError.malformedJWS` |
  | `DPoPProof.Failure.malformedHeader` for a `typ` other than `dpop+jwt` | `DPoPProof.Failure.wrongType(found:)` |
  | `DPoPProof.Failure.missingKey` for a P-256 JWK under an `ES384` header | `SigningError.algorithmKeyMismatch`: the key is read as what it is |

  `DPoPProof.Failure.missingKey` is still what a proof with no `jwk`, or one that is not a usable
  public key, gets. `OAuthServer.verifyDPoPProof` still wraps everything as
  `DPoPProofError.invalidProof` with wire code `invalid_dpop_proof`, and its description names a
  refused algorithm by its JOSE name (`ES256`).
- **Header bytes changed, in tokens this package writes.** A DPoP proof's header is now
  `{"alg":"ES384","typ":"dpop+jwt","jwk":{…}}`; it was `{"typ":"dpop+jwt","alg":"ES384","jwk":{…}}`.
  RFC 9449 fixes no order. A token of our own (`CompactJWS.sign`) now carries a `kid`, the
  signer's derived key ID: `{"alg":"ES384","typ":"…","kid":"es384:…"}`; it was
  `{"alg":"ES384","typ":"JWT"}`. Signatures, the canonical JWK and the `jkt` thumbprint are
  unchanged, and a token or proof made by beta.17's `main` verifies unchanged.
- **Stricter decoding.** Base64url that is not canonical is refused in every segment: padding
  (`=`), the standard alphabet (`+`, `/`), whitespace, loose trailing bits. This package used to
  restore padding and accept the standard alphabet. A header that repeats a member name, and any
  `crit`, are refused. A client that pads its tokens stops working.
- **The token type is enforced.** A DPoP proof must carry `typ` `dpop+jwt` (RFC 9449 §4.2), as
  before, and a wrong type now has its own error. A request object must carry
  `oauth-authz-req+jwt`, the type RFC 9101 §10.8 recommends and §9.4.1 registers. RFC 9101 does
  not *require* a `typ`, and says requiring one "will break most existing deployments", so an
  untyped object or one typed `JWT` is still accepted while `acceptingEarlierTokens` is on (see
  below). Any other type, a DPoP proof's included, is always refused with
  `CompactJWS.Failure.wrongType(expected:found:)`.
- **ES384 has an end date: 8 June 2027** (`CompactJWS.es384RemovalDate`). ES384 is an interim
  algorithm and SwiftSigning will not build a policy that allows one without a date. From 9 June
  2027 UTC an ES384 proof or request object is refused with
  `SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)`, and metadata stops advertising it. A
  deployment must be signing with ML-DSA-87, or running a release that moves the date, before
  then. This package's own tests that sign ES384 against the real clock will fail from that day.

### Deprecated in behaviour: tokens without a key identifier or an explicit type

`CompactJWS.verify` and `RequestObject.verify` take `acceptingEarlierTokens`, **on by default in
this release and off by default in the next.** While it is on, a token with no `kid` is tried
against every key of its algorithm in the ring, and a `typ` of `JWT` or none is accepted: the
form this package wrote through beta.17, and the form clients without explicit typing still
write. Pass `false` now to require a `kid` (`SigningError.unknownKeyIdentifier` otherwise) and
the explicit type. DPoP proofs are unaffected: they name their key by embedding it.

### Added
- **ML-DSA-87 is accepted where this process can verify it** (RFC 9964: `alg` `ML-DSA-87`, key
  type `AKP`), for DPoP proofs and request objects. Where it cannot be verified (an Apple
  operating system before 26, in a build without SwiftSigning's backport) such a token is refused
  with `SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)`; nothing is substituted.
- **The signing algorithm is the caller's choice of signer.** This package signs ES384 unless a
  host passes another `JWSSigner`: `DPoPSession(signer: MLDSA87Signer.generate())`,
  `CompactJWS.sign(payload:using:type:)`. An ML-DSA-87 proof is about 11 KB.
- `CompactJWS.policy`, `CompactJWS.es384RemovalDate`, `CompactJWS.verifiableAlgorithms(now:)`,
  `CompactJWS.makeSigner()`, `CompactJWS.genericType`, `DPoPProof.type`, `RequestObject.type`.
- `RequestObject.verify` takes `now`, so `exp` is judged at a given time and not at the clock.
- **Metadata.** `dpop_signing_alg_values_supported` is exactly what this process verifies today:
  `["ML-DSA-87", "ES384"]` where ML-DSA is available, `["ES384"]` where it is not, and without
  `ES384` after its removal date.

### Tests for the move
- Every existing test passes. The assertions that changed are the ones naming an error type or
  an internal that no longer exists; each is listed in the table above. The two recorded ES384
  tokens and the thumbprint in `ES384KnownAnswerTests` verify unchanged.
- New known answers made with the OpenSSL 4.1.0 command line
  (`Tests/Fixtures/make-known-answers.sh`): an ML-DSA-87 DPoP proof with its AKP key embedded
  and that key's thumbprint, an ML-DSA-87 request object, and a typed ES384 request object with
  a derived `kid`.
- New tests: a wrong `typ` refused for both token kinds; a token with no `kid` accepted only
  with the parameter on; padded and standard-alphabet base64url refused; the removal date; the
  header bytes; the metadata value by platform and date; two live keys for one client.

### Not verified
- **Linux.** SwiftSigning has not been built or tested on Linux, and this package's CI is a Linux
  build. This release was built and tested on macOS only; the first CI run on the branch is the
  first evidence either way.

### Breaking: ES256 replaced by ES384 (the earlier half of this release)

This change was on `main`, untagged, before the move to SwiftSigning above. It is kept as written,
with a note where the later change overtook it.

- **ES256 replaced by ES384.** The package's own JOSE signatures (DPoP proofs, RFC 9449, and request objects, RFC 9101) are now ECDSA over P-384 with SHA-384. It is still one algorithm and only one: ES256 is not kept as a fallback, and a verifier refuses it.
  - **Source-breaking.** Every public signature that took a P-256 key takes a P-384 key: `CompactJWS.sign(payload:using:header:)` and `CompactJWS.verify(_:using:)`, both `DPoPProof.create` overloads, `DPoPProof.thumbprint(of:)`, `DPoPSession.init(key:)`, and `RequestObject.verify(_:clientId:issuer:using:)`. A caller passing `P256.Signing` keys stops compiling; the fix is a `P384.Signing` key. `DPoPSession()` generates a P-384 key. **Overtaken in this release:** those same signatures now take SwiftSigning's types, not `P384.Signing` keys; see the first section.
  - **Wire-breaking.** A header's `alg` is `ES384`; a DPoP proof's `jwk` has `crv` `P-384` with 48-byte `x` and `y`; a signature is 96 bytes of `r || s` (it was 64). A token or proof made by an earlier version of this package, or by any ES256 client, no longer verifies.
  - **How ES256 is refused.** `CompactJWS.verify` throws `CompactJWS.Failure.unsupportedAlgorithm("ES256")`, as it does for any other algorithm; `RequestObject.verify` passes that on. `DPoPProof.verify` now throws the same error for a proof whose header declares another algorithm, checked before the key is read, so an ES256 proof is reported as the wrong algorithm and not as `DPoPProof.Failure.missingKey` (which is still what a P-256 JWK under an `ES384` header gets). `OAuthServer.verifyDPoPProof` wraps it as `DPoPProofError.invalidProof`, wire code `invalid_dpop_proof`, with the algorithm named in the description. **Overtaken in this release:** the error types are now SwiftSigning's (`SigningError.algorithmNotAllowed(.ecdsaP256SHA256)`), and a P-256 JWK under an `ES384` header is `SigningError.algorithmKeyMismatch`; the description still names `ES256`.
  - **Metadata.** `dpop_signing_alg_values_supported` is `["ES384"]` for a deployment that sets `honoursDPoPProofs` (it was `["ES256"]`). **Overtaken in this release:** it is now what the process verifies, `["ML-DSA-87", "ES384"]` where ML-DSA is available.
  - **Thumbprints change with the key.** A DPoP key thumbprint (`cnf.jkt`) is computed over the P-384 JWK, so it differs from any thumbprint of a P-256 key. A stored access token bound to a P-256 key's thumbprint cannot be presented with a proof this version accepts.

### Added with the ES384 change
- `CompactJWS.algorithm` (`"ES384"`). It is now the name of what this package signs with by default; the metadata document reads `CompactJWS.verifiableAlgorithms()`.

### Unchanged, because a standard fixes it
- The JWK thumbprint is still SHA-256 over the canonical JWK: RFC 9449 §6.1 defines `jkt` as the JWK SHA-256 Thumbprint of RFC 7638.
- PKCE `S256` (RFC 7636 §4.2), the mTLS certificate thumbprint `x5t#S256` (RFC 8705 §3.1), and the SHA-256 digests under which tokens, client secrets and user codes are stored are untouched.

### Tests for the ES384 change
- Known answers from outside the package: an ES384 JWS and an ES384 DPoP proof signed with OpenSSL under the P-384 key of RFC 6979 appendix A.2.6, and that key's RFC 7638 thumbprint computed independently. Refusal tests for a genuine ES256 token, request object and DPoP proof, a P-256 JWK, and a 64-byte signature.

## [1.0.0-beta.17] — 2026-11-27


### Fixed
- **Two processes sharing one `oauth.db` no longer fail when their writes meet.** `OAuthStorage` opened its connection with SQLite's defaults: no busy timeout, so a statement that met another connection's lock failed at once with `SQLITE_BUSY` ("database is locked"). Three symptoms followed, all silent (nothing was logged): `POST /register` answered `400 invalid_request` (the handler's catch-all), `GET /authorize` answered `500 server_error`, and a freshly registered client could be answered `401 invalid_client`, because every read did `guard sqlite3_step(stmt) == SQLITE_ROW else { return nil }`, which read a busy step as "no such row". Every connection now sets `sqlite3_busy_timeout` (default 5 s) before it touches the file.
- **A lock still held after the timeout is `503 temporarily_unavailable`, with `Retry-After: 5`, and is logged** (`os.Logger`, category `OAuthStorage` and `OAuthHTTPHandler`, `error` level; Apple platforms only, like the rest of this package's logging). `storageFailure` maps `SQLITE_BUSY`/`SQLITE_LOCKED` to `OAuthError.temporarilyUnavailable`; every other SQLite failure stays `OAuthStorageError.databaseError`, now carrying SQLite's own message. A step that is neither a row nor done now throws instead of reading as an absent row. The consent POST's CSRF and client checks pass a busy database through as 503 instead of `invalid_request` / `server_error`.

- **A valid bearer token is no longer refused as `401` while the database is locked.** Found in a real two-process run: `OAuthHTTPHandler.validateBearerToken` turned every storage failure, a held lock included, into `.invalid`, so a valid token got `401 Unauthorized` for as long as the other process held the lock, and a client that reads 401 as "re-authenticate" loops. A busy store is now the new `TokenValidationResult.temporarilyUnavailable(retryAfter:)`; every other storage failure stays `.invalid` (as it was: it fails closed, and unlike a lock it is not known to clear on retry), and is now logged at error level. `OAuthHTTPHandler.temporarilyUnavailableResponse(retryAfter:)` builds the `503` (`Retry-After`, `temporarily_unavailable` body, logged at error level) for a resource server to send. Red first: `project/summaries/2026-11-27_red_busy_validation_and_stacking.txt` shows `got .invalid(reason: "Token validation failed")`.
- **Device verification no longer turns a busy database into `500` or a "wrong code" page.** The CSRF check and the page's own CSRF issue answered `500 server_error`, and the approve/confirm/deny step rendered a busy store as a `400` "that code is not valid" page. All three now answer `503` with `Retry-After`.
- **N concurrent calls no longer take N times the timeout.** `OAuthStorage` is an actor whose methods are synchronous, so concurrent calls run one after another, each blocking in `sqlite3_step` for the whole busy timeout when another connection held the lock (measured on a 20 s lock: 5.15, 10.28, 15.41, 20.57 s for the 1st to 4th request, longer than any client or proxy waits). The connection now uses a shared wait budget (`sqlite3_busy_handler`) instead of `sqlite3_busy_timeout`: the first call to meet the lock waits at most `busyTimeout`; once that wait has expired the calls queued behind it, and any that meet the lock for `min(busyTimeout, 1 s)` after, fail at once as `temporarilyUnavailable`; the next call after that starts a fresh wait. A call that meets no lock never reaches the handler, so an uncontended workload is unchanged. Red first: 4 concurrent calls against a 1 s timeout took 4.54 s (same file); with the fix they fail together in about 1 s. Mutation evidence: `project/summaries/2026-11-27_mutation_busy_validation_and_stacking.txt`.

### Changed
- **`OAuthStorage.defaultBusyTimeout` is 2 s (was 5 s in this unreleased candidate; no tagged release shipped 5).** The measured write windows on the deployments are milliseconds, so 2 s is generous, and a 5 s wait outlasts typical client and proxy timeouts. `busyTimeout:` still sets any value; `0` still fails immediately.

### Breaking (narrowly)
- **`TokenValidationResult` has a new case, `.temporarilyUnavailable(retryAfter: Int)`.** A consumer that switches over it exhaustively (without `default`) stops compiling. The fix is one line: add `case .temporarilyUnavailable(let retryAfter):` and answer `503` with `Retry-After: \(retryAfter)` (`OAuthHTTPHandler.temporarilyUnavailableResponse(retryAfter:)` builds it). Every other case keeps its meaning; `isValid` is `false` for the new one. A consumer that only matches `.valid` (`if case .valid`) compiles unchanged but, until it handles the new case, still answers 401 for a locked store. Accepted pre-1.0 by the owner. Known exhaustive switches: a host application `BearerGuard`, a push-notification service `HubOAuth.authenticate`.

### Added
- **`OAuthStorage.init(path:schemaVersion:busyTimeout:journalMode:)`**, `OAuthStorage.defaultBusyTimeout` (2 s), and `OAuthStorage.JournalMode` (`.unchanged`, `.wal`). **Additive and source-compatible:** both new parameters default, and an existing call compiles unchanged.
- **`.wal` is opt-in. Existing deployments get the busy timeout and nothing else unless they pass `journalMode: .wal`.** WAL changes the database file persistently, adds `-wal`/`-shm` files, and needs every process on one host and a local filesystem; the default leaves the file's journal mode exactly as it is.
- `Retry-After` on every `temporarily_unavailable` response from `OAuthHTTPHandler`.

### Not covered
- Other storage failures (not a lock) during bearer validation still read as `.invalid`; `OAuthHTTPHandler.handleRegistrationRequest`'s catch-all still answers `400 invalid_request` for a non-lock `OAuthStorageError`. Unchanged behaviour, listed so it is not mistaken for fixed.
- `OAuthServer.verifyDPoPProof` throws `OAuthError.temporarilyUnavailable` for a busy store (it does not turn it into `DPoPProofError`); a caller that catches `DPoPProofError` only must let it propagate to a 503.
- The calls queued behind a failed wait fail even if the lock was released a moment before they ran (for `min(busyTimeout, 1 s)` after the wait expired). That is the price of not stacking waits; retrying after `Retry-After` succeeds.
- Tests hold the lock with a second connection in one process; a two-process run against a real deployment was not done.

## [1.0.0-beta.16] — 2026-11-24

### Added
- **`ConsentSignIn.passkey`: the consent page can offer a passkey beside the typed secret.** For `a host application`'s owner sign-in (and any host with a passkey ceremony, such as `a passkey package`). A host passes a `PasskeyPrompt` (the path of its passkey routes, the path of its passkey library script, and the path it serves `ConsentPasskeyScript` at); the page then renders an *Approve with a passkey* button and a hidden `passkey_assertion` field inside the form, and loads those two scripts as files (no inline script, so a `script-src 'self'` policy is enough). The block is hidden until the page's script finds WebAuthn, so a browser without it shows only the secret field, which stays as the fallback and the recovery. Pressing the button runs the library's `SwiftPasskey.approve`, puts the assertion in the hidden field, adds `action=approve` and submits; a cancelled or refused ceremony is said on the page and leaves the form as it was.
- **`ConsentPasskeyBinding.make(clientID:redirectURI:csrfToken:)`**: what an approval is bound to. The page puts it on the button and the script asks for a challenge bound to it; the host's approver computes it again from the submitted `client_id`, `redirect_uri` and `csrf_token`, and the ceremony accepts the assertion only if they are equal, so an assertion for one consent cannot approve another. Fixed length (`oauth-consent:v1:` and a SHA-256 over length-prefixed parts), so a long client URL cannot exceed the passkey routes' limit and no choice of parts runs into another's.
- **`ConsentPasskeyScript.source` and `.integrity`**: the page's own script, verbatim, for a host to serve. It reads nothing but the passkey block, stores and logs nothing and makes no request itself. Tested in JavaScriptCore against a faked DOM (show only with WebAuthn, the click, a refused and a cancelled ceremony, no double click).
- **Additive and source-compatible:** the new initializer parameter defaults to `nil`, and without it the page is byte-for-byte what it was (the passkey style rules are only emitted with a prompt). 11 tests.

## [1.0.0-beta.15] — 2026-11-23

### Changed
- **swift-crypto minimum is now 5.1.2** (`from: "5.1.2"`; was `from: "3.0.0"`, which allowed only 3.x), and **swift-identity's minimum is now 0.11.0** (was 0.7.1), the first release that allows swift-crypto 5. A crypto release is usually a security fix, so the owner's rule is to stay current. **A package that depends on swift-oauth 1.0.0-beta.15 must itself allow swift-crypto 5.1.2 or later.** No source or public API change; the tests pass on 5.1.2.

## [1.0.0-beta.14] — 2026-11-23

### Added
- **`ConsentSignIn.username`: a password manager can save and fill the owner secret.** A password manager keys a saved credential on a username
  and a password in the same form; the consent page had only a password field, so none offered to save the secret or filled it later, and the
  person had to fetch it from wherever it was kept. When a host passes a `username`, the page now renders it read-only (`autocomplete="username"`,
  field name `ConsentSignIn.usernameFieldName` = `owner_username`) ahead of the secret field, inside the same form. It is not required, so Deny
  still needs nothing typed, and it is escaped like every other host string. **Additive and source-compatible:** the new initializer parameter
  defaults to `nil`, and with no username the page is byte-for-byte what it was. The form now carries `owner_username` when a host sets it; a host
  must not read it (who is approving is the host's configuration, never a form field).

## [1.0.0-beta.13] — 2026-11-21

**The consent page can ask the approver to sign in on the page itself. Additive; nothing changes for a deployment that does not use it.**

### Added
- **`ConsentSignIn` and `OAuthHTTPHandler.handleAuthorizationRequest(queryParams:signIn:)`: a labelled secret field on the consent page.** A
  deployment that has to know who approved can now ask on the page, with a label, a one-line hint and, after a wrong attempt, an error. The host
  reads the answer from the consent form under `ConsentSignIn.fieldName` (`owner_secret`) and checks it itself; **this library never sees,
  stores or validates it**. Everything in the type is plain text and is escaped; a host passes words, never markup. The Deny button carries
  `formnovalidate`, so declining never needs the secret. **Why:** SwiftMCPServer 5.7.x gated consent behind an HTTP Basic challenge, which a
  browser shows as a bare credential dialog that says nothing about what is being approved. `signIn` defaults to `nil` and `ConsentPage.init`
  gains the same defaulted parameter, so existing callers compile and render exactly as before.
- 7 tests (`ConsentSignInTests`), including a mutation check that the deny test fails without `formnovalidate`. 819 tests.

## [1.0.0-beta.12] — 2026-11-21

**A fix for fresh Claude Code sign-ins against beta.11, and an opt-in refresh grace window. Schema moves to 12 (additive). Nothing changes for a deployment that sets nothing, except that a native client may now register `http://localhost`.**

### Fixed
- **A native client could not register `http://localhost:<port>/callback`, which is what Claude Code registers.** `1.0.0-beta.11` refused it
  with `400 invalid_client_metadata` ("a native client may use http only with a loopback IP literal ... not localhost"). The rule was written from
  RFC 8252 §7.3 and §8.3, but §8.3 says `localhost` is NOT RECOMMENDED, not forbidden, and refusing it locked out real clients. **Found
  2026-11-21 when clearing authentication in Claude Code forced a fresh registration against a server on beta.11 and got `400`**: a client that
  already held a registered client id kept working (it refreshes tokens without registering), so the defect stayed hidden until someone started over.
  A native client may now register `http://localhost...` (exactly `localhost`, any case; `localhost.example.com` and `notlocalhost` stay refused).
  **Matching is unchanged**: `localhost` is still an exact match, port included, and is not port-flexible like `127.0.0.1` and `[::1]`.
  `RedirectURIMatcherTests` pinned the old behaviour (`localhost` in `nativeRefused`); that expectation moved to `nativeAcceptable` on purpose.
  Affects every server built on beta.11 for **fresh** registrations; existing clients are unaffected.

**Schema moves to 12 (additive); a refresh grace window, off by default.** Nothing changes for a deployment that sets nothing.

### Added
- **`OAuthServer(rotationGracePeriod:)`: a retry after a lost refresh response is answered, not revoked.** Under `.rotating` a refresh spends
  the presented token, and a client that never received the response and retries presents a spent token, which revokes its whole grant
  (RFC 9700 §4.14.2). With a period above 0, a spent token is answered with a fresh pair when **all** of: it was spent no more than the
  period ago (measured from the *first* spend; the window does not slide), by the client it was issued to, and its successor has never been
  presented (so the client demonstrably did not receive the first response). The successor it supersedes is **spent**, so presenting that
  one later is a replay and ends the grant; a thief who wins the race therefore cannot keep the grant quietly. Exactly one refresh token
  of a grant is live after any number of retries. Default `0` is off and is exactly beta.11 behaviour; negative and NaN are 0; above
  `OAuthServer.maximumRotationGracePeriod` (300 s) is held to it; ignored under `.reusable`. **Not in RFC 9700**: it trades a bounded
  window in which a stolen spent token can be used for fewer users signed out by a lost response. The period to recommend is not chosen
  yet; see `project/plans/proposals/2026-11-20_RefreshGraceWindow.md` §4, where it is to be measured against real clients.
- **`OAuthProviderStorage.rotateRefreshToken(token:clientId:defaultGrantId:successor:gracePeriod:now:)`** and
  `RefreshTokenClaim.regranted(_:)`. The store spends the token **and saves the successor in one step**, which also closes a gap beta.11
  had: a crash between spending and saving left a token spent with no successor. A protocol-extension default ignores the period and does
  claim-then-save, so a store written before this keeps beta.11 behaviour; the conformance suite, however, now requires the grace rules
  (`rotationStoresSuccessor`, `rotationGraceWindow`), so a store that has not implemented them reports as non-conformant.

### Changed
- **Schema 11 to 12**: `refresh_tokens.replaced_by`, nullable. Unlike 8 to 11 it is additive: a build that expects 11 opens a 12 database
  and reads its rows, so rolling back is a binary swap. Every existing row is NULL, and **a token spent before this version is never
  regranted**, even inside the window, because nothing recorded which token replaced it.
- `OAuthServer` now judges refresh rotation by its injected clock (`now:`), as the device grant already did, so the window is testable.
- `SchemaElevenMigrationTests` is pinned to `schemaVersion: 11`; its assertion that a reopened database reads `user_version == 11` was
  about the 10-to-11 step, and the default has moved on. `SchemaTwelveMigrationTests` covers the step after it.

## [1.0.0-beta.11] — 2026-11-13

**Behaviour changes for every consumer: refresh tokens rotate by default, and the schema moves to 11 (one way).** Read *Changed*
below before bumping; a client that reuses its first refresh token is refused from its second refresh.

The README has said since the first release that provider storage is a protocol with an in-memory
implementation and a conformance suite. It was not: `OAuthServer` took the concrete SQLite
`OAuthStorage`. It is now what the README says. The schema moves from 10 to **11**, one way (no
downgrade is provided or tested; a build expecting 10 will not be told to open an 11).

### Added
- **An RFC 7009 revocation endpoint on the provider.** `OAuthHTTPHandler.handleRevocationRequest(body:authHeader:)`, which a deployment routes
  at the path in `ServedCapabilities.revocation` (accepted and never read until now). The client authenticates first (§2.1), so an
  unauthenticated confidential client learns nothing about a token; a public client names itself with `client_id`. A valid, unknown,
  expired or already revoked token answers `200` with an empty body (§2.2: "invalid tokens do not cause an error response"). **A live token
  issued to another client is refused** with `400 invalid_grant` and nothing is revoked (§2.1: "If this validation fails, the request is
  refused and the client is informed of the error"; §2.2.1 defers to RFC 6749 §5.2, whose `invalid_grant` covers a grant "issued to
  another client"); a missing `token` is `invalid_request`; a
  storage failure is `503` with `Retry-After` (§2.2.1). `token_type_hint` is a hint (§2.1: the server extends its search) and an
  unrecognised one is ignored, so `unsupported_token_type` is never sent: both kinds are revoked. Revoking a refresh token also revokes
  the access tokens, and the other refresh tokens, of its **grant** (§2.1 SHOULD); revoking an access token leaves its refresh token (§2.1
  "may"). New: `OAuthServer.revoke(token:tokenTypeHint:authenticatedClientId:)`, and on `OAuthProviderStorage` (both stores and the
  conformance suite) `revokeRefreshToken(token:clientId:)` and `revokeGrant(grantId:)`.
  `ServerMetadata` gains `revocation_endpoint` and `revocation_endpoint_auth_methods_supported`, present exactly when the deployment
  declares `served.revocation`.
- **`OAuthProviderStorage.claimRefreshToken(token:clientId:defaultGrantId:now:) -> RefreshTokenClaim`**, the atomic spend that rotation
  needs: `.claimed(RefreshTokenInfo)` for exactly one of any number of concurrent callers, `.replayed(grantId:)` for a token already
  spent (the row is kept, marked `rotated_at`, not deleted, so a replay can be told from an unknown token), and `.unusable` for an
  unknown, expired, revoked or foreign one. A token with no grant is given `defaultGrantId` when claimed, so a token migrated from
  before schema 11 rotates into a grant and its replay reaches its successors. `getRefreshTokenInfo` returns `nil` for a spent token.
  `RefreshTokenRotationPolicy` (`.rotating`, `.reusable`). The conformance suite is now 31 requirements.
- **Grants.** Schema 11 adds `grant_id` to `access_tokens` and `refresh_tokens` (and `rotated_at` to `refresh_tokens`). Every token a code or an approved device code produces
  carries the grant, and so does every token refreshed from them. `RefreshTokenInfo` gains `grantId` and a public initializer, so a store
  written elsewhere can return one. **Existing rows migrate with a `NULL` grant**: nothing was recorded for them, and linking them by
  guesswork (same client and subject) could end a session other than the compromised one. They revoke one at a time, as before.
  `client_credentials` tokens and token-exchange outputs also have no grant.
- **`OAuthServer.revokeAllTokens(forSubject:) -> Int`**, and `OAuthProviderStorage.revokeAllTokens(forSubject:)`,
  on both stores and in the conformance suite (a requirement each in the conformance suite). Ends every access and refresh token a user holds on every client,
  and also their authorization codes not yet spent and device codes they approved and the device has not redeemed, so a disabled user's
  pending grant cannot mint fresh tokens afterwards. Returns how many credentials were ended (zero for an unknown subject and for a second
  call). Token-exchange outputs carry the subject token's subject, so they are covered; a `client_credentials` token's subject is its
  client id, so revoking that subject revokes the client's tokens, by design. **Rows with a `NULL` subject are not reachable** (pre-schema-9
  rows, grants made without a subject, and pending device codes, which name nobody until answered): revoke those by client. Schema 11 adds
  an index on each `subject` column (`access_tokens`, `refresh_tokens`, `authorization_codes`, `device_codes`).
- **`OAuthServer(requireSubject:)`**, default `false`. With `true`, a grant that names nobody is refused with `server_error`:
  `handleAuthorizationRequest(_:subject:)` refuses a `nil`, empty or blank subject, and `approveDeviceCode(userCode:subject:)` an empty or
  blank one (a refused approval records nothing, so the right user can still approve the same code). For a deployment with user accounts,
  so it cannot mint a token no per-user check or revocation can reach. No default subject is invented: a shared one would make revoking it
  end every unattributed token at once. `client_credentials` (whose subject is the client) and tokens already stored with no subject are
  untouched, and a server built without the argument behaves exactly as before.
- **`OAuthProviderStorage`**, a `Sendable` protocol of `async throws` requirements: exactly the operations `OAuthServer` performs (24 when it first
  shipped, 28 now: `revokeAllTokens(forSubject:)`, `revokeRefreshToken(token:clientId:)`, `revokeGrant(grantId:)`, `claimRefreshToken(...)` were added) (clients, authorization codes, CSRF tokens, access and refresh
  tokens, introspection, revocation, device codes, pushed requests), with `OAuthStorage`'s names
  and labels. `OAuthStorage` conforms by declaration. Its other public methods (cleanup, schema
  inspection) stay the SQLite store's own. (The DPoP proof-identifier operations, below, joined the protocol afterwards.)
- **`InMemoryOAuthStorage`**, an actor implementing it, for tests and single-process use. Not
  durable. Credentials are held under the same SHA-256 digests as the SQLite store, and expiry and
  single-use follow the same rules.
- **`SwiftOAuthProviderConformance`**, a new library product: `ProviderStorageConformanceSuite`,
  31 requirements (26 when it first shipped), each preceded by a positive control so a store that refuses everything is
  reported inconclusive rather than passing. Run against both shipped stores in this package's
  tests, and available to run against a store of your own.

- **DPoP replay protection is now reachable from the server.** `claimProofIdentifier(_:expiresAt:)` and
  `sweepExpiredProofIdentifiers(now:)` are `OAuthProviderStorage` requirements (the first with the SQLite
  method's name and labels), implemented by `InMemoryOAuthStorage`, with two new conformance requirements
  (a `jti` is claimed once and again only after its window is swept; concurrent claims have exactly one
  winner). `OAuthServer.verifyDPoPProof(_:method:url:now:)` runs `DPoPProof.verify`, then claims the `jti`
  until `iat` plus `DPoPProof.acceptableClockSkew`, and throws `DPoPProofError` (`errorCode`
  `invalid_dpop_proof`, RFC 9449 §5 and §7.1, with a `DPoP` `WWW-Authenticate` challenge for resources) for a
  bad proof or a replay. A proof refused by an earlier check does not spend its `jti`. `OAuthStorage` gained
  `sweepExpiredProofIdentifiers(now:)`.

- **`RedirectURIMatcher`** (RFC 8252). `matches(registered:presented:)` is now the comparison at both places the
  server checks a redirect URI (`handleAuthorizationRequest` and `validateAuthorizationRequest`). It is an exact
  match, except that for a registered `http` URI whose host is the IP literal `127.0.0.1` or `[::1]` the port is
  ignored (§7.3, §8.4) and scheme, host, path and query must still be equal. `localhost` is not a loopback literal
  (§8.3) and stays an exact match; the two literals do not match each other. A native app on an ephemeral port can
  now be honoured against a registration of `http://127.0.0.1/cb`. `nativeRegistrationProblem(_:)` says why a
  native client may not register a URI.

### Known gaps
- **RFC 8252 is partly implemented.** Not done: a claimed `https` redirect (§7.2) is matched as a plain string with
  no check of the app-link association; a native client holding a secret is not treated as public (§8.5, not
  examined); no refusal to auto-approve from a prior grant (§8.6, a consent-page decision). Clients that arrive by
  Client ID Metadata Document are not subject to the native registration check below, though their redirects are
  matched by the rule above.
- **The 1.0.0-beta.4 entries and the "complete surface" table that say DPoP has "replay protection" were
  not true of the server.** `claimProofIdentifier` existed on the SQLite store and was called only by tests;
  nothing in `Sources/` verified a proof, so no proof was ever checked server-side. Fixed in part above: a
  consumer's `DPoP`-scheme handling can now call `OAuthServer.verifyDPoPProof` and get replay refusal.
- **`OAuthServer` still cannot issue a DPoP-bound token** (RFC 9449 §5). The token endpoint takes no `DPoP`
  header, every `saveAccessToken` call passes no `keyThumbprint`, and responses are `token_type: Bearer`.
  `validateBearerToken` refuses a bound token as a bearer token (§7.2) but there is no `DPoP`-scheme entry
  point, so binding is only usable by a consumer that issues and checks it itself. Also absent: the `ath`
  check (§4.3), a check that a `jwk` carries no private key, and server-supplied nonces (§8).

### Changed
- **A `.native` client can no longer register a redirect URI with a bare private-use scheme** (RFC 8252 §8.4:
  a scheme with no period SHOULD be rejected). `registerClient` refuses `myapp:/cb` with `invalid_client_metadata`
  (there is no `invalid_redirect_uri` case; RFC 7591 §3.2.2's name for it) and accepts only `https`, `http` with a
  loopback IP literal, or a private-use scheme containing a `.`. `.web` clients keep today's rules. **Migration:**
  register a reverse-DNS scheme such as `com.example.app:/cb`, and change the app to match; clients already stored
  with a bare scheme still work, because the check is at registration only. a host application's
  `com.example.hostapp://oauth` passes.
- **Refresh-token rotation is now the default (RFC 9700 §2.2.2, §4.14.2). This changes behaviour for every consumer that does not
  set it.** `OAuthServer(rotationPolicy:)` is `.rotating` unless you pass `.reusable`. Before, a refresh returned the *same* refresh
  token ("we'll keep the same one for simplicity") and it stayed valid until it expired. Now every refresh returns a **new** refresh
  token and spends the old one; the successor keeps the original's scope, subject and **expiry** (rotation replaces a credential, it
  does not extend the 90 days). Presenting a spent refresh token again revokes the **whole grant**: every access and refresh token
  descended from the authorization, because the server cannot tell an attacker from a client that lost a response. `invalid_grant`
  is the answer, as for any dead token. Only the client a token was issued to can spend it or replay it; another client's attempt is
  `invalid_grant` and changes nothing. A `resource` the server refuses is refused before the token is spent.
  **Migration:** a client must store the refresh token each response returns and use it next time (this package's own
  `OAuthConnection` already does). To keep the old behaviour, pass `rotationPolicy: .reusable`. **A grace window for a client that loses
  the response to a refresh is not built**: it is not in RFC 9700, and until it exists such a client loses its grant and must sign in again.
  The four servers built on this package (a host application, a vault service, a push-notification service, SwiftMCPServer) were built and their full test suites
  run against a rotating build before this release, and all pass; none of those suites asserted rotation, so SwiftMCPServer gains
  tests for it alongside its bump to this version. A real client (Claude Code) has **not** been tried against a rotating build.
- **A replayed authorization code now revokes the tokens its first redemption issued** (RFC 9700 §4.2.4, SHOULD), under either policy.
  The grant is named by the code, so no extra storage is needed.
- **`OAuthProviderStorage.saveAccessToken` and `saveRefreshToken` gain a `grantId: String?` parameter.** A store written elsewhere must
  add it (and `revokeRefreshToken(token:clientId:)`, `revokeGrant(grantId:)`, `revokeAllTokens(forSubject:)`). A caller holding the
  protocol keeps the old spelling through a protocol extension that passes no grant; `OAuthStorage` and `InMemoryOAuthStorage` take it as a
  defaulted argument, so their callers compile unchanged.
- **`OAuthServer.init(storage:)` takes `any OAuthProviderStorage`.** Source compatible: a caller
  passing an `OAuthStorage` compiles unchanged. `TokenSubjectTests` and the device-endpoint tests
  now run against both stores.

## [1.0.0-beta.10] — 2026-10-31

A token this package issued was refused on its first use. A client that parses
`https://host:9080` and sends back `https://host:9080/` as the `resource` is told by
`ResourceIndicatorPolicy` that it named the right resource (RFC 3986 §6.2.3: an empty path is
`/`), and is issued a token — but the audience stored is the spelling the client sent, and
`validateBearerToken` compared it to the advertised resource with `!=`. Every token exchange
succeeded and every request with the token was a 401. Found in production with Claude Code
against four servers at once: each reconnect minted a fresh token (five in one second) and
none was ever honoured. Re-authenticating cannot fix it, because every new token has the
same audience.

### Fixed
- **A resource server compares the audience as a resource, not as a string.**
  `validateBearerToken` now asks the same RFC 3986 §6.2 question the issuing side asks, so
  issuing and consuming cannot disagree. A different port, scheme, host or non-empty path is
  still a different resource, and a foreign audience is still refused.

### Added
- **`ResourceIndicatorPolicy.isSameResource(_:_:)`**, public. A consumer that decides whether
  a token was meant for it (as `SwiftMCPServer` does, after this package has) should call it
  rather than compare `absoluteString`s.

## [1.0.0-beta.9] — 2026-10-25

Linux. `1.0.0-beta.8` did not build there: its Linux CI failed, and every error was in the
`swift-identity` dependency, which `SwiftOAuthIdentity` brought in and which had never been
built on Linux. Nothing in this package changed.

### Dependencies
- **`swift-identity` `from: "0.7.1"`** (was `0.7.0`). 0.7.1 builds on Linux: `Pepper` and
  `SealingKey` hold a swift-crypto `SymmetricKey`, which is not `Sendable` there, and
  `RemoteThrottleLedger` lacked the `FoundationNetworking` import. It also carries a Linux CI
  job, which found five test files with an unguarded `import Darwin` and a test helper calling
  an `HTTPURLResponse()` initializer Linux does not have. A consumer on `0.7.0` cannot build
  `SwiftOAuthIdentity` on Linux; one on `beta.8` with a lockfile at `0.7.0` should update.

## [1.0.0-beta.8] — 2026-10-25

### Changed
- **Licence: proprietary.** `LICENSE` held the MIT text while README said "Proprietary";
  it now carries a copyright notice with all rights reserved, and says that no licence is
  granted without written permission. README's licence section says the same. No source file
  header, the manifest or any documentation named MIT. **Earlier published commits were
  distributed with the MIT text:** `LICENSE` was added in `c53c085` (2026-09-02), and every tag
  from `0.7.1` through `v1.0.0-beta.7` carries it. This change does not, and cannot, withdraw
  the MIT grant from copies of those commits already obtained under it; it governs this commit
  and later ones.
- **Source-breaking, provider:** `DeviceCodeState.approved` carries the approver,
  `.approved(scope:subject:)`, and gains `.denied`. An exhaustive match must bind the second
  value and handle the new case.
- **The provider's device grant follows RFC 8628 §3.5, §5 and §6.1.** `redeemDeviceCode`
  answers `slow_down` to a poll sooner than the code's interval after the last one and widens
  that interval by five seconds for every later poll (paced per device code, while pending
  only); `access_denied` after the user refuses (`denyDeviceCode(userCode:subject:)`, new);
  `expired_token` past the lifetime, approved or not. A code is spent by a conditional write
  (`markDeviceCodeRedeemed` now returns whether this call spent it), so concurrent polls on one
  approved code yield one set of tokens — before, two polls that both read "approved" both
  collected. An approved or denied code cannot be answered again, so a second user can no longer
  overwrite the approver. User codes are compared case-insensitively with punctuation ignored
  (§6.1, `TokenGenerator.normalizedUserCode`), and stored and looked up as the SHA-256 of that
  canonical form rather than in the clear. Five wrong codes in five minutes throttle that user
  (`slow_down`) at the verification step (§5.1), and no one else.
  `pendingDeviceAuthorization(userCode:subject:)` (new) names the client and scope behind a
  code so a verification page can show the user what is asking (§5.4). Responses now carry
  `verification_uri_complete` (§3.3.1). `OAuthServer.init` takes `now:` (default the system
  clock), which the device grant is judged by. **Schema 10** hashes existing user codes in
  place and adds `denied`, `last_polled_at` and `poll_interval`.

### Added
- **The provider serves the device grant over HTTP (RFC 8628).**
  `OAuthHTTPHandler.handleDeviceAuthorizationRequest(body:authHeader:)` is the device
  authorization endpoint (§3.1–3.2): the client authenticates as at the token endpoint, the
  deployment must serve `.deviceCode` (else `unsupported_grant_type`) and the client must be
  registered for it (else `unauthorized_client`), and the answer is §3.2's JSON with
  `verification_uri_complete`, sent `Cache-Control: no-store`. The token endpoint dispatches
  `grant_type=urn:ietf:params:oauth:grant-type:device_code` (`TokenRequest.deviceCode`, new) and
  answers §3.5's `authorization_pending`, `slow_down`, `access_denied` and `expired_token` as
  RFC 6749 §5.2 400s — `access_denied` included, which the shared mapping sends as 403
  elsewhere. `handleDeviceVerificationPage(queryParams:subject:)` and
  `handleDeviceVerificationSubmission(formParams:subject:)` are the `/device` page (§3.3): enter
  the code (prefilled from `verification_uri_complete`, and only when it is a well-formed code),
  see which client is asking and for what (§5.4), approve or deny. The deployment authenticates
  the user and passes the subject; every form carries a single-use CSRF token bound to that
  subject, so a token fetched by one user cannot approve as another; pages are `no-store`,
  `X-Frame-Options: DENY` and `frame-ancestors 'none'`. `OAuthServer.requestDeviceAuthorization
  (clientId:scope:)` is the checked entry the endpoint uses. Registration no longer requires a
  redirect URI from a client that does not ask for the authorization code grant (RFC 7591 §2:
  redirect URIs are for redirect-based flows), so a command-line client can register for the
  device grant alone.
- **The provider's tokens say whose they are: `sub` and `iss` (RFC 7662 §2.2).** Every access
  token now records a subject, and an active introspection answer carries it as `sub` and this
  server's issuer as `iss` — so `SwiftOAuthIdentity` can use this provider as an identity
  source. The subject is the user who approved, for the device grant; the user the deployment
  names at consent, for the authorization code grant (`handleAuthorizationRequest(_:subject:)`,
  `OAuthHTTPHandler.handleConsentSubmission(formParams:subject:)` — from the caller, never from
  the form, which the browser controls); the client's own `client_id` for `client_credentials`,
  the convention RFC 9068 §2.2 records; the refresh token's subject on refresh; and the subject
  token's subject on an exchange (RFC 8693 §1.1). A code granted without a subject yields a
  token naming nobody — never an invented one. `TokenValidationResult.ValidatedToken.subject`,
  `AuthorizationCode.subject` and `RefreshTokenInfo.subject` expose it; `saveAccessToken` and
  `saveRefreshToken` take `subject:` (default `nil`). An inactive answer is still exactly
  `{"active":false}`. **Schema 9** adds `subject` to `access_tokens`, `refresh_tokens` and
  `authorization_codes`; existing rows keep working and name nobody.
- **The client can begin a device grant** (RFC 8628 §3.1–3.5). It could poll for the grant's
  tokens with `DeviceFlow.poll` and had no way to ask for the device code those polls redeem,
  so nobody could start the grant through this package. `DeviceAuthorizationClient`, made
  from a `ProviderConfiguration` and `ClientCredentials`, does the three steps:
  `requestDeviceAuthorization()` posts `scope` (omitted when empty) and `resource` (when
  configured) to the device authorization endpoint, authenticated exactly as the token
  endpoint is (§3.1); `redeem(deviceCode:)` posts
  `grant_type=urn:ietf:params:oauth:grant-type:device_code` and the device code to the token
  endpoint, and is what `DeviceFlow.poll` takes as `redeem`; `poll(_:sleeper:elapsed:)` runs
  that loop at the interval and for the lifetime the server stated; and
  `signIn(sleeper:elapsed:present:)` runs all three, handing the response to `present` so the
  user code and verification URI can be shown before the first poll. Nothing is polled if
  `present` throws.
- **The server's answer is checked before anyone is shown it.** Both verification URIs must be
  absolute `https` URLs; the user code must be non-empty and hold no control, format or
  separator characters — it is printed to a terminal, where an escape sequence rewrites what
  the user reads and a bidirectional override reorders it; the device code must be non-empty;
  and `expires_in` and `interval` must be positive, finite numbers of seconds. A response that
  fails is `OAuthError.serverError` naming the field, and the user sees nothing.
- `DeviceAuthorizationTransport`, a refinement of `TokenTransport` with one requirement,
  `requestDeviceAuthorization(endpoint:parameters:credentials:method:)`.
  `URLSessionTokenTransport` conforms, through the same request as every other
  credential-bearing one: no redirect is followed, no more than 1 MiB of the answer is read,
  and an RFC 6749 §5.2 error body becomes its `OAuthError` (§3.2: the endpoint "responds in the
  same way as the token endpoint"). A separate protocol rather than a new `TokenTransport`
  requirement, so transports written against earlier versions still compile.
- `DeviceGrantConfigurationError`: `.noDeviceAuthorizationEndpoint(provider:)`, and
  `.insecureEndpoint(_:)` for a device authorization or token endpoint that is not HTTPS
  (§3.1: "All requests from the device MUST use the Transport Layer Security (TLS) protocol").
  Thrown by `DeviceAuthorizationClient.init`, so a provider without the grant is found at
  startup rather than when a user asks to sign in.
- **`SwiftOAuthIdentity`, a new library product bridging to SwiftIdentity.** An access token
  is introspected (RFC 7662), and an active answer's `sub` becomes an `ExternalAssertion` of
  (issuer, `sub`) that the deployment's own SwiftIdentity store resolves to a local
  `Subject.id` — so a provider's opaque subject maps onto the id durable records carry.
  `OAuthIdentityStore(introspector:issuer:audience:mapping:audit:now:onRefusal:)` is a
  SwiftIdentity `CredentialStore` for the new credential kind `OAuthAccessToken`
  (`oauth-access-token`). It fails closed: an introspection that fails, an inactive token, an
  `iss` other than the configured issuer, a token not for this resource under its
  `AudienceRequirement` (`.mustInclude(_:)` or, named, `.notChecked`), an `exp` that has passed,
  or an answer naming no subject is refused before the mapping is asked; the mapping is asked
  with the *configured* issuer and its answer — revoked and honeypot included — is returned
  unaltered. The caller learns nothing; the service's audit gets the outcome of every
  resolution; the operator's `RefusalObserver` gets which check refused, as an
  `OAuthIdentityRefusal`. `OAuthAccessToken` never renders its value. It passes SwiftIdentity's
  `ConformanceSuite` unchanged, claiming revocation, honeypots, expiry and external identity,
  and declaring throttling, canonical passphrases and algorithm records not claimed.
- `IntrospectionResult.issuer` (`SwiftOAuthCore`), read from and written as RFC 7662 §2.2's
  `iss`, and a matching `issuer:` parameter, defaulted, at the end of
  `IntrospectionResult.init`. It was dropped on decode, so a resource server could not see that
  an answer spoke for an issuer other than the one it asked. The provider does not set it.
- `AuthorizationServerMetadata.deviceAuthorizationEndpoint`, decoded from
  `device_authorization_endpoint` (RFC 8628 §4) — until now the field was dropped on decode —
  and `ProviderConfiguration.deviceAuthorizationEndpoint`, which
  `configuration(identifier:scope:resource:)` fills after holding it to HTTPS and the issuer's
  origin, as every other advertised endpoint is. Both are optional and default to `nil`, so
  existing call sites are unchanged.

### Dependencies
- **`swift-identity` (`https://github.com/jpurnell/swift-identity`, `from: "0.7.0"`)**, used only
  by the `SwiftOAuthIdentity` target. **SwiftPM resolves it for every consumer of this
  package**, including one that links only `SwiftOAuthClient` or `SwiftOAuthProvider`: a
  package-level dependency is downloaded and pinned whether or not a product that uses it is
  linked. It is compiled and linked only into a binary that uses the bridge. That cost was
  accepted in SwiftCLIKit's sign-in design (§9) in preference to a separate bridge package, as
  `SwiftWebAuthn` accepted it for `SwiftWebAuthnIdentity`. The same is already true of
  AsyncHTTPClient for `SwiftOAuthMTLS`.

### Testing
- `SwiftOAuthIdentityTests` runs SwiftIdentity's `ConformanceSuite` against
  `OAuthIdentityStore` unchanged, and resolves RFC 7662 §2.2's example token and claims (`sub`
  `Z5O3upPC88QrAjx00dis`, `iss` `https://server.example.com/`, `aud`
  `https://protected.example.net/resource`) through a `FileCredentialStore` roster and
  SwiftIdentity's `Authenticator` to the local subject.
- The expected values are RFC 8628's own, copied from the RFC text: §3.2's example response
  (`device_code` `GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS`, `user_code` `WDJB-MJHT`,
  `verification_uri` `https://example.com/device`, `expires_in` 1800, `interval` 5) is decoded as
  printed, line break and all; §3.1's example body, `client_id=1406020730&scope=example_scope`,
  is what a public client puts on the wire, byte for byte, measured at a loopback server; and
  every redeem is §3.4's example request.
- End to end over TLS, against a scripted loopback server: two `authorization_pending` polls
  then tokens record waits of `[5, 5]`, and `slow_down` in the middle makes them `[5, 10]` —
  the line from SwiftCLIKit's sign-in proposal.
- The device authorization request joins the redirect, TLS-downgrade, size-limit and
  missing-`Location` suites as a sixth request kind.
- **Cross-half, over HTTP:** the client's sign-in run against the provider's own
  `OAuthHTTPHandler` — registration at `/register`, the device authorization endpoint, the
  token endpoint, and the user's approval on the `/device` page — each request a URL-encoded
  form body and each answer a status and JSON read with the client's own types
  (`ProviderOverHTTP`). It also covers `slow_down` (waits of `[5, 10, 15]` against a provider
  clock that does not move: the client polls once before it waits, and every later poll is too
  soon), a refusal reaching the client as `invalid_grant`, and a user's denial reaching it as
  `access_denied`. The conformance target now depends on `SwiftOAuthIdentity` and
  `SwiftIdentity`, so the provider-as-identity-source question is asked of all three together.
- The doc-comment example on `DeviceAuthorizationClient` binds the configuration and
  credentials it uses, so it compiles as a reader copies it.

### Noted
- ~~**The provider's device grant is not reachable over HTTP.**~~ *Fixed in this release — see*
  **Added**. As first recorded: `ServedCapabilities` accepts
  `.deviceCode` and a `deviceAuthorization` route, and the metadata then advertises both, but
  `OAuthHTTPHandler` has no handler for the device authorization endpoint and
  `OAuthServer.handleTokenRequest` answers `unsupported_grant_type` for
  `urn:ietf:params:oauth:grant-type:device_code`. `authorizeDevice(clientId:scope:)` also
  authenticates no client. A deployment that declares the grant therefore advertises a flow its
  endpoints refuse — the defect `ServedCapabilities.Inconsistency.grantNotImplemented` was added
  to prevent, in a form that check cannot see. Not changed here.
- ~~**The provider's tokens carry no subject.**~~ *Fixed in this release — see* **Added**.
  `approveDeviceCode(userCode:subject:)` records who
  approved, and neither the device grant nor any other stores it on the token, so introspection
  never returns `sub`. A resource server cannot learn *who* from this provider's tokens — the
  gap SwiftIdentity's proposal (§3, "`sub` carried on authorization codes and tokens") asked for.

## [1.0.0-beta.7] — 2026-10-17

Two halves, two stories.

The client half followed redirects on every request that carries a credential. It no longer
follows any. And what it does with the *answer* to such a request is now bounded: in size, in
what the session remembers afterwards, and in what `disconnect()` lets go unreported.

The provider half issues `client_credentials` tokens, as an opt-in, to clients only an
operator can create — and ships the safeguards that grant needed first: `/register` refuses
it, a per-client scope ceiling binds every flow, and client secrets are stored as hashes.
`/authorize` stops granting MCP scopes a request never asked for, and a client's
`application_type` is now stored. Storage moves to schema version 8.

Nothing public is removed or renamed. There are additions, and there are behaviour changes a
consumer can meet — each is under **Changed**, with what to do about it.

### Security
- **A token, refresh, revocation or introspection request is no longer redirected.**
  `URLSessionTokenTransport` and `URLSessionIntrospectionTransport` sent their requests on a
  `URLSession` left to follow redirects, which it does to any origin. Measured between two
  loopback servers — the first answering every request with a redirect to the second, the
  second recording what reached it — for a code exchange (with `client_secret_basic`,
  `client_secret_post` and as a public client), a refresh, a revocation and an introspection:

  | Status | What reached the second origin |
  |---|---|
  | `307`, `308` | A `POST` with the **whole form body**: `code` and `code_verifier`; `refresh_token`; the `token` being revoked or introspected; and with `client_secret_post`, `client_id` and `client_secret`. |
  | `301`, `302`, `303` | A `GET` with no body. |

  That is Foundation on macOS, which removed the `Authorization` header in all thirty cases:
  a `client_secret_basic` secret did not cross, and everything in the body did. On Linux
  (swift-corelibs-foundation in `swift:6.2`, curl 8.5.0, measured in CI) it is the other way
  round: the body was dropped at every status — a `307`/`308` arrived as a `POST` with
  `Content-Length: 0` — and the **`Authorization: Basic` header, client secret included, was
  delivered to the second origin at all five statuses**, in each of the twenty cases that
  send one. So what a redirect disclosed depended on the platform, and on each it was a
  credential. And in every case
  the call *returned normally*: the second server's `200` was decoded as the endpoint's own
  answer, so a redirect could also choose the token response the client stored (CWE-200,
  CWE-522).

  Every such request now goes through one function, which declines the redirect. Nothing is
  sent to the destination — no body, no header, no request at all — and the call throws
  `OAuthRedirectRefused`, naming the redirect's status and the destination's origin
  (`scheme://host[:port]`, never its path or query). This holds within the endpoint's own
  origin too, where a `301`/`302`/`303` would have arrived as a body-less `GET` that cannot
  mean what the `POST` meant. The refusal is attached to each request rather than to a
  session, so a session passed to `URLSessionTokenTransport(session:)` is held to it as well.

  It is attached by assigning the data task's `delegate` before the task starts, not through
  `URLSession.data(for:delegate:)`. On Linux that call accepts a delegate and never consults
  it for a redirect — swift-corelibs-foundation reads `task.delegate`, which the call does
  not set — so the first form of this fix passed every test on macOS and followed every
  redirect in Linux CI. A calling task that is cancelled cancels the transfer with it.

  The specifications provide for nothing else. RFC 6749 §3.2 (token endpoint), RFC 7009 §2.1
  (revocation) and RFC 7662 §2.1 (introspection) define the request as a `POST` to the
  endpoint, and none describes a redirect as an answer to one. RFC 9700 §4.12 concerns a
  different hop — the user agent leaving the authorization endpoint — but states the
  mechanism: a `307` repeats a `POST` with its body and so discloses the credentials in it.

- **The HTTP client configuration for mTLS no longer follows redirects.**
  `MTLSTokenTransport.clientConfiguration()` returned an `AsyncHTTPClient` configuration at
  that library's default: follow up to five redirects, wherever they point. A token request
  made on it and answered `307` or `308` was re-posted to the second origin with its body
  (measured: `POST`, 61 of 61 bytes); `301`/`302`/`303` sent a `GET`. The configuration is now
  built with `redirectConfiguration = .disallow`, so the `3xx` is the response and nothing
  further is sent.

- **A response body was read to its end, whatever its length (CWE-400, CWE-770).** A token,
  refresh, revocation or introspection endpoint that kept sending was buffered whole: the
  transports asked `URLSession` for the complete body and decoded it afterwards. Measured
  against a loopback server offering 64 MiB with no `Content-Length`: all 67,108,864 bytes
  were received before the call failed with "could not be decoded" — and for a revocation,
  whose body is not decoded, before it *succeeded*.

  The body is now received a piece at a time and the transfer is **cancelled** once it passes
  `OAuthResponseTooLarge.maximumResponseBytes` — 1 MiB (1,048,576 bytes). The call throws the
  new `OAuthResponseTooLarge`, naming the endpoint's origin and the limit, and nothing of what
  was received is returned. A `Content-Length` past the limit is refused at the headers,
  before any body is read. The count is of bytes as delivered, after `Content-Encoding` is
  undone, so a small compressed body that expands past the limit is stopped as well. An error
  response is bounded like any other. Exactly 1,048,576 bytes is accepted; one more is not.

  1 MiB because these endpoints answer with a short JSON object — a token response is a few
  hundred bytes, one carrying a signed JWT a few thousand — so the limit is several hundred
  times anything a conforming server sends and still small enough to be no cost to hold. It is
  not configurable; no deployment was found that would need it to be.

  **On Linux the cut-off is late, not exact.** swift-corelibs-foundation hands body data to
  a delegate on one queue while libcurl goes on reading on another, and cannot pause a
  transfer (its own comment in `_HTTPURLProtocol.didReceiveResponse` says so), so
  cancellation takes effect some tens of milliseconds after the limit is passed. The caller
  gets `OAuthResponseTooLarge` at the limit and nothing received is kept by this package,
  but what arrives in that interval is received and discarded: over loopback in CI, 49 to
  67 MiB. Over a real network it is that interval's worth of the link. It is bounded, and it
  is not 1 MiB. On Apple platforms the server had sent well under half of what it offered.

  On Linux this required sending differently. swift-corelibs-foundation delivers body data
  incrementally only to a *session's* delegate: a task made with a completion handler is
  buffered whole in memory before the handler runs (`_NativeProtocol
  .createTransferBodyDataDrain`), and a task delegate is never handed data for a task made
  without one (`URLSession.behaviour(for:)`). So on Linux each request is made on a
  short-lived session built from the given session's `configuration`. See **Changed**.

- **The default session was `URLSession.shared`, so the process's cookies and stored
  credentials applied to token requests (CWE-522, CWE-565).** Measured on macOS:

  - A `Set-Cookie` in one token response was returned as a `Cookie` on the next token request
    — and stored in the jar every other request on the shared session uses.
  - A `401` carrying `WWW-Authenticate: Basic` was answered **from the process's credential
    store**: with a default credential stored for that host and realm, a second request was
    sent with an `Authorization: Basic` header this package never wrote. A password kept for a
    host by anything in the process was sent to that host's token endpoint.

  `URLSessionTokenTransport()` and `URLSessionIntrospectionTransport()` now send on a session
  of this package's own: ephemeral, `httpCookieStorage`, `urlCredentialStorage` and `urlCache`
  all `nil`, cookies neither accepted nor set, and the cache policy "reload, ignoring local
  cache". A session a caller supplies is used as configured.

- **`OAuthConnection.disconnect()` discarded a failed revocation, so a token could stay valid
  at the provider while the caller believed it revoked.** The revocation was made with `try?`.
  An unreachable provider, a refused client, a `503`, a redirect: each removed the local
  credential and returned normally, exactly as a confirmed revocation does. It now throws the
  new `OAuthRevocationFailed` — *after* removing the local credential, which still happens
  whatever the provider does. A stored credential that cannot be read is reported the same
  way (no token to send, so nothing was revoked) instead of being silently skipped.

  Reading RFC 7009 for this found a second fault under the first. §2.2: "The content of the
  response body is ignored by the client as all necessary information is conveyed in the
  response code." `disconnect()` sent the revocation through `TokenTransport.exchange`, which
  decodes a *token response* — so against a conforming server, which answers a bare `200`,
  every successful revocation ended in "the token response could not be decoded", and `try?`
  hid that too. Surfacing errors without fixing this would have reported every success as a
  failure. `TokenTransport` gains `revoke(endpoint:parameters:credentials:method:)`, which
  `URLSessionTokenTransport` implements by reading the status alone: any `2xx` is
  confirmation, anything else throws.

- **On Linux, a `401` carrying `WWW-Authenticate: Basic` is now delivered as the answer it
  is.** RFC 6749 §5.2 has a server refuse a failed `client_secret_basic` authentication that
  way, so this is what a wrong client secret looks like. swift-corelibs-foundation turns the
  header into an authentication challenge, and its default handling of a challenge with no
  credential on offer does nothing (`attemptProceedingWithDefaultCredential` has no `else`
  branch) — the task is neither retried nor completed, after its timeout timer has already
  been cancelled. The receiver now declines such a challenge, which ends the task, and hands
  on the `401` and body that had already arrived; a credential the caller's own configured
  storage proposes is still left to the default handling. **Provenance:** the hang is read
  from the Foundation source (`swift-6.2-RELEASE`, `URLSessionTask.swift`), not measured —
  this package has no Linux machine but CI, and the change and its test
  (`BasicChallengeTests`, with a one-minute limit) went in together. On Apple platforms the
  same response was already delivered, and the test passes there without the change.

- **A `3xx` with no `Location` was reported as a server error.** With the redirect declined,
  a `3xx` that named nowhere fell through to each caller's handling of an unexpected status —
  `server_error: HTTP 302`, "The introspection endpoint answered 302." — with nothing to say a
  redirect had been attempted. It now throws `OAuthRedirectRefused` with `destination` set to
  the new `OAuthRedirectRefused.noLocation`, and a description that says the redirect named
  nowhere.

### Fixed
- **A client's `application_type` survives storage.** `OAuthStorage` had no column for it, so
  every client read back by `getClient(clientId:)` was `.web` — a native client registered
  through `/register` included; only the registration response ever showed its real type.
  Schema version 8 adds `clients.application_type`. Clients stored before it read as `.web`,
  which is what every read of them returned already. Nothing in the provider decided anything
  from the stored value, so no grant was affected; code reading it back was misinformed.

### Changed
- **`/authorize` no longer grants MCP scopes nobody asked for.** A request naming no scope was
  given `mcp:tools mcp:resources mcp:prompts` — three scopes written into this package —
  whatever the deployment offered. It now gets the deployment's own `scopesSupported`, in the
  order declared; with nothing offered it is refused with `invalid_scope` (RFC 6749 §3.3 allows
  either), at `validateAuthorizationRequest` as well, so before a consent page is shown.
  A request that names its scope, and a client with a scope ceiling, are unaffected. This closes
  FullSpecConformance §18, whose metadata half was fixed when `scopesSupported` lost its
  default. **For SwiftMCPServer nothing changes:** it passes those same three scopes as
  `scopesSupported`. **Migration:** a deployment passing `scopesSupported: nil` (or `[]`) whose
  clients omit `scope` must either list its scopes or have those clients name one.
- **`OAuthError` has a new case, `invalidClientMetadata(_:)`** (`invalid_client_metadata`,
  RFC 7591 §3.2.2), answered with a 400. An exhaustive `switch` over `OAuthError` needs one
  more arm. `OAuthError(code:)` decodes it instead of folding it into `serverError`.
- **`/register` refuses `client_credentials` in `grant_types`** with
  `invalid_client_metadata`. It used to store the request as given; that was harmless only
  because the token endpoint refused the grant. Anyone who can reach `/register` can
  register, so a client that obtains tokens with no user present is created by an operator
  instead.
- **Client secrets are stored as SHA-256 hashes, and `getClient(clientId:)` no longer returns
  them.** `OAuthStorage` kept every confidential client's secret in plaintext beside tokens it
  already hashed, so a copy of the database handed over every client's credential. Schema
  version 7 hashes the existing secrets in place when a database is first opened, in one
  transaction; every client keeps working with the secret it holds. A retrieved
  `RegisteredClient` now has `clientSecret == nil`. **Migration:** code that read the secret
  back from storage to check it should call `OAuthStorage.clientSecretMatches(clientId:presented:)`.
  Code that reads a client, changes it and saves it back keeps the stored secret: saving
  without a secret no longer erases one. A database opened by this release cannot be read by
  an earlier one, since its secrets no longer match what that release compares.
- **`ServedCapabilities` refuses a grant the provider does not issue.** Declaring
  `.clientCredentials` used to succeed, and the metadata then advertised a grant the token
  endpoint answered with `unsupported_grant_type`. It now throws
  `Inconsistency.grantNotImplemented(_:)` for any such grant. That is a new case, so an
  exhaustive `switch` over `Inconsistency` needs one more arm. ~~**Migration:** a deployment
  that listed `.clientCredentials` was advertising something it could not do; remove it. The
  provider will issue this grant as an opt-in later in this release.~~ *As released:* the
  opt-in landed in this same release (see **Added**), so `.clientCredentials` is accepted and
  now means what it advertises — a deployment that listed it starts issuing the grant to
  service clients, and should remove it if that is not wanted. Every `GrantType` this package
  defines is now issued, so the check guards grants added in future rather than any today.
- A `3xx` carrying a `Location`, from a token, revocation or introspection endpoint, throws
  `OAuthRedirectRefused`. Before, the redirect was followed and the call reported whatever the
  destination answered. A deployment whose configured endpoint redirects — `http` to `https`,
  a host that moved — worked before and fails now; configure the endpoint the redirect names.
  There is no opt-out.
- **`OAuthConnection.disconnect()` throws `OAuthRevocationFailed` when the provider has a
  revocation endpoint and the revocation was not confirmed.** It used to return normally. The
  local credential is removed first in every case, so after this error the connection *is*
  disconnected on this device. **Migration:** code that treats any throw from `disconnect()`
  as "still connected" should catch `OAuthRevocationFailed` first and treat it as
  "disconnected here; not confirmed at the provider" — `step` says whether a request was made,
  `underlying` what it failed with. A redirected revocation arrives this way too, wrapping
  `OAuthRedirectRefused`. A provider with no `revocationEndpoint` is unchanged: nothing is
  revoked, nothing is thrown, as documented.
- **A custom `TokenTransport` is asked to `revoke` rather than to `exchange` on disconnect.**
  The requirement has a default implementation that calls `exchange` and discards the result,
  so existing conformances compile and behave as before. But a custom transport whose
  `exchange` requires a decodable token response will now have its decoding failure
  *reported* by `disconnect()` where it used to be discarded. **Migration:** implement
  `revoke`, returning normally for a `2xx` whatever the body.
- **A revocation answered `2xx` with no token response is success.** With
  `URLSessionTokenTransport` it was a discarded decoding failure before; the effect at the
  provider is the same, the report is now accurate.
- **The default session is no longer `URLSession.shared`.** `URLSessionTokenTransport()` and
  `URLSessionIntrospectionTransport()` keep no cookies, stored credentials or cache. A
  deployment that depended on a cookie set by its token endpoint being returned, on a proxy
  or `401` challenge being answered from `URLCredentialStorage.shared`, or on a protocol
  class registered for the shared session, worked before and does not now. **Migration:**
  pass the session you want — `URLSessionTokenTransport(session: .shared)` is the old
  behaviour exactly. `URLSessionTokenTransport.init(session:)` no longer has a default
  argument; `init()` replaces the call that relied on it, so no call site changes.
- **A response body over 1 MiB throws `OAuthResponseTooLarge`** from a token, refresh,
  revocation or introspection request. It used to be read whole.
- **On Linux, a session passed to `init(session:)` contributes its configuration and not its
  delegate.** The request is made on a short-lived session built from
  `session.configuration` — timeouts, proxy, cookie and credential storage, protocol classes
  all as given — because that is the only arrangement in which swift-corelibs-foundation
  hands over a response body a piece at a time. A session delegate set on the supplied
  session is not consulted for these requests on Linux. On Apple platforms the supplied
  session is used directly and its delegate keeps deciding what it decided before (server
  trust, for one).
- **Any `3xx` throws `OAuthRedirectRefused`**, with or without a `Location`. Without one it
  was `OAuthError.serverError("HTTP 3xx")` from the token transport and
  `OAuthError.serverError("The introspection endpoint answered 3xx.")` from the introspector.
- `URLSessionIntrospectionTransport` reports a response that is not HTTP as
  `OAuthError.serverError("the response was not HTTP")`, as the token transport does. It used
  to report status `0`, which `TokenIntrospector` then described as "answered 0".
- A client built from `MTLSTokenTransport.clientConfiguration()` returns a `3xx` as the
  response instead of following it.

### Added
- **The provider issues `client_credentials` tokens, as an opt-in** (RFC 6749 §4.4). Until
  now it refused the grant outright, because it issues access with no user present. A
  deployment that lists `.clientCredentials` in its `ServedCapabilities` now issues it, to
  clients created with `createServiceClient`, within each client's scope ceiling, with no
  refresh token, for `clientCredentialsTokenLifetime` (a new `OAuthServer.init` parameter,
  default 15 minutes). `.core` does not include it, so every existing deployment answers
  `unsupported_grant_type` exactly as before. `TokenRequest` gains `scope`, and the token
  endpoint now reads it. Written for a push-notification service's hub, whose services send notifications with
  no person present; the alternative was a long-lived, unscoped API key.
- **`OAuthServer.createServiceClient(name:scopes:authentication:)`** creates a client for
  `client_credentials`, with the scopes it may ever be granted. An operator calls it; nothing
  over HTTP does. It returns `ServiceClientCredentials`, the only time the secret exists
  outside the process that will use it. A public client, an empty scope set, or a scope the
  deployment does not offer is refused with `invalid_client_metadata`.
- **`OAuthServer.rotateServiceClientSecret(clientId:revokingTokens:)`** and
  **`retireServiceClient(clientId:)`**. Rotation returns a new secret; with `revokingTokens:
  true` it also ends the tokens already issued, which is the choice to make when the old
  secret may have leaked. Retiring deletes the client and its tokens. Both refuse a client
  that is not a service client, so a mistyped id cannot touch an application's registration.
- **`RegisteredClient.scopeCeiling`**: the most a client may be granted, in any flow. When
  set, `/authorize` (checked before the consent page), the device flow and
  `client_credentials` refuse a scope beyond it with `invalid_scope`, and a request naming no
  scope gets the whole ceiling. Dynamic registration sets none, so existing clients behave as
  before. Stored in `clients.scope_ceiling`, added by schema version 7.
- `OAuthRedirectRefused` (`SwiftOAuthClient`): `status`, `endpoint` and `destination`, the
  last two as origins. A separate error type rather than a new `OAuthError` case, because
  `OAuthError` is the closed set of RFC 6749 §5.2 wire codes and a case added to it would
  break every exhaustive `switch` over it. `OAuthRedirectRefused.noLocation` is what
  `destination` holds for a `3xx` that carried no `Location`.
- `OAuthResponseTooLarge` (`SwiftOAuthClient`): `endpoint` (an origin) and `limit`, with
  `OAuthResponseTooLarge.maximumResponseBytes` — `1_048_576` — as the limit this package
  applies.
- `OAuthRevocationFailed` (`SwiftOAuthClient`): `step` (`.readingStoredCredential` or
  `.revocationRequest`) and `underlying`. Its description names the kind of failure and never
  the token. A separate type rather than a `ConnectionError` case, for the same reason as
  above.
- `TokenTransport.revoke(endpoint:parameters:credentials:method:)`, a protocol requirement
  with a default implementation, and `URLSessionTokenTransport.revoke(…)` implementing it per
  RFC 7009 §2.2.
- `URLSessionTokenTransport.init()` and `URLSessionIntrospectionTransport.init(session:)`.

### Testing
- `CredentialRedirectWireTests`: each request × each of the five statuses against two
  loopback servers, asserting the second received nothing and the error names its origin
  only; the same within one origin; the same on a caller-supplied session; and each request
  delivered when it is not redirected; and cancellation reaching the transfer. Written first
  and run against the unchanged transports: 220 issues on macOS, and 220 again on Linux
  against the form of the fix that only held on macOS. `MTLSRedirectWireTests`: the five statuses on a client built from
  the mTLS configuration; 10 issues before the change.
- `RedirectOriginNamingTests`: a table of `Location` spellings — userinfo, a named port, mixed
  case, scheme-relative, relative, an IPv6 literal, no host — each reduced to an origin.
  Written after the function it covers, so it pins behaviour rather than having driven it.
- `RedirectWireStub`, a test-support target in no product, holds the recording server.
  `swift-nio` is named as a package dependency for it; it was already resolved through
  AsyncHTTPClient.

- **`https` → `http` is now measured.** `TLSDowngradeWireTests`: a loopback server speaking
  TLS answers each of five requests with each of five statuses, naming a plaintext server;
  the plaintext server must receive nothing. `MTLSRedirectWireTests` does the same on a
  client built from the mTLS configuration. With the refusal switched off to check the tests
  can fail: the plaintext server received a `GET` for `301`/`302`/`303` and, on the
  `AsyncHTTPClient` path, `POST /elsewhere body=61B` — the authorization code, in the clear —
  for `307`/`308`.

  The TLS server presents a certificate minted for the run, so no private key is committed.
  `swift-nio-ssl`, `swift-certificates` and `swift-asn1` are named as package dependencies for
  the test-support target that does this; all three were already resolved through
  AsyncHTTPClient and none reaches a library target by this declaration.

  How the client comes to trust that certificate differs by platform. On Apple platforms it
  is an **internal** seam — `TestServerTrust`, reachable only through internal initialisers,
  so not from any configuration a caller of the public API can build — which accepts the
  named certificate and nothing else; tests pin that it refuses another certificate and that
  a transport built the public way does not have it. swift-corelibs-foundation gives a
  request no say in trust at all, so on Linux there is no seam: the CI job generates a
  certificate, installs it in the container's bundle, and the tests use the ordinary public
  transports. Where that has not been done the tests report as skipped, and the CI job fails
  if they were.
- `ResponseSizeWireTests`: a 1 GiB chunked body cut off for each kind of request, asserting
  on the *server's* count of bytes sent (64 MiB at first; raised when Linux CI showed the
  cut-off there lags by about that much over loopback); a declared length refused at the headers; the exact
  boundary; an oversized error body. Run against the unchanged transports: "the server sent
  67108864 of 67108864 bytes".
- `DefaultSessionIsolationTests`: a cookie not returned; a stored credential not offered; a
  supplied session's cookie jar honoured; a supplied session's delegate not shown the body.
- `DisconnectTests`: refusal, `503`, redirect and an unreadable store each reported with the
  local credential gone; a bare `200` accepted for three bodies.
- `RedirectWithoutLocationTests`: three kinds of request × six statuses.
- Provider: `ClientCredentialsTests` (32 tests in five suites — registration closed to the
  grant, operator-created service clients, the scope ceiling in every flow, the token
  endpoint, rotation and retirement, including what survives a refused retirement);
  `ClientSecretStorageTests` (secrets at rest, the v7 in-place migration);
  `DefaultScopeTests` (`/authorize` with no `scope`); `ApplicationTypeStorageTests` (the v8
  column). `ProviderRejectsClientCredentials` is narrowed rather than deleted: it now pins
  that a deployment which has not opted in (`ServedCapabilities.core`) refuses the grant
  exactly as before.
- 33 `await`s on synchronous initialisers (`OAuthServer(...)`, `OAuthHTTPHandler(server:)`)
  removed, and three tests that passed whatever the code did — `#expect(true)` after a caught
  error or a race — now assert a value. No source under `Sources/` changed for either.

### Noted
- 32 of 39 `// SECURITY:` acknowledgements were removed because they answered no finding:
  each was taken out, the gate's safety checker re-run, and restored only where a finding
  then appeared. Seven remain live. No code changed.
- **The `swift-nio` floor is raised from 2.62.0 to 2.70.0, because 2.62.0 never built.** The
  lowest version of every dependency the manifest admits was resolved together in a scratch
  copy and built. Against `swift-nio` 2.62.0 the test-support target fails — "type
  'ChannelOption' has no member 'backlog'", and the same for `socketOption`; the leading-dot
  spellings arrived in 2.70.0. With `swift-nio` 2.70.0, `async-http-client` 1.19.0,
  `swift-nio-ssl` 2.25.0, `swift-certificates` 1.0.0, `swift-asn1` 1.0.0 and `swift-crypto`
  3.0.0 — each the lowest its range allows — the package builds and its whole suite passes.
  `swift-nio` is used by the tests only, so no library code changed for this; a consumer whose
  graph held `swift-nio` below 2.70.0 will now be asked to resolve a newer one.
- `MTLSTokenTransport` vends an `HTTPClient.Configuration` and makes no request, so on the
  mTLS path the redirect rule and the size limit are properties of a value the caller holds.
  Nothing in this package constructs an `HTTPClient`, so there is no second place to set
  them. `clientConfiguration()` now says so, with what to do: build the client from the
  returned value, and read the body with `collect(upTo:)`.
- Apple's Foundation sends a request **twice** when a `401` carries `WWW-Authenticate: Basic`,
  with or without a credential to add. Measured here: two identical `POST`s, body included.
  RFC 6749 §5.2 has a server answer a failed `client_secret_basic` authentication exactly
  that way, so a wrong client secret costs two token requests. Both go to the configured
  endpoint, so nothing is disclosed that the first did not already send. Not changed: the
  only way to stop it is for this package to answer the authentication challenge itself, and
  a task delegate that does so is asked *instead of* a caller's session delegate — which
  would take server-trust decisions away from a caller who pins certificates.
- This package makes no request of its own for discovery (RFC 8414), protected-resource
  metadata (RFC 9728), dynamic registration (RFC 7591), pushed authorization (RFC 9126) or
  device authorization (RFC 8628 §3.1) on the client side; it supplies the types and leaves
  the HTTP to the caller, who decides what a redirect does there. The provider's
  `ClientIDMetadataFetcher` already refuses every redirect its transport reports.

## [1.0.0-beta.6] — 2026-10-04

A build fix and three crash fixes. A universal macOS build of anything linking the provider did
not link; and a lifetime that was not a number — in a server's configuration, or in another
server's device authorization response — ended the process instead of producing an error.

No source break: no signature changed, and `OAuthServer.init` still does not throw. There are
behaviour changes, listed under **Changed**; the one most likely to be noticed is that a
provider configured with a zero or negative lifetime now refuses to issue, where it used to
issue something already expired.

### Fixed
- **A misconfigured lifetime now refuses token issuance instead of crashing.** `OAuthServer`
  takes `accessTokenLifetime`, `refreshTokenLifetime` and `authorizationCodeLifetime` as
  `TimeInterval`, in an initializer that cannot throw. All four token-issuing paths — the
  authorization-code grant, the refresh grant, the device grant and token exchange — computed
  `expires_in` as `Int(accessTokenLifetime)`. For `.nan`, `.infinity` or a value past `Int.max`
  that conversion is not an error but a trap: the first token request ended the process. And it
  ran last, so by then a token whose expiry was `Date() + NaN` had already been stored, and on
  the two single-use paths the authorization code or device code had already been spent.

  Each path now establishes the whole-second lifetime **before it reads, stores or spends
  anything**, and answers `server_error` — "This server's configured access-token lifetime is
  not a usable number of seconds, so it cannot issue a token." — when it cannot. Nothing is
  written and no code is consumed, so the same request succeeds once the configuration is
  corrected. The refresh-token lifetime is checked the same way on the two paths that issue a
  refresh token, and the authorization-code lifetime before a code is minted.

- **A malformed device authorization response is an error instead of a crash.**
  `DeviceFlow.poll(interval:expiresIn:…)` computed its poll bound as
  `Int(expiresIn / max(interval, 1)) + 1` from the authorization server's own `interval` and
  `expires_in` (RFC 8628 §3.2). A server stating a non-finite or out-of-range value — or a
  client decoding with non-conforming floats allowed — trapped the polling process. Both values
  must now be finite, positive and representable; otherwise `poll` throws `server_error` naming
  the field, **without calling `redeem`**. `server_error` rather than `invalid_request`,
  because RFC 6749 §5.2 defines the latter as a fault in what the client sent, and here the
  request was fine and the answer was not. The bound itself is computed with a checked
  conversion and a checked addition.

- **`TaskSleeper.sleep(for:)` no longer traps on an interval that is not a wait.** It converted
  with `UInt64(interval * 1_000_000_000)`, which traps for NaN, infinity, any negative, and
  anything over about 584 years. It throws `server_error` for those and sleeps otherwise.

- **Error bodies are encoded rather than interpolated.** The consent endpoint and the
  authorization endpoint's unregistered-redirect refusal built their JSON as
  `"{\"error\": \"\(error)\", \"error_description\": \"\(description)\"}"`. Every value
  reaching them was a literal in this package, so no malformed body was ever sent — but that
  was a property of the call sites, not of the construction, and a description containing a
  quote would have produced a body that either failed to parse or carried fields nobody wrote.
  All error bodies now go through one encoder.

- **A universal macOS build of anything that links the provider now links.** `CSQLite` was
  declared with `pkgConfig: "sqlite3"` and a Homebrew provider, so SwiftPM put Homebrew's library
  directory first on the link line. On Apple Silicon that copy is arm64 only: the x86_64 half of
  `xcodebuild -destination generic/platform=macOS` ignored it and every `sqlite3_*` symbol was
  undefined. `swift build` and `swift test` build one architecture and never showed it. On Apple
  platforms the package now names no provider and links the SDK's universal `libsqlite3`; Linux
  keeps its pkg-config hint and `apt` provider. Reproduced first with this package's own test
  bundles (`build-for-testing`, `SwiftOAuthProviderTests` and `SwiftOAuthConformanceTests` failed
  to link), which now build.

### Changed
- **A lifetime of zero, a negative, or under one second is refused**, on the same terms as a
  non-finite one. Such a server used to run: it issued tokens and codes that had already
  expired. `expires_in` is an integer on the wire and zero whole seconds is not a lifetime, so
  these are now the misconfiguration they always were. **If a test suite builds an
  `OAuthServer` with a negative lifetime to obtain an already-expired code or token, it will
  now see `server_error`** — this package's own suite did exactly that, and plants the expired
  code in storage instead.
- **A device code polled against a misconfigured provider answers `server_error` at once**,
  rather than `authorization_pending` until the user approves and a failure after.
- **`DeviceFlow.poll` refuses an `interval` of zero.** It used to be treated as one second for
  the poll bound and then waited as zero. RFC 8628 §3.2's default for an *absent* interval is
  five seconds, and `DeviceAuthorizationResponse` applies it when decoding, so a zero reaching
  `poll` was stated by the server, and asks a client to poll without waiting.
- **The bytes of an error body changed; its meaning did not.** Bodies are compact with sorted
  keys — `{"error":"invalid_request","error_description":"…"}` — where the consent endpoint's
  had a space after each colon and comma, and the token endpoint's key order varied from run to
  run. Any JSON parser reads both alike. A test comparing the raw string will notice.

### Added
- **`WholeSeconds`** in `SwiftOAuthCore` — `count(in:)` and `nanoseconds(in:)`, the checked
  conversions the fixes above share. Both return `nil` for a `TimeInterval` that is NaN,
  infinite or out of range, and neither substitutes a default: what a non-number means depends
  on whose it was.

## [1.0.0-beta.5] — 2026-09-08

A conformance fix. A provider built on `beta.4` refuses a client that sends the resource
identifier it was told to send, when that identifier differs only by a trailing slash.
Deployments seeing `invalid_target` against a value that looks correct want this.

No source break: the comparison changed, not the API.

### Fixed
- **A trailing slash was treated as a different resource.** `ResourceIndicatorPolicy` compared
  with `Set<URL>.contains`, which is exact string matching wearing a type. RFC 3986 §6.2.3
  makes an empty path equivalent to `/`, so `https://host:8081` and `https://host:8081/` are
  the same URI — but a policy configured with the first refused the second with
  `invalid_target`.

  The client that broke was the most correct one: it read `resource` from protected-resource
  metadata, passed it through a URL parser on the way to building the request, and got back
  the trailing slash. `new URL()` in JavaScript, `URL` in Swift and `urllib` in Python all do
  this, so the failure reached whichever client was most conformant and left the operator
  suspecting the client.

  Comparison is now on the RFC 3986 canonical form, applied to both sides so it does not
  depend on which was written by hand: scheme and host lowercased (§6.2.2.1), a default port
  elided (§6.2.3), an empty path as `/` (§6.2.3), and the fragment dropped, which RFC 8707 §2
  forbids on a resource identifier anyway.

  A **non-empty** path is deliberately untouched. `https://host/mcp` and `https://host/mcp/`
  are different URIs, and collapsing them would widen an audience rather than repair one.

- **A policy configured with a fragment matched nothing at all.** The client strips fragments
  before sending, so such a provider refused every request for the life of the deployment with
  no signal saying why. Both sides are canonicalised now, so the misconfiguration is harmless —
  a fragment is never sent to a server and cannot distinguish two audiences.

## [1.0.0-beta.4] — 2026-09-04

A security fix. A resource server built on `beta.3` or earlier honours access tokens minted for
other resources, so RFC 8707's protection was absent wherever one authorization server issues
for several APIs. **Upgrade rather than choose to.**

No source break: the audience check is the new default on an existing method, and honouring a
foreign audience is an added argument.

### Fixed
- **A resource server honoured tokens minted for other resources — RFC 8707's second half.**
  Issuing bound an audience correctly; consuming ignored it. `validateBearerToken` returned
  `.valid(ValidatedToken)` with `audience` populated and nothing obliged the caller to look at
  it, so `isValid` meant "this token exists and has not expired" rather than "honour this".
  Demonstrated on deployed servers: a token minted at one origin, planted in a second origin's
  store so absence could not explain a refusal, accepted with `200 OK`.

  The comparison is against the identifier the deployment **advertises**, not the issuer. Those
  are one string only for a colocated deployment; assuming otherwise would refuse correct tokens
  at any resource server whose authorization server is elsewhere — the `beta.2` defect
  reappearing in enforcement rather than metadata.

  An unbound token is still honoured. That is the permissive contract `ValidatedToken.audience`
  documents, not a mismatch, and refusing it would break every deployment that has not adopted
  resource indicators. Honouring a *foreign* audience now requires `acceptingAudiences: .any`.

- **The token endpoint required `client_id` in the body under `client_secret_basic`** — RFC 6749
  §2.3.1 puts the id in the header. `clientId(fromBasic:)` existed and documented exactly this;
  the introspection endpoint called it and the token endpoint did not, so the conformant request
  was the one refused with `invalid_request`.

### Noted
- **Why neither side caught it.** Issuing is testable with one server and is well tested here and
  in consumers. Consuming needs two servers and a token deliberately carried between them, which
  no single-server suite constructs. This package's conformance tests passed; so did the
  consumer's 255.
- **Fifth instance in one day of one shape: a value recorded and never read.** The others were a
  custom header, the consent form dropping `resource`, a configured path wired to nothing, and
  now the audience. One side writes, the other is assumed to read, and nothing on either side
  fails when it does not.

## [1.0.0-beta.3] — 2026-09-04

Cut to unblock the strict resource-indicator flip, which beta.2 made impossible: a consumer
attempting it had to back it out, because a client could not name a resource over HTTP at all.
No API change from beta.2.

### Fixed
- **The authorization endpoint discarded the `resource` parameter a client sent — RFC 8707.**
  `AuthorizationRequest.resource` existed and the server validated it correctly, but neither
  HTTP entry point populated it, so it was unconditionally `nil` for any client that speaks
  HTTP. Under a permissive policy this is invisible; under a strict one it refuses every
  authorization-code flow with `invalid_target`, including one whose error text tells the client
  to send the parameter it is already sending. Fixed in four places: GET `/authorize`, the
  consent page's construction, the hidden field it renders, and the approve action. The token
  endpoint was never affected.

  The hidden field is the substance of it. Forwarding only the POST parameter works for a client
  that re-sends and silently drops for a browser, which posts what the page rendered — the same
  defect through a narrower door, reachable from a real browser and not from a test that
  supplies form fields itself.

### Testing
- **A browser round trip covers the consent form**: render the page, parse every `<input>` out
  of the `<form>`, submit only those fields. It asserts what a browser does rather than what the
  page contains — the string assertions it joins would pass if the field were rendered with the
  wrong name, twice, or outside the form.

  Contributed by the SwiftMCPServer session with three weaknesses stated on handover. All three
  are addressed rather than inherited: the scan is bounded to the form element (fixed here
  rather than documented, since this package owns the page), a duplicated field name now fails
  instead of silently keeping the last, and entity decoding is real rather than theoretical —
  ``ConsentPage`` escapes `&`, and a resource identifier carrying a query string is ordinary.

  The suite has been seen to fail: reverting all four forwarding sites builds with **0 errors**
  and fails three of five tests. That count is recorded in the suite, because a suite that fails
  to compile and a suite that detects the bug look identical in a terminal.

### Documentation
- **``ResourceIndicatorPolicy`` now says that strict is enforced at three places, not one.**
  RFC 8707 §2.2 puts the resource on the authorization request, the code exchange, and every
  refresh. Migrating the first two makes the flow work end to end and a happy-path suite go
  green, so the migration reads as finished; the refresh then fails later with a correct
  `invalid_target`. A correct error arriving after you believed you were done is worse than a
  wrong one arriving immediately, because the first thing it contradicts is a conclusion you
  have already acted on. Flip it against a test that refreshes, not one that only obtains.

  Reported by the SwiftMCPServer consumer, which hit exactly this while running the flip.

### Noted
- **This blocked the strict resource-indicator flip**, which is the remaining policy step before
  1.0.0. It was found by a consumer attempting that flip and backing it out, not by this
  package's tests — the sixth such finding, and the second that a reader of the code could have
  caught and no test could, because every consent test runs under `allowsUnspecified: true`.
  That setting is well-reasoned and its comment is honest; the consequence was that no test of
  the HTTP consent path had ever run under a strict policy.

## [1.0.0-beta.2] — 2026-09-04

One fix, and it changes a signature — which is why it is a tag rather than a note on `main`.

### Compatibility

**`OAuthServer.init` requires a third argument with no default**, alongside `scopesSupported`
and `served`:

```swift
OAuthServer(storage: storage, issuer: issuer,
            scopesSupported: ["your:scopes"],
            served: .core,
            resourceIdentity: .colocated)   // this origin issues *and* protects
```

A deployment whose authorization server is somewhere else names it instead:

```swift
resourceIdentity: try ResourceIdentity(
    resource: "https://api.example.com",
    authorizationServers: ["https://auth.example.com"])
```

### Fixed
- **Protected-resource metadata described a deployment shape it assumed rather than knew.**
  `getProtectedResourceMetadata()` published `resource: issuer` and
  `authorizationServers: [issuer]`, which is correct exactly when one origin both issues tokens
  and protects the resource. RFC 9728 keeps the two fields separate because deployments
  routinely split them, and this package supports the split role already — `introspect` and
  `TokenIntrospector` exist so a resource server can validate a token it did not issue. Such a
  server published metadata naming *itself* as its authorization server, sending clients to
  authorize against something that issues nothing. A supported role with unreachable
  configuration is not really supported.

### Noted
- **No shipped deployment was affected**, so beta.1's "no known issues" was true when claimed
  and is not being retracted. This is tagged because the *signature* changed: anyone pinned to
  beta.1 should meet a compile error on the way to 1.0.0, not a silent change in what their
  server advertises.
- **The default was written and then removed.** `resourceIdentity` initially defaulted to
  `.colocated` while the doc comment above it said a default "would be right for most
  deployments and silently wrong for the rest" — documentation and code disagreeing, in the
  type family that exists to stop exactly that. Recorded because it was the fourth such
  mismatch found in this package in a day, and because the gate caught the stale doc example
  afterwards while the contradiction itself went unnoticed until re-reading.
- **beta.1's "no known issues" overstated one thing.** It claimed zero warnings; the gate was
  emitting two doc-lint warnings at that tag, and the check that reported it clean grepped for
  the PASSED line without ever reading the warning count. Both are fixed here — an undocumented
  `audience` parameter dating to 0.8.0, and the `resourceIdentity` parameter added above. The
  *code* claims in beta.1 hold; the claim about the gate did not, and grepping for a verdict
  while ignoring the findings underneath it is the same shape of error as the metadata defect
  this release fixes.
- This is the **fifth** instance of one defect: a metadata field the library computed from what
  it could see when only the operator knew the answer. The other four were endpoints, grant
  types, authentication methods, and DPoP algorithms. Each was found by a consumer running the
  change; none by this package's own tests.

## [1.0.0-beta.1] — 2026-09-04

The complete OAuth 2.1 surface the design proposal approved, exercised before the number is
claimed. **No known issues**: 45 of 45 quality-gate checkers with zero warnings, 454 tests, and
Linux CI green.

### Compatibility

**`OAuthServer.init` requires two new arguments, neither with a default:**

```swift
OAuthServer(storage: storage, issuer: issuer,
            scopesSupported: ["your:scopes"],   // or nil, meaning "advertise none"
            served: .core)                      // what this deployment actually routes
```

Both are required deliberately. A default for either produces a metadata document that promises
something the deployment may not honour, and that failure surfaces at a *client* rather than at
the server that made the claim. Forgetting should be a compile error.

**`TokenValidationResult.valid` carries a `ValidatedToken` struct** rather than associated values
(since 0.12.0). Update `case .valid(let a, let b)` to `case .valid(let token)`.

**Your database migrates to schema version 6 on first open** — audience columns for RFC 8707, a
key thumbprint and proof store for RFC 9449, a certificate thumbprint for RFC 8705, a device code
table for RFC 8628, and pushed requests for RFC 9126. Additive and idempotent throughout.

**PKCE is required.** A client sending no `code_challenge` is refused at the authorization
endpoint. Every release before 0.12.1 / 0.14.1 accepted one without.

**Coming from 0.7.x?** Read every entry between. Nothing here routes around 0.8.0's strict
resource indicators.

### What the beta is for

Everything below has tests and a clean gate. What it does not have is use. The proposal's own
criterion was that 1.0.0 is promoted only after the beta has been used, and the specific things
worth learning from use are: whether the strict resource-indicator default is the right default
in practice, whether `ServedCapabilities` covers what deployments actually vary, and whether the
DPoP and mTLS paths hold up against a real authorization server rather than this package's own.

### The complete surface

| RFC | What |
| :--- | :--- |
| 6749 / 7636 | Authorization code with PKCE — **required**, both endpoints |
| 6749 §6 | Refresh, with rotation |
| 7009 | Revocation |
| 7591 | Dynamic client registration |
| 7662 | Token introspection, both halves |
| 8414 / 9728 | Server and protected-resource metadata |
| 8628 | Device authorization grant |
| 8693 | Token exchange, narrowing only |
| 8705 | mTLS client authentication and certificate-bound tokens |
| 8707 | Resource indicators, both endpoints, strict by default |
| 9101 | JWT-secured authorization requests |
| 9126 | Pushed authorization requests |
| 9207 | Issuer identification |
| 9449 | DPoP, with replay protection |

Deliberately absent: **OpenID Connect**. An access token is not an authentication statement, and
treating one as proof of identity is the misuse OIDC exists to prevent. It returns after 1.0 as
its own module — authorization is not identity.

Also absent, because OAuth 2.1 removes them: the implicit grant and resource owner password
credentials. They are omitted rather than unimplemented.

## [0.14.1] — 2026-09-04

### Security

**PKCE was not required, and now is.** `code_challenge` was optional at the authorization
endpoint, and the token endpoint verified one only *if* the authorization code carried it — so a
client that omitted it received a code with no challenge and redeemed it with no verifier. An
intercepted authorization code was redeemable by whoever intercepted it, which is precisely what
PKCE exists to prevent.

`GrantType`'s documentation has stated "PKCE is required with it" since this package was
written. The documentation was correct and the implementation did not match it — the worse of
the two arrangements, because a reader checking the docs would conclude it was handled.

**Every release from 0.0.1 through 0.14.0 carries this defect.** The same fix is backported to
the 0.12 line as **0.12.1**, so a deployment bounded below 0.13 can take it without also taking
mTLS or token exchange.

**This is a behaviour change, not only a fix.** A client sending no `code_challenge` is now
refused at the authorization endpoint, where the error still reaches whoever can fix it rather
than arriving mid-flow after a code has been issued. Any client not already using PKCE must
start; on this package's client half it is already in use. The consent path routes through the
same request construction and is covered — consent is not a way around it.

Found by auditing this package against a list of eight properties a consumer said it relies on
and never re-checks. Seven held. This one did not, and nothing in either package would have
failed.

## [0.14.0] — 2026-09-03

RFC 8693 token exchange — the last feature before the 1.0.0 beta.

### Compatibility

**`GrantType` gains `tokenExchange`** — a source break only for an exhaustive `switch` with no
`default`. The compiler points at any site that needs an arm. This is the last grant type this
package adds before 1.0.

No schema change. No other break.

**Coming from 0.7.x–0.13.x?** Read those entries too. There is no route here except through
0.8.0's client refusals and the breaks in 0.10.0, 0.12.0 and 0.13.0.

### Added
- **Token exchange**, for a service acting with a token it was given rather than one it
  obtained: an API gateway calling a backend, a job running on a user's behalf, a service
  narrowing its own privilege before calling something less trusted.

  **An exchange may narrow privilege and never widens it.** That is the whole purpose, and the
  thing a naive implementation gets wrong: granting the scope a client asked for, without
  checking what the subject token carried, lets any holder of a read-only token mint an
  administrative one through a documented grant type — and the result looks entirely legitimate
  to everything downstream. Absent a requested scope, the subject's is inherited rather than the
  server's full set.

  Three further refusals, each closing a way the endpoint could launder a credential: an expired
  or unknown subject token, or expiry means nothing; a **bound** subject token, because
  exchanging one strips the binding and this endpoint would otherwise be a documented route
  around everything 0.12.0 and 0.13.0 added; and an ID token, which this package does not
  validate.

- **`TokenExchangeRequest` distinguishes impersonation from delegation.** Without an actor token
  the issued token is indistinguishable from one the subject obtained — an audit log can say
  whose token was used and nothing about who used it. With one, the log can answer *who did
  this*. A caller wanting delegation who forgets the actor token gets impersonation silently,
  so `isDelegation` is a property rather than something inferred at a call site.

  `actor_token_type` is dropped when there is no actor token, even if supplied: §2.1 gives it no
  meaning alone, so sending it produces a request the server must reject — and that rejection
  reads as malformed rather than as the mistake it is.

- **`issued_token_type` is required on decode.** A client holding a token that does not know its
  kind cannot know how it may be presented.

## [0.13.0] — 2026-09-03

RFC 8705 — mutual TLS client authentication and certificate-bound tokens.

### Compatibility

**No source break.** New types, new methods, one new property on `ValidatedToken` — and that
property is the first test of 0.12.0's decision to carry a struct rather than a widening list of
associated values. It arrived without a single `case .valid(let token)` needing to change. Under
the old shape this would have been the third arity break in five releases.

**Two enums gained cases**, which is a source break only for an exhaustive `switch` over them
with no `default`: `ClientAuthenticationMethod` gains `tlsClientAuth` and
`selfSignedTLSClientAuth`. The compiler will point at any site that needs an arm.

**Your database migrates to schema version 5 on first open** — one nullable column,
`access_tokens.certificate_thumbprint`. A server issuing no certificate-bound tokens gets a
column of nulls.

**Coming from 0.7.x–0.12.x?** Read those entries too. There is no route here except through
0.8.0's client refusals and the breaks in 0.10.0 and 0.12.0.

### Added
- **`SwiftOAuthMTLS`**, a new product and target. `MTLSTokenTransport` presents a client
  certificate through NIOSSL, because `URLSessionTokenTransport` cannot: corelibs-foundation's
  `URLCredential` has no identity-based initialiser and its source states there is no
  `SecIdentity` support. `NSURLAuthenticationMethodClientCertificate` *is* declared there, so
  code referencing it compiles and the challenge can be matched — but no credential can be
  constructed to answer it. The name is present and the capability is not.

  **What the separate target buys, stated precisely:** SwiftPM resolves every package-level
  dependency regardless, so the AsyncHTTPClient download is taken by everyone. What it avoids is
  *linking* NIO into a binary that never uses it, and compiling it on every build of the other
  targets. Worth having, and not the same as isolation.

- **`ClientAuthenticationMethod.tlsClientAuth` / `.selfSignedTLSClientAuth`**, plus a
  `sendsSecret` property. Neither mTLS method transmits a secret — that is the point, since
  nothing is sent that could be captured. `sendsSecret` is asked rather than inferred from the
  case, because code written before a method existed cannot guess the answer for it.

- **`CertificateBinding`** — `x5t#S256` computation and comparison. **An absent binding is not
  satisfied by anything.** Treating `nil` as "no requirement" would make every ordinary bearer
  token appear certificate-confirmed, so a caller checking this before honouring a request would
  accept unbound tokens as though they had passed a check they never took.

- **Certificate-bound tokens on the provider**, and `validateBearerToken` refuses them for the
  same reason it refuses DPoP-bound ones: accepting one there accepts it without the certificate
  being checked.

## [0.12.0] — 2026-09-03

RFC 9449 — DPoP. A token that only works for the client holding its key.

### Breaking

**`TokenValidationResult.valid` now carries a single `ValidatedToken` struct** instead of a list
of associated values:

```swift
case .valid(let clientId, let scope, _)   // before
case .valid(let token)                    // after — token.clientId, token.scope, …
```

This case has been widened twice in four releases: 0.8.0 added the audience, and this needed to
add the key binding. Each widening broke every exhaustive `case .valid(a, b)` in every consumer,
including ones with no interest in the feature that caused it — seven sites across two packages
paid for the first. Adding a property to a struct breaks nobody, so **this is one more break to
end a recurring one**, taken now because pre-1.0 is the only cheap moment.

**Your database migrates to schema version 4 on first open** — `access_tokens.key_thumbprint`
and a `dpop_proofs` table. Additive and idempotent; a server that never issues bound tokens gets
one nullable column and an empty table.

**Coming from 0.7.x–0.11.x?** Read those entries too. There is no route here except through
0.8.0's client refusals and 0.10.0's `GrantType` and `OAuthError` breaks.

### Added
- **`DPoPProof`** (Core) — create and verify proofs. Three of the four claims are checked here:
  `htm`, or a proof captured from a `GET` replays as a `DELETE`; `htu`, or a proof captured by
  one resource server replays against another; `iat`, or a proof never goes stale.

  `jti` is surfaced, not checked — refusing a replay needs memory of what has been seen, and
  that memory belongs to the server.

- **`DPoPSession`** (Client) — one key per session, a fresh proof per request, and the token
  presented with the `DPoP` scheme rather than `Bearer`. That distinction is load-bearing: a
  bound token sent as `Bearer` is either refused, or — on a server accepting both — accepted
  *without the proof being checked*, which silently discards the binding.

  The key is held in memory and not persisted. A restart costs a re-authorisation, which is the
  safe direction to fail in; persisting it would mean writing a private key to disk with the
  same protection needs as the tokens it guards.

- **Token binding and replay protection** (Provider). `claimProofIdentifier` decides by the
  *insert*, not by a preceding read: `INSERT OR IGNORE` on a primary key either succeeds or does
  not, atomically, where a check-then-insert would let two concurrent requests both find the
  identifier absent and both proceed — precisely the replay it exists to stop.

- **A cross-half conformance suite** for the four places the two halves must agree on one value.

### Fixed
- **`validateBearerToken` now refuses a bound token.** A server accepting one at the `Bearer`
  entry point accepts it *without checking any proof* — the token validates, the caller sees
  success, and the binding is silently gone. Nothing logs, and a search for "DPoP" in that
  consumer's sources finds nothing, so there is no thread to pull.

  The refusal is here rather than in these notes because documenting it puts the burden on every
  consumer with a Bearer path: know bound tokens exist, know they must be refused at that entry
  point, and write the check. The consumer who has not read this section is exactly the one it
  protects.

  Found by a consumer that checked its own code after the warning and found the shape in its own
  request handler — not exploitable there yet, since it issues no bound tokens, but live the
  moment it does.

## [0.11.1] — 2026-09-03

### Fixed
- **`AuthorizationServerMetadata.configuration(identifier:scope:)` could not carry a resource
  indicator**, so every consumer building a configuration from discovery got `resource: nil` no
  matter what the protected-resource metadata said. A client would discover the identifier it
  was supposed to send and then send nothing — and against a server with the strict policy 0.8.0
  introduced, be refused for it.

  The parameter is new and defaulted, so this is additive: existing call sites compile unchanged
  and keep their current behaviour. Callers that want the indicator now have somewhere to put it.

  Found while wiring SwiftMCPClient to send `resource`, which is the client-side half of
  adopting 0.8.0's strict default. The gap was invisible from inside this package: the client
  half shipped in 0.7.0, the provider half in 0.8.0, and nothing here connected the value
  discovery already had to the configuration that needed it.

## [0.11.0] — 2026-09-03

PAR (RFC 9126) and JAR (RFC 9101) — two ways of protecting an authorization request that
compose rather than compete. PAR hides the parameters from the browser; JAR proves who wrote
them. A pushed request is opaque but unsigned; a signed request in a URL is authentic but
visible.

### Compatibility

**Coming from 0.10.0:** no source break. New types and new methods only — no changed
signatures, no tightened defaults.

**One thing is not source-level:** your database migrates to schema version 3 on first open,
adding a `pushed_requests` table. Additive and idempotent, and a server that never accepts
pushed requests gets an empty table. It still changes data you own, which is why it is here
rather than under "Added".

**Coming from 0.7.x, 0.8.x or 0.9.x:** read those entries too. There is no route here except
through 0.8.0's client refusals and 0.10.0's `GrantType` and `OAuthError` breaks.

### Added
- **`OAuthServer.pushAuthorizationRequest(...)`** and **`consumePushedRequest(...)`** — RFC 9126.
  The reference is hashed at rest, 32 bytes, single-use, bound to the client that pushed it, and
  marked spent in the same step that reads it so two concurrent authorization requests cannot
  both succeed on one. Unknown, expired, spent and belonging-to-another-client are one answer,
  because distinguishing them lets a caller probe which references exist.

- **`RequestObject.verify(...)`** — RFC 9101. **A request object that does not verify is refused,
  and the query parameters are not used instead.** That is the whole feature: a server that falls
  back has built a signature an attacker can simply omit. There is deliberately no API returning
  parameters without verification, so the fallback cannot be written by accident.

  `iss` must be the client, `aud` must contain this server, and the inner `client_id` must match
  the outer one — closing, respectively: one client presenting another's signed object; an object
  addressed to a different authorization server being replayed here; and the server
  authenticating one client while honouring another's parameters.

- **`CompactJWS`** — a minimal JWS in compact serialization, **ES256 only**. swift-crypto carries
  every primitive and no JOSE layer, so this is written once here and reused by RFC 9449 rather
  than taking a JOSE dependency for two features.

  One algorithm, deliberately. The two most-exploited JWT flaws both come from a verifier acting
  on what the token says about itself: `alg: none`, and algorithm confusion where a token
  declares HS256 and a verifier uses the public key as an HMAC secret — the public key being
  public, anyone can forge it. Accepting exactly one algorithm makes both unrepresentable rather
  than guarded against. The header's `alg` is read only to refuse anything that is not ES256.

## [0.10.0] — 2026-09-03

RFC 8628, the device authorization grant — signing in on anything without a browser.

### Breaking

**`GrantType` gains `deviceCode`.** A source break for anyone switching exhaustively over it.
This is the change the design proposal argued must land before 1.0, on the grounds that
afterwards it costs a major version.

Its wire value is the URN `urn:ietf:params:oauth:grant-type:device_code`, not a short name. A
server matching on `"device_code"` refuses every conformant client, and the refusal reads as an
unsupported grant rather than as a typo.

**`OAuthError` gains three cases** — `authorizationPending`, `slowDown`, `expiredToken` — which
is a source break for the same reason. Without them a client sees a generic server error for
`authorization_pending`, the expected answer during most of a device flow, and cannot tell
"still waiting" from "something broke".

**Your database is migrated on first open**, to schema version 2, adding a `device_codes` table.
Additive and idempotent. Servers that never issue device codes still take the migration; it
creates an empty table and nothing else.

**Coming from 0.7.x or 0.8.x?** Read those entries too. There is no route here except through
0.8.0's client refusals.

### Added
- **`OAuthServer.authorizeDevice(clientId:scope:)`**, **`approveDeviceCode(userCode:subject:)`**
  and **`redeemDeviceCode(_:clientId:)`** — the provider half.

- **`DeviceFlow.poll`** — the client half. `slow_down` widens the wait that follows it and the
  widening persists; a client that applies it once and reverts keeps making the same mistake at
  the same rate. The loop also stops itself once the code's lifetime has passed: a server is not
  obliged to answer `expired_token` — it may simply have forgotten the code — so without a local
  bound a device left on a shelf polls indefinitely.

- **`TokenGenerator.generateUserCode()`** — eight characters from a twenty-letter alphabet with
  `0`/`O` and `1`/`I` excluded, those being the pairs people confuse when reading a code off one
  screen and typing it on another, which is the entire interaction this grant exists for. Vowels
  are excluded too, so a random code cannot spell something unfortunate on a television.

  A little over 34 bits, which is weak by credential standards and correct here: short-lived,
  rate-limited by the polling interval, and useless without the device code.

### Security notes for anyone implementing against this
- The device code is hashed at rest; the user code is not, deliberately — it is looked up by
  exactly what a person typed, and approving one authorises a session the approver cannot
  collect.
- A device code is bound to the client it was issued to. Without that check, a code seen in
  transit is redeemable by anyone who can name a client id, and client ids are public by design.
- It is single-use, and marked spent before the token is issued — the other order leaves a
  window in which two concurrent polls both collect a token.
- Unknown, not-yours and already-redeemed are indistinguishable to a caller, and unknown and
  expired are indistinguishable at the approval page. Otherwise it confirms which short codes
  exist, and they are short by design.

## [0.9.0] — 2026-09-03

RFC 7662 token introspection, both halves, and `WWW-Authenticate` parsing.

### Additive — but read this if you are on 0.7.x

**Coming from 0.8.0:** everything here is additive. New types, new methods, no changed
signatures, no tightened defaults, no schema change. A bound raise and nothing else.

**Coming from 0.7.x:** everything in 0.8.0's notes applies to you as well. This release adds
nothing on top of it, but there is no route to 0.9.0 except through 0.8.0, so you still take its
client refusals on the way through. Read that entry first; this one adds no migration of its
own.

The distinction matters because of who is likely to be reading. Anyone who followed 0.8.0's
advice and bounded their dependency is sitting at 0.7.1 — a population that release's own
warning created. **An additive release is only additive relative to a baseline, and the baseline
worth stating is the one consumers are actually on, which after a breaking release is the
version before it rather than the version after.** Bounded consumers accumulate at the last safe
version, which is exactly where a "nothing to plan around" note is least true.

### Added
- **`IntrospectionResult`** (Core) — RFC 7662's response. An expired, revoked or unknown token
  is `active: false`, **not** an error. That is §2.2 and it is the distinction implementations
  most often get wrong: a server answering `401` for an expired token makes every caller treat
  "this token is no good" as a transport failure, handled elsewhere, usually with a retry that
  cannot help.

  An inactive response carries nothing else — not scope, not client, not subject. A caller
  holding a dead token has proven nothing, and a response with claims in it is an oracle for
  probing tokens that are not theirs.

  `aud` decodes as a string or an array, per RFC 7519 §4.1.3. Handling one shape fails against
  half the providers in existence, at the moment a token is being checked.

- **`OAuthServer.introspect(token:)`** and **`OAuthHTTPHandler.handleIntrospectionRequest`**
  (Provider). The endpoint is authenticated, as §2.1 requires: left open it tells anyone whether
  any string is a live token, which turns a stolen token into a verified one and gives guessing
  a feedback signal. Authentication is checked before the token is looked at.

- **`TokenIntrospector`** (Client) — for a resource server validating a token it was handed. An
  inactive answer is returned, not thrown, so a caller can tell a revoked token from an
  unreachable server. The token travels in a form body, never a URL, because a token in a query
  string is a token in every log that records a path.

- **`BearerChallenge`** (Client) — `WWW-Authenticate` parsing, RFC 6750 §3. Asks for **exactly**
  the scopes the challenge names, not those added to what is already held: unioning them widens
  the grant on every `401` while each individual step looks like it is only asking for what it
  was told.

  Its parser scans rather than splitting on commas, because `error_description="Expired, please
  retry"` is a legal header that the obvious implementation truncates while inventing a
  parameter from the tail.

  It also reads RFC 9728's `resource_metadata` pointer, which closes the loop with RFC 8707: a
  client refused for naming no resource can follow it to find the identifier to send. The
  pointer is parsed, never fetched — following it would turn reading a header into a request to
  an address the header chose.

## [0.8.0] — 2026-09-03

### Read this first: taking 0.8.0 refuses every existing client

Not a configuration change — a deployment-ordering one. **A server that upgrades starts
refusing every client that does not send `resource`, which is every client written before this
release.** Verified from outside this package: SwiftMCPServer's Sources compiled completely
unchanged and its OAuth suite then failed six ways, all standard authorization-code exchanges
that send no resource indicator.

The server needs no configuration. Its clients all need a code change. For a server package
that is the harder half, because the operator taking the bump is usually not the person who
controls the clients.

If you cannot migrate clients at the same time, stage it deliberately:

```swift
OAuthServer(storage: storage, issuer: issuer,
            resourcePolicy: ResourceIndicatorPolicy(known: [...], allowsUnspecified: true))
```

That accepts requests naming no resource while you migrate, and tightens later by removing the
flag. It is the supported staging path, not a workaround — but it is opt-in on purpose, so that
a server issuing tokens good at every resource is a decision someone made rather than one they
inherited.

### Breaking, and it affects you even if you never touch resource indicators

**`TokenValidationResult.valid` gains a third associated value, `audience: URL?`.** Every
exhaustive pattern match on it must add a binding:

```swift
if case .valid(let clientId, let scope) = result        // before
if case .valid(let clientId, let scope, _) = result     // after
```

Seven sites across two packages so far — four here, three in SwiftMCPServer — none in
production sources, all in tests. Mechanical, but not nothing, and it hits consumers who have
no interest in RFC 8707 at all, which is why it leads.

Taken before 1.0 deliberately: after 1.0 it costs a major version.

### Also breaking: your database is migrated on first open
There was no migration mechanism before this release, so this is the first one. It is additive
and idempotent, and reopening an already-migrated database is tested — but it changes data you
own, on disk, and you should know before taking the bump. `:memory:` users are unaffected.

---

The RFC 8707 provider half. The client has sent `resource` since 0.7.0 and no server built on
this package read it — the asymmetry this release exists to close.

### Added
- **`ResourceIndicatorPolicy`** decides what a token is *for*. A known resource becomes the
  audience; an unknown one is refused with RFC 8707 §2's own `invalid_target`. Several distinct
  resources are refused rather than narrowed to the first, which would issue a token for an
  audience the client never asked for on its own. The same resource repeated is one audience,
  not an ambiguity.

  Prefer `.protecting(_:)`. The value it wants is the one the server already publishes as
  `resource` in its RFC 9728 metadata, and a hand-written policy that disagrees produces a
  server advertising a resource and refusing it — breaking the most conformant clients first,
  since they read the metadata and obeyed it.

- **`OAuthError.invalidTarget`**, mapping to 400. Distinct from `invalidScope` deliberately: a
  scope names what may be done, a resource names where. A client told its scope was wrong
  retries with different scopes and fails again, never learning the audience was the problem.

- **Issued tokens carry their audience**, and `TokenValidationResult.valid` reports it. Checked
  on refresh as well as on issue — a token that could shed its audience by being refreshed
  would be bound only until its first renewal.

- **A schema migration mechanism.** There was none: the schema is built with
  `CREATE TABLE IF NOT EXISTS`, so a column added to an existing table never appeared, and the
  failure would be a query naming a missing column at runtime, on deployed installations only,
  never in a test starting from `:memory:`. `PRAGMA user_version` now carries a version.

  The `CREATE` deliberately omits the new column, so every database — new or existing — arrives
  through the migration path rather than only upgrades taking it.

### Changed
- **The default is strict.** A request naming no resource is refused. Accepting it would make
  the safe configuration the one an operator has to go and find. `allowsUnspecified: true` is
  the opt-out.

- **`TokenValidationResult.valid` gains `audience`** — a source break for anyone matching it
  exhaustively. Taken now because after 1.0 it costs a major version.

- **`TokenRequest` gains `resource`**, defaulted, and the token endpoint reads repeats.
  `parseFormBody` keeps one value per key, which is right for OAuth's singular parameters and
  wrong for `resource`: a request naming two would have become a request naming the last, making
  the refusal of several unreachable from a real request.

### Known limitation
**Validation happens at the token endpoint, not the authorization endpoint.** RFC 8707 §2 has
the client send `resource` on both, and the refusal text says so because that is what a client
should do and it is forward-compatible. But `/authorize` currently accepts the parameter
without validating it or binding it to the authorization code, so the audience is decided when
the token is issued rather than when the code is granted.

The practical difference: a client can be granted a code and only then discover its resource is
unknown. Nothing is issued wrongly — the token endpoint still refuses — but the error arrives a
round trip later than it needs to. Closing it means carrying an audience on the authorization
code, which is a second schema change and its own release.

### Migration
On the server: raise the bound, update any `case .valid(_, _)` patterns to
`case .valid(_, _, _)`, and let the database migrate on first open. No configuration is needed
if you already serve correct protected-resource metadata — the policy defaults to your issuer.

On every client: send `resource`. This is the part that is not mechanical, and the part to plan
the rollout around. On this package's client it is `ProviderConfiguration.resource`, shipped in
0.7.0. Until a client sends it, that client is refused. Clients must send `resource`; on this package's client that
is `ProviderConfiguration.resource`, shipped in 0.7.0. A client that sends nothing is refused
with a description naming the value to send.

Note that `from: "0.7.1"` on a 0.x package is up-to-next-major, so 0.8.0 satisfies it. A
deployment relying on the permissive behaviour should bound its dependency before upgrading.

## [0.7.1] — 2026-09-02

Authorization changes required by MCP `2026-07-28`.

### Added
- **RFC 9207 issuer identification.** `AuthorizationResponse` carries the issuer that produced
  the code. A client validates it against the issuer it recorded before redeeming: without it, a
  code issued by one authorization server can be replayed against another the client also trusts.
- **`application_type` in Dynamic Client Registration**, `web` or `native`, defaulting to `web`
  per RFC 7591. Recorded on the client and echoed in the registration response, so a client can
  confirm the server stored what it declared — a silent disagreement is the redirect-URI conflict
  the field exists to prevent.
- **`ClientIDMetadataDocument`**, which MCP `2026-07-28` prefers over DCR. A client *is* an https
  URL and publishes its metadata there. The self-reference check — the document's `client_id`
  must equal the URL it was fetched from — is load-bearing: without it any host could publish a
  document claiming to be someone else's client. A metadata-document client is public by
  construction and registers with `token_endpoint_auth_method` `none`.

- **Fetching a metadata document, with an SSRF-safe policy.** The fetch is an authentication
  control, not plumbing: the document decides *who a client is*, so a permissive fetch lets an
  attacker point the authorization server at a document of their choosing, or at an internal
  address it can reach and they cannot.

  https only, refused **before any request is made** — a test asserts the transport was never
  called for a rejected scheme. The identifier is validated as `URLComponents` and only then
  turned into a `URL`, so an uncleared identifier never becomes fetchable. Redirects are not
  followed and the transport is documented as forbidden from following them, because that
  decision must live in one place. Private, loopback and link-local addresses are refused,
  the link-local cloud metadata endpoint among them. A 64KB cap bounds the read. The self-reference check still
  applies after fetching.

  Twelve adversarial cases, written before the implementation existed; the happy path is one of
  them. **Known limitation, documented on the type:** host checks apply to the URL, so a
  hostname that *resolves* to a private address is not caught. Closing DNS rebinding needs
  resolve-check-pin-and-connect, so a deployment treating untrusted identifiers as reachable
  should also restrict egress at the network layer.

### Fixed
- **`RegisteredClient` decodes records written before `application_type` existed.** The
  synthesized decoder made the new field required, which would have made every client already
  persisted in SQLite undecodable — the store would have lost every registration it held. An
  existing `OAuthModelsTests` decode caught it.

## [0.7.0] — 2026-09-01

### Fixed
- **This package did not compile on Linux at all.** Two files, and neither failure could show
  up on a Mac: `TokenTransport` uses `URLSession` and `URLRequest`, which live in
  `FoundationNetworking` rather than `Foundation` there; and `EncryptedFileClientStorage` logs
  through `os.Logger`, which is Apple-only, with the import guarded and every call site not.

  `URLSessionTokenTransport` is now `@unchecked Sendable`: `URLSession` is thread-safe and
  documented as such, but corelibs-foundation does not mark it `Sendable`, so the stored
  property passed on Apple platforms and failed on Linux alone.

  Found by SwiftMCPClient's CI, which had been **disabled at the repository level since
  2026-07-04** and was re-enabled 2026-09-01. Eighty-six errors, all of them here and none in
  the client.

  Logging on Linux is absent rather than replaced. What a caller acts on is the thrown error,
  which is identical everywhere; only the operator's breadcrumb is missing, and four lines did
  not justify a logging dependency.

### Added
- **RFC 8707 resource indicators.** `ProviderConfiguration.resource` names the API a token is
  *for*, and it is sent on the authorization request, the code exchange, and every refresh —
  §2 requires all three, and a token refreshed without it can come back audienced to something
  else, surfacing as `invalid_audience` at the resource long after the sign-in that would
  explain it.

  Without this a token is audience-less: an authorization server protecting several resources
  issues something all of them accept, so a token obtained for one service can be replayed
  against another.

  **MCP's 2025-06-18 revision requires clients to send it**, naming the canonical URI of the
  MCP server — so until now every MCP client built on this package was non-conformant with the
  revision it was otherwise implementing. `master_plan.md` had recorded the gap since the
  package was extracted.

  The value is normalised on the way in: RFC 8707 §2 requires an absolute URI with no fragment,
  and a fragment is a client-side concept the server never sees. A query string is kept, being
  part of what identifies the resource. One resource rather than several — the RFC permits the
  parameter to repeat, and token requests here carry form parameters as a dictionary, which
  cannot express a repeated key.

  Additive: a defaulted initialiser parameter, `nil` reproducing today's behaviour exactly.
  Six tests, written first.

## [0.6.0] — 2026-09-01

### Added
- **`OAuthConnection.refreshedAccessToken()` — refresh now, whatever the clock says.**
  `validAccessToken()` refreshes on expiry, which handles every case it can see. It cannot
  see the provider deciding a still-valid-looking token is no longer honoured: a revoked
  grant, a drifted clock, a dynamic client registration that expired underneath the
  credential it issued (RFC 7591 `client_secret_expires_at`). In all of those the only
  evidence is a `401` from an API call, and the only recovery is an exchange the local clock
  says is unnecessary.

  Requested by SwiftMCPClient, which cannot recover from a rejected token without it — a
  transport that refreshes only on predicted expiry has no answer to a server that refuses
  a token the clock says is fine.

  It joins a refresh already in flight rather than starting a second, including an ordinary
  one, because racing an exchange invalidates the token that exchange is about to return.
  A refusal arrives as `ConnectionError.reauthorizationRequired(hadPreviousToken:)`, which
  is the distinction a caller acts on: a revoked grant and a lost rotation need opposite
  responses. Deliberately **not** a routine call — against a rotating provider, forcing a
  refresh on a healthy connection spends a rotation for a token no better than the one held.

  Seven tests, written first.

## [0.5.0] — 2026-08-28

### Added
- **A DocC catalogue for each library.** The package has depended on
  `swift-docc-plugin` since before any of this and `master_plan.md` commits to "DocC on
  public types", but no target owned a catalogue, so `doc-lint` had nothing to examine
  and said so rather than passing vacuously.

  Each landing page says what the module is *for* and groups its symbols under headings
  that name the job rather than the kind — "Authorizing", "Persisting what comes back",
  "What the server refuses" — because a topic list sorted by `struct`/`enum`/`protocol`
  tells a reader what the compiler already told them.

  The catalogues are declared as `resources: [.copy(...)]`, not `exclude:`.
  `swift-docc-plugin` locates a catalogue through the target's `sourceFiles`, which
  `exclude:` removes it from — so excluding would have silenced SwiftPM's unhandled-file
  warning by handing DocC nothing, and `doc-lint` would then have gone green over an
  article it never opened.

### Fixed
- **Fourteen broken documentation links**, invisible until `doc-lint` had a catalogue to
  run against. Five were `` ``OAuthError`` `` and one `` ``ClientAuthenticationMethod`` ``
  written as symbol links from `SwiftOAuthClient` to types that live in
  `SwiftOAuthCore` — DocC resolves per module, so a link across one silently resolves to
  nothing. Those are now plain code spans, which say the same thing and claim less. The
  rest were stale: `exchange(authorizationCode:verifier:)` and
  `fromEnvironment(provider:environment:reading:)` had both grown a parameter since the
  sentences pointing at them were written, and a `- Parameters:` entry documented
  `replacing`, the argument label, where DocC wants `previous`, the name.

- **Storage tests generate their tokens instead of imitating them.** Eight fixtures were
  hand-written strings shaped like the real thing — `"mcp_at_test_token_12345"` against
  `TokenGenerator.generateAccessToken()`'s `mcp_at_` + 32 bytes. They now call the
  generator, so the storage layer is exercised against the token shape it will actually
  be given, and the fixture cannot drift from the format if it changes.

- **`createsFileBasedDatabase` uses the URL-native `FileManager` API.** `atPath:` takes a
  path string that has already lost what the `URL` knew about itself; `removeItem(at:)`
  and `checkResourceIsReachable()` do not.

- **Every `## Usage` example compiles.** Nine `doc-comment-code` errors, surfaced
  when that checker briefly entered the default set upstream. They had been wrong
  for as long as they existed.

  `PKCE` and `TokenGenerator` referred to values a server receives —
  `receivedVerifier`, `storedChallenge`, `provided` — without saying where they
  come from. Each is now bound to the value generated earlier in the same fence,
  which also makes the round trip visible: the verifier the client kept is the one
  the server checks against the challenge it stored.

  `OAuthServer` and `OAuthStorage` now take their request objects and client as
  function parameters rather than conjuring them. Constructing a
  `ClientRegistrationRequest`, an `AuthorizationRequest` and a `TokenRequest`
  inline would have buried what the examples are about — what the server *does*
  with a request, not how one is parsed off the wire.

- **Every force unwrap in the test suite is now `try #require`.** Twenty-five
  `safety` errors, all in `Tests/`. The note that recorded them argued that a force
  unwrap in a test is often deliberate — a nil there should fail loudly — and under
  XCTest that would be right. Under swift-testing with `--parallel` it is not: a trap
  takes down the entire runner, so one nil fails all four targets and reports a stack
  frame instead of an assertion. `rules/test_driven_development.md` says exactly this,
  and the suite had already decided — 23 `try #require` calls across six files.
  `OAuthHTTPHandlerTests.swift` was simply the file that never got converted. So this
  was not a style decision left open; it was a conversion left unfinished.

  Ten of the twenty-five were `String.data(using: .utf8)!`, which cannot return nil for
  any Swift string. Those became `Data(_:utf8)` — non-optional, and one less line that
  reads like a risk is being taken where none is.

- **`TestClock`'s `@unchecked Sendable` justification now sits where the auditor looks
  for it**, directly above the declaration rather than as the first line of the type
  body. The reasoning was recorded from the start; only its placement was wrong.

### Fixed (gate)
- **`--check all` passes: 45 of 45 checkers, 0 errors, 0 warnings.** It had never run to
  the end before — `[safety]` stopped it, and the 39 checkers behind the stop had never
  reported at all. Getting there took 25 force unwraps, 2 errors that only became visible
  once the run reached them, 14 stale doc links, three missing DocC catalogues, and
  18 `[safety]` warnings.

  Of those 18: ten were real and were fixed. Four went to changes worth making anyway —
  two redirect-mismatch tests now use `https://attacker.example`, since the point of
  those tests is a URI that does not match the one registered, the scheme was never
  the point, and `attacker.example` is reserved by RFC 2606 where `evil.com` is a domain
  somebody owns.

  The last four carry a `// SECURITY:` justification, which is what that mechanism is
  for. All four are on **negative tests** — where the bad practice is the *input*,
  because the code under test exists to refuse it, and no scanner reading `Tests/` can
  tell "does X" from "proves X is rejected":

  - Two insecure `http://` URLs in `DiscoveryTests` that
    `#expect(throws: DiscoveryError.insecureEndpoint(...))` proves are refused. Rewriting
    either to `https://` would assert that a *valid* endpoint is rejected.
  - A four-line test helper that parses a callback literal into a `URL` and issues no
    request, flagged as SSRF.
  - `let credentials = "\(client.clientId):\(clientSecret)"`, flagged as a hardcoded
    secret on the strength of the variable's name; the value is interpolated from a
    secret `registerClient` generated three lines earlier.

  Each justification says which of those it is. That is the difference between a
  justification and a suppression: the comment has to be true, and a reader can check it.

  One thing worth keeping from the attempt to avoid needing them: binding a discovery URL
  to a constant named `tokenEndpoint` cleared an `insecure-transport` warning and raised a
  `hardcoded-secret` one, because the new name contained "token". Renaming code to satisfy
  a matcher moves findings around; it does not remove them.

## [0.4.0] — 2026-08-06

### Added
- **`GrantType.clientCredentials`** — RFC 6749 §4.4, the standard grant for
  machine-to-machine access. Previously excluded alongside the two grants OAuth 2.1
  removes, which conflated two different things: implicit and password are unsafe,
  while client credentials is simply user-less by design. Excluding it made the client
  half unable to consume a large class of third-party APIs that offer no alternative.
  **Client-side only** — `OAuthServer` dispatches on the raw wire string and still
  returns `unsupported_grant_type`, now pinned by `ProviderRejectsClientCredentials`.
- **iOS support** — the package declares `.iOS(.v17)` alongside macOS. The client half
  depends only on Foundation and Crypto, so it runs wherever Swift does; the provider
  half is simply never built for iOS because nothing there depends on it.

### Added (previously unreleased)
- **`EncryptedFileClientStorage`** — the persistent counterpart to the in-memory store, so an
  application need not make its user authorise again after a restart. AES-GCM over the whole
  file, so which providers a user has connected is not readable either
- A wrong key or a tampered file **throws** rather than reading as empty: an empty read looks
  like a first run, and a first run invites a caller to overwrite a file it could not read

## [0.3.0] — 2026-08-06

### Added
- **The authorization half of the client.** `beginAuthorization(redirectURI:)` generates the
  state and PKCE pair; `completeAuthorization(callback:pending:)` validates the callback and
  exchanges the code. The `state` is compared first, in constant time, and a duplicated one
  resolves first-occurrence-wins so an appended value cannot override the real one
- **Discovery (RFC 8414) and dynamic client registration (RFC 7591).** A client pointed at an
  arbitrary server has no pre-registered credentials, so both are unavoidable rather than
  conveniences
- Discovered endpoints are **bound to the issuer's origin**, host and port. Without it a
  fetched metadata document is an instruction to post an authorization code, a client secret
  and a refresh token to whatever host it names
- **A conformance test target.** The two halves do not depend on each other, so nothing
  checked they agreed on the wire; each had passed its own suite against its own idea of the
  format

### Fixed
- `OAuthError` declared `Codable` but used the synthesized conformance, which for an enum with
  associated values emits `{"invalidRequest":{"_0":…}}` — valid JSON that no OAuth peer can
  read

## [0.2.0] — 2026-08-06

`SwiftOAuthProvider`, extracted from SwiftMCPServer.

### Added
- **`SwiftOAuthProvider`** — extracted from SwiftMCPServer: authorization server, HTTP
  handler, consent page, SQLite storage. 114 tests moved with it
- `OAuthError.standardDescription` — the RFC 6749 §5.2 meaning of a code, emitted when no
  specific detail was supplied

### Fixed
- `OAuthError` declared `Codable` but used the *synthesized* conformance, which for an enum
  with associated values emits `{"invalidRequest":{"_0":…}}` — valid JSON that no OAuth peer
  can read. Now encodes `{"error":…,"error_description":…}` as RFC 6749 §5.2 requires

### Changed
- The authorization endpoint **refuses `code_challenge_method=plain`**, and metadata no
  longer advertises it. Anything unrecognised is refused too, rather than falling through
  to S256
- The provider's duplicate `OAuthError` and `TokenResponse` are gone; both halves now share
  Core's. They were ambiguous for any consumer linking both

### Added
- **`SwiftOAuthCore`** — PKCE, token generation, `TokenResponse`, `OAuthError`, grant types.
  28 tests
- PKCE verified against **RFC 7636 Appendix B's published vectors** rather than against
  itself: a wrong derivation still round-trips internally while failing every real server
- `plain` removed as a challenge method. Under it the challenge *is* the verifier, so an
  attacker who intercepts the authorization request holds everything needed to redeem the
  code — the attack PKCE exists to prevent
- Implicit and password grants are **absent** rather than rejected, so a provider built on
  this cannot accidentally support them and a client cannot request them
- `TokenResponse` carries `x_refresh_token_expires_in`, which RFC 6749 does not define but
  Intuit and others send; a client that ignores it cannot tell a lapsing connection from a
  healthy one

### Decided
- **SwiftMCPClient is the harness for the client half**, as SwiftMCPServer is the control for
  the provider half. They implement opposite roles of the same protocol, so once both adopt
  this package the client can authorise against the provider in-process — a full
  authorization-code exchange with PKCE, a refresh, and a rotation, offline and
  deterministic. Better than a mock, because neither side is a stub written to agree with the
  other
- The weakness is recorded rather than assumed: a closed loop can be mutually conformant and
  both wrong. Two external anchors already exist — the client half faces Intuit through
  a host application, the provider half faces Claude connecting to the user's MCP servers

## [0.1.0] — 2026-08-06

First tagged release: `SwiftOAuthCore` and the client half.

### Added
- **`SwiftOAuthClient`** — `OAuthConnection`, a rotation-safe token lifecycle behind one
  method, `validAccessToken()`. Concurrent refreshes join one exchange rather than racing;
  credentials persist before the new access token is returned; a failed write hands the
  credential back inside the error rather than losing it
- `OAuthClientStorage` as a protocol, with in-memory and deliberately-failing implementations
- Credential variables namespaced by application as well as provider and environment

## [0.0.1] — 2026-08-06

Scaffold and design. Nothing is implemented.

### Added
- Project scaffold: three targets — `SwiftOAuthCore`, `SwiftOAuthProvider`,
  `SwiftOAuthClient` — with neither half depending on the other
- `project/plans/proposals/SwiftOAuthDesign.md`, the full design: two storage protocols
  rather than one, `consume` rather than get-then-delete for single-use artifacts, and the
  three refresh-rotation hazards the client half exists to handle
- `project/master_plan.md`

### Decided
- **OAuth 2.0 on the wire, OAuth 2.1 semantics by policy.** The inherited implementation
  already meets four of 2.1's six changes; this package closes the other two by requiring
  PKCE and advertising `S256` only. Both are breaking for a client relying on the loose
  behaviour. MCP's authorization spec mandates 2.1, so optional PKCE would leave an MCP
  server non-conformant with the protocol it serves
- **Multi-tenancy from the start** — `ConnectionID` is (tenant, provider, realm). Retrofitting
  it would mean migrating stored credentials
- **Expiry is swept automatically**, on a timer the provider owns and reports. Exposing the
  call and leaving it to a consumer's cron means it does not happen — which is what the
  inherited implementation does today

### Noted
- **RFC 8707 resource indicators are not implemented.** Required by MCP's 2025-06-18 revision
  to bind each access token to a specific server; a follow-on, not a blocker

Nothing is implemented yet. The extraction from SwiftMCPServer is sequenced so that
SwiftMCPServer's own quality gate acts as the control: if it cannot be made green against the
extracted package, the extraction was wrong and is reverted rather than patched.

[Unreleased]: https://github.com/jpurnell/swift-oauth/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/jpurnell/swift-oauth/compare/v1.1.2...v1.2.0
[1.1.2]: https://github.com/jpurnell/swift-oauth/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/jpurnell/swift-oauth/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/jpurnell/swift-oauth/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-rc.2...v1.0.0
[1.0.0-rc.2]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-rc.1...v1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.24...v1.0.0-rc.1
[1.0.0-beta.24]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.23...v1.0.0-beta.24
[1.0.0-beta.23]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.22...v1.0.0-beta.23
[1.0.0-beta.22]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.21...v1.0.0-beta.22
[1.0.0-beta.21]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.20...v1.0.0-beta.21
[1.0.0-beta.20]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.19...v1.0.0-beta.20
[1.0.0-beta.19]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.18...v1.0.0-beta.19
[1.0.0-beta.18]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.17...v1.0.0-beta.18
[1.0.0-beta.17]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.16...v1.0.0-beta.17
[1.0.0-beta.16]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.15...v1.0.0-beta.16
[1.0.0-beta.15]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.14...v1.0.0-beta.15
[1.0.0-beta.14]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.13...v1.0.0-beta.14
[1.0.0-beta.13]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.12...v1.0.0-beta.13
[1.0.0-beta.12]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.11...v1.0.0-beta.12
[1.0.0-beta.11]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.10...v1.0.0-beta.11
[1.0.0-beta.10]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.9...v1.0.0-beta.10
[1.0.0-beta.9]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.8...v1.0.0-beta.9
[1.0.0-beta.8]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.7...v1.0.0-beta.8
[1.0.0-beta.7]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.6...v1.0.0-beta.7
[1.0.0-beta.6]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.5...v1.0.0-beta.6
[1.0.0-beta.5]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.4...v1.0.0-beta.5
[1.0.0-beta.4]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.3...v1.0.0-beta.4
[1.0.0-beta.3]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.2...v1.0.0-beta.3
[1.0.0-beta.2]: https://github.com/jpurnell/swift-oauth/compare/v1.0.0-beta.1...v1.0.0-beta.2
[1.0.0-beta.1]: https://github.com/jpurnell/swift-oauth/compare/v0.14.1...v1.0.0-beta.1
[0.14.1]: https://github.com/jpurnell/swift-oauth/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/jpurnell/swift-oauth/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/jpurnell/swift-oauth/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/jpurnell/swift-oauth/compare/v0.11.1...v0.12.0
[0.11.1]: https://github.com/jpurnell/swift-oauth/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/jpurnell/swift-oauth/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/jpurnell/swift-oauth/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/jpurnell/swift-oauth/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/jpurnell/swift-oauth/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/jpurnell/swift-oauth/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/jpurnell/swift-oauth/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/jpurnell/swift-oauth/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/jpurnell/swift-oauth/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/jpurnell/swift-oauth/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/jpurnell/swift-oauth/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jpurnell/swift-oauth/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jpurnell/swift-oauth/compare/v0.0.1...v0.1.0
[0.0.1]: https://github.com/jpurnell/swift-oauth/releases/tag/v0.0.1
