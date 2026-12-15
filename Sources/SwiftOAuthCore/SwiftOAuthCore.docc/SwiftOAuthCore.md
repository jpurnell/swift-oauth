# ``SwiftOAuthCore``

The wire OAuth's two roles share: grant types, token responses, error codes, and PKCE.

## Overview

A provider and a client share almost no logic. What they do share is the *format* of
what passes between them — and both halves of a protocol getting that format
independently right is how interoperability bugs are made.

So this module holds value types and cryptographic primitives, and no behaviour beyond
them. Nothing here opens a socket, reads a database, or decides policy. That is the
point: both `SwiftOAuthProvider` and `SwiftOAuthClient` depend on this module, so a
change here moves two working systems at once, and the smaller the surface, the less
often that has to happen.

### PKCE is the reason this module exists

``PKCE`` is where the shared vocabulary stops being an analogy. The client generates a
verifier and derives a challenge from it; the provider stores the challenge and, at
token exchange, checks the verifier against it. One side generates, the other
validates, and the two must agree bit for bit on the base64url encoding and the SHA-256
input.

Splitting that across two packages means two implementations of one derivation, which
either agree or produce an authorization failure nobody can debug from either side
alone. ``PKCE/generateCodeChallenge(verifier:method:)`` and
``PKCE/verifyCodeChallenge(verifier:challenge:method:)`` are the same code, called
from both ends.

### What 1.0 freezes

From 1.0.0 every public declaration in `SwiftOAuthCore`, `SwiftOAuthProvider`, `SwiftOAuthClient`,
`SwiftOAuthMTLS` and `SwiftOAuthProviderConformance` is kept, and five rules govern a 1.x release:

1. A public enum gains no new case. A new condition arrives as a new type.
2. A new requirement on a public protocol ships with a default, and a default never silently drops
   what it was given: it does the work or it throws.
3. Adding a defaulted parameter or property is a minor release; removing, renaming or reordering is
   a major one.
4. Behaviour a consumer can rely on is contract once a consumer's test pins it, and a new guaranteed
   behaviour gets a conformance check in the same release.
5. A breaking change in any of those five products is a major version for all of them, because they
   ship together.

Not contract: the wording of `error_description`, the HTML of the consent and device pages, log
messages, the SQLite table layout and `currentSchemaVersion`, default lifetimes, and the algorithm
removal date (`CompactJWS.es384RemovalDate`), which is policy and moves in a minor release.

### Signatures come from SwiftSigning

``CompactJWS`` has no JWS implementation of its own: the header, base64url, the signing input and
the signature encodings are SwiftSigning's `JWSSigner` and `JWSVerifier`. What this module adds is
policy. The verification policy accepts ES384 through ``CompactJWS/es384RemovalDate`` and ML-DSA-87
where the process can verify it, and nothing else, ES256 included. A header's `alg` selects
nothing by itself, which is what keeps `alg: none` and algorithm confusion out of reach. The
token's type is enforced: ``DPoPProof`` requires `dpop+jwt`, and the provider's request objects
require `oauth-authz-req+jwt`. It signs ES384 unless a host passes another signer.
``CompactJWS/verifiableAlgorithms(now:)`` is what a server advertises.

The thumbprint a DPoP-bound token carries, ``DPoPProof/thumbprint(of:)``, is still a SHA-256:
RFC 9449 defines it that way, whatever curve the key is on.

### Errors are values, not strings

``OAuthError`` is the RFC 6749 §5.2 error set as a Swift enum, and
``OAuthErrorResponse`` is its wire form. Encoding an error to `invalid_grant` and
decoding `invalid_grant` back are inverse operations on the same type — a client that
receives one gets the same case the provider raised, rather than a string it has to
match on.

### Grants this package will not name

``GrantType`` omits `implicit` and `password`. OAuth 2.1 removes both, and having no
spelling for them is a stronger position than having one that is discouraged in a doc
comment.

`client_credentials` is present, which is a different judgement: it is not unsafe, only
user-less, and a client that cannot spell it cannot consume a large class of
machine-to-machine APIs. A provider built on this package issues it only when the
deployment opts in, and only to clients an operator created, each held to a fixed set of
scopes; every other deployment answers `unsupported_grant_type`.

## Topics

### Proof Key for Code Exchange

- ``PKCE``
- ``PKCEError``

### Signed tokens and proof of possession

- ``CompactJWS``
- ``DPoPProof``

### Naming the exchange

- ``GrantType``
- ``ResponseType``
- ``ClientAuthenticationMethod``

### What comes back

- ``TokenResponse``

### When it does not

- ``OAuthError``
- ``OAuthErrorResponse``

### Generating tokens

- ``TokenGenerator``

### Lifetimes as integers

- ``WholeSeconds``
