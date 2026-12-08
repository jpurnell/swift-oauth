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

### One signature algorithm

``CompactJWS`` signs and verifies with ES384, ECDSA over P-384 with SHA-384, and with nothing
else. ``DPoPProof`` and the provider's request objects are built on it, so they share that
one algorithm. A header's `alg` is read only to refuse a token that declares anything else,
ES256 included; it never selects how a token is verified, which is what keeps `alg: none`
and algorithm confusion out of reach.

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
