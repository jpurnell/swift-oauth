#!/bin/sh
# Known answers for the tokens swift-oauth accepts through SwiftSigning, made with the OpenSSL
# command line (3.5 or later; these were made with 4.1.0). Run in an empty directory.
# The private keys are deleted at the end: only public keys and signatures are kept.
set -eu
b64u() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
raw_rs() { python3 -I -c '
import sys
d = open(sys.argv[1], "rb").read(); n = int(sys.argv[2])
i = 2 if d[1] < 0x80 else 2 + (d[1] & 0x7f)
out = b""
for _ in range(2):
    l = d[i + 1]; v = d[i + 2:i + 2 + l]; i += 2 + l
    out += int.from_bytes(v, "big").to_bytes(n, "big")
sys.stdout.buffer.write(out)' "$1" "$2"; }
input() { printf '%s.%s' "$(printf '%s' "$1" | b64u)" "$(printf '%s' "$2" | b64u)"; }
REQUEST='{"iss":"client-1","aud":"https://mcp.example.com","client_id":"client-1","redirect_uri":"https://app.example.com/callback","scope":"read"}'
PROOF='{"htm":"GET","htu":"https://api.example.com/resource","iat":1562262616,"jti":"mldsa-proof-1"}'

# ML-DSA-87 from the seed 00..1f; no context string, as RFC 9964 requires; deterministic.
openssl genpkey -algorithm ML-DSA-87 -pkeyopt hexseed:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f -out mldsa.pem
openssl pkey -in mldsa.pem -pubout -outform DER | tail -c 2592 > mldsa.pub
PUB=$(b64u < mldsa.pub)
KID="mldsa87:$(openssl dgst -sha384 -r mldsa.pub | cut -d' ' -f1)"
sign_mldsa() { openssl pkeyutl -sign -inkey mldsa.pem -in "$1.input" -out "$1.sig" -pkeyopt deterministic:1
  openssl pkeyutl -verify -inkey mldsa.pem -in "$1.input" -sigfile "$1.sig" >/dev/null
  printf '%s.%s' "$(cat "$1.input")" "$(b64u < "$1.sig")" > "$1.jws"; }
H1="{\"alg\":\"ML-DSA-87\",\"typ\":\"dpop+jwt\",\"jwk\":{\"alg\":\"ML-DSA-87\",\"kty\":\"AKP\",\"pub\":\"$PUB\"}}"
input "$H1" "$PROOF" > mldsa_proof.input; sign_mldsa mldsa_proof
H2="{\"alg\":\"ML-DSA-87\",\"typ\":\"oauth-authz-req+jwt\",\"kid\":\"$KID\"}"
input "$H2" "$REQUEST" > mldsa_request.input; sign_mldsa mldsa_request
printf '%s' "{\"alg\":\"ML-DSA-87\",\"kty\":\"AKP\",\"pub\":\"$PUB\"}" | openssl dgst -sha256 -binary | b64u > mldsa.jkt

# P-384: a typed request object with a derived kid.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.pem 2>/dev/null
openssl pkey -in p384.pem -pubout -outform DER | tail -c 97 > p384.x963
KID384="es384:$(openssl dgst -sha384 -r p384.x963 | cut -d' ' -f1)"
H3="{\"alg\":\"ES384\",\"typ\":\"oauth-authz-req+jwt\",\"kid\":\"$KID384\"}"
input "$H3" "$REQUEST" > es384_request.input
openssl dgst -sha384 -sign p384.pem -out es384_request.der es384_request.input
openssl dgst -sha384 -verify p384.pem -signature es384_request.der es384_request.input >/dev/null
raw_rs es384_request.der 48 > es384_request.raw
printf '%s.%s' "$(cat es384_request.input)" "$(b64u < es384_request.raw)" > es384_request.jws
rm mldsa.pem p384.pem
