#!/bin/sh
# Regenerates the Ed25519 SignedData fixture with `openssl cms -sign` (RFC 8419: SHA-512 digest):
# an Ed25519 root, an Ed25519 signer it issues, and a message carrying the signer's certificate.
# Certificates are valid for 100 years so the test needs no fixed time of interest.
set -eu
OPENSSL=${OPENSSL:-openssl}
W=$(mktemp -d "${TMPDIR:-/tmp}/ed25519.XXXXXX")
trap 'rm -f "$W"/*; rmdir "$W"' EXIT
cd "$(dirname "$0")"
"$OPENSSL" genpkey -algorithm ed25519 -out "$W/root.key"
"$OPENSSL" req -x509 -new -key "$W/root.key" -subj "/CN=certval-cms Ed25519 test root" -days 36500 \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -outform DER -out root.der
"$OPENSSL" genpkey -algorithm ed25519 -out "$W/signer.key"
"$OPENSSL" req -new -key "$W/signer.key" -subj "/CN=certval-cms Ed25519 test signer" -out "$W/signer.csr"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$W/ext"
"$OPENSSL" x509 -req -in "$W/signer.csr" -CA root.der -CAform DER -CAkey "$W/root.key" -set_serial 2 \
  -days 36500 -extfile "$W/ext" -out "$W/signer.pem"
printf 'certval-cms Ed25519 signed content' > "$W/content"
"$OPENSSL" cms -sign -binary -nodetach -md sha512 -in "$W/content" -signer "$W/signer.pem" \
  -inkey "$W/signer.key" -outform DER -out signed.der
