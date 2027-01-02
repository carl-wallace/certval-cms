# Changelog
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), except that
an increase to the minimum supported Rust version is not treated as a breaking change.

## [0.1.0-rc.5] - 2027-01-02

### Fixed
- A signer whose issuer matches the name of a trust anchor but requires a different key is validated
  using the rollover certificate from the message. Previously, the trust anchor was used by name
  and the path failed.

### Changed
- Paths through a message's CA certificates are built by certval's `prepare_paths`. Requires certval
  0.2.0-rc.7.
- `verify_signed_data` and `verify_signed_data_async` refuse a message carrying more than 64
  certificates. `set_max_message_certificates` stores another limit in the settings.
- `verify_signed_data_async` adds to the `PkiEnvironment` only the message's CA certificates that are
  on a path from a trust anchor to a signer whose signature verified. It added all of them first.

## [0.1.0-rc.4] - 2026-12-11

### Added
- `vet_certificate_stapled` and `vet_certificate_stapled_async`: vetting with a certval `Stapler`
  supplying revocation data the caller holds.
- An `eddsa` feature turning on certval's software Ed25519 signature verification.
- `verify_signed_data` and `verify_signed_data_async` staple the CRLs and RFC 5940 OCSP responses
  a SignedData carries into each signer's paths before validating them. Other revocation
  information formats are skipped.

### Fixed
- A SignedData carrying an OCSP response as RFC 5940 describes failed to decode
  (RustCrypto/formats#2543). Decoded with internal copies of the types until `cms` releases the fix.

### Changed
- The CA certificates a SignedData message carries are added to the `PkiEnvironment`'s certificate
  source, and its partial paths are extended with certval's `expand_partial_paths` rather than found
  again in full. Requires certval 0.2.0-rc.6.
- Synchronous vetting builds and validates the `PkiEnvironment`'s paths with certval's
  `build_and_validate_local`, as the asynchronous vetting does with `build_and_validate`. When the
  builder says why it found no path (for instance, no certificate source registered), both return
  that error rather than `NoPathsFound`.

## [0.1.0-rc.3] - 2026-12-08

### Added
- `CmsEnvironment::verify_signed_data_async` and `CmsEnvironment::vet_certificate_async`, which vet
  with certval's `build_and_validate`: issuers the `PkiEnvironment`'s certificate source lacks are
  retrieved with a caller-supplied `CertificateFetcher`, and, with certval's `remote` feature,
  revocation is checked over the network as the settings ask. They take `&mut self`, since the
  `PkiEnvironment` is changed: the message's CA certificates and the issuers fetched are added to its
  certificate source. `Error::PkiEnvironmentShared` is returned when its `Arc` has other references.
  The synchronous functions differ only in fetching nothing and checking revocation with local data.
- `SignerPolicy::FirstValid`: verification stops at the first signer that verifies, and
  `VerifiedSignedData::unchecked` lists the signers after it, which were not checked.

### Changed
- Synchronous vetting (`vet_certificate`, and `verify_signed_data` with settings) validates each path
  with certval's `validate_one_path_local`, as the asynchronous functions do: through the
  `PkiEnvironment`'s registered validators, with the trust anchor's constraints applied when the
  settings enforce them.
- `SignerPolicy::All` is renamed `AllMustVerify`, and `SignerPolicy::Any` is replaced by
  `ReportAll`, which checks and reports every signer without a verdict: the result is `Ok` even when
  no signer verified. `FirstValid` is the policy that requires at least one. A message that cannot be
  read, or that has no signers, is still an error under every policy.
- `VerifiedSignedData::signers` is renamed `verified_signers`.
- SignedData verification checks one signer at a time, its signature and then, with settings, its
  certificate, stopping once the policy is decided: under `SignerPolicy::AllMustVerify` at the first
  failure, before later signers' signatures are checked. The content is hashed once per digest
  algorithm rather than once per signer.
- `BuiltSignedData`, what `SignedDataBuilder::build` returns, is renamed `SignedDataWithReport`.
- `EncryptKeyTransport::encrypt_key_transport`, and `CmsEnvironment::encrypt_key_transport`, return a
  `KeyTransportOutput` with an `encrypted_key` field rather than the bare encrypted key, as key
  agreement and KEM return `KeyAgreeOutput` and `KemOutput`.

### Removed
- `CmsEnvironment::unwrap_content_info`, with `Unwrapped` and `Layer`. Nested content is processed by
  calling `decrypt_enveloped_data` and `verify_signed_data` in turn, each inner structure placed back
  in a ContentInfo of the type the enclosing layer gives.
- `SingleSigningCredential` and `SingleRecipientCredential`, sources holding one credential. A single
  key is passed to the operation directly (`Signer::explicit`, or the credential argument of
  `decrypt_enveloped_data`); a source is for finding keys by identifier among many.

## [0.1.0-rc.2] - 2026-11-15

### Changed
- CMS messages are parsed as BER: SignedData, EnvelopedData, AuthEnvelopedData, KEM recipient info
  and nested content may use indefinite lengths and constructed strings, as Bouncy Castle and
  `openssl cms -stream` write them. A SignedData's eContent split into OCTET STRING segments is
  joined before its digest is checked.

## [0.1.0-rc.1] - 2026-11-12

Initial release. Builds, decrypts, signs and verifies EnvelopedData, AuthEnvelopedData and
SignedData with every cryptographic operation performed through a plug point on a `CmsEnvironment`:
content encryption and decryption (`EncryptContent`, `DecryptContent`), key transport, key agreement
and KEM recipient key management (`EncryptKeyTransport`, `EncryptKeyAgreement`, `EncryptKem`), the
private keys that decrypt and sign (`RecipientCredential`, `SigningCredential`) and the sources that
find them by identifier, sources of recipients' and signers' certificates, and a shared certval
`PkiEnvironment` for hashing, signature verification and certificate vetting. RustCrypto
implementations of each, and `SoftwareRecipientKey` and `SoftwareSigningKey` for keys in memory,
with ML-KEM and ML-DSA keys read in all three RFC 9935 and RFC 9881 forms.

Decryption matches recipients by identifier rather than trying each one, and continues a failed
RSAES-PKCS1-v1_5 key transport with a random content-encryption key (RFC 3218), so that malformed
padding cannot be told apart from a wrong key and the recipient cannot serve as a padding oracle.
An AuthEnvelopedData content type other than id-data is bound by a content-type authenticated
attribute, which the builder adds and decryption requires (RFC 5083).
SignedData objects may have any number of signers, with an ESSCertIDv2 binding each signer's certificate 
unless omitted by configuration; and detached or pre-hashed content; `SignerCredential` adapts any `signature::Signer`, and
`CredentialSigner` presents any `SigningKey` as one, for x509-cert's and x509-ocsp's builders.
`SigningKey` is a signing key known by its public key, which every `SigningCredential` is; a key
with no certificate yet, such as `SoftwareKey`, implements it alone.
Certificates are vetted when settings are given, signers' through the CA certificates a message
contains when the `PkiEnvironment` lacks a path, and the outcome is reported (`Vetting`).
`unwrap_content_info` processes nested messages. Features `rsa` and `pqc` turn on certval's software
RSA and post-quantum verification, and `pqc` ML-DSA and SLH-DSA signing, with the SHAKE128/256
message digests RFC 9814 pairs with SLH-DSA's SHAKE parameter sets. The crate reuses `cms`'s ASN.1
types and
defines its own `RecipientInfoBuilder`; it and its dependencies are `no_std` with `alloc`, given a
`getrandom` backend. MSRV 1.89.