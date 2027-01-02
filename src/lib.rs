#![doc = include_str!("../README.md")]
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs, rust_2018_idioms, unused_qualifications)]

extern crate alloc;

mod algorithms;
mod content;
mod credential;
mod decrypt;
mod enveloped;
mod environment;
mod environment_traits;
mod error;
mod ess;
mod recipient;
mod revocation_info;
mod signed;
mod software;
mod verify;
mod vetting;

pub use algorithms::{
    ContentEncryptionAlgorithm, KdfAlgorithm, KeyAgreementAlgorithm, KeyTransportAlgorithm,
    KeyWrapAlgorithm, ID_ALG_HKDF_WITH_SHA256, ID_ALG_HKDF_WITH_SHA384, ID_ALG_HKDF_WITH_SHA512,
};
pub use content::{
    content_decryption_parameters, decrypt_content_rust_crypto, encrypt_content_rust_crypto,
    ContentParameters, GcmParameters,
};
pub use credential::{
    contains_email_address, recipient_matches, subject_matches, unpad_pkcs1v15, CredentialOrigin,
};
pub use decrypt::DecryptedContent;
pub use enveloped::{AuthEnvelopedDataBuilder, EnvelopedDataBuilder};
pub use environment::CmsEnvironment;
pub use environment_traits::{
    CertificateLookup, ContentEncryptionOutput, DecryptContent, EncryptContent, EncryptKem,
    EncryptKeyAgreement, EncryptKeyTransport, KemOutput, KeyAgreeOutput, KeyTransportOutput,
    RecipientCertificateSource, RecipientCredential, RecipientCredentialSource,
    SharedRecipientCredential, SharedSigningCredential, SignerCertificateSource, SigningCredential,
    SigningCredentialLookup, SigningCredentialSource, SigningKey,
};
pub use error::{Error, Result};
pub use recipient::{
    ecc_cms_shared_info, kem_other_info, recipient_identifier, KemRecipient, KeyAgreeRecipient,
    KeyTransRecipient, RecipientInfoBuilder,
};
pub use signed::{
    default_signature_algorithm, rsa_pss, signer_identifier, signer_matches, CredentialSignature,
    CredentialSigner, DigestAlgorithm, IncludeCertificates, SignedDataBuilder,
    SignedDataWithReport, Signer, SignerCredential, SignerPublicKey, SignerReport,
};
pub use software::{
    cek_from_ecdh_secret, cek_from_kem_secret, encrypt_kem_rust_crypto,
    encrypt_key_agreement_rust_crypto, encrypt_key_transport_rust_crypto, wrap_with_ecdh_secret,
    SeedAndExpandedKey, SeedOrExpandedKey, SoftwareKey, SoftwareRecipientKey, SoftwareSigningKey,
};
pub use verify::{
    certificates_only, max_message_certificates, set_max_message_certificates, CertificateOrigin,
    SignerPolicy, VerifiedSignedData, VerifiedSigner, PS_MAX_MESSAGE_CERTIFICATES,
    PS_MAX_MESSAGE_CERTIFICATES_DEFAULT,
};
pub use vetting::{KeyUse, Vetting};
