//! SignedData: messages signed here with every signature algorithm and verified again, with and
//! without vetting; several signers and the signer policy; signers found through sources; the
//! failures (a changed content, signature or content type, no signers); a signer whose intermediate
//! CA only the message carries; certificates-only messages; and asynchronous verification, which
//! fetches issuers and adds the message's CA certificates to the PkiEnvironment passed.
//!
//! With `CERTVAL_CMS_OPENSSL` set to an `openssl` command, messages `openssl cms -sign` builds are
//! verified here, and messages built here are verified by `openssl cms -verify`.

mod common;

use std::process::Command;
use std::sync::{Arc, Mutex};

use certval::{CertFile, CertSource, CertVector, PathValidationStatus, PkiEnvironment};
use certval_cms::{
    certificates_only, max_message_certificates, rsa_pss, set_max_message_certificates,
    signer_identifier, CertificateOrigin, CmsEnvironment, CredentialOrigin, DigestAlgorithm, Error,
    IncludeCertificates, KeyUse, SignedDataBuilder, Signer, SignerCertificateSource, SignerPolicy,
    SigningCredentialLookup, SoftwareSigningKey, VerifiedSignedData, Vetting,
    PS_MAX_MESSAGE_CERTIFICATES_DEFAULT,
};
use cms::{content_info::ContentInfo, signed_data::SignedData, signed_data::SignerIdentifier};
use common::{
    anchored_pki_environment, ca_extensions, ca_issuers, day, email_address, environment,
    extension, issue_by, key_usage, pki_environment, rng, settings, Ca,
};
use const_oid::db::rfc5911::{ID_CONTENT_TYPE, ID_DATA, ID_ENVELOPED_DATA};
use const_oid::db::rfc5912::{ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_BASIC_CONSTRAINTS, ID_SHA_256};
use const_oid::ObjectIdentifier;
use der::{
    asn1::{BitString, OctetString, SetOfVec},
    Any, Decode, Encode,
};
use elliptic_curve::Generate as _;
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::{
    ext::{
        pkix::{AuthorityKeyIdentifier, BasicConstraints, KeyUsages, SubjectKeyIdentifier},
        Extension,
    },
    name::Name,
    Certificate,
};

const MESSAGE: &[u8] = b"certval-cms signed content";

const DIGESTS: [DigestAlgorithm; 3] = [
    DigestAlgorithm::Sha256,
    DigestAlgorithm::Sha384,
    DigestAlgorithm::Sha512,
];

/// A signer's certificate and private key as PKCS #8.
struct Signatory {
    cert: Certificate,
    pkcs8: Vec<u8>,
}

impl Signatory {
    fn credential(&self) -> SoftwareSigningKey {
        SoftwareSigningKey::from_pkcs8_der(self.cert.clone(), &self.pkcs8).unwrap()
    }
}

fn rsa_signatory(ca: &Ca, serial: u8) -> Signatory {
    rsa_signatory_with(ca, serial, vec![key_usage(KeyUsages::DigitalSignature)])
}

fn rsa_signatory_with(ca: &Ca, serial: u8, extensions: Vec<Extension>) -> Signatory {
    let key = rsa::PrivateKey::new(&mut rng(), 2048).unwrap();
    let spki = key.to_public_key().to_public_key_der().unwrap();
    Signatory {
        cert: ca.issue(spki.as_bytes(), serial, extensions, day()),
        pkcs8: key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
    }
}

macro_rules! ec_signatory {
    ($curve:ident, $ca:expr, $serial:expr) => {{
        let key = $curve::SecretKey::generate_from_rng(&mut rng());
        let spki = key.public_key().to_public_key_der().unwrap();
        Signatory {
            cert: $ca.issue(
                spki.as_bytes(),
                $serial,
                vec![key_usage(KeyUsages::NonRepudiation)],
                day(),
            ),
            pkcs8: key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
        }
    }};
}

fn sign(env: &CmsEnvironment, signer: Signer<'_>) -> ContentInfo {
    SignedDataBuilder::new(MESSAGE)
        .add_signer(signer)
        .build(env)
        .unwrap()
        .content_info
}

fn assert_verifies_vetted(env: &CmsEnvironment, ci: &ContentInfo, name: &str) {
    let verified = env
        .verify_signed_data(ci, None, Some(&settings()), SignerPolicy::AllMustVerify)
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(verified.content, MESSAGE, "{name}");
    assert_eq!(verified.content_type, ID_DATA, "{name}");
    assert_eq!(verified.verified_signers.len(), 1, "{name}");
    let signer = &verified.verified_signers[0];
    assert!(matches!(signer.vetting, Vetting::Validated(_)), "{name}");
    assert_eq!(
        signer.certificate_origin,
        CertificateOrigin::Message,
        "{name}"
    );
    assert!(signer.message_ca_certificates.is_empty(), "{name}");
}

// ---- round trips

#[test]
fn rsa_pkcs1v15_and_pss_with_each_digest() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 2);
    let credential = signatory.credential();
    for digest in DIGESTS {
        let ci = sign(&env, Signer::explicit(&credential).digest(digest));
        assert_verifies_vetted(&env, &ci, &format!("PKCS #1 v1.5 {digest:?}"));
        let ci = sign(
            &env,
            Signer::explicit(&credential)
                .digest(digest)
                .signature_algorithm(rsa_pss(digest).unwrap()),
        );
        assert_verifies_vetted(&env, &ci, &format!("PSS {digest:?}"));

        // The signature algorithm alone chooses the digest.
        let ci = sign(
            &env,
            Signer::explicit(&credential).signature_algorithm(rsa_pss(digest).unwrap()),
        );
        assert_verifies_vetted(&env, &ci, &format!("PSS {digest:?} by signature algorithm"));
        assert_eq!(signer_digest_algorithms(&ci), vec![digest.oid()]);
    }

    // A digest other than the one the signature algorithm uses is refused.
    assert!(matches!(
        SignedDataBuilder::new(MESSAGE)
            .add_signer(
                Signer::explicit(&credential)
                    .digest(DigestAlgorithm::Sha256)
                    .signature_algorithm(rsa_pss(DigestAlgorithm::Sha384).unwrap())
            )
            .build(&env),
        Err(Error::InvalidInput(_))
    ));
}

/// Each signer's digestAlgorithm, in SignerInfo order.
fn signer_digest_algorithms(ci: &ContentInfo) -> Vec<const_oid::ObjectIdentifier> {
    signed_data(ci)
        .signer_infos
        .0
        .iter()
        .map(|si| si.digest_alg.oid)
        .collect()
}

macro_rules! ecdsa_round_trips {
    ($curve:ident) => {{
        let ca = Ca::new("CN=test CA");
        let env = environment(&ca, &[]);
        let signatory = ec_signatory!($curve, ca, 3);
        let credential = signatory.credential();
        for digest in DIGESTS {
            let ci = sign(&env, Signer::explicit(&credential).digest(digest));
            assert_verifies_vetted(&env, &ci, &format!("{} {digest:?}", stringify!($curve)));
        }
    }};
}

#[test]
fn ecdsa_on_p256() {
    ecdsa_round_trips!(p256);
}

#[test]
fn ecdsa_on_p384() {
    ecdsa_round_trips!(p384);
}

#[test]
fn ecdsa_on_p521() {
    ecdsa_round_trips!(p521);
}

/// A message `openssl cms -sign` built with an Ed25519 signer and SHA-512 (RFC 8419), whose
/// certificate an Ed25519 root issued (`tests/examples/ed25519/generate.sh`), verifies and is
/// vetted with certval's software Ed25519, which this crate's `eddsa` feature turns on.
#[cfg(feature = "eddsa")]
#[test]
fn ed25519_from_openssl_verifies_and_is_vetted() {
    use certval::{CertFile, CertSource, CertVector, TaSource};

    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/examples/ed25519");
    let root = std::fs::read(format!("{dir}/root.der")).unwrap();
    let ci = ContentInfo::from_der(&std::fs::read(format!("{dir}/signed.der")).unwrap()).unwrap();

    let cps = settings();
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    let mut anchors = TaSource::new();
    anchors.push(CertFile {
        filename: "root.der".into(),
        bytes: root,
    });
    anchors.initialize().unwrap();
    pe.add_trust_anchor_source(Box::new(anchors));
    let mut certs = CertSource::new();
    certs.initialize(&cps).unwrap();
    pe.add_certificate_source(Box::new(certs));
    let mut env = CmsEnvironment::new();
    env.populate_software();
    env.set_pki_environment(Arc::new(pe));

    let verified = env
        .verify_signed_data(&ci, None, Some(&cps), SignerPolicy::AllMustVerify)
        .unwrap();
    assert_eq!(verified.content, b"certval-cms Ed25519 signed content");
    assert_eq!(verified.verified_signers.len(), 1);
    let signer = &verified.verified_signers[0];
    assert!(matches!(signer.vetting, Vetting::Validated(_)));
    assert_eq!(signer.certificate_origin, CertificateOrigin::Message);
}

#[test]
fn without_settings_the_signer_is_not_vetted() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 4);
    let ci = sign(&env, Signer::explicit(&signatory.credential()));
    let verified = env
        .verify_signed_data(&ci, None, None, SignerPolicy::AllMustVerify)
        .unwrap();
    assert!(matches!(
        verified.verified_signers[0].vetting,
        Vetting::NotPerformed
    ));
}

#[test]
fn several_signers_each_verify_and_report() {
    let ca = Ca::new("CN=test CA");
    let mut env = environment(&ca, &[]);
    let rsa = rsa_signatory(&ca, 5);
    let ec = ec_signatory!(p256, ca, 6);
    env.add_signing_credential_source(SingleSigningCredential::new(Arc::new(ec.credential())));
    let rsa_key = rsa.credential();
    let built = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&rsa_key))
        .add_signer(
            Signer::by_identifier(signer_identifier(&ec.cert).unwrap())
                .digest(DigestAlgorithm::Sha384),
        )
        .build(&env)
        .unwrap();
    assert_eq!(built.signers[0].credential, CredentialOrigin::Explicit);
    assert_eq!(built.signers[1].credential, CredentialOrigin::Source(0));
    let verified = env
        .verify_signed_data(
            &built.content_info,
            None,
            Some(&settings()),
            SignerPolicy::AllMustVerify,
        )
        .unwrap();
    assert_eq!(verified.verified_signers.len(), 2);
    assert!(verified.failed.is_empty());
}

/// Finds one certificate by signer identifier, as a store the message does not carry would.
struct Directory(Certificate);

impl SignerCertificateSource for Directory {
    fn find_signer_certificate(
        &self,
        _env: &CmsEnvironment,
        sid: &SignerIdentifier,
    ) -> certval_cms::Result<Option<Certificate>> {
        Ok(certval_cms::signer_matches(sid, &self.0).then(|| self.0.clone()))
    }
}

#[test]
fn a_signer_certificate_the_message_omits_is_found_through_a_source() {
    let ca = Ca::new("CN=test CA");
    let mut env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 7);
    let credential = signatory.credential();
    let ci = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&credential))
        .include_certificates(IncludeCertificates::None)
        .build(&env)
        .unwrap()
        .content_info;
    assert!(matches!(
        env.verify_signed_data(&ci, None, None, SignerPolicy::AllMustVerify),
        Err(Error::NoMatchingSigner)
    ));
    env.add_signer_certificate_source(Directory(signatory.cert.clone()));
    let verified = env
        .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::AllMustVerify)
        .unwrap();
    assert_eq!(
        verified.verified_signers[0].certificate_origin,
        CertificateOrigin::Source(0)
    );
}

#[test]
fn a_signer_identified_by_issuer_and_serial_is_so_despite_a_subject_key_identifier() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 35);
    let credential = signatory.credential();
    let by_default = signed_data(&sign(&env, Signer::explicit(&credential)));
    assert!(matches!(
        by_default.signer_infos.0.iter().next().unwrap().sid,
        SignerIdentifier::SubjectKeyIdentifier(_)
    ));
    let ci = sign(
        &env,
        Signer::explicit(&credential).identified_by_issuer_and_serial(),
    );
    match &signed_data(&ci).signer_infos.0.iter().next().unwrap().sid {
        SignerIdentifier::IssuerAndSerialNumber(iasn) => {
            assert_eq!(&iasn.issuer, signatory.cert.tbs_certificate().issuer());
            assert_eq!(
                &iasn.serial_number,
                signatory.cert.tbs_certificate().serial_number()
            );
        }
        other => panic!("{other:?}"),
    }
    assert_verifies_vetted(&env, &ci, "issuer and serial");
}

// ---- failures

fn signed_data(ci: &ContentInfo) -> SignedData {
    SignedData::from_der(&ci.content.to_der().unwrap()).unwrap()
}

fn content_info(sd: &SignedData) -> ContentInfo {
    ContentInfo {
        content_type: const_oid::db::rfc5911::ID_SIGNED_DATA,
        content: Any::encode_from(sd).unwrap(),
    }
}

#[test]
fn a_changed_content_fails_the_message_digest() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 8);
    let mut sd = signed_data(&sign(&env, Signer::explicit(&signatory.credential())));
    sd.encap_content_info.econtent =
        Some(Any::encode_from(&OctetString::new(b"other content".to_vec()).unwrap()).unwrap());
    match env.verify_signed_data(&content_info(&sd), None, None, SignerPolicy::AllMustVerify) {
        Err(Error::Crypto(e)) => assert_eq!(e, "the message digest does not match the content"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn a_changed_signature_fails_verification() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = ec_signatory!(p256, ca, 9);
    let mut sd = signed_data(&sign(&env, Signer::explicit(&signatory.credential())));
    let mut infos: Vec<_> = sd.signer_infos.0.iter().cloned().collect();
    let mut signature = infos[0].signature.as_bytes().to_vec();
    let last = signature.len() - 1;
    signature[last] ^= 1;
    infos[0].signature = OctetString::new(signature).unwrap();
    sd.signer_infos = cms::signed_data::SignerInfos::try_from(infos).unwrap();
    assert!(matches!(
        env.verify_signed_data(&content_info(&sd), None, None, SignerPolicy::AllMustVerify),
        Err(Error::Certval(_))
    ));
}

/// RFC 5754, section 3: a SignerInfo whose digestAlgorithm is not the hash its signatureAlgorithm
/// uses is malformed, whichever hash the signature would verify under.
#[test]
fn a_digest_algorithm_the_signature_algorithm_does_not_use_is_refused() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = ec_signatory!(p256, ca, 29);
    let mut sd = signed_data(&sign(&env, Signer::explicit(&signatory.credential())));
    let mut infos: Vec<_> = sd.signer_infos.0.iter().cloned().collect();
    infos[0].digest_alg = DigestAlgorithm::Sha384.algorithm_identifier();
    sd.signer_infos = cms::signed_data::SignerInfos::try_from(infos).unwrap();
    assert!(matches!(
        env.verify_signed_data(&content_info(&sd), None, None, SignerPolicy::AllMustVerify),
        Err(Error::InvalidInput(_))
    ));
}

/// A digest algorithm no registered implementation hashes is declined, as a signature algorithm
/// none verifies is, and not reported as a certval failure.
#[test]
fn a_digest_algorithm_no_implementation_hashes_is_unrecognized() {
    use const_oid::db::rfc5912::RSA_ENCRYPTION;
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 31);
    let mut sd = signed_data(&sign(&env, Signer::explicit(&signatory.credential())));
    let mut infos: Vec<_> = sd.signer_infos.0.iter().cloned().collect();
    // MD5, which nothing registered hashes, with rsaEncryption, which names no hash itself.
    infos[0].digest_alg = spki::AlgorithmIdentifierOwned {
        oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.2.5"),
        parameters: None,
    };
    infos[0].signature_algorithm = spki::AlgorithmIdentifierOwned {
        oid: RSA_ENCRYPTION,
        parameters: Some(Any::null()),
    };
    sd.signer_infos = cms::signed_data::SignerInfos::try_from(infos).unwrap();
    assert!(matches!(
        env.verify_signed_data(&content_info(&sd), None, None, SignerPolicy::AllMustVerify),
        Err(Error::Unrecognized)
    ));
}

/// A signer named by identifier whose certificate a source holds, with a key usage that does not
/// permit signing, is reported for the key usage, as vetting would report it.
#[test]
fn a_named_signing_credential_refused_for_key_usage_says_so() {
    let ca = Ca::new("CN=test CA");
    let mut env = environment(&ca, &[]);
    let encipherment_only =
        rsa_signatory_with(&ca, 32, vec![key_usage(KeyUsages::KeyEncipherment)]);
    env.add_signing_credential_source(SingleSigningCredential::new(Arc::new(
        encipherment_only.credential(),
    )));
    let sid = signer_identifier(&encipherment_only.cert).unwrap();
    assert!(matches!(
        SignedDataBuilder::new(MESSAGE)
            .add_signer(Signer::by_identifier(sid))
            .build(&env),
        Err(Error::Certval(certval::Error::PathValidation(
            PathValidationStatus::InvalidKeyUsage
        )))
    ));
    // Found by email address, where several may answer, it is simply not among them.
    assert!(matches!(
        SignedDataBuilder::new(MESSAGE)
            .add_signer(Signer::by_subject(
                encipherment_only.cert.tbs_certificate().subject().clone()
            ))
            .build(&env),
        Err(Error::NoMatchingSigner)
    ));
}

/// The builder adds content-type and message-digest; a second one from the caller would make a
/// message the verifier refuses, so the build refuses it first.
#[test]
fn a_signed_attribute_the_builder_adds_is_refused() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 33);
    let credential = signatory.credential();
    let mut values = SetOfVec::new();
    values.insert(Any::encode_from(&ID_DATA).unwrap()).unwrap();
    let content_type = x509_cert::attr::Attribute {
        oid: ID_CONTENT_TYPE,
        values,
    };
    assert!(matches!(
        SignedDataBuilder::new(MESSAGE)
            .add_signer(Signer::explicit(&credential).signed_attribute(content_type))
            .build(&env),
        Err(Error::InvalidInput(_))
    ));
}

/// Debug on a key names its certificate and the kind of key, never the key; on an environment,
/// what is registered where.
#[test]
fn debug_output_names_keys_without_showing_them() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 34);
    let shown = format!("{:?}", signatory.credential());
    assert!(shown.contains("CN=entity 34"), "{shown}");
    assert!(shown.contains("Rsa"), "{shown}");
    assert!(shown.len() < 200, "{shown}");
    let shown = format!("{env:?}");
    assert!(shown.contains("pki_environment: true"), "{shown}");
    assert!(shown.contains("encrypt_content: 1"), "{shown}");
}

#[test]
fn a_content_type_attribute_that_does_not_match_is_refused() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 10);
    let mut sd = signed_data(&sign(&env, Signer::explicit(&signatory.credential())));
    sd.encap_content_info.econtent_type = ID_ENVELOPED_DATA;
    assert!(matches!(
        env.verify_signed_data(&content_info(&sd), None, None, SignerPolicy::AllMustVerify),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn the_signer_policy_decides_whether_one_failure_fails_the_message() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let good = rsa_signatory(&ca, 11);
    let other = Ca::new("CN=other CA");
    let untrusted = rsa_signatory(&other, 12);
    let (good_key, untrusted_key) = (good.credential(), untrusted.credential());
    let ci = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&good_key))
        .add_signer(Signer::explicit(&untrusted_key))
        .build(&env)
        .unwrap()
        .content_info;
    assert!(env
        .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::AllMustVerify)
        .is_err());
    let verified = env
        .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::ReportAll)
        .unwrap();
    assert_eq!(verified.verified_signers.len(), 1);
    assert_eq!(verified.failed.len(), 1);
}

/// An environment trusting `ca` whose hashing records the digest algorithm of every hash of
/// [`MESSAGE`], i.e. every message digest computed for a signer.
fn digest_recording_environment(ca: &Ca) -> (CmsEnvironment, Arc<Mutex<Vec<ObjectIdentifier>>>) {
    let Ok(mut pe) = Arc::try_unwrap(pki_environment(ca, &[])) else {
        unreachable!("a new PkiEnvironment has one owner")
    };
    let digests = Arc::new(Mutex::new(vec![]));
    let recorded = digests.clone();
    pe.clear_calculate_hash_callbacks();
    pe.add_calculate_hash_callback(
        move |pe: &PkiEnvironment, alg: &AlgorithmIdentifierOwned, buffer: &[u8]| {
            if buffer == MESSAGE {
                recorded.lock().unwrap().push(alg.oid);
            }
            certval::calculate_hash_rust_crypto(pe, alg, buffer)
        },
    );
    let mut env = CmsEnvironment::new();
    env.populate_software();
    env.set_pki_environment(Arc::new(pe));
    (env, digests)
}

/// A message signed by an RSA signer with SHA-256 and an ECDSA signer with SHA-384, so that each
/// signer's message digest is told apart by its algorithm, with the SignerInfos' digest
/// algorithms in message order.
fn two_signer_message(env: &CmsEnvironment, ca: &Ca) -> (ContentInfo, [ObjectIdentifier; 2]) {
    let rsa = rsa_signatory(ca, 30);
    let ec = ec_signatory!(p256, ca, 31);
    let (rsa_key, ec_key) = (rsa.credential(), ec.credential());
    let ci = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&rsa_key))
        .add_signer(Signer::explicit(&ec_key).digest(DigestAlgorithm::Sha384))
        .build(env)
        .unwrap()
        .content_info;
    let order = signed_data(&ci)
        .signer_infos
        .0
        .iter()
        .map(|signer| signer.digest_alg.oid)
        .collect::<Vec<_>>();
    (ci, order.try_into().unwrap())
}

/// `ci` with a byte of the first SignerInfo's signature changed. The change keeps the signature's
/// length, so the SET OF order, decided before the signature octets, is kept too.
fn with_first_signature_broken(ci: &ContentInfo) -> ContentInfo {
    let mut sd = signed_data(ci);
    let mut infos = sd.signer_infos.0.into_vec();
    let first_sid = infos[0].sid.clone();
    let mut signature = infos[0].signature.as_bytes().to_vec();
    signature[10] ^= 0x01;
    infos[0].signature = OctetString::new(signature).unwrap();
    sd.signer_infos = cms::signed_data::SignerInfos::try_from(infos).unwrap();
    let broken = content_info(&sd);
    assert_eq!(
        signed_data(&broken)
            .signer_infos
            .0
            .iter()
            .next()
            .unwrap()
            .sid,
        first_sid
    );
    broken
}

#[test]
fn signers_sharing_a_digest_algorithm_hash_the_content_once() {
    let ca = Ca::new("CN=test CA");
    let (env, digests) = digest_recording_environment(&ca);
    let (rsa, ec) = (rsa_signatory(&ca, 32), ec_signatory!(p256, ca, 33));
    let (rsa_key, ec_key) = (rsa.credential(), ec.credential());
    let ci = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&rsa_key))
        .add_signer(Signer::explicit(&ec_key))
        .build(&env)
        .unwrap()
        .content_info;
    digests.lock().unwrap().clear();
    let verified = env
        .verify_signed_data(&ci, None, None, SignerPolicy::AllMustVerify)
        .unwrap();
    assert_eq!(verified.verified_signers.len(), 2);
    assert_eq!(*digests.lock().unwrap(), [ID_SHA_256]);
}

#[test]
fn all_stops_at_the_first_signer_that_fails() {
    let ca = Ca::new("CN=test CA");
    let (env, digests) = digest_recording_environment(&ca);
    let (ci, order) = two_signer_message(&env, &ca);
    let ci = with_first_signature_broken(&ci);
    digests.lock().unwrap().clear();
    assert!(env
        .verify_signed_data(&ci, None, None, SignerPolicy::AllMustVerify)
        .is_err());
    // The second signer's digest was never computed: it was not checked.
    assert_eq!(*digests.lock().unwrap(), [order[0]]);
}

#[test]
fn first_valid_stops_at_the_first_signer_that_verifies() {
    let ca = Ca::new("CN=test CA");
    let (env, digests) = digest_recording_environment(&ca);
    let (ci, order) = two_signer_message(&env, &ca);
    let second_sid = signed_data(&ci)
        .signer_infos
        .0
        .iter()
        .nth(1)
        .unwrap()
        .sid
        .clone();
    digests.lock().unwrap().clear();
    let verified = env
        .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::FirstValid)
        .unwrap();
    assert_eq!(verified.verified_signers.len(), 1);
    assert!(verified.failed.is_empty());
    assert_eq!(verified.unchecked, [second_sid]);
    assert_eq!(*digests.lock().unwrap(), [order[0]]);
}

#[test]
fn first_valid_reports_the_failures_before_the_signer_that_verifies() {
    let ca = Ca::new("CN=test CA");
    let (env, digests) = digest_recording_environment(&ca);
    let (ci, order) = two_signer_message(&env, &ca);
    let ci = with_first_signature_broken(&ci);
    digests.lock().unwrap().clear();
    let verified = env
        .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::FirstValid)
        .unwrap();
    assert_eq!(verified.verified_signers.len(), 1);
    assert_eq!(verified.failed.len(), 1);
    assert!(verified.unchecked.is_empty());
    assert_eq!(*digests.lock().unwrap(), order);
}

#[test]
fn report_all_reports_every_signer_even_when_none_verifies() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    // Both signers' certificates chain to a CA the environment does not trust.
    let other = Ca::new("CN=other CA");
    let (first, second) = (rsa_signatory(&other, 40), rsa_signatory(&other, 41));
    let (first_key, second_key) = (first.credential(), second.credential());
    let ci = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&first_key))
        .add_signer(Signer::explicit(&second_key))
        .build(&env)
        .unwrap()
        .content_info;
    for policy in [SignerPolicy::AllMustVerify, SignerPolicy::FirstValid] {
        assert!(
            env.verify_signed_data(&ci, None, Some(&settings()), policy)
                .is_err(),
            "{policy:?}"
        );
    }
    let report = env
        .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::ReportAll)
        .unwrap();
    assert!(report.verified_signers.is_empty());
    assert_eq!(report.failed.len(), 2);
    assert!(report.unchecked.is_empty());
}

#[test]
fn a_signed_data_with_no_signers_is_not_verified_but_its_certificates_are_read() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 13);
    let mut sd = signed_data(&sign(&env, Signer::explicit(&signatory.credential())));
    assert!(matches!(
        certificates_only(&content_info(&sd)),
        Err(Error::InvalidInput(_))
    ));
    sd.signer_infos = cms::signed_data::SignerInfos::try_from(vec![]).unwrap();
    let ci = content_info(&sd);
    assert!(matches!(
        env.verify_signed_data(&ci, None, None, SignerPolicy::ReportAll),
        Err(Error::InvalidInput(_))
    ));
    assert_eq!(
        certificates_only(&ci).unwrap(),
        vec![signatory.cert.clone()]
    );
}

// ---- an intermediate only the message carries

#[test]
fn an_intermediate_only_the_message_carries_is_used_and_reported() {
    let root = Ca::new("CN=root CA");
    let intermediate = root.intermediate("CN=intermediate CA");
    let signatory = rsa_signatory(&intermediate, 14);
    let credential = signatory.credential();

    // The environment trusts the root but lacks the intermediate, which the message carries.
    let env = environment(&root, &[]);
    let ci = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&credential))
        .add_certificate(intermediate.cert.clone())
        .build(&env)
        .unwrap()
        .content_info;
    let verified = env
        .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::AllMustVerify)
        .unwrap();
    assert!(matches!(
        verified.verified_signers[0].vetting,
        Vetting::Validated(_)
    ));
    assert_eq!(
        verified.verified_signers[0].message_ca_certificates,
        vec![intermediate.cert.clone()]
    );

    // An environment that already has the intermediate needs nothing from the message.
    let env = environment(&root, &[&intermediate.cert]);
    let verified = env
        .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::AllMustVerify)
        .unwrap();
    assert!(verified.verified_signers[0]
        .message_ca_certificates
        .is_empty());

    // Without the intermediate anywhere, there is no path.
    let bare = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&credential))
        .build(&environment(&root, &[]))
        .unwrap()
        .content_info;
    assert!(environment(&root, &[])
        .verify_signed_data(&bare, None, Some(&settings()), SignerPolicy::AllMustVerify)
        .is_err());
}

/// A `PkiEnvironment` with trust anchors and no certificate source, for which certval's builder
/// reports why it found no path, still vets a signer through the intermediate the message carries.
#[test]
fn without_a_certificate_source_the_message_intermediate_is_still_used() {
    let root = Ca::new("CN=root CA");
    let intermediate = root.intermediate("CN=intermediate CA");
    let signatory = rsa_signatory(&intermediate, 15);
    let credential = signatory.credential();
    let ci = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&credential))
        .add_certificate(intermediate.cert.clone())
        .build(&environment(&root, &[]))
        .unwrap()
        .content_info;

    let mut env = CmsEnvironment::new();
    env.populate_software();
    env.set_pki_environment(Arc::new(anchored_pki_environment(&root)));
    let verified = env
        .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::AllMustVerify)
        .unwrap();
    assert!(matches!(
        verified.verified_signers[0].vetting,
        Vetting::Validated(_)
    ));
    assert_eq!(
        verified.verified_signers[0].message_ca_certificates,
        vec![intermediate.cert.clone()]
    );
}

/// One of the two CAs above the signer is only in the message and the other only in the
/// `PkiEnvironment`, whether in the certificate source set on it or in one added beside that.
#[test]
fn a_path_may_need_the_message_and_the_environment_both() {
    let root = Ca::new("CN=root CA");
    let upper = root.intermediate("CN=upper CA");
    let lower = upper.intermediate("CN=lower CA");
    let signatory = rsa_signatory(&lower, 36);

    for (in_message, in_environment) in [(&lower, &upper), (&upper, &lower)] {
        let ci = SignedDataBuilder::new(MESSAGE)
            .add_signer(Signer::explicit(&signatory.credential()))
            .add_certificate(in_message.cert.clone())
            .build(&environment(&root, &[]))
            .unwrap()
            .content_info;

        let mut pe = anchored_pki_environment(&root);
        let mut source = CertSource::new();
        source.push(CertFile {
            filename: "held".into(),
            bytes: in_environment.cert.to_der().unwrap(),
        });
        source.initialize(&settings()).unwrap();
        source.find_all_partial_paths(&pe, &settings());
        pe.set_certificate_source(source);
        let mut source_set = CmsEnvironment::new();
        source_set.set_pki_environment(Arc::new(pe));
        let source_added = environment(&root, &[&in_environment.cert]);

        for env in [source_set, source_added] {
            let verified = env
                .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::AllMustVerify)
                .unwrap();
            assert!(matches!(
                verified.verified_signers[0].vetting,
                Vetting::Validated(_)
            ));
            assert_eq!(
                verified.verified_signers[0].message_ca_certificates,
                vec![in_message.cert.clone()]
            );
        }
    }
}

/// A trusted root gives itself a new key under its old name, certified by the old one. The anchor
/// bears the name of the signer's issuer but holds the old key, as the signer's authority key
/// identifier shows, so the path runs through the rollover certificate the message carries.
#[test]
fn a_root_given_a_new_key_under_its_name_is_reached_through_the_message_rollover_certificate() {
    let root = Ca::new("CN=root CA");
    let new_root = root.intermediate("CN=root CA");
    let new_key = new_root
        .cert
        .tbs_certificate()
        .get_extension::<SubjectKeyIdentifier>()
        .unwrap()
        .unwrap()
        .1;
    let authority = AuthorityKeyIdentifier {
        key_identifier: Some(new_key.0),
        ..Default::default()
    };
    let signatory = rsa_signatory_with(
        &new_root,
        31,
        vec![
            key_usage(KeyUsages::DigitalSignature),
            extension(ID_CE_AUTHORITY_KEY_IDENTIFIER, false, &authority),
        ],
    );
    let credential = signatory.credential();
    let env = environment(&root, &[]);
    let mut builder = SignedDataBuilder::new(MESSAGE);
    builder.add_signer(Signer::explicit(&credential));
    let without = builder.build(&env).unwrap().content_info;
    builder.add_certificate(new_root.cert.clone());
    let with = builder.build(&env).unwrap().content_info;

    let verified = env
        .verify_signed_data(&with, None, Some(&settings()), SignerPolicy::AllMustVerify)
        .unwrap();
    assert!(matches!(
        verified.verified_signers[0].vetting,
        Vetting::Validated(_)
    ));
    assert_eq!(
        verified.verified_signers[0].message_ca_certificates,
        vec![new_root.cert.clone()]
    );

    // Asynchronous verification adds the certificate to the environment and builds through it.
    let verified = verify_async(
        &mut async_environment(&root),
        &with,
        &mut certval::NoFetcher,
    )
    .unwrap();
    assert!(matches!(
        verified.verified_signers[0].vetting,
        Vetting::Validated(_)
    ));

    // Without the rollover certificate nothing joins the new key to the trusted one.
    assert!(env
        .verify_signed_data(
            &without,
            None,
            Some(&settings()),
            SignerPolicy::AllMustVerify
        )
        .is_err());
}

/// The message's CA certificates are followed by issuer name. Many bearing the signer's issuer's
/// name but not its key are each examined once and passed over, and the intermediate among them
/// is found; without it, the message fails as it would with no CA certificates at all.
#[test]
fn ca_certificates_bearing_the_issuers_name_without_its_key_are_passed_over() {
    use std::str::FromStr;
    let root = Ca::new("CN=root CA");
    let intermediate = root.intermediate("CN=intermediate CA");
    let signatory = rsa_signatory(&intermediate, 30);
    let credential = signatory.credential();
    let env = environment(&root, &[]);
    let name = Name::from_str("CN=intermediate CA").unwrap();
    let lookalikes: Vec<Certificate> = (0..12u8)
        .map(|serial| {
            let key = p256::ecdsa::SigningKey::from(p256::SecretKey::generate_from_rng(&mut rng()));
            let spki = key.verifying_key().to_public_key_der().unwrap();
            issue_by::<_, p256::ecdsa::DerSignature>(
                &key,
                &name,
                "CN=intermediate CA",
                spki.as_bytes(),
                100 + serial,
                ca_extensions(),
            )
        })
        .collect();

    let mut builder = SignedDataBuilder::new(MESSAGE);
    builder.add_signer(Signer::explicit(&credential));
    for cert in &lookalikes {
        builder.add_certificate(cert.clone());
    }
    let without = builder.build(&env).unwrap().content_info;
    builder.add_certificate(intermediate.cert.clone());
    let with = builder.build(&env).unwrap().content_info;

    let started = std::time::Instant::now();
    let verified = env
        .verify_signed_data(&with, None, Some(&settings()), SignerPolicy::AllMustVerify)
        .unwrap();
    assert!(matches!(
        verified.verified_signers[0].vetting,
        Vetting::Validated(_)
    ));
    assert_eq!(
        verified.verified_signers[0].message_ca_certificates,
        vec![intermediate.cert.clone()]
    );
    assert!(matches!(
        env.verify_signed_data(
            &without,
            None,
            Some(&settings()),
            SignerPolicy::AllMustVerify
        ),
        Err(Error::Certval(_))
    ));
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}

/// A message carrying more certificates than the settings allow, or than the default where they do
/// not say or there are none, is refused, whoever its signer is.
#[test]
fn a_message_carrying_too_many_certificates_is_refused() {
    let root = Ca::new("CN=root CA");
    let signatory = rsa_signatory(&root, 37);
    let credential = signatory.credential();
    let env = environment(&root, &[]);
    let message_with = |certificates: u64| {
        let mut builder = SignedDataBuilder::new(MESSAGE);
        builder.add_signer(Signer::explicit(&credential));
        for _ in 1..certificates {
            builder.add_certificate(Ca::new("CN=other CA").cert);
        }
        let ci = builder.build(&env).unwrap().content_info;
        let held = signed_data(&ci).certificates.unwrap().0.len();
        assert_eq!(held as u64, certificates);
        ci
    };
    let refused = |result: Result<VerifiedSignedData, Error>| match result {
        Ok(_) => false,
        Err(Error::InvalidInput(e)) if e.contains("certificates, more than the") => true,
        Err(e) => panic!("{e}"),
    };
    let limited = |max: u64| {
        let mut settings = settings();
        set_max_message_certificates(&mut settings, max);
        assert_eq!(max_message_certificates(&settings), max);
        settings
    };
    let default = PS_MAX_MESSAGE_CERTIFICATES_DEFAULT;
    assert_eq!(max_message_certificates(&settings()), default);

    let at_default = message_with(default);
    let over_default = message_with(default + 1);
    for (ci, settings, expected) in [
        (&at_default, None, false),
        (&over_default, None, true),
        (&at_default, Some(settings()), false),
        (&over_default, Some(settings()), true),
        (&over_default, Some(limited(default + 1)), false),
        (&at_default, Some(limited(default - 1)), true),
    ] {
        let settings = settings.as_ref();
        let policy = SignerPolicy::AllMustVerify;
        assert_eq!(
            refused(env.verify_signed_data(ci, None, settings, policy)),
            expected
        );
        let mut env = async_environment(&root);
        let verified = block_on(env.verify_signed_data_async(
            ci,
            None,
            settings,
            policy,
            &mut certval::NoFetcher,
        ));
        assert_eq!(refused(verified), expected);
    }
}

/// CA certificates bearing a trust anchor's name cost no signature checks when the anchor itself
/// issued the signer's issuer.
#[test]
fn ca_certificates_named_for_the_anchor_are_not_checked_when_it_issued_the_signers_issuer() {
    let root = Ca::new("CN=root CA");
    let intermediate = root.intermediate("CN=intermediate CA");
    let signatory = rsa_signatory(&intermediate, 38);
    let credential = signatory.credential();
    let checks_with = |others: usize| {
        let checks = Arc::new(Mutex::new(0));
        let counted = checks.clone();
        let verifier = pki_environment(&root, &[]);
        let mut pe = Arc::into_inner(pki_environment(&root, &[])).unwrap();
        pe.clear_verify_signature_message_callbacks();
        pe.add_verify_signature_message_callback(
            move |_: &PkiEnvironment,
                  message: &[u8],
                  signature: &BitString,
                  algorithm: &AlgorithmIdentifierOwned,
                  spki: &SubjectPublicKeyInfoOwned| {
                *counted.lock().unwrap() += 1;
                verifier.verify_signature_message(&verifier, message, signature, algorithm, spki)
            },
        );
        let mut env = CmsEnvironment::new();
        env.populate_software();
        env.set_pki_environment(Arc::new(pe));
        let mut builder = SignedDataBuilder::new(MESSAGE);
        builder.add_signer(Signer::explicit(&credential));
        builder.add_certificate(intermediate.cert.clone());
        for _ in 0..others {
            builder.add_certificate(Ca::new("CN=root CA").cert);
        }
        let ci = builder.build(&env).unwrap().content_info;
        *checks.lock().unwrap() = 0;
        env.verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::AllMustVerify)
            .unwrap();
        let count = *checks.lock().unwrap();
        count
    };
    assert_eq!(checks_with(5), checks_with(0));
}

// ---- OpenSSL

fn openssl() -> Option<String> {
    match std::env::var("CERTVAL_CMS_OPENSSL") {
        Ok(openssl) => Some(openssl),
        Err(_) => {
            eprintln!("skipped: CERTVAL_CMS_OPENSSL is not set");
            None
        }
    }
}

fn pem(cert: &Certificate) -> String {
    use x509_cert::der::EncodePem;
    cert.to_pem(der::pem::LineEnding::LF).unwrap()
}

#[test]
fn openssl_and_this_crate_verify_each_others_messages() {
    let Some(openssl) = openssl() else { return };
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, pem(&ca.cert)).unwrap();
    let content_path = dir.path().join("content");
    std::fs::write(&content_path, MESSAGE).unwrap();

    let rsa = rsa_signatory(&ca, 15);
    let ec = ec_signatory!(p384, ca, 16);
    for (name, signatory) in [("RSA", &rsa), ("ECDSA", &ec)] {
        let cert_path = dir.path().join("signer.pem");
        let key_path = dir.path().join("signer.key");
        std::fs::write(&cert_path, pem(&signatory.cert)).unwrap();
        std::fs::write(
            &key_path,
            der::pem::encode_string("PRIVATE KEY", der::pem::LineEnding::LF, &signatory.pkcs8)
                .unwrap(),
        )
        .unwrap();

        // OpenSSL signs; this crate verifies.
        let output = Command::new(&openssl)
            .args([
                "cms",
                "-sign",
                "-binary",
                "-nodetach",
                "-outform",
                "DER",
                "-in",
            ])
            .arg(&content_path)
            .arg("-signer")
            .arg(&cert_path)
            .arg("-inkey")
            .arg(&key_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let ci = ContentInfo::from_der(&output.stdout).unwrap();
        let verified = env
            .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::AllMustVerify)
            .unwrap_or_else(|e| panic!("{name}, OpenSSL's message: {e}"));
        assert_eq!(verified.content, MESSAGE);

        // This crate signs; OpenSSL verifies.
        let signed = sign(&env, Signer::explicit(&signatory.credential()));
        let signed_path = dir.path().join("signed.der");
        std::fs::write(&signed_path, signed.to_der().unwrap()).unwrap();
        let output = Command::new(&openssl)
            .args(["cms", "-verify", "-binary", "-inform", "DER", "-in"])
            .arg(&signed_path)
            .arg("-CAfile")
            .arg(&ca_path)
            .args(["-purpose", "any"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name}, this crate's message: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, MESSAGE);
    }

    // A signature::Signer fixed at ecdsa-with-SHA384, with the signer's digest left to follow it;
    // OpenSSL hashes the signed attributes with digestAlgorithm, so the two must agree.
    {
        use certval_cms::SignerCredential;
        use p384::pkcs8::DecodePrivateKey;
        let signer = p384::ecdsa::SigningKey::from_pkcs8_der(&ec.pkcs8).unwrap();
        let credential =
            SignerCredential::<_, p384::ecdsa::DerSignature>::new(ec.cert.clone(), signer);
        let signed = sign(&env, Signer::explicit(&credential));
        let signed_path = dir.path().join("signed.der");
        std::fs::write(&signed_path, signed.to_der().unwrap()).unwrap();
        let output = Command::new(&openssl)
            .args(["cms", "-verify", "-binary", "-inform", "DER", "-in"])
            .arg(&signed_path)
            .arg("-CAfile")
            .arg(&ca_path)
            .args(["-purpose", "any"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "SignerCredential, this crate's message: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, MESSAGE);
    }
}

/// Writes `signatory`'s certificate and key as PEM to `dir`, named for `name`, and returns the two
/// paths.
fn write_signatory(
    dir: &std::path::Path,
    name: &str,
    signatory: &Signatory,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let cert_path = dir.join(format!("{name}.pem"));
    let key_path = dir.join(format!("{name}.key"));
    std::fs::write(&cert_path, pem(&signatory.cert)).unwrap();
    std::fs::write(
        &key_path,
        der::pem::encode_string("PRIVATE KEY", der::pem::LineEnding::LF, &signatory.pkcs8).unwrap(),
    )
    .unwrap();
    (cert_path, key_path)
}

/// Signs `MESSAGE` with `openssl cms -sign` and the given arguments after the content.
fn openssl_sign(
    openssl: &str,
    content_path: &std::path::Path,
    args: &[&std::ffi::OsStr],
) -> ContentInfo {
    let output = Command::new(openssl)
        .args([
            "cms",
            "-sign",
            "-binary",
            "-nodetach",
            "-outform",
            "DER",
            "-in",
        ])
        .arg(content_path)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    ContentInfo::from_der(&output.stdout).unwrap()
}

#[test]
fn openssl_messages_with_two_signers_or_an_intermediate_verify() {
    let Some(openssl) = openssl() else { return };
    let root = Ca::new("CN=root CA");
    let intermediate = root.intermediate("CN=intermediate CA");
    let env = environment(&root, &[]);
    let dir = tempfile::tempdir().unwrap();
    let content_path = dir.path().join("content");
    std::fs::write(&content_path, MESSAGE).unwrap();

    // Two signers, RSA and ECDSA, in one message.
    let rsa = rsa_signatory(&root, 20);
    let ec = ec_signatory!(p256, root, 21);
    let (rsa_cert, rsa_key) = write_signatory(dir.path(), "rsa", &rsa);
    let (ec_cert, ec_key) = write_signatory(dir.path(), "ec", &ec);
    let ci = openssl_sign(
        &openssl,
        &content_path,
        &[
            "-signer".as_ref(),
            rsa_cert.as_os_str(),
            "-inkey".as_ref(),
            rsa_key.as_os_str(),
            "-signer".as_ref(),
            ec_cert.as_os_str(),
            "-inkey".as_ref(),
            ec_key.as_os_str(),
        ],
    );
    let verified = env
        .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::AllMustVerify)
        .unwrap();
    assert_eq!(verified.content, MESSAGE);
    assert_eq!(verified.verified_signers.len(), 2);
    assert!(verified
        .verified_signers
        .iter()
        .all(|s| matches!(s.vetting, Vetting::Validated(_))));

    // A signer under an intermediate CA that only the message carries.
    let leaf = rsa_signatory(&intermediate, 22);
    let (leaf_cert, leaf_key) = write_signatory(dir.path(), "leaf", &leaf);
    let intermediate_path = dir.path().join("intermediate.pem");
    std::fs::write(&intermediate_path, pem(&intermediate.cert)).unwrap();
    let ci = openssl_sign(
        &openssl,
        &content_path,
        &[
            "-signer".as_ref(),
            leaf_cert.as_os_str(),
            "-inkey".as_ref(),
            leaf_key.as_os_str(),
            "-certfile".as_ref(),
            intermediate_path.as_os_str(),
        ],
    );
    let verified = env
        .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::AllMustVerify)
        .unwrap();
    assert!(matches!(
        verified.verified_signers[0].vetting,
        Vetting::Validated(_)
    ));
    assert_eq!(
        verified.verified_signers[0].message_ca_certificates,
        vec![intermediate.cert.clone()]
    );
}

// ---- ESS signing-certificate

fn signed_attribute_types(ci: &ContentInfo) -> Vec<const_oid::ObjectIdentifier> {
    let sd = signed_data(ci);
    let info = sd.signer_infos.0.iter().next().unwrap();
    info.signed_attrs
        .as_ref()
        .unwrap()
        .iter()
        .map(|a| a.oid)
        .collect()
}

/// The signing-time attribute is UTCTime through 2049 and GeneralizedTime after (RFC 5652, section
/// 11.3), whichever form the caller's time is in.
#[test]
fn signing_time_is_utc_time_through_2049() {
    use const_oid::db::rfc5911::ID_SIGNING_TIME;
    use der::{asn1::GeneralizedTime, DateTime};
    use x509_cert::time::Time;

    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let credential = rsa_signatory(&ca, 23).credential();
    let encoded = |time: Time| {
        let ci = sign(&env, Signer::explicit(&credential).signing_time(time));
        let sd = signed_data(&ci);
        let info = sd.signer_infos.0.iter().next().unwrap();
        let attr = info
            .signed_attrs
            .as_ref()
            .unwrap()
            .iter()
            .find(|a| a.oid == ID_SIGNING_TIME)
            .unwrap()
            .clone();
        Time::from_der(&attr.values.iter().next().unwrap().to_der().unwrap()).unwrap()
    };
    let in_range = DateTime::new(2026, 11, 11, 12, 0, 0).unwrap();
    let beyond = DateTime::new(2050, 1, 1, 0, 0, 0).unwrap();
    assert!(matches!(
        encoded(Time::GeneralTime(GeneralizedTime::from_date_time(in_range))),
        Time::UtcTime(_)
    ));
    assert!(matches!(
        encoded(Time::GeneralTime(GeneralizedTime::from_date_time(beyond))),
        Time::GeneralTime(_)
    ));
}

#[test]
fn an_ess_cert_id_is_added_unless_left_out() {
    use const_oid::db::rfc5911::ID_AA_SIGNING_CERTIFICATE_V_2;
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 17);
    let credential = signatory.credential();

    let ci = sign(&env, Signer::explicit(&credential));
    assert!(signed_attribute_types(&ci).contains(&ID_AA_SIGNING_CERTIFICATE_V_2));
    assert_verifies_vetted(&env, &ci, "with an ESSCertIDv2");

    let ci = sign(&env, Signer::explicit(&credential).without_ess_cert_id());
    assert!(!signed_attribute_types(&ci).contains(&ID_AA_SIGNING_CERTIFICATE_V_2));
    assert_verifies_vetted(&env, &ci, "without an ESSCertIDv2");
}

#[test]
fn another_certificate_for_the_same_key_is_refused() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 18);
    // A second certificate for the same key: the same subject key identifier, so the SignerInfo's
    // identifier matches it too.
    let substitute = ca.issue(
        signatory
            .cert
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap()
            .as_slice(),
        19,
        vec![key_usage(KeyUsages::DigitalSignature)],
        day(),
    );
    let credential = signatory.credential();
    let ci = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&credential))
        .include_certificates(IncludeCertificates::None)
        .add_certificate(substitute)
        .build(&env)
        .unwrap()
        .content_info;
    match env.verify_signed_data(&ci, None, None, SignerPolicy::AllMustVerify) {
        Err(Error::InvalidInput(e)) => {
            assert_eq!(
                e,
                "the signing-certificate-v2 attribute does not identify the signer's certificate"
            )
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
}

// ---- detached content

#[test]
fn detached_content_is_signed_and_verified_when_supplied() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 20);
    let credential = signatory.credential();
    let ci = SignedDataBuilder::new(MESSAGE)
        .detached()
        .add_signer(Signer::explicit(&credential))
        .build(&env)
        .unwrap()
        .content_info;
    assert!(signed_data(&ci).encap_content_info.econtent.is_none());
    let verified = env
        .verify_signed_data(
            &ci,
            Some(MESSAGE),
            Some(&settings()),
            SignerPolicy::AllMustVerify,
        )
        .unwrap();
    assert_eq!(verified.content, MESSAGE);
    assert!(matches!(
        env.verify_signed_data(&ci, None, None, SignerPolicy::AllMustVerify),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        env.verify_signed_data(
            &ci,
            Some(b"other content"),
            None,
            SignerPolicy::AllMustVerify
        ),
        Err(Error::Crypto(_))
    ));
    // Content passed for a message that carries its own is refused.
    let attached = sign(&env, Signer::explicit(&credential));
    assert!(matches!(
        env.verify_signed_data(&attached, Some(MESSAGE), None, SignerPolicy::AllMustVerify),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn content_hashed_elsewhere_is_signed_by_signers_using_that_digest() {
    use sha2::Digest;
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = ec_signatory!(p384, ca, 21);
    let credential = signatory.credential();
    let digest = sha2::Sha384::digest(MESSAGE);
    let ci = SignedDataBuilder::from_digest(DigestAlgorithm::Sha384, &digest)
        .add_signer(Signer::explicit(&credential).digest(DigestAlgorithm::Sha384))
        .build(&env)
        .unwrap()
        .content_info;
    let verified = env
        .verify_signed_data(
            &ci,
            Some(MESSAGE),
            Some(&settings()),
            SignerPolicy::AllMustVerify,
        )
        .unwrap();
    assert_eq!(verified.verified_signers.len(), 1);
    assert!(matches!(
        SignedDataBuilder::from_digest(DigestAlgorithm::Sha384, &digest)
            .add_signer(Signer::explicit(&credential))
            .build(&env),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn openssl_verifies_a_detached_message() {
    let Some(openssl) = openssl() else { return };
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 22);
    let ci = SignedDataBuilder::new(MESSAGE)
        .detached()
        .add_signer(Signer::explicit(&signatory.credential()))
        .build(&env)
        .unwrap()
        .content_info;
    let dir = tempfile::tempdir().unwrap();
    let (ca_path, content_path, signed_path) = (
        dir.path().join("ca.pem"),
        dir.path().join("content"),
        dir.path().join("signed.der"),
    );
    std::fs::write(&ca_path, pem(&ca.cert)).unwrap();
    std::fs::write(&content_path, MESSAGE).unwrap();
    std::fs::write(&signed_path, ci.to_der().unwrap()).unwrap();
    let output = Command::new(&openssl)
        .args(["cms", "-verify", "-binary", "-inform", "DER", "-in"])
        .arg(&signed_path)
        .arg("-content")
        .arg(&content_path)
        .arg("-CAfile")
        .arg(&ca_path)
        .args(["-purpose", "any"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

// ---- signature::Signer through SignerCredential

#[test]
fn a_signature_signer_signs_with_its_own_algorithm() {
    use certval_cms::SignerCredential;
    use rsa::pkcs8::DecodePrivateKey;
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);

    let rsa = rsa_signatory(&ca, 23);
    let rsa_signer = rsa::pkcs1v15::SigningKey::<sha2::Sha384>::new(
        rsa::PrivateKey::from_pkcs8_der(&rsa.pkcs8).unwrap(),
    );
    let rsa_credential =
        SignerCredential::<_, rsa::pkcs1v15::Signature>::new(rsa.cert.clone(), rsa_signer);

    // The ECDSA signer's algorithm is fixed at ecdsa-with-SHA384; the signer's digest follows it
    // without being set.
    let ec = ec_signatory!(p384, ca, 24);
    let ec_signer = p384::ecdsa::SigningKey::from_pkcs8_der(&ec.pkcs8).unwrap();
    let ec_credential =
        SignerCredential::<_, p384::ecdsa::DerSignature>::new(ec.cert.clone(), ec_signer);

    let built = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&rsa_credential).digest(DigestAlgorithm::Sha384))
        .add_signer(Signer::explicit(&ec_credential))
        .build(&env)
        .unwrap();
    let sd = signed_data(&built.content_info);
    let algs: Vec<_> = sd
        .signer_infos
        .0
        .iter()
        .map(|si| si.signature_algorithm.oid)
        .collect();
    assert!(algs.contains(&const_oid::db::rfc5912::SHA_384_WITH_RSA_ENCRYPTION));
    assert!(algs.contains(&const_oid::db::rfc5912::ECDSA_WITH_SHA_384));
    assert_eq!(
        signer_digest_algorithms(&built.content_info),
        vec![DigestAlgorithm::Sha384.oid(); 2]
    );
    let verified = env
        .verify_signed_data(
            &built.content_info,
            None,
            Some(&settings()),
            SignerPolicy::AllMustVerify,
        )
        .unwrap();
    assert_eq!(verified.verified_signers.len(), 2);

    // Asked for another algorithm, the signer declines.
    assert!(matches!(
        SignedDataBuilder::new(MESSAGE)
            .add_signer(
                Signer::explicit(&rsa_credential)
                    .signature_algorithm(rsa_pss(DigestAlgorithm::Sha256).unwrap())
            )
            .build(&env),
        Err(Error::Unrecognized)
    ));

    // A digest set to one the fixed algorithm does not use is refused, in SignedData and in a
    // CredentialSigner.
    assert!(matches!(
        SignedDataBuilder::new(MESSAGE)
            .add_signer(Signer::explicit(&ec_credential).digest(DigestAlgorithm::Sha256))
            .build(&env),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        certval_cms::CredentialSigner::new(&env, &ec_credential, DigestAlgorithm::Sha256),
        Err(Error::InvalidInput(_))
    ));
    assert!(
        certval_cms::CredentialSigner::new(&env, &ec_credential, DigestAlgorithm::Sha384).is_ok()
    );
}

// ---- ML-DSA

/// RFC 9881: an ML-DSA signer's message digest is SHA-512 unless set.
#[cfg(feature = "pqc")]
#[test]
fn an_ml_dsa_signer_digests_with_sha512_by_default() {
    use ml_dsa::common::Generate as _;
    use ml_dsa::signature::Keypair;
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::generate_from_rng(&mut rng());
    let spki = key.verifying_key().to_public_key_der().unwrap();
    let cert = ca.issue(
        spki.as_bytes(),
        35,
        vec![key_usage(KeyUsages::DigitalSignature)],
        day(),
    );
    let signatory = Signatory {
        cert,
        pkcs8: key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
    };
    let ci = sign(&env, Signer::explicit(&signatory.credential()));
    assert_eq!(
        signer_digest_algorithms(&ci),
        vec![DigestAlgorithm::Sha512.oid()]
    );
    assert_verifies_vetted(&env, &ci, "ML-DSA-65 with its default digest");
}

#[cfg(feature = "pqc")]
macro_rules! ml_dsa_round_trip {
    ($params:ty, $serial:expr) => {{
        use ml_dsa::common::Generate as _;
        use ml_dsa::signature::Keypair;
        let ca = Ca::new("CN=test CA");
        let env = environment(&ca, &[]);
        let key = ml_dsa::SigningKey::<$params>::generate_from_rng(&mut rng());
        let spki = key.verifying_key().to_public_key_der().unwrap();
        let cert = ca.issue(
            spki.as_bytes(),
            $serial,
            vec![key_usage(KeyUsages::DigitalSignature)],
            day(),
        );
        let signatory = Signatory {
            cert,
            pkcs8: key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
        };
        let ci = sign(&env, Signer::explicit(&signatory.credential()));
        assert_verifies_vetted(&env, &ci, stringify!($params));
    }};
}

#[cfg(feature = "pqc")]
#[test]
fn ml_dsa_with_each_parameter_set() {
    ml_dsa_round_trip!(ml_dsa::MlDsa44, 27);
    ml_dsa_round_trip!(ml_dsa::MlDsa65, 28);
    ml_dsa_round_trip!(ml_dsa::MlDsa87, 29);
}

/// An ML-DSA key OpenSSL generated, in the `both` form OpenSSL writes, signs here, and OpenSSL
/// verifies the message.
#[cfg(feature = "pqc")]
#[test]
fn an_openssl_ml_dsa_key_signs_and_openssl_verifies() {
    let Some(openssl) = openssl() else { return };
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("key.der");
    let status = Command::new(&openssl)
        .args([
            "genpkey",
            "-algorithm",
            "ML-DSA-65",
            "-outform",
            "DER",
            "-out",
        ])
        .arg(&key_path)
        .status()
        .unwrap();
    if !status.success() {
        eprintln!("skipped: {openssl} has no ML-DSA");
        return;
    }
    let output = Command::new(&openssl)
        .args([
            "pkey", "-inform", "DER", "-pubout", "-outform", "DER", "-in",
        ])
        .arg(&key_path)
        .output()
        .unwrap();
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let cert = ca.issue(
        &output.stdout,
        30,
        vec![key_usage(KeyUsages::DigitalSignature)],
        day(),
    );
    let credential =
        SoftwareSigningKey::from_pkcs8_der(cert, &std::fs::read(&key_path).unwrap()).unwrap();
    let ci = sign(&env, Signer::explicit(&credential));

    let (ca_path, signed_path) = (dir.path().join("ca.pem"), dir.path().join("signed.der"));
    std::fs::write(&ca_path, pem(&ca.cert)).unwrap();
    std::fs::write(&signed_path, ci.to_der().unwrap()).unwrap();
    let output = Command::new(&openssl)
        .args(["cms", "-verify", "-binary", "-inform", "DER", "-in"])
        .arg(&signed_path)
        .arg("-CAfile")
        .arg(&ca_path)
        .args(["-purpose", "any"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, MESSAGE);
}

// ---- SLH-DSA

/// A certificate and PKCS #8 key for a new SLH-DSA key with parameter set `P`.
#[cfg(feature = "pqc")]
fn slh_dsa_signatory<P: slh_dsa::ParameterSet>(ca: &Ca, serial: u8) -> Signatory {
    let key = slh_dsa::SigningKey::<P>::new(&mut rng());
    let public: &slh_dsa::VerifyingKey<P> = key.as_ref();
    let spki = public.to_public_key_der().unwrap();
    Signatory {
        cert: ca.issue(
            spki.as_bytes(),
            serial,
            vec![key_usage(KeyUsages::DigitalSignature)],
            day(),
        ),
        pkcs8: key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
    }
}

/// RFC 9814: each SLH-DSA parameter set signs with the digest its table pairs it with by default,
/// and a digest shorter than twice the size of its tree's hash is refused. The fast parameter sets
/// stand for the small ones, which differ only in speed and signature size.
#[cfg(feature = "pqc")]
#[test]
fn slh_dsa_with_each_size() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let cases = [
        (
            slh_dsa_signatory::<slh_dsa::Sha2_128f>(&ca, 36),
            DigestAlgorithm::Sha256,
            None,
        ),
        (
            slh_dsa_signatory::<slh_dsa::Sha2_192f>(&ca, 37),
            DigestAlgorithm::Sha512,
            Some(DigestAlgorithm::Sha256),
        ),
        (
            slh_dsa_signatory::<slh_dsa::Sha2_256f>(&ca, 38),
            DigestAlgorithm::Sha512,
            Some(DigestAlgorithm::Sha384),
        ),
        (
            slh_dsa_signatory::<slh_dsa::Shake128f>(&ca, 40),
            DigestAlgorithm::Shake128,
            None,
        ),
        (
            slh_dsa_signatory::<slh_dsa::Shake192f>(&ca, 41),
            DigestAlgorithm::Shake256,
            Some(DigestAlgorithm::Shake128),
        ),
        (
            slh_dsa_signatory::<slh_dsa::Shake256f>(&ca, 42),
            DigestAlgorithm::Shake256,
            Some(DigestAlgorithm::Sha384),
        ),
    ];
    for (signatory, default, too_short) in cases {
        let credential = signatory.credential();
        let name = format!(
            "{:?}",
            signatory
                .cert
                .tbs_certificate()
                .subject_public_key_info()
                .algorithm
                .oid
        );
        let ci = sign(&env, Signer::explicit(&credential));
        assert_eq!(signer_digest_algorithms(&ci), vec![default.oid()], "{name}");
        assert_verifies_vetted(&env, &ci, &name);
        if let Some(too_short) = too_short {
            let result = SignedDataBuilder::new(MESSAGE)
                .add_signer(Signer::explicit(&credential).digest(too_short))
                .build(&env);
            assert!(matches!(result, Err(Error::InvalidInput(_))), "{name}");
        }
    }
}

/// An SLH-DSA key OpenSSL generated signs here, with a SHA2 and a SHAKE parameter set, and OpenSSL
/// verifies the message.
#[cfg(feature = "pqc")]
#[test]
fn an_openssl_slh_dsa_key_signs_and_openssl_verifies() {
    for (algorithm, serial) in [("SLH-DSA-SHA2-128f", 39), ("SLH-DSA-SHAKE-128f", 43)] {
        openssl_slh_dsa_key_signs_and_openssl_verifies(algorithm, serial);
    }
}

#[cfg(feature = "pqc")]
fn openssl_slh_dsa_key_signs_and_openssl_verifies(algorithm: &str, serial: u8) {
    let Some(openssl) = openssl() else { return };
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("key.der");
    let status = Command::new(&openssl)
        .args([
            "genpkey",
            "-algorithm",
            algorithm,
            "-outform",
            "DER",
            "-out",
        ])
        .arg(&key_path)
        .status()
        .unwrap();
    if !status.success() {
        eprintln!("skipped: {openssl} has no {algorithm}");
        return;
    }
    let output = Command::new(&openssl)
        .args([
            "pkey", "-inform", "DER", "-pubout", "-outform", "DER", "-in",
        ])
        .arg(&key_path)
        .output()
        .unwrap();
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let cert = ca.issue(
        &output.stdout,
        serial,
        vec![key_usage(KeyUsages::DigitalSignature)],
        day(),
    );
    let credential =
        SoftwareSigningKey::from_pkcs8_der(cert, &std::fs::read(&key_path).unwrap()).unwrap();
    let ci = sign(&env, Signer::explicit(&credential));

    let (ca_path, signed_path) = (dir.path().join("ca.pem"), dir.path().join("signed.der"));
    std::fs::write(&ca_path, pem(&ca.cert)).unwrap();
    std::fs::write(&signed_path, ci.to_der().unwrap()).unwrap();
    let output = Command::new(&openssl)
        .args(["cms", "-verify", "-binary", "-inform", "DER", "-in"])
        .arg(&signed_path)
        .arg("-CAfile")
        .arg(&ca_path)
        .args(["-purpose", "any"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{algorithm}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, MESSAGE);
}

// ---- signing credentials found by email address and subject

/// A person's encryption and signature credentials and a credential with no key usage extension,
/// all containing the same email address, registered in that order.
fn environment_with_one_persons_credentials(ca: &Ca) -> (CmsEnvironment, [Signatory; 3]) {
    const EMAIL: &str = "signer@example.com";
    let mut env = environment(ca, &[]);
    let signatories = [
        rsa_signatory_with(
            ca,
            20,
            vec![key_usage(KeyUsages::KeyEncipherment), email_address(EMAIL)],
        ),
        rsa_signatory_with(
            ca,
            21,
            vec![
                key_usage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation),
                email_address(EMAIL),
            ],
        ),
        rsa_signatory_with(ca, 22, vec![email_address(EMAIL)]),
    ];
    for signatory in &signatories {
        env.add_signing_credential_source(SingleSigningCredential::new(Arc::new(
            signatory.credential(),
        )));
    }
    (env, signatories)
}

#[test]
fn the_signing_credentials_found_by_email_address_are_those_permitting_signing() {
    let ca = Ca::new("CN=test CA");
    let (env, signatories) = environment_with_one_persons_credentials(&ca);
    let found = env
        .find_signing_credentials(SigningCredentialLookup::EmailAddress("signer@EXAMPLE.com"))
        .unwrap();
    let found: Vec<(&Certificate, usize)> =
        found.iter().map(|(c, i)| (c.certificate(), *i)).collect();
    assert_eq!(
        found,
        [(&signatories[1].cert, 1), (&signatories[2].cert, 2)]
    );
    assert!(env
        .find_signing_credentials(SigningCredentialLookup::EmailAddress("Signer@example.com"))
        .unwrap()
        .is_empty());
}

#[test]
fn a_signer_found_by_email_address_signs_with_the_first_credential_permitting_signing() {
    let ca = Ca::new("CN=test CA");
    let (env, signatories) = environment_with_one_persons_credentials(&ca);
    let built = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::by_email_address("signer@example.com"))
        .build(&env)
        .unwrap();
    assert_eq!(built.signers[0].credential, CredentialOrigin::Source(1));
    let verified = env
        .verify_signed_data(
            &built.content_info,
            None,
            Some(&settings()),
            SignerPolicy::AllMustVerify,
        )
        .unwrap();
    assert_eq!(
        verified.verified_signers[0].certificate,
        signatories[1].cert
    );
    assert!(matches!(
        SignedDataBuilder::new(MESSAGE)
            .add_signer(Signer::by_email_address("someone@example.com"))
            .build(&env),
        Err(Error::NoMatchingSigner)
    ));
}

#[test]
fn a_signer_found_by_subject_signs() {
    let ca = Ca::new("CN=test CA");
    let (env, signatories) = environment_with_one_persons_credentials(&ca);
    let subject = signatories[2].cert.tbs_certificate().subject().clone();
    let built = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::by_subject(subject))
        .build(&env)
        .unwrap();
    assert_eq!(built.signers[0].credential, CredentialOrigin::Source(2));
    assert!(matches!(
        SignedDataBuilder::new(MESSAGE)
            .add_signer(Signer::by_subject("CN=entity 20".parse::<Name>().unwrap()))
            .build(&env),
        Err(Error::NoMatchingSigner)
    ));
}

/// `ci`, a SignedData, as BER: each constructed value from the ContentInfo down to the
/// EncapsulatedContentInfo has an indefinite length, and eContent is a constructed OCTET STRING of
/// two segments, as Bouncy Castle and `openssl cms -stream` write it.
fn ber(ci: &ContentInfo) -> Vec<u8> {
    let sd = SignedData::from_der(&ci.content.to_der().unwrap()).unwrap();
    let (first, second) = MESSAGE.split_at(MESSAGE.len() / 2);
    let mut out = vec![0x30, 0x80];
    out.extend(ci.content_type.to_der().unwrap());
    out.extend([0xa0, 0x80, 0x30, 0x80]);
    out.extend(sd.version.to_der().unwrap());
    out.extend(sd.digest_algorithms.to_der().unwrap());
    out.extend([0x30, 0x80]);
    out.extend(sd.encap_content_info.econtent_type.to_der().unwrap());
    out.extend([0xa0, 0x80, 0x24, 0x80]);
    for segment in [first, second] {
        out.extend(OctetString::new(segment).unwrap().to_der().unwrap());
    }
    // Ends eContent's OCTET STRING, its [0] and the EncapsulatedContentInfo.
    out.extend([0; 6]);
    let mut certificates = sd.certificates.unwrap().to_der().unwrap();
    // [0] IMPLICIT in place of SET OF.
    certificates[0] = 0xa0;
    out.extend(certificates);
    out.extend(sd.signer_infos.to_der().unwrap());
    // Ends the SignedData, its [0] and the ContentInfo.
    out.extend([0; 6]);
    out
}

#[test]
fn a_ber_message_with_a_constructed_econtent_verifies() {
    let ca = Ca::new("CN=test CA");
    let env = environment(&ca, &[]);
    let signatory = rsa_signatory(&ca, 2);
    let credential = signatory.credential();
    let ber = ber(&sign(&env, Signer::explicit(&credential)));
    assert!(ContentInfo::from_der(&ber).is_err());
    assert_verifies_vetted(&env, &ContentInfo::from_ber(&ber).unwrap(), "BER");
}

// ---- verify_signed_data_async

/// Runs `future` to completion on this thread. The futures here never wait on anything, since the
/// fetcher answers at once and no revocation is fetched, so polling until ready is enough and no
/// executor is needed.
fn block_on<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
}

/// The trust anchor's constraints are applied by both vetting functions when the settings enforce
/// them: an anchor allowing no intermediate CA refuses a signer under one, which RFC 5280 alone,
/// not processing the anchor's basic constraints, accepts.
#[test]
fn sync_and_async_vetting_apply_trust_anchor_constraints() {
    let root = Ca::with_extensions(
        "CN=constrained root CA",
        vec![
            extension(
                ID_CE_BASIC_CONSTRAINTS,
                true,
                &BasicConstraints {
                    ca: true,
                    path_len_constraint: Some(0),
                },
            ),
            key_usage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
        ],
    );
    let intermediate = root.intermediate("CN=intermediate CA");
    let signer = rsa_signatory(&intermediate, 50);
    let mut enforced = settings();
    enforced.set_enforce_trust_anchor_constraints(true);

    for (cps, valid) in [(settings(), true), (enforced, false)] {
        let mut env = CmsEnvironment::new();
        env.set_pki_environment(pki_environment(&root, &[&intermediate.cert]));
        let sync = env.vet_certificate(&signer.cert, KeyUse::Signing, &cps);
        let async_ = block_on(env.vet_certificate_async(
            &signer.cert,
            KeyUse::Signing,
            &cps,
            &mut certval::NoFetcher,
        ));
        assert_eq!(sync.is_ok(), valid, "sync, enforced: {}", !valid);
        assert_eq!(async_.is_ok(), valid, "async, enforced: {}", !valid);
    }
}

/// Both vetting functions refuse a certificate whose key usage does not permit the use, before
/// building.
#[test]
fn sync_and_async_vetting_check_key_usage() {
    let root = Ca::new("CN=root CA");
    let key = p256::SecretKey::generate_from_rng(&mut rng());
    let cert = root.issue(
        key.public_key().to_public_key_der().unwrap().as_bytes(),
        51,
        vec![key_usage(KeyUsages::KeyAgreement)],
        day(),
    );
    let mut env = CmsEnvironment::new();
    env.set_pki_environment(pki_environment(&root, &[]));
    let refused = |result: Result<Vetting, Error>| {
        matches!(
            result,
            Err(Error::Certval(certval::Error::PathValidation(
                PathValidationStatus::InvalidKeyUsage
            )))
        )
    };
    assert!(refused(env.vet_certificate(
        &cert,
        KeyUse::Signing,
        &settings()
    )));
    assert!(refused(block_on(env.vet_certificate_async(
        &cert,
        KeyUse::Signing,
        &settings(),
        &mut certval::NoFetcher,
    ))));
}

/// Both stapled vetting functions consult the CRL the caller staples: with none, revocation is not
/// determined; with a CRL not listing the certificate, it is validated; with one listing it, it is
/// revoked.
#[test]
fn sync_and_async_stapled_vetting_consult_the_stapled_crl() {
    let root = Ca::new("CN=root CA");
    let signer = rsa_signatory(&root, 52);
    // certval's default settings check revocation, which the shared test settings turn off.
    let cps = certval::CertificationPathSettings::default();
    let status = |result: &Result<Vetting, Error>| match result {
        Ok(Vetting::Validated(_)) => None,
        Err(Error::Certval(certval::Error::PathValidation(status))) => Some(*status),
        other => panic!("unexpected {other:?}"),
    };

    for (crls, expected) in [
        (
            vec![],
            Some(PathValidationStatus::RevocationStatusNotDetermined),
        ),
        (vec![root.crl(&[])], None),
        (
            vec![root.crl(&[52])],
            Some(PathValidationStatus::CertificateRevokedEndEntity),
        ),
    ] {
        let mut env = CmsEnvironment::new();
        env.set_pki_environment(pki_environment(&root, &[]));
        let mut stapler =
            certval::StapledRevocationData::new(&crls, &[], cps.get_time_of_interest());
        let sync = env.vet_certificate_stapled(&signer.cert, KeyUse::Signing, &cps, &mut stapler);
        let async_ = block_on(env.vet_certificate_stapled_async(
            &signer.cert,
            KeyUse::Signing,
            &cps,
            &mut stapler,
            &mut certval::NoFetcher,
        ));
        assert_eq!(status(&sync), expected, "sync, {} CRLs", crls.len());
        assert_eq!(status(&async_), expected, "async, {} CRLs", crls.len());
    }
}

/// Answers every fetch with one certificate, recording the URIs it was asked for.
struct OneCertificateFetcher {
    certificate: Vec<u8>,
    uris: Vec<String>,
}

impl certval::CertificateFetcher for OneCertificateFetcher {
    async fn fetch(
        &mut self,
        _pe: &certval::PkiEnvironment,
        uris: &[String],
        cert_source: &mut certval::CertSource,
    ) -> certval::Result<()> {
        use certval::CertVector as _;
        self.uris.extend_from_slice(uris);
        cert_source.push(certval::CertFile {
            filename: "fetched".into(),
            bytes: self.certificate.clone(),
        });
        Ok(())
    }
}

/// An environment holding the only reference to a PkiEnvironment that trusts `anchor` and has
/// no certificate source.
fn async_environment(anchor: &Ca) -> CmsEnvironment {
    let mut env = CmsEnvironment::new();
    env.set_pki_environment(Arc::new(anchored_pki_environment(anchor)));
    env
}

fn verify_async(
    env: &mut CmsEnvironment,
    ci: &ContentInfo,
    fetcher: &mut impl certval::CertificateFetcher,
) -> Result<certval_cms::VerifiedSignedData, Error> {
    block_on(env.verify_signed_data_async(
        ci,
        None,
        Some(&settings()),
        SignerPolicy::AllMustVerify,
        fetcher,
    ))
}

#[test]
fn async_verification_fetches_an_intermediate_neither_the_message_nor_the_environment_holds() {
    let root = Ca::new("CN=root CA");
    let intermediate = root.intermediate("CN=intermediate CA");
    let signatory = rsa_signatory_with(
        &intermediate,
        31,
        vec![
            key_usage(KeyUsages::DigitalSignature),
            ca_issuers("http://example.test/intermediate.der"),
        ],
    );
    let ci = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&signatory.credential()))
        .build(&environment(&root, &[]))
        .unwrap()
        .content_info;

    // Synchronously, nothing holds the intermediate, so there is no path.
    assert!(environment(&root, &[])
        .verify_signed_data(&ci, None, Some(&settings()), SignerPolicy::AllMustVerify)
        .is_err());

    // Asynchronously, it is fetched from the signer's AIA.
    let mut env = async_environment(&root);
    let mut fetcher = OneCertificateFetcher {
        certificate: intermediate.cert.to_der().unwrap(),
        uris: vec![],
    };
    let verified = verify_async(&mut env, &ci, &mut fetcher).unwrap();
    assert_eq!(fetcher.uris, vec!["http://example.test/intermediate.der"]);
    assert!(matches!(
        verified.verified_signers[0].vetting,
        Vetting::Validated(_)
    ));
}

#[test]
fn async_verification_adds_the_message_ca_certificates_on_the_signers_path() {
    let root = Ca::new("CN=root CA");
    let intermediate = root.intermediate("CN=intermediate CA");
    let issuer_key = intermediate
        .cert
        .tbs_certificate()
        .get_extension::<SubjectKeyIdentifier>()
        .unwrap()
        .unwrap()
        .1;
    let authority = AuthorityKeyIdentifier {
        key_identifier: Some(issuer_key.0),
        ..Default::default()
    };
    let signatory = rsa_signatory_with(
        &intermediate,
        32,
        vec![
            key_usage(KeyUsages::DigitalSignature),
            extension(ID_CE_AUTHORITY_KEY_IDENTIFIER, false, &authority),
        ],
    );
    let ci = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&signatory.credential()))
        .add_certificate(intermediate.cert.clone())
        // Named for the signer's issuer, but issued by no trust anchor.
        .add_certificate(Ca::new("CN=intermediate CA").cert)
        .add_certificate(
            Ca::new("CN=root CA")
                .intermediate("CN=intermediate CA")
                .cert,
        )
        // Issued by the trust anchor, but not above the signer.
        .add_certificate(root.intermediate("CN=other CA").cert)
        .build(&environment(&root, &[]))
        .unwrap()
        .content_info;

    let mut env = async_environment(&root);

    // A signature that does not verify adds nothing.
    let mut sd = signed_data(&ci);
    let mut signer_info = sd.signer_infos.0.get(0).unwrap().clone();
    let mut signature = signer_info.signature.as_bytes().to_vec();
    signature[0] ^= 1;
    signer_info.signature = OctetString::new(signature).unwrap();
    sd.signer_infos = cms::signed_data::SignerInfos(vec![signer_info].try_into().unwrap());
    let forged = ContentInfo {
        content_type: ci.content_type,
        content: Any::encode_from(&sd).unwrap(),
    };
    assert!(verify_async(&mut env, &forged, &mut certval::NoFetcher).is_err());
    assert!(env
        .pki_environment()
        .unwrap()
        .certificate_source()
        .is_none());

    let verified = verify_async(&mut env, &ci, &mut certval::NoFetcher).unwrap();
    assert!(matches!(
        verified.verified_signers[0].vetting,
        Vetting::Validated(_)
    ));
    // The intermediate went into the PkiEnvironment's certificate source, where it stays, rather
    // than being reported.
    assert!(verified.verified_signers[0]
        .message_ca_certificates
        .is_empty());
    let source = env.pki_environment().unwrap().certificate_source().unwrap();
    let held: Vec<_> = source.get_buffers().into_iter().map(|c| c.bytes).collect();
    assert_eq!(held, vec![intermediate.cert.to_der().unwrap()]);
}

#[test]
fn async_verification_refuses_a_key_usage_without_building() {
    let root = Ca::new("CN=root CA");
    let intermediate = root.intermediate("CN=intermediate CA");
    let signatory = rsa_signatory_with(
        &intermediate,
        33,
        vec![
            key_usage(KeyUsages::KeyEncipherment),
            ca_issuers("http://example.test/intermediate.der"),
        ],
    );
    let ci = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&signatory.credential()))
        .build(&environment(&root, &[]))
        .unwrap()
        .content_info;

    let mut env = async_environment(&root);
    let mut fetcher = OneCertificateFetcher {
        certificate: intermediate.cert.to_der().unwrap(),
        uris: vec![],
    };
    let error = verify_async(&mut env, &ci, &mut fetcher).unwrap_err();
    assert!(matches!(
        error,
        Error::Certval(certval::Error::PathValidation(
            PathValidationStatus::InvalidKeyUsage
        ))
    ));
    // Nothing was fetched: the key usage was checked before building.
    assert!(fetcher.uris.is_empty());
}

#[test]
fn async_verification_refuses_a_shared_pki_environment() {
    let root = Ca::new("CN=root CA");
    let signatory = rsa_signatory(&root, 34);
    let ci = SignedDataBuilder::new(MESSAGE)
        .add_signer(Signer::explicit(&signatory.credential()))
        .build(&environment(&root, &[]))
        .unwrap()
        .content_info;

    let mut env = async_environment(&root);
    let _shared = env.pki_environment().unwrap().clone();
    // Vetting changes the PkiEnvironment, which another reference prevents.
    assert!(matches!(
        verify_async(&mut env, &ci, &mut certval::NoFetcher),
        Err(Error::PkiEnvironmentShared)
    ));
    // Without settings nothing is changed, so sharing is no obstacle.
    let verified = block_on(env.verify_signed_data_async(
        &ci,
        None,
        None,
        SignerPolicy::AllMustVerify,
        &mut certval::NoFetcher,
    ))
    .unwrap();
    assert!(matches!(
        verified.verified_signers[0].vetting,
        Vetting::NotPerformed
    ));
}

/// A signing credential source holding one credential, returned for a lookup that identifies its
/// certificate.
struct SingleSigningCredential(certval_cms::SharedSigningCredential);

impl SingleSigningCredential {
    fn new(credential: certval_cms::SharedSigningCredential) -> Self {
        Self(credential)
    }
}

impl certval_cms::SigningCredentialSource for SingleSigningCredential {
    fn find_signing_credentials(
        &self,
        _env: &certval_cms::CmsEnvironment,
        lookup: certval_cms::SigningCredentialLookup<'_>,
    ) -> certval_cms::Result<Vec<certval_cms::SharedSigningCredential>> {
        Ok(if lookup.matches(self.0.certificate()) {
            vec![self.0.clone()]
        } else {
            vec![]
        })
    }
}

// ---- revocation data the message carries

/// SignedData as written for these tests: `cms`'s own, except that each RevocationInfoChoice is a
/// raw TLV, since `cms` cannot encode an OCSP response as RFC 5940 carries one
/// (RustCrypto/formats#2543).
#[derive(der::Sequence)]
struct SignedDataWithRevocation {
    version: cms::content_info::CmsVersion,
    digest_algorithms: cms::signed_data::DigestAlgorithmIdentifiers,
    encap_content_info: cms::signed_data::EncapsulatedContentInfo,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    certificates: Option<cms::signed_data::CertificateSet>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    crls: Option<SetOfVec<Any>>,
    signer_infos: cms::signed_data::SignerInfos,
}

/// `ci` with `choices` as its RevocationInfoChoices. The signature does not cover them.
fn with_revocation(ci: &ContentInfo, choices: &[Any]) -> ContentInfo {
    let sd = signed_data(ci);
    let mut crls = SetOfVec::new();
    for choice in choices {
        crls.insert(choice.clone()).unwrap();
    }
    let sd = SignedDataWithRevocation {
        version: sd.version,
        digest_algorithms: sd.digest_algorithms,
        encap_content_info: sd.encap_content_info,
        certificates: sd.certificates,
        crls: Some(crls),
        signer_infos: sd.signer_infos,
    };
    ContentInfo {
        content_type: const_oid::db::rfc5911::ID_SIGNED_DATA,
        content: Any::encode_from(&sd).unwrap(),
    }
}

/// RevocationInfoChoice `other`: [1] IMPLICIT SEQUENCE { format, value }.
fn other_revocation_info(format: ObjectIdentifier, value: &[u8]) -> Any {
    let mut content = format.to_der().unwrap();
    content.extend_from_slice(value);
    Any::new(
        der::Tag::ContextSpecific {
            constructed: true,
            number: der::TagNumber(1),
        },
        content,
    )
    .unwrap()
}

/// id-ri-ocsp-response, RFC 5940.
const ID_RI_OCSP_RESPONSE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.16.2");

/// Settings that check revocation with what the path carries and the environment holds: nothing is
/// retrieved, so the message's revocation data is the only source.
fn revocation_settings() -> certval::CertificationPathSettings {
    let mut cps = settings();
    cps.set_check_revocation_status(true);
    cps.set_check_ocsp_from_aia(false);
    cps.set_check_crldp_http(false);
    cps.set_retrieve_from_aia_sia_http(false);
    cps
}

/// A root CA, a signer it issues directly (so the CA's CRL settles the whole path), and a message
/// that signer signed.
fn revocation_message(env: &CmsEnvironment, ca: &Ca) -> ContentInfo {
    let signatory = ec_signatory!(p256, ca, 60);
    sign(env, Signer::explicit(&signatory.credential()))
}

fn revoked(result: &Result<certval_cms::VerifiedSignedData, Error>) -> bool {
    matches!(
        result,
        Err(Error::Certval(certval::Error::PathValidation(
            PathValidationStatus::CertificateRevokedEndEntity
        )))
    )
}

fn undetermined(result: &Result<certval_cms::VerifiedSignedData, Error>) -> bool {
    matches!(
        result,
        Err(Error::Certval(certval::Error::PathValidation(
            PathValidationStatus::RevocationStatusNotDetermined
        )))
    )
}

fn validated(result: &Result<certval_cms::VerifiedSignedData, Error>) -> bool {
    matches!(result, Ok(v) if matches!(v.verified_signers[0].vetting, Vetting::Validated(_)))
}

/// The message's CRLs are stapled into the signer's path: one listing the signer revokes it, one
/// that does not settles it as good, and without one nothing does. An RFC 5940 OCSP response that
/// cannot be read and other revocation information of an unknown format are skipped, not refused:
/// the message decodes and is judged on the rest.
#[test]
fn the_message_crls_settle_the_signers_revocation_status() {
    let ca = Ca::new("CN=revocation root CA");
    let env = environment(&ca, &[]);
    let ci = revocation_message(&env, &ca);
    let cps = revocation_settings();
    let verify = |ci: &ContentInfo| {
        env.verify_signed_data(ci, None, Some(&cps), SignerPolicy::AllMustVerify)
    };
    let crl = |revoked: &[u8]| Any::from_der(&ca.crl(revoked)).unwrap();
    let unreadable_ocsp = other_revocation_info(ID_RI_OCSP_RESPONSE, &[0x30, 0x00]);
    let unknown_format = other_revocation_info(
        ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37623.99.2"),
        &[0x05, 0x00],
    );

    assert!(undetermined(&verify(&ci)));
    assert!(revoked(&verify(&with_revocation(&ci, &[crl(&[60])]))));
    assert!(validated(&verify(&with_revocation(&ci, &[crl(&[61])]))));
    assert!(validated(&verify(&with_revocation(
        &ci,
        &[crl(&[61]), unreadable_ocsp.clone(), unknown_format.clone()]
    ))));
    assert!(undetermined(&verify(&with_revocation(
        &ci,
        &[unreadable_ocsp, unknown_format]
    ))));
}

/// As above, through `verify_signed_data_async`, which builds with certval's
/// `build_and_validate`.
#[test]
fn the_message_crls_settle_the_signers_revocation_status_async() {
    let ca = Ca::new("CN=revocation root CA");
    let ci = revocation_message(&environment(&ca, &[]), &ca);
    let cps = revocation_settings();
    let verify = |ci: &ContentInfo| {
        let mut env = async_environment(&ca);
        block_on(env.verify_signed_data_async(
            ci,
            None,
            Some(&cps),
            SignerPolicy::AllMustVerify,
            &mut certval::NoFetcher,
        ))
    };
    let crl = |revoked: &[u8]| Any::from_der(&ca.crl(revoked)).unwrap();

    assert!(undetermined(&verify(&ci)));
    assert!(revoked(&verify(&with_revocation(&ci, &[crl(&[60])]))));
    assert!(validated(&verify(&with_revocation(&ci, &[crl(&[61])]))));
}
