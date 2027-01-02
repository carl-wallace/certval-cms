//! Verifying SignedData (RFC 5652, section 5.6), and reading the certificates of a SignedData that
//! has no signers.
//!
//! Each signer's certificate is found among the message's certificates or through the registered
//! [`SignerCertificateSource`]s; its signature, and the message digest it covers, are checked with
//! the environment's `PkiEnvironment`, so that signature verification and hashing go through its
//! providers; and its certificate is vetted when settings are given.

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};

use certval::{
    CertificateFetcher, CertificationPathProcessingTypes, CertificationPathSettings,
    PkiEnvironment, StapledRevocationData,
};
use cms::{
    cert::CertificateChoices,
    content_info::CmsVersion,
    content_info::ContentInfo,
    signed_data::{
        CertificateSet, DigestAlgorithmIdentifiers, SignedAttributes, SignerIdentifier, SignerInfo,
        SignerInfos,
    },
};
use const_oid::{
    db::{
        rfc5911::{
            ID_AA_SIGNING_CERTIFICATE_V_2, ID_CONTENT_TYPE, ID_DATA, ID_MESSAGE_DIGEST,
            ID_SIGNED_DATA,
        },
        rfc5912::{
            ID_SHA_256, ID_SHA_384, ID_SHA_512, RSA_ENCRYPTION, SHA_256_WITH_RSA_ENCRYPTION,
            SHA_384_WITH_RSA_ENCRYPTION, SHA_512_WITH_RSA_ENCRYPTION,
        },
    },
    ObjectIdentifier,
};
use der::{
    asn1::{Any, BitString, OctetString},
    Decode, Encode, Sequence,
};
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;

use crate::environment::{hash, CmsEnvironment};
use crate::environment_traits::SignerCertificateSource;
use crate::error::{Error, Result};
use crate::ess::SigningCertificateV2;
use crate::revocation_info::{MessageRevocationData, RevocationInfoChoices};
use crate::signed::{signature_algorithm_digest, signer_matches};
use crate::vetting::{KeyUse, Vetting};

/// The key under which [`set_max_message_certificates`] stores, in a `CertificationPathSettings`, the
/// most certificates a SignedData may carry and still be verified.
pub const PS_MAX_MESSAGE_CERTIFICATES: &str = "certvalCmsMaxMessageCertificates";

/// The limit where there are no settings, or none is stored in them: 64. A message carries its
/// signers' certificates and their chains, a few for each.
pub const PS_MAX_MESSAGE_CERTIFICATES_DEFAULT: u64 = 64;

/// The most certificates a SignedData may carry and still be verified under `settings`:
/// [`PS_MAX_MESSAGE_CERTIFICATES_DEFAULT`] unless [`set_max_message_certificates`] stored another.
pub fn max_message_certificates(settings: &CertificationPathSettings) -> u64 {
    match settings.0.get(PS_MAX_MESSAGE_CERTIFICATES) {
        Some(CertificationPathProcessingTypes::U64(max)) => *max,
        _ => PS_MAX_MESSAGE_CERTIFICATES_DEFAULT,
    }
}

/// Stores in `settings` the most certificates a SignedData may carry and still be verified. The
/// sender chooses a message's certificates, and the work of building paths grows with their number.
pub fn set_max_message_certificates(settings: &mut CertificationPathSettings, max: u64) {
    settings.0.insert(
        String::from(PS_MAX_MESSAGE_CERTIFICATES),
        CertificationPathProcessingTypes::U64(max),
    );
}

/// Where a signer's certificate came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CertificateOrigin {
    /// The message's certificates.
    Message,
    /// The source registered at this position on the environment.
    Source(usize),
}

/// Which signers must verify for a SignedData to verify.
///
/// Signers are checked one at a time, in SignerInfo order, each signature verified and then, with
/// settings, its certificate vetted, and checking stops as soon as the policy is decided. In a DER
/// message SignerInfos is a SET OF, ordered by encoding rather than by the signer's choice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SignerPolicy {
    /// Every signer must verify. Checking stops at the first that fails, whose error is returned.
    AllMustVerify,
    /// At least one signer must verify. Checking stops at the first that verifies; the failures
    /// before it are reported in [`VerifiedSignedData::failed`], and the signers after it, left
    /// unchecked, are listed in [`VerifiedSignedData::unchecked`]. When none verifies, the first
    /// failure is returned.
    FirstValid,
    /// Every signer is checked and reported, and nothing about the signers fails the message: the
    /// result is `Ok` even when no signer verified, with each signer in either
    /// [`VerifiedSignedData::verified_signers`] or [`VerifiedSignedData::failed`]. `Ok` therefore
    /// does not mean the message verified; this is for diagnostics, and a caller wanting a verdict
    /// uses [`AllMustVerify`](Self::AllMustVerify) or [`FirstValid`](Self::FirstValid). A message
    /// that cannot be read, or that has no signers, is still an error.
    ReportAll,
}

/// A signer whose signature verified.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct VerifiedSigner {
    /// The signer identifier.
    pub sid: SignerIdentifier,
    /// The signer's certificate.
    pub certificate: Certificate,
    /// Where the certificate came from.
    pub certificate_origin: CertificateOrigin,
    /// Whether the certificate was vetted.
    pub vetting: Vetting,
    /// The signed attributes, which the signature covered, if the signer had any.
    pub signed_attributes: Option<SignedAttributes>,
    /// CA certificates from the message that the validated path needed and the `PkiEnvironment`
    /// did not have; a caller may add them to it. Empty when the `PkiEnvironment` had a path.
    pub message_ca_certificates: Vec<Certificate>,
}

/// A verified SignedData.
#[derive(Debug)]
#[non_exhaustive]
pub struct VerifiedSignedData {
    /// The encapsulated content's type, so that nested content can be processed in turn.
    pub content_type: ObjectIdentifier,
    /// The content: the encapsulated content, or the detached content that was supplied.
    pub content: Vec<u8>,
    /// The signers that verified, in the order of their SignerInfos. Under
    /// [`SignerPolicy::ReportAll`] it may be empty.
    pub verified_signers: Vec<VerifiedSigner>,
    /// Under [`SignerPolicy::FirstValid`] and [`SignerPolicy::ReportAll`], the signers that did not
    /// verify, with why.
    pub failed: Vec<(SignerIdentifier, Error)>,
    /// Under [`SignerPolicy::FirstValid`], the signers after the one that verified, which were not
    /// checked. Empty under the other policies.
    pub unchecked: Vec<SignerIdentifier>,
}

/// A SignedData read for verification: what every signer's check shares, read once.
struct PreparedSignedData {
    signer_infos: Vec<SignerInfo>,
    content_type: ObjectIdentifier,
    content: Vec<u8>,
    message_certs: Vec<Certificate>,
    /// The CRLs and OCSP responses the message contains to be stapled into the paths that vet each
    /// signer's certificate.
    message_revocation: MessageRevocationData,
}

impl PreparedSignedData {
    /// The message's CRLs and OCSP responses, for stapling into paths validated under `settings`.
    fn stapler(&self, settings: &CertificationPathSettings) -> StapledRevocationData {
        StapledRevocationData::new(
            &self.message_revocation.crls,
            &self.message_revocation.ocsp_responses,
            settings.get_time_of_interest(),
        )
    }
}

/// The content's digest under each digest algorithm a signer has used so far, so that signers
/// sharing an algorithm hash the content once.
#[derive(Default)]
struct ContentDigests(Vec<(ObjectIdentifier, Vec<u8>)>);

impl ContentDigests {
    /// The digest of `content` with `alg`, computed by `pe` the first time `alg` is asked for.
    fn get(
        &mut self,
        pe: &PkiEnvironment,
        alg: &AlgorithmIdentifierOwned,
        content: &[u8],
    ) -> Result<&[u8]> {
        let index = match self.0.iter().position(|(oid, _)| *oid == alg.oid) {
            Some(index) => index,
            None => {
                self.0.push((alg.oid, hash(pe, alg, content)?));
                self.0.len() - 1
            }
        };
        Ok(&self.0[index].1)
    }
}

/// The signers checked so far under a [`SignerPolicy`].
struct PolicyResults {
    policy: SignerPolicy,
    verified_signers: Vec<VerifiedSigner>,
    failed: Vec<(SignerIdentifier, Error)>,
}

impl PolicyResults {
    fn new(policy: SignerPolicy) -> Self {
        Self {
            policy,
            verified_signers: vec![],
            failed: vec![],
        }
    }

    /// Records one signer's result. Returns whether checking stops here, or, under
    /// [`SignerPolicy::AllMustVerify`], the failure that fails the message.
    fn record(&mut self, sid: &SignerIdentifier, result: Result<VerifiedSigner>) -> Result<bool> {
        match result {
            Ok(verified) => {
                self.verified_signers.push(verified);
                Ok(self.policy == SignerPolicy::FirstValid)
            }
            Err(e) => {
                if self.policy == SignerPolicy::AllMustVerify {
                    Err(e)
                } else {
                    self.failed.push((sid.clone(), e));
                    Ok(false)
                }
            }
        }
    }

    /// The result, once checking has stopped: the first failure when no signer verified, except
    /// under [`SignerPolicy::ReportAll`], which reports. Every signer checked was recorded as
    /// verified or failed, so those not checked are the rest.
    fn finish(mut self, prepared: PreparedSignedData) -> Result<VerifiedSignedData> {
        if self.verified_signers.is_empty() && self.policy != SignerPolicy::ReportAll {
            let (_, first) = self.failed.remove(0);
            return Err(first);
        }
        let checked = self.verified_signers.len() + self.failed.len();
        Ok(VerifiedSignedData {
            unchecked: prepared.signer_infos[checked..]
                .iter()
                .map(|signer| signer.sid.clone())
                .collect(),
            content_type: prepared.content_type,
            content: prepared.content,
            verified_signers: self.verified_signers,
            failed: self.failed,
        })
    }
}

/// The certificates carried by a SignedData with no signers, e.g. the certificates-only message a
/// SCEP response carries. Nothing is verified: each certificate is to be vetted on its own before
/// its key is relied on. A SignedData that has signers is verified with
/// [`CmsEnvironment::verify_signed_data`] instead, and is refused here.
pub fn certificates_only(content_info: &ContentInfo) -> Result<Vec<Certificate>> {
    let signed_data = signed_data(content_info)?;
    if !signed_data.signer_infos.0.is_empty() {
        return Err(Error::InvalidInput(String::from(
            "a SignedData with signers, which is to be verified",
        )));
    }
    Ok(certificates(&signed_data))
}

fn signed_data(content_info: &ContentInfo) -> Result<SignedDataContent> {
    if content_info.content_type != ID_SIGNED_DATA {
        return Err(Error::InvalidInput(format!(
            "{} is not SignedData",
            content_info.content_type
        )));
    }
    Ok(SignedDataContent::from_ber(
        &content_info.content.to_der()?,
    )?)
}

/// SignedData as `cms` defines it, except that eContent is decoded as the OCTET STRING it is, and
/// that `crls` is decoded with this crate's temporary RevocationInfoChoices (see
/// [`crate::revocation_info`]). Under BER, eContent may be a constructed OCTET STRING; `cms` holds
/// eContent as an `Any`, which drops the constructed bit and keeps the segments' encodings as the
/// content octets, where decoding it as an `OctetString` joins the segments.
#[derive(Sequence)]
struct SignedDataContent {
    _version: CmsVersion,
    _digest_algorithms: DigestAlgorithmIdentifiers,
    encap_content_info: EncapsulatedContent,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    certificates: Option<CertificateSet>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    crls: Option<RevocationInfoChoices>,
    signer_infos: SignerInfos,
}

/// EncapsulatedContentInfo, with eContent as an `OctetString`; see [`SignedDataContent`].
#[derive(Sequence)]
struct EncapsulatedContent {
    econtent_type: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    econtent: Option<OctetString>,
}

fn certificates(signed_data: &SignedDataContent) -> Vec<Certificate> {
    signed_data
        .certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|choice| match choice {
            CertificateChoices::Certificate(cert) => Some(cert.clone()),
            _ => None,
        })
        .collect()
}

/// The one value of the one attribute of type `oid`, which RFC 5652, section 11 requires of
/// content-type and message-digest.
fn single_value(attrs: &SignedAttributes, oid: ObjectIdentifier) -> Result<&Any> {
    let mut found = attrs.iter().filter(|a| a.oid == oid);
    let (Some(attr), None) = (found.next(), found.next()) else {
        return Err(Error::InvalidInput(format!(
            "not exactly one {oid} signed attribute"
        )));
    };
    let mut values = attr.values.iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(Error::InvalidInput(format!(
            "a {oid} signed attribute without exactly one value"
        )));
    };
    Ok(value)
}

/// The one value of the attribute of type `oid`, if there is one.
fn optional_single_value(attrs: &SignedAttributes, oid: ObjectIdentifier) -> Result<Option<&Any>> {
    if attrs.iter().any(|a| a.oid == oid) {
        single_value(attrs, oid).map(Some)
    } else {
        Ok(None)
    }
}

/// Checks that a signing-certificate-v2 attribute (RFC 5035), if present, identifies `cert`: its
/// first ESSCertIDv2's hash is the certificate's, computed with the `PkiEnvironment`, and its issuer
/// and serial number, if present, are the certificate's. The attribute is not required. Its policies
/// field is not applied, and a signing-certificate attribute (RFC 2634, a SHA-1 hash) is not
/// checked.
fn check_ess_cert_id(
    pe: &PkiEnvironment,
    attrs: &SignedAttributes,
    cert: &Certificate,
) -> Result<()> {
    let Some(value) = optional_single_value(attrs, ID_AA_SIGNING_CERTIFICATE_V_2)? else {
        return Ok(());
    };
    let mismatch = || {
        Error::InvalidInput(String::from(
            "the signing-certificate-v2 attribute does not identify the signer's certificate",
        ))
    };
    let signing_certificate = SigningCertificateV2::from_der(&value.to_der()?)?;
    let id = signing_certificate.certs.first().ok_or_else(mismatch)?;
    let hash = hash(pe, &id.hash_algorithm(), &cert.to_der()?)?;
    if hash != id.cert_hash.as_bytes()
        || id.issuer_serial.as_ref().is_some_and(|is| !is.names(cert))
    {
        return Err(mismatch());
    }
    Ok(())
}

/// The signature algorithm to verify with. A SignerInfo may name rsaEncryption, the key's algorithm,
/// for PKCS #1 v1.5 (RFC 3370, section 3.2), as OpenSSL does; that is the signature algorithm for
/// the signer's digest algorithm.
fn signature_algorithm(signer: &SignerInfo) -> AlgorithmIdentifierOwned {
    if signer.signature_algorithm.oid != RSA_ENCRYPTION {
        return signer.signature_algorithm.clone();
    }
    let oid = match signer.digest_alg.oid {
        ID_SHA_256 => SHA_256_WITH_RSA_ENCRYPTION,
        ID_SHA_384 => SHA_384_WITH_RSA_ENCRYPTION,
        ID_SHA_512 => SHA_512_WITH_RSA_ENCRYPTION,
        _ => return signer.signature_algorithm.clone(),
    };
    AlgorithmIdentifierOwned {
        oid,
        parameters: Some(Any::null()),
    }
}

impl CmsEnvironment {
    /// Registers a source of signer certificates after those already registered.
    pub fn add_signer_certificate_source<S: SignerCertificateSource + Send + Sync + 'static>(
        &mut self,
        source: S,
    ) {
        self.signer_certificate_sources.push(Box::new(source));
    }

    /// Removes every source of signer certificates.
    pub fn clear_signer_certificate_sources(&mut self) {
        self.signer_certificate_sources.clear();
    }

    /// The certificate `sid` names: from `message_certs` if one matches, otherwise the first the
    /// registered sources return.
    fn find_signer_certificate(
        &self,
        sid: &SignerIdentifier,
        message_certs: &[Certificate],
    ) -> Result<(Certificate, CertificateOrigin)> {
        if let Some(cert) = message_certs.iter().find(|c| signer_matches(sid, c)) {
            return Ok((cert.clone(), CertificateOrigin::Message));
        }
        for (index, source) in self.signer_certificate_sources.iter().enumerate() {
            if let Some(cert) = source.find_signer_certificate(self, sid)? {
                return Ok((cert, CertificateOrigin::Source(index)));
            }
        }
        Err(Error::NoMatchingSigner)
    }

    /// Verifies `signer`'s signature, one of `prepared`'s SignerInfos, with the `PkiEnvironment`'s
    /// providers, taking the content's digest from `digests`. The signer's certificate is not
    /// vetted.
    fn verify_signer_info(
        &self,
        prepared: &PreparedSignedData,
        signer: &SignerInfo,
        digests: &mut ContentDigests,
    ) -> Result<VerifiedSigner> {
        let pe = self
            .pki_environment()
            .map(|pe| pe.as_ref())
            .ok_or(Error::NoPkiEnvironment)?;
        let content_type = prepared.content_type;
        let content = &prepared.content;
        let (certificate, certificate_origin) =
            self.find_signer_certificate(&signer.sid, &prepared.message_certs)?;

        // RFC 5754, section 3: the digest algorithm is the one the signature algorithm uses, when
        // it uses one. The verifiers this crate interoperates with hash the signed attributes with
        // digestAlgorithm, so a pair that disagrees is refused rather than verified either way.
        let signature_alg = signature_algorithm(signer);
        if let Some(used) = signature_algorithm_digest(&signature_alg)? {
            if used != signer.digest_alg.oid {
                return Err(Error::InvalidInput(format!(
                    "a {} digestAlgorithm with a {} signatureAlgorithm",
                    signer.digest_alg.oid, signer.signature_algorithm.oid
                )));
            }
        }

        // RFC 5652, section 5.4: with signed attributes, the signature covers their DER encoding
        // with an EXPLICIT SET OF tag, and they carry the content's type and digest; without them,
        // it covers the content itself, which must then be id-data.
        let to_be_verified = match &signer.signed_attrs {
            Some(attrs) => {
                let attr_type =
                    ObjectIdentifier::from_der(&single_value(attrs, ID_CONTENT_TYPE)?.to_der()?)?;
                if attr_type != content_type {
                    return Err(Error::InvalidInput(format!(
                        "a content-type attribute of {attr_type} for {content_type} content"
                    )));
                }
                let digest =
                    OctetString::from_der(&single_value(attrs, ID_MESSAGE_DIGEST)?.to_der()?)?;
                if digests.get(pe, &signer.digest_alg, content)? != digest.as_bytes() {
                    return Err(Error::Crypto(String::from(
                        "the message digest does not match the content",
                    )));
                }
                check_ess_cert_id(pe, attrs, &certificate)?;
                attrs.to_der()?
            }
            None => {
                if content_type != ID_DATA {
                    return Err(Error::InvalidInput(format!(
                        "{content_type} content without signed attributes"
                    )));
                }
                content.to_vec()
            }
        };
        // No registered implementation verifying the algorithm is a decline, not a bad signature.
        pe.verify_signature_message(
            pe,
            &to_be_verified,
            &BitString::from_bytes(signer.signature.as_bytes())?,
            &signature_alg,
            certificate.tbs_certificate().subject_public_key_info(),
        )
        .map_err(|e| match e {
            certval::Error::Unrecognized => Error::Unrecognized,
            e => Error::Certval(e),
        })?;

        Ok(VerifiedSigner {
            sid: signer.sid.clone(),
            certificate,
            certificate_origin,
            vetting: Vetting::NotPerformed,
            signed_attributes: signer.signed_attrs.clone(),
            message_ca_certificates: vec![],
        })
    }

    /// Reads a SignedData for verification: its SignerInfos, its content (the encapsulated content,
    /// or `detached_content` for a message without it) and the certificates it carries. No
    /// signature is checked here; each signer is checked on its own with
    /// [`verify_signer_info`](Self::verify_signer_info).
    fn prepare_signed_data(
        content_info: &ContentInfo,
        detached_content: Option<&[u8]>,
        settings: Option<&CertificationPathSettings>,
    ) -> Result<PreparedSignedData> {
        let signed_data = signed_data(content_info)?;
        if signed_data.signer_infos.0.is_empty() {
            return Err(Error::InvalidInput(String::from(
                "a SignedData with no signers; its certificates are read with certificates_only",
            )));
        }
        let carried = signed_data.certificates.as_ref().map_or(0, |c| c.0.len());
        let max = settings.map_or(
            PS_MAX_MESSAGE_CERTIFICATES_DEFAULT,
            max_message_certificates,
        );
        if carried as u64 > max {
            return Err(Error::InvalidInput(format!(
                "the message carries {carried} certificates, more than the {max} allowed"
            )));
        }
        let content_type = signed_data.encap_content_info.econtent_type;
        let econtent = signed_data
            .encap_content_info
            .econtent
            .as_ref()
            .map(|econtent| econtent.as_bytes().to_vec());
        let content = match (econtent, detached_content) {
            (Some(econtent), None) => econtent,
            (None, Some(content)) => content.to_vec(),
            (None, None) => {
                return Err(Error::InvalidInput(String::from(
                    "the content is detached, and was not supplied",
                )))
            }
            (Some(_), Some(_)) => {
                return Err(Error::InvalidInput(String::from(
                    "content supplied for a message that includes encapsulated content",
                )))
            }
        };
        let message_certs = certificates(&signed_data);
        let message_revocation = MessageRevocationData::from_choices(signed_data.crls.as_ref())?;
        Ok(PreparedSignedData {
            signer_infos: signed_data.signer_infos.0.into_vec(),
            content_type,
            content,
            message_certs,
            message_revocation,
        })
    }

    /// Verifies a SignedData in a ContentInfo.
    ///
    /// For each SignerInfo: the signer's certificate is found among the message's certificates or
    /// through the registered [`SignerCertificateSource`]s; the content-type and message-digest
    /// attributes are checked against the content; the signature is verified with the
    /// `PkiEnvironment`'s providers, as is a signing-certificate-v2 attribute (RFC 5035) if the
    /// signer has one; and, with `settings`, the certificate is vetted for signing
    /// (see [`vet_certificate`](Self::vet_certificate)). Without settings, the certificate is not
    /// checked at all, its key usage included. When the `PkiEnvironment` has no path for
    /// it, paths are prepared through the CA certificates the message carries, and those a validated
    /// path needed are reported in [`VerifiedSigner::message_ca_certificates`]; the
    /// `PkiEnvironment` is not changed. The CRLs and RFC 5940 OCSP responses the message carries are
    /// stapled into each path where they apply before it is validated; other revocation information
    /// formats are skipped.
    ///
    /// The signing-certificate-v2 attribute's policies field is not applied: the policies a signer's
    /// certificate must satisfy are set in `settings`, and certval enforces them in path validation.
    /// The original signing-certificate attribute (RFC 2634), which identifies the certificate by its
    /// SHA-1 hash, is not checked.
    ///
    /// Content carried outside the message (detached, eContent absent) is passed as
    /// `detached_content`, and only then: a detached message without it, or content passed for a
    /// message that carries its own, is refused.
    ///
    /// A SignedData with no signers is refused; its certificates are read with
    /// [`certificates_only`].
    ///
    /// A message carrying more certificates than [`max_message_certificates`] says `settings` allow
    /// is refused, as is one carrying more than [`PS_MAX_MESSAGE_CERTIFICATES_DEFAULT`] when there
    /// are no settings.
    ///
    /// Requires a `PkiEnvironment`, which performs the hashing and signature verification, whether
    /// or not `settings` are given. A signature whose algorithm no implementation registered there
    /// verifies is [`Error::Unrecognized`]; RSA in software is certval's `rsa` feature, which this
    /// crate's `rsa` feature turns on.
    pub fn verify_signed_data(
        &self,
        content_info: &ContentInfo,
        detached_content: Option<&[u8]>,
        settings: Option<&CertificationPathSettings>,
        policy: SignerPolicy,
    ) -> Result<VerifiedSignedData> {
        let prepared = Self::prepare_signed_data(content_info, detached_content, settings)?;
        let mut digests = ContentDigests::default();
        let mut results = PolicyResults::new(policy);
        let mut stapler = settings.map(|settings| prepared.stapler(settings));
        for signer_info in &prepared.signer_infos {
            let result = match (
                self.verify_signer_info(&prepared, signer_info, &mut digests),
                settings,
                stapler.as_mut(),
            ) {
                (Ok(mut signer), Some(settings), Some(stapler)) => self
                    .vet_with_candidates(
                        &signer.certificate,
                        KeyUse::Signing,
                        settings,
                        &prepared.message_certs,
                        stapler,
                    )
                    .map(|(vetting, message_ca_certificates)| {
                        signer.vetting = vetting;
                        signer.message_ca_certificates = message_ca_certificates;
                        signer
                    }),
                (result, _, _) => result,
            };
            if results.record(&signer_info.sid, result)? {
                break;
            }
        }
        results.finish(prepared)
    }

    /// Verifies a SignedData as [`verify_signed_data`](Self::verify_signed_data) does, with each
    /// signer's certificate vetted by [`vet_certificate_async`](Self::vet_certificate_async):
    /// issuers the `PkiEnvironment`'s certificate source lacks are retrieved with `fetcher`, and
    /// under certval's `remote` feature revocation is checked over the network as the settings ask.
    ///
    /// With `settings`, the `PkiEnvironment` is changed, so this environment must hold the only
    /// reference to it ([`Error::PkiEnvironmentShared`] otherwise). Once a signer's signature has
    /// verified, the message's CA certificates that are on a path from a trust anchor to that signer
    /// are added to its certificate source, a source being set if it has none. They stay there, as do
    /// the issuers fetched, so [`VerifiedSigner::message_ca_certificates`] is empty. The rest of the
    /// message's certificates are not added, including a CA certificate whose own issuer would have
    /// to be fetched.
    /// Without settings, nothing is vetted and nothing is changed.
    pub async fn verify_signed_data_async<F: CertificateFetcher>(
        &mut self,
        content_info: &ContentInfo,
        detached_content: Option<&[u8]>,
        settings: Option<&CertificationPathSettings>,
        policy: SignerPolicy,
        fetcher: &mut F,
    ) -> Result<VerifiedSignedData> {
        let prepared = Self::prepare_signed_data(content_info, detached_content, settings)?;
        let mut digests = ContentDigests::default();
        let mut results = PolicyResults::new(policy);

        let mut stapler = settings.map(|settings| prepared.stapler(settings));

        // An environment that cannot be changed fails the message, whatever the policy.
        if settings.is_some() {
            self.pki_environment_mut()?;
        }

        for signer_info in &prepared.signer_infos {
            let result = match (
                self.verify_signer_info(&prepared, signer_info, &mut digests),
                settings,
                stapler.as_mut(),
            ) {
                (Ok(mut signer), Some(settings), Some(stapler)) => self
                    .vet_with_candidates_async(
                        &signer.certificate,
                        KeyUse::Signing,
                        settings,
                        &prepared.message_certs,
                        stapler,
                        fetcher,
                    )
                    .await
                    .map(|vetting| {
                        signer.vetting = vetting;
                        signer
                    }),
                (result, _, _) => result,
            };
            if results.record(&signer_info.sid, result)? {
                break;
            }
        }
        results.finish(prepared)
    }
}
