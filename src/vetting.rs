//! Certificate vetting: certification path validation of the certificates whose keys CMS operations
//! rely on, by certval, through the [`PkiEnvironment`] a [`CmsEnvironment`] holds.
//!
//! Whether a certificate is vetted is the caller's choice at each operation, made by passing
//! [`CertificationPathSettings`] or not, and the operation's result says which happened
//! ([`Vetting`]). Settings passed to an environment holding no `PkiEnvironment` are an error, never
//! a silent skip.

use alloc::{boxed::Box, format, sync::Arc, vec, vec::Vec};
use core::fmt;

use certval::{
    build_and_validate, build_and_validate_local, compare_names,
    get_subject_public_key_info_from_trust_anchor, prepare_paths, validate_one_path_local,
    BuildOutcome, CertFile, CertVector, CertificateFetcher, CertificationPathResults,
    CertificationPathSettings, DeferDecodeSigned, NoStapler, PDVCertificate, PathValidationStatus,
    PkiEnvironment, Stapler, StopAt,
};
use const_oid::db::{
    fips203::{ID_ALG_ML_KEM_1024, ID_ALG_ML_KEM_512, ID_ALG_ML_KEM_768},
    rfc5912::{ID_CE_BASIC_CONSTRAINTS, ID_CE_KEY_USAGE, ID_EC_PUBLIC_KEY, RSA_ENCRYPTION},
};
use der::{Decode, Encode};
use log::debug;
use x509_cert::{
    ext::pkix::{BasicConstraints, KeyUsage, KeyUsages},
    Certificate,
};

use crate::environment::CmsEnvironment;
use crate::environment_traits::{CertificateLookup, RecipientCertificateSource};
use crate::error::{Error, Result};

/// How the certificate behind an operation's key was established.
#[derive(Clone)]
#[non_exhaustive]
pub enum Vetting {
    /// No settings were passed, so the key was taken from the certificate as given: nothing about
    /// the certificate was checked, its key usage included.
    NotPerformed,
    /// certval validated a path from the certificate to a trust anchor. The results hold the
    /// path's outcome, including the policy processing.
    Validated(Box<CertificationPathResults>),
}

impl fmt::Debug for Vetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Vetting::NotPerformed => f.write_str("NotPerformed"),
            Vetting::Validated(_) => f.write_str("Validated"),
        }
    }
}

/// What a vetted certificate's key is to be used for, which decides the key usage the certificate
/// must permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KeyUse {
    /// RSA key transport: keyEncipherment.
    KeyTransport,
    /// Key agreement: keyAgreement.
    KeyAgreement,
    /// A KEM (RFC 9629): keyEncipherment, as RFC 9935 gives ML-KEM certificates.
    Kem,
    /// Signing: digitalSignature or nonRepudiation.
    Signing,
}

impl KeyUse {
    /// Whether `ku` permits this use.
    fn permitted_by(self, ku: &KeyUsage) -> bool {
        match self {
            KeyUse::KeyTransport | KeyUse::Kem => ku.0.contains(KeyUsages::KeyEncipherment),
            KeyUse::KeyAgreement => ku.0.contains(KeyUsages::KeyAgreement),
            KeyUse::Signing => {
                ku.0.contains(KeyUsages::DigitalSignature)
                    || ku.0.contains(KeyUsages::NonRepudiation)
            }
        }
    }
}

/// Whether `cert`'s key usage extension, if it has one, permits `key_use`. A certificate without
/// the extension places no restriction on its key (RFC 5280, section 4.2.1.3).
pub(crate) fn key_usage_permits(cert: &Certificate, key_use: KeyUse) -> Result<bool> {
    let Some(ext) = cert
        .tbs_certificate()
        .extensions()
        .and_then(|exts| exts.iter().find(|e| e.extn_id == ID_CE_KEY_USAGE))
    else {
        return Ok(true);
    };
    Ok(key_use.permitted_by(&KeyUsage::from_der(ext.extn_value.as_bytes())?))
}

/// Whether `cert`'s key usage extension, if it has one, permits encryption with its key: the
/// [`KeyUse`] its key's algorithm is put to, or either keyEncipherment or keyAgreement for an
/// algorithm not encrypted to here.
fn permits_encryption(cert: &Certificate) -> Result<bool> {
    let key_use = match cert
        .tbs_certificate()
        .subject_public_key_info()
        .algorithm
        .oid
    {
        RSA_ENCRYPTION => KeyUse::KeyTransport,
        ID_EC_PUBLIC_KEY => KeyUse::KeyAgreement,
        ID_ALG_ML_KEM_512 | ID_ALG_ML_KEM_768 | ID_ALG_ML_KEM_1024 => KeyUse::Kem,
        _ => {
            return Ok(key_usage_permits(cert, KeyUse::KeyTransport)?
                || key_usage_permits(cert, KeyUse::KeyAgreement)?)
        }
    };
    key_usage_permits(cert, key_use)
}

impl CmsEnvironment {
    /// Sets the [`PkiEnvironment`] that vets certificates: its trust anchors, certificate sources,
    /// revocation sources and the implementations that verify certificate signatures. It is shared,
    /// so the same one can serve other environments and certificate validation elsewhere.
    pub fn set_pki_environment(&mut self, pki_environment: Arc<PkiEnvironment>) {
        self.pki_environment = Some(pki_environment);
    }

    /// The [`PkiEnvironment`] that vets certificates, if one is set.
    pub fn pki_environment(&self) -> Option<&Arc<PkiEnvironment>> {
        self.pki_environment.as_ref()
    }

    /// The `PkiEnvironment`, to be changed: [`Error::NoPkiEnvironment`] when none is set, and
    /// [`Error::PkiEnvironmentShared`] when its `Arc` has another reference.
    pub(crate) fn pki_environment_mut(&mut self) -> Result<&mut PkiEnvironment> {
        let pe = self
            .pki_environment
            .as_mut()
            .ok_or(Error::NoPkiEnvironment)?;
        Arc::get_mut(pe).ok_or(Error::PkiEnvironmentShared)
    }

    /// Vets `cert` for `key_use` under `settings`.
    ///
    /// Vetting first requires that the certificate's key usage permit `key_use`, so a certificate
    /// that does not is refused without building. It then builds the certification paths from
    /// `cert` to a trust anchor through the [`PkiEnvironment`]'s sources and validates them
    /// (RFC 5280) until one is valid, checking revocation as `settings` ask. Revocation is checked
    /// with what the `PkiEnvironment` already holds, its cached statuses and registered CRL
    /// sources; nothing is fetched. certval's settings check revocation by default, so a caller
    /// without revocation information turns that off or registers it. Likewise the time of interest
    /// is the settings', which under certval without `std` is disabled unless set.
    ///
    /// Returns [`Error::NoPkiEnvironment`] when no `PkiEnvironment` is set.
    pub fn vet_certificate(
        &self,
        cert: &Certificate,
        key_use: KeyUse,
        settings: &CertificationPathSettings,
    ) -> Result<Vetting> {
        Ok(self
            .vet_with_candidates(cert, key_use, settings, &[], &mut NoStapler)?
            .0)
    }

    /// Vets as [`vet_certificate`](Self::vet_certificate) does, with `stapler` putting revocation
    /// data the caller holds into each path before it is validated, such as CRLs and OCSP responses
    /// that arrived with the certificate. certval's `StapledRevocationData` staples CRLs and OCSP
    /// responses where they apply; revocation checking consults them along with what the
    /// `PkiEnvironment` holds.
    pub fn vet_certificate_stapled<S: Stapler>(
        &self,
        cert: &Certificate,
        key_use: KeyUse,
        settings: &CertificationPathSettings,
        stapler: &mut S,
    ) -> Result<Vetting> {
        Ok(self
            .vet_with_candidates(cert, key_use, settings, &[], stapler)?
            .0)
    }

    /// Vets `cert` for `key_use` with `settings`, as [`vet_certificate`](Self::vet_certificate)
    /// does, but with certval's `build_and_validate`, which changes the `PkiEnvironment`: issuers
    /// its certificate source lacks are retrieved with `fetcher` and stay in that source, and under
    /// certval's `remote` feature revocation is checked over the network as the settings ask. The
    /// `PkiEnvironment` needs a certificate source, as `build_and_validate` does.
    ///
    /// Because the `PkiEnvironment` is changed, this environment must hold the only reference to
    /// it: [`Error::PkiEnvironmentShared`] otherwise.
    pub async fn vet_certificate_async<F: CertificateFetcher>(
        &mut self,
        cert: &Certificate,
        key_use: KeyUse,
        settings: &CertificationPathSettings,
        fetcher: &mut F,
    ) -> Result<Vetting> {
        self.vet_certificate_stapled_async(cert, key_use, settings, &mut NoStapler, fetcher)
            .await
    }

    /// Vets as [`vet_certificate_async`](Self::vet_certificate_async) does, with `stapler` putting
    /// revocation data the caller holds into each path before it is validated, as
    /// [`vet_certificate_stapled`](Self::vet_certificate_stapled) does.
    pub async fn vet_certificate_stapled_async<S: Stapler, F: CertificateFetcher>(
        &mut self,
        cert: &Certificate,
        key_use: KeyUse,
        settings: &CertificationPathSettings,
        stapler: &mut S,
        fetcher: &mut F,
    ) -> Result<Vetting> {
        let pe = self.pki_environment_mut()?;
        require_key_usage(cert, key_use)?;
        let target = pdv_certificate(cert)?;
        let outcome =
            build_and_validate(pe, settings, &target, StopAt::FirstValid, stapler, fetcher).await;
        match verdict(&outcome) {
            PathVerdict::Valid(results) => Ok(Vetting::Validated(Box::new(results))),
            PathVerdict::TargetRejected(e) | PathVerdict::NoValidPathFound(e) => {
                Err(Error::Certval(e))
            }
        }
    }

    /// Vets as [`vet_certificate`](Self::vet_certificate) does, and if the `PkiEnvironment`'s
    /// sources yield no path, prepares paths through `candidates`, CA certificates a message
    /// carried, together with the `PkiEnvironment`'s own intermediates, and validates those with the
    /// `PkiEnvironment` as it is; nothing is added to it. Returns the candidates on the path that
    /// validated, which the `PkiEnvironment` lacked. `stapler` puts revocation data the caller
    /// holds, such as a message's CRLs and OCSP responses, into each path before it is validated.
    pub(crate) fn vet_with_candidates<S: Stapler>(
        &self,
        cert: &Certificate,
        key_use: KeyUse,
        settings: &CertificationPathSettings,
        candidates: &[Certificate],
        stapler: &mut S,
    ) -> Result<(Vetting, Vec<Certificate>)> {
        let Some(pe) = &self.pki_environment else {
            return Err(Error::NoPkiEnvironment);
        };
        require_key_usage(cert, key_use)?;
        let target = pdv_certificate(cert)?;

        let outcome = build_and_validate_local(pe, settings, &target, StopAt::FirstValid, stapler);
        let mut failure = match verdict(&outcome) {
            PathVerdict::Valid(results) => {
                return Ok((Vetting::Validated(Box::new(results)), vec![]))
            }
            PathVerdict::TargetRejected(e) => return Err(Error::Certval(e)),
            PathVerdict::NoValidPathFound(e) => e,
        };

        // The message's CA certificates are consulted only when the environment has no valid path.
        if !candidates.iter().any(is_ca) {
            return Err(Error::Certval(failure));
        }
        let (from_message, from_environment) = certificates_above(pe, &target, candidates)?;
        // First the message's alone, then with the environment's that may join them to an anchor.
        let mut attempts = vec![vec![]];
        if !from_environment.is_empty() {
            attempts.push(from_environment);
        }
        for environment in &attempts {
            let certs: Vec<&[u8]> = from_message
                .iter()
                .chain(environment)
                .map(PDVCertificate::as_bytes)
                .collect();
            for mut path in prepare_paths(pe, settings, &target, &certs)? {
                stapler.staple(&mut path);
                let (_, results, outcome) = validate_one_path_local(pe, settings, &path);
                match outcome {
                    Ok(()) => {
                        // From the target's issuer upward; a path's intermediates run down to it.
                        let used = path
                            .intermediates
                            .iter()
                            .rev()
                            .filter(|c| from_message.iter().any(|m| m.as_bytes() == c.as_bytes()))
                            .map(|c| Certificate::from_der(c.as_bytes()))
                            .collect::<der::Result<Vec<_>>>()?;
                        return Ok((Vetting::Validated(Box::new(results)), used));
                    }
                    Err(e) => failure = e,
                }
            }
        }
        Err(Error::Certval(failure))
    }

    /// Vets as [`vet_certificate_stapled_async`](Self::vet_certificate_stapled_async) does, after
    /// adding to the `PkiEnvironment` those of `candidates`, CA certificates a message carried, that
    /// are on a path to `cert` (see [`add_certificates_on_paths`]).
    pub(crate) async fn vet_with_candidates_async<S: Stapler, F: CertificateFetcher>(
        &mut self,
        cert: &Certificate,
        key_use: KeyUse,
        settings: &CertificationPathSettings,
        candidates: &[Certificate],
        stapler: &mut S,
        fetcher: &mut F,
    ) -> Result<Vetting> {
        let pe = self.pki_environment_mut()?;
        require_key_usage(cert, key_use)?;
        add_certificates_on_paths(pe, settings, &pdv_certificate(cert)?, candidates)?;
        self.vet_certificate_stapled_async(cert, key_use, settings, stapler, fetcher)
            .await
    }

    /// Registers a source of recipient certificates after those already registered.
    pub fn add_recipient_certificate_source<
        S: RecipientCertificateSource + Send + Sync + 'static,
    >(
        &mut self,
        source: S,
    ) {
        self.recipient_certificate_sources.push(Box::new(source));
    }

    /// Removes every source of recipient certificates.
    pub fn clear_recipient_certificate_sources(&mut self) {
        self.recipient_certificate_sources.clear();
    }

    /// Every certificate the registered sources return for `lookup`, in the order registered,
    /// whose key usage permits encryption with its key: keyEncipherment for an RSA or ML-KEM key,
    /// keyAgreement for an EC key, and either for a key of another algorithm. A certificate whose
    /// key usage extension does not decode is passed over. Any narrower choice, e.g. by extended
    /// key usage, is the caller's. The certificates are not vetted here; a recipient made from one
    /// is, when settings are passed.
    pub fn find_recipient_certificates(
        &self,
        lookup: CertificateLookup<'_>,
    ) -> Result<Vec<Certificate>> {
        let mut found = vec![];
        for source in &self.recipient_certificate_sources {
            for cert in source.find_recipient_certificates(self, lookup)? {
                match permits_encryption(&cert) {
                    Ok(true) => found.push(cert),
                    Ok(false) => {}
                    Err(e) => debug!("passing over a recipient certificate: {e}"),
                }
            }
        }
        Ok(found)
    }

    /// The first of [`find_recipient_certificates`](Self::find_recipient_certificates).
    pub fn find_recipient_certificate(
        &self,
        lookup: CertificateLookup<'_>,
    ) -> Result<Option<Certificate>> {
        Ok(self.find_recipient_certificates(lookup)?.into_iter().next())
    }
}

fn pdv_certificate(cert: &Certificate) -> Result<PDVCertificate> {
    Ok(PDVCertificate::try_from(cert.to_der()?.as_slice())?)
}

/// The certificates that may be above `target`, found by following issuer names up from it: the CA
/// certificates among `candidates`, nearest first, and those `pe` holds. Names are followed through both together, since a path may use both, and
/// not above a certificate one of `pe`'s trust anchors issued.
fn certificates_above(
    pe: &PkiEnvironment,
    target: &PDVCertificate,
    candidates: &[Certificate],
) -> Result<(Vec<PDVCertificate>, Vec<PDVCertificate>)> {
    let mut from_message = vec![];
    let mut from_environment = vec![];
    let mut issuers = vec![target.decoded().tbs_certificate().issuer().clone()];
    let mut next = 0;
    while let Some(name) = issuers.get(next).cloned() {
        next += 1;
        let first = (from_message.len(), from_environment.len());
        for cert in candidates
            .iter()
            .filter(|c| compare_names(c.tbs_certificate().subject(), &name) && is_ca(c))
        {
            from_message.push(pdv_certificate(cert)?);
        }
        from_environment.extend(pe.get_cert_by_name(&name).into_iter().cloned());
        for cert in from_message[first.0..]
            .iter()
            .chain(&from_environment[first.1..])
        {
            let issuer = cert.decoded().tbs_certificate().issuer();
            // A check that fails adds the name, so however many certificates bear one issuer's name,
            // no more than one check fails for it.
            if !issuers.iter().any(|i| compare_names(i, issuer)) && !issued_by_anchor(pe, cert) {
                issuers.push(issuer.clone());
            }
        }
    }
    Ok((from_message, from_environment))
}

/// Adds to `pe`'s certificate source those of `candidates` that are on a path [`prepare_paths`] finds
/// from one of `pe`'s trust anchors to `target`, through them and the certificates `pe` holds. Sets a
/// source if `pe` has none. The source's partial paths are extended with those the additions make
/// possible.
fn add_certificates_on_paths(
    pe: &mut PkiEnvironment,
    settings: &CertificationPathSettings,
    target: &PDVCertificate,
    candidates: &[Certificate],
) -> Result<()> {
    let (from_message, from_environment) = certificates_above(pe, target, candidates)?;
    let paths = if from_message.is_empty() {
        vec![]
    } else {
        let certs: Vec<&[u8]> = from_message
            .iter()
            .chain(&from_environment)
            .map(PDVCertificate::as_bytes)
            .collect();
        prepare_paths(pe, settings, target, &certs)?
    };

    let mut source = pe.take_certificate_source().unwrap_or_default();
    // `push` skips a certificate whose bytes the source already holds, so the source's length says
    // whether any was added.
    let before = source.len();
    for cert in from_message.iter().map(PDVCertificate::as_bytes) {
        if paths
            .iter()
            .any(|p| p.intermediates.iter().any(|c| c.as_bytes() == cert))
        {
            source.push(CertFile {
                filename: format!("SignedData certificate {}", source.len() - before + 1),
                bytes: cert.to_vec(),
            });
        }
    }
    let prepared = if source.len() > before {
        source
            .initialize(settings)
            .map(|_| source.expand_partial_paths(pe, settings))
    } else {
        Ok(())
    };
    pe.set_certificate_source(source);
    Ok(prepared?)
}

/// Whether the key of the trust anchor `pe` finds for `cert` verifies its signature. An anchor can be
/// found by name alone, and may then hold another key.
fn issued_by_anchor(pe: &PkiEnvironment, cert: &PDVCertificate) -> bool {
    let Ok(anchor) = pe.get_trust_anchor_for_target(cert) else {
        return false;
    };
    let Ok(signed) = DeferDecodeSigned::from_der(cert.as_bytes()) else {
        return false;
    };
    pe.verify_signature_message(
        pe,
        &signed.tbs_field,
        &signed.signature,
        &signed.signature_algorithm,
        get_subject_public_key_info_from_trust_anchor(anchor.decoded()),
    )
    .is_ok()
}

/// Whether `cert` is a CA certificate: basic constraints with cA set.
pub(crate) fn is_ca(cert: &Certificate) -> bool {
    cert.tbs_certificate()
        .extensions()
        .and_then(|exts| exts.iter().find(|e| e.extn_id == ID_CE_BASIC_CONSTRAINTS))
        .and_then(|ext| BasicConstraints::from_der(ext.extn_value.as_bytes()).ok())
        .is_some_and(|bc| bc.ca)
}

/// What a [`BuildOutcome`] means for vetting.
enum PathVerdict {
    /// A path validated; its results.
    Valid(CertificationPathResults),
    /// The target itself was refused, as not valid at the time of interest; no path can change
    /// that.
    TargetRejected(certval::Error),
    /// No path validated: the last path's failure, or why none was found (for instance, no
    /// certificate source registered). Paths through a message's CA certificates may still.
    NoValidPathFound(certval::Error),
}

/// Reads `outcome` for vetting, the same way for the synchronous and the asynchronous run, each of
/// which builds and validates through certval's `BuildAndValidate`: the `PkiEnvironment`'s
/// registered validators, the trust anchor's constraints when the settings enforce them, and
/// revocation as the settings ask.
fn verdict(outcome: &BuildOutcome) -> PathVerdict {
    if let Some(e) = outcome.target_rejected {
        return PathVerdict::TargetRejected(e);
    }
    if let Some(valid) = outcome.valid_path() {
        return PathVerdict::Valid(valid.results.clone());
    }
    // A path tried always failed here, so its error is reported; with none tried, the builder's
    // reason for finding none, if it gave one.
    PathVerdict::NoValidPathFound(
        outcome
            .tried
            .last()
            .and_then(|tried| tried.outcome.err())
            .or(outcome.no_paths)
            .unwrap_or(certval::Error::PathValidation(
                PathValidationStatus::NoPathsFound,
            )),
    )
}

/// Refuses `cert` with [`PathValidationStatus::InvalidKeyUsage`] unless its key usage permits
/// `key_use`. Checked before any path is built, since no path can change the answer.
fn require_key_usage(cert: &Certificate, key_use: KeyUse) -> Result<()> {
    if !key_usage_permits(cert, key_use)? {
        return Err(Error::Certval(certval::Error::PathValidation(
            PathValidationStatus::InvalidKeyUsage,
        )));
    }
    Ok(())
}

impl From<certval::Error> for Error {
    fn from(e: certval::Error) -> Self {
        Error::Certval(e)
    }
}
