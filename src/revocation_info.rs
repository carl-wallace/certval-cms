//! TEMPORARY: decode-only copies of `cms`'s RevocationInfoChoices, for reading the revocation data
//! a SignedData carries. Delete this module and use `cms::revocation` once a `cms` release includes
//! RustCrypto/formats#2545.
//!
//! `cms` 0.3.0-rc.2 declares OtherRevocationInfoFormat's `otherRevInfoFormat` as an
//! AlgorithmIdentifier where RFC 5652, section 10.2.1 has an OBJECT IDENTIFIER
//! (RustCrypto/formats#2543), so a SignedData carrying an OCSP response as RFC 5940 describes does
//! not decode at all.

use alloc::vec::Vec;
use core::cmp::Ordering;

use const_oid::ObjectIdentifier;
use der::{asn1::SetOfVec, Any, Choice, Encode, Sequence, ValueOrd};
use log::debug;
use x509_cert::crl::CertificateList;
use x509_cert::impl_newtype;

/// id-ri-ocsp-response (RFC 5940, section 4.1): an OCSPResponse carried as other revocation
/// information.
pub(crate) const ID_RI_OCSP_RESPONSE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.16.2");

/// RevocationInfoChoices (RFC 5652, section 10.2.1).
#[derive(Clone, Eq, PartialEq, Debug)]
pub(crate) struct RevocationInfoChoices(pub SetOfVec<RevocationInfoChoice>);
impl_newtype!(RevocationInfoChoices, SetOfVec<RevocationInfoChoice>);

/// RevocationInfoChoice (RFC 5652, section 10.2.1).
#[derive(Clone, Debug, Eq, PartialEq, Choice)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum RevocationInfoChoice {
    Crl(CertificateList),
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", constructed = "true")]
    Other(OtherRevocationInfoFormat),
}

impl ValueOrd for RevocationInfoChoice {
    fn value_cmp(&self, other: &Self) -> der::Result<Ordering> {
        use der::DerOrd;
        self.to_der()?.der_cmp(&other.to_der()?)
    }
}

/// OtherRevocationInfoFormat (RFC 5652, section 10.2.1).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct OtherRevocationInfoFormat {
    pub other_format: ObjectIdentifier,
    pub other: Any,
}

/// The revocation data a SignedData carries, DER encoded.
#[derive(Clone, Debug, Default)]
pub(crate) struct MessageRevocationData {
    pub crls: Vec<Vec<u8>>,
    pub ocsp_responses: Vec<Vec<u8>>,
}

impl MessageRevocationData {
    /// The CRLs and the OCSP responses (RFC 5940) among `choices`. Other revocation information
    /// formats are skipped.
    pub(crate) fn from_choices(choices: Option<&RevocationInfoChoices>) -> der::Result<Self> {
        let mut data = Self::default();
        for choice in choices.iter().flat_map(|c| c.0.iter()) {
            match choice {
                RevocationInfoChoice::Crl(crl) => data.crls.push(crl.to_der()?),
                RevocationInfoChoice::Other(other) if other.other_format == ID_RI_OCSP_RESPONSE => {
                    data.ocsp_responses.push(other.other.to_der()?)
                }
                RevocationInfoChoice::Other(other) => debug!(
                    "skipping other revocation information of format {}",
                    other.other_format
                ),
            }
        }
        Ok(data)
    }
}
