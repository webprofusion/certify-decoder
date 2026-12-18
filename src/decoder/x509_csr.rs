//! PKCS#10 Certificate Signing Request (CSR) decoder with requested extensions
//! and real cryptographic self-signature verification.

use serde::Serialize;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::FromDer;

use super::asn1::format_hex_compact;
use super::oid;
use super::x509_cert::{
    DecodedExtension, DiagSeverity, Diagnostic, DistinguishedName, Fingerprints, PublicKeySummary,
    SanEntry, compute_fingerprints, decode_extension, decode_spki, parse_dn,
};

#[derive(Debug, Clone, Serialize)]
pub struct DecodedCsr {
    pub version: String,
    pub subject: DistinguishedName,
    pub public_key: PublicKeySummary,
    pub signature_algorithm: String,
    pub signature_algorithm_oid: String,
    pub signature_is_weak: bool,
    pub signature_hex: String,
    pub signature_valid: Option<bool>,
    pub signature_note: String,
    pub fingerprints: Fingerprints,
    pub sans: Vec<SanEntry>,
    pub key_usages: Vec<String>,
    pub extended_key_usages: Vec<String>,
    pub requested_extensions: Vec<DecodedExtension>,
    pub attributes: Vec<(String, String)>,
    pub diagnostics: Vec<Diagnostic>,
}

pub fn decode_csr(der: &[u8]) -> Result<DecodedCsr, String> {
    let (trailing, csr) = X509CertificationRequest::from_der(der)
        .map_err(|e| format!("PKCS#10 CSR DER parse error: {e}"))?;

    let version = format!(
        "v{} ({})",
        u64::from(csr.certification_request_info.version.0) + 1,
        csr.certification_request_info.version.0
    );
    let subject = parse_dn(&csr.certification_request_info.subject);
    let public_key = decode_spki(&csr.certification_request_info.subject_pki);

    let sig_oid = csr.signature_algorithm.algorithm.to_id_string();
    let signature_algorithm = oid::display_name(&sig_oid);
    let signature_is_weak = oid::is_weak_signature_oid(&sig_oid);
    let signature_hex = format_hex_compact(&csr.signature_value.data, 128);
    let fingerprints = compute_fingerprints(der);

    let mut is_ca = false;
    let mut path_len = None;
    let mut sans = Vec::new();
    let mut key_usages = Vec::new();
    let mut extended_key_usages = Vec::new();
    let mut ski = None;
    let mut aki = None;
    let mut ocsp = Vec::new();
    let mut issuers = Vec::new();
    let mut crl = Vec::new();
    let mut scts = Vec::new();
    let mut requested_extensions = Vec::new();
    let mut attributes = Vec::new();

    if let Some(exts) = csr.requested_extensions() {
        // Also inspect raw attributes for full decoded extension objects
        let _ = exts;
    }

    for attr in csr.certification_request_info.iter_attributes() {
        let a_oid = attr.oid.to_id_string();
        let a_name = oid::display_name(&a_oid);
        if a_oid == "1.2.840.113549.1.9.14" {
            // PKCS#9 extensionRequest -> SET OF SEQUENCE OF Extension
            if let x509_parser::cri_attributes::ParsedCriAttribute::ExtensionRequest(req) = attr.parsed_attribute() {
                for ext in &req.extensions {
                    let dec = decode_extension(
                        ext,
                        &mut is_ca,
                        &mut path_len,
                        &mut sans,
                        &mut key_usages,
                        &mut extended_key_usages,
                        &mut ski,
                        &mut aki,
                        &mut ocsp,
                        &mut issuers,
                        &mut crl,
                        &mut scts,
                    );
                    requested_extensions.push(dec);
                }
            }
            attributes.push((a_name, format!("{} requested extension(s)", requested_extensions.len())));
        } else {
            let txt = String::from_utf8_lossy(attr.value)
                .trim_matches(|c: char| c.is_control())
                .to_owned();
            let val = if !txt.is_empty() && txt.is_ascii() {
                txt
            } else {
                format_hex_compact(attr.value, 32)
            };
            attributes.push((format!("{a_name} ({a_oid})"), val));
        }
    }

    // Verify self-signature cryptographically using our pure-Rust verifier
    let (signature_valid, signature_note) = super::chain::verify_signature_raw(
        csr.certification_request_info.raw,
        &csr.signature_value.data,
        &sig_oid,
        csr.certification_request_info.subject_pki.raw,
    );

    let mut diagnostics = Vec::new();
    match signature_valid {
        Some(true) => diagnostics.push(Diagnostic {
            severity: DiagSeverity::Pass,
            title: "CSR Proof-of-Possession Verified".into(),
            detail: signature_note.clone(),
        }),
        Some(false) => diagnostics.push(Diagnostic {
            severity: DiagSeverity::Error,
            title: "Invalid CSR Signature".into(),
            detail: signature_note.clone(),
        }),
        None => diagnostics.push(Diagnostic {
            severity: DiagSeverity::Info,
            title: "Signature Not Verified".into(),
            detail: signature_note.clone(),
        }),
    }
    if !trailing.is_empty() {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Warning,
            title: "Trailing Bytes After DER CSR".into(),
            detail: format!("{} unexpected trailing byte(s) followed the CSR ASN.1 structure.", trailing.len()),
        });
    }
    if signature_is_weak {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Warning,
            title: "Weak CSR Signature Hash".into(),
            detail: format!("{signature_algorithm} uses a deprecated hash algorithm."),
        });
    }

    Ok(DecodedCsr {
        version,
        subject,
        public_key,
        signature_algorithm,
        signature_algorithm_oid: sig_oid,
        signature_is_weak,
        signature_hex,
        signature_valid,
        signature_note,
        fingerprints,
        sans,
        key_usages,
        extended_key_usages,
        requested_extensions,
        attributes,
        diagnostics,
    })
}
