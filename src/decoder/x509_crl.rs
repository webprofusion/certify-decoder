//! X.509 Certificate Revocation List (CRL) decoder.

use chrono::Utc;
use serde::Serialize;
use x509_parser::prelude::*;
use x509_parser::revocation_list::CertificateRevocationList;

use super::asn1::format_hex_compact;
use super::oid;
use super::x509_cert::{
    DecodedExtension, DiagSeverity, Diagnostic, DistinguishedName, Fingerprints,
    compute_fingerprints, decode_extension, format_duration_human, format_ts, parse_dn,
};

#[derive(Debug, Clone, Serialize)]
pub struct RevokedCertItem {
    pub serial_hex: String,
    pub revocation_date_utc: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedCrl {
    pub version: String,
    pub issuer: DistinguishedName,
    pub this_update_utc: String,
    pub next_update_utc: Option<String>,
    pub is_stale: bool,
    pub status_summary: String,
    pub signature_algorithm: String,
    pub signature_algorithm_oid: String,
    pub signature_hex: String,
    pub crl_number: Option<String>,
    pub aki_hex: Option<String>,
    pub fingerprints: Fingerprints,
    pub revoked_count: usize,
    pub revoked: Vec<RevokedCertItem>,
    pub extensions: Vec<DecodedExtension>,
    pub diagnostics: Vec<Diagnostic>,
}

fn format_reason_code(code: x509_parser::x509::ReasonCode) -> String {
    match code.0 {
        0 => "Unspecified".into(),
        1 => "Key Compromise".into(),
        2 => "CA Compromise".into(),
        3 => "Affiliation Changed".into(),
        4 => "Superseded".into(),
        5 => "Cessation of Operation".into(),
        6 => "Certificate Hold".into(),
        8 => "Remove From CRL".into(),
        9 => "Privilege Withdrawn".into(),
        10 => "AA Compromise".into(),
        n => format!("Reason #{n}"),
    }
}

pub fn decode_crl(der: &[u8]) -> Result<DecodedCrl, String> {
    let (trailing, crl) = CertificateRevocationList::from_der(der)
        .map_err(|e| format!("X.509 CRL DER parse error: {e}"))?;

    let version = match crl.version() {
        Some(X509Version::V1) => "v1 (0)".to_owned(),
        Some(X509Version::V2) => "v2 (1)".to_owned(),
        Some(X509Version(n)) => format!("v{} ({n})", u64::from(n) + 1),
        None => "v1 (implicit)".to_owned(),
    };

    let issuer = parse_dn(crl.issuer());
    let this_ts = crl.last_update().timestamp();
    let this_update_utc = format_ts(this_ts);
    let next_ts = crl.next_update().map(|t| t.timestamp());
    let next_update_utc = next_ts.map(format_ts);

    let now = Utc::now().timestamp();
    let (is_stale, status_summary) = match next_ts {
        Some(nt) if now > nt => (true, format!("Stale (expired {} ago)", format_duration_human(now - nt))),
        Some(nt) => (false, format!("Current (next update in {})", format_duration_human(nt - now))),
        None => (false, "Current (no nextUpdate specified)".to_owned()),
    };

    let sig_oid = crl.signature_algorithm.algorithm.to_id_string();
    let signature_algorithm = oid::display_name(&sig_oid);
    let signature_is_weak = oid::is_weak_signature_oid(&sig_oid);
    let signature_hex = format_hex_compact(&crl.signature_value.data, 128);
    let fingerprints = compute_fingerprints(der);

    let mut is_ca = false;
    let mut path_len = None;
    let mut sans = Vec::new();
    let mut ku = Vec::new();
    let mut eku = Vec::new();
    let mut ski = None;
    let mut aki = None;
    let mut ocsp = Vec::new();
    let mut issuers = Vec::new();
    let mut crl_urls = Vec::new();
    let mut scts = Vec::new();
    let mut extensions = Vec::new();
    let mut crl_number = None;

    for ext in crl.extensions() {
        let dec = decode_extension(
            ext,
            &mut is_ca,
            &mut path_len,
            &mut sans,
            &mut ku,
            &mut eku,
            &mut ski,
            &mut aki,
            &mut ocsp,
            &mut issuers,
            &mut crl_urls,
            &mut scts,
        );
        if dec.oid == "2.5.29.20" {
            crl_number = Some(dec.summary.clone());
        }
        extensions.push(dec);
    }

    let mut revoked = Vec::new();
    for entry in crl.iter_revoked_certificates() {
        let serial_hex = format_hex_compact(entry.raw_serial(), 32);
        let revocation_date_utc = format_ts(entry.revocation_date.timestamp());
        let reason = entry.reason_code().map(|(_, code)| format_reason_code(code));
        revoked.push(RevokedCertItem { serial_hex, revocation_date_utc, reason });
    }
    let revoked_count = revoked.len();

    let mut diagnostics = Vec::new();
    if signature_is_weak {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Error,
            title: "Deprecated CRL Signature Algorithm".into(),
            detail: format!("{signature_algorithm} uses a weak/deprecated hash algorithm."),
        });
    }
    if !trailing.is_empty() {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Warning,
            title: "Trailing Bytes After DER CRL".into(),
            detail: format!("{} unexpected trailing byte(s) followed the CRL ASN.1 structure.", trailing.len()),
        });
    }
    if is_stale {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Warning,
            title: "CRL Next Update Passed".into(),
            detail: format!("This CRL's nextUpdate time ({}) has passed.", next_update_utc.as_deref().unwrap_or("?")),
        });
    } else {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Info,
            title: format!("{revoked_count} Revoked Certificate{}", if revoked_count == 1 { "" } else { "s" }),
            detail: status_summary.clone(),
        });
    }

    Ok(DecodedCrl {
        version,
        issuer,
        this_update_utc,
        next_update_utc,
        is_stale,
        status_summary,
        signature_algorithm,
        signature_algorithm_oid: sig_oid,
        signature_hex,
        crl_number,
        aki_hex: aki,
        fingerprints,
        revoked_count,
        revoked,
        extensions,
        diagnostics,
    })
}
