//! Deep X.509 Certificate decoder with full v3 extension parsing, RFC 6962 SCT decoding,
//! validity timeline calculations, fingerprints, SPKI pinning, and security diagnostics.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, TimeZone, Utc};
use md5::Md5;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use x509_parser::extensions::{GeneralName, ParsedExtension, X509Extension};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

use super::asn1::{format_hex_compact, format_hex_plain};
use super::chain::{SigVerifyStatus, dn_matches, verify_signature_raw};
use super::oid;
use super::pfx::{read_children, read_tlv, read_uint};

/// Validation policy context for certificate compliance diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub enum ValidationProfile {
    /// Publicly trusted WebPKI / CA/Browser Forum TLS Baseline Requirements.
    #[default]
    PublicTls,
    /// Private / enterprise / internal PKI (omits public CA/B Forum lifetime compliance verdicts).
    PrivatePki,
}

impl ValidationProfile {
    pub fn label(self) -> &'static str {
        match self {
            ValidationProfile::PublicTls => "Public TLS",
            ValidationProfile::PrivatePki => "Private PKI",
        }
    }
}

/// CA/Browser Forum TLS BR §6.3.2 maximum subscriber certificate validity schedule
/// estimated from the certificate's `notBefore` timestamp (UTC).
///
/// Returns `(max_days, policy_window_label)`.
pub fn public_tls_max_validity_days(not_before_ts: i64) -> (i64, &'static str) {
    let mar_2026 = Utc.with_ymd_and_hms(2026, 3, 15, 0, 0, 0).unwrap().timestamp();
    let mar_2027 = Utc.with_ymd_and_hms(2027, 3, 15, 0, 0, 0).unwrap().timestamp();
    let mar_2029 = Utc.with_ymd_and_hms(2029, 3, 15, 0, 0, 0).unwrap().timestamp();

    if not_before_ts >= mar_2029 {
        (47, "from 15 Mar 2029")
    } else if not_before_ts >= mar_2027 {
        (100, "15 Mar 2027 – 14 Mar 2029")
    } else if not_before_ts >= mar_2026 {
        (200, "15 Mar 2026 – 14 Mar 2027")
    } else {
        (398, "before 15 Mar 2026")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DiagSeverity {
    Pass,
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct Diagnostic {
    pub severity: DiagSeverity,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnEntry {
    pub short: String,
    pub name: String,
    pub oid: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DistinguishedName {
    pub rfc4514: String,
    pub common_name: Option<String>,
    pub organization: Option<String>,
    pub entries: Vec<DnEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ValidityStatus {
    Valid,
    ExpiringSoon,
    Expired,
    NotYetValid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CertRole {
    RootCa,
    IntermediateCa,
    SelfSignedLeaf,
    Leaf,
}

impl CertRole {
    pub fn label(self) -> &'static str {
        match self {
            CertRole::RootCa => "Root CA",
            CertRole::IntermediateCa => "Intermediate CA",
            CertRole::SelfSignedLeaf => "Self-Signed Leaf",
            CertRole::Leaf => "End-Entity Leaf",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicKeySummary {
    pub algorithm: String,
    pub algorithm_oid: String,
    pub key_size_bits: Option<usize>,
    pub curve: Option<String>,
    pub short_label: String,
    pub spki_sha256_hex: String,
    pub spki_pin_sha256: String,
    pub key_sha1_hex: String,
    pub details: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SanEntry {
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SctEntry {
    pub version: String,
    pub log_id_hex: String,
    pub timestamp_utc: String,
    pub hash_sig_alg: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedExtension {
    pub oid: String,
    pub name: String,
    pub short: String,
    pub critical: bool,
    pub summary: String,
    pub items: Vec<(String, String)>,
    pub raw_len: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Fingerprints {
    pub sha256: String,
    pub sha1: String,
    pub sha512: String,
    pub md5: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedCert {
    pub version: String,
    pub serial_hex: String,
    pub serial_decimal: Option<String>,
    pub role: CertRole,
    /// True when Subject DN equals Issuer DN (RFC 5280 §6.1 self-issued; includes CA key rollover certs).
    pub is_self_issued: bool,
    /// True only when self-issued AND cryptographically signed by its own public key.
    pub is_self_signed: bool,
    /// Result of verifying this certificate's signature with its own SPKI when self-issued.
    pub self_signature_verified: Option<bool>,
    /// Post-chain cryptographic verification result against the resolved issuer in the document.
    pub chain_sig_status: Option<SigVerifyStatus>,
    pub is_ca: bool,
    pub path_len: Option<u32>,
    pub subject: DistinguishedName,
    pub issuer: DistinguishedName,
    pub not_before_ts: i64,
    pub not_after_ts: i64,
    pub not_before_utc: String,
    pub not_after_utc: String,
    pub validity_status: ValidityStatus,
    pub validity_summary: String,
    pub total_secs: i64,
    pub total_days: i64,
    pub elapsed_fraction: f32,
    pub validation_profile: ValidationProfile,
    pub public_key: PublicKeySummary,
    pub signature_algorithm: String,
    pub signature_algorithm_oid: String,
    pub signature_is_weak: bool,
    pub signature_hex: String,
    pub tbs_sha256: String,
    pub fingerprints: Fingerprints,
    pub sans: Vec<SanEntry>,
    pub key_usages: Vec<String>,
    pub extended_key_usages: Vec<String>,
    pub ski_hex: Option<String>,
    pub aki_hex: Option<String>,
    pub aia_ocsp: Vec<String>,
    pub aia_ca_issuers: Vec<String>,
    pub crl_urls: Vec<String>,
    pub scts: Vec<SctEntry>,
    pub extensions: Vec<DecodedExtension>,
    pub diagnostics: Vec<Diagnostic>,
}

pub fn decode_certificate(der: &[u8]) -> Result<DecodedCert, String> {
    decode_certificate_with_profile(der, ValidationProfile::PublicTls)
}

pub fn decode_certificate_with_profile(
    der: &[u8],
    profile: ValidationProfile,
) -> Result<DecodedCert, String> {
    let (trailing, cert) =
        X509Certificate::from_der(der).map_err(|e| format!("X.509 DER parse error: {e}"))?;

    let version = match cert.version() {
        X509Version::V1 => "v1 (0)".to_owned(),
        X509Version::V2 => "v2 (1)".to_owned(),
        X509Version::V3 => "v3 (2)".to_owned(),
        X509Version(n) => format!("v{} ({n})", u64::from(n) + 1),
    };

    let serial_bytes = cert.raw_serial();
    let serial_hex = format_hex_compact(serial_bytes, 64);
    let serial_decimal = if serial_bytes.len() <= 16 {
        let mut val = 0u128;
        for &b in serial_bytes {
            val = (val << 8) | (b as u128);
        }
        Some(val.to_string())
    } else {
        None
    };

    let subject = parse_dn(cert.subject());
    let issuer = parse_dn(cert.issuer());
    let is_self_issued = dn_matches(cert.subject(), cert.issuer());

    let not_before_ts = cert.validity().not_before.timestamp();
    let not_after_ts = cert.validity().not_after.timestamp();
    let not_before_utc = format_ts(not_before_ts);
    let not_after_utc = format_ts(not_after_ts);

    let now_ts = Utc::now().timestamp();
    let validity_inverted = not_after_ts < not_before_ts;
    let raw_duration_secs = not_after_ts.saturating_sub(not_before_ts);
    let total_secs = raw_duration_secs.max(1);
    let total_days = raw_duration_secs.max(0) / 86_400;
    let elapsed_fraction = if validity_inverted {
        1.0
    } else {
        (now_ts.saturating_sub(not_before_ts) as f64 / total_secs as f64).clamp(0.0, 1.0) as f32
    };

    let (validity_status, validity_summary) = if validity_inverted {
        (ValidityStatus::Expired, "Invalid validity window (notAfter < notBefore)".to_owned())
    } else if now_ts < not_before_ts {
        let diff = not_before_ts.saturating_sub(now_ts);
        (ValidityStatus::NotYetValid, format!("Valid in {}", format_duration_human(diff)))
    } else if now_ts > not_after_ts {
        let diff = now_ts.saturating_sub(not_after_ts);
        (ValidityStatus::Expired, format!("Expired {} ago", format_duration_human(diff)))
    } else {
        let remaining = not_after_ts.saturating_sub(now_ts);
        if remaining <= 30 * 86_400 {
            (ValidityStatus::ExpiringSoon, format!("Expires in {}", format_duration_human(remaining)))
        } else {
            (ValidityStatus::Valid, format!("{} remaining", format_duration_human(remaining)))
        }
    };

    let public_key = decode_spki(cert.public_key());

    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let tbs_sig_oid = cert.tbs_certificate.signature.algorithm.to_id_string();
    let sig_alg_mismatch = sig_oid != tbs_sig_oid;
    let signature_algorithm = oid::display_name(&sig_oid);
    let signature_is_weak = oid::is_weak_signature_oid(&sig_oid);
    let signature_hex = format_hex_compact(&cert.signature_value.data, 128);
    let tbs_sha256 = format_hex_compact(&Sha256::digest(cert.tbs_certificate.as_ref()), 64);

    // RFC 5280 §§3.2, 6.1: Name equality establishes self-issued status;
    // a genuine self-signature requires verifying the signature with the cert's own public key.
    let self_signature_verified = if is_self_issued {
        let (res, _) = verify_signature_raw(
            cert.tbs_certificate.as_ref(),
            &cert.signature_value.data,
            &sig_oid,
            cert.public_key().raw,
        );
        res
    } else {
        None
    };
    let is_self_signed = is_self_issued && self_signature_verified == Some(true);

    let fingerprints = compute_fingerprints(der);

    let mut is_ca = false;
    let mut path_len = None;
    let mut sans = Vec::new();
    let mut key_usages = Vec::new();
    let mut extended_key_usages = Vec::new();
    let mut ski_hex = None;
    let mut aki_hex = None;
    let mut aia_ocsp = Vec::new();
    let mut aia_ca_issuers = Vec::new();
    let mut crl_urls = Vec::new();
    let mut scts = Vec::new();
    let mut extensions = Vec::new();

    for ext in cert.extensions() {
        let decoded = decode_extension(
            ext,
            &mut is_ca,
            &mut path_len,
            &mut sans,
            &mut key_usages,
            &mut extended_key_usages,
            &mut ski_hex,
            &mut aki_hex,
            &mut aia_ocsp,
            &mut aia_ca_issuers,
            &mut crl_urls,
            &mut scts,
        );
        extensions.push(decoded);
    }

    let role = match (is_ca, is_self_signed) {
        (true, true) => CertRole::RootCa,
        (true, false) => CertRole::IntermediateCa,
        (false, true) => CertRole::SelfSignedLeaf,
        (false, false) => CertRole::Leaf,
    };

    let mut diagnostics = Vec::new();
    if validity_inverted {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Error,
            title: "Inverted Validity Period".into(),
            detail: format!("notAfter ({not_after_utc}) is earlier than notBefore ({not_before_utc})."),
        });
    } else {
        match validity_status {
            ValidityStatus::Expired => diagnostics.push(Diagnostic {
                severity: DiagSeverity::Error,
                title: "Certificate Expired".into(),
                detail: format!("Expired on {not_after_utc} ({validity_summary})."),
            }),
            ValidityStatus::NotYetValid => diagnostics.push(Diagnostic {
                severity: DiagSeverity::Error,
                title: "Not Yet Valid".into(),
                detail: format!("Validity does not begin until {not_before_utc}."),
            }),
            ValidityStatus::ExpiringSoon => diagnostics.push(Diagnostic {
                severity: DiagSeverity::Warning,
                title: "Expiring Soon".into(),
                detail: format!("Expires within 30 days on {not_after_utc} ({validity_summary})."),
            }),
            ValidityStatus::Valid => {}
        }
    }

    if sig_alg_mismatch {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Error,
            title: "Signature Algorithm Mismatch (RFC 5280 §4.1.1.2)".into(),
            detail: format!(
                "Outer signatureAlgorithm ({sig_oid}) differs from tbsCertificate.signature ({tbs_sig_oid})."
            ),
        });
    }

    if !trailing.is_empty() {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Warning,
            title: "Trailing Bytes After DER Certificate".into(),
            detail: format!("{} unexpected trailing byte(s) followed the X.509 ASN.1 structure.", trailing.len()),
        });
    }

    if signature_is_weak {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Error,
            title: "Deprecated Signature Algorithm".into(),
            detail: format!("{signature_algorithm} is cryptographically weak and rejected by modern clients."),
        });
    }

    if public_key.algorithm.contains("RSA")
        && let Some(bits) = public_key.key_size_bits
        && bits < 2048
    {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Error,
            title: format!("Weak RSA Key ({bits} bits)"),
            detail: "RSA keys shorter than 2048 bits do not meet current security baselines.".into(),
        });
    }

    let is_tls_server = extended_key_usages.iter().any(|e| e.contains("Server Authentication"));
    if !is_ca && is_tls_server && sans.is_empty() {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Warning,
            title: "Missing Subject Alternative Name (SAN)".into(),
            detail: "Modern TLS clients ignore Common Name (CN) and require a SAN extension.".into(),
        });
    }

    // CA/B Forum TLS BR §6.3.2 validity cap applies only under the Public TLS validation profile,
    // comparing exact durations (seconds) before rounding for display.
    if profile == ValidationProfile::PublicTls && !is_ca && is_tls_server && !validity_inverted {
        let (max_days, policy_window) = public_tls_max_validity_days(not_before_ts);
        let max_secs = max_days.saturating_mul(86_400);
        if raw_duration_secs > max_secs {
            let extra_secs = raw_duration_secs - (total_days * 86_400);
            let duration_label = if extra_secs > 0 {
                format!("{total_days}d + {}s", extra_secs)
            } else {
                format!("{total_days} days")
            };
            diagnostics.push(Diagnostic {
                severity: DiagSeverity::Warning,
                title: format!("Long TLS Validity ({duration_label} · public limit {max_days}d)"),
                detail: format!(
                    "Public TLS profile (estimated from notBefore {}, window {policy_window}): CA/B Forum TLS BR §6.3.2 caps publicly trusted TLS subscriber certificates at {max_days} days. Switch to Private PKI mode for internal certificates.",
                    not_before_utc.get(..10).unwrap_or(&not_before_utc),
                ),
            });
        }
    }

    if is_ca && !key_usages.is_empty() && !key_usages.iter().any(|u| u == "Key Cert Sign") {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Warning,
            title: "CA Missing keyCertSign Usage".into(),
            detail: "Basic Constraints marks CA=true, but Key Usage omits Key Cert Sign.".into(),
        });
    }

    if !scts.is_empty() {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Pass,
            title: format!("Certificate Transparency ({} SCT{})", scts.len(), if scts.len() == 1 { "" } else { "s" }),
            detail: "Embedded RFC 6962 Signed Certificate Timestamps present.".into(),
        });
    }

    Ok(DecodedCert {
        version,
        serial_hex,
        serial_decimal,
        role,
        is_self_issued,
        is_self_signed,
        self_signature_verified,
        chain_sig_status: None,
        is_ca,
        path_len,
        subject,
        issuer,
        not_before_ts,
        not_after_ts,
        not_before_utc,
        not_after_utc,
        validity_status,
        validity_summary,
        total_secs: raw_duration_secs.max(0),
        total_days,
        elapsed_fraction,
        validation_profile: profile,
        public_key,
        signature_algorithm,
        signature_algorithm_oid: sig_oid,
        signature_is_weak,
        signature_hex,
        tbs_sha256,
        fingerprints,
        sans,
        key_usages,
        extended_key_usages,
        ski_hex,
        aki_hex,
        aia_ocsp,
        aia_ca_issuers,
        crl_urls,
        scts,
        extensions,
        diagnostics,
    })
}

pub fn compute_fingerprints(der: &[u8]) -> Fingerprints {
    Fingerprints {
        sha256: format_hex_compact(&Sha256::digest(der), 64),
        sha1: format_hex_compact(&Sha1::digest(der), 64),
        sha512: format_hex_compact(&Sha512::digest(der), 64),
        md5: format_hex_compact(&Md5::digest(der), 64),
    }
}

pub fn parse_dn(name: &X509Name<'_>) -> DistinguishedName {
    let mut entries = Vec::new();
    let mut common_name = None;
    let mut organization = None;
    let mut parts = Vec::new();

    for rdn in name.iter() {
        for attr in rdn.iter() {
            let oid_str = attr.attr_type().to_id_string();
            let short = oid::short_name(&oid_str);
            let full = oid::display_name(&oid_str);
            let value = attr
                .as_str()
                .map(|s| s.to_owned())
                .unwrap_or_else(|_| format_hex_compact(attr.attr_value().data, 32));
            if oid_str == "2.5.4.3" && common_name.is_none() {
                common_name = Some(value.clone());
            }
            if oid_str == "2.5.4.10" && organization.is_none() {
                organization = Some(value.clone());
            }
            parts.push(format!("{short}={value}"));
            entries.push(DnEntry { short, name: full, oid: oid_str, value });
        }
    }

    let rfc4514 = if parts.is_empty() { "(Empty DN)".to_owned() } else { parts.join(", ") };
    DistinguishedName { rfc4514, common_name, organization, entries }
}

pub fn decode_spki(spki: &SubjectPublicKeyInfo<'_>) -> PublicKeySummary {
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    let algorithm = oid::display_name(&alg_oid);
    let spki_hash = Sha256::digest(spki.raw);
    let spki_sha256_hex = format_hex_compact(&spki_hash, 64);
    let spki_pin_sha256 = format!("pin-sha256=\"{}\"", STANDARD.encode(spki_hash));
    let key_sha1_hex = format_hex_compact(&Sha1::digest(&spki.subject_public_key.data), 64);

    let key_size_bits;
    let mut curve = None;
    let mut details = Vec::new();

    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            let bits = rsa.key_size();
            key_size_bits = Some(bits);
            let exp = decode_small_uint(rsa.exponent);
            details.push(("Modulus Size".into(), format!("{bits} bits")));
            details.push(("Public Exponent".into(), format!("{exp} (0x{})", format_hex_plain(rsa.exponent, 8))));
            details.push(("Modulus (n)".into(), format_hex_compact(rsa.modulus, 32)));
        }
        Ok(PublicKey::EC(ec)) => {
            let curve_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string());
            let (c_short, c_bits) = match curve_oid.as_deref() {
                Some("1.2.840.10045.3.1.7") => ("P-256", Some(256)),
                Some("1.3.132.0.34") => ("P-384", Some(384)),
                Some("1.3.132.0.35") => ("P-521", Some(521)),
                Some("1.3.132.0.10") => ("secp256k1", Some(256)),
                Some("1.3.132.0.33") => ("P-224", Some(224)),
                Some(o) => (oid::lookup(o).map(|i| i.short).unwrap_or("Named EC"), None),
                None => ("EC", None),
            };
            key_size_bits = c_bits.or_else(|| Some(ec.key_size()));
            curve = Some(
                curve_oid
                    .as_deref()
                    .map(oid::display_name)
                    .unwrap_or_else(|| c_short.to_owned()),
            );
            let raw = ec.data();
            let point_fmt = match raw.first() {
                Some(0x04) => "Uncompressed (0x04)",
                Some(0x02 | 0x03) => "Compressed",
                _ => "Raw",
            };
            details.push(("Curve".into(), curve.clone().unwrap_or_default()));
            if let Some(o) = &curve_oid {
                details.push(("Curve OID".into(), o.clone()));
            }
            details.push(("Point Format".into(), format!("{point_fmt} ({} bytes)", raw.len())));
            details.push(("Public Point (Q)".into(), format_hex_compact(raw, 36)));
        }
        Ok(PublicKey::DSA(dsa_y)) => {
            let bits = (dsa_y.len().saturating_sub(usize::from(dsa_y.first() == Some(&0)))) * 8;
            key_size_bits = Some(bits);
            details.push(("DSA Public Value".into(), format_hex_compact(dsa_y, 32)));
        }
        _ => {
            if alg_oid == "1.3.101.112" {
                key_size_bits = Some(256);
                curve = Some("Ed25519 (Curve25519)".into());
                details.push(("Curve".into(), "Ed25519".into()));
                details.push(("Public Key".into(), format_hex_compact(&spki.subject_public_key.data, 32)));
            } else if alg_oid == "1.3.101.113" {
                key_size_bits = Some(448);
                curve = Some("Ed448 (Curve448)".into());
                details.push(("Curve".into(), "Ed448".into()));
                details.push(("Public Key".into(), format_hex_compact(&spki.subject_public_key.data, 57)));
            } else if alg_oid == "1.3.101.110" {
                key_size_bits = Some(256);
                curve = Some("X25519".into());
                details.push(("Public Key".into(), format_hex_compact(&spki.subject_public_key.data, 32)));
            } else {
                let raw_bits = spki.subject_public_key.data.len() * 8;
                key_size_bits = Some(raw_bits);
                details.push(("Key Data".into(), format_hex_compact(&spki.subject_public_key.data, 32)));
            }
        }
    }

    let short_label = if alg_oid == "1.2.840.113549.1.1.1" {
        format!("RSA-{}", key_size_bits.unwrap_or(0))
    } else if alg_oid == "1.2.840.10045.2.1" {
        let cname = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .map(|o| oid::short_name(&o.to_id_string()))
            .unwrap_or_else(|| "EC".into());
        format!("ECDSA {cname}")
    } else if alg_oid == "1.3.101.112" {
        "Ed25519".into()
    } else if alg_oid == "1.3.101.113" {
        "Ed448".into()
    } else {
        oid::short_name(&alg_oid)
    };

    PublicKeySummary {
        algorithm,
        algorithm_oid: alg_oid,
        key_size_bits,
        curve,
        short_label,
        spki_sha256_hex,
        spki_pin_sha256,
        key_sha1_hex,
        details,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn decode_extension(
    ext: &X509Extension<'_>,
    is_ca: &mut bool,
    path_len: &mut Option<u32>,
    sans: &mut Vec<SanEntry>,
    key_usages: &mut Vec<String>,
    extended_key_usages: &mut Vec<String>,
    ski_hex: &mut Option<String>,
    aki_hex: &mut Option<String>,
    aia_ocsp: &mut Vec<String>,
    aia_ca_issuers: &mut Vec<String>,
    crl_urls: &mut Vec<String>,
    scts: &mut Vec<SctEntry>,
) -> DecodedExtension {
    let oid_str = ext.oid.to_id_string();
    let name = oid::display_name(&oid_str);
    let short = oid::short_name(&oid_str);
    let mut items = Vec::new();
    let summary;

    match ext.parsed_extension() {
        ParsedExtension::BasicConstraints(bc) => {
            *is_ca = bc.ca;
            *path_len = bc.path_len_constraint;
            items.push(("Certificate Authority (CA)".into(), if bc.ca { "TRUE" } else { "FALSE" }.into()));
            if let Some(len) = bc.path_len_constraint {
                items.push(("Path Length Constraint".into(), len.to_string()));
                summary = format!("CA: {}, pathlen: {len}", bc.ca);
            } else {
                summary = format!("CA: {}", if bc.ca { "TRUE (unlimited path)" } else { "FALSE" });
            }
        }
        ParsedExtension::KeyUsage(ku) => {
            let mut usages = Vec::new();
            if ku.digital_signature() { usages.push("Digital Signature"); }
            if ku.non_repudiation() { usages.push("Non-Repudiation (Content Commitment)"); }
            if ku.key_encipherment() { usages.push("Key Encipherment"); }
            if ku.data_encipherment() { usages.push("Data Encipherment"); }
            if ku.key_agreement() { usages.push("Key Agreement"); }
            if ku.key_cert_sign() { usages.push("Key Cert Sign"); }
            if ku.crl_sign() { usages.push("CRL Sign"); }
            if ku.encipher_only() { usages.push("Encipher Only"); }
            if ku.decipher_only() { usages.push("Decipher Only"); }
            for u in &usages {
                key_usages.push((*u).to_owned());
                items.push(("Usage".into(), (*u).to_owned()));
            }
            summary = if usages.is_empty() { "None".into() } else { usages.join(", ") };
        }
        ParsedExtension::ExtendedKeyUsage(eku) => {
            let mut list = Vec::new();
            if eku.any { list.push("Any Extended Key Usage".to_owned()); }
            if eku.server_auth { list.push("TLS Web Server Authentication".to_owned()); }
            if eku.client_auth { list.push("TLS Web Client Authentication".to_owned()); }
            if eku.code_signing { list.push("Code Signing".to_owned()); }
            if eku.email_protection { list.push("E-mail Protection (S/MIME)".to_owned()); }
            if eku.time_stamping { list.push("Time Stamping".to_owned()); }
            if eku.ocsp_signing { list.push("OCSP Signing".to_owned()); }
            for other in &eku.other {
                let s = other.to_id_string();
                let label = match oid::lookup(&s) {
                    Some(info) => format!("{} ({s})", info.name),
                    None => s,
                };
                list.push(label);
            }
            for e in &list {
                extended_key_usages.push(e.clone());
                items.push(("Purpose".into(), e.clone()));
            }
            summary = if list.is_empty() { "None".into() } else { list.join(", ") };
        }
        ParsedExtension::SubjectAlternativeName(san) => {
            for gn in &san.general_names {
                let (k, v) = format_general_name(gn);
                sans.push(SanEntry { kind: k.clone(), value: v.clone() });
                items.push((k, v));
            }
            summary = format!("{} entr{}", san.general_names.len(), if san.general_names.len() == 1 { "y" } else { "ies" });
        }
        ParsedExtension::IssuerAlternativeName(ian) => {
            for gn in &ian.general_names {
                items.push(format_general_name(gn));
            }
            summary = format!("{} entr{}", ian.general_names.len(), if ian.general_names.len() == 1 { "y" } else { "ies" });
        }
        ParsedExtension::SubjectKeyIdentifier(ski) => {
            let hex = format_hex_compact(ski.0, 64);
            *ski_hex = Some(hex.clone());
            items.push(("Key Identifier".into(), hex.clone()));
            summary = hex;
        }
        ParsedExtension::AuthorityKeyIdentifier(aki) => {
            let mut parts = Vec::new();
            if let Some(kid) = &aki.key_identifier {
                let hex = format_hex_compact(kid.0, 64);
                *aki_hex = Some(hex.clone());
                items.push(("Key Identifier".into(), hex.clone()));
                parts.push(hex);
            }
            if let Some(iss) = &aki.authority_cert_issuer {
                for gn in iss {
                    let (k, v) = format_general_name(gn);
                    items.push((format!("Cert Issuer ({k})"), v));
                }
            }
            if let Some(ser) = aki.authority_cert_serial {
                let sh = format_hex_compact(ser, 32);
                items.push(("Cert Serial".into(), sh.clone()));
                parts.push(format!("Serial {sh}"));
            }
            summary = if parts.is_empty() { "Present".into() } else { parts.join(" · ") };
        }
        ParsedExtension::AuthorityInfoAccess(aia) => {
            for ad in &aia.accessdescs {
                let method_oid = ad.access_method.to_id_string();
                let method = oid::display_name(&method_oid);
                let (_k, loc) = format_general_name(&ad.access_location);
                if method_oid == "1.3.6.1.5.5.7.48.1" {
                    aia_ocsp.push(loc.clone());
                } else if method_oid == "1.3.6.1.5.5.7.48.2" {
                    aia_ca_issuers.push(loc.clone());
                }
                items.push((method, loc));
            }
            summary = format!("{} endpoint{}", aia.accessdescs.len(), if aia.accessdescs.len() == 1 { "" } else { "s" });
        }
        ParsedExtension::CRLDistributionPoints(crls) => {
            for dp in &crls.points {
                if let Some(x509_parser::extensions::DistributionPointName::FullName(names)) = &dp.distribution_point {
                    for gn in names {
                        let (k, v) = format_general_name(gn);
                        crl_urls.push(v.clone());
                        items.push((k, v));
                    }
                }
            }
            summary = format!("{} distribution point{}", items.len(), if items.len() == 1 { "" } else { "s" });
        }
        ParsedExtension::CertificatePolicies(policies) => {
            for p in policies {
                let p_oid = p.policy_id.to_id_string();
                let p_name = oid::display_name(&p_oid);
                items.push(("Policy".into(), format!("{p_name} ({p_oid})")));
                if let Some(quals) = &p.policy_qualifiers {
                    for q in quals {
                        let q_oid = q.policy_qualifier_id.to_id_string();
                        let q_val = String::from_utf8_lossy(q.qualifier)
                            .trim_matches(|c: char| c.is_control())
                            .to_owned();
                        items.push((format!("  {}", oid::short_name(&q_oid)), q_val));
                    }
                }
            }
            summary = format!("{} polic{}", policies.len(), if policies.len() == 1 { "y" } else { "ies" });
        }
        ParsedExtension::NameConstraints(nc) => {
            let mut p_cnt = 0;
            let mut e_cnt = 0;
            if let Some(perm) = &nc.permitted_subtrees {
                p_cnt = perm.len();
                for sub in perm {
                    let (k, v) = format_general_name(&sub.base);
                    items.push((format!("Permitted ({k})"), v));
                }
            }
            if let Some(excl) = &nc.excluded_subtrees {
                e_cnt = excl.len();
                for sub in excl {
                    let (k, v) = format_general_name(&sub.base);
                    items.push((format!("Excluded ({k})"), v));
                }
            }
            summary = format!("{p_cnt} permitted, {e_cnt} excluded");
        }
        ParsedExtension::PolicyConstraints(pc) => {
            if let Some(r) = pc.require_explicit_policy {
                items.push(("Require Explicit Policy".into(), r.to_string()));
            }
            if let Some(i) = pc.inhibit_policy_mapping {
                items.push(("Inhibit Policy Mapping".into(), i.to_string()));
            }
            summary = "Configured".into();
        }
        ParsedExtension::InhibitAnyPolicy(iap) => {
            items.push(("Skip Certs".into(), iap.skip_certs.to_string()));
            summary = format!("skipCerts = {}", iap.skip_certs);
        }
        ParsedExtension::SCT(sct_list) => {
            for s in sct_list {
                let log_id_hex = format_hex_compact(s.id.key_id, 32);
                let ts_sec = (s.timestamp / 1000) as i64;
                let ts_utc = format_ts(ts_sec);
                let ver_num = u16::from(s.version.0) + 1;
                let alg = format!("SCT v{ver_num} ({} B sig)", s.signature.data.len());
                scts.push(SctEntry {
                    version: format!("v{ver_num}"),
                    log_id_hex: log_id_hex.clone(),
                    timestamp_utc: ts_utc.clone(),
                    hash_sig_alg: alg.clone(),
                });
                items.push(("SCT Timestamp".into(), format!("{ts_utc} ({alg})")));
                items.push(("  Log ID".into(), log_id_hex));
            }
            summary = format!("{} SCT{}", sct_list.len(), if sct_list.len() == 1 { "" } else { "s" });
        }
        ParsedExtension::NSCertType(ns) => {
            items.push(("Flags".into(), format!("{ns:?}")));
            summary = format!("{ns:?}");
        }
        ParsedExtension::CRLNumber(n) => {
            let hex = format_hex_compact(&n.to_bytes_be(), 16);
            items.push(("CRL Number".into(), format!("{n} (0x{})", format_hex_plain(&n.to_bytes_be(), 16))));
            summary = format!("#{n} ({hex})");
        }
        ParsedExtension::ReasonCode(rc) => {
            items.push(("Reason".into(), format!("{rc:?}")));
            summary = format!("{rc:?}");
        }
        ParsedExtension::InvalidityDate(dt) => {
            let s = format_ts(dt.timestamp());
            items.push(("Invalidity Date".into(), s.clone()));
            summary = s;
        }
        _ => {
            // Handle TLS Feature (1.3.6.1.5.5.7.1.24) & CT Poison (1.3.6.1.4.1.11129.2.4.3) & OCSP No Check
            if oid_str == "1.3.6.1.5.5.7.1.24" {
                // RFC 7633 TLS Feature: SEQUENCE OF INTEGER (5 = status_request / OCSP Must-Staple, 17 = status_request_v2)
                let features = parse_tls_feature_ids(ext.value);
                if features.is_empty() {
                    items.push(("Raw Value".into(), format_hex_compact(ext.value, 48)));
                    summary = "TLS Feature Extension".into();
                } else {
                    let labels: Vec<String> = features
                        .iter()
                        .map(|&id| match id {
                            5 => "status_request (5) — OCSP Must-Staple".into(),
                            17 => "status_request_v2 (17) — OCSP Multi-Staple".into(),
                            other => format!("TLS Extension ID {other}"),
                        })
                        .collect();
                    for lbl in &labels {
                        items.push(("Feature".into(), lbl.clone()));
                    }
                    summary = labels.join(", ");
                }
            } else if oid_str == "1.3.6.1.4.1.11129.2.4.3" {
                items.push(("Marker".into(), "Certificate Transparency Precertificate Poison (NULL)".into()));
                summary = "Precertificate Poison".into();
            } else if oid_str == "1.3.6.1.5.5.7.48.1.5" {
                items.push(("Marker".into(), "OCSP Responder requires no revocation check".into()));
                summary = "OCSP No-Check".into();
            } else if oid_str == "1.3.6.1.4.1.11129.2.4.2" {
                // Fallback manual RFC 6962 SCT parser if x509-parser left it unparsed
                let parsed_scts = parse_rfc6962_scts(ext.value);
                if !parsed_scts.is_empty() {
                    for s in &parsed_scts {
                        items.push(("SCT Timestamp".into(), format!("{} ({})", s.timestamp_utc, s.hash_sig_alg)));
                        items.push(("  Log ID".into(), s.log_id_hex.clone()));
                    }
                    summary = format!("{} SCT{}", parsed_scts.len(), if parsed_scts.len() == 1 { "" } else { "s" });
                    scts.extend(parsed_scts);
                } else {
                    items.push(("Raw DER".into(), format_hex_compact(ext.value, 48)));
                    summary = format!("{} bytes", ext.value.len());
                }
            } else {
                items.push(("Raw Value".into(), format_hex_compact(ext.value, 48)));
                summary = format!("{} bytes", ext.value.len());
            }
        }
    }

    DecodedExtension {
        oid: oid_str,
        name,
        short,
        critical: ext.critical,
        summary,
        items,
        raw_len: ext.value.len(),
    }
}

fn parse_rfc6962_scts(ext_val: &[u8]) -> Vec<SctEntry> {
    // ext_val is an OCTET STRING wrapping the 2-byte-length-prefixed SignedCertificateTimestampList
    let list_bytes = if ext_val.first() == Some(&0x04) {
        let len_b = ext_val.get(1).copied().unwrap_or(0);
        if (len_b & 0x80) == 0 {
            ext_val.get(2..).unwrap_or(&[])
        } else {
            let n = (len_b & 0x7F) as usize;
            ext_val.get(2 + n..).unwrap_or(&[])
        }
    } else {
        ext_val
    };
    if list_bytes.len() < 2 {
        return Vec::new();
    }
    let total_len = u16::from_be_bytes([list_bytes[0], list_bytes[1]]) as usize;
    let mut pos = 2usize;
    let end = (2 + total_len).min(list_bytes.len());
    let mut out = Vec::new();
    while pos + 2 <= end {
        let sct_len = u16::from_be_bytes([list_bytes[pos], list_bytes[pos + 1]]) as usize;
        pos += 2;
        if pos + sct_len > end || sct_len < 43 {
            break;
        }
        let sct = &list_bytes[pos..pos + sct_len];
        let version = format!("v{}", u16::from(sct[0]) + 1);
        let log_id_hex = format_hex_compact(&sct[1..33], 32);
        let ts_ms = u64::from_be_bytes([sct[33], sct[34], sct[35], sct[36], sct[37], sct[38], sct[39], sct[40]]);
        let ext_len = u16::from_be_bytes([sct[41], sct[42]]) as usize;
        let alg_pos = 43 + ext_len;
        let hash_sig_alg = if alg_pos + 2 <= sct.len() {
            let hash = match sct[alg_pos] {
                1 => "MD5", 2 => "SHA1", 3 => "SHA224", 4 => "SHA256", 5 => "SHA384", 6 => "SHA512", _ => "Unknown",
            };
            let sig = match sct[alg_pos + 1] {
                1 => "RSA", 2 => "DSA", 3 => "ECDSA", _ => "Unknown",
            };
            format!("{hash} / {sig}")
        } else {
            "Unknown".into()
        };
        out.push(SctEntry {
            version,
            log_id_hex,
            timestamp_utc: format_ts((ts_ms / 1000) as i64),
            hash_sig_alg,
        });
        pos += sct_len;
    }
    out
}

pub fn format_general_name(gn: &GeneralName<'_>) -> (String, String) {
    match gn {
        GeneralName::DNSName(d) => ("DNS".into(), (*d).to_owned()),
        GeneralName::RFC822Name(e) => ("Email".into(), (*e).to_owned()),
        GeneralName::URI(u) => ("URI".into(), (*u).to_owned()),
        GeneralName::IPAddress(bytes) => {
            let ip = match bytes.len() {
                4 => std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
                16 => {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(bytes);
                    std::net::Ipv6Addr::from(arr).to_string()
                }
                _ => format_hex_compact(bytes, 16),
            };
            ("IP".into(), ip)
        }
        GeneralName::DirectoryName(dn) => ("DirName".into(), parse_dn(dn).rfc4514),
        GeneralName::RegisteredID(o) => ("RID".into(), o.to_id_string()),
        GeneralName::OtherName(o, val) => {
            let oid_s = o.to_id_string();
            let label = oid::short_name(&oid_s);
            let txt = String::from_utf8_lossy(val)
                .trim_matches(|c: char| c.is_control())
                .to_owned();
            (format!("Other ({label})"), if txt.is_empty() { format_hex_compact(val, 24) } else { txt })
        }
        _ => ("Other".into(), format!("{gn:?}")),
    }
}

pub fn format_ts(ts: i64) -> String {
    let dt: DateTime<Utc> = Utc.timestamp_opt(ts, 0).single().unwrap_or_else(Utc::now);
    dt.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

pub fn format_duration_human(secs: i64) -> String {
    let s = secs.unsigned_abs();
    let days = s / 86_400;
    let hours = (s % 86_400) / 3_600;
    let mins = (s % 3_600) / 60;
    if days >= 365 {
        let years = days / 365;
        let rem_days = days % 365;
        if rem_days > 0 {
            format!("{years}y {rem_days}d")
        } else {
            format!("{years}y")
        }
    } else if days >= 1 {
        format!("{days}d {hours}h")
    } else if hours >= 1 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

fn parse_tls_feature_ids(ext_val: &[u8]) -> Vec<u64> {
    let Ok((seq, _)) = read_tlv(ext_val) else {
        return Vec::new();
    };
    if seq.class != 0 || !seq.constructed || seq.tag != 16 {
        return Vec::new();
    }
    let Ok(children) = read_children(seq.content) else {
        return Vec::new();
    };
    children.iter().filter_map(|c| read_uint(c).ok()).collect()
}

fn decode_small_uint(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in bytes.iter().take(8) {
        v = (v << 8) | (b as u64);
    }
    v
}
