//! Pure-Rust RFC 7292 PKCS#12 / PFX (`.pfx` / `.p12`) container inspector and decryptor.
//!
//! Handles real-world PFX files produced by OpenSSL 1.x / 3.x, Windows CryptoAPI / .NET
//! `X509Certificate2`, IIS, Certify The Web, macOS Keychain, Java `keytool`, and BouncyCastle:
//! - Both strict DER and BER indefinite-length (`0x80` ... `0x00 0x00`) + constructed OCTET STRINGs
//! - PKCS#12 MAC verification (SHA-1, SHA-256, SHA-384, SHA-512) and PBMAC1 (RFC 9579)
//! - Empty-password / passwordless auto-unlock (handles both BMPString `""` and empty byte slice)
//! - PBES2 (PBKDF2 with HMAC-SHA1/256/384/512 + AES-128/192/256-CBC, 3DES-CBC, DES-CBC, RC2-CBC)
//! - Legacy PKCS#12 PBES1 (`3DES-CBC`, `2-Key 3DES-CBC`, `RC2-40-CBC`, `RC2-128-CBC`, `RC4-128/40`)
//! - SafeBag extraction: `certBag` (X.509), `keyBag`, `pkcs8ShroudedKeyBag`, `crlBag`, nested
//!   `safeContentsBag`, `secretBag`, plus `friendlyName`, `localKeyId`, and Microsoft CSP attributes.

use aes::{Aes128, Aes192, Aes256};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use des::{Des, TdesEde2, TdesEde3};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rc2::Rc2;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

/// Safety limits for untrusted PKCS#12 / BER inputs (prevents stack overflow, CPU DoS, and OOM).
const MAX_BER_DEPTH: usize = 32;
const MAX_KDF_ITERATIONS: u64 = 10_000_000;
const MAX_AUTO_PROBE_ITERATIONS: u64 = 1_000_000;
const MAX_DERIVED_KEY_LEN: usize = 128;
const MAX_SAFE_BAGS: usize = 4_096;

/// Sanitize untrusted metadata (e.g. `friendlyName`, `CN`, `csp_name`) before writing into a
/// single-line `# ...` PEM comment so embedded newlines cannot inject extra PEM blocks.
pub fn sanitize_pem_comment(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

use super::asn1::{decode_oid, format_hex_compact};
use super::cms::EmbeddedCertInfo;
use super::keys::decode_key_block;
use super::oid;
use super::pem::encode_pem;
use super::x509_cert::{DiagSeverity, Diagnostic, Fingerprints, compute_fingerprints, decode_certificate};
use super::x509_crl::decode_crl;

// ---- OID constants ----
const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";

const OID_PBKDF2: &str = "1.2.840.113549.1.5.12";
const OID_PBES2: &str = "1.2.840.113549.1.5.13";
const OID_PBMAC1: &str = "1.2.840.113549.1.5.14";

const OID_PBE_SHA1_RC4_128: &str = "1.2.840.113549.1.12.1.1";
const OID_PBE_SHA1_RC4_40: &str = "1.2.840.113549.1.12.1.2";
const OID_PBE_SHA1_3DES_3KEY: &str = "1.2.840.113549.1.12.1.3";
const OID_PBE_SHA1_3DES_2KEY: &str = "1.2.840.113549.1.12.1.4";
const OID_PBE_SHA1_RC2_128: &str = "1.2.840.113549.1.12.1.5";
const OID_PBE_SHA1_RC2_40: &str = "1.2.840.113549.1.12.1.6";

const OID_AES_128_CBC: &str = "2.16.840.1.101.3.4.1.2";
const OID_AES_192_CBC: &str = "2.16.840.1.101.3.4.1.22";
const OID_AES_256_CBC: &str = "2.16.840.1.101.3.4.1.42";
const OID_3DES_CBC: &str = "1.2.840.113549.3.7";
const OID_DES_CBC: &str = "1.3.14.3.2.7";
const OID_RC2_CBC: &str = "1.2.840.113549.3.2";

const OID_SHA1: &str = "1.3.14.3.2.26";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";

const OID_HMAC_SHA1: &str = "1.2.840.113549.2.7";
const OID_HMAC_SHA256: &str = "1.2.840.113549.2.9";
const OID_HMAC_SHA384: &str = "1.2.840.113549.2.10";
const OID_HMAC_SHA512: &str = "1.2.840.113549.2.11";

const OID_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
const OID_SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const OID_CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
const OID_CRL_BAG: &str = "1.2.840.113549.1.12.10.1.4";
const OID_SECRET_BAG: &str = "1.2.840.113549.1.12.10.1.5";
const OID_SAFE_CONTENTS_BAG: &str = "1.2.840.113549.1.12.10.1.6";

const OID_FRIENDLY_NAME: &str = "1.2.840.113549.1.9.20";
const OID_LOCAL_KEY_ID: &str = "1.2.840.113549.1.9.21";
const OID_X509_CERT: &str = "1.2.840.113549.1.9.22.1";
const OID_X509_CRL: &str = "1.2.840.113549.1.9.23.1";
const OID_MS_CSP_NAME: &str = "1.3.6.1.4.1.311.17.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum PfxMacStatus {
    Verified,
    InvalidPassword,
    NotPresent,
    Unchecked,
    Unsupported,
}

impl PfxMacStatus {
    pub fn label(self) -> &'static str {
        match self {
            PfxMacStatus::Verified => "MAC Verified ✓",
            PfxMacStatus::InvalidPassword => "Invalid Password ✗",
            PfxMacStatus::NotPresent => "No MAC",
            PfxMacStatus::Unchecked => "Password Required",
            PfxMacStatus::Unsupported => "Unsupported MAC",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PfxKeyItem {
    pub label: String,
    pub friendly_name: Option<String>,
    pub local_key_id: Option<String>,
    pub csp_name: Option<String>,
    pub encryption_info: Option<String>,
    #[serde(skip)]
    pub pkcs8_der: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PfxCertItem {
    pub info: EmbeddedCertInfo,
    pub friendly_name: Option<String>,
    pub local_key_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PfxCrlItem {
    pub issuer: String,
    pub revoked_count: usize,
    #[serde(skip)]
    pub raw_der: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedPfx {
    pub version: u64,
    pub byte_len: usize,
    pub unlocked: bool,
    pub password_required: bool,
    pub mac_status: PfxMacStatus,
    pub mac_algorithm: Option<String>,
    pub mac_iterations: Option<u64>,
    pub encryption_algorithms: Vec<String>,
    pub certs: Vec<PfxCertItem>,
    pub keys: Vec<PfxKeyItem>,
    pub crls: Vec<PfxCrlItem>,
    pub secret_bag_count: usize,
    pub details: Vec<(String, String)>,
    pub diagnostics: Vec<Diagnostic>,
    pub fingerprints: Fingerprints,
}

impl DecodedPfx {
    /// Export all unlocked items (Certificates, Private Keys, CRLs) into a canonical,
    /// cleanly commented PEM bundle ready for inspection and saving.
    pub fn to_pem_bundle(&self, include_private_keys: bool) -> String {
        let mut out = String::new();
        for (i, cert) in self.certs.iter().enumerate() {
            if !out.is_empty() {
                out.push('\n');
            }
            let cn = sanitize_pem_comment(&cert.info.common_name);
            out.push_str(&format!("# PKCS#12 Certificate #{}: {cn}", i + 1));
            if let Some(name) = &cert.friendly_name
                && name != &cert.info.common_name
            {
                let safe_name = sanitize_pem_comment(name);
                out.push_str(&format!(" (friendlyName: {safe_name})"));
            }
            out.push('\n');
            if let Some(id) = &cert.local_key_id {
                out.push_str(&format!("# localKeyID: {}\n", sanitize_pem_comment(id)));
            }
            out.push_str(&encode_pem("CERTIFICATE", &cert.info.raw_der));
        }

        if include_private_keys {
            for (i, key) in self.keys.iter().enumerate() {
                if !out.is_empty() {
                    out.push('\n');
                }
                let safe_label = sanitize_pem_comment(&key.label);
                out.push_str(&format!("# PKCS#12 Private Key #{}: {safe_label}", i + 1));
                if let Some(name) = &key.friendly_name {
                    out.push_str(&format!(" (friendlyName: {})", sanitize_pem_comment(name)));
                }
                out.push('\n');
                if let Some(id) = &key.local_key_id {
                    out.push_str(&format!("# localKeyID: {}\n", sanitize_pem_comment(id)));
                }
                if let Some(csp) = &key.csp_name {
                    out.push_str(&format!("# Microsoft CSP: {}\n", sanitize_pem_comment(csp)));
                }
                out.push_str(&encode_pem("PRIVATE KEY", &key.pkcs8_der));
            }
        }

        for (i, crl) in self.crls.iter().enumerate() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&format!(
                "# PKCS#12 CRL #{}: {}\n",
                i + 1,
                sanitize_pem_comment(&crl.issuer)
            ));
            out.push_str(&encode_pem("X509 CRL", &crl.raw_der));
        }
        out
    }

    pub fn summary_badge(&self) -> String {
        if self.unlocked {
            let mut parts = Vec::new();
            if !self.certs.is_empty() {
                parts.push(format!(
                    "{} cert{}",
                    self.certs.len(),
                    if self.certs.len() == 1 { "" } else { "s" }
                ));
            }
            if !self.keys.is_empty() {
                parts.push(format!(
                    "{} key{}",
                    self.keys.len(),
                    if self.keys.len() == 1 { "" } else { "s" }
                ));
            }
            if !self.crls.is_empty() {
                parts.push(format!(
                    "{} CRL{}",
                    self.crls.len(),
                    if self.crls.len() == 1 { "" } else { "s" }
                ));
            }
            if parts.is_empty() {
                "Empty PFX".into()
            } else {
                parts.join(" · ")
            }
        } else if self.password_required {
            "Locked · Password Required".into()
        } else {
            "PKCS#12 Container".into()
        }
    }
}

/// Quick probe: returns `true` if `bytes` starts with a valid PKCS#12 PFX ASN.1 envelope.
pub fn looks_like_pfx(bytes: &[u8]) -> bool {
    parse_pfx_envelope(bytes).is_ok()
}

/// Inspect a PKCS#12 / PFX file.
///
/// - When `password` is `None`: automatically probes empty password `""` (both BMPString NUL
///   and empty-slice encodings) as well as unencrypted SafeContents. If the container requires
///   a non-empty password, returns `Ok(DecodedPfx)` with `unlocked = false, password_required = true`
///   and full container metadata (MAC, encryption algorithms, diagnostics).
/// - When `password` is `Some(pw)`: attempts to verify the MAC and decrypt all SafeBags using `pw`.
///   Returns `Err(msg)` if `pw` is incorrect or decryption fails.
pub fn decode_pfx(bytes: &[u8], password: Option<&str>) -> Result<DecodedPfx, String> {
    let env = parse_pfx_envelope(bytes)?;
    let fingerprints = compute_fingerprints(bytes);

    let mut details = vec![
        ("Container".into(), "PKCS#12 / PFX Keystore (RFC 7292)".into()),
        ("PFX Version".into(), format!("v{}", env.version)),
        ("Container Size".into(), format!("{} bytes", bytes.len())),
        (
            "AuthSafe Content".into(),
            format!("{} ({})", oid::display_name(&env.auth_safe_oid), env.auth_safe_oid),
        ),
    ];

    let mut mac_algorithm = None;
    let mut mac_iterations = None;
    let mut has_legacy_crypto = false;
    let mut low_iterations_warn = false;

    if let Some(mac) = &env.mac_data {
        let alg_label = describe_mac_alg(mac);
        details.push(("MAC Algorithm".into(), alg_label.clone()));
        if mac.alg_oid == OID_SHA1 {
            has_legacy_crypto = true;
        }
        // For PBMAC1 (RFC 9579), iterations live inside PBMAC1-params -> PBKDF2-params,
        // not in the outer MacData.iterations field (which defaults to 1 when omitted).
        let effective_iters = if mac.alg_oid == OID_PBMAC1 {
            parse_pbmac1_params(mac).ok().map(|p| p.iterations)
        } else {
            mac.iterations
        };
        if let Some(it) = effective_iters {
            details.push(("MAC Iterations".into(), it.to_string()));
            if it < 2048 {
                low_iterations_warn = true;
            }
        }
        mac_algorithm = Some(alg_label);
        mac_iterations = effective_iters;
    } else {
        details.push(("Integrity MAC".into(), "None (unsigned PFX)".into()));
    }

    // Parse AuthenticatedSafe SEQUENCE OF ContentInfo from authSafe bytes
    let safe_infos = parse_authenticated_safe(&env.auth_safe_bytes)?;
    details.push(("SafeContents Entries".into(), safe_infos.len().to_string()));

    // Collect top-level encryption metadata before decryption
    let mut encryption_algorithms = Vec::new();
    let mut has_encrypted_content = false;
    let mut max_seen_iterations = mac_iterations.unwrap_or(0);
    for ci in &safe_infos {
        if ci.content_type == OID_ENCRYPTED_DATA {
            has_encrypted_content = true;
            if let Ok(ed) = parse_encrypted_data(&ci.content_tlv) {
                let desc = describe_pbe_algorithm(&ed.alg);
                if is_legacy_pbe(&ed.alg) {
                    has_legacy_crypto = true;
                }
                if let Some(it) = ed.alg.iterations {
                    max_seen_iterations = max_seen_iterations.max(it);
                    if it < 2048 {
                        low_iterations_warn = true;
                    }
                }
                if !encryption_algorithms.contains(&desc) {
                    encryption_algorithms.push(desc);
                }
            }
        }
    }

    // Avoid synchronous UI-thread CPU DoS during automatic empty-password probing when a PFX
    // declares very high iteration counts; prompt the user for an explicit password instead.
    let skip_auto_probe = password.is_none() && max_seen_iterations > MAX_AUTO_PROBE_ITERATIONS;

    // Determine which password candidate(s) to try
    let try_pw = password.unwrap_or("");
    let mac_status = if skip_auto_probe {
        PfxMacStatus::Unchecked
    } else {
        match &env.mac_data {
            None => PfxMacStatus::NotPresent,
            Some(mac) => verify_pfx_mac(mac, &env.auth_safe_bytes, try_pw),
        }
    };

    // If caller supplied an explicit password and MAC verification explicitly failed, fail cleanly!
    if password.is_some() && mac_status == PfxMacStatus::InvalidPassword {
        return Err("Incorrect PFX password (MAC verification failed)".into());
    }

    // Try decrypting & extracting all SafeBags if MAC didn't fail (or if no MAC)
    let mut certs = Vec::new();
    let mut keys = Vec::new();
    let mut crls = Vec::new();
    let mut secret_bag_count = 0usize;
    let mut locked_bag_count = if skip_auto_probe { 1 } else { 0 };
    let mut decrypt_error: Option<String> = None;

    let should_attempt_decrypt = !skip_auto_probe && mac_status != PfxMacStatus::InvalidPassword;
    if should_attempt_decrypt {
        for ci in &safe_infos {
            match ci.content_type.as_str() {
                OID_DATA => {
                    if let Ok(raw_bags) = extract_octet_bytes(&ci.content_tlv) {
                        extract_safe_contents(
                            &raw_bags,
                            try_pw,
                            &mut certs,
                            &mut keys,
                            &mut crls,
                            &mut secret_bag_count,
                            &mut locked_bag_count,
                            &mut encryption_algorithms,
                            &mut has_legacy_crypto,
                            &mut low_iterations_warn,
                            &mut decrypt_error,
                            0,
                        );
                    }
                }
                OID_ENCRYPTED_DATA => match parse_encrypted_data(&ci.content_tlv) {
                    Ok(ed) => match decrypt_with_pbe(&ed.alg, &ed.ciphertext, try_pw) {
                        Ok(plain) => {
                            extract_safe_contents(
                                &plain,
                                try_pw,
                                &mut certs,
                                &mut keys,
                                &mut crls,
                                &mut secret_bag_count,
                                &mut locked_bag_count,
                                &mut encryption_algorithms,
                                &mut has_legacy_crypto,
                                &mut low_iterations_warn,
                                &mut decrypt_error,
                                0,
                            );
                        }
                        Err(e) => {
                            locked_bag_count += 1;
                            if decrypt_error.is_none() {
                                decrypt_error = Some(e);
                            }
                        }
                    },
                    Err(e) => {
                        locked_bag_count += 1;
                        if decrypt_error.is_none() {
                            decrypt_error = Some(e);
                        }
                    }
                },
                _ => {}
            }
        }
    }

    // If caller supplied an explicit password and decryption failed, return error
    if password.is_some() && locked_bag_count > 0 && certs.is_empty() && keys.is_empty() {
        return Err(decrypt_error.unwrap_or_else(|| "Incorrect PFX password or unsupported cipher".into()));
    }
    if password.is_some() && locked_bag_count > 0 {
        return Err(decrypt_error.unwrap_or_else(|| {
            "Incorrect PFX password (could not decrypt shrouded private key)".into()
        }));
    }

    let password_required =
        mac_status == PfxMacStatus::InvalidPassword || locked_bag_count > 0;
    let unlocked = !password_required && (!certs.is_empty() || !keys.is_empty() || !crls.is_empty() || !has_encrypted_content);

    let effective_mac_status = if password.is_none() && mac_status == PfxMacStatus::InvalidPassword {
        PfxMacStatus::Unchecked
    } else {
        mac_status
    };

    details.push(("Integrity Status".into(), effective_mac_status.label().to_owned()));
    if !encryption_algorithms.is_empty() {
        details.push(("Encryption Schemes".into(), encryption_algorithms.join(" · ")));
    } else if unlocked {
        details.push(("Encryption Schemes".into(), "Unencrypted SafeContents".into()));
    }
    if unlocked {
        details.push(("Certificates".into(), certs.len().to_string()));
        details.push(("Private Keys".into(), keys.len().to_string()));
        if !crls.is_empty() {
            details.push(("CRLs".into(), crls.len().to_string()));
        }
        if secret_bag_count > 0 {
            details.push(("Secret Bags".into(), secret_bag_count.to_string()));
        }
    }

    let mut diagnostics = Vec::new();
    if password_required {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Info,
            title: "Password Protected PKCS#12 / PFX Keystore".into(),
            detail: "Enter the PFX password to verify integrity and decrypt embedded certificates & private keys.".into(),
        });
    } else {
        if effective_mac_status == PfxMacStatus::Verified {
            diagnostics.push(Diagnostic {
                severity: DiagSeverity::Pass,
                title: "PFX Integrity MAC Verified".into(),
                detail: format!(
                    "Unlocked {} certificate{}, {} private key{}{}.",
                    certs.len(),
                    if certs.len() == 1 { "" } else { "s" },
                    keys.len(),
                    if keys.len() == 1 { "" } else { "s" },
                    if crls.is_empty() {
                        String::new()
                    } else {
                        format!(", {} CRL{}", crls.len(), if crls.len() == 1 { "" } else { "s" })
                    },
                ),
            });
        } else if effective_mac_status == PfxMacStatus::NotPresent {
            diagnostics.push(Diagnostic {
                severity: DiagSeverity::Warning,
                title: "PFX Has No Integrity MAC".into(),
                detail: "This PKCS#12 file does not contain a MacData integrity check.".into(),
            });
        } else if effective_mac_status == PfxMacStatus::Unsupported {
            diagnostics.push(Diagnostic {
                severity: DiagSeverity::Warning,
                title: "PFX Integrity MAC Unsupported or Unverified".into(),
                detail: "The container's MAC algorithm or parameters could not be verified.".into(),
            });
        }
        if password.is_none() && !keys.is_empty() {
            diagnostics.push(Diagnostic {
                severity: DiagSeverity::Warning,
                title: "Passwordless PFX Private Key".into(),
                detail: "Private key decrypted with an empty password. Use a strong passphrase when exporting sensitive keys.".into(),
            });
        }
    }

    if has_legacy_crypto {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Warning,
            title: "Legacy PKCS#12 Encryption / Hash Detected".into(),
            detail: "Uses legacy SHA-1, 3DES, RC2-40, or RC4 algorithms (common on older Windows/OpenSSL exports). Prefer PBES2 with AES-256-CBC + SHA-256 for new exports.".into(),
        });
    }
    if low_iterations_warn {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Warning,
            title: "Low KDF / MAC Iteration Count".into(),
            detail: "Iteration count is below 2,048. Modern PKCS#12 exports should use high PBKDF2 iteration counts.".into(),
        });
    }

    Ok(DecodedPfx {
        version: env.version,
        byte_len: bytes.len(),
        unlocked,
        password_required,
        mac_status: effective_mac_status,
        mac_algorithm,
        mac_iterations,
        encryption_algorithms,
        certs,
        keys,
        crls,
        secret_bag_count,
        details,
        diagnostics,
        fingerprints,
    })
}

// ============================================================================
// Lightweight BER / DER Reader (supports indefinite-length & constructed OCTET STRING!)
// ============================================================================

#[derive(Clone, Copy)]
pub(crate) struct BerTlv<'a> {
    pub(crate) class: u8,
    pub(crate) constructed: bool,
    pub(crate) tag: u32,
    /// Full TLV bytes including header (and EOC if indefinite).
    pub(crate) raw: &'a [u8],
    /// Content bytes (excluding header and excluding EOC if indefinite).
    pub(crate) content: &'a [u8],
}

pub(crate) fn read_tlv(buf: &[u8]) -> Result<(BerTlv<'_>, &[u8]), String> {
    read_tlv_depth(buf, 0)
}

fn read_tlv_depth(buf: &[u8], depth: usize) -> Result<(BerTlv<'_>, &[u8]), String> {
    if depth > MAX_BER_DEPTH {
        return Err("ASN.1 BER nesting depth limit exceeded".into());
    }
    if buf.is_empty() {
        return Err("Unexpected end of ASN.1 data".into());
    }
    let first = buf[0];
    let class = (first & 0xC0) >> 6;
    let constructed = (first & 0x20) != 0;
    let mut pos = 1usize;

    let tag: u32 = if (first & 0x1F) == 0x1F {
        let mut t = 0u32;
        loop {
            let b = *buf.get(pos).ok_or("Truncated ASN.1 tag")?;
            pos += 1;
            t = t
                .checked_shl(7)
                .and_then(|v| v.checked_add((b & 0x7F) as u32))
                .ok_or("ASN.1 tag overflow")?;
            if (b & 0x80) == 0 {
                break;
            }
        }
        t
    } else {
        (first & 0x1F) as u32
    };

    let len_byte = *buf.get(pos).ok_or("Truncated ASN.1 length")?;
    pos += 1;

    if len_byte == 0x80 {
        if !constructed {
            return Err("Indefinite length on primitive ASN.1 tag".into());
        }
        let content_start = pos;
        let mut cursor = pos;
        loop {
            if cursor + 1 >= buf.len() {
                return Err("Missing EOC (00 00) for indefinite-length BER element".into());
            }
            if buf[cursor] == 0x00 && buf[cursor + 1] == 0x00 {
                let content = &buf[content_start..cursor];
                let raw = &buf[..cursor + 2];
                let rest = &buf[cursor + 2..];
                return Ok((
                    BerTlv { class, constructed, tag, raw, content },
                    rest,
                ));
            }
            let (_, next_rest) = read_tlv_depth(&buf[cursor..], depth + 1)?;
            let consumed = buf.len() - cursor - next_rest.len();
            if consumed == 0 {
                return Err("Zero-length BER child".into());
            }
            cursor += consumed;
        }
    } else if (len_byte & 0x80) == 0 {
        let len = len_byte as usize;
        let end = pos.checked_add(len).ok_or("ASN.1 length overflow")?;
        if end > buf.len() {
            return Err("Truncated ASN.1 content".into());
        }
        Ok((
            BerTlv {
                class,
                constructed,
                tag,
                raw: &buf[..end],
                content: &buf[pos..end],
            },
            &buf[end..],
        ))
    } else {
        let n = (len_byte & 0x7F) as usize;
        if n == 0 || n > 4 {
            return Err("Unsupported ASN.1 length octets".into());
        }
        let mut len = 0usize;
        for _ in 0..n {
            let b = *buf.get(pos).ok_or("Truncated ASN.1 long length")?;
            pos += 1;
            len = len
                .checked_shl(8)
                .and_then(|v| v.checked_add(b as usize))
                .ok_or("ASN.1 length overflow")?;
        }
        let end = pos.checked_add(len).ok_or("ASN.1 length overflow")?;
        if end > buf.len() {
            return Err("Truncated ASN.1 content".into());
        }
        Ok((
            BerTlv {
                class,
                constructed,
                tag,
                raw: &buf[..end],
                content: &buf[pos..end],
            },
            &buf[end..],
        ))
    }
}

pub(crate) fn read_children<'a>(content: &'a [u8]) -> Result<Vec<BerTlv<'a>>, String> {
    let mut out = Vec::new();
    let mut cur = content;
    while !cur.is_empty() {
        let (tlv, rest) = read_tlv(cur)?;
        out.push(tlv);
        cur = rest;
    }
    Ok(out)
}

pub(crate) fn read_uint(tlv: &BerTlv<'_>) -> Result<u64, String> {
    if tlv.class != 0 || tlv.tag != 2 || tlv.content.is_empty() {
        return Err("Expected ASN.1 INTEGER".into());
    }
    if (tlv.content[0] & 0x80) != 0 {
        return Err("Negative ASN.1 INTEGER not allowed".into());
    }
    let mut slice = tlv.content;
    while slice.len() > 1 && slice[0] == 0 {
        slice = &slice[1..];
    }
    if slice.len() > 8 {
        return Err("ASN.1 INTEGER overflow (> 64 bits)".into());
    }
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | (b as u64);
    }
    Ok(val)
}

pub(crate) fn read_oid(tlv: &BerTlv<'_>) -> Result<String, String> {
    if tlv.class != 0 || tlv.tag != 6 || tlv.content.is_empty() {
        return Err("Expected ASN.1 OBJECT IDENTIFIER".into());
    }
    Ok(decode_oid(tlv.content))
}

/// Extract bytes from a primitive OR constructed (BER chunked) OCTET STRING or IMPLICIT [0] OCTET STRING.
pub(crate) fn extract_octet_bytes(tlv: &BerTlv<'_>) -> Result<Vec<u8>, String> {
    extract_octet_bytes_depth(tlv, 0)
}

fn extract_octet_bytes_depth(tlv: &BerTlv<'_>, depth: usize) -> Result<Vec<u8>, String> {
    if depth > MAX_BER_DEPTH {
        return Err("Constructed OCTET STRING nesting depth limit exceeded".into());
    }
    if !tlv.constructed {
        return Ok(tlv.content.to_vec());
    }
    // Constructed OCTET STRING (or [0] IMPLICIT constructed OCTET STRING) — recursively concatenate chunks!
    let mut out = Vec::new();
    let mut cur = tlv.content;
    while !cur.is_empty() {
        let (child, rest) = read_tlv_depth(cur, depth + 1)?;
        let part = extract_octet_bytes_depth(&child, depth + 1)?;
        out.extend_from_slice(&part);
        cur = rest;
    }
    Ok(out)
}

fn decode_asn1_string(tlv: &BerTlv<'_>) -> Option<String> {
    match (tlv.class, tlv.tag) {
        (0, 30) => {
            // BMPString (UTF-16BE)
            let u16s: Vec<u16> = tlv
                .content
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            Some(String::from_utf16_lossy(&u16s).trim_end_matches('\0').to_owned())
        }
        (0, 12 | 19 | 22 | 26) => {
            Some(String::from_utf8_lossy(tlv.content).trim_end_matches('\0').to_owned())
        }
        _ => None,
    }
}

// ============================================================================
// PFX Envelope, MacData, ContentInfo, AlgorithmIdentifier parsing
// ============================================================================

struct PfxEnvelope {
    version: u64,
    auth_safe_oid: String,
    auth_safe_bytes: Vec<u8>,
    mac_data: Option<PfxMacData>,
}

struct PfxMacData {
    alg_oid: String,
    alg_params: Option<Vec<u8>>,
    digest: Vec<u8>,
    salt: Vec<u8>,
    iterations: Option<u64>,
}

struct ContentInfo<'a> {
    content_type: String,
    content_tlv: BerTlv<'a>,
}

struct EncryptedData {
    alg: PbeAlgorithm,
    ciphertext: Vec<u8>,
}

#[derive(Debug, Clone)]
struct PbeAlgorithm {
    oid: String,
    // For PBES1 / PKCS#12 PBE:
    salt: Vec<u8>,
    iterations: Option<u64>,
    // For PBES2:
    pbes2: Option<Pbes2Params>,
}

#[derive(Debug, Clone)]
struct Pbes2Params {
    salt: Vec<u8>,
    iterations: u64,
    key_length: Option<usize>,
    prf_oid: String,
    enc_oid: String,
    iv: Vec<u8>,
    rc2_eff_bits: Option<usize>,
}

fn parse_pfx_envelope(bytes: &[u8]) -> Result<PfxEnvelope, String> {
    let (root, _trailing) = read_tlv(bytes)?;
    if root.class != 0 || !root.constructed || root.tag != 16 {
        return Err("PFX must be an ASN.1 SEQUENCE".into());
    }
    let children = read_children(root.content)?;
    if children.len() < 2 || children.len() > 3 {
        return Err("PFX SEQUENCE must have 2 or 3 elements".into());
    }
    let version = read_uint(&children[0])?;
    if version != 3 {
        return Err(format!("Unsupported PFX version {version} (expected 3)"));
    }

    // authSafe ContentInfo
    let auth_safe_ci = parse_content_info(&children[1])?;
    if auth_safe_ci.content_type != OID_DATA {
        return Err(format!("Unsupported PFX authSafe contentType {}", auth_safe_ci.content_type));
    }
    let auth_safe_bytes = extract_octet_bytes(&auth_safe_ci.content_tlv)?;

    // Optional macData
    let mac_data = if let Some(mac_tlv) = children.get(2) {
        Some(parse_mac_data(mac_tlv)?)
    } else {
        None
    };

    Ok(PfxEnvelope {
        version,
        auth_safe_oid: auth_safe_ci.content_type,
        auth_safe_bytes,
        mac_data,
    })
}

fn parse_content_info<'a>(tlv: &BerTlv<'a>) -> Result<ContentInfo<'a>, String> {
    if tlv.class != 0 || !tlv.constructed || tlv.tag != 16 {
        return Err("Expected ContentInfo SEQUENCE".into());
    }
    let children = read_children(tlv.content)?;
    let ct = read_oid(children.first().ok_or("Missing ContentInfo contentType")?)?;
    let ctx0 = children
        .get(1)
        .ok_or("Missing ContentInfo [0] content")?;
    if ctx0.class != 2 || ctx0.tag != 0 {
        return Err("Expected [0] EXPLICIT content in ContentInfo".into());
    }
    let (inner, _) = read_tlv(ctx0.content)?;
    Ok(ContentInfo {
        content_type: ct,
        content_tlv: inner,
    })
}

fn parse_mac_data(tlv: &BerTlv<'_>) -> Result<PfxMacData, String> {
    if tlv.class != 0 || !tlv.constructed || tlv.tag != 16 {
        return Err("Expected MacData SEQUENCE".into());
    }
    let children = read_children(tlv.content)?;
    let digest_info = children.first().ok_or("Missing MacData DigestInfo")?;
    let di_children = read_children(digest_info.content)?;
    let alg_seq = di_children.first().ok_or("Missing DigestInfo algorithm")?;
    let alg_children = read_children(alg_seq.content)?;
    let alg_oid = read_oid(alg_children.first().ok_or("Missing MAC digest OID")?)?;
    let alg_params = alg_children.get(1).map(|p| p.raw.to_vec());
    let digest = extract_octet_bytes(di_children.get(1).ok_or("Missing MAC digest value")?)?;
    let salt = extract_octet_bytes(children.get(1).ok_or("Missing MacData salt")?)?;
    let iterations = match children.get(2) {
        Some(it) => Some(read_uint(it)?),
        None => Some(1),
    };
    Ok(PfxMacData {
        alg_oid,
        alg_params,
        digest,
        salt,
        iterations,
    })
}

fn parse_authenticated_safe<'a>(bytes: &'a [u8]) -> Result<Vec<ContentInfo<'a>>, String> {
    let (seq, _) = read_tlv(bytes)?;
    if seq.class != 0 || !seq.constructed || seq.tag != 16 {
        return Err("AuthenticatedSafe must be a SEQUENCE".into());
    }
    let children = read_children(seq.content)?;
    let mut out = Vec::with_capacity(children.len());
    for c in &children {
        out.push(parse_content_info(c)?);
    }
    Ok(out)
}

fn parse_encrypted_data(tlv: &BerTlv<'_>) -> Result<EncryptedData, String> {
    if tlv.class != 0 || !tlv.constructed || tlv.tag != 16 {
        return Err("EncryptedData must be a SEQUENCE".into());
    }
    let children = read_children(tlv.content)?;
    let eci = children.get(1).ok_or("Missing EncryptedContentInfo")?;
    let eci_children = read_children(eci.content)?;
    let alg_tlv = eci_children
        .get(1)
        .ok_or("Missing contentEncryptionAlgorithm")?;
    let alg = parse_pbe_algorithm(alg_tlv)?;
    let ct_tlv = eci_children
        .get(2)
        .ok_or("Missing encryptedContent [0]")?;
    let ciphertext = extract_octet_bytes(ct_tlv)?;
    Ok(EncryptedData { alg, ciphertext })
}

fn parse_pbe_algorithm(tlv: &BerTlv<'_>) -> Result<PbeAlgorithm, String> {
    if tlv.class != 0 || !tlv.constructed || tlv.tag != 16 {
        return Err("Expected AlgorithmIdentifier SEQUENCE".into());
    }
    let children = read_children(tlv.content)?;
    let alg_oid = read_oid(children.first().ok_or("Missing algorithm OID")?)?;
    let params = children.get(1);

    if alg_oid == OID_PBES2 {
        let p_tlv = params.ok_or("Missing PBES2-params")?;
        let p_children = read_children(p_tlv.content)?;
        let kdf_tlv = p_children.first().ok_or("Missing PBES2 keyDerivationFunc")?;
        let enc_tlv = p_children.get(1).ok_or("Missing PBES2 encryptionScheme")?;

        let kdf_children = read_children(kdf_tlv.content)?;
        let kdf_oid = read_oid(kdf_children.first().ok_or("Missing KDF OID")?)?;
        if kdf_oid != OID_PBKDF2 {
            return Err(format!("Unsupported PBES2 KDF: {}", oid::display_name(&kdf_oid)));
        }
        let kdf_params = read_children(
            kdf_children
                .get(1)
                .ok_or("Missing PBKDF2-params")?
                .content,
        )?;
        let salt = extract_octet_bytes(kdf_params.first().ok_or("Missing PBKDF2 salt")?)?;
        let iterations = read_uint(kdf_params.get(1).ok_or("Missing PBKDF2 iterationCount")?)?;

        let mut key_length = None;
        let mut prf_oid = OID_HMAC_SHA1.to_owned();
        for extra in kdf_params.iter().skip(2) {
            if extra.class == 0 && extra.tag == 2 {
                let kl = read_uint(extra)?;
                if kl == 0 || kl > MAX_DERIVED_KEY_LEN as u64 {
                    return Err(format!("Unsupported PBKDF2 keyLength: {kl}"));
                }
                key_length = Some(kl as usize);
            } else if extra.class == 0 && extra.tag == 16 {
                let prf_children = read_children(extra.content)?;
                if let Some(first) = prf_children.first() {
                    prf_oid = read_oid(first)?;
                }
            }
        }

        let enc_children = read_children(enc_tlv.content)?;
        let enc_oid = read_oid(enc_children.first().ok_or("Missing PBES2 cipher OID")?)?;
        let (iv, rc2_eff_bits) = if enc_oid == OID_RC2_CBC {
            let rc2_p = enc_children.get(1).ok_or("Missing RC2-CBC parameters")?;
            let rc2_c = read_children(rc2_p.content)?;
            if rc2_c.len() >= 2 && rc2_c[0].tag == 2 {
                let ver = read_uint(&rc2_c[0])?;
                let eff = rc2_version_to_eff_bits(ver)?;
                (extract_octet_bytes(&rc2_c[1])?, Some(eff))
            } else if let Some(first) = rc2_c.first() {
                (extract_octet_bytes(first)?, Some(32))
            } else {
                return Err("Invalid RC2-CBC parameters".into());
            }
        } else {
            let iv_tlv = enc_children.get(1).ok_or("Missing cipher IV")?;
            (extract_octet_bytes(iv_tlv)?, None)
        };

        return Ok(PbeAlgorithm {
            oid: alg_oid,
            salt: salt.clone(),
            iterations: Some(iterations),
            pbes2: Some(Pbes2Params {
                salt,
                iterations,
                key_length,
                prf_oid,
                enc_oid,
                iv,
                rc2_eff_bits,
            }),
        });
    }

    // Legacy PKCS#12 / PKCS#5 PBES1 params: SEQUENCE { salt OCTET STRING, iterations INTEGER }
    let mut salt = Vec::new();
    let mut iterations = None;
    if let Some(p_tlv) = params
        && p_tlv.class == 0
        && p_tlv.constructed
        && p_tlv.tag == 16
    {
        let p_children = read_children(p_tlv.content)?;
        if let Some(s) = p_children.first() {
            salt = extract_octet_bytes(s).unwrap_or_default();
        }
        if let Some(it) = p_children.get(1) {
            iterations = read_uint(it).ok();
        }
    }

    Ok(PbeAlgorithm {
        oid: alg_oid,
        salt,
        iterations,
        pbes2: None,
    })
}

fn rc2_version_to_eff_bits(ver: u64) -> Result<usize, String> {
    match ver {
        160 => Ok(40),
        120 => Ok(64),
        58 => Ok(128),
        v if (256..=1024).contains(&v) => Ok(v as usize),
        v => Err(format!("Unsupported RC2 effective key bits parameter: {v}")),
    }
}

fn describe_pbe_algorithm(alg: &PbeAlgorithm) -> String {
    if let Some(p2) = &alg.pbes2 {
        format!(
            "PBES2 ({} · {} iters · {})",
            oid::short_name(&p2.prf_oid),
            p2.iterations,
            oid::short_name(&p2.enc_oid),
        )
    } else if let Some(it) = alg.iterations {
        format!("{} ({it} iters)", oid::display_name(&alg.oid))
    } else {
        oid::display_name(&alg.oid)
    }
}

fn describe_mac_alg(mac: &PfxMacData) -> String {
    if mac.alg_oid == OID_PBMAC1 {
        "PBMAC1 (RFC 9579)".into()
    } else {
        format!("HMAC-{}", oid::short_name(&mac.alg_oid))
    }
}

fn is_legacy_pbe(alg: &PbeAlgorithm) -> bool {
    if let Some(p2) = &alg.pbes2 {
        matches!(p2.enc_oid.as_str(), OID_3DES_CBC | OID_DES_CBC | OID_RC2_CBC)
            || p2.prf_oid == OID_HMAC_SHA1
    } else {
        true
    }
}

// ============================================================================
// SafeBag Extraction
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn extract_safe_contents(
    bytes: &[u8],
    password: &str,
    certs: &mut Vec<PfxCertItem>,
    keys: &mut Vec<PfxKeyItem>,
    crls: &mut Vec<PfxCrlItem>,
    secret_bag_count: &mut usize,
    locked_bag_count: &mut usize,
    encryption_algorithms: &mut Vec<String>,
    has_legacy_crypto: &mut bool,
    low_iterations_warn: &mut bool,
    decrypt_error: &mut Option<String>,
    depth: usize,
) {
    if depth > MAX_BER_DEPTH {
        return;
    }
    let Ok((seq, _)) = read_tlv(bytes) else {
        return;
    };
    if seq.class != 0 || !seq.constructed || seq.tag != 16 {
        return;
    }
    let Ok(bags) = read_children(seq.content) else {
        return;
    };

    for bag in bags.iter().take(MAX_SAFE_BAGS) {
        if bag.class != 0 || !bag.constructed || bag.tag != 16 {
            continue;
        }
        let Ok(parts) = read_children(bag.content) else {
            continue;
        };
        let Some(oid_tlv) = parts.first() else { continue };
        let Ok(bag_oid) = read_oid(oid_tlv) else { continue };
        let Some(val_ctx) = parts.get(1) else { continue };
        let Ok((bag_val, _)) = read_tlv(val_ctx.content) else { continue };

        let (friendly_name, local_key_id, csp_name) = parts
            .get(2)
            .map(parse_bag_attributes)
            .unwrap_or((None, None, None));

        match bag_oid.as_str() {
            OID_CERT_BAG => {
                if let Ok(cb_parts) = read_children(bag_val.content)
                    && let Some(ct_oid) = cb_parts.first().and_then(|t| read_oid(t).ok())
                    && ct_oid == OID_X509_CERT
                    && let Some(cv_ctx) = cb_parts.get(1)
                    && let Ok((cv_oct, _)) = read_tlv(cv_ctx.content)
                    && let Ok(cert_der) = extract_octet_bytes(&cv_oct)
                    && let Ok(decoded) = decode_certificate(&cert_der)
                {
                    let info = EmbeddedCertInfo {
                        common_name: decoded
                            .subject
                            .common_name
                            .clone()
                            .unwrap_or_else(|| decoded.subject.rfc4514.clone()),
                        issuer_cn: decoded
                            .issuer
                            .common_name
                            .clone()
                            .unwrap_or_else(|| decoded.issuer.rfc4514.clone()),
                        validity_summary: decoded.validity_summary.clone(),
                        role: decoded.role.label().to_owned(),
                        raw_der: cert_der,
                    };
                    certs.push(PfxCertItem {
                        info,
                        friendly_name,
                        local_key_id,
                    });
                }
            }
            OID_KEY_BAG => {
                let pkcs8_der = Zeroizing::new(bag_val.raw.to_vec());
                let label = decode_key_block("PRIVATE KEY", &pkcs8_der, &[])
                    .map(|k| k.short_label)
                    .unwrap_or_else(|_| "PKCS#8 Private Key".into());
                keys.push(PfxKeyItem {
                    label,
                    friendly_name,
                    local_key_id,
                    csp_name,
                    encryption_info: Some("Unencrypted KeyBag".into()),
                    pkcs8_der,
                });
            }
            OID_SHROUDED_KEY_BAG => {
                if let Ok(epki_parts) = read_children(bag_val.content)
                    && let Some(alg_tlv) = epki_parts.first()
                    && let Some(ct_tlv) = epki_parts.get(1)
                    && let Ok(alg) = parse_pbe_algorithm(alg_tlv)
                    && let Ok(ct) = extract_octet_bytes(ct_tlv)
                {
                    let desc = describe_pbe_algorithm(&alg);
                    if is_legacy_pbe(&alg) {
                        *has_legacy_crypto = true;
                    }
                    if alg.iterations.is_some_and(|i| i < 2048) {
                        *low_iterations_warn = true;
                    }
                    if !encryption_algorithms.contains(&desc) {
                        encryption_algorithms.push(desc.clone());
                    }
                    match decrypt_with_pbe(&alg, &ct, password) {
                        Ok(pkcs8_der) if looks_like_asn1_sequence(&pkcs8_der) => {
                            let pkcs8_der = Zeroizing::new(pkcs8_der);
                            let label = decode_key_block("PRIVATE KEY", &pkcs8_der, &[])
                                .map(|k| k.short_label)
                                .unwrap_or_else(|_| "PKCS#8 Private Key".into());
                            keys.push(PfxKeyItem {
                                label,
                                friendly_name,
                                local_key_id,
                                csp_name,
                                encryption_info: Some(desc),
                                pkcs8_der,
                            });
                        }
                        Ok(_) => {
                            *locked_bag_count += 1;
                            if decrypt_error.is_none() {
                                *decrypt_error = Some("Incorrect PFX password (invalid decrypted key structure)".into());
                            }
                        }
                        Err(e) => {
                            *locked_bag_count += 1;
                            if decrypt_error.is_none() {
                                *decrypt_error = Some(e);
                            }
                        }
                    }
                }
            }
            OID_CRL_BAG => {
                if let Ok(crl_parts) = read_children(bag_val.content)
                    && let Some(ct_oid) = crl_parts.first().and_then(|t| read_oid(t).ok())
                    && ct_oid == OID_X509_CRL
                    && let Some(cv_ctx) = crl_parts.get(1)
                    && let Ok((cv_oct, _)) = read_tlv(cv_ctx.content)
                    && let Ok(crl_der) = extract_octet_bytes(&cv_oct)
                    && let Ok(decoded) = decode_crl(&crl_der)
                {
                    let issuer = decoded
                        .issuer
                        .common_name
                        .clone()
                        .unwrap_or(decoded.issuer.rfc4514);
                    crls.push(PfxCrlItem {
                        issuer,
                        revoked_count: decoded.revoked_count,
                        raw_der: crl_der,
                    });
                }
            }
            OID_SAFE_CONTENTS_BAG => {
                extract_safe_contents(
                    bag_val.raw,
                    password,
                    certs,
                    keys,
                    crls,
                    secret_bag_count,
                    locked_bag_count,
                    encryption_algorithms,
                    has_legacy_crypto,
                    low_iterations_warn,
                    decrypt_error,
                    depth + 1,
                );
            }
            OID_SECRET_BAG => {
                *secret_bag_count += 1;
            }
            _ => {}
        }
    }
}

fn parse_bag_attributes(attrs_set: &BerTlv<'_>) -> (Option<String>, Option<String>, Option<String>) {
    let mut friendly_name = None;
    let mut local_key_id = None;
    let mut csp_name = None;
    let Ok(attrs) = read_children(attrs_set.content) else {
        return (None, None, None);
    };
    for attr in &attrs {
        let Ok(parts) = read_children(attr.content) else { continue };
        let Some(oid_str) = parts.first().and_then(|t| read_oid(t).ok()) else { continue };
        let Some(vals_set) = parts.get(1) else { continue };
        let Ok(vals) = read_children(vals_set.content) else { continue };
        let Some(first_val) = vals.first() else { continue };
        match oid_str.as_str() {
            OID_FRIENDLY_NAME => {
                friendly_name = decode_asn1_string(first_val);
            }
            OID_LOCAL_KEY_ID => {
                if let Ok(bytes) = extract_octet_bytes(first_val) {
                    local_key_id = Some(format_hex_compact(&bytes, 32));
                }
            }
            OID_MS_CSP_NAME => {
                csp_name = decode_asn1_string(first_val);
            }
            _ => {}
        }
    }
    (friendly_name, local_key_id, csp_name)
}

fn looks_like_asn1_sequence(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || bytes[0] != 0x30 {
        return false;
    }
    read_tlv(bytes).is_ok()
}

// ============================================================================
// PKCS#12 KDF, MAC Verification, and Cipher Decryption
// ============================================================================

#[derive(Clone, Copy)]
enum HashKind {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashKind {
    fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            OID_SHA1 => Some(Self::Sha1),
            OID_SHA256 => Some(Self::Sha256),
            OID_SHA384 => Some(Self::Sha384),
            OID_SHA512 => Some(Self::Sha512),
            _ => None,
        }
    }

    fn block_len(self) -> usize {
        match self {
            Self::Sha1 | Self::Sha256 => 64,
            Self::Sha384 | Self::Sha512 => 128,
        }
    }

    fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    #[cfg(test)]
    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => {
                let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key).unwrap();
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
            Self::Sha256 => {
                let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
            Self::Sha384 => {
                let mut m = <Hmac<Sha384> as Mac>::new_from_slice(key).unwrap();
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
            Self::Sha512 => {
                let mut m = <Hmac<Sha512> as Mac>::new_from_slice(key).unwrap();
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
        }
    }

    fn verify_hmac(self, key: &[u8], data: &[u8], expected: &[u8]) -> bool {
        match self {
            Self::Sha1 => {
                let Ok(mut m) = <Hmac<Sha1> as Mac>::new_from_slice(key) else { return false };
                m.update(data);
                m.verify_slice(expected).is_ok()
            }
            Self::Sha256 => {
                let Ok(mut m) = <Hmac<Sha256> as Mac>::new_from_slice(key) else { return false };
                m.update(data);
                m.verify_slice(expected).is_ok()
            }
            Self::Sha384 => {
                let Ok(mut m) = <Hmac<Sha384> as Mac>::new_from_slice(key) else { return false };
                m.update(data);
                m.verify_slice(expected).is_ok()
            }
            Self::Sha512 => {
                let Ok(mut m) = <Hmac<Sha512> as Mac>::new_from_slice(key) else { return false };
                m.update(data);
                m.verify_slice(expected).is_ok()
            }
        }
    }
}

/// Encode a password as PKCS#12 BMPString (UTF-16BE + trailing 0x00 0x00).
fn encode_bmp_password(pw: &str) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity((pw.len() + 1) * 2));
    for u in pw.encode_utf16() {
        out.extend_from_slice(&u.to_be_bytes());
    }
    out.extend_from_slice(&[0x00, 0x00]);
    out
}

/// RFC 7292 Appendix B.2 key/IV/MAC derivation function (with strict DoS bounds).
fn pkcs12_kdf(
    hash: HashKind,
    id: u8,
    pass_bytes: &[u8],
    salt: &[u8],
    iterations: u64,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if iterations == 0 || iterations > MAX_KDF_ITERATIONS {
        return Err(format!(
            "PKCS#12 KDF iteration count ({iterations}) outside safe limit (1..={MAX_KDF_ITERATIONS})"
        ));
    }
    if out_len == 0 || out_len > MAX_DERIVED_KEY_LEN {
        return Err(format!("PKCS#12 KDF output length ({out_len}) outside safe limit"));
    }

    let v = hash.block_len();
    let u = hash.digest_len();

    let d = vec![id; v];

    let s_len = if salt.is_empty() { 0 } else { v * salt.len().div_ceil(v) };
    let mut s = Vec::with_capacity(s_len);
    for i in 0..s_len {
        s.push(salt[i % salt.len()]);
    }

    let p_len = if pass_bytes.is_empty() { 0 } else { v * pass_bytes.len().div_ceil(v) };
    let mut p = Zeroizing::new(Vec::with_capacity(p_len));
    for i in 0..p_len {
        p.push(pass_bytes[i % pass_bytes.len()]);
    }

    let mut i_buf = Zeroizing::new(Vec::with_capacity(s.len() + p.len()));
    i_buf.extend_from_slice(&s);
    i_buf.extend_from_slice(&p);

    let c = out_len.div_ceil(u);
    let mut derived = Zeroizing::new(Vec::with_capacity(c * u));

    for round in 0..c {
        let mut input = Zeroizing::new(Vec::with_capacity(d.len() + i_buf.len()));
        input.extend_from_slice(&d);
        input.extend_from_slice(&i_buf);

        let mut a = Zeroizing::new(hash.hash(&input));
        for _ in 1..iterations {
            a = Zeroizing::new(hash.hash(&a));
        }
        derived.extend_from_slice(&a);

        if round + 1 < c {
            let mut b = Zeroizing::new(Vec::with_capacity(v));
            for idx in 0..v {
                b.push(a[idx % a.len()]);
            }
            for chunk in i_buf.chunks_exact_mut(v) {
                let mut carry: u16 = 1;
                for idx in (0..v).rev() {
                    let sum = (chunk[idx] as u16) + (b[idx] as u16) + carry;
                    chunk[idx] = (sum & 0xFF) as u8;
                    carry = sum >> 8;
                }
            }
        }
    }

    derived.truncate(out_len);
    Ok(derived)
}

fn verify_pfx_mac(mac: &PfxMacData, auth_safe_bytes: &[u8], password: &str) -> PfxMacStatus {
    // Handle PBMAC1 (RFC 9579)
    if mac.alg_oid == OID_PBMAC1 {
        return verify_pbmac1(mac, auth_safe_bytes, password);
    }

    let Some(hash) = HashKind::from_oid(&mac.alg_oid) else {
        return PfxMacStatus::Unsupported;
    };
    let iters = mac.iterations.unwrap_or(1);
    if iters == 0 || iters > MAX_KDF_ITERATIONS {
        return PfxMacStatus::Unsupported;
    }

    // For empty password "", try both standard BMPString [0, 0] and empty slice []
    // because Windows/OpenSSL/Java differ on null vs empty password MAC encoding.
    let bmp = encode_bmp_password(password);
    let candidates: Vec<&[u8]> = if password.is_empty() {
        vec![&bmp, &[]]
    } else {
        vec![&bmp]
    };

    for pass_bytes in candidates {
        let Ok(mac_key) = pkcs12_kdf(hash, 3, pass_bytes, &mac.salt, iters, hash.digest_len()) else {
            return PfxMacStatus::Unsupported;
        };
        if hash.verify_hmac(&mac_key, auth_safe_bytes, &mac.digest) {
            return PfxMacStatus::Verified;
        }
    }
    PfxMacStatus::InvalidPassword
}

struct Pbmac1Params {
    salt: Vec<u8>,
    iterations: u64,
    key_len: Option<usize>,
    prf_oid: String,
    hmac_kind: HashKind,
}

fn parse_pbmac1_params(mac: &PfxMacData) -> Result<Pbmac1Params, String> {
    let params_raw = mac.alg_params.as_deref().ok_or("Missing PBMAC1 params")?;
    let (p_tlv, _) = read_tlv(params_raw)?;
    let p_children = read_children(p_tlv.content)?;
    let (kdf_tlv, mac_tlv) = (
        p_children.first().ok_or("Missing PBMAC1 KDF")?,
        p_children.get(1).ok_or("Missing PBMAC1 MAC")?,
    );
    let kdf_c = read_children(kdf_tlv.content)?;
    let mac_c = read_children(mac_tlv.content)?;
    let kdf_oid = read_oid(kdf_c.first().ok_or("Missing KDF OID")?)?;
    let mac_oid = read_oid(mac_c.first().ok_or("Missing MAC OID")?)?;
    if kdf_oid != OID_PBKDF2 {
        return Err("Unsupported PBMAC1 KDF".into());
    }
    let kdf_p = read_children(kdf_c.get(1).ok_or("Missing PBKDF2 params")?.content)?;
    let salt = extract_octet_bytes(kdf_p.first().ok_or("Missing PBKDF2 salt")?)?;
    let iterations = read_uint(kdf_p.get(1).ok_or("Missing PBKDF2 iterations")?)?;
    let mut key_len = None;
    let mut prf_oid = OID_HMAC_SHA1.to_owned();
    for extra in kdf_p.iter().skip(2) {
        if extra.class == 0 && extra.tag == 2 {
            let kl = read_uint(extra)?;
            if kl == 0 || kl > MAX_DERIVED_KEY_LEN as u64 {
                return Err("Unsupported PBMAC1 keyLength".into());
            }
            key_len = Some(kl as usize);
        } else if extra.class == 0 && extra.tag == 16
            && let Ok(pc) = read_children(extra.content)
            && let Some(o) = pc.first().and_then(|t| read_oid(t).ok())
        {
            prf_oid = o;
        }
    }
    let hmac_kind = hmac_oid_to_hash(&mac_oid).ok_or("Unsupported PBMAC1 HMAC")?;
    Ok(Pbmac1Params {
        salt,
        iterations,
        key_len,
        prf_oid,
        hmac_kind,
    })
}

fn verify_pbmac1(mac: &PfxMacData, auth_safe_bytes: &[u8], password: &str) -> PfxMacStatus {
    let Ok(params) = parse_pbmac1_params(mac) else {
        return PfxMacStatus::Unsupported;
    };
    let dk_len = params.key_len.unwrap_or_else(|| params.hmac_kind.digest_len());
    let Ok(key) = derive_pbkdf2(
        password.as_bytes(),
        &params.salt,
        params.iterations,
        &params.prf_oid,
        dk_len,
    ) else {
        return PfxMacStatus::Unsupported;
    };
    if params.hmac_kind.verify_hmac(&key, auth_safe_bytes, &mac.digest) {
        PfxMacStatus::Verified
    } else {
        PfxMacStatus::InvalidPassword
    }
}

fn hmac_oid_to_hash(oid: &str) -> Option<HashKind> {
    match oid {
        OID_HMAC_SHA1 => Some(HashKind::Sha1),
        OID_HMAC_SHA256 => Some(HashKind::Sha256),
        OID_HMAC_SHA384 => Some(HashKind::Sha384),
        OID_HMAC_SHA512 => Some(HashKind::Sha512),
        _ => None,
    }
}

fn derive_pbkdf2(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    prf_oid: &str,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if iterations == 0 || iterations > MAX_KDF_ITERATIONS {
        return Err(format!(
            "PBKDF2 iteration count ({iterations}) outside safe limit (1..={MAX_KDF_ITERATIONS})"
        ));
    }
    if out_len == 0 || out_len > MAX_DERIVED_KEY_LEN {
        return Err(format!("PBKDF2 derived key length ({out_len}) outside safe limit"));
    }
    let iters = u32::try_from(iterations).map_err(|_| "PBKDF2 iteration count overflow".to_owned())?;
    let mut out = Zeroizing::new(vec![0u8; out_len]);
    match prf_oid {
        OID_HMAC_SHA1 => pbkdf2_hmac::<Sha1>(password, salt, iters, &mut out),
        OID_HMAC_SHA256 => pbkdf2_hmac::<Sha256>(password, salt, iters, &mut out),
        OID_HMAC_SHA384 => pbkdf2_hmac::<Sha384>(password, salt, iters, &mut out),
        OID_HMAC_SHA512 => pbkdf2_hmac::<Sha512>(password, salt, iters, &mut out),
        _ => return Err(format!("Unsupported PBKDF2 PRF: {}", oid::display_name(prf_oid))),
    }
    Ok(out)
}

fn decrypt_with_pbe(alg: &PbeAlgorithm, ciphertext: &[u8], password: &str) -> Result<Vec<u8>, String> {
    if let Some(p2) = &alg.pbes2 {
        return decrypt_pbes2(p2, ciphertext, password);
    }

    let bmp = encode_bmp_password(password);
    let candidates: Vec<&[u8]> = if password.is_empty() {
        vec![&bmp, &[]]
    } else {
        vec![&bmp]
    };

    let mut last_err = String::from("Decryption failed");
    for pass_bytes in candidates {
        match decrypt_pkcs12_pbes1(alg, ciphertext, pass_bytes) {
            Ok(plain) if looks_like_asn1_sequence(&plain) => return Ok(plain),
            Ok(_) => last_err = "Incorrect password (decrypted data is not valid ASN.1)".into(),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn decrypt_pbes2(p2: &Pbes2Params, ciphertext: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let key_len = match p2.enc_oid.as_str() {
        OID_AES_128_CBC => 16,
        OID_AES_192_CBC => 24,
        OID_AES_256_CBC => 32,
        OID_3DES_CBC => 24,
        OID_DES_CBC => 8,
        OID_RC2_CBC => p2.key_length.unwrap_or_else(|| p2.rc2_eff_bits.unwrap_or(128).div_ceil(8)),
        _ => return Err(format!("Unsupported PBES2 cipher: {}", oid::display_name(&p2.enc_oid))),
    };
    let key = derive_pbkdf2(
        password.as_bytes(),
        &p2.salt,
        p2.iterations,
        &p2.prf_oid,
        key_len,
    )?;

    match p2.enc_oid.as_str() {
        OID_AES_128_CBC => cbc_decrypt_aes128(&key, &p2.iv, ciphertext),
        OID_AES_192_CBC => cbc_decrypt_aes192(&key, &p2.iv, ciphertext),
        OID_AES_256_CBC => cbc_decrypt_aes256(&key, &p2.iv, ciphertext),
        OID_3DES_CBC => cbc_decrypt_3des(&key, &p2.iv, ciphertext),
        OID_DES_CBC => cbc_decrypt_des(&key, &p2.iv, ciphertext),
        OID_RC2_CBC => cbc_decrypt_rc2(&key, &p2.iv, p2.rc2_eff_bits.unwrap_or(key_len * 8), ciphertext),
        _ => Err(format!("Unsupported PBES2 cipher: {}", oid::display_name(&p2.enc_oid))),
    }
}

fn decrypt_pkcs12_pbes1(
    alg: &PbeAlgorithm,
    ciphertext: &[u8],
    pass_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    let iters = alg.iterations.unwrap_or(1);
    match alg.oid.as_str() {
        OID_PBE_SHA1_3DES_3KEY => {
            let key = pkcs12_kdf(HashKind::Sha1, 1, pass_bytes, &alg.salt, iters, 24)?;
            let iv = pkcs12_kdf(HashKind::Sha1, 2, pass_bytes, &alg.salt, iters, 8)?;
            cbc_decrypt_3des(&key, &iv, ciphertext)
        }
        OID_PBE_SHA1_3DES_2KEY => {
            let key = pkcs12_kdf(HashKind::Sha1, 1, pass_bytes, &alg.salt, iters, 16)?;
            let iv = pkcs12_kdf(HashKind::Sha1, 2, pass_bytes, &alg.salt, iters, 8)?;
            cbc_decrypt_2des(&key, &iv, ciphertext)
        }
        OID_PBE_SHA1_RC2_40 => {
            let key = pkcs12_kdf(HashKind::Sha1, 1, pass_bytes, &alg.salt, iters, 5)?;
            let iv = pkcs12_kdf(HashKind::Sha1, 2, pass_bytes, &alg.salt, iters, 8)?;
            cbc_decrypt_rc2(&key, &iv, 40, ciphertext)
        }
        OID_PBE_SHA1_RC2_128 => {
            let key = pkcs12_kdf(HashKind::Sha1, 1, pass_bytes, &alg.salt, iters, 16)?;
            let iv = pkcs12_kdf(HashKind::Sha1, 2, pass_bytes, &alg.salt, iters, 8)?;
            cbc_decrypt_rc2(&key, &iv, 128, ciphertext)
        }
        OID_PBE_SHA1_RC4_128 => {
            let key = pkcs12_kdf(HashKind::Sha1, 1, pass_bytes, &alg.salt, iters, 16)?;
            Ok(rc4_apply(&key, ciphertext))
        }
        OID_PBE_SHA1_RC4_40 => {
            let key = pkcs12_kdf(HashKind::Sha1, 1, pass_bytes, &alg.salt, iters, 5)?;
            Ok(rc4_apply(&key, ciphertext))
        }
        _ => Err(format!(
            "Unsupported PKCS#12 encryption algorithm: {} ({})",
            oid::display_name(&alg.oid),
            alg.oid
        )),
    }
}

fn cbc_decrypt_aes128(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
        .map_err(|_| "Invalid AES-128-CBC key/IV".to_owned())?
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| "Incorrect password or invalid AES-128-CBC padding".to_owned())
}

fn cbc_decrypt_aes192(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    cbc::Decryptor::<Aes192>::new_from_slices(key, iv)
        .map_err(|_| "Invalid AES-192-CBC key/IV".to_owned())?
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| "Incorrect password or invalid AES-192-CBC padding".to_owned())
}

fn cbc_decrypt_aes256(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
        .map_err(|_| "Invalid AES-256-CBC key/IV".to_owned())?
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| "Incorrect password or invalid AES-256-CBC padding".to_owned())
}

fn cbc_decrypt_3des(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    cbc::Decryptor::<TdesEde3>::new_from_slices(key, iv)
        .map_err(|_| "Invalid 3DES-CBC key/IV".to_owned())?
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| "Incorrect password or invalid 3DES-CBC padding".to_owned())
}

fn cbc_decrypt_2des(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    cbc::Decryptor::<TdesEde2>::new_from_slices(key, iv)
        .map_err(|_| "Invalid 2-Key 3DES-CBC key/IV".to_owned())?
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| "Incorrect password or invalid 2-Key 3DES-CBC padding".to_owned())
}

fn cbc_decrypt_des(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    cbc::Decryptor::<Des>::new_from_slices(key, iv)
        .map_err(|_| "Invalid DES-CBC key/IV".to_owned())?
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| "Incorrect password or invalid DES-CBC padding".to_owned())
}

fn cbc_decrypt_rc2(key: &[u8], iv: &[u8], eff_key_bits: usize, ct: &[u8]) -> Result<Vec<u8>, String> {
    use cipher::{BlockDecrypt, generic_array::GenericArray};
    if iv.len() != 8 || ct.is_empty() || ct.len() % 8 != 0 {
        return Err("Invalid RC2-CBC IV or ciphertext block size".into());
    }
    if key.is_empty() || key.len() > 128 || eff_key_bits == 0 || eff_key_bits > 1024 {
        return Err("Invalid RC2 key or effective key bits".into());
    }
    let cipher = Rc2::new_with_eff_key_len(key, eff_key_bits);
    let mut prev = [0u8; 8];
    prev.copy_from_slice(iv);
    let mut out = Vec::with_capacity(ct.len());
    for chunk in ct.chunks_exact(8) {
        let mut block = GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        for i in 0..8 {
            out.push(block[i] ^ prev[i]);
        }
        prev.copy_from_slice(chunk);
    }
    // Strip PKCS#7 padding
    let pad = *out.last().ok_or("Empty RC2 plaintext")? as usize;
    if pad == 0 || pad > 8 || pad > out.len() || !out[out.len() - pad..].iter().all(|&b| b as usize == pad) {
        return Err("Incorrect password or invalid RC2-CBC padding".into());
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

fn rc4_apply(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = core::array::from_fn(|i| i as u8);
    let mut j: u8 = 0;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let mut i: u8 = 0;
    j = 0;
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let k = s[s[i as usize].wrapping_add(s[j as usize]) as usize];
        out.push(b ^ k);
    }
    out
}

// ============================================================================
// Pure-Rust PKCS#12 Test Builder + Unit Tests
// ============================================================================

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else if len <= 0xFFFF {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(0x84);
            out.extend_from_slice(&(len as u32).to_be_bytes());
        }
        out.extend_from_slice(content);
        out
    }

    fn ber_indef(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, 0x80];
        out.extend_from_slice(content);
        out.extend_from_slice(&[0x00, 0x00]);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x31, &body)
    }

    fn der_int(val: u64) -> Vec<u8> {
        let bytes = val.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
        let mut slice = bytes[first_nz..].to_vec();
        if slice[0] & 0x80 != 0 {
            slice.insert(0, 0);
        }
        der_tlv(0x02, &slice)
    }

    fn der_oid(oid: &str) -> Vec<u8> {
        let arcs: Vec<u64> = oid.split('.').map(|s| s.parse().unwrap()).collect();
        let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for &arc in &arcs[2..] {
            let mut v = arc;
            let mut tmp = vec![(v & 0x7F) as u8];
            v >>= 7;
            while v > 0 {
                tmp.push(((v & 0x7F) as u8) | 0x80);
                v >>= 7;
            }
            tmp.reverse();
            body.extend_from_slice(&tmp);
        }
        der_tlv(0x06, &body)
    }

    fn der_octets(b: &[u8]) -> Vec<u8> {
        der_tlv(0x04, b)
    }

    fn der_bmp(s: &str) -> Vec<u8> {
        let mut b = Vec::new();
        for u in s.encode_utf16() {
            b.extend_from_slice(&u.to_be_bytes());
        }
        der_tlv(0x1E, &b)
    }

    fn cert_bag(cert_der: &[u8], friendly: &str, key_id: &[u8]) -> Vec<u8> {
        let cert_val = der_seq(&[
            der_oid(OID_X509_CERT),
            der_tlv(0xA0, &der_octets(cert_der)),
        ]);
        let attrs = der_set(&[
            der_seq(&[der_oid(OID_FRIENDLY_NAME), der_set(&[der_bmp(friendly)])]),
            der_seq(&[der_oid(OID_LOCAL_KEY_ID), der_set(&[der_octets(key_id)])]),
        ]);
        der_seq(&[der_oid(OID_CERT_BAG), der_tlv(0xA0, &cert_val), attrs])
    }

    /// Build a modern PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC) PFX with HMAC-SHA256 MAC.
    pub fn build_modern_pfx(
        certs: &[(&[u8], &str)],
        pkcs8_key: &[u8],
        password: &str,
        use_indefinite_ber: bool,
    ) -> Vec<u8> {
        let salt = b"0123456789abcdef";
        let iv = b"fedcba9876543210";
        let iters = 2048u32;
        let key_id = b"\x01\x02\x03\x04";

        // Encrypt cert bags with PBES2 AES-256-CBC
        let cert_bags: Vec<Vec<u8>> = certs
            .iter()
            .map(|(der, name)| cert_bag(der, name, key_id))
            .collect();
        let cert_safe_contents = der_seq(&cert_bags);

        let dk_certs = derive_pbkdf2(password.as_bytes(), salt, iters as u64, OID_HMAC_SHA256, 32).unwrap();
        let enc_certs = cbc::Encryptor::<Aes256>::new_from_slices(&dk_certs, iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(&cert_safe_contents);

        let pbes2_alg = der_seq(&[
            der_oid(OID_PBES2),
            der_seq(&[
                der_seq(&[
                    der_oid(OID_PBKDF2),
                    der_seq(&[
                        der_octets(salt),
                        der_int(iters as u64),
                        der_seq(&[der_oid(OID_HMAC_SHA256), der_tlv(0x05, &[])]),
                    ]),
                ]),
                der_seq(&[der_oid(OID_AES_256_CBC), der_octets(iv)]),
            ]),
        ]);

        let enc_data_ci = der_seq(&[
            der_oid(OID_ENCRYPTED_DATA),
            der_tlv(
                0xA0,
                &der_seq(&[
                    der_int(0),
                    der_seq(&[
                        der_oid(OID_DATA),
                        pbes2_alg.clone(),
                        der_tlv(0x80, &enc_certs),
                    ]),
                ]),
            ),
        ]);

        // Shrouded key bag with PBES2 AES-256-CBC
        let dk_key = derive_pbkdf2(password.as_bytes(), salt, iters as u64, OID_HMAC_SHA256, 32).unwrap();
        let enc_key = cbc::Encryptor::<Aes256>::new_from_slices(&dk_key, iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(pkcs8_key);
        let epki = der_seq(&[pbes2_alg, der_octets(&enc_key)]);
        let key_attrs = der_set(&[
            der_seq(&[der_oid(OID_FRIENDLY_NAME), der_set(&[der_bmp("Primary TLS Key")])]),
            der_seq(&[der_oid(OID_LOCAL_KEY_ID), der_set(&[der_octets(key_id)])]),
        ]);
        let key_bag = der_seq(&[der_oid(OID_SHROUDED_KEY_BAG), der_tlv(0xA0, &epki), key_attrs]);
        let key_safe_contents = der_seq(&[key_bag]);
        let key_ci = der_seq(&[
            der_oid(OID_DATA),
            der_tlv(0xA0, &der_octets(&key_safe_contents)),
        ]);

        let auth_safe_inner = der_seq(&[enc_data_ci, key_ci]);

        // Compute HMAC-SHA256 MAC using PKCS#12 KDF
        let bmp = encode_bmp_password(password);
        let mac_key = pkcs12_kdf(HashKind::Sha256, 3, &bmp, salt, iters as u64, 32).unwrap();
        let mac_digest = HashKind::Sha256.hmac(&mac_key, &auth_safe_inner);

        let mac_data = der_seq(&[
            der_seq(&[
                der_seq(&[der_oid(OID_SHA256), der_tlv(0x05, &[])]),
                der_octets(&mac_digest),
            ]),
            der_octets(salt),
            der_int(iters as u64),
        ]);

        if use_indefinite_ber {
            // Chunk authSafe into a BER constructed indefinite-length OCTET STRING!
            let mid = auth_safe_inner.len() / 2;
            let mut chunks = der_octets(&auth_safe_inner[..mid]);
            chunks.extend_from_slice(&der_octets(&auth_safe_inner[mid..]));
            let oct = ber_indef(0x24, &chunks);
            let auth_safe = ber_indef(
                0x30,
                &[der_oid(OID_DATA), ber_indef(0xA0, &oct)].concat(),
            );
            ber_indef(0x30, &[der_int(3), auth_safe, mac_data].concat())
        } else {
            let auth_safe = der_seq(&[der_oid(OID_DATA), der_tlv(0xA0, &der_octets(&auth_safe_inner))]);
            der_seq(&[der_int(3), auth_safe, mac_data])
        }
    }

    /// Build a legacy PKCS#12 PBES1 PFX (RC2-40 for certs + 3DES-CBC for private key + HMAC-SHA1 MAC).
    pub fn build_legacy_pfx(cert_der: &[u8], pkcs8_key: &[u8], password: &str) -> Vec<u8> {
        use cipher::{BlockEncrypt, generic_array::GenericArray};

        let salt = b"legacysl";
        let iters = 2048u64;
        let bmp = encode_bmp_password(password);

        // Encrypt certBag with pbeWithSHAAnd40BitRC2-CBC
        let cert_sc = der_seq(&[cert_bag(cert_der, "Legacy RC2 Cert", b"\xAA\xBB")]);
        let rc2_key = pkcs12_kdf(HashKind::Sha1, 1, &bmp, salt, iters, 5).unwrap();
        let rc2_iv = pkcs12_kdf(HashKind::Sha1, 2, &bmp, salt, iters, 8).unwrap();
        let rc2_cipher = Rc2::new_with_eff_key_len(&rc2_key, 40);
        let mut padded = cert_sc.clone();
        let pad = 8 - (padded.len() % 8);
        padded.extend(std::iter::repeat_n(pad as u8, pad));
        let mut prev = [0u8; 8];
        prev.copy_from_slice(&rc2_iv);
        let mut enc_certs = Vec::with_capacity(padded.len());
        for chunk in padded.chunks_exact(8) {
            let mut blk = [0u8; 8];
            for i in 0..8 {
                blk[i] = chunk[i] ^ prev[i];
            }
            let mut ga = GenericArray::clone_from_slice(&blk);
            rc2_cipher.encrypt_block(&mut ga);
            enc_certs.extend_from_slice(&ga);
            prev.copy_from_slice(&ga);
        }

        let rc2_alg = der_seq(&[
            der_oid(OID_PBE_SHA1_RC2_40),
            der_seq(&[der_octets(salt), der_int(iters)]),
        ]);
        let enc_ci = der_seq(&[
            der_oid(OID_ENCRYPTED_DATA),
            der_tlv(
                0xA0,
                &der_seq(&[
                    der_int(0),
                    der_seq(&[der_oid(OID_DATA), rc2_alg, der_tlv(0x80, &enc_certs)]),
                ]),
            ),
        ]);

        // Shrouded key bag with pbeWithSHAAnd3-KeyTripleDES-CBC
        let tdes_key = pkcs12_kdf(HashKind::Sha1, 1, &bmp, salt, iters, 24).unwrap();
        let tdes_iv = pkcs12_kdf(HashKind::Sha1, 2, &bmp, salt, iters, 8).unwrap();
        let enc_key = cbc::Encryptor::<TdesEde3>::new_from_slices(&tdes_key, &tdes_iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(pkcs8_key);
        let tdes_alg = der_seq(&[
            der_oid(OID_PBE_SHA1_3DES_3KEY),
            der_seq(&[der_octets(salt), der_int(iters)]),
        ]);
        let epki = der_seq(&[tdes_alg, der_octets(&enc_key)]);
        let key_bag = der_seq(&[der_oid(OID_SHROUDED_KEY_BAG), der_tlv(0xA0, &epki)]);
        let key_ci = der_seq(&[
            der_oid(OID_DATA),
            der_tlv(0xA0, &der_octets(&der_seq(&[key_bag]))),
        ]);

        let auth_safe_inner = der_seq(&[enc_ci, key_ci]);
        let mac_key = pkcs12_kdf(HashKind::Sha1, 3, &bmp, salt, iters, 20).unwrap();
        let mac_digest = HashKind::Sha1.hmac(&mac_key, &auth_safe_inner);

        let mac_data = der_seq(&[
            der_seq(&[
                der_seq(&[der_oid(OID_SHA1), der_tlv(0x05, &[])]),
                der_octets(&mac_digest),
            ]),
            der_octets(salt),
            der_int(iters),
        ]);
        let auth_safe = der_seq(&[der_oid(OID_DATA), der_tlv(0xA0, &der_octets(&auth_safe_inner))]);
        der_seq(&[der_int(3), auth_safe, mac_data])
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;
    use crate::decoder::Document;
    use crate::decoder::chain::SigVerifyStatus;
    use crate::decoder::samples::SamplePreset;

    #[test]
    fn decodes_modern_pbes2_pfx_with_password_and_verifies_full_chain_and_key() {
        let sample = Document::parse_text("s.pem", &SamplePreset::TlsFullChain.build(), false);
        let leaf = &sample.blocks[0].der;
        let inter = &sample.blocks[1].der;
        let root = &sample.blocks[2].der;
        let key = &sample.blocks[3].der;

        let pfx_bytes = build_modern_pfx(
            &[(leaf, "Acme Leaf"), (inter, "Acme Intermediate"), (root, "Acme Root")],
            key,
            "s3cr3t-pass!",
            false,
        );
        assert!(looks_like_pfx(&pfx_bytes));

        // Without password: locked + metadata present
        let locked = decode_pfx(&pfx_bytes, None).unwrap();
        assert!(!locked.unlocked);
        assert!(locked.password_required);
        assert_eq!(locked.mac_status, PfxMacStatus::Unchecked);

        // Wrong password fails cleanly
        assert!(decode_pfx(&pfx_bytes, Some("wrong-pw")).is_err());

        // Correct password unlocks all 3 certs + matching private key!
        let unlocked = decode_pfx(&pfx_bytes, Some("s3cr3t-pass!")).unwrap();
        assert!(unlocked.unlocked);
        assert!(!unlocked.password_required);
        assert_eq!(unlocked.mac_status, PfxMacStatus::Verified);
        assert_eq!(unlocked.certs.len(), 3);
        assert_eq!(unlocked.keys.len(), 1);
        assert_eq!(unlocked.certs[0].friendly_name.as_deref(), Some("Acme Leaf"));

        // Exported PEM bundle verifies entire chain + private key match!
        let pem = unlocked.to_pem_bundle(true);
        let doc = Document::parse_text("bundle.pfx", &pem, true);
        assert_eq!(doc.blocks.len(), 4);
        assert_eq!(doc.chain.links.len(), 3);
        for link in &doc.chain.links {
            assert_eq!(link.sig_status, SigVerifyStatus::Verified);
        }
        assert_eq!(doc.chain.key_matches.len(), 1);
    }

    #[test]
    fn decodes_ber_indefinite_length_passwordless_pfx_automatically() {
        let sample = Document::parse_text("s.pem", &SamplePreset::TlsFullChain.build(), false);
        let leaf = &sample.blocks[0].der;
        let key = &sample.blocks[3].der;

        let pfx_bytes = build_modern_pfx(&[(leaf, "Passwordless Leaf")], key, "", true);
        assert!(looks_like_pfx(&pfx_bytes));

        // Auto-unlocks with password=None (tries empty password)!
        let decoded = decode_pfx(&pfx_bytes, None).unwrap();
        assert!(decoded.unlocked);
        assert!(!decoded.password_required);
        assert_eq!(decoded.mac_status, PfxMacStatus::Verified);
        assert_eq!(decoded.certs.len(), 1);
        assert_eq!(decoded.keys.len(), 1);

        // ASN.1 tree parser also parses indefinite-length BER PFX cleanly!
        let tree = crate::decoder::asn1::parse_asn1_tree(&pfx_bytes);
        assert_eq!(tree.len(), 1);
        assert_eq!(tree[0].tag_name, "SEQUENCE");
        assert_eq!(tree[0].children.len(), 3);
    }

    #[test]
    fn decodes_legacy_pbes1_rc2_40_and_3des_pfx_and_flags_legacy_crypto() {
        let sample = Document::parse_text("s.pem", &SamplePreset::TlsFullChain.build(), false);
        let leaf = &sample.blocks[0].der;
        let key = &sample.blocks[3].der;

        let pfx_bytes = build_legacy_pfx(leaf, key, "legacy123");
        let unlocked = decode_pfx(&pfx_bytes, Some("legacy123")).unwrap();
        assert!(unlocked.unlocked);
        assert_eq!(unlocked.mac_status, PfxMacStatus::Verified);
        assert_eq!(unlocked.certs.len(), 1);
        assert_eq!(unlocked.keys.len(), 1);
        assert_eq!(unlocked.certs[0].friendly_name.as_deref(), Some("Legacy RC2 Cert"));
        assert!(unlocked.diagnostics.iter().any(|d| d.title.contains("Legacy PKCS#12")));
    }

    #[test]
    fn pfx_hardening_rejects_deep_ber_nesting_excessive_kdf_and_invalid_rc2() {
        // 1. Deeply nested indefinite-length BER must return Err, never stack-overflow
        let mut deep = Vec::new();
        for _ in 0..200 {
            deep.extend_from_slice(&[0x30, 0x80]);
        }
        for _ in 0..200 {
            deep.extend_from_slice(&[0x00, 0x00]);
        }
        assert!(read_tlv(&deep).is_err());
        assert!(!looks_like_pfx(&deep));

        // 2. Excessive KDF iterations & output length must fail cleanly
        assert!(pkcs12_kdf(HashKind::Sha256, 3, b"pw", b"salt", MAX_KDF_ITERATIONS + 1, 32).is_err());
        assert!(derive_pbkdf2(b"pw", b"salt", MAX_KDF_ITERATIONS + 1, OID_HMAC_SHA256, 32).is_err());
        assert!(derive_pbkdf2(b"pw", b"salt", 1000, OID_HMAC_SHA256, MAX_DERIVED_KEY_LEN + 1).is_err());

        // 3. Invalid RC2 key length / effective key bits must return Err, never panic
        assert!(cbc_decrypt_rc2(&[], &[0; 8], 40, &[0; 8]).is_err());
        assert!(cbc_decrypt_rc2(&[0; 16], &[0; 8], 2048, &[0; 8]).is_err());
        assert!(rc2_version_to_eff_bits(2048).is_err());

        // 4. Negative or >64-bit ASN.1 INTEGER must be rejected by read_uint
        let neg = BerTlv { class: 0, constructed: false, tag: 2, raw: &[0x02, 0x01, 0xFF], content: &[0xFF] };
        assert!(read_uint(&neg).is_err());
        let huge = BerTlv { class: 0, constructed: false, tag: 2, raw: &[], content: &[0x01; 9] };
        assert!(read_uint(&huge).is_err());
    }

    #[test]
    fn pfx_sanitizes_newlines_in_friendly_name_to_prevent_pem_injection() {
        let sample = Document::parse_text("s.pem", &SamplePreset::TlsFullChain.build(), false);
        let leaf = &sample.blocks[0].der;
        let key = &sample.blocks[3].der;
        let malicious_name = format!("Evil\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, leaf));
        let pfx_bytes = build_modern_pfx(&[(leaf, &malicious_name)], key, "review", false);
        let unlocked = decode_pfx(&pfx_bytes, Some("review")).unwrap();
        let certs_only_pem = unlocked.to_pem_bundle(false);
        let reparsed = Document::parse_text("example.pem", &certs_only_pem, true);
        assert_eq!(reparsed.blocks.len(), 1, "embedded newline in friendlyName must not inject extra PEM blocks");
    }
}
