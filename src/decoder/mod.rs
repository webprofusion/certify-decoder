//! Top-level PEM / CRT / DER Document parser and unified decoded model.
//!
//! Handles:
//! - Multi-block PEM text (live editable!)
//! - Raw binary DER files (auto-probed and converted to canonical PEM + full decode!)
//! - Bare Base64 DER strings without `-----BEGIN ...-----` wrappers
//! - OpenSSH public keys (`ssh-ed25519 ...`, `ssh-rsa ...`, `ecdsa-sha2-...`)
//! - Cross-block chain & key-pair analysis

pub mod asn1;
pub mod chain;
pub mod cms;
pub mod keys;
pub mod oid;
pub mod pem;
pub mod pfx;
pub mod samples;
pub mod x509_cert;
pub mod x509_crl;
pub mod x509_csr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;
use sha2::{Digest, Sha256};

use self::asn1::{Asn1Node, parse_asn1_tree};
use self::chain::{ChainAnalysis, analyze_document};
use self::cms::{DecodedCms, decode_cms_or_pkcs7};
use self::keys::{DecodedKey, KeyCategory, decode_key_block};
use self::pem::{RawPemBlock, encode_pem, looks_like_pem_or_text, scan_pem_blocks, try_decode_bare_base64_der};
use self::pfx::{DecodedPfx, PfxMacStatus, decode_pfx, looks_like_pfx};
use self::x509_cert::{
    DecodedCert, DiagSeverity, Diagnostic, Fingerprints, ValidityStatus, compute_fingerprints,
    decode_certificate,
};
use self::x509_crl::{DecodedCrl, decode_crl};
use self::x509_csr::{DecodedCsr, decode_csr};

#[derive(Debug, Clone, Serialize)]
pub struct DecodedSshPub {
    pub key_type: String,
    pub comment: String,
    pub fingerprint_sha256: String,
    pub raw_bytes_len: usize,
    pub details: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedUnknown {
    pub pem_label: String,
    pub byte_len: usize,
    pub fingerprints: Fingerprints,
    pub parse_note: String,
}

#[derive(Debug, Clone, Serialize)]
pub enum BlockPayload {
    Certificate(Box<DecodedCert>),
    Csr(Box<DecodedCsr>),
    Crl(Box<DecodedCrl>),
    Key(Box<DecodedKey>),
    Cms(Box<DecodedCms>),
    Pfx(Box<DecodedPfx>),
    SshPublicKey(Box<DecodedSshPub>),
    Unknown(Box<DecodedUnknown>),
    Error(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum BlockHealth {
    Good,
    Warning,
    Error,
    Neutral,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedBlock {
    pub index: usize,
    pub pem_label: String,
    pub raw_pem: String,
    pub headers: Vec<(String, String)>,
    pub preamble: Option<String>,
    pub byte_range: std::ops::Range<usize>,
    pub line_range: (usize, usize),
    #[serde(skip)]
    pub der: Vec<u8>,
    pub byte_len: usize,
    pub payload: BlockPayload,
    pub asn1_tree: Vec<Asn1Node>,
}

impl DecodedBlock {
    /// Short badge text for the block strip (e.g. "Leaf Cert", "Root CA", "Private Key", "CSR").
    pub fn kind_badge(&self) -> &'static str {
        match &self.payload {
            BlockPayload::Certificate(c) => c.role.label(),
            BlockPayload::Csr(_) => "CSR",
            BlockPayload::Crl(_) => "CRL",
            BlockPayload::Key(k) => k.category.label(),
            BlockPayload::Cms(_) => "PKCS#7 / CMS",
            BlockPayload::Pfx(_) => "PKCS#12 / PFX",
            BlockPayload::SshPublicKey(_) => "SSH Public Key",
            BlockPayload::Unknown(_) => "ASN.1 / DER",
            BlockPayload::Error(_) => "Invalid Block",
        }
    }

    /// Primary human-readable title for the block strip and hero card.
    pub fn title(&self) -> String {
        match &self.payload {
            BlockPayload::Certificate(c) => c
                .subject
                .common_name
                .clone()
                .or_else(|| c.sans.first().map(|s| s.value.clone()))
                .unwrap_or_else(|| c.subject.rfc4514.clone()),
            BlockPayload::Csr(csr) => csr
                .subject
                .common_name
                .clone()
                .or_else(|| csr.sans.first().map(|s| s.value.clone()))
                .unwrap_or_else(|| csr.subject.rfc4514.clone()),
            BlockPayload::Crl(crl) => crl
                .issuer
                .common_name
                .clone()
                .unwrap_or_else(|| crl.issuer.rfc4514.clone()),
            BlockPayload::Key(k) => k.short_label.clone(),
            BlockPayload::Cms(cms) => cms.content_type_name.clone(),
            BlockPayload::Pfx(pfx) => {
                if let Some(first_cert) = pfx.certs.first() {
                    first_cert
                        .friendly_name
                        .clone()
                        .unwrap_or_else(|| first_cert.info.common_name.clone())
                } else {
                    "PKCS#12 / PFX Keystore".into()
                }
            }
            BlockPayload::SshPublicKey(s) => {
                if s.comment.is_empty() { s.key_type.clone() } else { s.comment.clone() }
            }
            BlockPayload::Unknown(u) => u.pem_label.clone(),
            BlockPayload::Error(_) => format!("Broken {}", self.pem_label),
        }
    }

    /// Concise secondary subtitle for the block card.
    pub fn subtitle(&self) -> String {
        match &self.payload {
            BlockPayload::Certificate(c) => {
                format!("{} · {}", c.public_key.short_label, c.validity_summary)
            }
            BlockPayload::Csr(csr) => {
                let sig = match csr.signature_valid {
                    Some(true) => "Sig ✓",
                    Some(false) => "Sig ✗",
                    None => "Sig ?",
                };
                format!("{} · {sig}", csr.public_key.short_label)
            }
            BlockPayload::Crl(crl) => {
                format!("{} revoked · {}", crl.revoked_count, if crl.is_stale { "Stale" } else { "Current" })
            }
            BlockPayload::Key(k) => k.format.clone(),
            BlockPayload::Cms(cms) => {
                format!("{} certs · {} signers", cms.embedded_certs.len(), cms.signer_count)
            }
            BlockPayload::Pfx(pfx) => pfx.summary_badge(),
            BlockPayload::SshPublicKey(s) => s.key_type.clone(),
            BlockPayload::Unknown(u) => format!("{} bytes", u.byte_len),
            BlockPayload::Error(e) => e.clone(),
        }
    }

    /// Overall health indicator for status dots & color coding.
    pub fn health(&self) -> BlockHealth {
        match &self.payload {
            BlockPayload::Certificate(c) => {
                if matches!(c.validity_status, ValidityStatus::Expired | ValidityStatus::NotYetValid)
                    || c.signature_is_weak
                    || c.diagnostics.iter().any(|d| d.severity == DiagSeverity::Error)
                {
                    BlockHealth::Error
                } else if c.validity_status == ValidityStatus::ExpiringSoon
                    || c.diagnostics.iter().any(|d| d.severity == DiagSeverity::Warning)
                {
                    BlockHealth::Warning
                } else {
                    BlockHealth::Good
                }
            }
            BlockPayload::Csr(csr) => match csr.signature_valid {
                Some(true) if !csr.signature_is_weak => BlockHealth::Good,
                Some(false) => BlockHealth::Error,
                _ => BlockHealth::Warning,
            },
            BlockPayload::Crl(crl) => {
                if crl.is_stale { BlockHealth::Warning } else { BlockHealth::Good }
            }
            BlockPayload::Key(k) => match k.category {
                KeyCategory::EncryptedPrivateKey | KeyCategory::PublicKey => BlockHealth::Good,
                KeyCategory::PrivateKey => {
                    if k.diagnostics.iter().any(|d| d.severity == DiagSeverity::Error) {
                        BlockHealth::Error
                    } else {
                        BlockHealth::Warning
                    }
                }
                KeyCategory::Parameters => BlockHealth::Neutral,
            },
            BlockPayload::Cms(_) | BlockPayload::SshPublicKey(_) => BlockHealth::Good,
            BlockPayload::Pfx(pfx) => {
                if pfx.mac_status == PfxMacStatus::InvalidPassword {
                    BlockHealth::Error
                } else if pfx.password_required
                    || pfx.diagnostics.iter().any(|d| d.severity == DiagSeverity::Warning)
                {
                    BlockHealth::Warning
                } else {
                    BlockHealth::Good
                }
            }
            BlockPayload::Unknown(_) => BlockHealth::Neutral,
            BlockPayload::Error(_) => BlockHealth::Error,
        }
    }

    /// Canonical SPKI SHA-256 hex if this block carries or derives a public key.
    pub fn spki_sha256(&self) -> Option<&str> {
        match &self.payload {
            BlockPayload::Certificate(c) => Some(c.public_key.spki_sha256_hex.as_str()),
            BlockPayload::Csr(c) => Some(c.public_key.spki_sha256_hex.as_str()),
            BlockPayload::Key(k) => k.spki_sha256_hex.as_deref(),
            _ => None,
        }
    }

    pub fn fingerprints(&self) -> Option<&Fingerprints> {
        match &self.payload {
            BlockPayload::Certificate(c) => Some(&c.fingerprints),
            BlockPayload::Csr(c) => Some(&c.fingerprints),
            BlockPayload::Crl(c) => Some(&c.fingerprints),
            BlockPayload::Key(k) => Some(&k.fingerprints),
            BlockPayload::Cms(c) => Some(&c.fingerprints),
            BlockPayload::Pfx(p) => Some(&p.fingerprints),
            BlockPayload::Unknown(u) => Some(&u.fingerprints),
            _ => None,
        }
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        match &self.payload {
            BlockPayload::Certificate(c) => &c.diagnostics,
            BlockPayload::Csr(c) => &c.diagnostics,
            BlockPayload::Crl(c) => &c.diagnostics,
            BlockPayload::Key(k) => &k.diagnostics,
            BlockPayload::Cms(c) => &c.diagnostics,
            BlockPayload::Pfx(p) => &p.diagnostics,
            _ => &[],
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Document {
    pub source_name: String,
    pub imported_from_der: bool,
    pub blocks: Vec<DecodedBlock>,
    pub chain: ChainAnalysis,
}

impl Document {
    /// Parse editor text (PEM, bare Base64 DER, or OpenSSH public key lines).
    pub fn parse_text(source_name: impl Into<String>, text: &str, imported_from_der: bool) -> Self {
        let source_name = source_name.into();
        let raw_blocks = scan_pem_blocks(text);
        let mut blocks = Vec::new();

        if !raw_blocks.is_empty() {
            for rb in raw_blocks {
                blocks.push(decode_raw_pem_block(rb));
            }
        } else if let Some(der) = try_decode_bare_base64_der(text) {
            let label = detect_der_label(&der);
            let raw_pem = encode_pem(label, &der);
            let rb = RawPemBlock {
                index: 0,
                label: label.to_owned(),
                raw_pem,
                headers: Vec::new(),
                preamble: Some("Auto-detected from bare Base64 DER".into()),
                byte_range: 0..text.len(),
                line_range: (0, text.lines().count().saturating_sub(1)),
                der,
                error: None,
            };
            blocks.push(decode_raw_pem_block(rb));
        } else {
            // Check for OpenSSH public keys (one per line)
            for (line_idx, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if let Some(ssh) = parse_openssh_public_line(trimmed) {
                    let der = STANDARD
                        .decode(trimmed.split_whitespace().nth(1).unwrap_or(""))
                        .unwrap_or_default();
                    let byte_len = der.len();
                    blocks.push(DecodedBlock {
                        index: blocks.len(),
                        pem_label: "OPENSSH PUBLIC KEY".into(),
                        raw_pem: trimmed.to_owned(),
                        headers: Vec::new(),
                        preamble: None,
                        byte_range: 0..text.len(),
                        line_range: (line_idx, line_idx),
                        der,
                        byte_len,
                        payload: BlockPayload::SshPublicKey(Box::new(ssh)),
                        asn1_tree: Vec::new(),
                    });
                }
            }
        }

        let chain = analyze_document(&blocks);
        Document { source_name, imported_from_der, blocks, chain }
    }

    /// Load arbitrary file bytes: auto-detects PEM text vs raw binary DER / CRT / P7B / PFX!
    /// Returns `(editor_text, Document)`.
    pub fn from_file_bytes(source_name: impl Into<String>, bytes: &[u8]) -> (String, Self) {
        let name = source_name.into();
        if looks_like_pem_or_text(bytes) {
            let text = String::from_utf8_lossy(bytes).into_owned();
            let doc = Self::parse_text(name, &text, false);
            return (text, doc);
        }

        // Binary DER or bare Base64 DER!
        let der = if let Ok(s) = std::str::from_utf8(bytes) {
            try_decode_bare_base64_der(s).unwrap_or_else(|| bytes.to_vec())
        } else {
            bytes.to_vec()
        };

        let label = detect_der_label(&der);
        let pem_text = format!(
            "# Converted from binary DER ({name}, {} bytes)\n{}",
            der.len(),
            encode_pem(label, &der)
        );
        let doc = Self::parse_text(name, &pem_text, true);
        (pem_text, doc)
    }

    /// Find which PEM block contains a given 0-based byte offset in the editor.
    pub fn block_at_byte(&self, byte_offset: usize) -> Option<usize> {
        self.blocks
            .iter()
            .find(|b| byte_offset >= b.byte_range.start && byte_offset <= b.byte_range.end)
            .map(|b| b.index)
    }
}

/// Probe binary DER bytes to identify the exact PKI structure and canonical PEM label.
pub fn detect_der_label(der: &[u8]) -> &'static str {
    if decode_certificate(der).is_ok() {
        return "CERTIFICATE";
    }
    if decode_csr(der).is_ok() {
        return "CERTIFICATE REQUEST";
    }
    if decode_crl(der).is_ok() {
        return "X509 CRL";
    }
    if decode_key_block("PRIVATE KEY", der, &[]).is_ok() {
        return "PRIVATE KEY";
    }
    if decode_key_block("ENCRYPTED PRIVATE KEY", der, &[]).is_ok() {
        // Verify it actually has the PBES2 / PKCS#5 OID structure
        let tree = parse_asn1_tree(der);
        if tree
            .first()
            .and_then(|r| r.children.first())
            .and_then(|a| a.children.first())
            .and_then(|o| o.value_preview.as_deref())
            .is_some_and(|oid| oid.starts_with("1.2.840.113549.1.5.") || oid.starts_with("1.2.840.113549.1.12."))
        {
            return "ENCRYPTED PRIVATE KEY";
        }
    }
    if decode_key_block("PUBLIC KEY", der, &[]).is_ok() {
        return "PUBLIC KEY";
    }
    if decode_key_block("RSA PRIVATE KEY", der, &[]).is_ok() {
        return "RSA PRIVATE KEY";
    }
    if decode_key_block("EC PRIVATE KEY", der, &[]).is_ok() {
        return "EC PRIVATE KEY";
    }
    if decode_key_block("RSA PUBLIC KEY", der, &[]).is_ok() {
        return "RSA PUBLIC KEY";
    }
    if looks_like_pfx(der) {
        return "PKCS12";
    }
    if decode_cms_or_pkcs7(der).is_ok() {
        return "PKCS7";
    }
    "ASN1 DER"
}

fn decode_raw_pem_block(rb: RawPemBlock) -> DecodedBlock {
    let byte_len = rb.der.len();
    if let Some(err) = rb.error {
        return DecodedBlock {
            index: rb.index,
            pem_label: rb.label,
            raw_pem: rb.raw_pem,
            headers: rb.headers,
            preamble: rb.preamble,
            byte_range: rb.byte_range,
            line_range: rb.line_range,
            der: rb.der,
            byte_len,
            payload: BlockPayload::Error(err),
            asn1_tree: Vec::new(),
        };
    }

    let asn1_tree = parse_asn1_tree(&rb.der);
    let label_upper = rb.label.to_ascii_uppercase();

    let payload = match label_upper.as_str() {
        "CERTIFICATE" | "TRUSTED CERTIFICATE" | "X509 CERTIFICATE" | "X.509 CERTIFICATE" => {
            match decode_certificate(&rb.der) {
                Ok(c) => BlockPayload::Certificate(Box::new(c)),
                Err(e) => fallback_unknown(&rb.label, &rb.der, e),
            }
        }
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => match decode_csr(&rb.der) {
            Ok(c) => BlockPayload::Csr(Box::new(c)),
            Err(e) => fallback_unknown(&rb.label, &rb.der, e),
        },
        "X509 CRL" | "CRL" => match decode_crl(&rb.der) {
            Ok(c) => BlockPayload::Crl(Box::new(c)),
            Err(e) => fallback_unknown(&rb.label, &rb.der, e),
        },
        "PRIVATE KEY"
        | "ENCRYPTED PRIVATE KEY"
        | "RSA PRIVATE KEY"
        | "EC PRIVATE KEY"
        | "DSA PRIVATE KEY"
        | "PUBLIC KEY"
        | "RSA PUBLIC KEY"
        | "OPENSSH PRIVATE KEY"
        | "DH PARAMETERS"
        | "X9.42 DH PARAMETERS"
        | "EC PARAMETERS"
        | "DSA PARAMETERS" => match decode_key_block(&label_upper, &rb.der, &rb.headers) {
            Ok(k) => BlockPayload::Key(Box::new(k)),
            Err(e) => fallback_unknown(&rb.label, &rb.der, e),
        },
        "PKCS12" | "PFX" => match decode_pfx(&rb.der, None) {
            Ok(p) => BlockPayload::Pfx(Box::new(p)),
            Err(e) => fallback_unknown(&rb.label, &rb.der, e),
        },
        "PKCS7" | "CMS" => {
            if looks_like_pfx(&rb.der)
                && let Ok(p) = decode_pfx(&rb.der, None)
            {
                BlockPayload::Pfx(Box::new(p))
            } else {
                match decode_cms_or_pkcs7(&rb.der) {
                    Ok(c) => BlockPayload::Cms(Box::new(c)),
                    Err(e) => fallback_unknown(&rb.label, &rb.der, e),
                }
            }
        }
        _ => {
            // Try auto-probing even for non-standard PEM labels!
            if let Ok(c) = decode_certificate(&rb.der) {
                BlockPayload::Certificate(Box::new(c))
            } else if let Ok(c) = decode_csr(&rb.der) {
                BlockPayload::Csr(Box::new(c))
            } else if let Ok(c) = decode_crl(&rb.der) {
                BlockPayload::Crl(Box::new(c))
            } else if looks_like_pfx(&rb.der)
                && let Ok(p) = decode_pfx(&rb.der, None)
            {
                BlockPayload::Pfx(Box::new(p))
            } else if let Ok(c) = decode_cms_or_pkcs7(&rb.der) {
                BlockPayload::Cms(Box::new(c))
            } else {
                fallback_unknown(&rb.label, &rb.der, "Decoded as raw ASN.1 DER structure".into())
            }
        }
    };

    DecodedBlock {
        index: rb.index,
        pem_label: rb.label,
        raw_pem: rb.raw_pem,
        headers: rb.headers,
        preamble: rb.preamble,
        byte_range: rb.byte_range,
        line_range: rb.line_range,
        der: rb.der,
        byte_len,
        payload,
        asn1_tree,
    }
}

fn fallback_unknown(label: &str, der: &[u8], note: String) -> BlockPayload {
    BlockPayload::Unknown(Box::new(DecodedUnknown {
        pem_label: label.to_owned(),
        byte_len: der.len(),
        fingerprints: compute_fingerprints(der),
        parse_note: note,
    }))
}

fn parse_openssh_public_line(line: &str) -> Option<DecodedSshPub> {
    let mut parts = line.split_whitespace();
    let key_type = parts.next()?;
    if !matches!(
        key_type,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
    ) {
        return None;
    }
    let b64 = parts.next()?;
    let raw = STANDARD.decode(b64).ok()?;
    let comment = parts.collect::<Vec<_>>().join(" ");
    let fp = format!("SHA256:{}", STANDARD.encode(Sha256::digest(&raw)).trim_end_matches('='));
    let mut details = vec![
        ("Format".into(), "OpenSSH Authorized Public Key".into()),
        ("Key Type".into(), key_type.to_owned()),
        ("Fingerprint".into(), fp.clone()),
        ("Wire Size".into(), format!("{} bytes", raw.len())),
    ];
    if !comment.is_empty() {
        details.push(("Comment".into(), comment.clone()));
    }
    Some(DecodedSshPub {
        key_type: key_type.to_owned(),
        comment,
        fingerprint_sha256: fp,
        raw_bytes_len: raw.len(),
        details,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::chain::SigVerifyStatus;
    use crate::decoder::samples::SamplePreset;

    #[test]
    fn tls_sample_decodes_full_chain_verifies_all_signatures_and_matches_key_and_csr() {
        let pem = SamplePreset::TlsFullChain.build();
        let doc = Document::parse_text("test.pem", &pem, false);
        assert_eq!(doc.blocks.len(), 5, "3 certs + 1 private key + 1 CSR");
        assert_eq!(doc.chain.links.len(), 3);
        assert!(doc.chain.is_ordered_leaf_to_root);
        for link in &doc.chain.links {
            assert_eq!(link.sig_status, SigVerifyStatus::Verified, "{}", link.sig_detail);
        }
        // Leaf cert (0), Private key (3), and CSR (4) all share the same SPKI -> 3 pairwise matches!
        assert_eq!(doc.chain.key_matches.len(), 3);

        if let BlockPayload::Certificate(leaf) = &doc.blocks[0].payload {
            assert_eq!(leaf.subject.common_name.as_deref(), Some("api.acme-cloud.dev"));
            assert_eq!(leaf.sans.len(), 6);
            assert_eq!(leaf.scts.len(), 2);
            assert!(leaf.extensions.len() >= 10);
        } else {
            panic!("Block 0 must be a certificate");
        }
        if let BlockPayload::Csr(csr) = &doc.blocks[4].payload {
            assert_eq!(csr.signature_valid, Some(true));
        } else {
            panic!("Block 4 must be a CSR");
        }
    }

    #[test]
    fn ed25519_and_crl_sample_decodes_cleanly() {
        let pem = SamplePreset::Ed25519AndCrl.build();
        let doc = Document::parse_text("ed.pem", &pem, false);
        assert_eq!(doc.blocks.len(), 4);
        assert_eq!(doc.chain.links[0].sig_status, SigVerifyStatus::Verified);
        assert_eq!(doc.chain.key_matches.len(), 1);
        assert!(matches!(doc.blocks[2].payload, BlockPayload::Key(ref k) if k.is_encrypted));
        assert!(matches!(doc.blocks[3].payload, BlockPayload::Crl(ref c) if c.revoked_count == 2));
    }

    #[test]
    fn binary_der_auto_detection_converts_and_decodes() {
        let pem = SamplePreset::TlsFullChain.build();
        let doc = Document::parse_text("test.pem", &pem, false);
        let leaf_der = doc.blocks[0].der.clone();

        let (converted_pem, der_doc) = Document::from_file_bytes("leaf.der", &leaf_der);
        assert!(converted_pem.contains("-----BEGIN CERTIFICATE-----"));
        assert!(der_doc.imported_from_der);
        assert_eq!(der_doc.blocks.len(), 1);
        assert_eq!(der_doc.blocks[0].title(), "api.acme-cloud.dev");
    }

    #[test]
    fn security_audit_sample_flags_expired_missing_san_and_long_validity() {
        let pem = SamplePreset::SecurityAudit.build();
        let doc = Document::parse_text("audit.pem", &pem, false);
        assert_eq!(doc.blocks.len(), 2);
        assert!(doc.chain.key_matches.is_empty(), "mismatched key must not match");
        if let BlockPayload::Certificate(c) = &doc.blocks[0].payload {
            assert_eq!(c.validity_status, ValidityStatus::Expired);
            assert!(c.diagnostics.iter().any(|d| d.title.contains("Expired")));
            assert!(c.diagnostics.iter().any(|d| d.title.contains("Missing Subject Alternative Name")));
            assert!(c.diagnostics.iter().any(|d| d.title.contains("Long TLS Validity")));
        } else {
            panic!("expected certificate");
        }
    }
}
