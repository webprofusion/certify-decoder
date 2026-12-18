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

use self::asn1::{Asn1Node, parse_asn1_tree, redact_asn1_tree};
use self::chain::{ChainAnalysis, SigVerifyStatus, analyze_document, dn_matches, verify_signature_raw};
use self::cms::{DecodedCms, decode_cms_or_pkcs7};
use self::keys::{DecodedKey, KeyCategory, decode_key_block};
use self::pem::{RawPemBlock, encode_pem, looks_like_pem_or_text, scan_pem_blocks, try_decode_bare_base64_der};
use self::pfx::{DecodedPfx, PfxMacStatus, decode_pfx, looks_like_pfx};
use self::x509_cert::{
    DecodedCert, DiagSeverity, Diagnostic, Fingerprints, ValidityStatus, compute_fingerprints,
    decode_certificate, decode_certificate_with_profile,
};
pub use self::x509_cert::ValidationProfile;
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
                if c.chain_sig_status == Some(SigVerifyStatus::Invalid)
                    || matches!(c.validity_status, ValidityStatus::Expired | ValidityStatus::NotYetValid)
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
                if crl.diagnostics.iter().any(|d| d.severity == DiagSeverity::Error) {
                    BlockHealth::Error
                } else if crl.is_stale
                    || crl.diagnostics.iter().any(|d| d.severity == DiagSeverity::Warning)
                {
                    BlockHealth::Warning
                } else {
                    BlockHealth::Good
                }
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

    /// True when this block contains an unencrypted private key.
    pub fn is_unencrypted_private_key(&self) -> bool {
        matches!(&self.payload, BlockPayload::Key(k) if k.category == KeyCategory::PrivateKey)
    }

    /// Serialize diagnostic JSON for clipboard export.
    ///
    /// Never includes recoverable private key material (omits `raw_pem`, clears `secret_details`,
    /// and redacts non-OID ASN.1 leaf previews/hex) regardless of the UI's `reveal_secrets` toggle.
    pub fn to_diagnostic_json(&self) -> String {
        if !self.is_unencrypted_private_key() {
            return serde_json::to_string_pretty(self).unwrap_or_default();
        }
        let mut sanitized = self.clone();
        sanitized.raw_pem = "[REDACTED — use Copy Key PEM (30s) for secret export]".into();
        sanitized.asn1_tree = redact_asn1_tree(&self.asn1_tree);
        if let BlockPayload::Key(ref mut k) = sanitized.payload {
            k.secret_details.clear();
        }
        serde_json::to_string_pretty(&sanitized).unwrap_or_default()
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
    pub validation_profile: ValidationProfile,
    #[serde(skip)]
    pub text_len: usize,
    pub blocks: Vec<DecodedBlock>,
    pub chain: ChainAnalysis,
}

impl Document {
    /// Parse editor text using the default Public TLS validation profile.
    #[cfg(test)]
    pub fn parse_text(source_name: impl Into<String>, text: &str, imported_from_der: bool) -> Self {
        Self::parse_text_with_profile(source_name, text, imported_from_der, ValidationProfile::PublicTls)
    }

    /// Parse editor text (PEM, OpenSSH public key lines — including mixed PEM + SSH bundles —
    /// or bare Base64 DER) under the chosen validation profile.
    pub fn parse_text_with_profile(
        source_name: impl Into<String>,
        text: &str,
        imported_from_der: bool,
        profile: ValidationProfile,
    ) -> Self {
        let source_name = source_name.into();
        let raw_blocks = scan_pem_blocks(text);
        let pem_ranges: Vec<std::ops::Range<usize>> =
            raw_blocks.iter().map(|rb| rb.byte_range.clone()).collect();

        let mut blocks = Vec::new();
        for rb in raw_blocks {
            blocks.push(decode_raw_pem_block(rb, profile));
        }

        // Always scan for OpenSSH public keys on lines outside PEM blocks (supports mixed bundles!)
        // while preserving exact per-line byte ranges (including LF/CRLF & UTF-8 comments).
        let mut offset = 0usize;
        for (line_idx, segment) in text.split_inclusive('\n').enumerate() {
            let line_start = offset;
            let line_end = offset + segment.len();
            offset = line_end;

            if pem_ranges.iter().any(|r| line_start >= r.start && line_start < r.end) {
                continue;
            }
            let trimmed = segment.trim();
            if let Some(ssh) = parse_openssh_public_line(trimmed) {
                let der = STANDARD
                    .decode(trimmed.split_whitespace().nth(1).unwrap_or(""))
                    .unwrap_or_default();
                let byte_len = der.len();
                blocks.push(DecodedBlock {
                    index: 0,
                    pem_label: "OPENSSH PUBLIC KEY".into(),
                    raw_pem: trimmed.to_owned(),
                    headers: Vec::new(),
                    preamble: None,
                    byte_range: line_start..line_end,
                    line_range: (line_idx, line_idx),
                    der,
                    byte_len,
                    payload: BlockPayload::SshPublicKey(Box::new(ssh)),
                    asn1_tree: Vec::new(),
                });
            }
        }

        if blocks.is_empty()
            && let Some(der) = try_decode_bare_base64_der(text)
        {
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
            blocks.push(decode_raw_pem_block(rb, profile));
        }

        // Order blocks by source position and assign contiguous 0-based indices
        blocks.sort_by_key(|b| b.byte_range.start);
        for (i, b) in blocks.iter_mut().enumerate() {
            b.index = i;
        }

        let chain = analyze_document(&blocks);

        // Propagate post-chain cryptographic signature verification results into certificate
        // blocks so block health dots and Overview diagnostics always reflect signature failures.
        for link in &chain.links {
            if let Some(blk) = blocks.get_mut(link.block_index)
                && let BlockPayload::Certificate(ref mut cert) = blk.payload
            {
                cert.chain_sig_status = Some(link.sig_status);
                if link.sig_status == SigVerifyStatus::Invalid {
                    cert.diagnostics.insert(
                        0,
                        Diagnostic {
                            severity: DiagSeverity::Error,
                            title: "Invalid Cryptographic Signature".into(),
                            detail: link.sig_detail.clone(),
                        },
                    );
                }
            }
        }

        // Verify any CRL blocks against matching CA certificates present in the same document.
        verify_crls_in_document(&mut blocks);

        Document {
            source_name,
            imported_from_der,
            validation_profile: profile,
            text_len: text.len(),
            blocks,
            chain,
        }
    }

    /// Load arbitrary file bytes using the default Public TLS validation profile.
    #[cfg(test)]
    pub fn from_file_bytes(source_name: impl Into<String>, bytes: &[u8]) -> (String, Self) {
        Self::from_file_bytes_with_profile(source_name, bytes, ValidationProfile::PublicTls)
    }

    /// Load arbitrary file bytes: auto-detects PEM text vs raw binary DER / CRT / P7B / PFX!
    /// Returns `(editor_text, Document)`.
    pub fn from_file_bytes_with_profile(
        source_name: impl Into<String>,
        bytes: &[u8],
        profile: ValidationProfile,
    ) -> (String, Self) {
        let name = source_name.into();
        if looks_like_pem_or_text(bytes) {
            let text = String::from_utf8_lossy(bytes).into_owned();
            let doc = Self::parse_text_with_profile(name, &text, false, profile);
            return (text, doc);
        }

        // Binary DER or bare Base64 DER!
        let der = if let Ok(s) = std::str::from_utf8(bytes) {
            try_decode_bare_base64_der(s).unwrap_or_else(|| bytes.to_vec())
        } else {
            bytes.to_vec()
        };

        let label = detect_der_label(&der);
        let safe_name = pfx::sanitize_pem_comment(&name);
        let pem_text = format!(
            "# Converted from binary DER ({safe_name}, {} bytes)\n{}",
            der.len(),
            encode_pem(label, &der)
        );
        let doc = Self::parse_text_with_profile(name, &pem_text, true, profile);
        (pem_text, doc)
    }

    /// Find which block contains a given 0-based byte offset in the editor.
    /// Uses half-open `[start, end)` containment so adjacent blocks never share a boundary byte,
    /// with an explicit end-of-document fallback for caret == `text_len`.
    pub fn block_at_byte(&self, byte_offset: usize) -> Option<usize> {
        if let Some(blk) = self.blocks.iter().find(|b| b.byte_range.contains(&byte_offset)) {
            return Some(blk.index);
        }
        if byte_offset > 0 && byte_offset >= self.text_len {
            return self
                .blocks
                .iter()
                .rev()
                .find(|b| b.byte_range.end == self.text_len)
                .map(|b| b.index);
        }
        None
    }

    /// True if any block in this document contains an unencrypted private key.
    pub fn has_unencrypted_private_key(&self) -> bool {
        self.blocks.iter().any(DecodedBlock::is_unencrypted_private_key)
    }

    /// True if any block has Error health or any chain link failed signature verification.
    pub fn has_errors(&self) -> bool {
        self.blocks.iter().any(|b| b.health() == BlockHealth::Error)
            || self.chain.links.iter().any(|l| l.sig_status == SigVerifyStatus::Invalid)
    }
}

fn verify_crls_in_document(blocks: &mut [DecodedBlock]) {
    use x509_parser::prelude::{FromDer, X509Certificate};
    use x509_parser::revocation_list::CertificateRevocationList;

    // Collect candidate issuer DER slices first so we can mutably update CRL blocks afterwards.
    let cert_ders: Vec<(usize, Vec<u8>)> = blocks
        .iter()
        .filter(|b| matches!(b.payload, BlockPayload::Certificate(_)))
        .map(|b| (b.index, b.der.clone()))
        .collect();
    if cert_ders.is_empty() {
        return;
    }

    for blk in blocks.iter_mut() {
        let BlockPayload::Crl(ref mut crl_info) = blk.payload else { continue };
        let Ok((_, crl)) = CertificateRevocationList::from_der(&blk.der) else { continue };
        let sig_oid = crl.signature_algorithm.algorithm.to_id_string();

        let mut verified_by: Option<(usize, String)> = None;
        let mut failed_note: Option<String> = None;
        let mut saw_candidate = false;

        for (cidx, cder) in &cert_ders {
            let Ok((_, cert)) = X509Certificate::from_der(cder) else { continue };
            if !dn_matches(cert.subject(), crl.issuer()) {
                continue;
            }
            saw_candidate = true;
            let (res, note) = verify_signature_raw(
                crl.tbs_cert_list.as_ref(),
                &crl.signature_value.data,
                &sig_oid,
                cert.public_key().raw,
            );
            match res {
                Some(true) => {
                    verified_by = Some((*cidx, note));
                    break;
                }
                Some(false) if failed_note.is_none() => {
                    failed_note = Some(note);
                }
                _ => {}
            }
        }

        if let Some((iss_idx, note)) = verified_by {
            crl_info.diagnostics.insert(
                0,
                Diagnostic {
                    severity: DiagSeverity::Pass,
                    title: format!("CRL Signature Verified (Block #{})", iss_idx + 1),
                    detail: note,
                },
            );
        } else if saw_candidate
            && let Some(note) = failed_note
        {
            crl_info.diagnostics.insert(
                0,
                Diagnostic {
                    severity: DiagSeverity::Error,
                    title: "Invalid CRL Cryptographic Signature".into(),
                    detail: format!("CRL signature verification failed against matching issuer(s) ({note})."),
                },
            );
        }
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

fn decode_raw_pem_block(rb: RawPemBlock, profile: ValidationProfile) -> DecodedBlock {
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
            match decode_certificate_with_profile(&rb.der, profile) {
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
            if let Ok(c) = decode_certificate_with_profile(&rb.der, profile) {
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

    // ---- Regression tests for Private Review Findings (PDF-01 .. PDF-11) & Security Hardening ----

    fn test_der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        out.extend_from_slice(content);
        out
    }

    fn test_der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        test_der_tlv(0x30, &body)
    }

    fn test_der_set(parts: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        test_der_tlv(0x31, &body)
    }

    fn test_der_int(bytes: &[u8]) -> Vec<u8> {
        let mut b = bytes.to_vec();
        while b.len() > 1 && b[0] == 0 {
            b.remove(0);
        }
        if b.is_empty() {
            b.push(0);
        }
        if b[0] & 0x80 != 0 {
            b.insert(0, 0);
        }
        test_der_tlv(0x02, &b)
    }

    fn test_der_oid(dotted: &str) -> Vec<u8> {
        let arcs: Vec<u64> = dotted.split('.').map(|s| s.parse().unwrap()).collect();
        let mut out = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for &arc in &arcs[2..] {
            let mut v = arc;
            let mut tmp = vec![(v & 0x7F) as u8];
            v >>= 7;
            while v > 0 {
                tmp.push(((v & 0x7F) as u8) | 0x80);
                v >>= 7;
            }
            tmp.reverse();
            out.extend_from_slice(&tmp);
        }
        test_der_tlv(0x06, &out)
    }

    fn test_dn(cn: &str) -> Vec<u8> {
        test_der_seq(&[test_der_set(&[test_der_seq(&[
            test_der_oid("2.5.4.3"),
            test_der_tlv(0x0C, cn.as_bytes()),
        ])])])
    }

    fn test_gen_time(dt: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
        test_der_tlv(0x18, dt.format("%Y%m%d%H%M%SZ").to_string().as_bytes())
    }

    fn test_ext(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
        let mut parts = vec![test_der_oid(oid)];
        if critical {
            parts.push(test_der_tlv(0x01, &[0xFF]));
        }
        parts.push(test_der_tlv(0x04, value));
        test_der_seq(&parts)
    }

    fn test_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(bytes.len() + 1);
        buf.push(0u8);
        buf.extend_from_slice(bytes);
        test_der_tlv(0x03, &buf)
    }

    fn sign_tbs_p256(tbs: &[u8], sk: &p256::ecdsa::SigningKey, use_sha384: bool) -> Vec<u8> {
        use p256::ecdsa::signature::hazmat::PrehashSigner as _;
        use sha2::Sha384;
        let digest = if use_sha384 {
            Sha384::digest(tbs)[..32].to_vec()
        } else {
            Sha256::digest(tbs).to_vec()
        };
        let sig: p256::ecdsa::Signature = sk.sign_prehash(&digest).unwrap();
        sig.to_der().as_bytes().to_vec()
    }

    fn sign_tbs_p384(tbs: &[u8], sk: &p384::ecdsa::SigningKey, use_sha256: bool) -> Vec<u8> {
        use p384::ecdsa::signature::hazmat::PrehashSigner as _;
        use sha2::Sha384;
        let digest = if use_sha256 {
            let mut padded = vec![0u8; 48];
            let h = Sha256::digest(tbs);
            padded[16..].copy_from_slice(&h);
            padded
        } else {
            Sha384::digest(tbs).to_vec()
        };
        let sig: p384::ecdsa::Signature = sk.sign_prehash(&digest).unwrap();
        sig.to_der().as_bytes().to_vec()
    }

    #[allow(clippy::too_many_arguments)]
    fn build_custom_cert(
        serial: u64,
        subject_cn: &str,
        issuer_cn: &str,
        not_before: chrono::DateTime<chrono::Utc>,
        not_after: chrono::DateTime<chrono::Utc>,
        spki_der: &[u8],
        exts: &[Vec<u8>],
        sig_oid: &str,
        signer: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let sig_alg = test_der_seq(&[test_der_oid(sig_oid)]);
        let version = test_der_tlv(0xA0, &test_der_int(&[2]));
        let validity = test_der_seq(&[test_gen_time(not_before), test_gen_time(not_after)]);
        let exts_wrapped = test_der_tlv(0xA3, &test_der_seq(exts));
        let tbs = test_der_seq(&[
            version,
            test_der_int(&serial.to_be_bytes()),
            sig_alg.clone(),
            test_dn(issuer_cn),
            validity,
            test_dn(subject_cn),
            spki_der.to_vec(),
            exts_wrapped,
        ]);
        let sig_bytes = signer(&tbs);
        test_der_seq(&[tbs, sig_alg, test_bit_string(&sig_bytes)])
    }

    fn build_custom_csr(
        subject_cn: &str,
        spki_der: &[u8],
        sig_oid: &str,
        signer: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let cri = test_der_seq(&[
            test_der_int(&[0]),
            test_dn(subject_cn),
            spki_der.to_vec(),
            test_der_tlv(0xA0, &[]),
        ]);
        let sig_alg = test_der_seq(&[test_der_oid(sig_oid)]);
        let sig_bytes = signer(&cri);
        test_der_seq(&[cri, sig_alg, test_bit_string(&sig_bytes)])
    }

    #[test]
    fn finding_01_diagnostic_json_excludes_private_key_material() {
        let pem = SamplePreset::TlsFullChain.build();
        let doc = Document::parse_text("sample.pem", &pem, false);
        let key_blk = &doc.blocks[3];
        assert!(key_blk.is_unencrypted_private_key());

        let json = key_blk.to_diagnostic_json();
        assert!(!json.contains("-----BEGIN PRIVATE KEY-----"), "raw_pem must be redacted in JSON");
        if let BlockPayload::Key(k) = &key_blk.payload {
            assert!(!k.secret_details.is_empty());
            for (_, secret_val) in &k.secret_details {
                assert!(!json.contains(secret_val), "secret scalar leaked into JSON: {secret_val}");
            }
        }
        // Dedicated key export still retains full original PEM
        assert!(key_blk.raw_pem.contains("-----BEGIN PRIVATE KEY-----"));
    }

    #[test]
    fn finding_05_ecdsa_p256_p384_cross_digest_certs_and_csrs_verify() {
        use chrono::{Duration, Utc};
        use p256::pkcs8::EncodePublicKey as _;

        let p256_sk = p256::ecdsa::SigningKey::from_bytes(&Sha256::digest(b"test-p256-key-1")).unwrap();
        let p256_wrong = p256::ecdsa::SigningKey::from_bytes(&Sha256::digest(b"test-p256-key-wrong")).unwrap();
        let p256_spki = p256_sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();

        let p384_seed = [Sha256::digest(b"test-p384-a").as_slice(), &Sha256::digest(b"test-p384-b")[..16]].concat();
        let p384_sk = p384::ecdsa::SigningKey::from_slice(&p384_seed).unwrap();
        let p384_spki = p384_sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();

        let now = Utc::now();
        let exts = vec![test_ext("2.5.29.19", true, &test_der_seq(&[]))];

        // 1. P-256 + SHA-256 & SHA-384
        for (oid, use_384) in [("1.2.840.10045.4.3.2", false), ("1.2.840.10045.4.3.3", true)] {
            let cert_der = build_custom_cert(1, "p256.test", "p256.test", now - Duration::days(1), now + Duration::days(30), &p256_spki, &exts, oid, |tbs| sign_tbs_p256(tbs, &p256_sk, use_384));
            let doc = Document::parse_text("c.pem", &encode_pem("CERTIFICATE", &cert_der), false);
            assert_eq!(doc.chain.links[0].sig_status, SigVerifyStatus::Verified, "P-256 cert with {oid}");

            let csr_der = build_custom_csr("p256.test", &p256_spki, oid, |cri| sign_tbs_p256(cri, &p256_sk, use_384));
            let csr = decode_csr(&csr_der).unwrap();
            assert_eq!(csr.signature_valid, Some(true), "P-256 CSR with {oid}");
        }

        // 2. P-384 + SHA-256 & SHA-384
        for (oid, use_256) in [("1.2.840.10045.4.3.2", true), ("1.2.840.10045.4.3.3", false)] {
            let cert_der = build_custom_cert(2, "p384.test", "p384.test", now - Duration::days(1), now + Duration::days(30), &p384_spki, &exts, oid, |tbs| sign_tbs_p384(tbs, &p384_sk, use_256));
            let doc = Document::parse_text("c.pem", &encode_pem("CERTIFICATE", &cert_der), false);
            assert_eq!(doc.chain.links[0].sig_status, SigVerifyStatus::Verified, "P-384 cert with {oid}");

            let csr_der = build_custom_csr("p384.test", &p384_spki, oid, |cri| sign_tbs_p384(cri, &p384_sk, use_256));
            let csr = decode_csr(&csr_der).unwrap();
            assert_eq!(csr.signature_valid, Some(true), "P-384 CSR with {oid}");
        }

        // 3. Negative control: wrong key must fail!
        let bad_cert = build_custom_cert(3, "bad.test", "bad.test", now - Duration::days(1), now + Duration::days(30), &p256_spki, &exts, "1.2.840.10045.4.3.3", |tbs| sign_tbs_p256(tbs, &p256_wrong, true));
        let bad_doc = Document::parse_text("bad.pem", &encode_pem("CERTIFICATE", &bad_cert), false);
        assert_eq!(bad_doc.chain.links[0].sig_status, SigVerifyStatus::Invalid);
        // Finding 06: invalid signature must make block health Error!
        assert_eq!(bad_doc.blocks[0].health(), BlockHealth::Error);
        assert!(bad_doc.has_errors());
    }

    #[test]
    fn finding_07_and_08_same_name_issuers_and_ca_rollover_classification() {
        use chrono::{Duration, Utc};
        use p256::pkcs8::EncodePublicKey as _;
        use sha1::Sha1;

        let old_sk = p256::ecdsa::SigningKey::from_bytes(&Sha256::digest(b"old-ca-key")).unwrap();
        let new_sk = p256::ecdsa::SigningKey::from_bytes(&Sha256::digest(b"new-ca-key")).unwrap();
        let leaf_sk = p256::ecdsa::SigningKey::from_bytes(&Sha256::digest(b"leaf-key")).unwrap();

        let old_spki = old_sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        let new_spki = new_sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        let leaf_spki = leaf_sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        let old_ski = Sha1::digest(&old_spki).to_vec();
        let new_ski = Sha1::digest(&new_spki).to_vec();

        let now = Utc::now();
        let ca_bc = test_ext("2.5.29.19", true, &test_der_seq(&[test_der_tlv(0x01, &[0xFF])]));
        let leaf_bc = test_ext("2.5.29.19", true, &test_der_seq(&[]));

        let old_ca = build_custom_cert(10, "Example Authority", "Example Authority", now - Duration::days(10), now + Duration::days(365), &old_spki, &[ca_bc.clone(), test_ext("2.5.29.14", false, &test_der_tlv(0x04, &old_ski))], "1.2.840.10045.4.3.2", |tbs| sign_tbs_p256(tbs, &old_sk, false));
        let new_ca = build_custom_cert(11, "Example Authority", "Example Authority", now - Duration::days(10), now + Duration::days(365), &new_spki, &[ca_bc.clone(), test_ext("2.5.29.14", false, &test_der_tlv(0x04, &new_ski))], "1.2.840.10045.4.3.2", |tbs| sign_tbs_p256(tbs, &new_sk, false));
        // Leaf has NO AKI and is signed by new_ca
        let leaf = build_custom_cert(12, "example.test", "Example Authority", now - Duration::days(1), now + Duration::days(90), &leaf_spki, &[leaf_bc], "1.2.840.10045.4.3.2", |tbs| sign_tbs_p256(tbs, &new_sk, false));

        let old_pem = encode_pem("CERTIFICATE", &old_ca);
        let new_pem = encode_pem("CERTIFICATE", &new_ca);
        let leaf_pem = encode_pem("CERTIFICATE", &leaf);

        // Finding 07: Both issuer orders must resolve to new_ca and verify!
        let doc_old_first = Document::parse_text("old-first.pem", &format!("{leaf_pem}{old_pem}{new_pem}"), false);
        let doc_new_first = Document::parse_text("new-first.pem", &format!("{leaf_pem}{new_pem}{old_pem}"), false);
        assert_eq!(doc_old_first.chain.links[0].sig_status, SigVerifyStatus::Verified);
        assert_eq!(doc_new_first.chain.links[0].sig_status, SigVerifyStatus::Verified);
        let iss_fp_1 = doc_old_first.blocks[doc_old_first.chain.links[0].issuer_block_index.unwrap()].fingerprints().unwrap().sha256.clone();
        let iss_fp_2 = doc_new_first.blocks[doc_new_first.chain.links[0].issuer_block_index.unwrap()].fingerprints().unwrap().sha256.clone();
        assert_eq!(iss_fp_1, iss_fp_2, "both bundles must resolve to the same signing issuer");

        // Finding 08: CA rollover cert (new key, same DN, signed by old_ca) must NOT be Root CA!
        let aki_old = test_ext("2.5.29.35", false, &test_der_seq(&[test_der_tlv(0x80, &old_ski)]));
        let rollover = build_custom_cert(13, "Example Authority", "Example Authority", now - Duration::days(1), now + Duration::days(100), &new_spki, &[ca_bc, test_ext("2.5.29.14", false, &test_der_tlv(0x04, &new_ski)), aki_old], "1.2.840.10045.4.3.2", |tbs| sign_tbs_p256(tbs, &old_sk, false));
        let roll_pem = encode_pem("CERTIFICATE", &rollover);
        let roll_doc = Document::parse_text("rollchain.pem", &format!("{roll_pem}{old_pem}"), false);
        if let BlockPayload::Certificate(rc) = &roll_doc.blocks[0].payload {
            assert!(rc.is_self_issued);
            assert!(!rc.is_self_signed);
            assert_eq!(rc.role, x509_cert::CertRole::IntermediateCa);
        } else {
            panic!("expected rollover cert");
        }
        assert_eq!(roll_doc.chain.links[0].issuer_block_index, Some(1));
        assert_eq!(roll_doc.chain.links[0].sig_status, SigVerifyStatus::Verified);
        if let BlockPayload::Certificate(oc) = &roll_doc.blocks[1].payload {
            assert!(oc.is_self_signed);
            assert_eq!(oc.role, x509_cert::CertRole::RootCa);
        }
    }

    #[test]
    fn finding_09_public_tls_dated_lifetime_transitions_and_private_pki_profile() {
        use chrono::{Duration, TimeZone, Utc};
        use p256::pkcs8::EncodePublicKey as _;

        // Verify all CA/B Forum §6.3.2 transition boundaries directly
        assert_eq!(x509_cert::public_tls_max_validity_days(Utc.with_ymd_and_hms(2026, 3, 14, 23, 59, 59).unwrap().timestamp()).0, 398);
        assert_eq!(x509_cert::public_tls_max_validity_days(Utc.with_ymd_and_hms(2026, 3, 15, 0, 0, 0).unwrap().timestamp()).0, 200);
        assert_eq!(x509_cert::public_tls_max_validity_days(Utc.with_ymd_and_hms(2027, 3, 14, 23, 59, 59).unwrap().timestamp()).0, 200);
        assert_eq!(x509_cert::public_tls_max_validity_days(Utc.with_ymd_and_hms(2027, 3, 15, 0, 0, 0).unwrap().timestamp()).0, 100);
        assert_eq!(x509_cert::public_tls_max_validity_days(Utc.with_ymd_and_hms(2029, 3, 14, 23, 59, 59).unwrap().timestamp()).0, 100);
        assert_eq!(x509_cert::public_tls_max_validity_days(Utc.with_ymd_and_hms(2029, 3, 15, 0, 0, 0).unwrap().timestamp()).0, 47);

        let sk = p256::ecdsa::SigningKey::from_bytes(&Sha256::digest(b"yearly-key")).unwrap();
        let spki = sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        let nb = Utc.with_ymd_and_hms(2026, 12, 18, 0, 0, 0).unwrap();
        let exts = vec![
            test_ext("2.5.29.19", true, &test_der_seq(&[])),
            test_ext("2.5.29.37", false, &test_der_seq(&[test_der_oid("1.3.6.1.5.5.7.3.1")])),
            test_ext("2.5.29.17", false, &test_der_seq(&[test_der_tlv(0x82, b"example.test")])),
        ];

        // 365-day cert on 18 Dec 2026 -> flagged under PublicTls (200d limit), clean under PrivatePki
        let yearly = build_custom_cert(20, "example.test", "example.test", nb, nb + Duration::days(365), &spki, &exts, "1.2.840.10045.4.3.2", |tbs| sign_tbs_p256(tbs, &sk, false));
        let pub_cert = decode_certificate_with_profile(&yearly, ValidationProfile::PublicTls).unwrap();
        assert!(pub_cert.diagnostics.iter().any(|d| d.title.contains("Long TLS Validity") && d.title.contains("200d")));
        let priv_cert = decode_certificate_with_profile(&yearly, ValidationProfile::PrivatePki).unwrap();
        assert!(!priv_cert.diagnostics.iter().any(|d| d.title.contains("Long TLS Validity")));

        // Exact duration check: 200 days + 1 second must be flagged, 200 days exact must pass
        let over_1s = build_custom_cert(21, "example.test", "example.test", nb, nb + Duration::days(200) + Duration::seconds(1), &spki, &exts, "1.2.840.10045.4.3.2", |tbs| sign_tbs_p256(tbs, &sk, false));
        let exact_200 = build_custom_cert(22, "example.test", "example.test", nb, nb + Duration::days(200), &spki, &exts, "1.2.840.10045.4.3.2", |tbs| sign_tbs_p256(tbs, &sk, false));
        assert!(decode_certificate_with_profile(&over_1s, ValidationProfile::PublicTls).unwrap().diagnostics.iter().any(|d| d.title.contains("Long TLS Validity")));
        assert!(!decode_certificate_with_profile(&exact_200, ValidationProfile::PublicTls).unwrap().diagnostics.iter().any(|d| d.title.contains("Long TLS Validity")));
    }

    #[test]
    fn finding_10_and_11_ssh_spans_and_adjacent_pem_caret_lookup() {
        // Two SSH public keys with CRLF and non-ASCII UTF-8 comments
        let k1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl demo1-αβγ";
        let k2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG5mZ5mZ5mZ5mZ5mZ5mZ5mZ5mZ5mZ5mZ5mZ5mZ5mZ5mZ demo2-日本語";
        for sep in ["\n", "\r\n"] {
            let text = format!("{k1}{sep}{k2}{sep}");
            let doc = Document::parse_text("both.pub", &text, false);
            assert_eq!(doc.blocks.len(), 2);
            assert_eq!(doc.block_at_byte(5), Some(0));
            let mid_second = k1.len() + sep.len() + 10;
            assert_eq!(doc.block_at_byte(mid_second), Some(1));
            assert_eq!(doc.block_at_byte(text.len()), Some(1));
        }

        // Finding 11: Adjacent PEM blocks with no blank line between them
        let sample = SamplePreset::TlsFullChain.build();
        let sdoc = Document::parse_text("s.pem", &sample, false);
        let adjacent = format!("{}\n{}\n", sdoc.blocks[0].raw_pem, sdoc.blocks[1].raw_pem);
        let adoc = Document::parse_text("adjacent.pem", &adjacent, false);
        assert_eq!(adoc.blocks.len(), 2);
        let second_start = adoc.blocks[1].byte_range.start;
        assert_eq!(adoc.blocks[0].byte_range.end, second_start);
        assert_eq!(adoc.block_at_byte(0), Some(0));
        assert_eq!(adoc.block_at_byte(second_start), Some(1), "first dash of block 1 must select block 1");
        assert_eq!(adoc.block_at_byte(adjacent.len()), Some(1), "EOF must select final block");
    }

    #[test]
    fn finding_04_mixed_pem_and_ssh_reorder_preserves_ssh_and_source_labels() {
        let sample = SamplePreset::TlsFullChain.build();
        let sdoc = Document::parse_text("s.pem", &sample, false);
        let inter_pem = &sdoc.blocks[1].raw_pem;
        let leaf_pem = &sdoc.blocks[0].raw_pem;
        let ssh_line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl demo1";

        let combined = format!(
            "# Source: inter.pem\n{inter_pem}\n\n# Source: leaf.pem\n{leaf_pem}\n\n# Source: ssh1.pub\n{ssh_line}\n"
        );
        let doc = Document::parse_text("3 files combined", &combined, false);
        assert_eq!(doc.blocks.len(), 3, "must recognize both PEM certs AND the SSH key");
        assert!(!doc.chain.is_ordered_leaf_to_root);

        let reordered = chain::reorder_blocks_leaf_to_root(&combined, &doc.blocks, &doc.chain);
        assert!(reordered.contains("# Source: inter.pem"));
        assert!(reordered.contains("# Source: leaf.pem"));
        assert!(reordered.contains("# Source: ssh1.pub"));
        assert!(reordered.contains(ssh_line));
        assert!(reordered.find("# Source: leaf.pem").unwrap() < reordered.find("# Source: inter.pem").unwrap());

        // Idempotency check
        let doc2 = Document::parse_text("3 files combined", &reordered, false);
        assert!(doc2.chain.is_ordered_leaf_to_root);
        let reordered2 = chain::reorder_blocks_leaf_to_root(&reordered, &doc2.blocks, &doc2.chain);
        assert_eq!(reordered2, reordered, "reordering twice must be idempotent");
    }

    #[test]
    fn asn1_hardening_non_ascii_time_large_oid_and_must_staple_parsing() {
        // Non-ASCII bytes inside UTCTime (tag 0x17) and GeneralizedTime (tag 0x18) must never panic
        let bad_utc = [0x17u8, 0x06, 0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xFA];
        let bad_gen = [0x18u8, 0x08, 0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xFA, 0x80, 0x81];
        assert_eq!(asn1::parse_asn1_tree(&bad_utc).len(), 1);
        assert_eq!(asn1::parse_asn1_tree(&bad_gen).len(), 1);

        // Multi-byte first OID subidentifier: 2.999.1 -> 2*40+999 = 1079 = 0x88 0x37, then 0x01
        assert_eq!(asn1::decode_oid(&[0x88, 0x37, 0x01]), "2.999.1");

        // TLS Feature extension with INTEGER 17 (not 5) wrapped in SEQUENCE of length 5 or with non-5 value
        use p256::pkcs8::EncodePublicKey as _;
        let sk = p256::ecdsa::SigningKey::from_bytes(&Sha256::digest(b"tls-feat-key")).unwrap();
        let spki = sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        let now = chrono::Utc::now();
        // SEQUENCE { INTEGER 17, INTEGER 18 } -> length = 6 (or single INTEGER 17)
        let feat_17 = test_ext("1.3.6.1.5.5.7.1.24", false, &test_der_seq(&[test_der_int(&[17]), test_der_int(&[18])]));
        let der = build_custom_cert(30, "feat.test", "feat.test", now - chrono::Duration::days(1), now + chrono::Duration::days(30), &spki, &[feat_17], "1.2.840.10045.4.3.2", |tbs| sign_tbs_p256(tbs, &sk, false));
        let cert = decode_certificate(&der).unwrap();
        let ext = cert.extensions.iter().find(|e| e.oid == "1.3.6.1.5.5.7.1.24").unwrap();
        assert!(!ext.summary.contains("Must-Staple"), "must not falsely claim OCSP Must-Staple: {}", ext.summary);
    }

    #[test]
    fn non_ca_issuer_triggers_authority_warning() {
        use chrono::{Duration, Utc};
        use p256::pkcs8::EncodePublicKey as _;

        let fake_ca_sk = p256::ecdsa::SigningKey::from_bytes(&Sha256::digest(b"fake-ca")).unwrap();
        let leaf_sk = p256::ecdsa::SigningKey::from_bytes(&Sha256::digest(b"victim-leaf")).unwrap();
        let fake_spki = fake_ca_sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        let leaf_spki = leaf_sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        let now = Utc::now();
        let leaf_bc = test_ext("2.5.29.19", true, &test_der_seq(&[])); // CA:FALSE

        let fake_ca = build_custom_cert(40, "Not A CA", "Not A CA", now - Duration::days(1), now + Duration::days(30), &fake_spki, std::slice::from_ref(&leaf_bc), "1.2.840.10045.4.3.2", |tbs| sign_tbs_p256(tbs, &fake_ca_sk, false));
        let child = build_custom_cert(41, "child.test", "Not A CA", now - Duration::days(1), now + Duration::days(30), &leaf_spki, &[leaf_bc], "1.2.840.10045.4.3.2", |tbs| sign_tbs_p256(tbs, &fake_ca_sk, false));
        let doc = Document::parse_text("bad-ca.pem", &format!("{}{}", encode_pem("CERTIFICATE", &child), encode_pem("CERTIFICATE", &fake_ca)), false);
        assert!(doc.chain.warnings.iter().any(|w| w.contains("NOT a Certificate Authority")));
    }
}
