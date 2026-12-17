//! Cross-block PKI intelligence:
//! - Real pure-Rust cryptographic signature verification (RSA PKCS#1 v1.5, ECDSA P-256/P-384, Ed25519)
//! - Certificate Chain graph resolution (Subject↔Issuer DN + AKI↔SKI + Signature Verification)
//! - Certificate ↔ Private Key ↔ Public Key ↔ CSR matching via canonical SPKI SHA-256
//! - Chain order diagnostics & one-click Leaf → Intermediate → Root reordering

use ed25519_dalek::Verifier as _;
use p256::pkcs8::DecodePublicKey as _;
use rsa::pkcs1v15;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use x509_parser::prelude::{FromDer, X509Certificate};

use super::{BlockPayload, DecodedBlock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SigVerifyStatus {
    Verified,
    Invalid,
    Unsupported,
    ExternalIssuer,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainLink {
    /// Block index of the certificate.
    pub block_index: usize,
    /// Block index of its issuer in the same document, if present.
    pub issuer_block_index: Option<usize>,
    /// Cryptographic signature verification result against the issuer (or self if self-signed).
    pub sig_status: SigVerifyStatus,
    pub sig_detail: String,
    /// Whether AKI == issuer's SKI (when both are present).
    pub aki_ski_match: Option<bool>,
    /// Depth from leaf (0 = leaf/end-entity, 1 = intermediate, ..., highest = root).
    pub depth: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeyPairMatch {
    pub block_a: usize,
    pub block_b: usize,
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ChainAnalysis {
    pub links: Vec<ChainLink>,
    pub key_matches: Vec<KeyPairMatch>,
    pub is_ordered_leaf_to_root: bool,
    pub warnings: Vec<String>,
    pub summary: String,
}

/// Analyze all decoded blocks for certificate chains, cryptographic signature validity,
/// AKI↔SKI linkage, and key-pair / CSR matching.
pub fn analyze_document(blocks: &[DecodedBlock]) -> ChainAnalysis {
    let mut cert_indices: Vec<usize> = Vec::new();
    for b in blocks {
        if matches!(b.payload, BlockPayload::Certificate(_)) {
            cert_indices.push(b.index);
        }
    }

    // 1. Key-pair & CSR matching by SPKI SHA-256
    let mut key_matches = Vec::new();
    let spkis: Vec<(usize, Option<&str>, &str)> = blocks
        .iter()
        .map(|b| (b.index, b.spki_sha256(), b.kind_badge()))
        .collect();

    for i in 0..spkis.len() {
        let Some(hash_a) = spkis[i].1 else { continue };
        for j in (i + 1)..spkis.len() {
            let Some(hash_b) = spkis[j].1 else { continue };
            if hash_a == hash_b {
                key_matches.push(KeyPairMatch {
                    block_a: spkis[i].0,
                    block_b: spkis[j].0,
                    description: format!(
                        "Block #{} ({}) matches Block #{} ({}) — identical SPKI",
                        spkis[i].0 + 1,
                        spkis[i].2,
                        spkis[j].0 + 1,
                        spkis[j].2
                    ),
                });
            }
        }
    }

    if cert_indices.is_empty() {
        return ChainAnalysis {
            links: Vec::new(),
            key_matches,
            is_ordered_leaf_to_root: true,
            warnings: Vec::new(),
            summary: if blocks.is_empty() {
                "No blocks to analyze".into()
            } else {
                "No X.509 certificates in document".into()
            },
        };
    }

    // Parse raw x509_parser structs for crypto verification
    let parsed_certs: Vec<(usize, Option<X509Certificate<'_>>)> = cert_indices
        .iter()
        .map(|&idx| (idx, X509Certificate::from_der(&blocks[idx].der).ok().map(|(_, c)| c)))
        .collect();

    let mut links = Vec::new();
    for &(idx, ref maybe_cert) in &parsed_certs {
        let BlockPayload::Certificate(cert_info) = &blocks[idx].payload else { continue };

        // Find issuer in document (preferring non-self match first, unless self-signed)
        let mut issuer_idx: Option<usize> = None;
        let mut aki_ski_match: Option<bool> = None;

        for &(cand_idx, _) in &parsed_certs {
            let BlockPayload::Certificate(cand_info) = &blocks[cand_idx].payload else { continue };
            if cand_info.subject.rfc4514 == cert_info.issuer.rfc4514 {
                if cand_idx == idx && !cert_info.is_self_signed {
                    continue;
                }
                let ski_ok = match (&cert_info.aki_hex, &cand_info.ski_hex) {
                    (Some(a), Some(s)) => Some(a == s),
                    _ => None,
                };
                // Prefer exact AKI==SKI match if multiple certs share subject DN
                if issuer_idx.is_none() || ski_ok == Some(true) {
                    issuer_idx = Some(cand_idx);
                    aki_ski_match = ski_ok;
                    if ski_ok == Some(true) {
                        break;
                    }
                }
            }
        }

        let (sig_status, sig_detail) = match (maybe_cert, issuer_idx) {
            (Some(subject_x509), Some(iss_idx)) => {
                let issuer_x509 = parsed_certs.iter().find(|(i, _)| *i == iss_idx).and_then(|(_, c)| c.as_ref());
                if let Some(iss) = issuer_x509 {
                    let sig_oid = subject_x509.signature_algorithm.algorithm.to_id_string();
                    let (res, note) = verify_signature_raw(
                        subject_x509.tbs_certificate.as_ref(),
                        &subject_x509.signature_value.data,
                        &sig_oid,
                        iss.public_key().raw,
                    );
                    match res {
                        Some(true) => (
                            SigVerifyStatus::Verified,
                            if iss_idx == idx {
                                format!("Self-signature verified ({note})")
                            } else {
                                format!("Verified by Block #{} ({note})", iss_idx + 1)
                            },
                        ),
                        Some(false) => (SigVerifyStatus::Invalid, format!("Signature verification FAILED ({note})")),
                        None => (SigVerifyStatus::Unsupported, note),
                    }
                } else {
                    (SigVerifyStatus::Unsupported, "Could not parse issuer public key".into())
                }
            }
            (_, None) => (
                SigVerifyStatus::ExternalIssuer,
                format!(
                    "Issued by external CA `{}` (not included in this file)",
                    cert_info.issuer.common_name.as_deref().unwrap_or(&cert_info.issuer.rfc4514)
                ),
            ),
            _ => (SigVerifyStatus::Unsupported, "Unparsed certificate".into()),
        };

        links.push(ChainLink {
            block_index: idx,
            issuer_block_index: issuer_idx,
            sig_status,
            sig_detail,
            aki_ski_match,
            depth: 0,
        });
    }

    // Compute chain depth (0 = leaf / not an issuer of any other cert, +1 per issuer step)
    let issued_someone: Vec<bool> = links
        .iter()
        .map(|l| {
            links
                .iter()
                .any(|other| other.block_index != l.block_index && other.issuer_block_index == Some(l.block_index))
        })
        .collect();

    // Assign depth by walking from leaves upward
    let mut depths = vec![0usize; links.len()];
    for i in 0..links.len() {
        if !issued_someone[i] {
            let mut cur = i;
            let mut d = 0usize;
            for _ in 0..links.len() {
                depths[cur] = depths[cur].max(d);
                let Some(iss_blk) = links[cur].issuer_block_index else { break };
                if iss_blk == links[cur].block_index {
                    break;
                }
                if let Some(next_pos) = links.iter().position(|l| l.block_index == iss_blk) {
                    cur = next_pos;
                    d += 1;
                } else {
                    break;
                }
            }
        }
    }
    for (link, d) in links.iter_mut().zip(depths) {
        link.depth = d;
    }

    // Check Leaf -> Intermediate -> Root ordering
    let mut is_ordered = true;
    for w in links.windows(2) {
        if w[0].depth > w[1].depth {
            is_ordered = false;
            break;
        }
    }

    let mut warnings = Vec::new();
    if !is_ordered && links.len() > 1 {
        warnings.push("Certificates are out of standard TLS order (expected Leaf → Intermediate → Root).".into());
    }
    for l in &links {
        if l.sig_status == SigVerifyStatus::Invalid {
            warnings.push(format!("Block #{} has an INVALID cryptographic signature!", l.block_index + 1));
        }
        if l.aki_ski_match == Some(false) {
            warnings.push(format!("Block #{} AKI does not match its issuer's SKI.", l.block_index + 1));
        }
    }

    let verified_count = links.iter().filter(|l| l.sig_status == SigVerifyStatus::Verified).count();
    let summary = format!(
        "{} cert{} · {verified_count}/{} signature{} verified{}",
        links.len(),
        if links.len() == 1 { "" } else { "s" },
        links.len(),
        if links.len() == 1 { "" } else { "s" },
        if key_matches.is_empty() {
            String::new()
        } else {
            format!(" · {} key match{}", key_matches.len(), if key_matches.len() == 1 { "" } else { "es" })
        }
    );

    ChainAnalysis { links, key_matches, is_ordered_leaf_to_root: is_ordered, warnings, summary }
}

/// Produce a reordered PEM string with certificates sorted Leaf → Intermediate → Root,
/// followed by any non-certificate blocks (keys, CSRs, CRLs, etc.).
pub fn reorder_blocks_leaf_to_root(blocks: &[DecodedBlock], analysis: &ChainAnalysis) -> String {
    let mut cert_order: Vec<(usize, usize)> = analysis
        .links
        .iter()
        .map(|l| (l.depth, l.block_index))
        .collect();
    cert_order.sort_by_key(|&(depth, idx)| (depth, idx));

    let mut out = String::new();
    let mut emitted = vec![false; blocks.len()];

    for (_, idx) in cert_order {
        if let Some(b) = blocks.get(idx) {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(b.raw_pem.trim_end());
            out.push('\n');
            emitted[idx] = true;
        }
    }
    for (idx, b) in blocks.iter().enumerate() {
        if !emitted[idx] {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(b.raw_pem.trim_end());
            out.push('\n');
        }
    }
    out
}

/// Verify a raw X.509 / CSR signature over `tbs_bytes` using `issuer_spki_der`.
/// Returns `(Some(true), detail)` on valid, `(Some(false), detail)` on invalid,
/// or `(None, detail)` if the signature algorithm is not supported.
pub fn verify_signature_raw(
    tbs_bytes: &[u8],
    sig_bytes: &[u8],
    sig_alg_oid: &str,
    issuer_spki_der: &[u8],
) -> (Option<bool>, String) {
    match sig_alg_oid {
        // ---- RSA PKCS#1 v1.5 ----
        "1.2.840.113549.1.1.11" => verify_rsa::<Sha256>(tbs_bytes, sig_bytes, issuer_spki_der, "RSA-SHA256"),
        "1.2.840.113549.1.1.12" => verify_rsa::<Sha384>(tbs_bytes, sig_bytes, issuer_spki_der, "RSA-SHA384"),
        "1.2.840.113549.1.1.13" => verify_rsa::<Sha512>(tbs_bytes, sig_bytes, issuer_spki_der, "RSA-SHA512"),
        "1.2.840.113549.1.1.5" => verify_rsa::<Sha1>(tbs_bytes, sig_bytes, issuer_spki_der, "RSA-SHA1"),

        // ---- ECDSA (P-256 and P-384) ----
        "1.2.840.10045.4.3.2" | "1.2.840.10045.4.3.3" => {
            if let Ok(vk) = p256::ecdsa::VerifyingKey::from_public_key_der(issuer_spki_der) {
                match p256::ecdsa::DerSignature::from_bytes(sig_bytes) {
                    Ok(sig) => {
                        let ok = vk.verify(tbs_bytes, &sig).is_ok();
                        return (Some(ok), format!("ECDSA P-256 ({})", if ok { "valid" } else { "mismatch" }));
                    }
                    Err(e) => return (Some(false), format!("Malformed ECDSA DER signature: {e}")),
                }
            }
            if let Ok(vk) = p384::ecdsa::VerifyingKey::from_public_key_der(issuer_spki_der) {
                match p384::ecdsa::DerSignature::from_bytes(sig_bytes) {
                    Ok(sig) => {
                        let ok = vk.verify(tbs_bytes, &sig).is_ok();
                        return (Some(ok), format!("ECDSA P-384 ({})", if ok { "valid" } else { "mismatch" }));
                    }
                    Err(e) => return (Some(false), format!("Malformed ECDSA P-384 DER signature: {e}")),
                }
            }
            (None, "EC curve not verified (only P-256 and P-384 verified natively)".into())
        }

        // ---- Ed25519 ----
        "1.3.101.112" => {
            match ed25519_dalek::VerifyingKey::from_public_key_der(issuer_spki_der) {
                Ok(vk) => match ed25519_dalek::Signature::from_slice(sig_bytes) {
                    Ok(sig) => {
                        let ok = vk.verify(tbs_bytes, &sig).is_ok();
                        (Some(ok), format!("Ed25519 ({})", if ok { "valid" } else { "mismatch" }))
                    }
                    Err(e) => (Some(false), format!("Invalid Ed25519 signature bytes: {e}")),
                },
                Err(e) => (None, format!("Could not parse Ed25519 SPKI: {e}")),
            }
        }

        other => (None, format!("Verification not implemented for algorithm `{}`", super::oid::display_name(other))),
    }
}

fn verify_rsa<D>(
    tbs: &[u8],
    sig: &[u8],
    spki_der: &[u8],
    label: &str,
) -> (Option<bool>, String)
where
    D: digest::Digest + pkcs8::AssociatedOid,
{
    match rsa::RsaPublicKey::from_public_key_der(spki_der) {
        Ok(pk) => {
            let vk = pkcs1v15::VerifyingKey::<D>::new(pk);
            match pkcs1v15::Signature::try_from(sig) {
                Ok(s) => {
                    let ok = signature::Verifier::verify(&vk, tbs, &s).is_ok();
                    (Some(ok), format!("{label} ({})", if ok { "valid" } else { "mismatch" }))
                }
                Err(e) => (Some(false), format!("Invalid RSA signature length: {e}")),
            }
        }
        Err(e) => (None, format!("Could not decode RSA SPKI: {e}")),
    }
}
