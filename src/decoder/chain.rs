//! Cross-block PKI intelligence:
//! - Real pure-Rust cryptographic signature verification (RSA PKCS#1 v1.5, ECDSA P-256/P-384 with
//!   explicit digest selection per RFC 5758, Ed25519)
//! - Certificate Chain graph resolution (structured RFC 5280 DN + AKI↔SKI ranking + multi-candidate
//!   cryptographic verification + CA authority checks)
//! - Certificate ↔ Private Key ↔ Public Key ↔ CSR matching via canonical SPKI SHA-256
//! - Chain order diagnostics & lossless in-place Leaf → Intermediate → Root reordering

use ed25519_dalek::Verifier as _;
use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use p256::pkcs8::DecodePublicKey as _;
use rsa::pkcs1v15;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_parser::prelude::{FromDer, X509Certificate, X509Name};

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

/// Structured RFC 5280 §7.1 Distinguished Name comparison.
///
/// Compares RDN sequences element-by-element as sets of `(OID, normalized_value)` pairs:
/// string values are trimmed, internal whitespace runs collapsed, and case-folded;
/// binary/non-string attributes are compared by exact tag and raw DER bytes.
pub fn dn_matches(a: &X509Name<'_>, b: &X509Name<'_>) -> bool {
    let rdns_a: Vec<_> = a.iter().collect();
    let rdns_b: Vec<_> = b.iter().collect();
    if rdns_a.len() != rdns_b.len() {
        return false;
    }
    for (ra, rb) in rdns_a.iter().zip(rdns_b.iter()) {
        let mut attrs_a = normalize_rdn(ra);
        let mut attrs_b = normalize_rdn(rb);
        if attrs_a.len() != attrs_b.len() {
            return false;
        }
        attrs_a.sort();
        attrs_b.sort();
        if attrs_a != attrs_b {
            return false;
        }
    }
    true
}

fn normalize_rdn(rdn: &x509_parser::x509::RelativeDistinguishedName<'_>) -> Vec<(String, Vec<u8>)> {
    rdn.iter()
        .map(|attr| {
            let oid = attr.attr_type().to_id_string();
            let val = match attr.as_str() {
                Ok(s) => {
                    let collapsed: String = s
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .to_lowercase();
                    let mut tagged = Vec::with_capacity(collapsed.len() + 1);
                    tagged.push(0x01); // string marker
                    tagged.extend_from_slice(collapsed.as_bytes());
                    tagged
                }
                Err(_) => {
                    let mut tagged = Vec::with_capacity(attr.attr_value().data.len() + 2);
                    tagged.push(0x00); // raw marker
                    tagged.push(attr.attr_value().header.tag().0 as u8);
                    tagged.extend_from_slice(attr.attr_value().data);
                    tagged
                }
            };
            (oid, val)
        })
        .collect()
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

    // Parse raw x509_parser structs for structured DN matching & crypto verification
    let parsed_certs: Vec<(usize, Option<X509Certificate<'_>>)> = cert_indices
        .iter()
        .map(|&idx| (idx, X509Certificate::from_der(&blocks[idx].der).ok().map(|(_, c)| c)))
        .collect();

    let mut links = Vec::new();
    let mut authority_warnings = Vec::new();

    for &(idx, ref maybe_cert) in &parsed_certs {
        let BlockPayload::Certificate(cert_info) = &blocks[idx].payload else { continue };

        let Some(subject_x509) = maybe_cert.as_ref() else {
            links.push(ChainLink {
                block_index: idx,
                issuer_block_index: None,
                sig_status: SigVerifyStatus::Unsupported,
                sig_detail: "Unparsed certificate".into(),
                aki_ski_match: None,
                depth: 0,
            });
            continue;
        };

        // Gather ALL candidate issuers with a structured DN match (RFC 5280 §7.1),
        // rank by AKI==SKI and CA status, then cryptographically test every plausible candidate
        // so bundle ordering never changes the verification verdict.
        struct Candidate {
            cand_idx: usize,
            rank: u8,
            aki_ski_match: Option<bool>,
        }
        let mut candidates: Vec<Candidate> = Vec::new();
        for &(cand_idx, ref maybe_cand) in &parsed_certs {
            let Some(cand_x509) = maybe_cand.as_ref() else { continue };
            if !dn_matches(cand_x509.subject(), subject_x509.issuer()) {
                continue;
            }
            let BlockPayload::Certificate(cand_info) = &blocks[cand_idx].payload else { continue };
            let aki_ski = match (&cert_info.aki_hex, &cand_info.ski_hex) {
                (Some(a), Some(s)) => Some(a == s),
                _ => None,
            };
            let is_self = cand_idx == idx;
            // If a self-issued certificate explicitly carries an AKI that differs from its own SKI
            // (e.g. a CA rollover certificate opened standalone), it was signed by a different key.
            if is_self && aki_ski == Some(false) {
                continue;
            }
            let rank = match (is_self, aki_ski, cand_info.is_ca) {
                (false, Some(true), true) => 0,
                (false, Some(true), false) => 1,
                (false, None, true) => 2,
                (false, None, false) => 3,
                (true, Some(true), _) => 4,
                (true, None, _) => 5,
                (false, Some(false), true) => 6,
                (false, Some(false), false) => 7,
                (true, Some(false), _) => 8,
            };
            candidates.push(Candidate {
                cand_idx,
                rank,
                aki_ski_match: aki_ski,
            });
        }
        candidates.sort_by_key(|c| (c.rank, c.cand_idx));

        let sig_oid = subject_x509.signature_algorithm.algorithm.to_id_string();
        let mut verified_match: Option<(usize, Option<bool>, String)> = None;
        let mut unsupported_match: Option<(usize, Option<bool>, String)> = None;
        let mut invalid_fallback: Option<(usize, Option<bool>, String)> = None;

        for cand in &candidates {
            let Some(iss_x509) = parsed_certs
                .iter()
                .find(|(i, _)| *i == cand.cand_idx)
                .and_then(|(_, c)| c.as_ref())
            else {
                continue;
            };
            let (res, note) = verify_signature_raw(
                subject_x509.tbs_certificate.as_ref(),
                &subject_x509.signature_value.data,
                &sig_oid,
                iss_x509.public_key().raw,
            );
            match res {
                Some(true) => {
                    let detail = if cand.cand_idx == idx {
                        format!("Self-signature verified ({note})")
                    } else {
                        format!("Verified by Block #{} ({note})", cand.cand_idx + 1)
                    };
                    verified_match = Some((cand.cand_idx, cand.aki_ski_match, detail));
                    break;
                }
                None => {
                    if unsupported_match.is_none() {
                        unsupported_match = Some((cand.cand_idx, cand.aki_ski_match, note));
                    }
                }
                Some(false) => {
                    if invalid_fallback.is_none() {
                        invalid_fallback = Some((
                            cand.cand_idx,
                            cand.aki_ski_match,
                            format!("Signature verification FAILED ({note})"),
                        ));
                    }
                }
            }
        }

        let (issuer_idx, aki_ski_match, sig_status, sig_detail) =
            if let Some((iss_idx, aki_ski, detail)) = verified_match {
                // Check whether a non-self issuer is actually authorized as a CA (BasicConstraints + keyCertSign)
                if iss_idx != idx
                    && let BlockPayload::Certificate(iss_info) = &blocks[iss_idx].payload
                {
                    if !iss_info.is_ca {
                        authority_warnings.push(format!(
                            "Block #{} is signed by Block #{}, which is NOT a Certificate Authority (BasicConstraints CA:FALSE).",
                            idx + 1,
                            iss_idx + 1
                        ));
                    } else if !iss_info.key_usages.is_empty()
                        && !iss_info.key_usages.iter().any(|u| u == "Key Cert Sign")
                    {
                        authority_warnings.push(format!(
                            "Block #{} is signed by Block #{}, whose Key Usage omits keyCertSign.",
                            idx + 1,
                            iss_idx + 1
                        ));
                    }
                }
                (Some(iss_idx), aki_ski, SigVerifyStatus::Verified, detail)
            } else if let Some((iss_idx, aki_ski, detail)) = unsupported_match {
                (Some(iss_idx), aki_ski, SigVerifyStatus::Unsupported, detail)
            } else if let Some((iss_idx, aki_ski, detail)) = invalid_fallback {
                (Some(iss_idx), aki_ski, SigVerifyStatus::Invalid, detail)
            } else {
                (
                    None,
                    None,
                    SigVerifyStatus::ExternalIssuer,
                    format!(
                        "Issued by external CA `{}` (not included in this file)",
                        cert_info
                            .issuer
                            .common_name
                            .as_deref()
                            .unwrap_or(&cert_info.issuer.rfc4514)
                    ),
                )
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
    // with explicit visited tracking so cross-signed CA cycles never inflate depths.
    let issued_someone: Vec<bool> = links
        .iter()
        .map(|l| {
            links
                .iter()
                .any(|other| other.block_index != l.block_index && other.issuer_block_index == Some(l.block_index))
        })
        .collect();

    let mut depths = vec![0usize; links.len()];
    for i in 0..links.len() {
        if !issued_someone[i] {
            let mut visited = vec![false; links.len()];
            let mut cur = i;
            let mut d = 0usize;
            while !visited[cur] {
                visited[cur] = true;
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
    warnings.extend(authority_warnings);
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

/// Reorder certificate spans in-place from Leaf → Intermediate → Root while preserving
/// attached leading comments (e.g. `# Source:` labels), non-certificate blocks (keys, CSRs,
/// SSH public keys), and all surrounding text verbatim.
pub fn reorder_blocks_leaf_to_root(
    source_text: &str,
    blocks: &[DecodedBlock],
    analysis: &ChainAnalysis,
) -> String {
    if analysis.links.len() < 2 {
        return source_text.to_owned();
    }

    // Determine each certificate block's source slot (attached leading comments through END line,
    // excluding trailing line terminators so inter-block separators stay untouched).
    let mut cert_slots: Vec<(usize, std::ops::Range<usize>)> = Vec::new();
    let mut prev_block_end = 0usize;

    for b in blocks {
        let block_start = b.byte_range.start.min(source_text.len());
        let block_end = b.byte_range.end.min(source_text.len());
        if matches!(b.payload, BlockPayload::Certificate(_)) {
            let slot_start = attached_comment_start(source_text, prev_block_end, block_start);
            let slot_end = trim_trailing_line_ending(source_text, slot_start, block_end);
            cert_slots.push((b.index, slot_start..slot_end));
        }
        prev_block_end = prev_block_end.max(block_end);
    }

    if cert_slots.len() < 2 {
        return source_text.to_owned();
    }

    // Target certificate order: Leaf (depth 0) → Intermediate → Root, stable by original index.
    let mut target_order: Vec<(usize, usize)> = analysis
        .links
        .iter()
        .map(|l| (l.depth, l.block_index))
        .collect();
    target_order.sort_by_key(|&(depth, idx)| (depth, idx));

    let current_indices: Vec<usize> = cert_slots.iter().map(|(idx, _)| *idx).collect();
    let target_indices: Vec<usize> = target_order.iter().map(|&(_, idx)| idx).collect();
    if current_indices == target_indices || target_indices.len() != cert_slots.len() {
        return source_text.to_owned();
    }

    let mut out = String::with_capacity(source_text.len());
    let mut cursor = 0usize;

    for (slot_pos, (_, slot_range)) in cert_slots.iter().enumerate() {
        if slot_range.start > cursor {
            out.push_str(&source_text[cursor..slot_range.start]);
        }
        let target_blk_idx = target_indices[slot_pos];
        if let Some((_, src_range)) = cert_slots.iter().find(|(idx, _)| *idx == target_blk_idx) {
            out.push_str(&source_text[src_range.start..src_range.end]);
        }
        cursor = slot_range.end;
    }
    if cursor < source_text.len() {
        out.push_str(&source_text[cursor..]);
    }
    out
}

/// Find the byte offset of the first contiguous non-blank comment/metadata line immediately
/// preceding `block_start` (stopping at blank lines or `min_start`).
fn attached_comment_start(src: &str, min_start: usize, block_start: usize) -> usize {
    if block_start <= min_start || block_start > src.len() {
        return block_start;
    }
    let prefix = &src[min_start..block_start];
    let mut lines: Vec<(usize, &str)> = Vec::new();
    let mut off = min_start;
    for seg in prefix.split_inclusive('\n') {
        let trimmed = seg.trim_end_matches(['\r', '\n']);
        lines.push((off, trimmed));
        off += seg.len();
    }
    let mut start = block_start;
    for &(line_off, text) in lines.iter().rev() {
        if text.trim().is_empty() {
            break;
        }
        start = line_off;
    }
    start
}

fn trim_trailing_line_ending(src: &str, start: usize, end: usize) -> usize {
    let mut e = end;
    while e > start && matches!(src.as_bytes()[e - 1], b'\n' | b'\r') {
        e -= 1;
    }
    e
}

/// Verify a raw X.509 / CSR / CRL signature over `tbs_bytes` using `issuer_spki_der`.
/// Returns `(Some(true), detail)` on valid, `(Some(false), detail)` on invalid,
/// or `(None, detail)` if the signature algorithm or curve is not supported.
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

        // ---- ECDSA (RFC 5758 §3.2: digest from signatureAlgorithm, curve from SPKI) ----
        "1.2.840.10045.4.3.2" => verify_ecdsa_prehash(
            &Sha256::digest(tbs_bytes),
            "SHA-256",
            sig_bytes,
            issuer_spki_der,
        ),
        "1.2.840.10045.4.3.3" => verify_ecdsa_prehash(
            &Sha384::digest(tbs_bytes),
            "SHA-384",
            sig_bytes,
            issuer_spki_der,
        ),
        "1.2.840.10045.4.3.4" => verify_ecdsa_prehash(
            &Sha512::digest(tbs_bytes),
            "SHA-512",
            sig_bytes,
            issuer_spki_der,
        ),
        "1.2.840.10045.4.1" => verify_ecdsa_prehash(
            &Sha1::digest(tbs_bytes),
            "SHA-1",
            sig_bytes,
            issuer_spki_der,
        ),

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

/// Normalize a message digest to the ECDSA curve's field byte length per FIPS 186-4 / SEC1 §4.1.4:
/// truncate to leftmost `field_len` bytes if longer, or left-pad with zeros if shorter.
fn normalize_ecdsa_prehash(digest: &[u8], field_len: usize) -> Vec<u8> {
    if digest.len() >= field_len {
        digest[..field_len].to_vec()
    } else {
        let mut out = vec![0u8; field_len];
        out[field_len - digest.len()..].copy_from_slice(digest);
        out
    }
}

fn verify_ecdsa_prehash(
    digest: &[u8],
    digest_label: &str,
    sig_bytes: &[u8],
    issuer_spki_der: &[u8],
) -> (Option<bool>, String) {
    if let Ok(vk) = p256::ecdsa::VerifyingKey::from_public_key_der(issuer_spki_der) {
        let prehash = normalize_ecdsa_prehash(digest, 32);
        return match p256::ecdsa::Signature::from_der(sig_bytes) {
            Ok(sig) => {
                let ok = vk.verify_prehash(&prehash, &sig).is_ok();
                (
                    Some(ok),
                    format!("ECDSA P-256 / {digest_label} ({})", if ok { "valid" } else { "mismatch" }),
                )
            }
            Err(e) => (Some(false), format!("Malformed ECDSA DER signature: {e}")),
        };
    }
    if let Ok(vk) = p384::ecdsa::VerifyingKey::from_public_key_der(issuer_spki_der) {
        let prehash = normalize_ecdsa_prehash(digest, 48);
        return match p384::ecdsa::Signature::from_der(sig_bytes) {
            Ok(sig) => {
                let ok = vk.verify_prehash(&prehash, &sig).is_ok();
                (
                    Some(ok),
                    format!("ECDSA P-384 / {digest_label} ({})", if ok { "valid" } else { "mismatch" }),
                )
            }
            Err(e) => (Some(false), format!("Malformed ECDSA P-384 DER signature: {e}")),
        };
    }
    (None, "EC curve not verified (only P-256 and P-384 verified natively)".into())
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
