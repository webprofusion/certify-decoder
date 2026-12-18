//! PKCS#7 / CMS (`PKCS7`, `CMS`) container decoder.
//!
//! Walks the ASN.1 ContentInfo structure to identify SignedData / EnvelopedData,
//! extract digest algorithms, signer count, and **every embedded X.509 certificate**
//! (with raw DER preserved so the user can extract all certs into the editor with one click!).

use serde::Serialize;

use super::oid;
use super::pfx::{read_children, read_oid, read_tlv, read_uint};
use super::x509_cert::{DecodedCert, DiagSeverity, Diagnostic, Fingerprints, compute_fingerprints, decode_certificate};

#[derive(Debug, Clone, Serialize)]
pub struct EmbeddedCertInfo {
    pub common_name: String,
    pub issuer_cn: String,
    pub validity_summary: String,
    pub role: String,
    #[serde(skip)]
    pub raw_der: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedCms {
    pub container_kind: String,
    pub content_type_oid: String,
    pub content_type_name: String,
    pub version: Option<String>,
    pub digest_algorithms: Vec<String>,
    pub embedded_certs: Vec<EmbeddedCertInfo>,
    pub embedded_crls_count: usize,
    pub signer_count: usize,
    pub details: Vec<(String, String)>,
    pub fingerprints: Fingerprints,
    pub diagnostics: Vec<Diagnostic>,
}

pub fn decode_cms_or_pkcs7(der: &[u8]) -> Result<DecodedCms, String> {
    let (root, _trailing) = read_tlv(der).map_err(|e| format!("Invalid ASN.1 ContentInfo: {e}"))?;
    if root.class != 0 || !root.constructed || root.tag != 16 {
        return Err("Expected ASN.1 SEQUENCE for PKCS#7 / CMS / PFX".into());
    }
    let root_children = read_children(root.content)?;
    if root_children.is_empty() {
        return Err("Empty ASN.1 ContentInfo".into());
    }

    let fingerprints = compute_fingerprints(der);

    // Standard CMS / PKCS#7 ContentInfo: SEQUENCE { contentType OID, [0] EXPLICIT content }
    let ct_oid = read_oid(&root_children[0]).map_err(|_| "Missing ContentInfo contentType OID".to_owned())?;
    let ct_name = oid::display_name(&ct_oid);

    let mut version = None;
    let mut digest_algorithms = Vec::new();
    let mut embedded_certs = Vec::new();
    let mut embedded_crls_count = 0usize;
    let mut signer_count = 0usize;
    let mut details = vec![
        ("Content Type".into(), format!("{ct_name} ({ct_oid})")),
        ("Container Size".into(), format!("{} bytes", der.len())),
    ];

    if ct_oid == "1.2.840.113549.1.7.2" {
        // SignedData inside [0] EXPLICIT -> SEQUENCE
        if let Some(ctx0) = root_children.get(1)
            && let Ok((signed_data, _)) = read_tlv(ctx0.content)
            && signed_data.class == 0
            && signed_data.constructed
            && signed_data.tag == 16
            && let Ok(sd_children) = read_children(signed_data.content)
        {
            let mut idx = 0;
            if let Some(v) = sd_children.get(idx)
                && v.class == 0
                && v.tag == 2
                && let Ok(vn) = read_uint(v)
            {
                let vs = vn.to_string();
                details.push(("SignedData Version".into(), format!("v{vs}")));
                version = Some(vs);
                idx += 1;
            }
            // digestAlgorithms SET OF AlgorithmIdentifier
            if let Some(algs) = sd_children.get(idx)
                && algs.class == 0
                && algs.constructed
                && algs.tag == 17
                && let Ok(alg_seqs) = read_children(algs.content)
            {
                for alg_seq in &alg_seqs {
                    if let Ok(parts) = read_children(alg_seq.content)
                        && let Some(first) = parts.first()
                        && let Ok(a_oid) = read_oid(first)
                    {
                        digest_algorithms.push(oid::display_name(&a_oid));
                    }
                }
                idx += 1;
            }
            // encapContentInfo SEQUENCE
            if let Some(eci) = sd_children.get(idx)
                && eci.class == 0
                && eci.constructed
                && eci.tag == 16
                && let Ok(eci_parts) = read_children(eci.content)
            {
                if let Some(first) = eci_parts.first()
                    && let Ok(e_oid) = read_oid(first)
                {
                    details.push(("Encapsulated Content".into(), format!("{} ({e_oid})", oid::display_name(&e_oid))));
                }
                idx += 1;
            }
            // Optional [0] IMPLICIT certificates, [1] IMPLICIT crls, then SET OF SignerInfo
            for child in sd_children.iter().skip(idx) {
                if child.class == 2 && child.tag == 0
                    && let Ok(cert_nodes) = read_children(child.content)
                {
                    for cert_node in &cert_nodes {
                        if let Ok(c) = decode_certificate(cert_node.raw) {
                            embedded_certs.push(cert_to_embedded(&c, cert_node.raw));
                        }
                    }
                } else if child.class == 2 && child.tag == 1
                    && let Ok(crl_nodes) = read_children(child.content)
                {
                    embedded_crls_count = crl_nodes.len();
                } else if child.class == 0 && child.constructed && child.tag == 17
                    && let Ok(signers) = read_children(child.content)
                {
                    signer_count = signers.len();
                }
            }
        }
    }

    if !digest_algorithms.is_empty() {
        details.push(("Digest Algorithms".into(), digest_algorithms.join(", ")));
    }
    details.push(("Embedded Certificates".into(), embedded_certs.len().to_string()));
    if embedded_crls_count > 0 {
        details.push(("Embedded CRLs".into(), embedded_crls_count.to_string()));
    }
    details.push(("Signer Infos".into(), signer_count.to_string()));

    let mut diagnostics = Vec::new();
    if !embedded_certs.is_empty() {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Pass,
            title: format!("Contains {} Embedded Certificate{}", embedded_certs.len(), if embedded_certs.len() == 1 { "" } else { "s" }),
            detail: "Use 'Extract Certs to PEM' to inspect each embedded certificate individually.".into(),
        });
    }

    Ok(DecodedCms {
        container_kind: "PKCS#7 / CMS".into(),
        content_type_oid: ct_oid,
        content_type_name: ct_name,
        version,
        digest_algorithms,
        embedded_certs,
        embedded_crls_count,
        signer_count,
        details,
        fingerprints,
        diagnostics,
    })
}

fn cert_to_embedded(c: &DecodedCert, raw_der: &[u8]) -> EmbeddedCertInfo {
    EmbeddedCertInfo {
        common_name: c
            .subject
            .common_name
            .clone()
            .unwrap_or_else(|| c.subject.rfc4514.clone()),
        issuer_cn: c
            .issuer
            .common_name
            .clone()
            .unwrap_or_else(|| c.issuer.rfc4514.clone()),
        validity_summary: c.validity_summary.clone(),
        role: c.role.label().to_owned(),
        raw_der: raw_der.to_vec(),
    }
}
