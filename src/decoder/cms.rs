//! PKCS#7 / CMS (`PKCS7`, `CMS`) and PKCS#12 (`.p12` / `.pfx`) container decoder.
//!
//! Walks the ASN.1 ContentInfo structure to identify SignedData / EnvelopedData / PFX,
//! extract digest algorithms, signer count, and **every embedded X.509 certificate**
//! (with raw DER preserved so the user can extract all certs into the editor with one click!).

use serde::Serialize;

use super::asn1::{Asn1Node, parse_asn1_tree};
use super::oid;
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
    let tree = parse_asn1_tree(der);
    let root = tree.first().ok_or("Invalid ASN.1 ContentInfo")?;
    if root.tag_name != "SEQUENCE" || root.children.is_empty() {
        return Err("Expected ASN.1 SEQUENCE for PKCS#7 / CMS / PFX".into());
    }

    let fingerprints = compute_fingerprints(der);

    // Check if PKCS#12 PFX: SEQUENCE { version INTEGER (3), authSafe ContentInfo, [macData] }
    if root.children.first().is_some_and(|c| c.tag_name == "INTEGER")
        && root.children.get(1).is_some_and(|c| c.tag_name == "SEQUENCE")
    {
        return decode_pfx_container(root, fingerprints);
    }

    // Standard CMS / PKCS#7 ContentInfo: SEQUENCE { contentType OID, [0] EXPLICIT content }
    let ct_oid = root
        .children
        .first()
        .and_then(|c| c.value_preview.clone())
        .ok_or("Missing ContentInfo contentType OID")?;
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
        if let Some(signed_data) = root.children.get(1).and_then(|c| c.children.first()) {
            let mut idx = 0;
            if let Some(v) = signed_data.children.get(idx)
                && v.tag_name == "INTEGER"
            {
                version = v.value_preview.clone();
                if let Some(vs) = &version {
                    details.push(("SignedData Version".into(), format!("v{vs}")));
                }
                idx += 1;
            }
            // digestAlgorithms SET OF AlgorithmIdentifier
            if let Some(algs) = signed_data.children.get(idx)
                && algs.tag_name == "SET"
            {
                for alg_seq in &algs.children {
                    if let Some(a_oid) = alg_seq.children.first().and_then(|n| n.value_preview.as_deref()) {
                        digest_algorithms.push(oid::display_name(a_oid));
                    }
                }
                idx += 1;
            }
            // encapContentInfo SEQUENCE
            if let Some(eci) = signed_data.children.get(idx)
                && eci.tag_name == "SEQUENCE"
            {
                if let Some(e_oid) = eci.children.first().and_then(|n| n.value_preview.as_deref()) {
                    details.push(("Encapsulated Content".into(), format!("{} ({e_oid})", oid::display_name(e_oid))));
                }
                idx += 1;
            }
            // Optional [0] IMPLICIT certificates, [1] IMPLICIT crls, then SET OF SignerInfo
            for child in signed_data.children.iter().skip(idx) {
                if child.tag_class == "CONTEXT" && child.tag_number == 0 {
                    for cert_node in &child.children {
                        let start = cert_node.offset;
                        let end = start + cert_node.header_len + cert_node.content_len;
                        if let Some(slice) = der.get(start..end)
                            && let Ok(c) = decode_certificate(slice)
                        {
                            embedded_certs.push(cert_to_embedded(&c, slice));
                        }
                    }
                } else if child.tag_class == "CONTEXT" && child.tag_number == 1 {
                    embedded_crls_count = child.children.len();
                } else if child.tag_name == "SET" {
                    signer_count = child.children.len();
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

fn decode_pfx_container(root: &Asn1Node, fingerprints: Fingerprints) -> Result<DecodedCms, String> {
    let ver = root.children.first().and_then(|c| c.value_preview.clone()).unwrap_or_else(|| "3".into());
    let mut details = vec![
        ("Container".into(), "PKCS#12 / PFX Keystore".into()),
        ("PFX Version".into(), format!("v{ver}")),
    ];
    if let Some(auth_safe) = root.children.get(1)
        && let Some(as_oid) = auth_safe.children.first().and_then(|c| c.value_preview.as_deref())
    {
        details.push(("AuthSafe Content".into(), format!("{} ({as_oid})", oid::display_name(as_oid))));
    }
    if let Some(mac_data) = root.children.get(2) {
        if let Some(mac_alg) = mac_data
            .children
            .first()
            .and_then(|d| d.children.first())
            .and_then(|a| a.children.first())
            .and_then(|o| o.value_preview.as_deref())
        {
            details.push(("MAC Digest Algorithm".into(), oid::display_name(mac_alg)));
        }
        if let Some(iters) = mac_data.children.get(2).and_then(|i| i.value_preview.as_deref()) {
            details.push(("MAC Iterations".into(), iters.to_owned()));
        }
    }

    Ok(DecodedCms {
        container_kind: "PKCS#12 / PFX".into(),
        content_type_oid: "1.2.840.113549.1.12".into(),
        content_type_name: "PKCS#12 PFX Keystore".into(),
        version: Some(ver),
        digest_algorithms: Vec::new(),
        embedded_certs: Vec::new(),
        embedded_crls_count: 0,
        signer_count: 0,
        details,
        fingerprints,
        diagnostics: vec![Diagnostic {
            severity: DiagSeverity::Info,
            title: "PKCS#12 / PFX Keystore Detected".into(),
            detail: "Inspect the ASN.1 tree for SafeBags & MAC structure, or export PEM with `openssl pkcs12 -in file.pfx -nodes`.".into(),
        }],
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
