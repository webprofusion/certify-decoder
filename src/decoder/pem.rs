//! Tolerant multi-block PEM scanner and formatter.
//!
//! Handles real-world PEM bundles containing:
//! - Multiple heterogeneous blocks (certs, keys, CSRs, CRLs, PKCS#7, DH params, etc.)
//! - Bag attributes / OpenSSL comments between blocks
//! - RFC 1421 encapsulation headers (`Proc-Type: 4,ENCRYPTED`, `DEK-Info: AES-256-CBC,...`)
//! - CRLF or LF line endings, trailing whitespace, partial/in-progress edits
//! - Exact byte & 0-based line ranges for live editor highlighting and click-to-select!

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// A single raw PEM block extracted from source text.
#[derive(Debug, Clone)]
pub struct RawPemBlock {
    /// 0-based index of this block in the file.
    pub index: usize,
    /// Label inside `-----BEGIN <LABEL>-----` (e.g. `"CERTIFICATE"`).
    pub label: String,
    /// Exact raw text of this block (from `-----BEGIN` through `-----END ...-----`).
    pub raw_pem: String,
    /// Optional RFC 1421 headers inside the block (e.g. `Proc-Type`, `DEK-Info`).
    pub headers: Vec<(String, String)>,
    /// Any leading comment / OpenSSL bag attribute lines immediately before this block.
    pub preamble: Option<String>,
    /// Byte offset range in the source text (`start..end`).
    pub byte_range: std::ops::Range<usize>,
    /// 0-based inclusive line range `(start_line, end_line)` in the source text.
    pub line_range: (usize, usize),
    /// Decoded DER / binary bytes (empty if base64 decoding failed).
    pub der: Vec<u8>,
    /// Error message if the block had invalid base64 or a mismatched/missing END marker.
    pub error: Option<String>,
}

/// Scan source text and extract every PEM block with exact byte and line spans.
pub fn scan_pem_blocks(input: &str) -> Vec<RawPemBlock> {
    let mut blocks = Vec::new();
    let mut lines: Vec<(usize, usize, &str)> = Vec::new();
    let mut offset = 0usize;
    for segment in input.split_inclusive('\n') {
        let end = offset + segment.len();
        let trimmed = segment.trim_end_matches(['\r', '\n']);
        lines.push((offset, end, trimmed));
        offset = end;
    }
    if offset < input.len() {
        lines.push((offset, input.len(), input[offset..].trim_end_matches(['\r', '\n'])));
    }

    let mut i = 0usize;
    let mut pending_preamble: Vec<&str> = Vec::new();

    while i < lines.len() {
        let (line_start, _line_end, text) = lines[i];
        let stripped = text.trim();
        if let Some(label) = parse_begin_marker(stripped) {
            let start_line = i;
            let start_byte = line_start;
            let preamble = {
                let joined = pending_preamble
                    .iter()
                    .copied()
                    .filter(|l| !l.trim().is_empty())
                    .collect::<Vec<_>>()
                    .join("\n");
                if joined.is_empty() { None } else { Some(joined) }
            };
            pending_preamble.clear();

            i += 1;
            let mut headers = Vec::new();
            let mut b64 = String::new();
            let mut in_headers = true;
            let mut found_end = false;
            let mut end_line = start_line;
            let mut end_byte = lines[start_line].1;
            let mut end_mismatch: Option<String> = None;

            while i < lines.len() {
                let (_ls, le, ltext) = lines[i];
                let ltrim = ltext.trim();
                if let Some(end_label) = parse_end_marker(ltrim) {
                    found_end = true;
                    end_line = i;
                    end_byte = le;
                    if end_label != label {
                        end_mismatch = Some(format!(
                            "Mismatched END label: expected `{}`, found `{}`",
                            label, end_label
                        ));
                    }
                    i += 1;
                    break;
                }
                if parse_begin_marker(ltrim).is_some() {
                    // Missing END marker before next BEGIN block.
                    break;
                }

                if in_headers {
                    if ltrim.is_empty() {
                        in_headers = false;
                        i += 1;
                        continue;
                    }
                    if let Some((k, v)) = ltrim.split_once(':') {
                        let k_trim = k.trim();
                        if !k_trim.is_empty()
                            && k_trim.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                        {
                            headers.push((k_trim.to_owned(), v.trim().to_owned()));
                            i += 1;
                            continue;
                        }
                    }
                    in_headers = false;
                }

                for ch in ltrim.chars() {
                    if !ch.is_ascii_whitespace() {
                        b64.push(ch);
                    }
                }
                end_line = i;
                end_byte = le;
                i += 1;
            }

            let raw_pem = input[start_byte..end_byte].trim_end_matches(['\r', '\n']).to_owned();
            let (der, mut error) = if b64.is_empty() {
                (Vec::new(), Some("Empty Base64 payload inside PEM block".into()))
            } else {
                match STANDARD.decode(&b64) {
                    Ok(bytes) => (bytes, None),
                    Err(e) => (Vec::new(), Some(format!("Invalid Base64 encoding: {e}"))),
                }
            };

            if !found_end && error.is_none() {
                error = Some(format!("Missing `-----END {label}-----` footer"));
            } else if let Some(msg) = end_mismatch
                && error.is_none()
            {
                error = Some(msg);
            }

            blocks.push(RawPemBlock {
                index: blocks.len(),
                label: label.to_owned(),
                raw_pem,
                headers,
                preamble,
                byte_range: start_byte..end_byte,
                line_range: (start_line, end_line),
                der,
                error,
            });
        } else {
            if !stripped.is_empty() {
                pending_preamble.push(text);
                if pending_preamble.len() > 8 {
                    pending_preamble.remove(0);
                }
            }
            i += 1;
        }
    }

    blocks
}

fn parse_begin_marker(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("-----BEGIN ")?;
    let label = rest.strip_suffix("-----")?;
    let label = label.trim();
    if label.is_empty() { None } else { Some(label) }
}

fn parse_end_marker(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("-----END ")?;
    let label = rest.strip_suffix("-----")?;
    let label = label.trim();
    if label.is_empty() { None } else { Some(label) }
}

/// Encode raw DER bytes into canonical 64-column PEM text.
pub fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Check whether a raw byte slice looks like a text PEM or SSH key vs raw binary DER.
pub fn looks_like_pem_or_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        if s.contains("-----BEGIN ") {
            return true;
        }
        let trimmed = s.trim_start();
        if trimmed.starts_with("ssh-ed25519 ")
            || trimmed.starts_with("ssh-rsa ")
            || trimmed.starts_with("ecdsa-sha2-")
            || trimmed.starts_with("sk-ssh-")
        {
            return true;
        }
        // Check if it looks like pure base64 DER (no BEGIN header) vs binary
        let non_ws: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if non_ws.len() >= 16
            && non_ws.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            && STANDARD.decode(&non_ws).is_ok()
        {
            return false; // Let caller decode raw base64 DER!
        }
        // Plain text without NUL bytes
        !bytes.contains(&0)
    } else {
        false
    }
}

/// Try to decode raw Base64 (without PEM headers) into DER bytes if valid ASN.1 SEQUENCE.
pub fn try_decode_bare_base64_der(text: &str) -> Option<Vec<u8>> {
    if text.contains("-----BEGIN ") {
        return None;
    }
    let clean: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if clean.len() < 16 {
        return None;
    }
    let decoded = STANDARD.decode(&clean).ok()?;
    if decoded.first() == Some(&0x30) { Some(decoded) } else { None }
}
