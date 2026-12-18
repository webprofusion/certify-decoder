//! Pure-Rust ASN.1 DER / BER TLV tree decoder.
//!
//! Parses any DER/BER payload into a rich, navigable tree with:
//! - Exact byte offsets, header lengths, and content lengths
//! - Universal / Application / Context-Specific / Private tag class names
//! - Human-readable OID resolution via `oid::lookup`
//! - Decoded previews for INTEGER, BOOLEAN, OID, UTF8/Printable/IA5/BMPString,
//!   UTCTime, GeneralizedTime, BIT STRING, OCTET STRING
//! - Automatic recursive parsing of encapsulated ASN.1 inside OCTET STRING & BIT STRING
//!   (so X.509 extension values and SPKI keys expand right inside the tree!)

use serde::Serialize;

use super::oid;

/// A single node in an ASN.1 DER/BER tree.
#[derive(Debug, Clone, Serialize)]
pub struct Asn1Node {
    /// Stable tree ID (e.g. `"0.1.3"`).
    pub id: String,
    /// Tag class (`"UNIVERSAL"`, `"CONTEXT"`, `"APPLICATION"`, `"PRIVATE"`).
    pub tag_class: String,
    /// Tag display label (e.g. `"SEQUENCE"`, `"OBJECT IDENTIFIER"`, `"[0] EXPLICIT"`).
    pub tag_name: String,
    /// Raw tag number.
    pub tag_number: u32,
    /// Whether constructed (container) or primitive (leaf).
    pub constructed: bool,
    /// True if children were parsed from inside an encapsulated OCTET/BIT STRING.
    pub encapsulated: bool,
    /// Starting byte offset in the block's DER buffer.
    pub offset: usize,
    /// Header length in bytes (tag + length octets).
    pub header_len: usize,
    /// Content length in bytes.
    pub content_len: usize,
    /// Concise human-readable value preview (if primitive or OID/time/string/integer).
    pub value_preview: Option<String>,
    /// Optional semantic annotation (e.g., OID human name, bit count).
    pub annotation: Option<String>,
    /// Raw hex of content (truncated for huge nodes, full bytes stay accessible via offset+len).
    pub content_hex: String,
    /// Child nodes (for constructed tags or encapsulated DER).
    pub children: Vec<Asn1Node>,
}

const MAX_DEPTH: usize = 24;
const MAX_NODES: usize = 1_500;

/// Parse a DER/BER byte slice into top-level ASN.1 nodes.
pub fn parse_asn1_tree(der: &[u8]) -> Vec<Asn1Node> {
    let mut nodes = Vec::new();
    let mut cursor = 0usize;
    let mut count = 0usize;
    let mut idx = 0usize;
    while cursor < der.len() && count < MAX_NODES {
        match parse_one(der, cursor, 0, &idx.to_string(), &mut count) {
            Some((node, next)) => {
                nodes.push(node);
                if next <= cursor {
                    break;
                }
                cursor = next;
                idx += 1;
            }
            None => break,
        }
    }
    nodes
}

fn parse_one(
    buf: &[u8],
    offset: usize,
    depth: usize,
    id: &str,
    count: &mut usize,
) -> Option<(Asn1Node, usize)> {
    if offset >= buf.len() || depth > MAX_DEPTH || *count >= MAX_NODES {
        return None;
    }
    *count += 1;

    let first = buf[offset];
    let class_bits = (first & 0xC0) >> 6;
    let constructed = (first & 0x20) != 0;
    let mut pos = offset + 1;

    let tag_number: u32 = if (first & 0x1F) == 0x1F {
        let mut tag = 0u32;
        loop {
            let b = *buf.get(pos)?;
            pos += 1;
            tag = tag.checked_shl(7)?.checked_add((b & 0x7F) as u32)?;
            if (b & 0x80) == 0 {
                break;
            }
        }
        tag
    } else {
        (first & 0x1F) as u32
    };

    let len_byte = *buf.get(pos)?;
    pos += 1;
    let is_indefinite = len_byte == 0x80;
    let (content_len, content_end, next_offset) = if is_indefinite {
        if !constructed {
            return None;
        }
        // Scan children until EOC (0x00 0x00)
        (0usize, 0usize, 0usize)
    } else if (len_byte & 0x80) == 0 {
        let len = len_byte as usize;
        let end = pos.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        (len, end, end)
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..num_octets {
            let b = *buf.get(pos)?;
            pos += 1;
            len = len.checked_shl(8)?.checked_add(b as usize)?;
        }
        let end = pos.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        (len, end, end)
    };

    let header_len = pos - offset;

    let tag_class = match class_bits {
        0 => "UNIVERSAL",
        1 => "APPLICATION",
        2 => "CONTEXT",
        _ => "PRIVATE",
    }
    .to_owned();

    let tag_name = match class_bits {
        0 => universal_tag_name(tag_number).to_owned(),
        1 => format!("APPLICATION [{tag_number}]"),
        2 => {
            if constructed {
                format!("[{tag_number}]")
            } else {
                format!("[{tag_number}] IMPLICIT")
            }
        }
        _ => format!("PRIVATE [{tag_number}]"),
    };

    let mut children = Vec::new();
    let mut encapsulated = false;
    let final_content_len;
    let final_content_end;
    let final_next;

    if is_indefinite {
        let mut cpos = pos;
        let mut cidx = 0usize;
        let mut found_eoc = false;
        while cpos + 1 < buf.len() {
            if buf[cpos] == 0x00 && buf[cpos + 1] == 0x00 {
                found_eoc = true;
                break;
            }
            if *count >= MAX_NODES {
                // Skip remaining children to find matching EOC so parent length stays accurate
                if let Some(end) = skip_tlv(buf, cpos, depth + 1) {
                    if end <= cpos {
                        break;
                    }
                    cpos = end;
                    continue;
                }
                break;
            }
            let child_id = format!("{id}.{cidx}");
            match parse_one(buf, cpos, depth + 1, &child_id, count) {
                Some((child, next)) if next > cpos && next <= buf.len() => {
                    children.push(child);
                    cpos = next;
                    cidx += 1;
                }
                _ => break,
            }
        }
        final_content_end = cpos;
        final_content_len = cpos.saturating_sub(pos);
        final_next = if found_eoc { cpos + 2 } else { cpos };
    } else {
        final_content_len = content_len;
        final_content_end = content_end;
        final_next = next_offset;
        let content = &buf[pos..content_end];

        if constructed {
            let mut cpos = pos;
            let mut cidx = 0usize;
            while cpos < content_end && *count < MAX_NODES {
                let child_id = format!("{id}.{cidx}");
                match parse_one(buf, cpos, depth + 1, &child_id, count) {
                    Some((child, next)) if next > cpos && next <= content_end => {
                        children.push(child);
                        cpos = next;
                        cidx += 1;
                    }
                    _ => break,
                }
            }
        } else if class_bits == 0 && (tag_number == 4 || tag_number == 3) && content.len() >= 2 {
            // Probe encapsulated ASN.1 inside OCTET STRING (4) or BIT STRING (3)
            let inner_start = if tag_number == 3 {
                // BIT STRING: first byte is unused bits count (must be 0 for byte-aligned DER)
                if content[0] == 0 && content.len() >= 3 { pos + 1 } else { content_end }
            } else {
                pos
            };
            if inner_start < content_end && looks_like_complete_tlv(buf, inner_start, content_end) {
                let mut cpos = inner_start;
                let mut cidx = 0usize;
                let mut probe_nodes = Vec::new();
                let mut ok = true;
                while cpos < content_end && *count < MAX_NODES {
                    let child_id = format!("{id}.{cidx}");
                    match parse_one(buf, cpos, depth + 1, &child_id, count) {
                        Some((child, next)) if next > cpos && next <= content_end => {
                            probe_nodes.push(child);
                            cpos = next;
                            cidx += 1;
                        }
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && cpos == content_end && !probe_nodes.is_empty() {
                    children = probe_nodes;
                    encapsulated = true;
                }
            }
        }
    }

    let content = &buf[pos..final_content_end];
    let (value_preview, annotation) = decode_preview(class_bits, tag_number, constructed, content, encapsulated, children.len());
    let content_hex = format_hex_compact(content, 64);

    let node = Asn1Node {
        id: id.to_owned(),
        tag_class,
        tag_name,
        tag_number,
        constructed,
        encapsulated,
        offset,
        header_len,
        content_len: final_content_len,
        value_preview,
        annotation,
        content_hex,
        children,
    };
    Some((node, final_next))
}

fn skip_tlv(buf: &[u8], offset: usize, depth: usize) -> Option<usize> {
    if offset >= buf.len() || depth > MAX_DEPTH + 8 {
        return None;
    }
    let first = buf[offset];
    let constructed = (first & 0x20) != 0;
    let mut pos = offset + 1;
    if (first & 0x1F) == 0x1F {
        loop {
            let b = *buf.get(pos)?;
            pos += 1;
            if (b & 0x80) == 0 {
                break;
            }
        }
    }
    let len_byte = *buf.get(pos)?;
    pos += 1;
    if len_byte == 0x80 {
        if !constructed {
            return None;
        }
        let mut cpos = pos;
        while cpos + 1 < buf.len() {
            if buf[cpos] == 0x00 && buf[cpos + 1] == 0x00 {
                return Some(cpos + 2);
            }
            let next = skip_tlv(buf, cpos, depth + 1)?;
            if next <= cpos {
                return None;
            }
            cpos = next;
        }
        None
    } else if (len_byte & 0x80) == 0 {
        let end = pos.checked_add(len_byte as usize)?;
        (end <= buf.len()).then_some(end)
    } else {
        let n = (len_byte & 0x7F) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..n {
            len = len.checked_shl(8)?.checked_add(*buf.get(pos)? as usize)?;
            pos += 1;
        }
        let end = pos.checked_add(len)?;
        (end <= buf.len()).then_some(end)
    }
}

fn looks_like_complete_tlv(buf: &[u8], start: usize, end: usize) -> bool {
    if start + 2 > end {
        return false;
    }
    let tag = buf[start];
    // Only descend into clearly structured Universal SEQUENCE/SET/OID/OCTET/BIT/INTEGER/UTF8/IA5 or context tags
    let class = (tag & 0xC0) >> 6;
    let num = tag & 0x1F;
    if class == 0 && !matches!(num, 1 | 2 | 3 | 4 | 5 | 6 | 10 | 12 | 16 | 17 | 19 | 22 | 23 | 24) {
        return false;
    }
    if num == 0x1F {
        return false;
    }
    let len_byte = buf[start + 1];
    let (hdr, clen) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let n = (len_byte & 0x7F) as usize;
        if n == 0 || n > 4 || start + 2 + n > end {
            return false;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | (buf[start + 2 + i] as usize);
        }
        (2 + n, l)
    };
    start
        .checked_add(hdr)
        .and_then(|v| v.checked_add(clen))
        .is_some_and(|total| total == end)
}

fn universal_tag_name(tag: u32) -> &'static str {
    match tag {
        1 => "BOOLEAN",
        2 => "INTEGER",
        3 => "BIT STRING",
        4 => "OCTET STRING",
        5 => "NULL",
        6 => "OBJECT IDENTIFIER",
        10 => "ENUMERATED",
        12 => "UTF8String",
        16 => "SEQUENCE",
        17 => "SET",
        18 => "NumericString",
        19 => "PrintableString",
        20 => "TeletexString",
        22 => "IA5String",
        23 => "UTCTime",
        24 => "GeneralizedTime",
        26 => "VisibleString",
        28 => "UniversalString",
        30 => "BMPString",
        _ => "UNIVERSAL",
    }
}

fn decode_preview(
    class_bits: u8,
    tag: u32,
    constructed: bool,
    content: &[u8],
    encapsulated: bool,
    child_count: usize,
) -> (Option<String>, Option<String>) {
    if constructed {
        return (None, Some(format!("{child_count} elem{}", if child_count == 1 { "" } else { "s" })));
    }
    if encapsulated {
        let note = if tag == 3 && !content.is_empty() {
            let bits = (content.len().saturating_sub(1) * 8).saturating_sub((content[0] as usize).min(7));
            format!("{bits} bits · encapsulates {child_count} elem{}", if child_count == 1 { "" } else { "s" })
        } else {
            format!("{} bytes · encapsulates {child_count} elem{}", content.len(), if child_count == 1 { "" } else { "s" })
        };
        return (None, Some(note));
    }

    if class_bits == 2 {
        // Implicit context tag: if ASCII printable, show string preview!
        if !content.is_empty() && content.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
            if let Ok(s) = std::str::from_utf8(content) {
                return (Some(format!("\"{s}\"")), Some(format!("{} bytes", content.len())));
            }
        }
        return (Some(format_hex_compact(content, 24)), Some(format!("{} bytes", content.len())));
    }

    if class_bits != 0 {
        return (Some(format_hex_compact(content, 24)), Some(format!("{} bytes", content.len())));
    }

    match tag {
        1 => {
            let val = content.first().copied().unwrap_or(0) != 0;
            (Some(if val { "true" } else { "false" }.to_owned()), None)
        }
        2 | 10 => {
            if content.len() <= 8 {
                let mut v: i128 = if content.first().is_some_and(|b| b & 0x80 != 0) { -1 } else { 0 };
                for &b in content {
                    v = (v << 8) | (b as i128);
                }
                (Some(format!("{v}")), Some(format!("0x{}", format_hex_plain(content, 16))))
            } else {
                let bits = (content.len() - usize::from(content.first() == Some(&0))) * 8;
                (
                    Some(format_hex_compact(content, 24)),
                    Some(format!("{bits} bits ({} bytes)", content.len())),
                )
            }
        }
        3 => {
            let unused = content.first().copied().unwrap_or(0) as usize;
            let data = content.get(1..).unwrap_or(&[]);
            let bits = (data.len() * 8).saturating_sub(unused);
            (Some(format_hex_compact(data, 20)), Some(format!("{bits} bits")))
        }
        4 => {
            if !content.is_empty() && content.len() <= 48 && content.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
                let s = std::str::from_utf8(content).unwrap_or("");
                (Some(format!("\"{s}\"")), Some(format!("{} bytes", content.len())))
            } else {
                (Some(format_hex_compact(content, 24)), Some(format!("{} bytes", content.len())))
            }
        }
        5 => (Some("NULL".to_owned()), None),
        6 => {
            let dotted = decode_oid(content);
            let name = oid::lookup(&dotted).map(|info| info.name.to_owned());
            (Some(dotted), name)
        }
        12 | 18 | 19 | 20 | 22 | 26 => {
            let s = String::from_utf8_lossy(content).into_owned();
            (Some(format!("\"{s}\"")), None)
        }
        23 | 24 => {
            let s = String::from_utf8_lossy(content).into_owned();
            (Some(format_asn1_time(tag == 23, &s)), Some(s))
        }
        30 => {
            // BMPString (UTF-16BE)
            let u16s: Vec<u16> = content.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            let s = String::from_utf16_lossy(&u16s);
            (Some(format!("\"{s}\"")), None)
        }
        _ => (Some(format_hex_compact(content, 24)), Some(format!("{} bytes", content.len()))),
    }
}

/// Decode BER/DER OID content bytes into dotted notation (e.g. `"1.2.840.113549.1.1.11"`).
///
/// Properly handles multi-byte first subidentifiers (e.g. `2.999.*` per X.690 §8.19.4)
/// and guards against integer overflow on malformed arcs.
pub fn decode_oid(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }

    let mut pos = 0usize;
    let read_subid = |pos: &mut usize| -> Option<u128> {
        let mut val = 0u128;
        let mut steps = 0usize;
        while *pos < bytes.len() {
            let b = bytes[*pos];
            *pos += 1;
            steps += 1;
            if steps > 18 {
                // Exceeds u128 capacity; skip remaining continuation bytes safely
                while *pos < bytes.len() && (bytes[*pos - 1] & 0x80) != 0 {
                    *pos += 1;
                }
                return None;
            }
            val = val.checked_shl(7)? | ((b & 0x7F) as u128);
            if (b & 0x80) == 0 {
                return Some(val);
            }
        }
        None
    };

    let Some(first_subid) = read_subid(&mut pos) else {
        return format_hex_compact(bytes, 16);
    };
    let (arc0, arc1) = if first_subid < 40 {
        (0u128, first_subid)
    } else if first_subid < 80 {
        (1u128, first_subid - 40)
    } else {
        (2u128, first_subid - 80)
    };

    let mut out = format!("{arc0}.{arc1}");
    while pos < bytes.len() {
        let Some(arc) = read_subid(&mut pos) else {
            break;
        };
        out.push('.');
        out.push_str(&arc.to_string());
    }
    out
}

fn format_asn1_time(is_utc: bool, raw: &str) -> String {
    if !raw.is_ascii() {
        return raw.to_owned();
    }
    let b = raw.as_bytes();
    if is_utc && b.len() >= 12 && b[..12].iter().all(|c| c.is_ascii_digit()) {
        let yy: u32 = raw[0..2].parse().unwrap_or(0);
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        return format!(
            "{year}-{}-{} {}:{}:{} UTC",
            &raw[2..4],
            &raw[4..6],
            &raw[6..8],
            &raw[8..10],
            &raw[10..12]
        );
    }
    if !is_utc && b.len() >= 14 && b[..14].iter().all(|c| c.is_ascii_digit()) {
        return format!(
            "{}-{}-{} {}:{}:{} UTC",
            &raw[0..4],
            &raw[4..6],
            &raw[6..8],
            &raw[8..10],
            &raw[10..12],
            &raw[12..14]
        );
    }
    raw.to_owned()
}

/// Return a sanitized copy of an ASN.1 tree with all non-OID leaf values & raw hex redacted
/// so diagnostic JSON exports never leak private key scalars, primes, or raw key bytes.
pub fn redact_asn1_tree(nodes: &[Asn1Node]) -> Vec<Asn1Node> {
    nodes.iter().map(redact_asn1_node).collect()
}

fn redact_asn1_node(node: &Asn1Node) -> Asn1Node {
    let is_safe_tag = node.constructed
        || (node.tag_class == "UNIVERSAL" && matches!(node.tag_number, 1 | 5 | 6));
    let value_preview = if is_safe_tag || node.encapsulated {
        node.value_preview.clone()
    } else {
        node.value_preview.as_ref().map(|_| "[REDACTED]".to_owned())
    };
    let content_hex = if node.tag_class == "UNIVERSAL" && node.tag_number == 6 {
        node.content_hex.clone()
    } else if node.content_hex.is_empty() {
        String::new()
    } else {
        "[REDACTED]".to_owned()
    };
    let annotation = if is_safe_tag || node.encapsulated {
        node.annotation.clone()
    } else if node.annotation.as_deref().is_some_and(|a| a.starts_with("0x")) {
        Some("[REDACTED]".to_owned())
    } else {
        node.annotation.clone()
    };
    Asn1Node {
        id: node.id.clone(),
        tag_class: node.tag_class.clone(),
        tag_name: node.tag_name.clone(),
        tag_number: node.tag_number,
        constructed: node.constructed,
        encapsulated: node.encapsulated,
        offset: node.offset,
        header_len: node.header_len,
        content_len: node.content_len,
        value_preview,
        annotation,
        content_hex,
        children: redact_asn1_tree(&node.children),
    }
}

pub fn format_hex_compact(bytes: &[u8], max_bytes: usize) -> String {
    let take = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(take * 3 + 4);
    for (i, &b) in bytes[..take].iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02X}");
    }
    if bytes.len() > max_bytes {
        out.push_str("...");
    }
    out
}

pub fn format_hex_plain(bytes: &[u8], max_bytes: usize) -> String {
    let take = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(take * 2 + 3);
    for &b in &bytes[..take] {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02X}");
    }
    if bytes.len() > max_bytes {
        out.push_str("...");
    }
    out
}

/// Format a canonical hex + ASCII dump of arbitrary bytes.
pub fn format_hex_dump(bytes: &[u8], max_lines: usize) -> Vec<HexLine> {
    let mut lines = Vec::new();
    for (idx, chunk) in bytes.chunks(16).take(max_lines).enumerate() {
        let offset = idx * 16;
        let mut hex = String::with_capacity(50);
        let mut ascii = String::with_capacity(16);
        for i in 0..16 {
            if i == 8 {
                hex.push(' ');
            }
            if let Some(&b) = chunk.get(i) {
                use std::fmt::Write;
                let _ = write!(&mut hex, "{b:02x} ");
                ascii.push(if (0x20..=0x7E).contains(&b) { b as char } else { '.' });
            } else {
                hex.push_str("   ");
            }
        }
        lines.push(HexLine { offset: format!("{offset:08x}"), hex, ascii });
    }
    lines
}

#[derive(Debug, Clone, Serialize)]
pub struct HexLine {
    pub offset: String,
    pub hex: String,
    pub ascii: String,
}
