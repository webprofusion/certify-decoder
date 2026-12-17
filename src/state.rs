//! Application state and state transitions for Certify Decoder.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

use rune::{TextEdit, Tx};

use crate::decoder::chain::reorder_blocks_leaf_to_root;
use crate::decoder::pem::encode_pem;
use crate::decoder::samples::SamplePreset;
use crate::decoder::{BlockPayload, DecodedBlock, Document};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectorTab {
    Overview,
    Chain,
    Asn1,
    Hex,
}

impl InspectorTab {
    #[cfg(test)]
    pub const ALL: [InspectorTab; 4] = [
        InspectorTab::Overview,
        InspectorTab::Chain,
        InspectorTab::Asn1,
        InspectorTab::Hex,
    ];

    pub fn index(self) -> usize {
        match self {
            InspectorTab::Overview => 0,
            InspectorTab::Chain => 1,
            InspectorTab::Asn1 => 2,
            InspectorTab::Hex => 3,
        }
    }

    pub fn from_index(i: usize) -> Self {
        match i {
            1 => InspectorTab::Chain,
            2 => InspectorTab::Asn1,
            3 => InspectorTab::Hex,
            _ => InspectorTab::Overview,
        }
    }
}

pub struct AppState {
    /// Editable PEM source text on the left pane.
    pub editor: TextEdit,
    /// Parsed PEM/DER document (blocks + chain analysis).
    pub doc: Document,
    /// Currently selected PEM block index (0-based).
    pub selected_block: usize,
    /// Active inspector view tab on the right pane.
    pub tab: InspectorTab,
    /// Active sample preset (None if user opened a file or edited text).
    pub active_sample: Option<SamplePreset>,
    /// Left/right split pane ratio.
    pub split_ratio: f32,
    /// Dark mode toggle (default: true).
    pub dark: bool,
    /// Word wrap in PEM editor.
    pub wrap_pem: bool,
    /// Reveal sensitive private key scalars (masked by default).
    pub reveal_secrets: bool,
    /// Expanded X.509 extension indices (by OID string) for the selected block.
    pub expanded_exts: BTreeSet<String>,
    /// Collapsed ASN.1 tree node IDs (default: top 3 levels expanded, deeper collapsed).
    pub expanded_asn1: BTreeSet<String>,
    /// Selected ASN.1 node ID for bottom detail bar.
    pub selected_asn1: Option<String>,
    /// Whether an OS file drag is hovering over the window.
    pub drag_over: bool,
    /// Floating status toast message + expiry time.
    pub toast: Option<(String, Instant)>,
    /// Generation counter for syntax highlight cache invalidation.
    pub doc_rev: u64,
}

impl AppState {
    pub fn new_with_sample(preset: SamplePreset) -> Self {
        let text = preset.build();
        let doc = Document::parse_text(preset.filename(), &text, false);
        let mut editor = TextEdit::new(text);
        editor.set_caret(0);
        let mut state = Self {
            editor,
            doc,
            selected_block: 0,
            tab: InspectorTab::Overview,
            active_sample: Some(preset),
            split_ratio: 0.41,
            dark: true,
            wrap_pem: false,
            reveal_secrets: false,
            expanded_exts: BTreeSet::new(),
            expanded_asn1: BTreeSet::new(),
            selected_asn1: None,
            drag_over: false,
            toast: None,
            doc_rev: 1,
        };
        state.init_default_expansions();
        state
    }

    pub fn load_sample(&mut self, preset: SamplePreset) {
        let text = preset.build();
        self.editor = TextEdit::new(&text);
        self.editor.set_caret(0);
        self.doc = Document::parse_text(preset.filename(), &text, false);
        self.active_sample = Some(preset);
        self.selected_block = 0;
        self.reveal_secrets = false;
        self.doc_rev = self.doc_rev.wrapping_add(1);
        self.init_default_expansions();
        self.notify(format!("Loaded sample: {}", preset.name()));
    }

    pub fn load_file_path(&mut self, path: &Path) {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("certificate.pem")
            .to_owned();
        match std::fs::read(path) {
            Ok(bytes) => {
                let (text, doc) = Document::from_file_bytes(&name, &bytes);
                let count = doc.blocks.len();
                let was_der = doc.imported_from_der;
                self.editor = TextEdit::new(&text);
                self.editor.set_caret(0);
                self.doc = doc;
                self.active_sample = None;
                self.selected_block = 0;
                self.reveal_secrets = false;
                self.doc_rev = self.doc_rev.wrapping_add(1);
                self.init_default_expansions();
                if was_der {
                    self.notify(format!("Decoded binary DER `{name}` → canonical PEM"));
                } else {
                    self.notify(format!(
                        "Loaded `{name}` ({count} block{})",
                        if count == 1 { "" } else { "s" }
                    ));
                }
            }
            Err(e) => {
                self.notify(format!("Failed to read `{name}`: {e}"));
            }
        }
    }

    pub fn load_multiple_files(&mut self, paths: &[std::path::PathBuf]) {
        if paths.is_empty() {
            return;
        }
        if paths.len() == 1 {
            self.load_file_path(&paths[0]);
            return;
        }
        let mut combined = String::new();
        let mut loaded = 0usize;
        for path in paths {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
            if let Ok(bytes) = std::fs::read(path) {
                let (text, _) = Document::from_file_bytes(name, &bytes);
                if !combined.is_empty() {
                    combined.push('\n');
                }
                combined.push_str("# Source: ");
                combined.push_str(name);
                combined.push('\n');
                combined.push_str(text.trim_end());
                combined.push('\n');
                loaded += 1;
            }
        }
        if loaded > 0 {
            let title = format!("{loaded} files combined");
            self.editor = TextEdit::new(&combined);
            self.editor.set_caret(0);
            self.doc = Document::parse_text(title, &combined, false);
            self.active_sample = None;
            self.selected_block = 0;
            self.reveal_secrets = false;
            self.doc_rev = self.doc_rev.wrapping_add(1);
            self.init_default_expansions();
            self.notify(format!("Combined {loaded} files ({} blocks)", self.doc.blocks.len()));
        }
    }

    pub fn reparse_editor(&mut self) {
        let name = if self.active_sample.is_some() {
            "Edited PEM".to_owned()
        } else {
            self.doc.source_name.clone()
        };
        self.active_sample = None;
        self.doc = Document::parse_text(name, &self.editor.text, false);
        if self.selected_block >= self.doc.blocks.len() {
            self.selected_block = self.doc.blocks.len().saturating_sub(1);
        }
        self.doc_rev = self.doc_rev.wrapping_add(1);
        self.init_asn1_defaults();
    }

    pub fn sync_selection_from_caret(&mut self) {
        let caret = self.editor.focus.min(self.editor.text.len());
        if let Some(idx) = self.doc.block_at_byte(caret)
            && idx != self.selected_block
        {
            self.selected_block = idx;
            self.reveal_secrets = false;
            self.init_default_expansions();
        }
    }

    pub fn select_block(&mut self, idx: usize) {
        if idx < self.doc.blocks.len() {
            self.selected_block = idx;
            self.reveal_secrets = false;
            let start = self.doc.blocks[idx].byte_range.start.min(self.editor.text.len());
            self.editor.set_caret(start);
            self.init_default_expansions();
        }
    }

    pub fn current_block(&self) -> Option<&DecodedBlock> {
        self.doc.blocks.get(self.selected_block)
    }

    pub fn reorder_chain(&mut self) {
        if self.doc.blocks.len() < 2 {
            return;
        }
        let reordered = reorder_blocks_leaf_to_root(&self.doc.blocks, &self.doc.chain);
        self.editor = TextEdit::new(&reordered);
        self.editor.set_caret(0);
        self.doc = Document::parse_text(self.doc.source_name.clone(), &reordered, false);
        self.selected_block = 0;
        self.doc_rev = self.doc_rev.wrapping_add(1);
        self.init_default_expansions();
        self.notify("Reordered chain: Leaf → Intermediate → Root");
    }

    pub fn extract_cms_certs(&mut self) {
        let Some(blk) = self.current_block() else { return };
        let BlockPayload::Cms(cms) = &blk.payload else { return };
        if cms.embedded_certs.is_empty() {
            return;
        }
        let mut pem = String::new();
        for (i, c) in cms.embedded_certs.iter().enumerate() {
            if i > 0 {
                pem.push('\n');
            }
            pem.push_str(&format!("# Extracted Cert #{}: {}\n", i + 1, c.common_name));
            pem.push_str(&encode_pem("CERTIFICATE", &c.raw_der));
        }
        let count = cms.embedded_certs.len();
        self.editor = TextEdit::new(&pem);
        self.editor.set_caret(0);
        self.doc = Document::parse_text(format!("Extracted {count} certs"), &pem, false);
        self.active_sample = None;
        self.selected_block = 0;
        self.doc_rev = self.doc_rev.wrapping_add(1);
        self.init_default_expansions();
        self.notify(format!("Extracted {count} certificate(s) to PEM"));
    }

    pub fn clear_editor(&mut self) {
        self.editor = TextEdit::new("");
        self.doc = Document::parse_text("Untitled.pem", "", false);
        self.active_sample = None;
        self.selected_block = 0;
        self.doc_rev = self.doc_rev.wrapping_add(1);
        self.notify("Cleared editor — paste PEM or drop any cert/key/DER file");
    }

    pub fn copy_text(&mut self, tx: &mut Tx, label: &str, value: impl Into<String>) {
        tx.copy(value);
        self.notify(format!("Copied {label}"));
    }

    pub fn copy_secret_text(&mut self, tx: &mut Tx, label: &str, value: impl Into<String>) {
        tx.copy_secret(value, Duration::from_secs(30));
        self.notify(format!("Copied {label} (auto-clears in 30s)"));
    }

    pub fn notify(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now() + Duration::from_secs(4)));
    }

    pub fn active_toast(&self) -> Option<&str> {
        self.toast.as_ref().and_then(|(msg, exp)| {
            if Instant::now() < *exp { Some(msg.as_str()) } else { None }
        })
    }

    pub fn toggle_ext(&mut self, oid: &str) {
        if !self.expanded_exts.remove(oid) {
            self.expanded_exts.insert(oid.to_owned());
        }
    }

    pub fn toggle_asn1(&mut self, id: &str) {
        if !self.expanded_asn1.remove(id) {
            self.expanded_asn1.insert(id.to_owned());
        }
    }

    pub fn expand_all_asn1(&mut self) {
        self.expanded_asn1.clear();
        if let Some(blk) = self.doc.blocks.get(self.selected_block) {
            fn walk(nodes: &[crate::decoder::asn1::Asn1Node], set: &mut BTreeSet<String>) {
                for n in nodes {
                    if !n.children.is_empty() {
                        set.insert(n.id.clone());
                        walk(&n.children, set);
                    }
                }
            }
            walk(&blk.asn1_tree, &mut self.expanded_asn1);
        }
    }

    pub fn collapse_asn1(&mut self) {
        self.expanded_asn1.clear();
        if let Some(blk) = self.doc.blocks.get(self.selected_block) {
            for n in &blk.asn1_tree {
                self.expanded_asn1.insert(n.id.clone());
            }
        }
    }

    fn init_default_expansions(&mut self) {
        self.expanded_exts.clear();
        // Expand high-signal extensions by default (SAN, KeyUsage, EKU, BasicConstraints, AIA, SCT)
        for oid in [
            "2.5.29.17",
            "2.5.29.19",
            "2.5.29.15",
            "2.5.29.37",
            "1.3.6.1.5.5.7.1.1",
            "1.3.6.1.4.1.11129.2.4.2",
        ] {
            self.expanded_exts.insert(oid.to_owned());
        }
        self.init_asn1_defaults();
    }

    fn init_asn1_defaults(&mut self) {
        self.expanded_asn1.clear();
        self.selected_asn1 = None;
        if let Some(blk) = self.doc.blocks.get(self.selected_block) {
            fn walk_depth(
                nodes: &[crate::decoder::asn1::Asn1Node],
                depth: usize,
                set: &mut BTreeSet<String>,
            ) {
                if depth >= 3 {
                    return;
                }
                for n in nodes {
                    if !n.children.is_empty() {
                        set.insert(n.id.clone());
                        walk_depth(&n.children, depth + 1, set);
                    }
                }
            }
            walk_depth(&blk.asn1_tree, 0, &mut self.expanded_asn1);
            if let Some(first) = blk.asn1_tree.first() {
                self.selected_asn1 = Some(first.id.clone());
            }
        }
    }
}
