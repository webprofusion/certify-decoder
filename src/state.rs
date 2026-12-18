//! Application state and state transitions for Certify Decoder.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rune::{Latest, TextEdit, Tx};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::decoder::chain::reorder_blocks_leaf_to_root;
use crate::decoder::pem::encode_pem;
use crate::decoder::pfx::{DecodedPfx, decode_pfx, looks_like_pfx, sanitize_pem_comment};
use crate::decoder::samples::SamplePreset;
use crate::decoder::{BlockPayload, DecodedBlock, Document, ValidationProfile};
use crate::updater::{APP_VERSION, UpdateCheckOutcome, UpdateStatus};

/// Maximum single file size accepted by file open / drag-and-drop (32 MiB).
pub const MAX_INPUT_FILE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPreferences {
    #[serde(default = "default_true")]
    pub auto_update_check: bool,
}

fn default_true() -> bool {
    true
}

impl Default for UserPreferences {
    fn default() -> Self {
        Self {
            auto_update_check: true,
        }
    }
}

fn preferences_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .map(|p| p.join("CertifyDecoder").join("settings.json"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|p| p.join("Library").join("Application Support").join("CertifyDecoder").join("settings.json"))
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|p| p.join("certify-decoder").join("settings.json"))
    }
}

pub fn load_user_preferences() -> UserPreferences {
    let Some(path) = preferences_path() else {
        return UserPreferences::default();
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return UserPreferences::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_user_preferences(prefs: &UserPreferences) {
    let Some(path) = preferences_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(prefs) {
        let _ = std::fs::write(path, json);
    }
}

/// Write a file cleanly, restricting Unix permissions to `0600` when saving secret key material.
pub fn write_file_secure(path: &Path, bytes: &[u8], is_secret: bool) -> std::io::Result<()> {
    #[cfg(unix)]
    if is_secret {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(bytes)?;
        return Ok(());
    }
    let _ = is_secret;
    std::fs::write(path, bytes)
}

fn read_file_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{e}"))?;
    if meta.len() > MAX_INPUT_FILE_BYTES {
        return Err(format!(
            "file exceeds {} MiB safety limit ({} bytes)",
            MAX_INPUT_FILE_BYTES / (1024 * 1024),
            meta.len()
        ));
    }
    std::fs::read(path).map_err(|e| format!("{e}"))
}

/// Derive a safe `.pem` export filename from any source name so exporting PEM
/// never defaults to overwriting an encrypted `.pfx` / `.p12` or binary `.der` container.
pub fn derive_pem_export_filename(source_name: &str, certs_only_suffix: bool) -> String {
    let base = Path::new(source_name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("certificate");
    let stem = Path::new(base)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("certificate");
    let clean_stem: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches(['-', '.'])
        .to_owned();
    let stem_final = if clean_stem.is_empty() {
        "certificate".to_owned()
    } else {
        clean_stem
    };
    if certs_only_suffix {
        format!("{stem_final}-certs.pem")
    } else {
        format!("{stem_final}.pem")
    }
}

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

/// Active PKCS#12 / PFX container session (keeps raw PFX bytes & unlock state
/// so users can enter a password, inspect the raw container, or view extracted PEM
/// without losing edits or reverting Certs-Only selection).
pub struct PfxSession {
    pub source_name: String,
    pub raw_bytes: Vec<u8>,
    pub decoded: DecodedPfx,
    pub viewing_raw: bool,
    pub include_private_keys: bool,
    pub extracted_pem: Option<String>,
    pub prompt_open: bool,
    pub password_input: TextEdit,
    pub show_password: bool,
    pub error: Option<String>,
}

pub struct AppState {
    /// Editable PEM source text on the left pane.
    pub editor: TextEdit,
    /// Parsed PEM/DER document (blocks + chain analysis).
    pub doc: Document,
    /// Active certificate validation profile (Public TLS vs Private PKI).
    pub validation_profile: ValidationProfile,
    /// Whether GitHub release checks run automatically on startup (default: true).
    pub auto_update_check: bool,
    /// Currently selected PEM block index (0-based).
    pub selected_block: usize,
    /// Active inspector view tab on the right pane.
    pub tab: InspectorTab,
    /// Active sample preset (None if user opened a file or edited text).
    pub active_sample: Option<SamplePreset>,
    /// Active PKCS#12 / PFX file session, if a `.pfx` / `.p12` was loaded.
    pub pfx_session: Option<PfxSession>,
    /// Inline password input for pasted `-----BEGIN PKCS12-----` blocks.
    pub inline_pfx_password: TextEdit,
    /// Toggle password visibility for pasted `-----BEGIN PKCS12-----` blocks.
    pub inline_pfx_show_password: bool,
    /// Inline unlock error for pasted `-----BEGIN PKCS12-----` blocks.
    pub inline_pfx_error: Option<String>,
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
    /// GitHub release update check state.
    pub update_status: UpdateStatus,
    /// Whether the Update Available / Release Info modal dialog is open.
    pub update_dialog_open: bool,
    /// Background worker channel for non-blocking GitHub release checks.
    pub update_latest: Latest<(bool, Result<UpdateCheckOutcome, String>)>,
    /// Generation counter for syntax highlight cache invalidation.
    pub doc_rev: u64,
}

impl AppState {
    pub fn new_with_sample(preset: SamplePreset) -> Self {
        let text = preset.build();
        let validation_profile = ValidationProfile::PublicTls;
        let doc = Document::parse_text_with_profile(preset.filename(), &text, false, validation_profile);
        let mut editor = TextEdit::new(text);
        editor.set_caret(0);
        let mut state = Self {
            editor,
            doc,
            validation_profile,
            auto_update_check: true,
            selected_block: 0,
            tab: InspectorTab::Overview,
            active_sample: Some(preset),
            pfx_session: None,
            inline_pfx_password: TextEdit::default(),
            inline_pfx_show_password: false,
            inline_pfx_error: None,
            split_ratio: 0.41,
            dark: true,
            wrap_pem: false,
            reveal_secrets: false,
            expanded_exts: BTreeSet::new(),
            expanded_asn1: BTreeSet::new(),
            selected_asn1: None,
            drag_over: false,
            toast: None,
            update_status: UpdateStatus::Idle,
            update_dialog_open: false,
            update_latest: Latest::default(),
            doc_rev: 1,
        };
        state.init_default_expansions();
        state
    }

    pub fn set_validation_profile(&mut self, profile: ValidationProfile) {
        if self.validation_profile == profile {
            return;
        }
        self.validation_profile = profile;
        let name = self.doc.source_name.clone();
        let imported = self.doc.imported_from_der;
        self.doc = Document::parse_text_with_profile(name, &self.editor.text, imported, profile);
        // Preserve unlocked DecodedPfx payload if currently viewing raw PFX container
        if let Some(session) = &self.pfx_session
            && session.viewing_raw
            && let Some(blk) = self.doc.blocks.first_mut()
        {
            blk.payload = BlockPayload::Pfx(Box::new(session.decoded.clone()));
        }
        if self.selected_block >= self.doc.blocks.len() {
            self.selected_block = self.doc.blocks.len().saturating_sub(1);
        }
        self.doc_rev = self.doc_rev.wrapping_add(1);
        self.notify(format!("Validation profile: {}", profile.label()));
    }

    pub fn toggle_validation_profile(&mut self) {
        let next = match self.validation_profile {
            ValidationProfile::PublicTls => ValidationProfile::PrivatePki,
            ValidationProfile::PrivatePki => ValidationProfile::PublicTls,
        };
        self.set_validation_profile(next);
    }

    pub fn set_auto_update_check(&mut self, enabled: bool) {
        self.auto_update_check = enabled;
        save_user_preferences(&UserPreferences {
            auto_update_check: enabled,
        });
        self.notify(if enabled {
            "Automatic startup update checks enabled"
        } else {
            "Automatic startup update checks disabled"
        });
    }

    /// Suggested filename for `Save PEM` that always uses a `.pem` extension distinct
    /// from any original `.pfx`/`.p12`/`.der` source container.
    pub fn suggested_pem_export_name(&self) -> String {
        let certs_only = self
            .pfx_session
            .as_ref()
            .is_some_and(|p| p.decoded.unlocked && !p.viewing_raw && !p.include_private_keys);
        derive_pem_export_filename(&self.doc.source_name, certs_only)
    }

    pub fn load_sample(&mut self, preset: SamplePreset) {
        let text = preset.build();
        self.editor = TextEdit::new(&text);
        self.editor.set_caret(0);
        self.doc = Document::parse_text_with_profile(preset.filename(), &text, false, self.validation_profile);
        self.active_sample = Some(preset);
        self.pfx_session = None;
        self.inline_pfx_error = None;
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
        match read_file_bounded(path) {
            Ok(bytes) => {
                if looks_like_pfx(&bytes) {
                    self.load_pfx_bytes(name, bytes);
                    return;
                }
                let (text, doc) = Document::from_file_bytes_with_profile(&name, &bytes, self.validation_profile);
                let count = doc.blocks.len();
                let was_der = doc.imported_from_der;
                self.editor = TextEdit::new(&text);
                self.editor.set_caret(0);
                self.doc = doc;
                self.active_sample = None;
                self.pfx_session = None;
                self.inline_pfx_error = None;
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

    pub fn load_pfx_bytes(&mut self, name: String, bytes: Vec<u8>) {
        let safe_name = sanitize_pem_comment(&name);
        match decode_pfx(&bytes, None) {
            Ok(decoded) => {
                let has_items = !decoded.certs.is_empty()
                    || !decoded.keys.is_empty()
                    || !decoded.crls.is_empty();
                let summary = decoded.summary_badge();
                let mac_label = decoded.mac_status.label();

                if decoded.unlocked && has_items {
                    let pem = format!(
                        "# Unlocked from PKCS#12 / PFX ({safe_name}, {} bytes · {mac_label})\n{}",
                        bytes.len(),
                        decoded.to_pem_bundle(true)
                    );
                    self.editor = TextEdit::new(&pem);
                    self.editor.set_caret(0);
                    self.doc = Document::parse_text_with_profile(&name, &pem, true, self.validation_profile);
                    self.active_sample = None;
                    self.selected_block = 0;
                    self.reveal_secrets = false;
                    self.doc_rev = self.doc_rev.wrapping_add(1);
                    self.init_default_expansions();
                    self.pfx_session = Some(PfxSession {
                        source_name: name.clone(),
                        raw_bytes: bytes,
                        decoded,
                        viewing_raw: false,
                        include_private_keys: true,
                        extracted_pem: Some(pem),
                        prompt_open: false,
                        password_input: TextEdit::default(),
                        show_password: false,
                        error: None,
                    });
                    self.notify(format!("Unlocked PFX `{name}` ({summary} · {mac_label})"));
                } else {
                    let needs_pw = decoded.password_required;
                    let pem_text = format!(
                        "# Binary PKCS#12 / PFX ({safe_name}, {} bytes)\n{}",
                        bytes.len(),
                        encode_pem("PKCS12", &bytes)
                    );
                    self.editor = TextEdit::new(&pem_text);
                    self.editor.set_caret(0);
                    self.doc = Document::parse_text_with_profile(&name, &pem_text, true, self.validation_profile);
                    self.active_sample = None;
                    self.selected_block = 0;
                    self.reveal_secrets = false;
                    self.doc_rev = self.doc_rev.wrapping_add(1);
                    self.init_default_expansions();
                    self.pfx_session = Some(PfxSession {
                        source_name: name.clone(),
                        raw_bytes: bytes,
                        decoded,
                        viewing_raw: true,
                        include_private_keys: true,
                        extracted_pem: None,
                        prompt_open: needs_pw,
                        password_input: TextEdit::default(),
                        show_password: false,
                        error: None,
                    });
                    if needs_pw {
                        self.notify(format!("`{name}` is password-protected — enter PFX password to unlock"));
                    } else {
                        self.notify(format!("Loaded PFX container `{name}`"));
                    }
                }
            }
            Err(e) => {
                self.notify(format!("Failed to parse PFX `{name}`: {e}"));
            }
        }
    }

    pub fn submit_pfx_password(&mut self) {
        if let Some(session) = &mut self.pfx_session {
            let pw = Zeroizing::new(session.password_input.text.clone());
            match decode_pfx(&session.raw_bytes, Some(pw.as_str())) {
                Ok(unlocked) => {
                    let name = session.source_name.clone();
                    let safe_name = sanitize_pem_comment(&name);
                    let raw_len = session.raw_bytes.len();
                    let summary = unlocked.summary_badge();
                    let mac_label = unlocked.mac_status.label();
                    let pem = format!(
                        "# Unlocked from PKCS#12 / PFX ({safe_name}, {raw_len} bytes · {mac_label})\n{}",
                        unlocked.to_pem_bundle(true)
                    );
                    session.decoded = unlocked;
                    session.viewing_raw = false;
                    session.include_private_keys = true;
                    session.extracted_pem = Some(pem.clone());
                    session.prompt_open = false;
                    session.password_input = TextEdit::default();
                    session.show_password = false;
                    session.error = None;

                    self.editor = TextEdit::new(&pem);
                    self.editor.set_caret(0);
                    self.doc = Document::parse_text_with_profile(&name, &pem, true, self.validation_profile);
                    self.active_sample = None;
                    self.selected_block = 0;
                    self.reveal_secrets = false;
                    self.doc_rev = self.doc_rev.wrapping_add(1);
                    self.init_default_expansions();
                    self.notify(format!("Unlocked PFX `{name}` ({summary} · {mac_label})"));
                }
                Err(err) => {
                    session.error = Some(err);
                }
            }
            return;
        }

        // Fallback: user pasted a `-----BEGIN PKCS12-----` block directly in the PEM editor!
        let Some(blk_der) = self
            .current_block()
            .filter(|b| matches!(b.payload, BlockPayload::Pfx(_)))
            .map(|b| b.der.clone())
        else {
            return;
        };
        let pw = Zeroizing::new(self.inline_pfx_password.text.clone());
        match decode_pfx(&blk_der, Some(pw.as_str())) {
            Ok(unlocked) => {
                let name = self.doc.source_name.clone();
                let safe_name = sanitize_pem_comment(&name);
                let summary = unlocked.summary_badge();
                let mac_label = unlocked.mac_status.label();
                let pem = format!(
                    "# Unlocked from PKCS#12 / PFX ({safe_name}, {} bytes · {mac_label})\n{}",
                    blk_der.len(),
                    unlocked.to_pem_bundle(true)
                );
                self.inline_pfx_password = TextEdit::default();
                self.inline_pfx_show_password = false;
                self.inline_pfx_error = None;
                self.pfx_session = Some(PfxSession {
                    source_name: name.clone(),
                    raw_bytes: blk_der,
                    decoded: unlocked,
                    viewing_raw: false,
                    include_private_keys: true,
                    extracted_pem: Some(pem.clone()),
                    prompt_open: false,
                    password_input: TextEdit::default(),
                    show_password: false,
                    error: None,
                });
                self.editor = TextEdit::new(&pem);
                self.editor.set_caret(0);
                self.doc = Document::parse_text_with_profile(&name, &pem, true, self.validation_profile);
                self.active_sample = None;
                self.selected_block = 0;
                self.reveal_secrets = false;
                self.doc_rev = self.doc_rev.wrapping_add(1);
                self.init_default_expansions();
                self.notify(format!("Unlocked PFX ({summary} · {mac_label})"));
            }
            Err(err) => {
                self.inline_pfx_error = Some(err);
            }
        }
    }

    pub fn dismiss_pfx_prompt(&mut self) {
        if let Some(session) = &mut self.pfx_session {
            session.prompt_open = false;
        }
    }

    pub fn extract_pfx_to_pem(&mut self, include_private_keys: bool) {
        if let Some(session) = &mut self.pfx_session {
            if !session.decoded.unlocked {
                session.prompt_open = true;
                return;
            }
            let name = session.source_name.clone();
            let safe_name = sanitize_pem_comment(&name);
            let raw_len = session.raw_bytes.len();
            let mac_label = session.decoded.mac_status.label();
            let pem = format!(
                "# Unlocked from PKCS#12 / PFX ({safe_name}, {raw_len} bytes · {mac_label})\n{}",
                session.decoded.to_pem_bundle(include_private_keys)
            );
            session.viewing_raw = false;
            session.include_private_keys = include_private_keys;
            session.extracted_pem = Some(pem.clone());
            self.editor = TextEdit::new(&pem);
            self.editor.set_caret(0);
            self.doc = Document::parse_text_with_profile(&name, &pem, true, self.validation_profile);
            self.selected_block = 0;
            self.reveal_secrets = false;
            self.doc_rev = self.doc_rev.wrapping_add(1);
            self.init_default_expansions();
            let label = if include_private_keys {
                "certificates & private keys"
            } else {
                "certificates only"
            };
            self.notify(format!("Extracted PFX {label} to PEM"));
            return;
        }

        let Some(pem) = self.current_block().and_then(|b| match &b.payload {
            BlockPayload::Pfx(p) if p.unlocked => Some(p.to_pem_bundle(include_private_keys)),
            _ => None,
        }) else {
            return;
        };
        let name = self.doc.source_name.clone();
        self.editor = TextEdit::new(&pem);
        self.editor.set_caret(0);
        self.doc = Document::parse_text_with_profile(name, &pem, true, self.validation_profile);
        self.active_sample = None;
        self.selected_block = 0;
        self.reveal_secrets = false;
        self.doc_rev = self.doc_rev.wrapping_add(1);
        self.init_default_expansions();
        self.notify("Extracted PFX items to PEM");
    }

    pub fn toggle_pfx_raw_view(&mut self) {
        let Some(session) = &mut self.pfx_session else { return };
        if session.viewing_raw {
            if session.decoded.unlocked {
                // Preserve edited PEM and Certs-Only selection instead of unconditionally
                // rebuilding with private keys included!
                if let Some(saved_pem) = session.extracted_pem.clone() {
                    let name = session.source_name.clone();
                    session.viewing_raw = false;
                    self.editor = TextEdit::new(&saved_pem);
                    self.editor.set_caret(0);
                    self.doc = Document::parse_text_with_profile(&name, &saved_pem, true, self.validation_profile);
                    self.selected_block = 0;
                    self.reveal_secrets = false;
                    self.doc_rev = self.doc_rev.wrapping_add(1);
                    self.init_default_expansions();
                } else {
                    let include_keys = session.include_private_keys;
                    self.extract_pfx_to_pem(include_keys);
                }
            } else {
                session.prompt_open = true;
            }
        } else {
            // Snapshot current extracted PEM editor buffer before switching to raw container view
            session.extracted_pem = Some(self.editor.text.clone());
            let name = session.source_name.clone();
            let safe_name = sanitize_pem_comment(&name);
            let pem_text = format!(
                "# Binary PKCS#12 / PFX ({safe_name}, {} bytes)\n{}",
                session.raw_bytes.len(),
                encode_pem("PKCS12", &session.raw_bytes)
            );
            session.viewing_raw = true;
            let mut doc = Document::parse_text_with_profile(&name, &pem_text, true, self.validation_profile);
            // Preserve the unlocked DecodedPfx payload inside block 0 so the container inspector shows all decrypted bags!
            if let Some(blk) = doc.blocks.first_mut() {
                blk.payload = BlockPayload::Pfx(Box::new(session.decoded.clone()));
            }
            self.editor = TextEdit::new(&pem_text);
            self.editor.set_caret(0);
            self.doc = doc;
            self.selected_block = 0;
            self.reveal_secrets = false;
            self.doc_rev = self.doc_rev.wrapping_add(1);
            self.init_default_expansions();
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
        let mut failed = 0usize;
        for path in paths {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
            match read_file_bounded(path) {
                Ok(bytes) => {
                    let (text, _) =
                        Document::from_file_bytes_with_profile(name, &bytes, self.validation_profile);
                    if !combined.is_empty() {
                        combined.push('\n');
                    }
                    combined.push_str("# Source: ");
                    combined.push_str(&sanitize_pem_comment(name));
                    combined.push('\n');
                    combined.push_str(text.trim_end());
                    combined.push('\n');
                    loaded += 1;
                }
                Err(_) => {
                    failed += 1;
                }
            }
        }
        if loaded > 0 {
            let title = format!("{loaded} files combined");
            self.editor = TextEdit::new(&combined);
            self.editor.set_caret(0);
            self.doc = Document::parse_text_with_profile(title, &combined, false, self.validation_profile);
            self.active_sample = None;
            self.pfx_session = None;
            self.inline_pfx_error = None;
            self.selected_block = 0;
            self.reveal_secrets = false;
            self.doc_rev = self.doc_rev.wrapping_add(1);
            self.init_default_expansions();
            if failed > 0 {
                self.notify(format!(
                    "Combined {loaded} files ({} blocks · {failed} skipped)",
                    self.doc.blocks.len()
                ));
            } else {
                self.notify(format!("Combined {loaded} files ({} blocks)", self.doc.blocks.len()));
            }
        } else if failed > 0 {
            self.notify(format!("Failed to read {failed} file(s)"));
        }
    }

    pub fn reparse_editor(&mut self) {
        let name = if self.active_sample.is_some() {
            "Edited PEM".to_owned()
        } else {
            self.doc.source_name.clone()
        };
        self.active_sample = None;
        self.reveal_secrets = false;
        if let Some(session) = &mut self.pfx_session {
            if session.viewing_raw {
                // User edited away from the raw PKCS#12 container view — drop stale session.
                self.pfx_session = None;
            } else {
                // Keep edited extracted PEM synced so toggling views preserves edits!
                session.extracted_pem = Some(self.editor.text.clone());
            }
        }
        self.doc = Document::parse_text_with_profile(name, &self.editor.text, false, self.validation_profile);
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
        if self.doc.chain.links.len() < 2 {
            return;
        }
        let reordered =
            reorder_blocks_leaf_to_root(&self.editor.text, &self.doc.blocks, &self.doc.chain);
        self.editor = TextEdit::new(&reordered);
        self.editor.set_caret(0);
        if let Some(session) = &mut self.pfx_session
            && !session.viewing_raw
        {
            session.extracted_pem = Some(reordered.clone());
        }
        self.doc = Document::parse_text_with_profile(
            self.doc.source_name.clone(),
            &reordered,
            self.doc.imported_from_der,
            self.validation_profile,
        );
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
            pem.push_str(&format!(
                "# Extracted Cert #{}: {}\n",
                i + 1,
                sanitize_pem_comment(&c.common_name)
            ));
            pem.push_str(&encode_pem("CERTIFICATE", &c.raw_der));
        }
        let count = cms.embedded_certs.len();
        self.editor = TextEdit::new(&pem);
        self.editor.set_caret(0);
        self.doc = Document::parse_text_with_profile(
            format!("Extracted {count} certs"),
            &pem,
            false,
            self.validation_profile,
        );
        self.active_sample = None;
        self.pfx_session = None;
        self.selected_block = 0;
        self.reveal_secrets = false;
        self.doc_rev = self.doc_rev.wrapping_add(1);
        self.init_default_expansions();
        self.notify(format!("Extracted {count} certificate(s) to PEM"));
    }

    pub fn clear_editor(&mut self) {
        self.editor = TextEdit::new("");
        self.doc = Document::parse_text_with_profile("Untitled.pem", "", false, self.validation_profile);
        self.active_sample = None;
        self.pfx_session = None;
        self.inline_pfx_password = TextEdit::default();
        self.inline_pfx_error = None;
        self.selected_block = 0;
        self.reveal_secrets = false;
        self.doc_rev = self.doc_rev.wrapping_add(1);
        self.notify("Cleared editor — paste PEM or drop any cert/key/DER/PFX file");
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

    pub fn start_update_check(&mut self, manual: bool) {
        if self.update_status == UpdateStatus::Checking {
            return;
        }
        self.update_status = UpdateStatus::Checking;
        if manual {
            self.notify("Checking GitHub for updates...");
        }
        self.update_latest.request(manual, |is_manual| {
            (is_manual, crate::updater::check_latest_release())
        });
    }

    pub fn poll_update_check(&mut self) -> bool {
        let Some((manual, result)) = self.update_latest.take() else {
            return false;
        };
        match result {
            Ok(UpdateCheckOutcome::Available(info)) => {
                let ver = info.version.clone();
                self.update_status = UpdateStatus::Available(info);
                if manual {
                    self.update_dialog_open = true;
                    self.toast = None;
                } else {
                    self.notify(format!("Update available: Certify Decoder v{ver}"));
                }
            }
            Ok(UpdateCheckOutcome::UpToDate { latest }) => {
                self.update_status = UpdateStatus::UpToDate { latest };
                if manual {
                    self.notify(format!("Certify Decoder v{APP_VERSION} is up to date"));
                }
            }
            Err(err) => {
                self.update_status = UpdateStatus::Error(err.clone());
                if manual {
                    self.notify(err);
                }
            }
        }
        true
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
