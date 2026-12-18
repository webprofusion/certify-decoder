//! Certify Decoder — High-craft native Rust PEM / CRT / DER / PKI desktop app built with Rune.
//!
//! Run desktop window: `cargo run` (or pass a `.pem` / `.crt` / `.der` / `.key` file path!)
//! Render headless PNG: `cargo run -- --snap out.png --size 1440x900 --scale 2`
//! Available scenes: `default`, `light`, `chain`, `asn1`, `hex`, `key`, `audit`, `crl`

#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

mod decoder;
mod state;
mod ui;
mod updater;

use std::path::PathBuf;

use rune::{App, AppSpec, Key, KeyEvent};

use crate::decoder::samples::SamplePreset;
use crate::state::{AppState, InspectorTab, load_user_preferences};

fn init_state() -> AppState {
    let mut state = AppState::new_with_sample(SamplePreset::TlsFullChain);
    let prefs = load_user_preferences();
    let cli_args = rune::extra_args();
    let disable_update_cli = cli_args.iter().any(|a| a == "--no-update-check");
    let disable_update_env = std::env::var("CERTIFY_NO_UPDATE_CHECK")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));
    state.auto_update_check = prefs.auto_update_check && !disable_update_cli && !disable_update_env;

    // Support launching with one or more file path arguments (`certify-decoder path/to/cert.pem`)
    let file_args: Vec<PathBuf> = cli_args
        .iter()
        .filter(|a| !a.starts_with("--"))
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .collect();
    if !file_args.is_empty() {
        state.load_multiple_files(&file_args);
    }
    state
}

fn on_key_capture(s: &mut AppState, ev: &KeyEvent, tx: &mut rune::Tx) -> bool {
    let primary = ev.mods.ctrl || ev.mods.cmd;
    if !primary {
        return false;
    }
    match &ev.key {
        Key::Text(t) if t.eq_ignore_ascii_case("o") => {
            ui::open_file_dialog(tx);
            true
        }
        Key::Text(t) if t == "1" => {
            s.tab = InspectorTab::Overview;
            true
        }
        Key::Text(t) if t == "2" => {
            s.tab = InspectorTab::Chain;
            true
        }
        Key::Text(t) if t == "3" => {
            s.tab = InspectorTab::Asn1;
            true
        }
        Key::Text(t) if t == "4" => {
            s.tab = InspectorTab::Hex;
            true
        }
        _ => false,
    }
}

fn main() {
    let mut spec = AppSpec::<AppState> {
        scenes: &[
            ("light", |s| {
                s.dark = false;
            }),
            ("chain", |s| {
                s.tab = InspectorTab::Chain;
            }),
            ("asn1", |s| {
                s.tab = InspectorTab::Asn1;
            }),
            ("hex", |s| {
                s.tab = InspectorTab::Hex;
            }),
            ("key", |s| {
                s.select_block(3);
                s.tab = InspectorTab::Overview;
            }),
            ("audit", |s| {
                s.load_sample(SamplePreset::SecurityAudit);
                s.toast = None;
            }),
            ("crl", |s| {
                s.load_sample(SamplePreset::Ed25519AndCrl);
                s.select_block(3);
                s.toast = None;
            }),
        ],
        ..AppSpec::new("Certify Decoder", (1420.0, 880.0), init_state, ui::view)
    };
    spec.setup = Some(|s: &mut AppState, waker| s.update_latest.set_waker(waker));
    spec.poll = Some(|s: &mut AppState, _, _| s.poll_update_check());

    let app = App::new(spec);
    let handle = app.handle();
    app.on_key_capture(on_key_capture)
        .on_open_files(|s, files, _| s.load_multiple_files(files))
        .on_ready(move |_| {
            if !rune::is_headless() {
                handle.update(|s, _| {
                    if s.auto_update_check {
                        s.start_update_check(false);
                    }
                });
            }
        })
        .run();
}

#[cfg(test)]
mod ui_tests {
    use super::*;
    use rune::{Env, Runtime};

    #[test]
    fn ui_renders_all_tabs_and_block_switching_without_panics() {
        let mut rt = Runtime::new(
            AppState::new_with_sample(SamplePreset::TlsFullChain),
            ui::view,
            (1420.0, 880.0),
            Env::new(true, 2.0),
        );
        rt.frame(0.0);

        // Verify block cards exist and switching blocks works
        assert!(rt.find("block-card-0").is_some());
        assert!(rt.find("block-card-3").is_some());
        let (x, y) = rt.find("block-card-3").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.selected_block, 3);

        // Switch through every inspector tab & theme
        for tab in InspectorTab::ALL {
            rt.update(move |s, _| s.tab = tab);
            rt.frame(1.0 / 60.0);
        }
        rt.update(|s, _| s.dark = false);
        rt.frame(1.0 / 60.0);
    }

    #[test]
    fn ui_pfx_password_prompt_unlock_and_raw_container_toggle() {
        use crate::decoder::Document;
        use crate::decoder::pfx::test_helpers::build_modern_pfx;

        let sample = Document::parse_text("s.pem", &SamplePreset::TlsFullChain.build(), false);
        let pfx = build_modern_pfx(
            &[
                (&sample.blocks[0].der, "Acme Leaf"),
                (&sample.blocks[1].der, "Acme Intermediate"),
            ],
            &sample.blocks[3].der,
            "hunter2",
            false,
        );

        let mut state = AppState::new_with_sample(SamplePreset::TlsFullChain);
        state.load_pfx_bytes("server.pfx".into(), pfx);
        assert!(state.pfx_session.as_ref().is_some_and(|p| p.prompt_open && !p.decoded.unlocked));

        let mut rt = Runtime::new(state, ui::view, (1420.0, 880.0), Env::new(true, 2.0));
        rt.frame(0.0);
        assert!(rt.find("btn-pfx-modal-unlock").is_some());

        // Wrong password keeps modal open and records error
        rt.update(|s, _| {
            s.pfx_session.as_mut().unwrap().password_input = rune::TextEdit::new("wrong");
            s.submit_pfx_password();
        });
        rt.frame(1.0 / 60.0);
        assert!(rt.state.pfx_session.as_ref().unwrap().error.is_some());
        assert!(rt.state.pfx_session.as_ref().unwrap().prompt_open);

        // Correct password unlocks and populates certs + matching key!
        rt.update(|s, _| {
            s.pfx_session.as_mut().unwrap().password_input = rune::TextEdit::new("hunter2");
            s.submit_pfx_password();
        });
        rt.frame(1.0 / 60.0);
        assert!(rt.state.pfx_session.as_ref().unwrap().decoded.unlocked);
        assert!(!rt.state.pfx_session.as_ref().unwrap().prompt_open);
        assert_eq!(rt.state.doc.blocks.len(), 3); // 2 certs + 1 private key
        assert_eq!(rt.state.doc.chain.key_matches.len(), 1);

        // Toggle back to Inspect PFX Container and render without panic
        rt.update(|s, _| s.toggle_pfx_raw_view());
        rt.frame(1.0 / 60.0);
        assert!(rt.find("btn-pfx-extract-all").is_some());
    }

    #[test]
    fn ui_update_available_badge_and_dialog_render() {
        use crate::updater::{ReleaseInfo, UpdateStatus};

        let mut state = AppState::new_with_sample(SamplePreset::TlsFullChain);
        state.update_status = UpdateStatus::Available(ReleaseInfo {
            version: "9.9.0".into(),
            tag: "9.9.0".into(),
            title: "Certify Decoder 9.9.0".into(),
            html_url: "https://github.com/webprofusion/certify-decoder/releases/tag/9.9.0".into(),
            download_url: Some("https://github.com/webprofusion/certify-decoder/releases/download/9.9.0/CertifyDecoderSetup-9.9.0-x64.exe".into()),
            download_name: Some("CertifyDecoderSetup-9.9.0-x64.exe".into()),
            published_date: Some("2026-12-20".into()),
            notes_preview: "Highlights\n- Multi-platform release".into(),
        });

        let mut rt = Runtime::new(state, ui::view, (1420.0, 880.0), Env::new(true, 2.0));
        rt.frame(0.0);
        let (x, y) = rt.find("btn-update-available").expect("update badge visible");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.update_dialog_open);
        assert!(rt.find("btn-update-download").is_some());
    }

    #[test]
    fn ui_left_pem_editor_and_block_strip_scroll_with_wheel() {
        // Build a bundle with 10 PEM blocks so BOTH block-strip-scroll and pem-editor-scroll overflow!
        let single = SamplePreset::TlsFullChain.build();
        let doubled = format!("{single}\n{single}");
        let mut state = AppState::new_with_sample(SamplePreset::TlsFullChain);
        state.editor = rune::TextEdit::new(doubled);
        state.reparse_editor();
        assert_eq!(state.doc.blocks.len(), 10);

        let mut rt = Runtime::new(state, ui::view, (1420.0, 880.0), Env::new(true, 2.0));
        rt.frame(0.0);

        // 1. Verify PEM block navigator overflows & scrolls vertically with mouse wheel
        let (_, strip_max_y) = rt.scroll_max_f64("block-strip-scroll").expect("block-strip-scroll viewport");
        assert!(strip_max_y > 50.0, "expected block strip vertical overflow, got max_y={strip_max_y}");
        let (sx, sy) = rt.find("block-strip-scroll").unwrap();
        rt.wheel_xy(sx, sy, 0.0, -120.0);
        for i in 1..=10 {
            rt.frame(i as f64 / 60.0);
        }
        let (_, strip_y) = rt.scroll_offset_f64("block-strip-scroll").unwrap();
        assert!(strip_y > 0.0, "block-strip-scroll must advance on vertical wheel, got {strip_y}");

        // 2. Verify PEM source editor overflows & scrolls vertically with mouse wheel (No Wrap mode)
        let (_, ed_max_y) = rt.scroll_max_f64("pem-editor-scroll").expect("pem-editor-scroll viewport");
        assert!(ed_max_y > 100.0, "expected PEM editor vertical overflow, got max_y={ed_max_y}");
        let (ex, ey) = rt.find("pem-editor-scroll").unwrap();
        rt.wheel_xy(ex, ey, 0.0, -160.0);
        for i in 11..=20 {
            rt.frame(i as f64 / 60.0);
        }
        let (_, ed_y) = rt.scroll_offset_f64("pem-editor-scroll").unwrap();
        assert!(ed_y > 0.0, "pem-editor-scroll must advance on vertical wheel (No Wrap), got {ed_y}");

        // 3. Also verify with Wrap enabled
        rt.update(|s, _| s.wrap_pem = true);
        rt.frame(21.0 / 60.0);
        rt.wheel_xy(ex, ey, 0.0, -160.0);
        for i in 22..=30 {
            rt.frame(i as f64 / 60.0);
        }
        let (_, ed_y_wrap) = rt.scroll_offset_f64("pem-editor-scroll").unwrap();
        assert!(ed_y_wrap > ed_y, "pem-editor-scroll must scroll further in Wrap mode: {ed_y_wrap} vs {ed_y}");
    }

    #[test]
    fn finding_02_03_11_state_export_name_pfx_certs_only_roundtrip_and_adjacent_caret() {
        use crate::decoder::Document;
        use crate::decoder::pfx::test_helpers::build_modern_pfx;

        let sample = Document::parse_text("s.pem", &SamplePreset::TlsFullChain.build(), false);
        let pfx = build_modern_pfx(
            &[(&sample.blocks[0].der, "Acme Leaf")],
            &sample.blocks[3].der,
            "review",
            false,
        );

        let mut state = AppState::new_with_sample(SamplePreset::TlsFullChain);
        state.load_pfx_bytes("example.pfx".into(), pfx);
        state.pfx_session.as_mut().unwrap().password_input = rune::TextEdit::new("review");
        state.submit_pfx_password();

        // Finding 02: suggested export filename must be .pem, never example.pfx!
        assert_eq!(state.suggested_pem_export_name(), "example.pem");

        // Finding 03: Inspect PFX Container -> Certs Only -> edit -> round-trip twice
        state.toggle_pfx_raw_view();
        state.extract_pfx_to_pem(false);
        assert_eq!(state.suggested_pem_export_name(), "example-certs.pem");
        assert!(!state.editor.text.contains("PRIVATE KEY"));
        state.editor.text.push_str("\n# keep this note\n");
        state.reparse_editor();
        let expected_text = state.editor.text.clone();

        for _ in 0..2 {
            state.toggle_pfx_raw_view(); // Inspect PFX Container
            assert!(state.pfx_session.as_ref().unwrap().viewing_raw);
            state.toggle_pfx_raw_view(); // View Extracted PEM
            assert!(!state.pfx_session.as_ref().unwrap().viewing_raw);
            assert_eq!(state.editor.text, expected_text, "round-trip must preserve Certs Only and edits");
            assert!(!state.editor.text.contains("PRIVATE KEY"));
        }

        // Only explicit Extract All to PEM restores the private key
        state.toggle_pfx_raw_view();
        state.extract_pfx_to_pem(true);
        assert!(state.editor.text.contains("-----BEGIN PRIVATE KEY-----"));

        // Finding 11: select_block(1) then sync_selection_from_caret() on adjacent PEM blocks
        let adjacent = format!("{}\n{}\n", sample.blocks[0].raw_pem, sample.blocks[1].raw_pem);
        state.editor = rune::TextEdit::new(adjacent);
        state.reparse_editor();
        state.select_block(1);
        state.sync_selection_from_caret();
        assert_eq!(state.selected_block, 1);
    }

    #[test]
    fn ui_private_key_asn1_hex_masking_pki_profile_toggle_and_update_settings() {
        use crate::decoder::ValidationProfile;

        let mut state = AppState::new_with_sample(SamplePreset::TlsFullChain);
        state.select_block(3); // Private Key, reveal_secrets = false

        let mut rt = Runtime::new(state, ui::view, (1420.0, 880.0), Env::new(true, 2.0));
        rt.frame(0.0);

        // ASN.1 and Hex tabs mask unencrypted private key while reveal_secrets == false
        rt.update(|s, _| s.tab = InspectorTab::Asn1);
        rt.frame(1.0 / 60.0);
        assert!(rt.find("asn1-view-masked").is_some());

        rt.update(|s, _| s.tab = InspectorTab::Hex);
        rt.frame(2.0 / 60.0);
        assert!(rt.find("hex-view-masked").is_some());

        // Revealing secrets exposes ASN.1 and Hex views
        rt.update(|s, _| s.reveal_secrets = true);
        rt.frame(3.0 / 60.0);
        assert!(rt.find("hex-view").is_some());

        // Public TLS / Private PKI mode switch works in UI header
        assert_eq!(rt.state.validation_profile, ValidationProfile::PublicTls);
        let (px, py) = rt.find("btn-pki-profile").expect("PKI profile toggle visible");
        rt.pointer_down(px, py);
        rt.pointer_up(px, py);
        rt.frame(4.0 / 60.0);
        assert_eq!(rt.state.validation_profile, ValidationProfile::PrivatePki);

        // Clicking version button opens Update & Startup Check settings dialog
        let (ux, uy) = rt.find("btn-update-check").expect("version/update button visible");
        rt.pointer_down(ux, uy);
        rt.pointer_up(ux, uy);
        rt.frame(5.0 / 60.0);
        assert!(rt.state.update_dialog_open);
        assert!(rt.find("btn-toggle-auto-update").is_some());
    }
}
