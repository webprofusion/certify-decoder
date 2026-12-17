//! Certify Decoder — High-craft native Rust PEM / CRT / DER / PKI desktop app built with Rune.
//!
//! Run desktop window: `cargo run` (or pass a `.pem` / `.crt` / `.der` / `.key` file path!)
//! Render headless PNG: `cargo run -- --snap out.png --size 1440x900 --scale 2`
//! Available scenes: `default`, `light`, `chain`, `asn1`, `hex`, `key`, `audit`, `crl`

#![forbid(unsafe_code)]

mod decoder;
mod state;
mod ui;

use std::path::PathBuf;

use rune::{App, AppSpec, Key, KeyEvent};

use crate::decoder::samples::SamplePreset;
use crate::state::{AppState, InspectorTab};

fn init_state() -> AppState {
    let mut state = AppState::new_with_sample(SamplePreset::TlsFullChain);
    // Support launching with a file path argument (`certify-decoder path/to/cert.pem`)
    for arg in rune::extra_args() {
        let p = PathBuf::from(&arg);
        if p.is_file() {
            state.load_file_path(&p);
            break;
        }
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
    let spec = AppSpec::<AppState> {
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

    App::new(spec)
        .on_key_capture(on_key_capture)
        .on_open_files(|s, files, _| s.load_multiple_files(files))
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
}
