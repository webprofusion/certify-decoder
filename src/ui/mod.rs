//! Root UI shell, custom cryptographic dark/light theme tokens, top toolbar,
//! resizable split pane, OS drag-and-drop overlay, and toast feedback.

pub mod asn1_view;
pub mod chain_view;
pub mod hex_view;
pub mod icons;
pub mod inspector;
pub mod pem_pane;

use rune::color::hex;
use rune::{Color, Cursor, Cx, El, FileDialogOptions, Key, KeyEvent, TextStyle, Tx, col, el, icon, row, spacer, text};
use rune_kit::{
    Badge, BadgeVariant, Button, ButtonVariant, Callout, ControlSize, Dialog, IconButton,
    IconButtonVariant, Kit, PaletteSeed, SplitPane, TextInput, root,
};

pub fn sized(s: TextStyle, size: f32) -> TextStyle {
    TextStyle { size, ..s }
}

use crate::decoder::samples::SamplePreset;
use crate::decoder::{BlockHealth, ValidationProfile};
use crate::state::{AppState, write_file_secure};
use crate::updater::{APP_VERSION, GITHUB_RELEASES_PAGE, UpdateStatus, is_allowed_release_url};

/// Curated semantic accent palette for both Dark and Light modes.
#[derive(Clone, Copy)]
pub struct ThemeColors {
    pub cyan: Color,
    pub emerald: Color,
    pub amber: Color,
    pub coral: Color,
    pub violet: Color,
    pub sky: Color,
    pub orange: Color,
    pub indigo: Color,
    pub on_accent: Color,
    pub header_bg: Color,
    pub panel_bg: Color,
    pub strip_bg: Color,
    pub toolbar_sub_bg: Color,
    pub editor_bg: Color,
    pub hero_bg: Color,
}

impl ThemeColors {
    pub fn for_mode(dark: bool) -> Self {
        if dark {
            Self {
                cyan: hex("#22D3EE").unwrap(),
                emerald: hex("#34D399").unwrap(),
                amber: hex("#FBBF24").unwrap(),
                coral: hex("#F87171").unwrap(),
                violet: hex("#A78BFA").unwrap(),
                sky: hex("#38BDF8").unwrap(),
                orange: hex("#FB923C").unwrap(),
                indigo: hex("#818CF8").unwrap(),
                on_accent: hex("#071018").unwrap(),
                header_bg: hex("#0D131F").unwrap(),
                panel_bg: hex("#0B101B").unwrap(),
                strip_bg: hex("#0F1624").unwrap(),
                toolbar_sub_bg: hex("#111929").unwrap(),
                editor_bg: hex("#090E18").unwrap(),
                hero_bg: hex("#101829").unwrap(),
            }
        } else {
            Self {
                cyan: hex("#0284C7").unwrap(),
                emerald: hex("#059669").unwrap(),
                amber: hex("#D97706").unwrap(),
                coral: hex("#DC2626").unwrap(),
                violet: hex("#7C3AED").unwrap(),
                sky: hex("#0369A1").unwrap(),
                orange: hex("#EA580C").unwrap(),
                indigo: hex("#4F46E5").unwrap(),
                on_accent: hex("#FFFFFF").unwrap(),
                header_bg: hex("#FFFFFF").unwrap(),
                panel_bg: hex("#F8FAFC").unwrap(),
                strip_bg: hex("#F1F5F9").unwrap(),
                toolbar_sub_bg: hex("#F8FAFC").unwrap(),
                editor_bg: hex("#FFFFFF").unwrap(),
                hero_bg: hex("#FFFFFF").unwrap(),
            }
        }
    }
}

pub fn build_kit(dark: bool) -> (Kit, ThemeColors) {
    let tc = ThemeColors::for_mode(dark);
    let seed = if dark {
        PaletteSeed {
            bg: hex("#0C121E").unwrap(),
            fg: hex("#E8EEF8").unwrap(),
            accent: tc.cyan,
        }
    } else {
        PaletteSeed {
            bg: hex("#F4F7FB").unwrap(),
            fg: hex("#0F172A").unwrap(),
            accent: tc.cyan,
        }
    };
    let mut k = Kit::from_palette(seed);
    k.c.page = if dark { hex("#0C121E").unwrap() } else { hex("#F4F7FB").unwrap() };
    (k, tc)
}

pub fn view(s: &AppState, _cx: &mut Cx<AppState>) -> El {
    let (k, tc) = build_kit(s.dark);

    let header = build_header(s, &k, &tc);
    let left = pem_pane::pem_pane(s, &k, &tc);
    let right = inspector::inspector_pane(s, &k, &tc);

    let split = SplitPane::horizontal(s.split_ratio, left, right)
        .key("main-split")
        .min_sizes(320.0, 440.0)
        .divider_width(1.0)
        .divider_color(k.c.border_base)
        .hover_color(tc.cyan)
        .active_color(tc.cyan)
        .label("Resize PEM source and decoded inspector panes")
        .on_change(|s: &mut AppState, r| s.split_ratio = r)
        .on_double_press(|s: &mut AppState| s.split_ratio = 0.42)
        .build(&k)
        .w_full()
        .grow(1.0)
        .min_h(0.0);

    let body = col()
        .key("app-shell")
        .w_full()
        .h_full()
        .fill(k.c.page)
        .child(header)
        .child(el().w_full().h(1.0).fill(k.c.border_base))
        .child(split)
        .on_drop_hover(|s: &mut AppState, over, _| s.drag_over = over)
        .on_drop_files(|s: &mut AppState, files, _| {
            s.drag_over = false;
            s.load_multiple_files(files);
        });

    let mut layer = Vec::new();

    // Drag-and-drop full-window overlay
    if s.drag_over {
        layer.push(
            col()
                .key("drop-overlay")
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .center()
                .fill(k.c.page.alpha(0.84))
                .child(
                    col()
                        .px(32.0)
                        .py(26.0)
                        .gap(10.0)
                        .center()
                        .radius(16.0)
                        .fill(k.c.layer_01)
                        .border(2.0, tc.cyan)
                        .child(icon(&icons::FOLDER_OPEN, 32.0).color(tc.cyan))
                        .child(
                            text("Drop Certificates, Keys, CSRs, CRLs, or DER Files")
                                .font(k.ty.body_medium)
                                .color(k.c.text_base),
                        )
                        .child(
                            text("Supports .pem, .crt, .cer, .der, .pfx, .p12, .key, .csr, .crl, .p7b, .p7c, .pub")
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        ),
                ),
        );
    }

    // PFX / PKCS#12 Password Unlock Modal Dialog
    if let Some(pfx) = &s.pfx_session
        && pfx.prompt_open
    {
        let mut pw_input = TextInput::new(&pfx.password_input)
            .placeholder("Enter PFX password...")
            .label("PFX Password")
            .width(None)
            .leading_icon(&icons::LOCK)
            .on_edit(|st: &mut AppState| {
                if let Some(sess) = &mut st.pfx_session {
                    &mut sess.password_input
                } else {
                    &mut st.inline_pfx_password
                }
            })
            .on_key_preview(|st: &mut AppState, ev: &KeyEvent, _| {
                if ev.key == Key::Enter {
                    st.submit_pfx_password();
                    return true;
                }
                false
            });
        if !pfx.show_password {
            pw_input = pw_input.secure();
        }
        if pfx.error.is_some() {
            pw_input = pw_input.invalid(true);
        }

        let mut modal_body = col()
            .w_full()
            .gap(12.0)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(pw_input.build(&k).key("pfx-modal-password").grow(1.0).min_w(0.0))
                    .child(
                        IconButton::new(if pfx.show_password { &icons::EYE_OFF } else { &icons::EYE })
                            .variant(IconButtonVariant::GhostMuted)
                            .help(if pfx.show_password { "Hide password" } else { "Show password" })
                            .on_press(|st: &mut AppState| {
                                if let Some(sess) = &mut st.pfx_session {
                                    sess.show_password = !sess.show_password;
                                }
                            })
                            .build(&k)
                            .key("btn-pfx-modal-eye"),
                    ),
            );

        if let Some(err) = &pfx.error {
            modal_body = modal_body.child(
                Callout::danger()
                    .title("Invalid Password")
                    .description(err.clone())
                    .build(&k),
            );
        }

        let actions = row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                Button::new("Inspect Raw Container")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(|st: &mut AppState| st.dismiss_pfx_prompt())
                    .build(&k)
                    .key("btn-pfx-modal-cancel"),
            )
            .child(spacer())
            .child(
                Button::new("Unlock PFX")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Small)
                    .icon(&icons::KEY)
                    .on_press(|st: &mut AppState| st.submit_pfx_password())
                    .build(&k)
                    .key("btn-pfx-modal-unlock"),
            );

        modal_body = modal_body.child(actions);

        Dialog::new("pfx-unlock", format!("Unlock {}", pfx.source_name))
            .open(true)
            .width(460.0)
            .fit()
            .body_padded(true)
            .description("Enter the PKCS#12 / PFX password to verify integrity and decrypt embedded certificates and private keys locally.")
            .child(modal_body)
            .on_close(|st: &mut AppState| st.dismiss_pfx_prompt())
            .build(&k, &mut layer);
    }

    // GitHub Release Update & Startup Check Settings Modal Dialog
    if s.update_dialog_open {
        let mut body = col().w_full().gap(12.0);
        let dialog_title: String;
        let dialog_desc: &str;

        match &s.update_status {
            UpdateStatus::Available(rel) => {
                dialog_title = format!("Update Available — {}", rel.title);
                dialog_desc = "A newer release of Certify Decoder is available on GitHub.";

                let mut version_row = row()
                    .w_full()
                    .center_y()
                    .gap(8.0)
                    .flex_wrap()
                    .child(Badge::new(format!("Current v{APP_VERSION}")).variant(BadgeVariant::Subtle).build(&k))
                    .child(text("→").font(k.ty.small_medium).color(k.c.text_faint))
                    .child(Badge::new(format!("Latest v{}", rel.version)).variant(BadgeVariant::Accent).build(&k));
                if let Some(date) = &rel.published_date {
                    version_row = version_row
                        .child(spacer())
                        .child(text(format!("Released {date}")).font(k.ty.small).color(k.c.text_muted));
                }
                body = body.child(version_row);

                if !rel.notes_preview.is_empty() {
                    body = body.child(
                        col()
                            .w_full()
                            .padding(10.0)
                            .radius(k.radius.md)
                            .fill(k.c.layer_02.alpha(0.65))
                            .border(1.0, k.c.border_muted)
                            .child(
                                text(&rel.notes_preview)
                                    .font(k.ty.small)
                                    .color(k.c.text_base)
                                    .wrap(),
                            ),
                    );
                }
            }
            UpdateStatus::UpToDate { latest } => {
                dialog_title = format!("Certify Decoder v{APP_VERSION}");
                dialog_desc = "Manage update checks against GitHub Releases.";
                body = body.child(
                    Callout::success()
                        .title("You're up to date")
                        .description(format!("Latest published release is v{latest}."))
                        .build(&k),
                );
            }
            UpdateStatus::Checking => {
                dialog_title = format!("Certify Decoder v{APP_VERSION}");
                dialog_desc = "Checking GitHub Releases for a newer version…";
                body = body.child(
                    Callout::info()
                        .title("Checking for updates…")
                        .description("Contacting GitHub Releases API in the background.")
                        .build(&k),
                );
            }
            UpdateStatus::Error(err) => {
                dialog_title = format!("Certify Decoder v{APP_VERSION}");
                dialog_desc = "Manage update checks against GitHub Releases.";
                body = body.child(
                    Callout::warning()
                        .title("Update Check Failed")
                        .description(err.clone())
                        .build(&k),
                );
            }
            UpdateStatus::Idle => {
                dialog_title = format!("Certify Decoder v{APP_VERSION}");
                dialog_desc = "Manage update checks against GitHub Releases.";
                body = body.child(
                    Callout::neutral()
                        .title("No Update Check Run Yet")
                        .description("Click Check Now to query GitHub Releases, or enable automatic checks on startup below.")
                        .build(&k),
                );
            }
        }

        // Optional startup update check toggle (ON by default, persisted to user preferences)
        let auto_on = s.auto_update_check;
        body = body.child(
            row()
                .w_full()
                .px(10.0)
                .py(8.0)
                .gap(10.0)
                .center_y()
                .radius(k.radius.md)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_muted)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("Check for updates on startup")
                                .font(k.ty.small_medium)
                                .color(k.c.text_base),
                        )
                        .child(
                            text("Contacts api.github.com on launch (certificate data never leaves your machine). You can also pass --no-update-check.")
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .wrap(),
                        ),
                )
                .child(
                    Button::new(if auto_on { "Enabled" } else { "Disabled" })
                        .variant(if auto_on { ButtonVariant::Contrast } else { ButtonVariant::Neutral })
                        .control_size(ControlSize::Mini)
                        .on_press(move |st: &mut AppState| st.set_auto_update_check(!auto_on))
                        .build(&k)
                        .key("btn-toggle-auto-update"),
                ),
        );

        let mut actions = row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                Button::new("Close")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(|st: &mut AppState| st.update_dialog_open = false)
                    .build(&k)
                    .key("btn-update-later"),
            )
            .child(spacer());

        if let UpdateStatus::Available(rel) = &s.update_status {
            let html_url = rel.html_url.clone();
            let download_url = rel.download_url.clone();
            let download_name = rel.download_name.clone();

            actions = actions.child(
                Button::new("View Release")
                    .variant(if download_url.is_some() { ButtonVariant::Neutral } else { ButtonVariant::Contrast })
                    .control_size(ControlSize::Small)
                    .on_press(move |st: &mut AppState, tx: &mut Tx| {
                        let target = if is_allowed_release_url(&html_url) {
                            html_url.as_str()
                        } else {
                            GITHUB_RELEASES_PAGE
                        };
                        let _ = tx.open_url(target);
                        st.update_dialog_open = false;
                    })
                    .build(&k)
                    .key("btn-update-view"),
            );

            if let Some(dl_url) = download_url
                && is_allowed_release_url(&dl_url)
            {
                let dl_label = match download_name {
                    Some(ref name) if name.ends_with(".exe") => "Download Windows Installer",
                    Some(ref name) if name.ends_with(".pkg") => "Download macOS Installer",
                    Some(ref name) if name.ends_with(".deb") => "Download Linux (.deb)",
                    _ => "Download Update",
                };
                actions = actions.child(
                    Button::new(dl_label)
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .icon(&icons::DOWNLOAD)
                        .on_press(move |st: &mut AppState, tx: &mut Tx| {
                            if is_allowed_release_url(&dl_url) {
                                let _ = tx.open_url(&dl_url);
                            }
                            st.update_dialog_open = false;
                        })
                        .build(&k)
                        .key("btn-update-download"),
                );
            }
        } else if s.update_status != UpdateStatus::Checking {
            actions = actions
                .child(
                    Button::new("Releases Page")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(|st: &mut AppState, tx: &mut Tx| {
                            let _ = tx.open_url(GITHUB_RELEASES_PAGE);
                            st.update_dialog_open = false;
                        })
                        .build(&k)
                        .key("btn-update-releases"),
                )
                .child(
                    Button::new("Check Now")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .icon(&icons::REFRESH)
                        .on_press(|st: &mut AppState| st.start_update_check(true))
                        .build(&k)
                        .key("btn-update-check-now"),
                );
        }

        body = body.child(actions);

        Dialog::new("update-available", dialog_title)
            .open(true)
            .width(500.0)
            .fit()
            .body_padded(true)
            .description(dialog_desc)
            .child(body)
            .on_close(|st: &mut AppState| st.update_dialog_open = false)
            .build(&k, &mut layer);
    }

    // Floating status toast at bottom-right
    if let Some(msg) = s.active_toast() {
        layer.push(
            row()
                .key("toast-pill")
                .role("status")
                .pin(None, None, Some(18.0), Some(18.0))
                .px(14.0)
                .py(9.0)
                .gap(8.0)
                .center_y()
                .radius(10.0)
                .fill(k.c.layer_02)
                .border(1.0, tc.cyan.alpha(0.55))
                .child(icon(&icons::SHIELD_CHECK, 14.0).color(tc.cyan))
                .child(text(msg).font(k.ty.ui_medium).color(k.c.text_base)),
        );
    }

    root(body, layer)
}

fn build_header(s: &AppState, k: &Kit, tc: &ThemeColors) -> El {
    let brand = row()
        .center_y()
        .gap(9.0)
        .child(
            row()
                .size(28.0, 28.0)
                .radius(7.0)
                .center()
                .fill(tc.cyan.alpha(if k.dark { 0.18 } else { 0.12 }))
                .border(1.0, tc.cyan.alpha(0.45))
                .child(icon(&icons::SHIELD_CHECK, 16.0).color(tc.cyan)),
        )
        .child(
            col()
                .gap(0.0)
                .child(text("Certify Decoder").font(sized(k.ty.ui_medium, 14.0)).color(k.c.text_base))
                .child(
                    text(&s.doc.source_name)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .max_w(220.0)
                        .truncate(),
                ),
        );

    let chain_chip = if !s.doc.blocks.is_empty() {
        let chip_col = if s.doc.has_errors() {
            tc.coral
        } else if !s.doc.chain.warnings.is_empty()
            || s.doc.blocks.iter().any(|b| b.health() == BlockHealth::Warning)
        {
            tc.amber
        } else {
            tc.emerald
        };
        row()
            .px(8.0)
            .py(3.0)
            .radius(6.0)
            .center_y()
            .gap(5.0)
            .fill(chip_col.alpha(if k.dark { 0.14 } else { 0.10 }))
            .border(1.0, chip_col.alpha(0.32))
            .child(el().size(6.0, 6.0).radius(3.0).fill(chip_col))
            .child(
                text(format!(
                    "{} block{} · {}",
                    s.doc.blocks.len(),
                    if s.doc.blocks.len() == 1 { "" } else { "s" },
                    s.doc.chain.summary
                ))
                .font(k.ty.small_medium)
                .color(chip_col),
            )
    } else {
        el()
    };

    // Quick sample preset switcher buttons
    let mut sample_bar = row()
        .center_y()
        .gap(3.0)
        .px(4.0)
        .py(3.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(
            row()
                .px(5.0)
                .center_y()
                .gap(4.0)
                .child(icon(&icons::SPARKLES, 12.0).color(tc.cyan))
                .child(text("Samples").font(k.ty.small).color(k.c.text_faint)),
        );

    for (idx, preset) in SamplePreset::ALL.iter().copied().enumerate() {
        let active = s.active_sample == Some(preset);
        let short = match preset {
            SamplePreset::TlsFullChain => "TLS Chain",
            SamplePreset::Ed25519AndCrl => "Ed25519 + CRL",
            SamplePreset::SecurityAudit => "Audit",
        };
        sample_bar = sample_bar.child(
            Button::new(short)
                .variant(if active { ButtonVariant::Contrast } else { ButtonVariant::Ghost })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut AppState| s.load_sample(preset))
                .build(k)
                .key(format!("sample-btn-{idx}")),
        );
    }

    let open_btn = Button::new("Open File")
        .variant(ButtonVariant::Neutral)
        .control_size(ControlSize::Small)
        .icon(&icons::FOLDER_OPEN)
        .on_press(|_: &mut AppState, tx: &mut Tx| open_file_dialog(tx))
        .build(k)
        .key("btn-open-file");

    // Public TLS vs Private PKI validation mode switch
    let is_public_tls = s.validation_profile == ValidationProfile::PublicTls;
    let profile_col = if is_public_tls { tc.cyan } else { tc.violet };
    let profile_btn = row()
        .key("btn-pki-profile")
        .role("button")
        .focusable(true)
        .cursor(Cursor::Pointer)
        .px(9.0)
        .py(5.0)
        .gap(5.0)
        .center_y()
        .radius(7.0)
        .fill(profile_col.alpha(if k.dark { 0.14 } else { 0.10 }))
        .hover(profile_col.alpha(if k.dark { 0.24 } else { 0.17 }))
        .border(1.0, profile_col.alpha(0.40))
        .child(el().size(6.0, 6.0).radius(3.0).fill(profile_col))
        .child(
            text(s.validation_profile.label())
                .font(k.ty.small_medium)
                .color(profile_col),
        )
        .on_press(|st: &mut AppState| st.toggle_validation_profile());

    let save_pem_btn = Button::new("Save PEM")
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .icon(&icons::DOWNLOAD)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            let content = s.editor.text.clone();
            let has_secret = s.doc.has_unencrypted_private_key();
            let suggested = s.suggested_pem_export_name();
            let opts = FileDialogOptions::new()
                .filter("PEM Files (*.pem)", &["pem"])
                .filter("All Files (*.*)", &["*"]);
            let opts = FileDialogOptions {
                title: "Save PEM Bundle".into(),
                file_name: Some(suggested),
                ..opts
            };
            tx.save_file(opts, move |s: &mut AppState, res, _| match res {
                Ok(Some(path)) => match write_file_secure(&path, content.as_bytes(), has_secret) {
                    Ok(()) => s.notify(format!("Saved PEM to {}", path.display())),
                    Err(e) => s.notify(format!("Failed to save PEM: {e}")),
                },
                Ok(None) => {}
                Err(e) => s.notify(format!("Save dialog error: {e}")),
            });
        })
        .build(k)
        .key("btn-save-pem");

    let update_btn = match &s.update_status {
        UpdateStatus::Available(rel) => {
            let label = format!("Update v{}", rel.version);
            row()
                .key("btn-update-available")
                .role("button")
                .focusable(true)
                .cursor(Cursor::Pointer)
                .px(9.0)
                .py(5.0)
                .gap(5.0)
                .center_y()
                .radius(7.0)
                .fill(tc.emerald.alpha(if k.dark { 0.18 } else { 0.12 }))
                .hover(tc.emerald.alpha(if k.dark { 0.28 } else { 0.20 }))
                .border(1.0, tc.emerald.alpha(0.5))
                .child(icon(&icons::DOWNLOAD, 12.0).color(tc.emerald))
                .child(text(label).font(k.ty.small_medium).color(tc.emerald))
                .on_press(|st: &mut AppState| st.update_dialog_open = true)
        }
        UpdateStatus::Checking => Button::new("Checking…")
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Mini)
            .icon(&icons::REFRESH)
            .on_press(|st: &mut AppState| st.update_dialog_open = true)
            .build(k)
            .key("btn-update-check"),
        UpdateStatus::Error(_) => Button::new(format!("v{APP_VERSION}"))
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Mini)
            .icon(&icons::REFRESH)
            .help("Update settings & GitHub release check (last check failed)")
            .on_press(|st: &mut AppState| st.update_dialog_open = true)
            .build(k)
            .key("btn-update-check"),
        UpdateStatus::Idle | UpdateStatus::UpToDate { .. } => Button::new(format!("v{APP_VERSION}"))
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Mini)
            .icon(&icons::REFRESH)
            .help(format!("Updates & startup check settings ({GITHUB_RELEASES_PAGE})"))
            .on_press(|st: &mut AppState| st.update_dialog_open = true)
            .build(k)
            .key("btn-update-check"),
    };

    let theme_btn = IconButton::new(if s.dark { &icons::SUN } else { &icons::MOON })
        .variant(IconButtonVariant::GhostMuted)
        .help(if s.dark { "Switch to Light Mode" } else { "Switch to Dark Mode" })
        .on_press(|s: &mut AppState| s.dark = !s.dark)
        .build(k)
        .key("btn-toggle-theme");

    row()
        .key("app-header")
        .w_full()
        .h(52.0)
        .px(14.0)
        .gap(10.0)
        .center_y()
        .fill(tc.header_bg)
        .child(brand)
        .child(chain_chip)
        .child(spacer())
        .child(sample_bar)
        .child(profile_btn)
        .child(open_btn)
        .child(save_pem_btn)
        .child(update_btn)
        .child(theme_btn)
}

pub fn open_file_dialog(tx: &mut Tx) {
    let opts = FileDialogOptions::new()
        .filter(
            "Certificates, Keys & PFX (*.pem, *.crt, *.cer, *.der, *.pfx, *.p12, *.key, *.csr, *.crl, *.p7b)",
            &["pem", "crt", "cer", "der", "pfx", "p12", "key", "csr", "crl", "p7b", "p7c", "pub"],
        )
        .filter("PKCS#12 / PFX Keystores (*.pfx, *.p12)", &["pfx", "p12"])
        .filter("PEM & X.509 Certificates (*.pem, *.crt, *.cer, *.der)", &["pem", "crt", "cer", "der"])
        .filter("All Files (*.*)", &["*"]);
    let opts = FileDialogOptions {
        title: "Open PEM / CRT / DER / PFX / Key / CSR / CRL / P7B".into(),
        ..opts
    };
    tx.open_files(opts, |s: &mut AppState, res, _| match res {
        Ok(Some(files)) => s.load_multiple_files(&files),
        Ok(None) => {}
        Err(e) => s.notify(format!("Open dialog error: {e}")),
    });
}
