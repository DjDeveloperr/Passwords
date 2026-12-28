//! Right detail inspector: authentic macOS Passwords inset-grouped layout.
//! Clean, restrained, click-to-copy fields, zero visual clutter.

use cupertino_kit::{
    IconBackdrop, Theme, countdown_ring, destructive_btn, empty_state, flex_col, ic, icon_btn,
    icons, inset_divider, label, label_trunc, label_wrap, pill_badge, secondary_btn, site_avatar,
    spacer, theme,
};
use rune::{Color, Cursor, El, ScrollSpec, Tx, col, el, row};

use crate::daemon;
use crate::model::{SelectedItem, Strength, clean_domain, format_relative_ts, format_totp_code};
use crate::state::PasswordsApp;
use crate::ui::editor::{PENCIL, PLUS, TRASH};

pub fn view(s: &PasswordsApp, t: Theme) -> El {
    // Authentic Apple Passwords detail canvas: subtle depth so grouped cards read effortlessly.
    let detail_bg = if t.dark {
        Color::srgb(0x121214)
    } else {
        Color::srgb(0xF5F5F7)
    };

    let content = match &s.selected {
        Some(SelectedItem::Credential(idx)) if *idx < s.vault.credentials.len() => {
            credential_detail(s, *idx, t)
        }
        Some(SelectedItem::Passkey(idx)) if *idx < s.vault.passkeys.len() => {
            passkey_detail(s, *idx, t)
        }
        Some(SelectedItem::Wifi(idx)) if *idx < s.vault.wifi.len() => wifi_detail(s, *idx, t),
        _ => empty_state(
            &icons::KEY,
            "No Selection",
            "Select an item from the list to view its details.",
            None,
            t,
        ),
    };

    let toolbar = row()
        .w_full()
        .h(44.0)
        .px(18.0)
        .center_y()
        .justify_end()
        .gap(4.0)
        .window_drag()
        .child(
            icon_btn(
                "tb-add",
                &PLUS,
                15.0,
                t.text2,
                "New Password (Ctrl+N)",
                t,
            )
            .on_press(|s: &mut PasswordsApp| s.open_new_password_sheet()),
        )
        .child(
            icon_btn(
                "tb-sync",
                &icons::REFRESH,
                14.5,
                if s.syncing { t.accent_text } else { t.text2 },
                "Sync iCloud Keychain (Ctrl+R)",
                t,
            )
            .on_press(|s: &mut PasswordsApp| s.trigger_sync()),
        )
        .child(
            icon_btn(
                "tb-lock",
                &icons::LOCK,
                14.5,
                t.text2,
                "Lock Passwords (Ctrl+L)",
                t,
            )
            .on_press(|s: &mut PasswordsApp| s.trigger_lock()),
        );

    flex_col()
        .key("detail-column")
        .h_full()
        .fill(detail_bg)
        .child(toolbar)
        .child(content)
}

/// Sculpted macOS grouped card: quiet surface contrast, whisper-thin border, generous radius.
fn apple_card(key: &str, rows: Vec<El>, t: Theme) -> El {
    let card_bg = if t.dark {
        Color::srgb(0x1C1C1F)
    } else {
        Color::srgb(0xFFFFFF)
    };
    let card_border = if t.dark {
        Color::WHITE.alpha(0.075)
    } else {
        Color::BLACK.alpha(0.065)
    };
    let mut card = col()
        .key(key)
        .w_full()
        .radius(12.0)
        .continuous_corners()
        .fill(card_bg)
        .border(t.hair, card_border)
        .clip_rounded(12.0);
    let total = rows.len();
    for (idx, r) in rows.into_iter().enumerate() {
        card = card.child(r);
        if idx + 1 < total {
            card = card.child(inset_divider(16.0, t));
        }
    }
    card
}

/// Classic macOS Passwords horizontal key-value row: left-aligned muted label column (`132pt`),
/// clean right-flowing value, optional subtle trailing action(s).
fn kv_row(key: &str, field_name: &str, value: El, trailing: Option<El>, t: Theme) -> El {
    let mut r = row()
        .key(key)
        .w_full()
        .min_h(44.0)
        .px(16.0)
        .py(10.0)
        .gap(14.0)
        .center_y()
        .child(
            el().w(128.0)
                .child(label(field_name, theme::SUBHEAD, t.text2)),
        )
        .child(el().grow(1.0).shrink().min_w(0.0).child(value));
    if let Some(tr) = trailing {
        r = r.child(tr);
    }
    r
}

fn credential_detail(s: &PasswordsApp, idx: usize, t: Theme) -> El {
    let cred = &s.vault.credentials[idx];
    let title = cred.display_title();
    let host = cred.clean_host().to_owned();
    let finding = s.security.by_index.get(idx);

    let modified_str = if cred.mdat > 0.0 {
        format!("Last modified {}", format_relative_ts(cred.mdat as i64))
    } else {
        "iCloud Keychain".into()
    };

    let pw_clone = cred.password.clone();
    let user_clone = cred.username.clone();
    let code_clone = cred.verification_code.clone();
    let url_clone = if !cred.url.is_empty() {
        cred.url.clone()
    } else {
        cred.domain.clone()
    };

    // Quiet, confident Apple header
    let fav = s.favicon_for(&host);
    let mut hero = row()
        .w_full()
        .center_y()
        .gap(14.0)
        .child(site_avatar(
            fav.map(|f| &f.pixels),
            fav.map(|f| f.backdrop).unwrap_or(IconBackdrop::NeutralPlate),
            &title,
            48.0,
            12.0,
            false,
            t,
        ))
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(label_trunc(&title, theme::PAGE_TITLE, t.text))
                .child(label_trunc(modified_str, theme::SMALL, t.text3)),
        );
    let editable = !cred.record_uuid.is_empty() && cred.group.trim().is_empty();
    if !cred.group.trim().is_empty() {
        hero = hero.child(pill_badge(cred.group.trim(), t.accent_text, 0.14));
    } else if editable {
        hero = hero.child(
            secondary_btn("det-edit", Some(&PENCIL), "Edit", t)
                .on_press(move |s: &mut PasswordsApp| s.open_edit_password_sheet(idx)),
        );
    }

    // Primary Credentials Card (User Name, Password, Verification Code)
    let mut cred_rows = Vec::new();

    if !cred.username.is_empty() {
        let u = user_clone.clone();
        let u_row = user_clone.clone();
        cred_rows.push(
            kv_row(
                "det-row-user",
                "User Name",
                label_trunc(&cred.username, theme::BODY, t.text),
                Some(
                    icon_btn("det-copy-user", &icons::COPY, 13.5, t.text3, "Copy User Name", t)
                        .on_press(move |s: &mut PasswordsApp, tx: &mut Tx| {
                            s.copy_plain_with_toast(&u, "User Name", tx);
                        }),
                ),
                t,
            )
            .hover(t.hover)
            .cursor(Cursor::Pointer)
            .on_press(move |s: &mut PasswordsApp, tx: &mut Tx| {
                s.copy_plain_with_toast(&u_row, "User Name", tx);
            }),
        );
    }

    if !cred.password.is_empty() {
        let pw = pw_clone.clone();
        let pw_click = pw_clone.clone();
        let display_pw = if s.password_revealed {
            cred.password.clone()
        } else {
            "••••••••••••".to_owned()
        };

        let mut pw_val = row()
            .w_full()
            .center_y()
            .gap(10.0)
            .child(
                label_trunc(
                    display_pw,
                    if s.password_revealed {
                        theme::MONO
                    } else {
                        theme::BODY
                    },
                    t.text,
                )
                .grow(1.0)
                .shrink(),
            );
        if s.password_revealed
            && let Some(st) = finding.and_then(|f| f.strength)
        {
            let col = match st {
                Strength::Strong => t.green,
                Strength::Fair => t.orange,
                Strength::Weak => t.red,
            };
            pw_val = pw_val.child(pill_badge(st.label(), col, 0.14));
        }

        let pw_actions = row()
            .center_y()
            .gap(2.0)
            .child(
                icon_btn(
                    "det-toggle-pw",
                    if s.password_revealed {
                        &icons::EYE_OFF
                    } else {
                        &icons::EYE
                    },
                    14.5,
                    if s.password_revealed {
                        t.accent_text
                    } else {
                        t.text3
                    },
                    if s.password_revealed {
                        "Hide Password"
                    } else {
                        "Reveal Password"
                    },
                    t,
                )
                .on_press(|s: &mut PasswordsApp| s.password_revealed = !s.password_revealed),
            )
            .child(
                icon_btn(
                    "det-copy-pw",
                    &icons::COPY,
                    13.5,
                    t.text3,
                    "Copy Password",
                    t,
                )
                .on_press(move |s: &mut PasswordsApp, tx: &mut Tx| {
                    s.copy_secret_with_toast(&pw, "Password", tx);
                }),
            );

        cred_rows.push(
            kv_row("det-row-pw", "Password", pw_val, Some(pw_actions), t)
                .hover(t.hover)
                .cursor(Cursor::Pointer)
                .on_press(move |s: &mut PasswordsApp, tx: &mut Tx| {
                    s.copy_secret_with_toast(&pw_click, "Password", tx);
                }),
        );
    }

    if cred.has_totp {
        let period = (cred.totp_period.max(1)) as f32;
        let rem = ((cred.totp_expires as f64) - s.now_unix).clamp(0.0, period as f64) as f32;
        let formatted = format_totp_code(&cred.verification_code);
        let code_copy = code_clone.clone();
        let code_click = code_clone.clone();

        let code_val = row()
            .center_y()
            .gap(12.0)
            .child(label(
                formatted,
                theme::MONO_CODE,
                if rem <= 5.0 { t.red } else { t.text },
            ))
            .child(countdown_ring(rem, period, 26.0, 2.4, t));

        cred_rows.push(
            kv_row(
                "det-row-totp",
                "Verification Code",
                code_val,
                Some(
                    icon_btn(
                        "det-copy-totp",
                        &icons::COPY,
                        13.5,
                        t.text3,
                        "Copy Verification Code",
                        t,
                    )
                    .on_press(move |s: &mut PasswordsApp, tx: &mut Tx| {
                        s.copy_secret_with_toast(&code_copy, "Verification Code", tx);
                    }),
                ),
                t,
            )
            .hover(t.hover)
            .cursor(Cursor::Pointer)
            .on_press(move |s: &mut PasswordsApp, tx: &mut Tx| {
                s.copy_secret_with_toast(&code_click, "Verification Code", tx);
            }),
        );
    }

    let mut stack = col()
        .key(format!("det-scroll-cred-{idx}"))
        .w_full()
        .grow(1.0)
        .shrink()
        .min_h(0.0)
        .px(32.0)
        .pt(6.0)
        .pb(32.0)
        .gap(18.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(hero);

    if !cred_rows.is_empty() {
        stack = stack.child(apple_card("det-card-creds", cred_rows, t));
    }

    // Security Recommendations Card (only shown when actually relevant)
    if let Some(f) = finding
        && f.has_issue()
    {
        let mut sec_rows = Vec::new();
        if f.is_weak {
            sec_rows.push(kv_row(
                "det-sec-weak",
                "Security",
                label_wrap(
                    "Easily guessed password. Update it on the website to improve security.",
                    theme::BODY,
                    t.red,
                ),
                Some(ic(&icons::SHIELD_ALERT, 16.0, t.red)),
                t,
            ));
        }
        if !f.reused_with.is_empty() {
            let names: Vec<String> = f
                .reused_with
                .iter()
                .filter_map(|&other| s.vault.credentials.get(other).map(|c| c.display_title()))
                .take(4)
                .collect();
            let extra = f.reused_with.len().saturating_sub(names.len());
            let mut msg = format!("Reused on {}", names.join(", "));
            if extra > 0 {
                msg.push_str(&format!(" and {extra} more"));
            }
            sec_rows.push(kv_row(
                "det-sec-reused",
                "Reused Password",
                label_wrap(msg, theme::BODY, t.orange),
                Some(ic(&icons::ALERT, 16.0, t.orange)),
                t,
            ));
        }
        stack = stack.child(apple_card("det-card-sec", sec_rows, t));
    }

    // Websites, Linked Passkeys, and Notes Card
    let matching_passkeys: Vec<(usize, String, String)> = s
        .vault
        .passkeys
        .iter()
        .enumerate()
        .filter(|(_, pk)| {
            let rp = clean_domain(&pk.rp_id).to_lowercase();
            let h = host.to_lowercase();
            !rp.is_empty()
                && !h.is_empty()
                && (rp == h || h.ends_with(&format!(".{rp}")) || rp.ends_with(&format!(".{h}")))
        })
        .map(|(i, pk)| (i, pk.rp_id.clone(), pk.user_name.clone()))
        .collect();

    let mut meta_rows = Vec::new();
    if !host.is_empty() {
        let open_u = url_clone.clone();
        let open_u2 = url_clone.clone();
        meta_rows.push(
            kv_row(
                "det-row-website",
                "Website",
                label_trunc(&host, theme::BODY, t.accent_text),
                Some(
                    row()
                        .center_y()
                        .gap(5.0)
                        .child(label(
                            if s.cirrus_installed { "Cirrus" } else { "Open" },
                            theme::SMALL,
                            t.text3,
                        ))
                        .child(ic(&icons::EXTERNAL, 12.5, t.text3)),
                ),
                t,
            )
            .hover(t.hover)
            .cursor(Cursor::Pointer)
            .on_press(move |_s: &mut PasswordsApp| daemon::open_url(&open_u))
            .role("link")
            .label(format!("Open {open_u2}")),
        );
    }

    for (pk_idx, rp, uname) in matching_passkeys {
        meta_rows.push(kv_row(
            &format!("det-row-linked-pk-{pk_idx}"),
            "Passkey",
            label_trunc(
                if uname.is_empty() {
                    rp
                } else {
                    format!("{rp} · {uname}")
                },
                theme::BODY,
                t.text,
            ),
            Some(ic(&icons::PASSKEY, 14.5, t.indigo)),
            t,
        ));
    }

    if !cred.notes.trim().is_empty() {
        let notes = cred.notes.clone();
        let notes_copy = cred.notes.clone();
        meta_rows.push(
            kv_row(
                "det-row-notes",
                "Notes",
                label_wrap(notes, theme::BODY, t.text),
                Some(
                    icon_btn("det-copy-notes", &icons::COPY, 13.5, t.text3, "Copy Notes", t)
                        .on_press(move |s: &mut PasswordsApp, tx: &mut Tx| {
                            s.copy_plain_with_toast(&notes_copy, "Notes", tx);
                        }),
                ),
                t,
            )
            .hover(t.hover),
        );
    }

    if !meta_rows.is_empty() {
        stack = stack.child(apple_card("det-card-meta", meta_rows, t));
    }

    if editable {
        stack = stack.child(
            row()
                .w_full()
                .pt(2.0)
                .justify_end()
                .child(
                    destructive_btn("det-delete-pw", Some(&TRASH), "Delete Password", t)
                        .on_press(move |s: &mut PasswordsApp| s.ask_delete_password(idx)),
                ),
        );
    }

    stack
}

fn passkey_detail(s: &PasswordsApp, idx: usize, t: Theme) -> El {
    let pk = &s.vault.passkeys[idx];
    let title = pk.display_title().to_owned();
    let rp = pk.rp_id.clone();
    let rp_open = rp.clone();
    let uname = pk.user_name.clone();
    let dname = pk.display_name.clone();

    let fav = s.favicon_for(&rp);
    let hero = row()
        .w_full()
        .center_y()
        .gap(14.0)
        .child(site_avatar(
            fav.map(|f| &f.pixels),
            fav.map(|f| f.backdrop).unwrap_or(IconBackdrop::NeutralPlate),
            &title,
            48.0,
            12.0,
            false,
            t,
        ))
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(label_trunc(&title, theme::PAGE_TITLE, t.text))
                .child(label("iCloud Passkey", theme::SMALL, t.text3)),
        )
        .child(pill_badge("P-256", t.indigo, 0.14));

    let mut rows = vec![
        kv_row(
            "pk-rp",
            "Website",
            label_trunc(&rp, theme::BODY, t.accent_text),
            Some(
                row()
                    .center_y()
                    .gap(5.0)
                    .child(label(
                        if s.cirrus_installed { "Cirrus" } else { "Open" },
                        theme::SMALL,
                        t.text3,
                    ))
                    .child(ic(&icons::EXTERNAL, 12.5, t.text3)),
            ),
            t,
        )
        .hover(t.hover)
        .cursor(Cursor::Pointer)
        .on_press(move |_s: &mut PasswordsApp| daemon::open_url(&rp_open)),
    ];

    if !uname.is_empty() {
        let u = uname.clone();
        rows.push(
            kv_row(
                "pk-user",
                "User Name",
                label_trunc(&uname, theme::BODY, t.text),
                Some(
                    icon_btn("pk-copy-user", &icons::COPY, 13.5, t.text3, "Copy User Name", t)
                        .on_press(move |s: &mut PasswordsApp, tx: &mut Tx| {
                            s.copy_plain_with_toast(&u, "User Name", tx);
                        }),
                ),
                t,
            )
            .hover(t.hover),
        );
    }
    if !dname.is_empty() && dname != uname {
        rows.push(kv_row(
            "pk-display",
            "Display Name",
            label_trunc(&dname, theme::BODY, t.text),
            None,
            t,
        ));
    }
    if pk.mdat > 0.0 {
        rows.push(kv_row(
            "pk-mdat",
            "Modified",
            label(format_relative_ts(pk.mdat as i64), theme::BODY, t.text2),
            None,
            t,
        ));
    }

    let deletable = !pk.record_uuid.is_empty() && pk.group.trim().is_empty();

    let mut stack = col()
        .key(format!("det-scroll-pk-{idx}"))
        .w_full()
        .grow(1.0)
        .shrink()
        .min_h(0.0)
        .px(32.0)
        .pt(6.0)
        .pb(32.0)
        .gap(18.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(hero)
        .child(apple_card("pk-card", rows, t));

    if deletable {
        stack = stack.child(
            row()
                .w_full()
                .pt(2.0)
                .justify_end()
                .child(
                    destructive_btn("det-delete-pk", Some(&TRASH), "Delete Passkey", t)
                        .on_press(move |s: &mut PasswordsApp| s.ask_delete_passkey(idx)),
                ),
        );
    }

    stack
}

fn wifi_detail(s: &PasswordsApp, idx: usize, t: Theme) -> El {
    let w = &s.vault.wifi[idx];
    let ssid = w.display_name().to_owned();
    let pw = w.password.clone();
    let pw_click = pw.clone();
    let ssid_copy = ssid.clone();

    let hero = row()
        .w_full()
        .center_y()
        .gap(14.0)
        .child(
            el().size(48.0, 48.0)
                .radius(12.0)
                .continuous_corners()
                .center()
                .fill(t.green.alpha(if t.dark { 0.20 } else { 0.14 }))
                .child(ic(&icons::WIFI, 23.0, t.green)),
        )
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(label_trunc(&ssid, theme::PAGE_TITLE, t.text))
                .child(label("Wi-Fi Network", theme::SMALL, t.text3)),
        )
        .child(spacer());

    let shown_pw = if s.wifi_password_revealed {
        pw.clone()
    } else {
        "••••••••••••".to_owned()
    };

    let rows = vec![
        kv_row(
            "wifi-ssid",
            "Network Name",
            label_trunc(&ssid, theme::BODY, t.text),
            Some(
                icon_btn("wifi-copy-ssid", &icons::COPY, 13.5, t.text3, "Copy Network Name", t)
                    .on_press(move |s: &mut PasswordsApp, tx: &mut Tx| {
                        s.copy_plain_with_toast(&ssid_copy, "Network Name", tx);
                    }),
            ),
            t,
        )
        .hover(t.hover),
        kv_row(
            "wifi-pw",
            "Password",
            label_trunc(
                shown_pw,
                if s.wifi_password_revealed {
                    theme::MONO
                } else {
                    theme::BODY
                },
                t.text,
            ),
            Some(
                row()
                    .center_y()
                    .gap(2.0)
                    .child(
                        icon_btn(
                            "wifi-toggle-pw",
                            if s.wifi_password_revealed {
                                &icons::EYE_OFF
                            } else {
                                &icons::EYE
                            },
                            14.5,
                            if s.wifi_password_revealed {
                                t.accent_text
                            } else {
                                t.text3
                            },
                            "Toggle Password",
                            t,
                        )
                        .on_press(|s: &mut PasswordsApp| {
                            s.wifi_password_revealed = !s.wifi_password_revealed;
                        }),
                    )
                    .child(
                        icon_btn("wifi-copy-pw", &icons::COPY, 13.5, t.text3, "Copy Password", t)
                            .on_press(move |s: &mut PasswordsApp, tx: &mut Tx| {
                                s.copy_secret_with_toast(&pw, "Wi-Fi Password", tx);
                            }),
                    ),
            ),
            t,
        )
        .hover(t.hover)
        .cursor(Cursor::Pointer)
        .on_press(move |s: &mut PasswordsApp, tx: &mut Tx| {
            s.copy_secret_with_toast(&pw_click, "Wi-Fi Password", tx);
        }),
    ];

    col()
        .key(format!("det-scroll-wifi-{idx}"))
        .w_full()
        .grow(1.0)
        .shrink()
        .min_h(0.0)
        .px(32.0)
        .pt(6.0)
        .pb(32.0)
        .gap(18.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(hero)
        .child(apple_card("wifi-card", rows, t))
}
