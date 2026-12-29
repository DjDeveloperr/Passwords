//! Middle column: quiet macOS Passwords list with search, sort, inset hairline separators,
//! and a dedicated live 2FA Codes view.

use cupertino_kit::{
    ChildOpt, IconBackdrop, Theme, countdown_ring, divider_subtle, empty_state, ic, icons,
    inset_divider, label, label_trunc, search_field, site_avatar, theme,
};
use rune::{Color, Cursor, El, GrowthSpec, ScrollSpec, Tx, col, el, row};

use crate::model::{Category, SelectedItem, format_relative_ts, format_totp_code};
use crate::state::PasswordsApp;

pub const LIST_W: f32 = 318.0;

pub fn view(s: &PasswordsApp, width: f32, controls: Option<El>, t: Theme) -> El {
    let items = s.visible_items();
    let count = items.len();
    let is_codes = s.category == Category::Codes;
    let is_security = s.category == Category::Security;

    let list_bg = if t.dark {
        Color::srgb(0x0B0B0D)
    } else {
        Color::srgb(0xFFFFFF)
    };

    let top = col()
        .w_full()
        .px(14.0)
        .pt(12.0)
        .pb(10.0)
        .gap(10.0)
        .child(
            row()
                .w_full()
                .h(28.0)
                .center_y()
                .gap(8.0)
                .window_drag()
                .child(
                    label_trunc(s.category.title(), theme::TITLE2, t.text)
                        .grow(1.0)
                        .shrink(),
                )
                .child(label(count.to_string(), theme::NUM, t.text3))
                .child(
                    row()
                        .key("sort-btn")
                        .h(26.0)
                        .px(9.0)
                        .gap(4.0)
                        .center_y()
                        .radius(7.0)
                        .continuous_corners()
                        .fill(Color::TRANSPARENT)
                        .hover(t.hover)
                        .press(t.press)
                        .cursor(Cursor::Pointer)
                        .role("button")
                        .label(format!("Sort: {}", s.prefs.sort.label()))
                        .focusable(true)
                        .on_press(|s: &mut PasswordsApp| s.cycle_sort())
                        .child(label(s.prefs.sort.label(), theme::SMALL_STRONG, t.text2))
                        .child(ic(&icons::CHEVRON_DOWN, 11.0, t.text3)),
                ),
        )
        .child(search_field(
            "list-search",
            "list-search-input",
            "list-search-clear",
            "Search",
            &s.search,
            |s: &mut PasswordsApp| &mut s.search,
            |s: &mut PasswordsApp| {
                s.search.clear();
                s.ensure_valid_selection();
            },
            t,
        ));

    let list_body = if items.is_empty() {
        let has_query = !s.search.text.trim().is_empty();
        let (sym, title, sub) = if has_query {
            (
                &icons::SEARCH,
                "No Results",
                "Try a different website, username, or note.",
            )
        } else {
            match s.category {
                Category::Codes => (
                    &icons::CODES,
                    "No Verification Codes",
                    "Accounts with iCloud 2FA codes appear here.",
                ),
                Category::Passkeys => (
                    &icons::PASSKEY,
                    "No Passkeys",
                    "Synced iCloud Passkeys will appear here.",
                ),
                Category::Wifi => (
                    &icons::WIFI,
                    "No Wi-Fi Networks",
                    "Saved iCloud Keychain Wi-Fi networks appear here.",
                ),
                Category::Security => (
                    &icons::SHIELD_CHECK,
                    "No Security Issues",
                    "None of your saved passwords appear weak or reused.",
                ),
                _ => (
                    &icons::KEY,
                    "No Passwords",
                    "Sync iCloud Keychain to view your saved logins.",
                ),
            }
        };
        empty_state(sym, title, sub, None, t)
    } else {
        let keys = items.clone();
        let revision = s.vault_revision;
        let selected_key = s.selected.as_ref().map(|item| row_key(revision, item));
        let rows = col()
            .key("items-rows")
            .w_full()
            .growth(GrowthSpec::default())
            .virtual_rows(
                count,
                if is_codes { 62.0 } else { 54.0 },
                move |_: &PasswordsApp, pos| row_key(revision, &keys[pos]).into(),
                move |s: &PasswordsApp, pos| {
                    let item = &items[pos];
                    let selected = s.selected.as_ref() == Some(item);
                    let next_selected = items
                        .get(pos + 1)
                        .is_some_and(|next| s.selected.as_ref() == Some(next));
                    let content = match *item {
                        SelectedItem::Credential(i) => {
                            credential_row(s, i, selected, is_codes, is_security, t)
                        }
                        SelectedItem::Passkey(i) => passkey_row(s, i, selected, t),
                        SelectedItem::Wifi(i) => wifi_row(s, i, selected, t),
                    };
                    let mut entry = col().w_full().child(content);
                    if pos + 1 < count && !selected && !next_selected {
                        entry = entry.child(el().px(4.0).child(inset_divider(48.0, t)));
                    }
                    entry
                },
            )
            .virtual_rows_version(s.list_version())
            .reveal_selected(true)
            .virtual_selected_row(selected_key.as_deref())
            .on_visible_rows(PasswordsApp::on_visible_rows);

        col()
            .key("items-scroll")
            .w_full()
            .grow(1.0)
            .shrink()
            .min_h(0.0)
            .px(8.0)
            .py(6.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(rows)
    };

    col()
        .key("list-column")
        .w(width)
        .h_full()
        .fill(list_bg)
        .border_sides([0.0, t.hair, 0.0, 0.0], t.sep)
        .child_opt(controls)
        .child(top)
        .child(divider_subtle(t))
        .child(list_body)
}

// A vault index is stable through filtering and sorting, but can be reused after a mutation.
fn row_key(revision: u64, item: &SelectedItem) -> String {
    match item {
        SelectedItem::Credential(i) => format!("c{revision}-{i}"),
        SelectedItem::Passkey(i) => format!("p{revision}-{i}"),
        SelectedItem::Wifi(i) => format!("w{revision}-{i}"),
    }
}

fn selected_fill(selected: bool, t: Theme) -> (Color, Color, Color) {
    if selected {
        (t.accent, Color::WHITE, Color::WHITE.alpha(0.78))
    } else {
        (Color::TRANSPARENT, t.text, t.text2)
    }
}

fn row_avatar(
    s: &PasswordsApp,
    domain: &str,
    seed: &str,
    size: f32,
    radius: f32,
    selected: bool,
    t: Theme,
) -> El {
    let fav = s.favicon_for(domain);
    site_avatar(
        fav.as_ref().map(|f| &f.pixels),
        fav.as_ref()
            .map(|f| f.backdrop)
            .unwrap_or(IconBackdrop::NeutralPlate),
        seed,
        size,
        radius,
        selected,
        t,
    )
}

fn credential_row(
    s: &PasswordsApp,
    idx: usize,
    selected: bool,
    is_codes: bool,
    is_security: bool,
    t: Theme,
) -> El {
    let cred = &s.vault.credentials[idx];
    let title = cred.display_title();
    let subtitle = if !cred.username.trim().is_empty() {
        cred.username.clone()
    } else {
        cred.clean_host().to_owned()
    };

    let (fill, title_ink, sub_ink) = selected_fill(selected, t);

    let mut base = row()
        .key(format!("row-cred-{idx}"))
        .w_full()
        .min_h(if is_codes { 62.0 } else { 54.0 })
        .px(10.0)
        .py(8.0)
        .gap(11.0)
        .center_y()
        .radius(9.0)
        .continuous_corners()
        .fill(fill)
        .hover(if selected { fill } else { t.hover })
        .cursor(Cursor::Pointer)
        .role("option")
        .a11y_selected(selected)
        .label(format!("{title} {subtitle}"))
        .focusable(true)
        .on_press(move |s: &mut PasswordsApp| s.select_item(SelectedItem::Credential(idx)))
        .child(row_avatar(
            s,
            cred.clean_host(),
            &title,
            34.0,
            8.5,
            selected,
            t,
        ));

    if is_codes {
        let period = (cred.totp_period.max(1)) as f32;
        let rem = ((cred.totp_expires as f64) - s.now_unix).clamp(0.0, period as f64) as f32;
        let formatted = format_totp_code(&cred.verification_code);
        let raw_code = cred.verification_code.clone();

        let code_ink = if selected {
            Color::WHITE
        } else if rem <= 5.0 {
            t.red
        } else {
            t.text
        };

        let code_widget = row()
            .key(format!("row-code-copy-{idx}"))
            .px(6.0)
            .py(3.0)
            .gap(7.0)
            .center_y()
            .radius(7.0)
            .hover(if selected {
                Color::WHITE.alpha(0.16)
            } else {
                t.hover
            })
            .cursor(Cursor::Pointer)
            .role("button")
            .label(format!("Copy code {formatted}"))
            .on_press(move |s: &mut PasswordsApp, tx: &mut Tx| {
                s.select_item(SelectedItem::Credential(idx));
                s.copy_secret_with_toast(&raw_code, "Verification Code", tx);
            })
            .child(label(formatted, theme::MONO_CODE_LIST, code_ink))
            .child(countdown_ring(
                rem,
                period,
                20.0,
                2.0,
                if selected {
                    let mut st = t;
                    st.accent = Color::WHITE;
                    st.track = Color::WHITE.alpha(0.28);
                    st
                } else {
                    t
                },
            ));

        base = base
            .child(
                col()
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .gap(1.5)
                    .child(label_trunc(title, theme::BODY_STRONG, title_ink))
                    .child(label_trunc(subtitle, theme::SMALL, sub_ink)),
            )
            .child(code_widget);
    } else {
        let finding = s.security.by_index.get(idx);
        let trailing_glyph = if is_security {
            finding.and_then(|f| {
                if f.is_weak {
                    Some(ic(
                        &icons::SHIELD_ALERT,
                        14.0,
                        if selected { Color::WHITE } else { t.red },
                    ))
                } else if !f.reused_with.is_empty() {
                    Some(ic(
                        &icons::ALERT,
                        14.0,
                        if selected { Color::WHITE } else { t.orange },
                    ))
                } else {
                    None
                }
            })
        } else if cred.has_totp {
            Some(ic(
                &icons::CODES,
                13.5,
                if selected {
                    Color::WHITE.alpha(0.85)
                } else {
                    t.text3
                },
            ))
        } else {
            None
        };

        base = base.child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(1.5)
                .child(label_trunc(title, theme::BODY_STRONG, title_ink))
                .child(label_trunc(subtitle, theme::SMALL, sub_ink)),
        );
        if let Some(g) = trailing_glyph {
            base = base.child(g);
        }
    }
    base
}

fn passkey_row(s: &PasswordsApp, idx: usize, selected: bool, t: Theme) -> El {
    let pk = &s.vault.passkeys[idx];
    let title = pk.display_title().to_owned();
    let sub = if !pk.user_name.is_empty() {
        pk.user_name.clone()
    } else {
        pk.display_name.clone()
    };
    let (fill, title_ink, sub_ink) = selected_fill(selected, t);

    row()
        .key(format!("row-pk-{idx}"))
        .w_full()
        .min_h(54.0)
        .px(10.0)
        .py(8.0)
        .gap(11.0)
        .center_y()
        .radius(9.0)
        .continuous_corners()
        .fill(fill)
        .hover(if selected { fill } else { t.hover })
        .cursor(Cursor::Pointer)
        .role("option")
        .a11y_selected(selected)
        .focusable(true)
        .on_press(move |s: &mut PasswordsApp| s.select_item(SelectedItem::Passkey(idx)))
        .child(row_avatar(s, &pk.rp_id, &title, 34.0, 8.5, selected, t))
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(1.5)
                .child(label_trunc(title, theme::BODY_STRONG, title_ink))
                .child(label_trunc(sub, theme::SMALL, sub_ink)),
        )
        .child(ic(
            &icons::PASSKEY,
            14.0,
            if selected {
                Color::WHITE.alpha(0.85)
            } else {
                t.text3
            },
        ))
}

fn wifi_row(s: &PasswordsApp, idx: usize, selected: bool, t: Theme) -> El {
    let w = &s.vault.wifi[idx];
    let name = w.display_name().to_owned();
    let sub = if w.mdat > 0.0 {
        format!("Updated {}", format_relative_ts(w.mdat as i64))
    } else {
        "Wi-Fi Network".into()
    };
    let (fill, title_ink, sub_ink) = selected_fill(selected, t);

    row()
        .key(format!("row-wifi-{idx}"))
        .w_full()
        .min_h(54.0)
        .px(10.0)
        .py(8.0)
        .gap(11.0)
        .center_y()
        .radius(9.0)
        .continuous_corners()
        .fill(fill)
        .hover(if selected { fill } else { t.hover })
        .cursor(Cursor::Pointer)
        .role("option")
        .a11y_selected(selected)
        .focusable(true)
        .on_press(move |s: &mut PasswordsApp| s.select_item(SelectedItem::Wifi(idx)))
        .child(
            el().size(34.0, 34.0)
                .radius(8.5)
                .continuous_corners()
                .center()
                .fill(if selected {
                    Color::WHITE.alpha(0.20)
                } else {
                    t.green.alpha(if t.dark { 0.20 } else { 0.14 })
                })
                .child(ic(
                    &icons::WIFI,
                    16.0,
                    if selected { Color::WHITE } else { t.green },
                )),
        )
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(1.5)
                .child(label_trunc(name, theme::BODY_STRONG, title_ink))
                .child(label_trunc(sub, theme::SMALL, sub_ink)),
        )
}
