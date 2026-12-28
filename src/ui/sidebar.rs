//! Left Liquid Glass sidebar: Apple Passwords category tile grid, Shared Groups, and sync footer.

use cupertino_kit::{
    Theme, category_tile, divider_subtle, docked_pane, ic, icon_btn, icons, label, label_trunc,
    theme,
};
use rune::{Color, Cursor, El, ScrollSpec, Side, col, el, row};

use crate::model::{Category, format_relative_ts};
use crate::state::PasswordsApp;

pub const SIDEBAR_W: f32 = 256.0;

pub fn view(s: &PasswordsApp, width: f32, t: Theme) -> El {
    let all_count = s.vault.credentials.len();
    let passkey_count = s.vault.passkeys.len();
    let codes_count = s.vault.credentials.iter().filter(|c| c.has_totp).count();
    let wifi_count = s.vault.wifi.len();
    let security_count = s.security.issue_count;

    let groups = s.vault.shared_groups();
    let codes_tile_color = if t.dark {
        Color::srgb(0x1498AE)
    } else {
        Color::srgb(0x0E8A9F)
    };

    let header = row()
        .w_full()
        .h(44.0)
        .px(14.0)
        .center_y()
        .gap(8.0)
        .window_drag()
        .child(
            el().size(22.0, 22.0)
                .radius(6.0)
                .continuous_corners()
                .center()
                .fill(t.accent)
                .child(ic(&icons::KEY, 12.0, Color::WHITE)),
        )
        .child(label("Passwords", theme::HEADLINE, t.text));

    let tiles = col()
        .w_full()
        .gap(8.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    category_tile(
                        "tile-all",
                        &icons::KEY,
                        t.blue,
                        "All",
                        all_count,
                        s.category == Category::All,
                        t,
                    )
                    .on_press(|s: &mut PasswordsApp| s.select_category(Category::All)),
                )
                .child(
                    category_tile(
                        "tile-passkeys",
                        &icons::PASSKEY,
                        t.indigo,
                        "Passkeys",
                        passkey_count,
                        s.category == Category::Passkeys,
                        t,
                    )
                    .on_press(|s: &mut PasswordsApp| s.select_category(Category::Passkeys)),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    category_tile(
                        "tile-codes",
                        &icons::CODES,
                        codes_tile_color,
                        "Codes",
                        codes_count,
                        s.category == Category::Codes,
                        t,
                    )
                    .on_press(|s: &mut PasswordsApp| s.select_category(Category::Codes)),
                )
                .child(
                    category_tile(
                        "tile-wifi",
                        &icons::WIFI,
                        t.green,
                        "Wi-Fi",
                        wifi_count,
                        s.category == Category::Wifi,
                        t,
                    )
                    .on_press(|s: &mut PasswordsApp| s.select_category(Category::Wifi)),
                ),
        )
        .child(
            security_banner_tile(
                security_count,
                s.category == Category::Security,
                t,
            )
            .on_press(|s: &mut PasswordsApp| s.select_category(Category::Security)),
        );

    let mut groups_col = col().w_full().gap(2.0);
    if !groups.is_empty() {
        groups_col = groups_col.child(
            el().pt(14.0)
                .pb(5.0)
                .px(6.0)
                .child(label("SHARED GROUPS", theme::SECTION_LABEL, t.text3)),
        );
        for (name, count) in groups {
            let active = s.category == Category::Group(name.clone());
            let target = name.clone();
            let row_el = row()
                .key(format!("grp-{name}"))
                .w_full()
                .h(34.0)
                .px(10.0)
                .gap(9.0)
                .center_y()
                .radius(8.0)
                .continuous_corners()
                .fill(if active {
                    t.glass.sel
                } else {
                    Color::TRANSPARENT
                })
                .hover(if active { t.glass.sel } else { t.glass.hover })
                .cursor(Cursor::Pointer)
                .role("tab")
                .a11y_selected(active)
                .label(format!("{name}, {count}"))
                .focusable(true)
                .on_press(move |s: &mut PasswordsApp| {
                    s.select_category(Category::Group(target.clone()));
                })
                .child(ic(
                    &icons::USERS,
                    14.5,
                    if active { t.accent_text } else { t.text2 },
                ))
                .child(
                    label_trunc(
                        name.clone(),
                        if active {
                            theme::BODY_STRONG
                        } else {
                            theme::BODY
                        },
                        if active { t.text } else { t.text2 },
                    )
                    .grow(1.0)
                    .shrink(),
                )
                .child(label(count.to_string(), theme::NUM, t.text3));
            groups_col = groups_col.child(row_el);
        }
    }

    let sync_subtitle = if s.syncing {
        "Syncing with iCloud…".to_owned()
    } else if s.status.last_sync_ts > 0 {
        format!("Synced {}", format_relative_ts(s.status.last_sync_ts))
    } else {
        "iCloud Keychain".to_owned()
    };

    let footer = col()
        .w_full()
        .gap(8.0)
        .child(divider_subtle(t))
        .child(
            row()
                .w_full()
                .px(4.0)
                .center_y()
                .gap(8.0)
                .child(ic(
                    if s.status.hardware_backed {
                        &icons::SHIELD_CHECK
                    } else {
                        &icons::CLOUD
                    },
                    14.5,
                    if s.syncing { t.accent_text } else { t.green },
                ))
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .child(label_trunc(
                            if s.status.account.is_empty() {
                                "iCloud Keychain"
                            } else {
                                s.status.account.as_str()
                            },
                            theme::SMALL_STRONG,
                            t.text,
                        ))
                        .child(label_trunc(sync_subtitle, theme::CAPTION, t.text3)),
                )
                .child(
                    icon_btn(
                        "sb-settings",
                        &icons::SETTINGS,
                        14.5,
                        t.text2,
                        "Settings (Ctrl+,)",
                        t,
                    )
                    .on_press(|s: &mut PasswordsApp| {
                        s.settings_open = true;
                        s.confirm_signout = false;
                    }),
                ),
        );

    let body = col()
        .w(width)
        .h_full()
        .pb(12.0)
        .child(header)
        .child(
            col()
                .key("sidebar-scroll")
                .w_full()
                .grow(1.0)
                .shrink()
                .min_h(0.0)
                .px(12.0)
                .pt(6.0)
                .pb(10.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(tiles)
                .child(groups_col),
        )
        .child(el().w_full().px(12.0).child(footer));

    docked_pane(body, Side::Right, false, t)
}

/// Full-width Security summary tile beneath the 2x2 category grid — eliminates any awkward half-row gap.
fn security_banner_tile(count: usize, selected: bool, t: Theme) -> El {
    let badge_color = if count > 0 { t.orange } else { t.green };
    let sym = if count > 0 {
        &icons::SHIELD_ALERT
    } else {
        &icons::SHIELD_CHECK
    };

    let bg = if selected {
        badge_color
    } else if t.dark {
        Color::WHITE.alpha(0.075)
    } else {
        Color::WHITE.alpha(0.86)
    };
    let hover_bg = if selected {
        badge_color
    } else if t.dark {
        Color::WHITE.alpha(0.12)
    } else {
        Color::WHITE
    };
    let border_col = if selected {
        Color::TRANSPARENT
    } else if t.dark {
        Color::WHITE.alpha(0.08)
    } else {
        Color::BLACK.alpha(0.06)
    };
    let badge_bg = if selected { Color::WHITE } else { badge_color };
    let icon_col = if selected { badge_color } else { Color::WHITE };
    let title_col = if selected { Color::WHITE } else { t.text };
    let count_col = if selected { Color::WHITE } else { t.text2 };

    row()
        .key("tile-security")
        .w_full()
        .h(46.0)
        .px(11.0)
        .gap(10.0)
        .center_y()
        .radius(12.0)
        .continuous_corners()
        .fill(bg)
        .hover(hover_bg)
        .border(t.hair, border_col)
        .cursor(Cursor::Pointer)
        .role("tab")
        .a11y_selected(selected)
        .label(format!("Security, {count}"))
        .focusable(true)
        .child(
            el().size(26.0, 26.0)
                .radius(13.0)
                .center()
                .fill(badge_bg)
                .child(ic(sym, 14.0, icon_col)),
        )
        .child(
            label_trunc("Security", theme::SMALL_STRONG, title_col)
                .grow(1.0)
                .shrink(),
        )
        .child(label(count.to_string(), theme::TILE_COUNT, count_col))
}
