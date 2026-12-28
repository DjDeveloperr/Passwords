//! Apple Account sign-in onboarding wizard, Lock Screen, Daemon Error screen, and Settings sheet.

use cupertino_kit::{
    Accent, Appearance, Theme, Tint, accent_btn, destructive_btn, divider_subtle,
    glass_over_compositor, ic, icon_btn, icons, inset_divider, label, label_trunc, label_wrap,
    labeled_secret_field, labeled_text_field, modal_sheet, pill_badge, pin_fill, secondary_btn,
    spacer, switch_control, theme,
};
use rune::{Align, Color, Cursor, El, Tx, col, el, row};

use crate::state::{OnboardingStep, PasswordsApp};

pub fn onboarding_view(s: &PasswordsApp, t: Theme) -> El {
    let icon_bg = t.accent;

    let step_content = match s.onboarding_step {
        OnboardingStep::Credentials => col()
            .w_full()
            .gap(14.0)
            .child(labeled_text_field(
                "ob-apple-id",
                "ob-apple-id-in",
                "Apple Account",
                "name@icloud.com",
                &s.apple_id,
                |s: &mut PasswordsApp| &mut s.apple_id,
                Some(|_s: &mut PasswordsApp, tx: &mut Tx| {
                    tx.focus("ob-apple-pw-in", true);
                }),
                t,
            ))
            .child(labeled_secret_field(
                "ob-apple-pw",
                "ob-apple-pw-in",
                "Password",
                "Required",
                &s.apple_password,
                |s: &mut PasswordsApp| &mut s.apple_password,
                Some(|s: &mut PasswordsApp, _tx: &mut Tx| s.submit_login_credentials()),
                t,
            ))
            .child(
                row()
                    .w_full()
                    .pt(4.0)
                    .gap(10.0)
                    .center_y()
                    .child(ic(&icons::SHIELD_CHECK, 15.0, t.green))
                    .child(
                        label_wrap(
                            "End-to-end encrypted iCloud Keychain sync. Shared automatically with Cirrus.",
                            theme::CAPTION,
                            t.text3,
                        )
                        .grow(1.0)
                        .shrink(),
                    ),
            )
            .child(
                el().w_full().pt(4.0).child(
                    accent_btn(
                        "ob-continue",
                        None,
                        if s.onboarding_busy {
                            "Signing In…"
                        } else {
                            "Continue"
                        },
                        t,
                    )
                    .w_full()
                    .h(38.0)
                    .disabled(s.onboarding_busy)
                    .on_press(|s: &mut PasswordsApp| s.submit_login_credentials()),
                ),
            ),

        OnboardingStep::TwoFactor => col()
            .w_full()
            .gap(14.0)
            .child(label_wrap(
                if s.onboarding_message.is_empty() {
                    "Enter the 6-digit verification code sent to your trusted Apple devices."
                } else {
                    s.onboarding_message.as_str()
                },
                theme::BODY,
                t.text2,
            ))
            .child(labeled_text_field(
                "ob-2fa",
                "ob-2fa-in",
                "Verification Code",
                "000 000",
                &s.twofa_code,
                |s: &mut PasswordsApp| &mut s.twofa_code,
                Some(|s: &mut PasswordsApp, _tx: &mut Tx| s.submit_login_2fa()),
                t,
            ))
            .child(
                row()
                    .w_full()
                    .pt(6.0)
                    .justify_between()
                    .child(
                        secondary_btn("ob-2fa-back", Some(&icons::CHEVRON_LEFT), "Back", t)
                            .disabled(s.onboarding_busy)
                            .on_press(|s: &mut PasswordsApp| s.cancel_onboarding_step()),
                    )
                    .child(
                        accent_btn(
                            "ob-2fa-verify",
                            None,
                            if s.onboarding_busy {
                                "Verifying…"
                            } else {
                                "Verify"
                            },
                            t,
                        )
                        .disabled(s.onboarding_busy)
                        .on_press(|s: &mut PasswordsApp| s.submit_login_2fa()),
                    ),
            ),

        OnboardingStep::DevicePasscode => {
            let mut bottle_list = col()
                .w_full()
                .radius(10.0)
                .continuous_corners()
                .fill(t.surface_alt)
                .border(t.hair, t.sep)
                .clip_rounded(10.0);
            let total = s.bottles.len();
            for (i, b) in s.bottles.iter().enumerate() {
                let active = s.selected_bottle == i;
                let idx = b.index;
                bottle_list = bottle_list.child(
                    row()
                        .key(format!("bottle-{i}"))
                        .w_full()
                        .h(40.0)
                        .px(12.0)
                        .gap(10.0)
                        .center_y()
                        .fill(if active {
                            t.accent.alpha(0.16)
                        } else {
                            Color::TRANSPARENT
                        })
                        .hover(t.hover)
                        .cursor(Cursor::Pointer)
                        .on_press(move |s: &mut PasswordsApp| s.selected_bottle = idx)
                        .child(label_trunc(&b.label, theme::BODY, t.text).grow(1.0).shrink())
                        .child(if active {
                            ic(&icons::CHECK, 14.0, t.accent_text)
                        } else {
                            el().size(14.0, 14.0)
                        }),
                );
                if i + 1 < total {
                    bottle_list = bottle_list.child(inset_divider(12.0, t));
                }
            }

            col()
                .w_full()
                .gap(14.0)
                .child(label_wrap(
                    "Choose a trusted Apple device and enter its passcode to unlock iCloud Keychain on this machine.",
                    theme::BODY,
                    t.text2,
                ))
                .child(bottle_list)
                .child(labeled_secret_field(
                    "ob-passcode",
                    "ob-passcode-in",
                    "Device Passcode",
                    "Enter passcode",
                    &s.device_passcode,
                    |s: &mut PasswordsApp| &mut s.device_passcode,
                    Some(|s: &mut PasswordsApp, _tx: &mut Tx| s.submit_login_passcode()),
                    t,
                ))
                .child(
                    row()
                        .key("ob-confirm-escrow")
                        .w_full()
                        .gap(10.0)
                        .center_y()
                        .cursor(Cursor::Pointer)
                        .on_press(|s: &mut PasswordsApp| s.confirm_escrow = !s.confirm_escrow)
                        .child(switch_control(
                            "ob-confirm-sw",
                            s.confirm_escrow,
                            "Confirm device passcode",
                            t,
                        ))
                        .child(
                            label_wrap(
                                "I understand Apple limits failed passcode attempts.",
                                theme::CAPTION,
                                t.text2,
                            )
                            .grow(1.0)
                            .shrink(),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .pt(4.0)
                        .justify_between()
                        .child(
                            secondary_btn("ob-pc-back", Some(&icons::CHEVRON_LEFT), "Back", t)
                                .disabled(s.onboarding_busy)
                                .on_press(|s: &mut PasswordsApp| s.cancel_onboarding_step()),
                        )
                        .child(
                            accent_btn(
                                "ob-pc-unlock",
                                Some(&icons::UNLOCK),
                                if s.onboarding_busy {
                                    "Unlocking…"
                                } else {
                                    "Unlock Keychain"
                                },
                                t,
                            )
                            .disabled(s.onboarding_busy)
                            .on_press(|s: &mut PasswordsApp| s.submit_login_passcode()),
                        ),
                )
        }
    };

    let mut card_body = col()
        .w(410.0)
        .px(28.0)
        .py(28.0)
        .gap(18.0)
        .child(
            col()
                .w_full()
                .items_center()
                .gap(10.0)
                .child(
                    el().size(56.0, 56.0)
                        .radius(15.0)
                        .continuous_corners()
                        .center()
                        .fill(icon_bg)
                        .child(ic(&icons::KEY, 27.0, Color::WHITE)),
                )
                .child(label("Passwords", theme::LARGE_TITLE, t.text))
                .child(label(
                    match s.onboarding_step {
                        OnboardingStep::Credentials => "Sign in with your Apple Account",
                        OnboardingStep::TwoFactor => "Two-Factor Authentication",
                        OnboardingStep::DevicePasscode => "Unlock iCloud Keychain",
                    },
                    theme::SUBHEAD,
                    t.text2,
                )),
        )
        .child(step_content);

    if let Some(err) = &s.onboarding_error {
        card_body = card_body.child(
            row()
                .w_full()
                .px(12.0)
                .py(9.0)
                .gap(8.0)
                .center_y()
                .radius(9.0)
                .fill(t.red.alpha(0.14))
                .child(ic(&icons::ALERT, 14.5, t.red))
                .child(label_wrap(err.as_str(), theme::SMALL, t.red).grow(1.0).shrink()),
        );
    }

    let bg = if t.glass.solid {
        if t.dark {
            Color::srgb(0x0D0D0F)
        } else {
            Color::srgb(0xF2F2F7)
        }
    } else {
        Color::TRANSPARENT
    };

    let card_shell = if t.glass.solid {
        el().radius(18.0)
            .continuous_corners()
            .fill(if t.dark {
                Color::srgb(0x1A1A1D)
            } else {
                Color::srgb(0xFFFFFF)
            })
            .border(
                t.hair,
                if t.dark {
                    Color::WHITE.alpha(0.09)
                } else {
                    Color::BLACK.alpha(0.08)
                },
            )
            .shadow(
                16.0,
                36.0,
                Color::BLACK.alpha(if t.dark { 0.42 } else { 0.10 }),
            )
            .child(card_body)
    } else {
        glass_over_compositor(card_body, 18.0, Tint::Bar, t)
    };

    pin_fill(el().key("onboarding-root"))
        .fill(bg)
        .center()
        .child(
            el().pin(Some(0.0), Some(0.0), Some(0.0), None)
                .h(44.0)
                .window_drag(),
        )
        .child(card_shell)
}

pub fn lock_view(s: &PasswordsApp, t: Theme) -> El {
    let mut inner = col()
        .w(360.0)
        .px(28.0)
        .py(30.0)
        .items_center()
        .gap(14.0)
        .child(
            el().size(56.0, 56.0)
                .radius(15.0)
                .continuous_corners()
                .center()
                .fill(t.control)
                .child(ic(&icons::LOCK, 26.0, t.text)),
        )
        .child(label("Passwords is Locked", theme::PAGE_TITLE, t.text))
        .child(
            label_wrap(
                if s.status.account.is_empty() {
                    "Authenticate to view your saved passwords and verification codes."
                } else {
                    s.status.account.as_str()
                },
                theme::SUBHEAD,
                t.text2,
            )
            .align(Align::Center),
        )
        .child(
            el().pt(4.0).child(
                accent_btn(
                    "lock-unlock",
                    Some(&icons::UNLOCK),
                    if s.unlock_busy {
                        "Authenticating…"
                    } else {
                        "Unlock"
                    },
                    t,
                )
                .disabled(s.unlock_busy)
                .on_press(|s: &mut PasswordsApp| s.trigger_unlock()),
            ),
        );

    if let Some(err) = &s.unlock_error {
        inner = inner.child(label_wrap(err.as_str(), theme::SMALL, t.red).align(Align::Center));
    }

    let bg = if t.glass.solid {
        if t.dark {
            Color::srgb(0x0D0D0F)
        } else {
            Color::srgb(0xF2F2F7)
        }
    } else {
        Color::TRANSPARENT
    };

    pin_fill(el().key("lock-root"))
        .fill(bg)
        .center()
        .child(
            el().pin(Some(0.0), Some(0.0), Some(0.0), None)
                .h(44.0)
                .window_drag(),
        )
        .child(glass_over_compositor(inner, 18.0, Tint::Bar, t))
}

pub fn loading_view(t: Theme) -> El {
    pin_fill(el().key("loading-root"))
        .fill(if t.glass.solid {
            t.bg
        } else {
            Color::TRANSPARENT
        })
        .center()
        .child(
            col()
                .items_center()
                .gap(12.0)
                .child(
                    el().size(48.0, 48.0)
                        .radius(13.0)
                        .continuous_corners()
                        .center()
                        .fill(t.accent)
                        .child(ic(&icons::KEY, 23.0, Color::WHITE)),
                )
                .child(label("Connecting to iCloud Keychain…", theme::BODY, t.text2)),
        )
}

pub fn daemon_error_view(err: &str, t: Theme) -> El {
    let inner = col()
        .w(420.0)
        .px(28.0)
        .py(28.0)
        .items_center()
        .gap(14.0)
        .child(
            el().size(52.0, 52.0)
                .radius(14.0)
                .continuous_corners()
                .center()
                .fill(t.red.alpha(0.16))
                .child(ic(&icons::ALERT, 24.0, t.red)),
        )
        .child(label("Keychain Daemon Unavailable", theme::TITLE2, t.text))
        .child(label_wrap(err, theme::BODY, t.text2).align(Align::Center))
        .child(
            row()
                .pt(6.0)
                .gap(10.0)
                .child(
                    accent_btn("err-retry", Some(&icons::REFRESH), "Retry", t)
                        .on_press(|s: &mut PasswordsApp| s.boot()),
                ),
        );

    pin_fill(el().key("err-root"))
        .fill(if t.glass.solid {
            t.bg
        } else {
            Color::TRANSPARENT
        })
        .center()
        .child(glass_over_compositor(inner, 18.0, Tint::Bar, t))
}

pub fn settings_sheet(s: &PasswordsApp, t: Theme) -> El {
    let header = row()
        .w_full()
        .center_y()
        .justify_between()
        .child(label("Settings", theme::TITLE2, t.text))
        .child(
            icon_btn("set-close", &icons::CLOSE, 14.0, t.text2, "Close Settings", t)
                .on_press(|s: &mut PasswordsApp| {
                    s.settings_open = false;
                    s.confirm_signout = false;
                }),
        );

    // Appearance segmented pills
    let appearance_seg = row()
        .gap(4.0)
        .px(3.0)
        .py(3.0)
        .radius(8.0)
        .fill(t.surface_alt)
        .border(t.hair, t.sep_subtle)
        .child(seg_pill("System", s.prefs.appearance == Appearance::System, t).on_press(
            |s: &mut PasswordsApp| {
                s.prefs.appearance = Appearance::System;
                s.prefs_dirty = true;
            },
        ))
        .child(seg_pill("Dark", s.prefs.appearance == Appearance::Dark, t).on_press(
            |s: &mut PasswordsApp| {
                s.prefs.appearance = Appearance::Dark;
                s.prefs_dirty = true;
            },
        ))
        .child(seg_pill("Light", s.prefs.appearance == Appearance::Light, t).on_press(
            |s: &mut PasswordsApp| {
                s.prefs.appearance = Appearance::Light;
                s.prefs_dirty = true;
            },
        ));

    // Accent swatches
    let mut swatches = row().gap(8.0).center_y();
    for (acc, name) in Accent::PRESETS {
        let (fill, _) = acc.colors(t.dark);
        let active = s.prefs.accent == acc;
        swatches = swatches.child(
            el().key(format!("acc-{name}"))
                .size(20.0, 20.0)
                .radius(10.0)
                .fill(fill)
                .border(
                    if active { 2.0 } else { 0.0 },
                    if active { t.text } else { Color::TRANSPARENT },
                )
                .cursor(Cursor::Pointer)
                .role("radio")
                .label(name)
                .on_press(move |s: &mut PasswordsApp| {
                    s.prefs.accent = acc;
                    s.prefs_dirty = true;
                }),
        );
    }

    let sync_intervals: &[(u32, &str)] = &[(0, "Off"), (5, "5m"), (15, "15m"), (30, "30m"), (60, "1h")];
    let mut sync_pills = row().gap(4.0);
    for &(mins, lbl) in sync_intervals {
        let active = s.status.auto_sync_minutes == mins;
        sync_pills = sync_pills.child(
            seg_pill(lbl, active, t)
                .on_press(move |s: &mut PasswordsApp| s.update_daemon_config(None, Some(mins), None)),
        );
    }

    let lock_intervals: &[(u32, &str)] = &[(0, "Off"), (5, "5m"), (15, "15m"), (30, "30m")];
    let mut lock_pills = row().gap(4.0);
    for &(mins, lbl) in lock_intervals {
        let active = s.status.idle_lock_minutes == mins;
        lock_pills = lock_pills.child(
            seg_pill(lbl, active, t)
                .on_press(move |s: &mut PasswordsApp| s.update_daemon_config(None, None, Some(mins))),
        );
    }

    let sec_label = if s.status.hardware_backed {
        format!("Hardware-backed ({})", s.status.security_backend.to_uppercase())
    } else if !s.status.security_backend.is_empty() {
        format!("Encrypted ({})", s.status.security_backend)
    } else {
        "Encrypted local vault".into()
    };

    let signout_row = if s.confirm_signout {
        row()
            .w_full()
            .center_y()
            .justify_between()
            .child(label("Sign out and clear local vault?", theme::SMALL_STRONG, t.red))
            .child(
                row()
                    .gap(8.0)
                    .child(
                        secondary_btn("so-cancel", None, "Cancel", t)
                            .on_press(|s: &mut PasswordsApp| s.confirm_signout = false),
                    )
                    .child(
                        destructive_btn("so-confirm", Some(&icons::LOGOUT), "Sign Out", t)
                            .on_press(|s: &mut PasswordsApp| s.trigger_logout()),
                    ),
            )
    } else {
        row()
            .w_full()
            .center_y()
            .justify_between()
            .child(
                col()
                    .gap(1.0)
                    .child(label(
                        if s.status.account.is_empty() {
                            "Apple Account"
                        } else {
                            s.status.account.as_str()
                        },
                        theme::BODY_STRONG,
                        t.text,
                    ))
                    .child(label(sec_label, theme::CAPTION, t.text3)),
            )
            .child(
                destructive_btn("so-ask", Some(&icons::LOGOUT), "Sign Out", t)
                    .on_press(|s: &mut PasswordsApp| s.confirm_signout = true),
            )
    };

    let content = col()
        .w_full()
        .gap(14.0)
        .child(header)
        .child(divider_subtle(t))
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(label("Appearance", theme::BODY, t.text))
                .child(appearance_seg),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(label("Accent", theme::BODY, t.text))
                .child(swatches),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(
                    col()
                        .gap(1.0)
                        .child(label("Website Icons", theme::BODY, t.text))
                        .child(label("Fetch and cache site favicons", theme::CAPTION, t.text3)),
                )
                .child(
                    switch_control(
                        "set-favicons",
                        s.prefs.show_favicons,
                        "Website Icons",
                        t,
                    )
                    .on_press(|s: &mut PasswordsApp| s.toggle_favicons()),
                ),
        )
        .child(divider_subtle(t))
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(
                    col()
                        .gap(1.0)
                        .child(label("Require Authentication", theme::BODY, t.text))
                        .child(label("Prompt before reading secrets", theme::CAPTION, t.text3)),
                )
                .child(
                    switch_control(
                        "set-req-auth",
                        s.status.require_auth,
                        "Require Authentication",
                        t,
                    )
                    .on_press(|s: &mut PasswordsApp| {
                        let next = !s.status.require_auth;
                        s.update_daemon_config(Some(next), None, None);
                    }),
                ),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(label("Auto-Sync", theme::BODY, t.text))
                .child(sync_pills),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(label("Auto-Lock", theme::BODY, t.text))
                .child(lock_pills),
        )
        .child(divider_subtle(t))
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(
                    row()
                        .center_y()
                        .gap(8.0)
                        .child(ic(&icons::GLOBE, 14.5, t.accent_text))
                        .child(label("Cirrus Browser Integration", theme::BODY, t.text)),
                )
                .child(pill_badge(
                    if s.cirrus_installed {
                        "Shared Daemon"
                    } else {
                        "Daemon Ready"
                    },
                    t.green,
                    0.15,
                )),
        )
        .child(divider_subtle(t))
        .child(signout_row)
        .child(spacer());

    modal_sheet("settings-modal", 460.0, content, t)
}

fn seg_pill(title: &str, active: bool, t: Theme) -> El {
    el().key(format!("seg-{title}"))
        .h(24.0)
        .px(9.0)
        .center()
        .radius(6.0)
        .continuous_corners()
        .fill(if active {
            t.seg_active
        } else {
            Color::TRANSPARENT
        })
        .hover(if active { t.seg_active } else { t.hover })
        .cursor(Cursor::Pointer)
        .role("tab")
        .a11y_selected(active)
        .child(label(
            title,
            if active {
                theme::SMALL_STRONG
            } else {
                theme::SMALL
            },
            if active { t.text } else { t.text2 },
        ))
}
