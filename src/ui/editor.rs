//! Native macOS Passwords sheets for Create/Edit Password and Delete Confirmation.

use cupertino_kit::{
    Theme, accent_btn, destructive_btn, divider_subtle, ic, icon_btn, icons, label, label_wrap,
    labeled_text_field, modal_sheet, pill_badge, secondary_btn, spacer, theme,
};
use rune::{Color, Cursor, El, Icon, Tx, col, el, row, text_input};

use crate::model::{Strength, password_strength};
use crate::state::{DeleteTarget, EditorMode, PasswordsApp};

pub static PLUS: Icon = Icon {
    name: "plus",
    view: 24.0,
    body: r#"<path d="M12 5V19M5 12H19" fill="none" stroke="currentColor" stroke-width="2.0" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

pub static PENCIL: Icon = Icon {
    name: "pencil",
    view: 24.0,
    body: r#"<path d="M16.5 3.8L20.2 7.5L8.2 19.5L4 20L4.5 15.8L16.5 3.8Z" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

pub static TRASH: Icon = Icon {
    name: "trash",
    view: 24.0,
    body: r#"<path d="M4.5 7H19.5M9.5 4H14.5M7 7L7.8 19C7.9 19.8 8.5 20.5 9.4 20.5H14.6C15.5 20.5 16.1 19.8 16.2 19L17 7M10 11V16.5M14 11V16.5" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

pub static SPARKLES: Icon = Icon {
    name: "sparkles",
    view: 24.0,
    body: r#"<path d="M12 3.5L13.7 8.8L19 10.5L13.7 12.2L12 17.5L10.3 12.2L5 10.5L10.3 8.8L12 3.5ZM18.5 15.5L19.2 17.8L21.5 18.5L19.2 19.2L18.5 21.5L17.8 19.2L15.5 18.5L17.8 17.8L18.5 15.5Z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

pub fn editor_sheet(s: &PasswordsApp, t: Theme) -> El {
    let is_edit = matches!(s.editor_mode, EditorMode::Edit { .. });
    let heading = if is_edit {
        "Edit Password"
    } else {
        "New Password"
    };
    let save_label = if s.ed_busy {
        "Saving to iCloud…"
    } else if is_edit {
        "Save Changes"
    } else {
        "Save Password"
    };

    let header = row()
        .w_full()
        .center_y()
        .gap(10.0)
        .child(
            el().size(28.0, 28.0)
                .radius(8.0)
                .continuous_corners()
                .center()
                .fill(t.accent.alpha(if t.dark { 0.22 } else { 0.14 }))
                .child(ic(
                    if is_edit { &PENCIL } else { &icons::KEY },
                    14.5,
                    t.accent_text,
                )),
        )
        .child(label(heading, theme::TITLE2, t.text))
        .child(spacer())
        .child(
            icon_btn("ed-close", &icons::CLOSE, 14.0, t.text2, "Close", t)
                .disabled(s.ed_busy)
                .on_press(|s: &mut PasswordsApp| s.close_editor()),
        );

    let pw_text = s.ed_password.text.as_str();
    let strength_badge = if pw_text.is_empty() {
        el().size(0.0, 0.0)
    } else {
        let st = password_strength(pw_text);
        let col = match st {
            Strength::Strong => t.green,
            Strength::Fair => t.orange,
            Strength::Weak => t.red,
        };
        pill_badge(st.label(), col, 0.14)
    };

    let pw_header = row()
        .w_full()
        .center_y()
        .gap(8.0)
        .child(label("Password", theme::SMALL_STRONG, t.text2))
        .child(strength_badge)
        .child(spacer())
        .child(
            row()
                .key("ed-gen-pw")
                .h(22.0)
                .px(8.0)
                .gap(5.0)
                .center_y()
                .radius(6.0)
                .continuous_corners()
                .fill(t.accent.alpha(if t.dark { 0.16 } else { 0.10 }))
                .hover(t.accent.alpha(if t.dark { 0.24 } else { 0.16 }))
                .cursor(Cursor::Pointer)
                .role("button")
                .label("Generate Strong Password")
                .focusable(true)
                .on_press(|s: &mut PasswordsApp| s.generate_editor_password())
                .child(ic(&SPARKLES, 11.5, t.accent_text))
                .child(label("Generate Strong", theme::CAPTION, t.accent_text)),
        );

    let pw_input = text_input(&s.ed_password, theme::BODY)
        .key("ed-pw-in")
        .label("Password")
        .w_full()
        .single_line()
        .placeholder("Required", t.text3)
        .color(t.text)
        .on_edit(|s: &mut PasswordsApp| &mut s.ed_password)
        .on_submit(|_s: &mut PasswordsApp, tx: &mut Tx| {
            tx.focus("ed-title-in", true);
        });

    let pw_field = col()
        .key("ed-pw-wrap")
        .w_full()
        .gap(6.0)
        .child(pw_header)
        .child(
            row()
                .w_full()
                .h(38.0)
                .px(12.0)
                .center_y()
                .radius(10.0)
                .continuous_corners()
                .fill(t.surface_alt)
                .border(t.hair, t.sep)
                .child(pw_input),
        );

    let mut content = col()
        .w_full()
        .gap(14.0)
        .child(header)
        .child(divider_subtle(t))
        .child(labeled_text_field(
            "ed-domain-wrap",
            "ed-domain-in",
            "Website",
            "example.com",
            &s.ed_domain,
            |s: &mut PasswordsApp| &mut s.ed_domain,
            Some(|_s: &mut PasswordsApp, tx: &mut Tx| {
                tx.focus("ed-user-in", true);
            }),
            t,
        ))
        .child(labeled_text_field(
            "ed-user-wrap",
            "ed-user-in",
            "User Name",
            "name@example.com",
            &s.ed_username,
            |s: &mut PasswordsApp| &mut s.ed_username,
            Some(|_s: &mut PasswordsApp, tx: &mut Tx| {
                tx.focus("ed-pw-in", true);
            }),
            t,
        ))
        .child(pw_field)
        .child(labeled_text_field(
            "ed-title-wrap",
            "ed-title-in",
            "Title (Optional)",
            "Defaults to website",
            &s.ed_title,
            |s: &mut PasswordsApp| &mut s.ed_title,
            Some(|s: &mut PasswordsApp, _tx: &mut Tx| s.submit_editor()),
            t,
        ));

    if let Some(err) = &s.ed_error {
        content = content.child(
            row()
                .w_full()
                .px(12.0)
                .py(9.0)
                .gap(8.0)
                .center_y()
                .radius(9.0)
                .continuous_corners()
                .fill(t.red.alpha(0.12))
                .border(t.hair, t.red.alpha(0.28))
                .child(ic(&icons::ALERT, 14.0, t.red))
                .child(label_wrap(err, theme::SMALL, t.red).grow(1.0).shrink()),
        );
    }

    content = content
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(ic(&icons::CLOUD, 13.5, t.text3))
                .child(label(
                    "Encrypted locally and synced to iCloud Keychain.",
                    theme::CAPTION,
                    t.text3,
                )),
        )
        .child(divider_subtle(t))
        .child(
            row()
                .w_full()
                .justify_end()
                .gap(8.0)
                .child(
                    secondary_btn("ed-cancel", None, "Cancel", t)
                        .disabled(s.ed_busy)
                        .on_press(|s: &mut PasswordsApp| s.close_editor()),
                )
                .child(
                    accent_btn("ed-save", Some(&icons::CHECK), save_label, t)
                        .disabled(s.ed_busy)
                        .on_press(|s: &mut PasswordsApp| s.submit_editor()),
                ),
        );

    modal_sheet("editor-modal", 460.0, content, t)
}

pub fn delete_confirm_sheet(s: &PasswordsApp, target: &DeleteTarget, t: Theme) -> El {
    let (heading, item_name, sub_detail, confirm_lbl) = match target {
        DeleteTarget::Password {
            domain,
            username,
            title,
            ..
        } => {
            let sub = if username.is_empty() {
                domain.clone()
            } else {
                format!("{domain} · {username}")
            };
            (
                "Delete Password?",
                title.clone(),
                sub,
                if s.delete_busy {
                    "Deleting…"
                } else {
                    "Delete Password"
                },
            )
        }
        DeleteTarget::Passkey {
            rp_id, user_name, ..
        } => {
            let sub = if user_name.is_empty() {
                rp_id.clone()
            } else {
                format!("{rp_id} · {user_name}")
            };
            (
                "Delete Passkey?",
                rp_id.clone(),
                sub,
                if s.delete_busy {
                    "Deleting…"
                } else {
                    "Delete Passkey"
                },
            )
        }
    };

    let mut content = col()
        .w_full()
        .gap(14.0)
        .child(
            row()
                .w_full()
                .center_y()
                .gap(12.0)
                .child(
                    el().size(36.0, 36.0)
                        .radius(10.0)
                        .continuous_corners()
                        .center()
                        .fill(t.red.alpha(0.14))
                        .child(ic(&TRASH, 18.0, t.red)),
                )
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .gap(2.0)
                        .child(label(heading, theme::TITLE2, t.text))
                        .child(label(item_name, theme::SMALL_STRONG, t.text2)),
                ),
        )
        .child(
            el().w_full()
                .px(12.0)
                .py(10.0)
                .radius(9.0)
                .continuous_corners()
                .fill(if t.dark {
                    Color::WHITE.alpha(0.04)
                } else {
                    Color::BLACK.alpha(0.03)
                })
                .border(t.hair, t.sep)
                .child(label_wrap(
                    format!(
                        "{sub_detail}\n\nThis will permanently delete this item from iCloud Keychain on all your devices."
                    ),
                    theme::SMALL,
                    t.text2,
                )),
        );

    if let Some(err) = &s.delete_error {
        content = content.child(
            row()
                .w_full()
                .px(12.0)
                .py(9.0)
                .gap(8.0)
                .center_y()
                .radius(9.0)
                .continuous_corners()
                .fill(t.red.alpha(0.12))
                .border(t.hair, t.red.alpha(0.28))
                .child(ic(&icons::ALERT, 14.0, t.red))
                .child(label_wrap(err, theme::SMALL, t.red).grow(1.0).shrink()),
        );
    }

    content = content.child(
        row()
            .w_full()
            .pt(2.0)
            .justify_end()
            .gap(8.0)
            .child(
                secondary_btn("del-cancel", None, "Cancel", t)
                    .disabled(s.delete_busy)
                    .on_press(|s: &mut PasswordsApp| s.cancel_delete()),
            )
            .child(
                destructive_btn("del-confirm", Some(&TRASH), confirm_lbl, t)
                    .disabled(s.delete_busy)
                    .on_press(|s: &mut PasswordsApp| s.confirm_delete()),
            ),
    );

    modal_sheet("delete-confirm-modal", 416.0, content, t)
}
