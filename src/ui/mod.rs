//! Top-level window shell: coordinates 3-column layout, Liquid Glass compositor bridge,
//! onboarding, lock screen, settings sheet, and floating copy toasts.

pub mod detail;
pub mod editor;
pub mod list;
pub mod onboarding;
pub mod sidebar;

use cupertino_kit::{
    CupertinoCxExt, Theme, full_size_window, toast_capsule, window_controls_bar,
};
use rune::{Color, Cx, El, el, row};

use crate::state::{PasswordsApp, Screen};

pub fn view(s: &PasswordsApp, cx: &mut Cx<PasswordsApp>) -> El {
    let zoom = cx.apply_system_scale();
    let dark = s.prefs.appearance.is_dark(cx.system_dark());
    let focused = s.activity == cupertino_kit::WindowActivity::Focused;
    let inactive = s.glass.clear_when_inactive(
        focused,
        cx.system_reduced_transparency(),
    );
    let glass_live = !inactive && s.glass.plugin_alive();
    let mut t = Theme::resolve_with_glass(dark, cx.env().scale, s.prefs.accent, glass_live);
    t.reduced_motion = cx.is_reduced_motion();
    cx.focus_ring(2.0, 2.0, t.accent.alpha(0.55));

    let (w, h) = cx.window_size();
    let is_light = !dark;
    if !glass_live {
        s.glass.clear();
    } else {
        match &s.screen {
            Screen::Vault => {
                if s.sidebar_open && w >= 780.0 {
                    let sb_w = (w * 0.22).clamp(228.0, sidebar::SIDEBAR_W);
                    s.glass.sync_sidebar_zoomed(w, h, sb_w, zoom, is_light);
                } else {
                    s.glass.clear();
                }
            }
            Screen::Onboarding | Screen::Locked | Screen::Loading | Screen::DaemonError(_) => {
                s.glass.sync_full_window_zoomed(w, h, zoom, is_light);
            }
        }
    }

    let root_bg = if t.glass.solid {
        t.bg
    } else {
        Color::TRANSPARENT
    };

    let mut root = el()
        .key("passwords-root")
        .w_full()
        .h_full()
        .fill(root_bg);

    match &s.screen {
        Screen::Loading => {
            root = root
                .child(onboarding::loading_view(t))
                .child(
                    window_controls_bar(cx, focused, t)
                        .pin(Some(0.0), Some(0.0), Some(0.0), None),
                );
        }
        Screen::Onboarding => {
            root = root
                .child(onboarding::onboarding_view(s, t))
                .child(
                    window_controls_bar(cx, focused, t)
                        .pin(Some(0.0), Some(0.0), Some(0.0), None),
                );
        }
        Screen::Locked => {
            root = root
                .child(onboarding::lock_view(s, t))
                .child(
                    window_controls_bar(cx, focused, t)
                        .pin(Some(0.0), Some(0.0), Some(0.0), None),
                );
        }
        Screen::DaemonError(err) => {
            root = root
                .child(onboarding::daemon_error_view(err, t))
                .child(
                    window_controls_bar(cx, focused, t)
                        .pin(Some(0.0), Some(0.0), Some(0.0), None),
                );
        }
        Screen::Vault => {
            let show_sidebar = s.sidebar_open && w >= 780.0;
            let sb_w = if show_sidebar {
                (w * 0.22).clamp(228.0, sidebar::SIDEBAR_W)
            } else {
                0.0
            };
            let list_w = ((w - sb_w) * 0.36).clamp(250.0, list::LIST_W);

            let mut columns = row().w_full().h_full();
            if show_sidebar {
                columns = columns.child(sidebar::view(
                    s,
                    sb_w,
                    window_controls_bar(cx, focused, t),
                    t,
                ));
            }
            columns = columns
                .child(list::view(
                    s,
                    list_w,
                    (!show_sidebar).then(|| window_controls_bar(cx, focused, t)),
                    t,
                ))
                .child(detail::view(s, t));
            root = root.child(columns);
        }
    }

    if s.settings_open && s.screen == Screen::Vault {
        root = root.child(onboarding::settings_sheet(s, h, t));
    }

    if s.editor_open && s.screen == Screen::Vault {
        root = root.child(editor::editor_sheet(s, t));
    }

    if let Some(target) = &s.delete_target
        && s.screen == Screen::Vault
    {
        root = root.child(editor::delete_confirm_sheet(s, target, t));
    }

    if let Some(toast) = &s.toast {
        root = root.child(
            el().pin(None, None, Some(22.0), Some(18.0))
                .child(toast_capsule(&toast.message, toast.kind, t))
                .raise(),
        );
    }

    full_size_window(cx, root, t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::SavedPrefs;
    use rune::{Env, Key, KeyEvent, Mods, Runtime};

    #[test]
    fn sheets_dismiss_through_rune_and_keep_busy_guards() {
        let mut app = PasswordsApp::new(
            true,
            SavedPrefs {
                show_favicons: false,
                ..Default::default()
            },
            false,
        );
        app.open_new_password_sheet();
        app.ed_password = rune::TextEdit::new("dummy");
        let mut rt = Runtime::new(app, view, (1180., 740.), Env::new(false, 1.));
        let escape = || KeyEvent {
            key: Key::Escape,
            mods: Mods::default(),
        };
        rt.frame(0.);
        assert!(rt.find("editor-modal").is_some());
        rt.key(escape());
        rt.frame(0.1);
        assert!(!rt.state.editor_open);
        assert!(rt.state.ed_password.text.is_empty());

        rt.state.open_settings();
        rt.invalidate();
        rt.frame(0.2);
        assert!(rt.find("settings-modal").is_some());
        rt.pointer_down(12., 400.);
        rt.pointer_up(12., 400.);
        rt.frame(0.3);
        assert!(!rt.state.settings_open);

        let idx = rt
            .state
            .vault
            .credentials
            .iter()
            .position(|c| !c.record_uuid.is_empty() && c.group.is_empty())
            .unwrap();
        rt.state.ask_delete_password(idx);
        rt.state.delete_busy = true;
        rt.invalidate();
        rt.frame(0.4);
        assert!(rt.find("delete-confirm-modal").is_some());
        rt.key(escape());
        rt.frame(0.5);
        assert!(rt.state.delete_target.is_some());
        rt.state.delete_busy = false;
        rt.key(escape());
        rt.frame(0.6);
        assert!(rt.state.delete_target.is_none());
    }

    #[test]
    fn lock_screen_buttons_match_width_and_height() {
        let mut app = PasswordsApp::new(
            true,
            SavedPrefs {
                show_favicons: false,
                ..Default::default()
            },
            false,
        );
        app.screen = Screen::Locked;
        app.status.locked = true;
        app.status.security_key_enabled = true;
        app.status.allow_password_fallback = true;
        app.status.security_keys.push(crate::model::SecurityKeyInfo {
            id: "k1".into(),
            label: "YubiKey 5".into(),
            ..Default::default()
        });
        let mut rt = Runtime::new(app, view, (1180., 740.), Env::new(false, 1.));
        rt.frame(0.);
        let els = rt.elements();
        let primary = els
            .iter()
            .find(|e| e.path.ends_with("/lock-unlock") || e.path == "lock-unlock")
            .expect("primary unlock button");
        let alt = els
            .iter()
            .find(|e| e.path.ends_with("/lock-alt-pw") || e.path == "lock-alt-pw")
            .expect("system password button");
        assert!(
            (primary.rect[2] - alt.rect[2]).abs() < 0.5,
            "width mismatch: primary={} alt={}",
            primary.rect[2],
            alt.rect[2]
        );
        assert!(
            (primary.rect[3] - alt.rect[3]).abs() < 0.5,
            "height mismatch: primary={} alt={}",
            primary.rect[3],
            alt.rect[3]
        );
    }
}
