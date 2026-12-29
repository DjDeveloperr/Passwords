//! Top-level window shell: coordinates 3-column layout, Liquid Glass compositor bridge,
//! onboarding, lock screen, settings sheet, and floating copy toasts.

pub mod detail;
pub mod editor;
pub mod list;
pub mod onboarding;
pub mod sidebar;

use cupertino_kit::{Theme, toast_capsule};
use rune::{Color, Cx, El, el, row};

use crate::state::{PasswordsApp, Screen};

pub fn view(s: &PasswordsApp, cx: &mut Cx<PasswordsApp>) -> El {
    let dark = s.prefs.appearance.is_dark(cx.system_dark());
    let glass_live = s.glass.plugin_alive() && !cx.system_reduced_transparency();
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
                    s.glass.sync_sidebar(w, h, sb_w, is_light);
                } else {
                    s.glass.clear();
                }
            }
            Screen::Onboarding | Screen::Locked | Screen::Loading | Screen::DaemonError(_) => {
                s.glass.sync_full_window(w, h, is_light);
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
        .fill(root_bg)
        .clip_soft(0.0);

    match &s.screen {
        Screen::Loading => {
            root = root.child(onboarding::loading_view(t));
        }
        Screen::Onboarding => {
            root = root.child(onboarding::onboarding_view(s, t));
        }
        Screen::Locked => {
            root = root.child(onboarding::lock_view(s, t));
        }
        Screen::DaemonError(err) => {
            root = root.child(onboarding::daemon_error_view(err, t));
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
                columns = columns.child(sidebar::view(s, sb_w, t));
            }
            columns = columns
                .child(list::view(s, list_w, t))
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

    root
}
