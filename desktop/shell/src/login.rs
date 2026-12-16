//! Lock screen and First-run Setup / Login view rendered by `shelld` on a
//! full-screen `SurfaceRole::Login` surface.
//!
//! Renders over the deterministic Silica Glass wallpaper with a cached silk backdrop,
//! handles keyboard & pointer input for passphrase entry (zeroing local buffers on
//! submit/lock), live theme toggle, and real Restart / Shut Down buttons backed by
//! `SessionManager::power`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use silica_protocols::session::manager::PowerAction;
use silica_protocols::ui::events::UiEvent;
use silica_ui::a11y::{A11yNode, A11yTree, ACTION_ACTIVATE, ACTION_FOCUS, Role, STATE_FOCUSED, STATE_LIVE};
use silica_ui::chrome::{LoginFocus, LoginHits, LoginInteraction};
use silica_ui::draw::{fill_circle, fill_rounded_rect, stroke_rounded_rect};
use silica_ui::font::{FontFamily, GlyphAtlas, Weight, draw_text_truncated};
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::icons::{SvgIcon, draw_svg_icon};
use silica_ui::keys::{KEY_BACKSPACE, KEY_ENTER, KEY_TAB};
use silica_ui::kit::glass;
use silica_ui::tokens::{Color, Theme};

/// Action returned by [`LoginView::handle_event`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginAction {
    /// First-run credentials creation `(user, passphrase)`.
    Setup(String, String),
    /// Unlock / authenticate existing account `(user, passphrase)`.
    Unlock(String, String),
    /// Toggle light/dark theme from the lock screen.
    ToggleTheme,
    /// Power control requested from the lock screen (`Restart` / `ShutDown`).
    Power(PowerAction),
}

/// Interactive state for the `shelld` Lock & Login screen.
pub struct LoginView {
    pub user: String,
    passphrase: String,
    confirmation: String,
    focus: LoginFocus,
    ui: LoginInteraction,
    hits: LoginHits,
    pub status: String,
    pub a11y: A11yTree,
    wallpaper_cache: Vec<u32>,
    wallpaper_key: (u32, u32, bool),
    restart_rect: Rect,
    shutdown_rect: Rect,
    hovered_power: Option<PowerAction>,
}

impl Default for LoginView {
    fn default() -> Self {
        Self::new("silica")
    }
}

impl LoginView {
    pub fn new(user: &str) -> Self {
        Self {
            user: String::from(user),
            passphrase: String::new(),
            confirmation: String::new(),
            focus: LoginFocus::Passphrase,
            ui: LoginInteraction::default(),
            hits: LoginHits::default(),
            status: String::new(),
            a11y: A11yTree::default(),
            wallpaper_cache: Vec::new(),
            wallpaper_key: (0, 0, false),
            restart_rect: Rect::new(0, 0, 0, 0),
            shutdown_rect: Rect::new(0, 0, 0, 0),
            hovered_power: None,
        }
    }

    /// Free the cached background when the session leaves Login.
    pub fn release_wallpaper(&mut self) {
        self.wallpaper_cache = Vec::new();
    }

    /// Clear both setup entries on cancel, error or unlock.
    pub fn clear_secrets(&mut self) {
        for secret in [&mut self.passphrase, &mut self.confirmation] {
            let len = secret.len();
            if len > 0 {
                secret.clear();
                for _ in 0..len {
                    secret.push('\0');
                }
                core::hint::black_box(&secret);
                secret.clear();
            }
        }
    }

    /// Render the Lock / Login surface and refresh its accessibility tree.
    #[allow(clippy::too_many_arguments)]
    pub fn render(
        &mut self,
        canvas: &mut Canvas<'_>,
        atlas: &mut GlyphAtlas,
        theme: &Theme,
        dark: bool,
        configured: bool,
        _tpm_verified: bool,
        clock_hm: &str,
        date_long: &str,
    ) {
        let w = canvas.width;
        let h = canvas.height;
        let key = (w, h, dark);
        let count = w as usize * h as usize;
        if self.wallpaper_cache.capacity() < count {
            // The surface already owns its new front and back buffers.
            // A stale backdrop must never crowd out the replacement.
            self.release_wallpaper();
        }
        if self.wallpaper_cache.is_empty() && self.wallpaper_cache.try_reserve_exact(count).is_err() {
            // The cache is optional. Draw into the client frame at the same
            // physical scale if a third full-size allocation won't fit.
            glass::silk(&mut Canvas::new(canvas.pixels, w, h, canvas.stride), Rect::new(0, 0, w, h), dark);
        } else {
            if self.wallpaper_key != key || self.wallpaper_cache.len() != count {
                self.wallpaper_cache.resize(count, 0);
                glass::silk(&mut Canvas::new(&mut self.wallpaper_cache, w, h, w), Rect::new(0, 0, w, h), dark);
                self.wallpaper_key = key;
            }
            let stride = canvas.stride as usize;
            let w_us = w as usize;
            for y in 0..(h as usize) {
                let src = &self.wallpaper_cache[y * w_us..(y + 1) * w_us];
                let dst = &mut canvas.pixels[y * stride..y * stride + w_us];
                dst.copy_from_slice(src);
            }
        }

        self.a11y.clear();
        let th = &glass::palette(theme);
        let w = canvas.logical_width();
        let h = canvas.logical_height() as i32;
        let cx = w as i32 / 2;
        let compact = h < 560;
        let focus = |target| if self.focus == target { STATE_FOCUSED } else { 0 };
        let surface = th.glass_fill.with_alpha(if dark { 182 } else { 170 });
        let rim = th.glass_rim_top;
        let ink = th.text_primary;

        let theme_toggle = Rect::new(w as i32 - 56, 16, 40, 40);
        fill_rounded_rect(canvas, theme_toggle, 20., if self.ui.hovered_theme { th.surface_elevated } else { surface });
        stroke_rounded_rect(canvas, theme_toggle, 20., 1., rim);
        if self.focus == LoginFocus::ThemeToggle {
            stroke_rounded_rect(canvas, theme_toggle.inset(-3), 23., 2., th.focus_ring);
        }
        draw_svg_icon(canvas, if dark { SvgIcon::Sun } else { SvgIcon::Moon }, theme_toggle.inset(10), ink);
        self.a11y.push(
            A11yNode::new(0, Role::Toggle, "Theme Toggle", th.kind.label(), theme_toggle)
                .with_actions(ACTION_ACTIVATE | ACTION_FOCUS)
                .with_state(focus(LoginFocus::ThemeToggle)),
        );

        let time_size = if h < 420 {
            36
        } else if compact {
            52
        } else if h < 700 {
            76
        } else {
            96
        };
        let date_y = (h / 9).max(60);
        let clock_width = w.min(440);
        let date = Rect::new(cx - clock_width as i32 / 2, date_y, clock_width, 28);
        let time = Rect::new(date.x, date.bottom() - 5, clock_width, time_size as u32 * 4 / 3);
        let confirming = !self.confirmation.is_empty();
        let (date_long, clock_hm, time_size) = if configured {
            (date_long, clock_hm, time_size)
        } else if confirming {
            ("Step 2 of 2", "Confirm passphrase", if w < 480 { 26 } else { 36 })
        } else {
            ("Step 1 of 2", "Welcome to Silica", if w < 480 { 28 } else { 42 })
        };
        glass::centered(canvas, atlas, date, 18, Weight::Medium, ink, date_long);
        glass::centered(canvas, atlas, time, time_size, Weight::SemiBold, ink, clock_hm);
        self.a11y
            .push(A11yNode::new(0, Role::Label, "Clock", format!("{clock_hm} · {date_long}"), date.union(time)).with_state(STATE_LIVE));

        let diameter = if h < 420 {
            0
        } else if compact {
            52
        } else {
            80
        };
        let field_w = w.saturating_sub(36).min(308);
        let field_y = (h * 60 / 100).max(time.bottom() + diameter + 56).min(h - if compact { 150 } else { 170 });
        let field = Rect::new(cx - field_w as i32 / 2, field_y, field_w, 48);
        let avatar = Rect::new(cx - diameter / 2, field_y - 50 - diameter, diameter as u32, diameter as u32);
        glass::gradient(canvas, avatar, diameter as f32 / 2., Color::rgb(108, 191, 254), Color::rgb(80, 62, 191));
        stroke_rounded_rect(canvas, avatar, diameter as f32 / 2., 2., Color::rgba(255, 255, 255, 175));
        let initial = self.user.chars().next().unwrap_or('?').to_uppercase().collect::<String>();
        glass::centered(canvas, atlas, avatar, if compact { 24 } else { 36 }, Weight::SemiBold, Color::rgb(255, 255, 255), &initial);
        let name = Rect::new(field.x, avatar.bottom() + 5, field.w, 36);
        glass::centered(canvas, atlas, name, 22, Weight::SemiBold, ink, &self.user);

        let card = Rect::new(field.x, avatar.y, field.w, (field.bottom() + 40 - avatar.y) as u32);
        let dialog = self.a11y.push(A11yNode::new(
            0,
            Role::Dialog,
            if configured { "Session Login" } else { "First-Boot Setup" },
            self.user.as_str(),
            card,
        ));
        let pass_input = Rect::new(field.x, field.y, field.w.saturating_sub(48), field.h);
        let submit_btn = Rect::new(field.right() - 44, field.y + 4, 40, 40);
        self.hits = LoginHits { card, pass_input, submit_btn, theme_toggle };
        fill_rounded_rect(canvas, field, 24., if self.ui.hovered_input { th.surface_elevated } else { th.glass_fill.with_alpha(219) });
        stroke_rounded_rect(canvas, field, 24., 1., rim);
        if !self.status.is_empty() || self.focus == LoginFocus::Passphrase {
            let col = if self.status.is_empty() { th.focus_ring } else { th.status_danger };
            stroke_rounded_rect(canvas, field.inset(-2), 26., 1.5, col);
        }
        draw_svg_icon(canvas, SvgIcon::Lock, Rect::new(field.x + 15, field.y + 14, 20, 20), th.text_secondary);
        let count = self.passphrase.chars().count();
        let x = field.x + 46;
        let y = field.y + 24;
        let visible = count.min((pass_input.w.saturating_sub(58) / 10) as usize);
        if count == 0 {
            draw_text_truncated(
                canvas,
                atlas,
                x,
                y - 10,
                pass_input.w.saturating_sub(52),
                FontFamily::Sans,
                14,
                Weight::Regular,
                th.text_secondary,
                if configured {
                    "Enter passphrase"
                } else if confirming {
                    "Repeat your passphrase"
                } else {
                    "Choose a passphrase"
                },
            );
        } else {
            for i in 0..visible {
                fill_circle(
                    canvas,
                    (x + i as i32 * 10 + 4) as f32,
                    y as f32,
                    3.,
                    if i == 0 && count > visible { th.text_muted } else { ink },
                );
            }
        }
        if self.focus == LoginFocus::Passphrase {
            canvas.fill_rect(Rect::new(x - 2 + visible as i32 * 10, y - 9, 2, 18), th.accent_primary);
        }
        self.a11y.push(
            A11yNode::new(dialog, Role::TextInput, "Passphrase", format!("{count} characters"), pass_input)
                .with_state(focus(LoginFocus::Passphrase))
                .with_actions(ACTION_FOCUS),
        );
        let submit = if self.ui.pressed_submit {
            th.accent_pressed
        } else if self.ui.hovered_submit {
            th.accent_hover
        } else {
            th.accent_primary
        };
        fill_rounded_rect(canvas, submit_btn, 20., submit);
        draw_svg_icon(canvas, SvgIcon::Forward, submit_btn.inset(8), th.text_on_accent);
        if self.focus == LoginFocus::Submit {
            stroke_rounded_rect(canvas, submit_btn.inset(-2), 22., 2., th.focus_ring);
        }
        let action = if configured {
            "Unlock Session"
        } else if confirming {
            "Set Passphrase & Unlock"
        } else {
            "Continue setup"
        };
        self.a11y.push(
            A11yNode::new(dialog, Role::Button, action, "", submit_btn)
                .with_state(focus(LoginFocus::Submit))
                .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
        );

        if !configured || !self.status.is_empty() {
            let help = Rect::new(field.x, field.bottom() + 10, field.w, 28);
            let msg = if !self.status.is_empty() {
                &self.status
            } else if confirming {
                "Press Esc to start over"
            } else {
                "Use at least 4 characters"
            };
            fill_rounded_rect(canvas, help, 14., th.surface_elevated.with_alpha(if self.status.is_empty() { 160 } else { 241 }));
            glass::centered(canvas, atlas, help, 12, Weight::Medium, if self.status.is_empty() { ink } else { th.status_danger }, msg);
            self.a11y.push(A11yNode::new(dialog, Role::Label, "Status", msg, help).with_state(STATE_LIVE));
        }

        let by = h - if compact { 52 } else { 70 };
        self.restart_rect = Rect::new(cx - 128, by, 116, 40);
        self.shutdown_rect = Rect::new(cx + 4, by, 124, 40);
        for (r, action, ico, label) in [
            (self.restart_rect, PowerAction::Restart, SvgIcon::Reload, "Restart"),
            (self.shutdown_rect, PowerAction::ShutDown, SvgIcon::Power, "Shut Down"),
        ] {
            let hot = self.hovered_power == Some(action);
            fill_rounded_rect(canvas, r, 20., if hot { th.surface_elevated } else { surface });
            stroke_rounded_rect(canvas, r, 20., 1., rim);
            draw_svg_icon(canvas, ico, Rect::new(r.x + 15, r.y + 11, 18, 18), ink);
            glass::centered(canvas, atlas, Rect::new(r.x + 30, r.y, r.w - 40, r.h), 13, Weight::Medium, ink, label);
            self.a11y.push(A11yNode::new(0, Role::Button, label, "", r).with_actions(ACTION_ACTIVATE));
        }
    }

    /// Process a `UiEvent` on the Login surface. Returns `(dirty, action)`.
    pub fn handle_event(&mut self, ev: UiEvent, configured: bool) -> (bool, Option<LoginAction>) {
        match ev {
            UiEvent::PointerMove { x, y, .. } => {
                let next_ui = LoginInteraction {
                    hovered_submit: self.hits.submit_btn.contains(x, y),
                    pressed_submit: self.ui.pressed_submit && self.hits.submit_btn.contains(x, y),
                    hovered_theme: self.hits.theme_toggle.contains(x, y),
                    hovered_input: self.hits.pass_input.contains(x, y),
                };
                let next_power = if self.restart_rect.contains(x, y) {
                    Some(PowerAction::Restart)
                } else if self.shutdown_rect.contains(x, y) {
                    Some(PowerAction::ShutDown)
                } else {
                    None
                };
                if next_ui != self.ui || next_power != self.hovered_power {
                    self.ui = next_ui;
                    self.hovered_power = next_power;
                    return (true, None);
                }
                (false, None)
            }
            UiEvent::PointerButton { x, y, button: 1, pressed, .. } => {
                if pressed {
                    if self.hits.theme_toggle.contains(x, y) {
                        return (true, Some(LoginAction::ToggleTheme));
                    }
                    if self.restart_rect.contains(x, y) {
                        return (true, Some(LoginAction::Power(PowerAction::Restart)));
                    }
                    if self.shutdown_rect.contains(x, y) {
                        return (true, Some(LoginAction::Power(PowerAction::ShutDown)));
                    }
                    if self.hits.pass_input.contains(x, y) {
                        self.focus = LoginFocus::Passphrase;
                        return (true, None);
                    }
                    if self.hits.submit_btn.contains(x, y) {
                        self.ui.pressed_submit = true;
                        self.focus = LoginFocus::Submit;
                        return (true, None);
                    }
                } else if self.ui.pressed_submit {
                    self.ui.pressed_submit = false;
                    if self.hits.submit_btn.contains(x, y) {
                        return (true, self.try_submit(configured));
                    }
                    return (true, None);
                }
                (false, None)
            }
            UiEvent::Key { usage, pressed: true, ch, .. } => {
                self.status.clear();
                match usage {
                    KEY_TAB => {
                        self.focus = match self.focus {
                            LoginFocus::Passphrase => LoginFocus::Submit,
                            LoginFocus::Submit => LoginFocus::ThemeToggle,
                            LoginFocus::ThemeToggle => LoginFocus::Passphrase,
                        };
                        return (true, None);
                    }
                    KEY_ENTER => match self.focus {
                        LoginFocus::ThemeToggle => return (true, Some(LoginAction::ToggleTheme)),
                        LoginFocus::Passphrase | LoginFocus::Submit => return (true, self.try_submit(configured)),
                    },
                    0x29 if !configured => {
                        self.clear_secrets();
                        self.focus = LoginFocus::Passphrase;
                        return (true, None);
                    }
                    KEY_BACKSPACE => {
                        self.focus = LoginFocus::Passphrase;
                        self.passphrase.pop();
                        return (true, None);
                    }
                    _ => {
                        if let Some(c) = char::from_u32(ch)
                            && !c.is_control()
                            && self.passphrase.len() < 120
                        {
                            self.focus = LoginFocus::Passphrase;
                            self.passphrase.push(c);
                            return (true, None);
                        }
                    }
                }
                (false, None)
            }
            UiEvent::A11yPerform { node_id, .. } => {
                if let Some(node) = self.a11y.nodes().iter().find(|n| n.id == node_id) {
                    match node.name.as_str() {
                        "Theme Toggle" => return (true, Some(LoginAction::ToggleTheme)),
                        "Restart" => return (true, Some(LoginAction::Power(PowerAction::Restart))),
                        "Shut Down" => return (true, Some(LoginAction::Power(PowerAction::ShutDown))),
                        "Continue setup" | "Unlock Session" | "Set Passphrase & Unlock" => return (true, self.try_submit(configured)),
                        _ => {}
                    }
                }
                (false, None)
            }
            _ => (false, None),
        }
    }

    fn try_submit(&mut self, configured: bool) -> Option<LoginAction> {
        if configured {
            if self.passphrase.is_empty() {
                self.status = String::from("Enter your passphrase.");
                return None;
            }
            let act = LoginAction::Unlock(self.user.clone(), self.passphrase.clone());
            self.clear_secrets();
            Some(act)
        } else {
            if self.passphrase.chars().count() < 4 {
                self.status = String::from("Passphrase must be at least 4 characters.");
                return None;
            }
            if self.confirmation.is_empty() {
                core::mem::swap(&mut self.confirmation, &mut self.passphrase);
                self.focus = LoginFocus::Passphrase;
                self.status.clear();
                return None;
            }
            if self.confirmation != self.passphrase {
                self.clear_secrets();
                self.status = String::from("Passphrases didn’t match. Start again.");
                return None;
            }
            let act = LoginAction::Setup(self.user.clone(), self.passphrase.clone());
            self.clear_secrets();
            Some(act)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn setup_requires_a_matching_second_entry() {
        let mut view = LoginView::new("ada");
        view.passphrase.push_str("first");
        assert!(view.try_submit(false).is_none());
        view.passphrase.push_str("other");
        assert!(view.try_submit(false).is_none());
        assert!(view.passphrase.is_empty() && view.confirmation.is_empty());
        view.passphrase.push_str("first");
        assert!(view.try_submit(false).is_none());
        view.passphrase.push_str("first");
        assert!(matches!(view.try_submit(false),Some(LoginAction::Setup(user,p)) if user=="ada" && p=="first"));
        assert!(view.passphrase.is_empty() && view.confirmation.is_empty());
    }
}
