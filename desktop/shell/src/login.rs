//! Lock screen and First-run Setup / Login view rendered by `shelld` on a
//! full-screen `SurfaceRole::Login` surface.
//!
//! Renders over the deterministic Silica Glass wallpaper using `silica_ui::chrome`,
//! handles keyboard & pointer input for passphrase entry (zeroing local buffers on
//! submit/lock), live theme toggle, and real Restart / Shut Down buttons backed by
//! `SessionManager::power`.

use alloc::string::String;
use alloc::vec::Vec;
use silica_protocols::session::manager::PowerAction;
use silica_protocols::ui::events::UiEvent;
use silica_ui::a11y::{A11yNode, A11yTree, ACTION_ACTIVATE, Role};
use silica_ui::chrome::{LoginFocus, LoginHits, LoginInteraction, draw_login_card_v3, render_wallpaper};
use silica_ui::draw::{fill_rounded_rect, stroke_rounded_rect};
use silica_ui::font::{FontFamily, GlyphAtlas, Weight, draw_text};
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::icons::{SvgIcon, draw_svg_icon};
use silica_ui::keys::{KEY_BACKSPACE, KEY_ENTER, KEY_TAB};
use silica_ui::tokens::{Radii, Theme, ThemeKind};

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

    /// Zeroize and clear local secret buffer (called on unlock, lock, or error reset).
    pub fn clear_secrets(&mut self) {
        let len = self.passphrase.len();
        if len > 0 {
            self.passphrase.clear();
            for _ in 0..len {
                self.passphrase.push('\0');
            }
            self.passphrase.clear();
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
        tpm_verified: bool,
        clock_hm: &str,
        date_long: &str,
    ) {
        let w = canvas.width;
        let h = canvas.height;
        let key = (w, h, dark);
        if self.wallpaper_key != key || self.wallpaper_cache.len() != (w as usize) * (h as usize) {
            self.wallpaper_cache.resize((w as usize) * (h as usize), 0);
            let kind = if dark { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
            render_wallpaper(&mut self.wallpaper_cache, w, h, kind);
            self.wallpaper_key = key;
        }
        let stride = canvas.stride as usize;
        let w_us = w as usize;
        for y in 0..(h as usize) {
            let src = &self.wallpaper_cache[y * w_us..(y + 1) * w_us];
            let dst = &mut canvas.pixels[y * stride..y * stride + w_us];
            dst.copy_from_slice(src);
        }

        self.a11y.clear();
        let err = if self.status.is_empty() { None } else { Some(self.status.as_str()) };
        self.hits = draw_login_card_v3(
            canvas,
            atlas,
            theme,
            w,
            h,
            clock_hm,
            date_long,
            &self.user,
            self.passphrase.chars().count(),
            tpm_verified,
            err,
            dark,
            self.ui,
            self.focus,
            !configured,
            &mut self.a11y,
        );

        // Bottom-centered Restart / Shut Down buttons backed by `SessionManager::power`.
        let btn_h = 34u32;
        let btn_w = 116u32;
        let gap = 10i32;
        let total_w = (btn_w as i32) * 2 + gap;
        let bx = (w as i32 - total_w) / 2;
        let by = (h as i32 - btn_h as i32 - 22).max(self.hits.card.bottom() + 14);
        self.restart_rect = Rect::new(bx, by, btn_w, btn_h);
        self.shutdown_rect = Rect::new(bx + btn_w as i32 + gap, by, btn_w, btn_h);

        self.draw_power_btn(canvas, atlas, theme, self.restart_rect, PowerAction::Restart);
        self.draw_power_btn(canvas, atlas, theme, self.shutdown_rect, PowerAction::ShutDown);

        self.a11y.push(A11yNode::new(0, Role::Button, "Restart", "", self.restart_rect).with_actions(ACTION_ACTIVATE));
        self.a11y.push(A11yNode::new(0, Role::Button, "Shut Down", "", self.shutdown_rect).with_actions(ACTION_ACTIVATE));
    }

    fn draw_power_btn(&self, canvas: &mut Canvas<'_>, atlas: &mut GlyphAtlas, theme: &Theme, r: Rect, action: PowerAction) {
        let (ico, label) = match action {
            PowerAction::Restart => (SvgIcon::Reload, "Restart"),
            _ => (SvgIcon::Power, "Shut Down"),
        };
        let hovered = self.hovered_power == Some(action);
        let fill = if hovered { theme.surface_elevated } else { theme.surface_primary };
        fill_rounded_rect(canvas, r, Radii::CONTROL as f32, fill);
        stroke_rounded_rect(canvas, r, Radii::CONTROL as f32, 1.0, theme.glass_border);
        let (lw, lh) = atlas.measure_text(FontFamily::Sans, 13, Weight::Medium, label);
        let content_w = 16 + 6 + lw as i32;
        let cx = r.x + ((r.w as i32) - content_w) / 2;
        draw_svg_icon(canvas, ico, Rect::new(cx, r.y + (r.h as i32 - 16) / 2, 16, 16), theme.text_primary);
        draw_text(
            canvas,
            atlas,
            cx + 22,
            r.y + (r.h as i32 - lh as i32) / 2,
            FontFamily::Sans,
            13,
            Weight::Medium,
            theme.text_primary,
            label,
        );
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
                        "Unlock Session" | "Set Passphrase & Unlock" => return (true, self.try_submit(configured)),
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
            if self.passphrase.len() < 4 {
                self.status = String::from("Passphrase must be at least 4 characters.");
                return None;
            }
            let act = LoginAction::Setup(self.user.clone(), self.passphrase.clone());
            self.clear_secrets();
            Some(act)
        }
    }
}
