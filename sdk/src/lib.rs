//! Silica Native Application SDK (`silica-sdk`).
//!
//! Provides a safe, zero-`unsafe`, `#![no_std]` foundation for writing
//! capability-scoped native GUI applications on Silica OS:
//!
//! - [`entry!`]: declares the native program entry point (wraps `silica_rt::main!`).
//! - [`Grants`]: typed accessors over `slots::FIRST_GRANT + n` matching the exact
//!   canonical capability layout `sessiond` mints from `silica-app.toml`.
//! - [`Surface`]: the `silica.ui.Surface` client contract with no event loop
//!   or chrome policy (create, lend two buffers, follow configure, commit,
//!   learn compositor loss from the kernel), for programs that run their own
//!   loop; [`surface::answer_a11y`] serves their `silica.ui.A11y` tree.
//! - [`App`] & [`AppWindow`] & [`run_app`]: managed `silica.ui.Surface` creation,
//!   12 px translucent rounded Silica window chrome with hover/press window
//!   controls, release-before-grow framebuffer resizing (up to `3840x2160`),
//!   live theme sync (`DaylightQuartz` / `DarkPrism`), `silica.ui.A11y` tree
//!   serving, compositor restart reconnection, and a single-threaded event loop
//!   with **strictly zero idle wakeups** (`Wait::Forever`).
//! - Re-exports of [`ui`] (`silica_ui`), [`protocols`] (`silica_protocols`),
//!   [`rt`] (`silica_rt`), [`pkg`] (`silica_pkg`), and [`idl`] (`silica_idl_rt`).
//!
//! # Minimal GUI Application
//!
//! ```ignore
//! #![no_std]
//! #![no_main]
//! #![forbid(unsafe_code)]
//!
//! use silica_sdk::{App, EventCtx, RenderCtx, UiEvent, run_app};
//! use silica_sdk::ui::font::{FontFamily, Weight, draw_text};
//!
//! silica_sdk::entry!(main);
//!
//! struct HelloApp;
//!
//! impl App for HelloApp {
//!     fn render(&mut self, ctx: &mut RenderCtx<'_>) {
//!         let area = ctx.content_rect();
//!         draw_text(
//!             &mut ctx.canvas,
//!             ctx.atlas,
//!             area.x + 20,
//!             area.y + 24,
//!             FontFamily::Sans,
//!             16,
//!             Weight::SemiBold,
//!             ctx.theme.text_primary,
//!             "Hello from Silica SDK!",
//!         );
//!     }
//!
//!     fn on_event(&mut self, _ev: UiEvent, _ctx: &mut EventCtx<'_>) -> bool {
//!         false
//!     }
//! }
//!
//! fn main(_info: &'static silica_sdk::rt::ProcessInfo) -> i64 {
//!     run_app("Hello", 480, 320, HelloApp)
//! }
//! ```
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod grants;
pub mod surface;
pub mod window;

pub use silica_idl_rt as idl;
pub use silica_pkg as pkg;
pub use silica_protocols as protocols;
pub use silica_rt as rt;
pub use silica_ui as ui;

pub use grants::{Grants, SLOT_AUDIO, SLOT_BUNDLE, SLOT_COMPOSITOR, SLOT_DNS, SLOT_FIRST_DIR, SLOT_SESSION, SLOT_TCP};
pub use silica_protocols::ui::a11y::Action as A11yAction;
pub use silica_protocols::ui::events::UiEvent;
pub use silica_protocols::ui::surface::Tile;
pub use silica_ui::a11y::A11yTree;
pub use silica_ui::gamma::{Canvas, Rect};
pub use silica_ui::tokens::{Theme, ThemeKind};
pub use surface::{Lost, Surface, SurfaceSpec};
pub use window::{
    App, AppWindow, DEFAULT_HEADER_HEIGHT, EventCtx, HeaderAction, HeaderControl, HeaderState, MAX_SURFACE_HEIGHT, MAX_SURFACE_WIDTH,
    MIN_SURFACE_HEIGHT, MIN_SURFACE_WIDTH, RenderCtx, TABBED_HEADER_HEIGHT, WINDOW_CORNER_RADIUS, WindowConfig, WindowError,
    clamp_surface_size, next_expand_tile, next_split_tile, run_app, run_app_with_config, surface_frame_bits, tile_from_configure_flags,
};

/// Declare the entry point of a Silica native application.
///
/// Wraps [`silica_rt::main!`] for a `fn(&'static ProcessInfo) -> i64`.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        $crate::rt::main!($main);
    };
}
