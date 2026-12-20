//! Silica Native Application SDK (`silica-sdk`).
//!
//! Provides a safe, zero-`unsafe`, `#![no_std]` foundation for writing
//! capability-scoped native GUI applications on Silica OS:
//!
//! - [`entry!`]: declares the native program entry point (wraps `silica_rt::main!`).
//! - [`Grants`]: typed accessors over `slots::FIRST_GRANT + n` matching the exact
//!   canonical capability layout `sessiond` mints from `silica-app.toml`.
//! - [`surface::Surface`]: the `silica.ui.Surface` client contract with no event loop
//!   or chrome policy (create, lend two buffers, follow configure, present,
//!   learn compositor loss from the kernel), for programs that run their own
//!   loop; [`Surface::push_a11y_tree`] pushes their `silica.ui.A11y` tree. It is
//!   written once over [`platform::Platform`]: `Surface` (feature `rt`, the
//!   default) for programs on `silica_rt`, `NativeSurface` (feature `native`)
//!   for Rust `std` programs on Silica's libc (Servo).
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

#[cfg(feature = "native")]
pub mod clipboard;
#[cfg(feature = "rt")]
pub mod grants;
pub mod header;
#[cfg(feature = "rt")]
pub mod kit_app;
#[cfg(feature = "rt")]
pub mod lease;
pub mod platform;
pub mod surface;
#[cfg(feature = "rt")]
pub mod window;

pub use silica_idl_rt as idl;
#[cfg(feature = "native")]
pub use silica_native as native;
pub use silica_pkg as pkg;
pub use silica_protocols as protocols;
#[cfg(feature = "rt")]
pub use silica_rt as rt;
pub use silica_ui as ui;
pub use silica_ui::keys;
pub use silica_ui::kit;

#[cfg(feature = "rt")]
pub use grants::{
    Grants, SLOT_ACTIVATION, SLOT_AUDIO, SLOT_AUDIO_CAPTURE, SLOT_BUNDLE, SLOT_CAMERA, SLOT_CERTS, SLOT_COMPOSITOR, SLOT_DEVICES, SLOT_DNS,
    SLOT_FIRST_DIR, SLOT_FONTS, SLOT_GPU, SLOT_HOME, SLOT_LOADER, SLOT_NOTIFY, SLOT_PICKER, SLOT_SESSION, SLOT_SLOTS, SLOT_SYSTEM,
    SLOT_TCP, SLOT_VOLUMES,
};
pub use header::{DEFAULT_HEADER_HEIGHT, Header, HeaderAction, HeaderLook, HeaderState};
pub use silica_protocols::ui::a11y::Action as A11yAction;
pub use silica_protocols::ui::events::UiEvent;
pub use silica_protocols::ui::surface::Tile;
pub use silica_ui::a11y::{A11yNode, A11yTree};
pub use silica_ui::gamma::{Canvas, Rect};
pub use silica_ui::tokens::{Theme, ThemeKind};
pub use surface::{
    APP_SIGNAL_SHIFT, HeaderControl, ImeReadData, Lost, MAX_CLIPBOARD_BYTES, MAX_SURFACE_HEIGHT, MAX_SURFACE_WIDTH, SIG_FRAME_DONE,
    SurfaceKind, SurfaceSpec, app_signal_bit, next_expand_tile, next_split_tile, surface_frame_bits, tile_from_configure_flags,
};

/// A surface of a program on the native runtime.
#[cfg(feature = "rt")]
pub type Surface = surface::Surface<platform::rt::Rt>;
/// A surface of a Rust `std` program on Silica's libc.
#[cfg(feature = "native")]
pub type NativeSurface = surface::Surface<platform::native::Native>;

#[cfg(feature = "rt")]
pub use kit_app::{KitApp, KitWindow, UpdateCtx, ViewCtx, run_kit_app, run_kit_app_with_config};
#[cfg(feature = "rt")]
pub use window::{
    App, AppWindow, EventCtx, MIN_SURFACE_HEIGHT, MIN_SURFACE_WIDTH, RenderCtx, TABBED_HEADER_HEIGHT, WINDOW_CORNER_RADIUS, WindowConfig,
    WindowError, clamp_surface_size, run_app, run_app_with_config,
};

/// Declare the entry point of a Silica native application.
///
/// Wraps [`silica_rt::main!`] for a `fn(&'static ProcessInfo) -> i64`.
#[cfg(feature = "rt")]
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        $crate::rt::main!($main);
    };
}
