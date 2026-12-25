#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "native")]
pub mod clipboard;
#[cfg(feature = "rt")]
pub mod grants;
pub mod header;
#[cfg(feature = "rt")]
pub mod kit_app;
#[cfg(feature = "rt")]
pub use silica_lease as lease;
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

#[cfg(feature = "rt")]
pub type Surface = surface::Surface<platform::rt::Rt>;
#[cfg(feature = "native")]
pub type NativeSurface = surface::Surface<platform::native::Native>;

#[cfg(feature = "rt")]
pub use kit_app::{KitApp, KitWindow, UpdateCtx, ViewCtx, run_kit_app, run_kit_app_with_config};
#[cfg(feature = "rt")]
pub use window::{
    App, AppWindow, EventCtx, MIN_SURFACE_HEIGHT, MIN_SURFACE_WIDTH, RenderCtx, TABBED_HEADER_HEIGHT, WINDOW_CORNER_RADIUS, WindowConfig,
    WindowError, clamp_surface_size, run_app, run_app_with_config,
};

#[cfg(feature = "rt")]
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        $crate::rt::main!($main);
    };
}
