//! The desktop clipboard for code that does not know a window.
//!
//! The compositor gives the clipboard only to the window with input focus,
//! through that window's own surface. A toolkit's window backend names the
//! focused window here ([`set_focused`]); a library in the same program that
//! copies and pastes ([`focused`]) goes through it and has no authority of its
//! own.

extern crate std;

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use std::sync::{Mutex, PoisonError};

/// A window the clipboard can be reached through.
pub trait Clipboard: Send + Sync {
    /// The types the clipboard holds (`None`: this window may not ask).
    fn types(&self) -> Option<Vec<String>>;
    /// What the clipboard holds as `mime_type`.
    fn read(&self, mime_type: &str) -> Option<Vec<u8>>;
    /// Replace what the clipboard holds. Refused whole when too long.
    fn offer(&self, mime_types: &[&str], payload: &[u8]) -> bool;
}

static FOCUSED: Mutex<Option<Weak<dyn Clipboard>>> = Mutex::new(None);

/// Name the window that has input focus. A window that closes needs no call.
pub fn set_focused(window: Weak<dyn Clipboard>) {
    *FOCUSED.lock().unwrap_or_else(PoisonError::into_inner) = Some(window);
}

/// The window that has, or last had, input focus.
pub fn focused() -> Option<Arc<dyn Clipboard>> {
    FOCUSED.lock().unwrap_or_else(PoisonError::into_inner).as_ref().and_then(Weak::upgrade)
}
