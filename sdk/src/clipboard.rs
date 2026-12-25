extern crate std;

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use std::sync::{Mutex, PoisonError};

pub trait Clipboard: Send + Sync {
    fn types(&self) -> Option<Vec<String>>;
    fn read(&self, mime_type: &str) -> Option<Vec<u8>>;
    fn offer(&self, mime_types: &[&str], payload: &[u8]) -> bool;
}

static FOCUSED: Mutex<Option<Weak<dyn Clipboard>>> = Mutex::new(None);

pub fn set_focused(window: Weak<dyn Clipboard>) {
    *FOCUSED.lock().unwrap_or_else(PoisonError::into_inner) = Some(window);
}

pub fn focused() -> Option<Arc<dyn Clipboard>> {
    FOCUSED.lock().unwrap_or_else(PoisonError::into_inner).as_ref().and_then(Weak::upgrade)
}
