//! Pure Linux evdev translation, key/button mapping, and `EV_SYN` frame
//! coalescing for the `virtio-input` driver.
#![no_std]
#![forbid(unsafe_code)]

pub mod evdev;
pub mod keys;
