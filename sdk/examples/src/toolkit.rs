#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;
use silica_sdk::protocols::ui::compositor::SurfaceRole;
use silica_sdk::rt::{
    END, ProcessInfo, slots,
    sys::{self, Wait},
};
use silica_sdk::surface::{SIG_COMPOSITOR_RESTART, SIG_SURFACE_EVENTS};
use silica_sdk::{Grants, Lost, Surface, SurfaceSpec, UiEvent};

silica_sdk::entry!(main);

fn main(info: &'static ProcessInfo) -> i64 {
    let Some(cap) = Grants::from_process(info).compositor() else { return 1 };
    let spec = SurfaceSpec { title: "Swatch".into(), role: SurfaceRole::Normal, min_width: 160, min_height: 120, glass_height: 0 };
    let mut surface = Surface::on(cap, spec, 480, 320);
    let mut events = Vec::new();
    let mut blue = true;
    let mut bits = SIG_COMPOSITOR_RESTART;
    loop {
        if bits & END != 0 {
            return 0;
        }
        let reconnect = bits & SIG_COMPOSITOR_RESTART != 0;
        if reconnect && !surface.connect() && surface.lost() != Some(Lost::PeerGone) {
            return 1;
        }
        let mut redraw = reconnect;
        if bits & SIG_SURFACE_EVENTS != 0 {
            surface.poll_events(&mut events);
            for event in events.drain(..) {
                match event {
                    UiEvent::Close => return 0,
                    UiEvent::Configure { .. } => redraw = true,
                    UiEvent::PointerButton { pressed: true, .. } => {
                        blue = !blue;
                        redraw = true;
                    }
                    _ => {}
                }
            }
        }
        if redraw && let Some((words, _, _)) = surface.frame() {
            words.fill(if blue { 0xff225bc8 } else { 0xff087c68 });
            if let Some(rect) = surface.frame_damage() {
                surface.present(&[rect]);
            }
        }
        if surface.lost() == Some(Lost::Revoked) {
            return 0;
        }
        let Ok(msg) = sys::recv(slots::EVENTS, Wait::Forever) else { return 1 };
        bits = msg.badge;
    }
}
