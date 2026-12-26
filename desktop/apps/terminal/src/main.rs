#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use ::terminal::app::TerminalApp;
use ::terminal::system::{GrantRow, ServiceRow, SessionSnapshot, SystemCommands, TelemetryError, TelemetryProvider};
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::session::manager as session_mgr;
use silica_protocols::system::manager as system_mgr;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::sys::{self, Cap, ObjectType, Wait};
use silica_rt::{ProcessInfo, println, slots};
use silica_sdk::platform::rt::Rt;
use silica_sdk::{SLOT_COMPOSITOR, SLOT_SESSION, SLOT_SYSTEM};

silica_rt::main!(main);

const COMPOSITOR: Cap = Cap(slots::FIRST_GRANT + SLOT_COMPOSITOR);
const SYSTEM: Cap = Cap(slots::FIRST_GRANT + SLOT_SYSTEM);
const SESSION: Cap = Cap(slots::FIRST_GRANT + SLOT_SESSION);

fn endpoint_alive(cap: Cap) -> bool {
    matches!(sys::inspect_slot(slots::SPACE, cap.0), Ok(Some(info)) if info.ty == ObjectType::Endpoint)
}

fn map_telemetry_err<E>(cap: Cap, err: CallError<E>) -> TelemetryError {
    if !endpoint_alive(cap) {
        return TelemetryError::Revoked;
    }
    match err {
        CallError::Transport(TransportError::Revoked | TransportError::PermissionDenied) => TelemetryError::Revoked,
        _ => TelemetryError::Unavailable,
    }
}

struct LiveTelemetry {
    system: system_mgr::Client<Channel, Handle>,
    session: session_mgr::Client<Channel, Handle>,
}

impl LiveTelemetry {
    fn new() -> Self {
        Self { system: system_mgr::Client::from(Channel::new(SYSTEM)), session: session_mgr::Client::from(Channel::new(SESSION)) }
    }
}

impl TelemetryProvider for LiveTelemetry {
    fn uptime_secs(&self) -> u64 {
        silica_rt::clock().now() / 1_000_000_000
    }

    fn session_status(&mut self) -> Result<SessionSnapshot, TelemetryError> {
        if !endpoint_alive(SESSION) {
            return Err(TelemetryError::Revoked);
        }
        let rep = self.session.status().map_err(|e| map_telemetry_err(SESSION, e))?;
        let st = rep.status;
        let state = match st.state {
            session_mgr::State::Locked => "locked",
            session_mgr::State::Active => "active",
            session_mgr::State::Restoring => "restoring",
            session_mgr::State::Unknown(_) => "unknown",
        };
        Ok(SessionSnapshot {
            user: String::from(st.user),
            state,
            tpm_verified: st.tpm_verified,
            dark_theme: st.dark_theme,
            compositor_restarts: st.compositor_restarts,
        })
    }

    fn list_grants(&mut self) -> Result<Vec<GrantRow>, TelemetryError> {
        if !endpoint_alive(SESSION) {
            return Err(TelemetryError::Revoked);
        }
        let rep = self.session.list_grants().map_err(|e| map_telemetry_err(SESSION, e))?;
        let mut out = Vec::new();
        for g in rep.grants.iter() {
            out.push(GrantRow {
                grant_id: g.grant_id,
                app_name: String::from(g.app_name),
                scope_label: String::from(g.scope_label),
                active: g.active,
            });
        }
        Ok(out)
    }

    fn list_services(&mut self) -> Result<Vec<ServiceRow>, TelemetryError> {
        if !endpoint_alive(SYSTEM) {
            return Err(TelemetryError::Revoked);
        }
        let mut out = Vec::new();
        let mut from = 0u32;
        loop {
            let rep = self.system.list(from).map_err(|e| map_telemetry_err(SYSTEM, e))?;
            for s in rep.services.iter() {
                let state = match s.state {
                    system_mgr::State::Running => "running",
                    system_mgr::State::Stopped => "stopped",
                    system_mgr::State::Failed => "failed",
                    system_mgr::State::Unknown(_) => "unknown",
                };
                out.push(ServiceRow { name: String::from(s.name), state, failures: s.failures, provides: String::from(s.provides) });
            }
            if rep.next == 0 || rep.next <= from {
                break;
            }
            from = rep.next;
        }
        Ok(out)
    }
}

fn main(info: &'static ProcessInfo) -> i64 {
    let initial_dark = info.args[0] != 0;

    let mut commands = SystemCommands::new(LiveTelemetry::new());
    let user = commands.telemetry.session_status().map(|st| st.user);
    let mut app = TerminalApp::<Rt, _>::new(commands, COMPOSITOR, "Terminal", initial_dark);
    if let Ok(user) = user {
        app.terminal.set_user(&user);
    }
    app.connect();

    while !app.closed() {
        match sys::recv(slots::EVENTS, Wait::Forever) {
            Ok(msg) if msg.badge & silica_rt::END != 0 => break,
            Ok(msg) => app.handle_signals(msg.badge),
            Err(_) => {
                println!("ERROR: terminal: events notification closed");
                return 1;
            }
        }
    }
    0
}
