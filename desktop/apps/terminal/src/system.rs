use super::*;
use alloc::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceRow {
    pub name: String,
    pub state: &'static str,
    pub failures: u32,
    pub provides: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRow {
    pub grant_id: u64,
    pub app_name: String,
    pub scope_label: String,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub user: String,
    pub state: &'static str,
    pub tpm_verified: bool,
    pub dark_theme: bool,
    pub compositor_restarts: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TelemetryError {
    Revoked,
    Unavailable,
}

pub trait TelemetryProvider {
    fn uptime_secs(&self) -> u64;
    fn session_status(&mut self) -> Result<SessionSnapshot, TelemetryError>;
    fn list_grants(&mut self) -> Result<Vec<GrantRow>, TelemetryError>;
    fn list_services(&mut self) -> Result<Vec<ServiceRow>, TelemetryError>;
}

pub struct SystemCommands<T> {
    pub telemetry: T,
    shells: BTreeMap<u32, shell::Shell>,
}

impl<T: TelemetryProvider> SystemCommands<T> {
    pub const fn new(telemetry: T) -> Self {
        Self { telemetry, shells: BTreeMap::new() }
    }

    fn status(&mut self, term: &mut TerminalState, detailed_caps: bool) {
        match self.telemetry.session_status() {
            Ok(st) => {
                term.set_user(&st.user);
                let tpm = if st.tpm_verified { "TPM2 Verified" } else { "Unverified (no TPM2)" };
                let theme_name = if st.dark_theme { "Dark" } else { "Light" };
                term.push_line(
                    &format!("  session      {} ({}) | theme {} | comp restarts {}", st.user, st.state, theme_name, st.compositor_restarts),
                    LineKind::Normal,
                );
                term.push_line(&format!("  attestation  {tpm}"), if st.tpm_verified { LineKind::Ok } else { LineKind::Warn });
            }
            Err(TelemetryError::Revoked) => {
                term.push_line("  session      capability revoked", LineKind::Danger);
            }
            Err(TelemetryError::Unavailable) => {
                term.push_line("  session      service unavailable", LineKind::Warn);
            }
        }

        match self.telemetry.list_grants() {
            Ok(grants) => {
                let active_count = grants.iter().filter(|g| g.active).count();
                term.push_line(&format!("  capabilities {active_count} active grant(s)"), LineKind::Ok);
                if detailed_caps || active_count <= 8 {
                    for g in grants.iter().filter(|g| g.active) {
                        term.push_line(
                            &format!("    #{:<3} {:<10} {}", g.grant_id, sanitize_inline(&g.app_name), sanitize_inline(&g.scope_label)),
                            LineKind::Normal,
                        );
                    }
                }
            }
            Err(TelemetryError::Revoked) => {
                term.push_line("  capabilities capability revoked", LineKind::Danger);
            }
            Err(TelemetryError::Unavailable) => {
                term.push_line("  capabilities service unavailable", LineKind::Warn);
            }
        }

        match self.telemetry.list_services() {
            Ok(svcs) => {
                let running = svcs.iter().filter(|s| s.state == "running").count();
                let failed = svcs.iter().filter(|s| s.state == "failed").count();
                let summary_kind = if failed == 0 { LineKind::Ok } else { LineKind::Warn };
                term.push_line(&format!("  services     {running}/{} running, {failed} failed", svcs.len()), summary_kind);
                if !detailed_caps {
                    for s in svcs.iter().take(6) {
                        term.push_line(
                            &format!(
                                "    {:<12} {:<8} failures {:<2} {}",
                                sanitize_inline(&s.name),
                                s.state,
                                s.failures,
                                sanitize_inline(&s.provides)
                            ),
                            LineKind::Muted,
                        );
                    }
                    if svcs.len() > 6 {
                        term.push_line(&format!("    ... and {} more (run 'services')", svcs.len() - 6), LineKind::Muted);
                    }
                }
            }
            Err(TelemetryError::Revoked) => {
                term.push_line("  services     capability revoked", LineKind::Danger);
            }
            Err(TelemetryError::Unavailable) => {
                term.push_line("  services     service unavailable", LineKind::Warn);
            }
        }
    }

    fn services(&mut self, term: &mut TerminalState) {
        match self.telemetry.list_services() {
            Ok(svcs) => {
                if svcs.is_empty() {
                    term.push_line("services: none reported", LineKind::Muted);
                    return;
                }
                term.push_line("  SERVICE      STATE    FAILS  PROVIDES", LineKind::Accent);
                for s in svcs {
                    let kind = match s.state {
                        "running" => LineKind::Normal,
                        "failed" => LineKind::Danger,
                        _ => LineKind::Muted,
                    };
                    term.push_line(
                        &format!("  {:<12} {:<8} {:<6} {}", sanitize_inline(&s.name), s.state, s.failures, sanitize_inline(&s.provides)),
                        kind,
                    );
                }
            }
            Err(TelemetryError::Revoked) => {
                term.push_line("services: capability revoked", LineKind::Danger);
            }
            Err(TelemetryError::Unavailable) => {
                term.push_line("services: service unavailable", LineKind::Warn);
            }
        }
    }

    fn grants(&mut self, term: &mut TerminalState) {
        match self.telemetry.list_grants() {
            Ok(grants) => {
                let active: Vec<&GrantRow> = grants.iter().filter(|g| g.active).collect();
                if active.is_empty() {
                    term.push_line("grants: no active grants", LineKind::Muted);
                    return;
                }
                term.push_line("  ID   APP        SCOPE", LineKind::Accent);
                for g in active {
                    term.push_line(
                        &format!("  #{:<3} {:<10} {}", g.grant_id, sanitize_inline(&g.app_name), sanitize_inline(&g.scope_label)),
                        LineKind::Normal,
                    );
                }
            }
            Err(TelemetryError::Revoked) => {
                term.push_line("grants: capability revoked", LineKind::Danger);
            }
            Err(TelemetryError::Unavailable) => {
                term.push_line("grants: service unavailable", LineKind::Warn);
            }
        }
    }
}

impl<T: TelemetryProvider> Commands for SystemCommands<T> {
    fn opened(&mut self, term: &mut TerminalState) {
        term.push_line("Silica Terminal — capability-scoped local shell", LineKind::Accent);
        term.push_line("Type 'help' for commands, 'status --capabilities' for live grants.", LineKind::Muted);
    }

    fn closed(&mut self, id: u32) {
        self.shells.remove(&id);
    }

    fn execute(&mut self, line: &str, term: &mut TerminalState) -> TerminalAction {
        let mut parts = line.split_whitespace();
        let cmd = parts.next().unwrap_or("");
        let arg1 = parts.next().unwrap_or("");

        match cmd {
            "ls" | "cd" | "cat" | "cp" | "mv" | "rm" | "open" => {
                let base = silica_rt::slots::FIRST_GRANT;
                let (cols, rows) = term.grid_size();
                let shell = self.shells.entry(term.id()).or_default();
                let output = shell.submit(line, cols, rows, base + silica_sdk::SLOT_HOME, base + silica_sdk::SLOT_SESSION);
                term.set_place(&shell.path());
                if !output.is_empty() {
                    term.push_line(output.strip_suffix('\n').unwrap_or(&output), LineKind::Normal);
                }
            }
            "help" => {
                term.push_line("  ls [folder] · cd [folder] · cat file · open file", LineKind::Normal);
                term.push_line("  cp/mv source destination · rm file (move to Trash)", LineKind::Normal);
                term.push_line("Built-in commands:", LineKind::Accent);
                term.push_line("  help                     Show this command reference", LineKind::Normal);
                term.push_line("  clear                    Clear terminal scrollback", LineKind::Normal);
                term.push_line("  uname                    Display Silica OS kernel & runtime info", LineKind::Normal);
                term.push_line("  uptime                   Display monotonic system uptime", LineKind::Normal);
                term.push_line("  echo <text>              Print sanitized text", LineKind::Normal);
                term.push_line("  status [--capabilities]  Live session, TPM2, grants & services", LineKind::Normal);
                term.push_line("  services                 List services from silica.system.Manager", LineKind::Normal);
                term.push_line("  grants                   List active grants from silica.session.Manager", LineKind::Normal);
                term.push_line("  exit                     Close this Terminal window", LineKind::Normal);
                term.push_line("Keys: Ctrl+Shift+C/V copy/paste · Ctrl+W/K/U/D edit · Shift+PgUp/Home/End scroll", LineKind::Muted);
            }
            "clear" => {
                term.clear_scrollback();
            }
            "uname" => {
                term.push_line(&alloc::format!("Silica OS ({}, capability-microkernel)", silica_rt::ARCH), LineKind::Normal);
            }
            "uptime" => {
                let secs = self.telemetry.uptime_secs();
                let days = secs / 86_400;
                let hours = (secs / 3_600) % 24;
                let mins = (secs / 60) % 60;
                let rem = secs % 60;
                term.push_line(&format!("up {days}d {hours:02}h {mins:02}m {rem:02}s ({secs} s)"), LineKind::Normal);
            }
            "echo" => {
                let rest = line.strip_prefix("echo").unwrap_or("").trim_start();
                term.push_line(rest, LineKind::Normal);
            }
            "status" => {
                let show_all_caps = arg1 == "--capabilities" || arg1 == "-c";
                self.status(term, show_all_caps);
            }
            "services" => {
                self.services(term);
            }
            "grants" => {
                self.grants(term);
            }
            "exit" => {
                term.push_line("Closing terminal session.", LineKind::Muted);
                return TerminalAction::RequestClose;
            }
            _ => {
                term.push_line(&format!("{cmd}: command not found (type 'help')"), LineKind::Warn);
            }
        }
        TerminalAction::Redraw
    }
}
