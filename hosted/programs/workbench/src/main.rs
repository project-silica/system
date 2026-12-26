#[cfg(target_os = "silica")]
mod commands;
#[cfg(target_os = "silica")]
mod run;

#[cfg(not(target_os = "silica"))]
fn main() {}

#[cfg(target_os = "silica")]
fn main() -> std::process::ExitCode {
    use silica_native::{END, WaitMode, first_grant, process_arg, slots, wait_notification};
    use silica_sdk::{pkg::app::SLOT_COMPOSITOR, platform::native::Native};
    use std::process::ExitCode;

    let compositor = first_grant() + SLOT_COMPOSITOR;
    let mut app = terminal::app::TerminalApp::<Native, _>::new(commands::Workbench::new(), compositor, "Workbench", process_arg(0) != 0);
    app.connect();
    while !app.closed() {
        let Some(bits) = wait_notification(slots::EVENTS, WaitMode::Forever) else {
            eprintln!("ERROR: workbench: its events are gone");
            return ExitCode::FAILURE;
        };
        if bits & END != 0 {
            break;
        }
        if bits & run::OUTPUT != 0 && app.commands.take(&mut app.terminal) {
            app.render_and_present();
        }
        app.handle_signals(bits);
    }
    ExitCode::SUCCESS
}
