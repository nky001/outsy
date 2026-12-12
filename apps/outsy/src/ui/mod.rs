//! Interactive terminal UI: guided setup wizard, live dashboard, explain
//! picker and friendlier output. Everything here is skipped when output is not
//! a terminal, when NO_COLOR is set, or when `--json` is used, so scripts keep
//! the plain output and exit codes.

pub mod help;
pub mod render;
pub mod suggest;

mod dash;
mod wizard;

use crate::admin::Admin;
use outsy_node::Paths;

/// Interactive terminal on both stdout and stderr, colors allowed.
pub fn fancy() -> bool {
    console::user_attended() && console::user_attended_stderr() && console::colors_enabled()
}

/// A terminal we can prompt on (colors may be disabled by NO_COLOR).
pub fn interactive() -> bool {
    console::user_attended() && console::user_attended_stderr()
}

pub fn run_wizard(admin: &Admin, paths: &Paths) {
    if !interactive() {
        eprintln!("outsy: the guided setup needs a terminal. Use the subcommands instead (see `outsy --help`), e.g. `outsy network init`.");
        std::process::exit(outsy_model::Code::Invalid.exit_code());
    }
    wizard::run(admin, paths);
}

/// Live dashboard; falls back to one plain status print without a terminal.
pub fn run_dashboard(paths: &Paths, json: bool) {
    if json || !interactive() {
        crate::client::run(paths, &outsy_node::ipc::Request::Status, json);
        return;
    }
    dash::watch(paths);
}
