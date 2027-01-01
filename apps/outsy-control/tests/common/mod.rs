//! What the end-to-end tests share: the command line and a coordinator.

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::OnceLock;

/// Stopped when the test ends, however it ends.
pub struct Coordinator(pub Child);

impl Drop for Coordinator {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The `outsy` command line, built from this tree. It belongs to another
/// package, so `cargo test` does not build it for this one: do it here, once.
pub fn outsy_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let control = Path::new(env!("CARGO_BIN_EXE_outsy-control"));
        let path = control.with_file_name(format!("outsy{}", std::env::consts::EXE_SUFFIX));
        let profile_dir = control.parent().unwrap();
        let mut cargo = Command::new(env!("CARGO"));
        // --workspace keeps the features the tests were built with.
        cargo
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["build", "--locked", "--workspace", "--bin", "outsy"])
            .arg("--target-dir")
            .arg(profile_dir.parent().unwrap());
        if profile_dir.ends_with("release") {
            cargo.arg("--release");
        }
        assert!(cargo.status().unwrap().success(), "cannot build outsy");
        path
    })
}
