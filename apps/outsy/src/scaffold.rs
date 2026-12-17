//! `outsy sdk new`: a ready-to-run project that embeds Outsy in a program.

use std::path::Path;

const MAIN: &str = include_str!("scaffold/main.rs.tmpl");

fn cargo_toml(name: &str) -> String {
    let v = env!("CARGO_PKG_VERSION");
    format!(
        "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\noutsy-sdk = \"{v}\"\noutsy-transport = \"{v}\"\noutsy-trust = \"{v}\"\n\
         tokio = {{ version = \"1\", features = [\"rt-multi-thread\", \"macros\", \"time\"] }}\n"
    )
}

/// A crate name Cargo accepts: letters, digits, `-` and `_`, not starting with a digit.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && !n.starts_with(|c: char| c.is_ascii_digit() || c == '-')
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn create(dir: &Path) -> Result<String, String> {
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("give the project a directory name")?;
    if !valid_name(name) {
        return Err(format!(
            "'{name}' is not a usable project name: use letters, digits, - and _, and start with a letter"
        ));
    }
    if dir.exists() && dir.read_dir().map_err(|e| e.to_string())?.next().is_some() {
        return Err(format!("{} already has files in it", dir.display()));
    }
    std::fs::create_dir_all(dir.join("src")).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("Cargo.toml"), cargo_toml(name)).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("src/main.rs"), MAIN).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(".gitignore"), "/target\n").map_err(|e| e.to_string())?;
    Ok(format!(
        "created {}\n  cd {} && cargo run\n  The program starts two nodes on this machine, connects them and sends a few datagrams.",
        dir.display(),
        dir.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_cargo_rules() {
        assert!(valid_name("my-app_2"));
        for bad in ["", "2fast", "-x", "a b", "a/b", "é"] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn refuses_a_directory_that_has_files() {
        let d = std::env::temp_dir().join(format!("outsy-scaffold-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("x"), "1").unwrap();
        let e = create(&d.join("app")).is_ok();
        assert!(e, "a new subdirectory is fine");
        assert!(create(&d.join("app")).is_err(), "now it has files");
        let _ = std::fs::remove_file(d.join("app/Cargo.toml"));
        let _ = std::fs::remove_file(d.join("app/src/main.rs"));
        let _ = std::fs::remove_file(d.join("app/.gitignore"));
        let _ = std::fs::remove_dir(d.join("app/src"));
        let _ = std::fs::remove_dir(d.join("app"));
        let _ = std::fs::remove_file(d.join("x"));
        let _ = std::fs::remove_dir(&d);
    }
}
