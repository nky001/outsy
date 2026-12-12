//! Live dashboard and the explain picker.

use super::render::{render_explain, render_status, Theme};
use crate::client::try_call;
use console::Term;
use dialoguer::{theme::ColorfulTheme, Input, Select};
use outsy_node::ipc::{DiscoverEntry, Request, Response};
use outsy_node::Paths;
#[cfg(not(unix))]
use std::time::Duration;

/// Terminal in non-canonical mode with a 1 s read timeout, restored on drop.
/// Ctrl-C arrives as a byte so the terminal is always restored.
#[cfg(unix)]
struct Raw {
    saved: libc::termios,
}

#[cfg(unix)]
impl Raw {
    fn enter() -> Option<Raw> {
        // SAFETY: termios is plain data; tcgetattr fills it for fd 0 or fails.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 {
                return None;
            }
            let saved = t;
            t.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
            t.c_cc[libc::VMIN] = 0;
            t.c_cc[libc::VTIME] = 10;
            if libc::tcsetattr(0, libc::TCSANOW, &t) != 0 {
                return None;
            }
            Some(Raw { saved })
        }
    }

    /// One key, or None after the timeout.
    fn key(&self) -> Option<u8> {
        let mut b = [0u8; 1];
        // SAFETY: reading one byte into a valid buffer from fd 0.
        let n = unsafe { libc::read(0, b.as_mut_ptr() as *mut _, 1) };
        if n == 1 {
            Some(b[0])
        } else {
            None
        }
    }
}

#[cfg(unix)]
impl Drop for Raw {
    fn drop(&mut self) {
        // SAFETY: restores the attributes captured in `enter`.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.saved) };
    }
}

fn frame(paths: &Paths, th: &Theme) -> String {
    let mut o = String::new();
    match try_call(paths, &Request::Status) {
        Some(Response::Status(s)) => o.push_str(&render_status(&s, th)),
        _ => o.push_str(&format!(
            "{}\n",
            th.red(&format!(
                "outsyd is not running (no answer on {})",
                paths.ipc_socket().display()
            ))
        )),
    }
    o
}

pub fn watch(paths: &Paths) {
    let th = Theme::auto();
    let term = Term::stdout();
    let title = th.bold("outsy dashboard");
    #[cfg(unix)]
    let mut raw = Raw::enter();
    loop {
        let _ = term.clear_screen();
        println!(
            "{title}   {}\n",
            th.dim("[e] explain why   [r] refresh   [q] quit")
        );
        print!("{}", frame(paths, &th));
        #[cfg(unix)]
        {
            let Some(r) = raw.as_ref() else {
                // No termios: one frame, then wait for Enter.
                let _ = term.read_line();
                return;
            };
            match r.key() {
                Some(b'q') | Some(b'Q') | Some(3) | Some(27) => return,
                Some(b'e') | Some(b'E') => {
                    drop(raw.take()); // restore the terminal for the prompts
                    explain_picker(paths);
                    raw = Raw::enter();
                }
                _ => {}
            }
        }
        #[cfg(not(unix))]
        {
            std::thread::sleep(Duration::from_secs(1));
            let _ = Duration::from_secs(0);
        }
    }
}

fn entry_label(e: &DiscoverEntry) -> String {
    format!(
        "{:<28} {}:{} ({})",
        e.fqdn.trim_end_matches(".outsy.internal"),
        e.alias,
        e.port,
        e.connect
    )
}

pub fn explain_picker(paths: &Paths) {
    let th = Theme::auto();
    let entries = match try_call(
        paths,
        &Request::Discover {
            site: None,
            dns_sd: None,
        },
    ) {
        Some(Response::Discover { entries, .. }) => entries,
        _ => vec![],
    };
    let mut items: Vec<String> = entries.iter().map(entry_label).collect();
    items.push("type a name (service.site) ...".into());
    let ct = ColorfulTheme::default();
    let pick = Select::with_theme(&ct)
        .with_prompt("Which service do you want explained?")
        .items(&items)
        .default(0)
        .interact();
    let Ok(i) = pick else { return };
    let (site, service) = if i < entries.len() {
        (entries[i].site.clone(), entries[i].name.clone())
    } else {
        let Ok(t): Result<String, _> = Input::with_theme(&ct)
            .with_prompt("service.site")
            .interact_text()
        else {
            return;
        };
        match t.split_once('.') {
            Some((s, site)) => (site.to_string(), s.to_string()),
            None => {
                eprintln!("name the site too, e.g. printer.workshop");
                return;
            }
        }
    };
    match try_call(
        paths,
        &Request::Explain {
            site,
            service,
            probe: true,
        },
    ) {
        Some(Response::Explain(e)) => print!("{}", render_explain(&e, &th)),
        Some(Response::Err { message, .. }) => eprintln!("{message}"),
        _ => eprintln!("outsyd is not running"),
    }
    println!("{}", th.dim("press Enter to continue"));
    let _ = Term::stdout().read_line();
}
