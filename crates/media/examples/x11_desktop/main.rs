//! A real X11 screen driven across Outsy: capture, stream, input back, and the
//! click guard against real screen changes. Run it with labs/desktop.sh.
//!
//! One process plays all the parts (an application, the desktop side and the
//! viewer), so that it can check what each of them ended up with.

#[cfg(target_os = "linux")]
mod codec;
#[cfg(target_os = "linux")]
mod demo;

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    demo::run().await
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("this demo needs Linux and an X server");
}
