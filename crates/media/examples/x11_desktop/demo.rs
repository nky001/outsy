use crate::codec::{self, Picture};
use outsy_media::*;
use outsy_sdk::{Config, Node};
use outsy_transport::{Admit, Identity};
use outsy_trust::{DeviceKey, TenantSecrets};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use x11rb::connection::Connection;
use x11rb::protocol::damage::{ConnectionExt as _, ReportLevel};
use x11rb::protocol::xproto::*;
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::protocol::Event;
use x11rb::rust_connection::RustConnection;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const WIDTH: u16 = 800;
const HEIGHT: u16 = 600;
const ROW: i16 = 60;
/// Tile size of the surface path. A click is refused when its tile changed.
const TILE_W: u16 = 100;
const TILE_H: u16 = 30;
/// Whether the screen goes as tiles rather than as a video stream.
static TILES: AtomicBool = AtomicBool::new(false);

fn tile_at(x: i32, y: i32) -> TileId {
    TileId {
        col: (x.max(0) as u16) / TILE_W,
        row: (y.max(0) as u16) / TILE_H,
    }
}
const RED: u32 = 0xc0392b;
const GREEN: u32 = 0x27ae60;
const BLUE: u32 = 0x2980b9;
/// Where the application answers a key press, and in which colours.
const ANSWER: (i16, i16) = (600, 100);
const ANSWERS: [u32; 4] = [0xf1c40f, 0x8e44ad, 0x16a085, 0xecf0f1];

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ------------------------------------------------------------ the application

/// What runs on the remote machine: a list of three rows and a text field.
struct App {
    x: RustConnection,
    window: Window,
    gc: Gcontext,
    rows: [u32; 3],
    clicked: Vec<u32>,
    typed: Vec<u8>,
    /// An animation is running in one corner: something else to send.
    busy: bool,
    animated: Instant,
    noise: u32,
}

impl App {
    fn start() -> Result<App> {
        let (x, screen) = x11rb::connect(None)?;
        let root = x.setup().roots[screen].root;
        let window = x.generate_id()?;
        x.create_window(
            x11rb::COPY_DEPTH_FROM_PARENT,
            window,
            root,
            0,
            0,
            WIDTH,
            HEIGHT,
            0,
            WindowClass::INPUT_OUTPUT,
            0,
            &CreateWindowAux::new()
                .override_redirect(1)
                .background_pixel(0x202020)
                .event_mask(EventMask::KEY_PRESS | EventMask::BUTTON_PRESS),
        )?;
        let gc = x.generate_id()?;
        x.create_gc(gc, window, &CreateGCAux::new())?;
        x.map_window(window)?;
        x.set_input_focus(InputFocus::PARENT, window, x11rb::CURRENT_TIME)?;
        let app = App {
            x,
            window,
            gc,
            rows: [RED, GREEN, BLUE],
            clicked: Vec::new(),
            typed: Vec::new(),
            busy: false,
            animated: Instant::now(),
            noise: 1,
        };
        app.draw_rows()?;
        Ok(app)
    }

    fn fill(&self, x: i16, y: i16, width: u16, height: u16, colour: u32) -> Result {
        self.x
            .change_gc(self.gc, &ChangeGCAux::new().foreground(colour))?;
        let r = Rectangle {
            x,
            y,
            width,
            height,
        };
        self.x.poly_fill_rectangle(self.window, self.gc, &[r])?;
        Ok(())
    }

    fn draw_rows(&self) -> Result {
        for (i, &colour) in self.rows.iter().enumerate() {
            self.fill(0, i as i16 * ROW, 400, ROW as u16, colour)?;
        }
        self.settle()
    }

    /// Wait until the server has done everything asked so far.
    fn settle(&self) -> Result {
        self.x.get_input_focus()?.reply()?;
        Ok(())
    }

    /// Thirty times a second, repaint a block with noise.
    fn animate(&mut self) -> Result {
        if !self.busy || self.animated.elapsed() < Duration::from_millis(33) {
            return Ok(());
        }
        self.animated = Instant::now();
        for i in 0..400i16 {
            self.noise = self.noise.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            self.fill(
                400 + (i % 20) * 10,
                300 + (i / 20) * 10,
                10,
                10,
                self.noise >> 8,
            )?;
        }
        self.x.flush()?;
        Ok(())
    }

    fn handle_events(&mut self) -> Result {
        self.animate()?;
        while let Some(event) = self.x.poll_for_event()? {
            match event {
                Event::ButtonPress(e) if e.event_x < 400 && e.event_y < 3 * ROW => {
                    self.clicked.push(self.rows[(e.event_y / ROW) as usize]);
                }
                Event::KeyPress(e) => {
                    self.typed.push(e.detail);
                    let colour = ANSWERS[self.typed.len() % ANSWERS.len()];
                    self.fill(ANSWER.0, ANSWER.1, 40, 40, colour)?;
                    self.x.flush()?;
                }
                _ => {}
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------ the desktop side

#[derive(Default)]
struct DesktopStats {
    refused: u32,
    frames: u32,
    bytes: usize,
}

fn screen_rect() -> Rect {
    Rect {
        x: 0,
        y: 0,
        w: WIDTH.into(),
        h: HEIGHT.into(),
    }
}

/// Capture what changed, send it, and inject what comes back.
async fn desktop(
    media: MediaPeer,
    mut input: tokio::sync::mpsc::Receiver<InputEvent>,
    stats: Arc<Mutex<DesktopStats>>,
) -> Result {
    let (x, screen) = x11rb::connect(None)?;
    let root = x.setup().roots[screen].root;
    x.damage_query_version(1, 1)?.reply()?;
    x.damage_create(x.generate_id()?, root, ReportLevel::RAW_RECTANGLES)?;
    x.flush()?;

    let t0 = Instant::now();
    let mut guard = ScreenGuard::new();
    let mut dirty = vec![screen_rect()];
    let mut key = true;
    let mut last_sent = Instant::now();
    let mut followed_up = true;
    let mut injected_buttons = [false; 256];
    let mut tick = tokio::time::interval(Duration::from_millis(8));

    // Everything drawn before this moment is in `dirty` and in the guard.
    let drain = |guard: &mut ScreenGuard, dirty: &mut Vec<Rect>| -> Result {
        x.get_input_focus()?.reply()?;
        while let Some(event) = x.poll_for_event()? {
            if let Event::DamageNotify(e) = event {
                let r = Rect {
                    x: e.area.x.into(),
                    y: e.area.y.into(),
                    w: e.area.width.into(),
                    h: e.area.height.into(),
                };
                guard.damaged(r);
                dirty.push(r);
            }
        }
        Ok(())
    };

    // Give every tile that `dirty` touches its current content.
    let send_tiles = async |dirty: &mut Vec<Rect>| -> Result<usize> {
        let mut ids = std::collections::BTreeSet::new();
        for r in dirty.drain(..) {
            let last = tile_at(
                (r.x + r.w as i32 - 1).min(i32::from(WIDTH) - 1),
                (r.y + r.h as i32 - 1).min(i32::from(HEIGHT) - 1),
            );
            let first = tile_at(r.x, r.y);
            for row in first.row..=last.row {
                for col in first.col..=last.col {
                    ids.insert(TileId { col, row });
                }
            }
        }
        let mut bytes = 0;
        for id in ids {
            let (tx, ty) = (id.col * TILE_W, id.row * TILE_H);
            let (w, h) = (TILE_W.min(WIDTH - tx), TILE_H.min(HEIGHT - ty));
            let image = x
                .get_image(ImageFormat::Z_PIXMAP, root, tx as i16, ty as i16, w, h, !0)?
                .reply()?;
            let r = Rect {
                x: tx.into(),
                y: ty.into(),
                w: w.into(),
                h: h.into(),
            };
            let mut data = Vec::new();
            codec::encode(&mut data, r, &image.data);
            bytes += data.len();
            media.send_tile(id, data.into()).await?;
        }
        Ok(bytes)
    };

    loop {
        tokio::select! {
            event = input.recv() => {
                let Some(event) = event else { return Ok(()) };
                let fake = |kind: u8, detail: u8, px: i32, py: i32| {
                    x.xtest_fake_input(kind, detail, 0, root, px as i16, py as i16, 0)
                };
                match event {
                    InputEvent::Key { code, down } => {
                        let kind = if down { KEY_PRESS_EVENT } else { KEY_RELEASE_EVENT };
                        fake(kind, code as u8, 0, 0)?;
                    }
                    InputEvent::Pointer { x: px, y: py } => {
                        media.focus_tile(tile_at(px, py));
                        fake(MOTION_NOTIFY_EVENT, 0, px, py)?;
                    }
                    InputEvent::Button { button, down: true, x: px, y: py, seen } => {
                        drain(&mut guard, &mut dirty)?;
                        media.focus_tile(tile_at(px, py));
                        let current = if TILES.load(Relaxed) {
                            send_tiles(&mut dirty).await?;
                            media.tile_is_current(tile_at(px, py), seen)
                        } else {
                            guard.check(seen, px, py, 2) == Verdict::Unchanged
                        };
                        if current {
                            fake(MOTION_NOTIFY_EVENT, 0, px, py)?;
                            fake(BUTTON_PRESS_EVENT, button, px, py)?;
                            injected_buttons[usize::from(button)] = true;
                        } else {
                            lock(&stats).refused += 1;
                        }
                    }
                    InputEvent::Button { button, down: false, .. } => {
                        // Only release what was pressed.
                        if std::mem::take(&mut injected_buttons[usize::from(button)]) {
                            fake(BUTTON_RELEASE_EVENT, button, 0, 0)?;
                        }
                    }
                    InputEvent::Scroll { .. }
                    | InputEvent::Motion { .. }
                    | InputEvent::Axis { .. } => {}
                }
                x.flush()?;
            }
            _ = tick.tick() => {
                drain(&mut guard, &mut dirty)?;
                if TILES.load(Relaxed) {
                    if !dirty.is_empty() {
                        let bytes = send_tiles(&mut dirty).await?;
                        let mut s = lock(&stats);
                        s.frames += 1;
                        s.bytes += bytes;
                    }
                    continue;
                }
                if media.take_keyframe_request() {
                    key = true;
                }
                // Many small changes cost more to grab one by one than all at once.
                if key || dirty.len() > 16 {
                    dirty = vec![screen_rect()];
                }
                // With nothing to show, an empty frame lets the viewer notice
                // that an earlier one never arrived: soon after a change, then
                // now and then.
                let quiet = if followed_up { 200 } else { 20 };
                if dirty.is_empty() && last_sent.elapsed() < Duration::from_millis(quiet) {
                    continue;
                }
                let mut data = Vec::new();
                for r in &dirty {
                    let (rx, ry) = (r.x.max(0) as u16, r.y.max(0) as u16);
                    let w = (r.w as u16).min(WIDTH.saturating_sub(rx));
                    let h = (r.h as u16).min(HEIGHT.saturating_sub(ry));
                    if w == 0 || h == 0 {
                        continue;
                    }
                    let image = x
                        .get_image(ImageFormat::Z_PIXMAP, root, rx as i16, ry as i16, w, h, !0)?
                        .reply()?;
                    let r = Rect { x: rx.into(), y: ry.into(), w: w.into(), h: h.into() };
                    codec::encode(&mut data, r, &image.data);
                }
                let pts = t0.elapsed().as_micros() as u64;
                // A frame that cannot be queued is not lost: what it held is
                // still dirty and goes with the next one.
                if let Ok(seq) = media.send(Kind::Video, pts, key, &data).await {
                    guard.frame_sent(seq);
                    followed_up = data.is_empty();
                    dirty.clear();
                    key = false;
                    last_sent = Instant::now();
                    let mut s = lock(&stats);
                    s.frames += 1;
                    s.bytes += data.len();
                }
            }
        }
    }
}

// ------------------------------------------------------------ the viewer

struct View {
    picture: Picture,
    /// The frame on screen.
    seen: Option<u32>,
    /// The version shown of each tile.
    tiles: std::collections::HashMap<TileId, u32>,
}

impl View {
    /// What a click at this point carries, to say what the user saw there.
    fn seen_at(&self, x: i32, y: i32) -> Option<u32> {
        if TILES.load(Relaxed) {
            self.tiles.get(&tile_at(x, y)).copied()
        } else {
            self.seen
        }
    }
}

async fn tile_viewer(mut tiles: tokio::sync::mpsc::Receiver<Tile>, view: Arc<Mutex<View>>) {
    while let Some(t) = tiles.recv().await {
        let mut v = lock(&view);
        if codec::apply(&mut v.picture, &t.data).is_some() {
            v.tiles.insert(t.id, t.version);
        }
    }
}

async fn viewer(mut play: Playback, view: Arc<Mutex<View>>) {
    let mut whole = false;
    while let Some(f) = play.next().await {
        if f.kind != Kind::Video {
            continue;
        }
        let mut v = lock(&view);
        // A change only makes sense on top of the picture just before it.
        whole = f.key || (whole && v.seen.is_some_and(|s| f.seq == s.wrapping_add(1)));
        if whole && codec::apply(&mut v.picture, &f.data).is_some() {
            v.seen = Some(f.seq);
        } else {
            whole = false;
        }
    }
}

// ------------------------------------------------------------ the script

fn device(issuer: &outsy_trust::IssuerCredential) -> Result<(String, Identity)> {
    let k = DeviceKey::generate()?;
    let cert = issuer.sign_csr(&k.csr_pem()?, 30)?;
    let chain = format!("{cert}{}", issuer.cert_pem);
    Ok((k.node_id(), Identity::from_pem(&chain, &k.to_pem())?))
}

/// Run `done` every couple of milliseconds, letting the application work, until
/// it holds or `limit` passes.
async fn until(app: &mut App, limit: Duration, mut done: impl FnMut(&App) -> bool) -> Result<bool> {
    let end = Instant::now() + limit;
    loop {
        app.handle_events()?;
        if done(app) {
            return Ok(true);
        }
        if Instant::now() >= end {
            return Ok(false);
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Whether the viewer's picture is, pixel for pixel, the real screen.
fn same(app: &App, view: &Mutex<View>) -> bool {
    let shot = app
        .x
        .get_image(ImageFormat::Z_PIXMAP, app.window, 0, 0, WIDTH, HEIGHT, !0)
        .ok()
        .and_then(|c| c.reply().ok());
    shot.is_some_and(|shot| {
        lock(view)
            .picture
            .pixels
            .iter()
            .zip(shot.data.as_chunks::<4>().0)
            .all(|(&p, s)| p == u32::from_be_bytes([0, s[2], s[1], s[0]]))
    })
}

async fn click(user: &MediaPeer, seen: u32, x: i32, y: i32) -> Result {
    for down in [true, false] {
        user.send_input(InputEvent::Button {
            button: 1,
            down,
            x,
            y,
            seen,
        })
        .await?;
    }
    Ok(())
}

pub async fn run() -> Result {
    TILES.store(std::env::args().any(|a| a == "tiles"), Relaxed);
    let secrets = TenantSecrets::generate()?;
    let issuer = secrets.issue_issuer(30)?;
    let root = secrets.bundle().root_der()?;
    let admit: Admit = Arc::new(|_| Ok(()));
    let node = |identity: Identity| {
        let cfg = Config::new(
            identity,
            root.clone(),
            admit.clone(),
            Arc::new(|_: &str, s: &str| s.starts_with("media.")),
        );
        Node::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)), cfg)
    };
    let (desktop_id, desktop_identity) = device(&issuer)?;
    let (_, viewer_identity) = device(&issuer)?;
    let (server, client) = (node(desktop_identity)?, node(viewer_identity)?);
    let (c, s) = tokio::join!(
        client.connect(server.local_addr()?, &desktop_id),
        server.accept()
    );
    let view = Arc::new(Mutex::new(View {
        picture: Picture::new(WIDTH.into(), HEIGHT.into()),
        seen: None,
        tiles: Default::default(),
    }));
    let start = |s| MediaPeer::start(Arc::new(s), MediaConfig::interactive());
    let (user, mut user_play) = start(c?);
    let tiles = user_play.take_surface().ok_or("surface already taken")?;
    tokio::spawn(tile_viewer(tiles, view.clone()));
    let (remote, mut remote_play) = start(s.ok_or("no session")?);

    let mut app = App::start()?;
    let stats = Arc::new(Mutex::new(DesktopStats::default()));
    let input = remote_play.take_input().ok_or("input already taken")?;
    let desktop_task = tokio::spawn(desktop(remote, input, stats.clone()));
    tokio::spawn(viewer(user_play, view.clone()));

    let wait = Duration::from_secs(5);
    let mut failed = Vec::new();
    let mut check = |name: &str, ok: bool| {
        println!("{} {name}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            failed.push(name.to_string());
        }
    };
    // A moment for both ends to open their channels, then the picture.
    let synced = until(&mut app, wait, |a| same(a, &view)).await?;
    check("the viewer shows the real screen, pixel for pixel", synced);
    let middle_of_second_row = (200, i32::from(ROW) * 3 / 2);
    let (px, py) = middle_of_second_row;
    let seen = lock(&view).seen_at(px, py).ok_or("no picture arrived")?;
    click(&user, seen, px, py).await?;
    let ok = until(&mut app, wait, |a| a.clicked == [GREEN]).await?;
    check("a click on an unchanged row reaches that row", ok);

    // The list reorders while a click made on the old picture is on its way.
    until(&mut app, wait, |a| same(a, &view)).await?;
    let old = lock(&view).seen_at(px, py).ok_or("no picture")?;
    app.rows = [GREEN, BLUE, RED];
    app.draw_rows()?;
    click(&user, old, px, py).await?;
    let refused = until(&mut app, wait, |_| lock(&stats).refused == 1).await?;
    until(&mut app, Duration::from_millis(300), |_| false).await?;
    check(
        "a click on a row that moved meanwhile is refused",
        refused && app.clicked == [GREEN],
    );

    until(&mut app, wait, |a| same(a, &view)).await?;
    let fresh = lock(&view).seen_at(px, py).ok_or("no picture")?;
    click(&user, fresh, px, py).await?;
    let ok = until(&mut app, wait, |a| a.clicked == [GREEN, BLUE]).await?;
    check(
        "the same click, after seeing the new list, goes through",
        ok,
    );

    // Typing: from the key press to the application's answer on the viewer.
    let codes: Vec<u8> = (0..40).map(|i| 24 + (i % 10)).collect();
    let mut delays = Vec::new();
    app.busy = std::env::args().any(|a| a == "busy");
    // The pointer rests by the answer, as it would by a text cursor.
    user.move_pointer(ANSWER.0.into(), ANSWER.1.into()).await?;
    for (i, &code) in codes.iter().enumerate() {
        let want = ANSWERS[(i + 1) % ANSWERS.len()];
        let at = (usize::from(ANSWER.1 as u16) + 20) * usize::from(WIDTH) + ANSWER.0 as usize + 20;
        let pressed = Instant::now();
        for down in [true, false] {
            user.send_input(InputEvent::Key {
                code: code.into(),
                down,
            })
            .await?;
        }
        if until(&mut app, wait, |_| lock(&view).picture.pixels[at] == want).await? {
            delays.push(pressed.elapsed().as_secs_f64() * 1000.0);
        }
    }
    app.busy = false;
    check("every key arrives, once and in order", app.typed == codes);
    check(
        "every answer is seen by the viewer",
        delays.len() == codes.len(),
    );
    let ok = until(&mut app, wait, |a| same(a, &view)).await?;
    check("the viewer ends on the real screen", ok);

    delays.sort_by(f64::total_cmp);
    let pct = |p: f64| delays.get(((delays.len().max(1) - 1) as f64 * p) as usize);
    let s = lock(&stats);
    println!(
        "key to visible answer: median {:.0} ms, worst {:.0} ms; {} frames, {} KiB sent",
        pct(0.5).copied().unwrap_or(f64::NAN),
        pct(1.0).copied().unwrap_or(f64::NAN),
        s.frames,
        s.bytes / 1024
    );
    drop(s);
    desktop_task.abort();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("failed: {}", failed.join("; ")).into())
    }
}
