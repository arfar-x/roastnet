//! GTK4 window. It is a client of roastnetd and holds no monitoring or firewall logic.
use gtk4::prelude::*;
use gtk4::{glib, Application, ApplicationWindow, Box as GBox, Button, Label, Orientation};
use roastnet::proto::{format_status, request, subscribe, Cmd, Reply, Status, Verification, DEFAULT_SOCKET};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

enum Update {
    Reply(Reply),
    Disconnected(String),
    ActionResult(Result<(), String>),
}

fn socket_path(args: &[String]) -> PathBuf {
    if let Some(i) = args.iter().position(|a| a == "--socket") {
        if let Some(p) = args.get(i + 1) {
            return PathBuf::from(p);
        }
    }
    PathBuf::from(std::env::var("ROASTNET_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET.into()))
}

fn main() -> glib::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let socket = socket_path(&args);
    // Headless mode for tests: print the same text view as `roastnet status`.
    if args.iter().any(|a| a == "--print-status") {
        match request(&socket, Cmd::Status) {
            Ok(s) => {
                print!("{}", format_status(&s));
                return glib::ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("error: {e}");
                return glib::ExitCode::FAILURE;
            }
        }
    }
    let app = Application::builder().application_id("org.roastnet.Gui").build();
    app.connect_activate(move |app| build_ui(app, socket.clone()));
    // Our own arguments must not reach GTK.
    app.run_with_args::<&str>(&[])
}

fn build_ui(app: &Application, socket: PathBuf) {
    let window = ApplicationWindow::builder().application(app).title("Roastnet").default_width(560).default_height(480).build();
    let root = GBox::new(Orientation::Vertical, 10);
    root.set_margin_top(12);
    root.set_margin_bottom(12);
    root.set_margin_start(12);
    root.set_margin_end(12);

    let headline = Label::new(Some("Connecting to roastnetd ..."));
    headline.set_xalign(0.0);
    headline.add_css_class("title-2");
    let detail = Label::new(None);
    detail.set_xalign(0.0);
    detail.set_selectable(true);
    detail.set_wrap(true);
    detail.add_css_class("monospace");
    let note = Label::new(None);
    note.set_xalign(0.0);
    note.set_wrap(true);
    let events = Label::new(None);
    events.set_xalign(0.0);
    events.set_wrap(true);

    let row = GBox::new(Orientation::Horizontal, 8);
    let b_act = Button::with_label("Activate kill switch");
    let b_deact = Button::with_label("Deactivate");
    let b_accept = Button::with_label("Accept new IP and deactivate");
    let b_confirm = Button::with_label("Confirm baseline IP");
    for b in [&b_act, &b_deact, &b_accept, &b_confirm] {
        row.append(b);
    }
    root.append(&headline);
    root.append(&detail);
    root.append(&note);
    root.append(&row);
    root.append(&Label::builder().label("Recent events").xalign(0.0).build());
    root.append(&events);
    window.set_child(Some(&root));
    window.present();

    let (tx, rx) = mpsc::channel::<Update>();
    {
        let (tx, socket) = (tx.clone(), socket.clone());
        std::thread::spawn(move || loop {
            let t = tx.clone();
            let r = subscribe(&socket, move |reply| t.send(Update::Reply(reply)).is_ok());
            let _ = tx.send(Update::Disconnected(r.err().unwrap_or_default()));
            std::thread::sleep(Duration::from_secs(2));
        });
    }

    let last: Rc<RefCell<Option<Status>>> = Rc::new(RefCell::new(None));
    let log: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));

    let act = {
        let (tx, socket) = (tx.clone(), socket.clone());
        move |cmd: Cmd| {
            let (tx, socket) = (tx.clone(), socket.clone());
            std::thread::spawn(move || {
                let _ = tx.send(Update::ActionResult(request(&socket, cmd).map(|_| ())));
            });
        }
    };
    {
        let act = act.clone();
        b_act.connect_clicked(move |_| act(Cmd::Activate));
    }
    {
        let act = act.clone();
        b_deact.connect_clicked(move |_| act(Cmd::Deactivate { accept_ip: None, force: false }));
    }
    {
        let (act, last) = (act.clone(), last.clone());
        b_accept.connect_clicked(move |_| {
            if let Some(ip) = last.borrow().as_ref().and_then(|s| s.observed_ip.as_ref()).and_then(|s| s.parse().ok()) {
                act(Cmd::Deactivate { accept_ip: Some(ip), force: false });
            }
        });
    }
    {
        let (act, last) = (act.clone(), last.clone());
        b_confirm.connect_clicked(move |_| {
            if let Some(ip) = last.borrow().as_ref().and_then(|s| s.observed_ip.as_ref()).and_then(|s| s.parse().ok()) {
                act(Cmd::ConfirmBaseline { ip });
            }
        });
    }

    let app = app.clone();
    glib::timeout_add_local(Duration::from_millis(150), move || {
        while let Ok(u) = rx.try_recv() {
            match u {
                Update::Reply(r) => {
                    if let Some(e) = &r.event {
                        let mut l = log.borrow_mut();
                        l.push(format!("{}: {}", e.kind, e.message));
                        let n = l.len();
                        if n > 6 {
                            l.drain(..n - 6);
                        }
                        events.set_text(&l.join("\n"));
                        if matches!(e.kind.as_str(), "kill_activated" | "ip_changed" | "unverified") {
                            let n = gtk4::gio::Notification::new("Roastnet");
                            n.set_body(Some(&e.message));
                            app.send_notification(Some("roastnet-event"), &n);
                        }
                    }
                    if let Some(s) = r.status {
                        show(&s, &headline, &detail, &note, &b_act, &b_deact, &b_accept, &b_confirm);
                        *last.borrow_mut() = Some(s);
                    }
                }
                Update::Disconnected(e) => {
                    headline.set_text("Daemon not reachable");
                    note.set_text(&e);
                    for b in [&b_act, &b_deact, &b_accept, &b_confirm] {
                        b.set_sensitive(false);
                    }
                }
                Update::ActionResult(r) => {
                    if let Err(e) = r {
                        note.set_text(&format!("Action refused: {e}"));
                    }
                }
            }
        }
        glib::ControlFlow::Continue
    });
}

#[allow(clippy::too_many_arguments)]
fn show(s: &Status, headline: &Label, detail: &Label, note: &Label, act: &Button, deact: &Button, accept: &Button, confirm: &Button) {
    let h = if s.kill_switch_active {
        "KILL SWITCH ACTIVE"
    } else {
        match s.verification {
            Verification::Ok => "Protected: exit IP matches the baseline",
            Verification::Unverified => "UNVERIFIED: the exit IP cannot be checked",
            Verification::NoBaseline => "Baseline not confirmed",
            Verification::Mismatch => "Exit IP differs from the baseline",
        }
    };
    headline.set_text(h);
    detail.set_text(&format_status(s));
    note.set_text(match (s.kill_switch_active, s.verification) {
        (_, Verification::Unverified) => "A failed check does not activate the kill switch. Traffic may leave outside the VPN if the VPN is down.",
        (_, Verification::NoBaseline) => "Check that the observed IP is your VPN exit IP, then confirm it.",
        (true, Verification::Ok) => "The exit IP matches the baseline again. You can deactivate.",
        (true, Verification::Mismatch) => "Deactivate only if you trust the new exit IP: use \"Accept new IP\".",
        _ => "",
    });
    act.set_sensitive(!s.kill_switch_active);
    deact.set_sensitive(s.kill_switch_active);
    accept.set_sensitive(s.kill_switch_active && s.observed_ip.is_some() && !s.baseline_pinned_in_config);
    confirm.set_sensitive(s.verification == Verification::NoBaseline && s.observed_ip.is_some() && !s.baseline_pinned_in_config);
}
