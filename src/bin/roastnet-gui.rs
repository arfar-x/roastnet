//! GTK4 window. It is a client of roastnetd and holds no monitoring or firewall logic.
//! Layout: a main page (status, kill switch button, exit IP and locked IP, recent events)
//! and a details page (VPN, monitor, daemon).
use gtk4::prelude::*;
use gtk4::{
    gdk, glib, Align, Application, ApplicationWindow, Box as GBox, Button, Label, Orientation, ScrolledWindow, Stack,
    StackTransitionType,
};
use roastnet::proto::{format_status, request, subscribe, Cmd, Reply, Status, Verification, DEFAULT_SOCKET};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

const CSS: &str = "
window.roastnet { background: linear-gradient(160deg, #2b2266, #17123a); color: #eceaff; }
window.roastnet label { color: #eceaff; }
.app-title { font-size: 34px; font-weight: 800; }
.status-line { font-size: 14px; font-weight: 700; }
window.roastnet label.good { color: #5be3a1; }
window.roastnet label.warn { color: #ffcf5c; }
window.roastnet label.bad { color: #ff6b81; }
window.roastnet label.muted { color: #9a95c9; font-size: 12px; }
.power { min-width: 190px; min-height: 190px; border-radius: 95px; padding: 0;
         background-image: none; background-color: #241d55; border: 3px solid #3a3190; box-shadow: none; }
.power:hover { background-color: #2d2568; }
.power.state-good { border-color: #5be3a1; }
.power.state-bad { border-color: #ff6b81; }
.power.state-warn { border-color: #ffcf5c; }
.power:disabled { opacity: 0.45; }
.power-glyph { font-size: 54px; }
.power-text { font-size: 13px; font-weight: 700; letter-spacing: 2px; }
.card { background-color: #241d55; border-radius: 14px; padding: 12px 14px; }
window.roastnet label.card-title { color: #9a95c9; font-size: 11px; font-weight: 700; letter-spacing: 1px; }
.card-value { font-size: 18px; font-weight: 800; }
.pill { background-color: #3a3190; border-radius: 10px; padding: 0 8px; font-size: 11px; }
.action { background-image: none; background-color: #4b94e8; color: white; border-radius: 12px; border: none; padding: 10px; font-weight: 700; box-shadow: none; }
.action:disabled { opacity: 0.4; }
.ghost { background-image: none; background-color: #241d55; border: none; border-radius: 12px; box-shadow: none; padding: 6px 12px; }
.event-row { padding: 4px 0; }
.dot { font-size: 12px; }
window.roastnet label.key { color: #9a95c9; }
tooltip, tooltip.background, tooltip.background > box, tooltip > box { background-image: none; background-color: #241d55; border: 1px solid #3a3190; border-radius: 10px; box-shadow: none; }
tooltip label, window.roastnet tooltip label { color: #eceaff; padding: 2px 4px; }
";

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

fn label(text: &str, classes: &[&str]) -> Label {
    let l = Label::new(Some(text));
    l.set_xalign(0.0);
    for c in classes {
        l.add_css_class(c);
    }
    l
}

fn set_class(w: &impl IsA<gtk4::Widget>, classes: &[&str], active: &str) {
    for c in classes {
        w.remove_css_class(c);
    }
    w.add_css_class(active);
}

/// A card with a small title and a large value.
struct Card {
    root: GBox,
    value: Label,
    pill: Label,
}

fn card(title: &str) -> Card {
    let root = GBox::new(Orientation::Vertical, 4);
    root.add_css_class("card");
    root.set_hexpand(true);
    let head = GBox::new(Orientation::Horizontal, 6);
    head.append(&label(title, &["card-title"]));
    let pill = label("", &["pill"]);
    pill.set_visible(false);
    head.append(&pill);
    let value = label("-", &["card-value"]);
    value.set_selectable(true);
    root.append(&head);
    root.append(&value);
    Card { root, value, pill }
}

struct Ui {
    status: Label,
    power: Button,
    power_glyph: Label,
    power_text: Label,
    exit_card: Card,
    lock_card: Card,
    note: Label,
    confirm: Button,
    accept: Button,
    events: GBox,
    details: Label,
}

fn build_ui(app: &Application, socket: PathBuf) {
    if let Some(display) = gdk::Display::default() {
        let provider = gtk4::CssProvider::new();
        #[allow(deprecated)]
        provider.load_from_data(CSS);
        gtk4::style_context_add_provider_for_display(&display, &provider, gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION);
    }
    let window = ApplicationWindow::builder().application(app).title("Roastnet").default_width(420).default_height(780).build();
    window.add_css_class("roastnet");

    let stack = Stack::new();
    stack.set_transition_type(StackTransitionType::SlideLeftRight);

    // ---- main page ----
    let main = GBox::new(Orientation::Vertical, 14);
    for set in [GBox::set_margin_top, GBox::set_margin_bottom, GBox::set_margin_start, GBox::set_margin_end] {
        set(&main, 18);
    }
    let top = GBox::new(Orientation::Horizontal, 0);
    top.append(&GBox::builder().hexpand(true).build());
    let b_details = Button::with_label("Details  \u{203A}");
    b_details.add_css_class("ghost");
    top.append(&b_details);
    main.append(&top);

    let title = Label::new(Some("Roastnet"));
    title.add_css_class("app-title");
    main.append(&title);
    let status = Label::new(Some("Connecting to roastnetd ..."));
    status.add_css_class("status-line");
    main.append(&status);

    let power = Button::new();
    power.add_css_class("power");
    power.set_halign(Align::Center);
    power.set_tooltip_text(Some("Activate or deactivate the kill switch"));
    let pbox = GBox::new(Orientation::Vertical, 6);
    pbox.set_halign(Align::Center);
    pbox.set_valign(Align::Center);
    let power_glyph = Label::new(Some("\u{23FB}"));
    power_glyph.add_css_class("power-glyph");
    let power_text = Label::new(Some("..."));
    power_text.add_css_class("power-text");
    pbox.append(&power_glyph);
    pbox.append(&power_text);
    power.set_child(Some(&pbox));
    main.append(&power);

    let note = label("", &["muted"]);
    note.set_wrap(true);
    note.set_justify(gtk4::Justification::Center);
    note.set_halign(Align::Center);
    main.append(&note);

    let cards = GBox::new(Orientation::Horizontal, 10);
    cards.set_homogeneous(true);
    let exit_card = card("CURRENT EXIT IP");
    let lock_card = card("KILL SWITCH LOCKED ON");
    lock_card.root.set_tooltip_text(Some("The kill switch activates when the exit IP differs from this address."));
    cards.append(&exit_card.root);
    cards.append(&lock_card.root);
    main.append(&cards);

    let actions = GBox::new(Orientation::Horizontal, 10);
    actions.set_homogeneous(true);
    let confirm = Button::with_label("Lock on this IP");
    confirm.add_css_class("action");
    confirm.set_tooltip_text(Some("Confirm the current exit IP as the baseline"));
    let accept = Button::with_label("Accept new IP");
    accept.add_css_class("action");
    accept.set_tooltip_text(Some("Make the current exit IP the baseline and deactivate the kill switch"));
    let recheck = Button::with_label("Check now");
    recheck.add_css_class("ghost");
    actions.append(&confirm);
    actions.append(&accept);
    actions.append(&recheck);
    main.append(&actions);

    main.append(&label("RECENT EVENTS", &["card-title"]));
    let events = GBox::new(Orientation::Vertical, 0);
    let scroll = ScrolledWindow::new();
    scroll.set_vexpand(true);
    scroll.set_min_content_height(150);
    scroll.set_child(Some(&events));
    let ecard = GBox::new(Orientation::Vertical, 0);
    ecard.add_css_class("card");
    ecard.set_vexpand(true);
    ecard.append(&scroll);
    main.append(&ecard);
    stack.add_named(&main, Some("main"));

    // ---- details page ----
    let det = GBox::new(Orientation::Vertical, 14);
    for set in [GBox::set_margin_top, GBox::set_margin_bottom, GBox::set_margin_start, GBox::set_margin_end] {
        set(&det, 18);
    }
    let dtop = GBox::new(Orientation::Horizontal, 0);
    let b_back = Button::with_label("\u{2039}  Back");
    b_back.add_css_class("ghost");
    dtop.append(&b_back);
    det.append(&dtop);
    let dtitle = Label::new(Some("Details"));
    dtitle.add_css_class("app-title");
    det.append(&dtitle);
    let details = Label::new(None);
    details.set_xalign(0.0);
    details.set_yalign(0.0);
    details.set_selectable(true);
    details.set_wrap(true);
    details.add_css_class("monospace");
    let dcard = GBox::new(Orientation::Vertical, 0);
    dcard.add_css_class("card");
    dcard.set_vexpand(true);
    dcard.append(&details);
    det.append(&dcard);
    stack.add_named(&det, Some("details"));

    window.set_child(Some(&stack));
    window.present();

    {
        let stack = stack.clone();
        b_details.connect_clicked(move |_| stack.set_visible_child_name("details"));
    }
    {
        let stack = stack.clone();
        b_back.connect_clicked(move |_| stack.set_visible_child_name("main"));
    }

    let ui = Ui { status, power: power.clone(), power_glyph, power_text, exit_card, lock_card, note, confirm: confirm.clone(), accept: accept.clone(), events, details };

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
    let log: Rc<RefCell<Vec<(String, String, String)>>> = Rc::new(RefCell::new(Vec::new()));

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
        let (act, last) = (act.clone(), last.clone());
        power.connect_clicked(move |_| {
            let active = last.borrow().as_ref().map(|s| s.kill_switch_active).unwrap_or(false);
            act(if active { Cmd::Deactivate { accept_ip: None, force: false } } else { Cmd::Activate });
        });
    }
    {
        let act = act.clone();
        recheck.connect_clicked(move |_| act(Cmd::Recheck));
    }
    {
        let (act, last) = (act.clone(), last.clone());
        accept.connect_clicked(move |_| {
            if let Some(ip) = last.borrow().as_ref().and_then(|s| s.observed_ip.as_ref()).and_then(|s| s.parse().ok()) {
                act(Cmd::Deactivate { accept_ip: Some(ip), force: false });
            }
        });
    }
    {
        let (act, last) = (act.clone(), last.clone());
        confirm.connect_clicked(move |_| {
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
                        let t = glib::DateTime::now_local().ok().and_then(|d| d.format("%H:%M:%S").ok()).map(|s| s.to_string()).unwrap_or_default();
                        let mut l = log.borrow_mut();
                        l.push((t, e.kind.clone(), e.message.clone()));
                        let n = l.len();
                        if n > 30 {
                            l.drain(..n - 30);
                        }
                        show_events(&ui.events, &l);
                        if matches!(e.kind.as_str(), "kill_activated" | "ip_changed" | "unverified") {
                            let n = gtk4::gio::Notification::new("Roastnet");
                            n.set_body(Some(&e.message));
                            app.send_notification(Some("roastnet-event"), &n);
                        }
                    }
                    if let Some(s) = r.status {
                        show(&s, &ui);
                        *last.borrow_mut() = Some(s);
                    }
                }
                Update::Disconnected(e) => {
                    ui.status.set_text("Daemon not reachable");
                    set_class(&ui.status, &["good", "warn", "bad"], "bad");
                    ui.note.set_text(&e);
                    for b in [&ui.power, &ui.confirm, &ui.accept] {
                        b.set_sensitive(false);
                    }
                }
                Update::ActionResult(r) => {
                    if let Err(e) = r {
                        ui.note.set_text(&format!("Action refused: {e}"));
                    }
                }
            }
        }
        glib::ControlFlow::Continue
    });
}

fn show_events(box_: &GBox, log: &[(String, String, String)]) {
    while let Some(c) = box_.first_child() {
        box_.remove(&c);
    }
    for (time, kind, msg) in log.iter().rev() {
        let class = match kind.as_str() {
            "kill_activated" | "kill_adopted" | "monitor_stopped" => "bad",
            "unverified" | "kill_restored" => "warn",
            "baseline_confirmed" | "kill_deactivated" => "good",
            _ => "muted",
        };
        let row = GBox::new(Orientation::Horizontal, 8);
        row.add_css_class("event-row");
        let dot = label("\u{25CF}", &["dot", class]);
        let t = label(time, &["muted"]);
        let m = label(msg, &[]);
        m.set_wrap(true);
        m.set_hexpand(true);
        m.set_tooltip_text(Some(kind));
        row.append(&dot);
        row.append(&t);
        row.append(&m);
        box_.append(&row);
    }
}

fn show(s: &Status, ui: &Ui) {
    let (text, class) = if s.kill_switch_active {
        ("Status : Kill switch ACTIVE", "bad")
    } else {
        match s.verification {
            Verification::Ok => ("Status : Secured", "good"),
            Verification::Unverified => ("Status : Unverified", "warn"),
            Verification::NoBaseline => ("Status : No baseline yet", "warn"),
            Verification::Mismatch => ("Status : Exit IP changed", "bad"),
        }
    };
    ui.status.set_text(text);
    set_class(&ui.status, &["good", "warn", "bad"], class);
    set_class(&ui.power, &["state-good", "state-warn", "state-bad"], &format!("state-{}", match class { "good" => "good", "warn" => "warn", _ => "bad" }));
    ui.power_glyph.set_text("\u{23FB}");
    ui.power_text.set_text(if s.kill_switch_active { "DEACTIVATE" } else { "ACTIVATE" });
    ui.power.set_sensitive(true);

    ui.exit_card.value.set_text(s.observed_ip.as_deref().unwrap_or("unknown"));
    let src = if s.ip_source.is_empty() { "unknown".to_string() } else { s.ip_source.clone() };
    ui.exit_card.root.set_tooltip_text(Some(&format!("Source: {src}\nThe check is sent only through the VPN interface.")));
    ui.exit_card.pill.set_visible(false);
    ui.lock_card.value.set_text(s.baseline_ip.as_deref().unwrap_or("not confirmed"));
    ui.lock_card.pill.set_text("pinned in config");
    ui.lock_card.pill.set_visible(s.baseline_pinned_in_config);

    ui.note.set_text(match (s.kill_switch_active, s.verification) {
        (_, Verification::Unverified) => "A failed check does not activate the kill switch. Traffic may leave outside the VPN if the VPN is down.",
        (_, Verification::NoBaseline) => "Check that this is your VPN exit IP, then lock on it.",
        (true, Verification::Ok) => "The exit IP matches again. You can deactivate.",
        (true, Verification::Mismatch) => "Press \"Accept new IP\" only if you trust the new exit IP.",
        (false, Verification::Mismatch) => "The exit IP differs from the locked IP.",
        _ => "All traffic outside the VPN is blocked if the exit IP changes.",
    });
    ui.accept.set_sensitive(s.kill_switch_active && s.observed_ip.is_some() && !s.baseline_pinned_in_config);
    ui.confirm.set_sensitive(s.verification == Verification::NoBaseline && s.observed_ip.is_some() && !s.baseline_pinned_in_config);
    ui.details.set_text(&format_status(s));
}
