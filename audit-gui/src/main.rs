use adw::prelude::*;
use audit_core::guide::{category_info, command, rank, status_label};
use audit_core::report::{Category, Finding, Severity, Status, score};
use audit_core::safefs::Fs;
use audit_core::sandbox::{Lock, lock_thread};
use audit_core::saved::{Changes, Saved};
use gtk::{gdk, gio, glib};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;
use std::time::SystemTime;

mod store;

/// The Flatpak build sets AUDIT_APP_ID to its own ID.
const APP_ID: &str = match option_env!("AUDIT_APP_ID") {
    Some(id) => id,
    None => "local.Audit",
};
const CSS: &str =
    ".badge { padding: 2px 10px; border-radius: 999px; font-weight: 700; font-size: 0.85em; }
.badge.error { background: alpha(@error_bg_color, 0.16); color: @error_color; }
.badge.warning { background: alpha(@warning_bg_color, 0.2); color: @warning_color; }
.badge.dim-label { background: alpha(currentColor, 0.08); }
.tile { background: alpha(currentColor, 0.05); border-radius: 12px; padding: 12px 8px; }\n.tile-number { font-size: 26px; font-weight: 800; }\n.score { font-size: 40px; font-weight: 800; }
progressbar trough, progressbar progress { min-height: 10px; }
progressbar.error progress { background: @error_bg_color; }
progressbar.warning progress { background: @warning_bg_color; }
progressbar.success progress { background: @success_bg_color; }";
const CATEGORIES: [Category; 11] = [
    Category::Kernel,
    Category::Device,
    Category::Disk,
    Category::Filesystem,
    Category::Network,
    Category::Firewall,
    Category::Accounts,
    Category::CameraMic,
    Category::Privacy,
    Category::Apps,
    Category::Updates,
];

/// Accepted risks are saved by `store`; everything else lives in memory.
#[derive(Default)]
struct State {
    stack: gtk::Stack,
    title: adw::WindowTitle,
    shown: RefCell<HashMap<String, Vec<adw::PreferencesGroup>>>,
    built: RefCell<HashMap<String, u64>>,
    generation: Cell<u64>,
    lock: Cell<Lock>,
    findings: RefCell<Vec<Finding>>,
    saved: RefCell<Saved>,
    loaded: Cell<bool>,
    changes: Cell<Option<Changes>>,
}

fn main() -> glib::ExitCode {
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_activate(window);
    app.run()
}

// Markup must be off before any system text is set, or GTK parses it first.
fn row(title: &str, subtitle: &str) -> adw::ActionRow {
    let line = adw::ActionRow::new();
    line.set_use_markup(false);
    line.set_title(title);
    line.set_subtitle(subtitle);
    line.set_subtitle_selectable(true);
    line
}

fn button_row(
    title: &str,
    subtitle: &str,
    label: &str,
    action: impl Fn(&gtk::Button) + 'static,
) -> adw::ActionRow {
    let line = row(title, subtitle);
    let button = gtk::Button::with_label(label);
    button.set_valign(gtk::Align::Center);
    button.connect_clicked(action);
    line.add_suffix(&button);
    line
}

fn tag(f: &Finding) -> &'static str {
    match (f.status, f.rule.severity) {
        (Status::Fail, Severity::High) => "Critical",
        (Status::Fail, _) => "Problem",
        _ => status_label(f.status),
    }
}

fn badge(f: &Finding) -> gtk::Label {
    let label = gtk::Label::new(Some(tag(f)));
    label.set_valign(gtk::Align::Center);
    match f.status {
        Status::Fail => label.add_css_class("error"),
        Status::Warn => label.add_css_class("warning"),
        _ => label.add_css_class("dim-label"),
    }
    label.add_css_class("badge");
    label
}

fn finding_row(state: &Rc<State>, f: &Finding, category: bool) -> gtk::Widget {
    if !matches!(f.status, Status::Fail | Status::Warn) {
        let line = row(f.rule.title, &f.observed);
        line.add_suffix(&badge(f));
        return line.upcast();
    }
    let item = adw::ExpanderRow::new();
    item.set_use_markup(false);
    item.set_title(f.rule.title);
    if category {
        item.set_subtitle(category_info(f.rule.category).0);
    }
    item.add_suffix(&badge(f));
    item.add_row(&row("What you can do", f.rule.advice));
    if let Some(line) = command(f) {
        let copy = line.clone();
        item.add_row(&button_row("Terminal command", &line, "Copy", move |b| {
            b.clipboard().set_text(&copy);
        }));
    }
    item.add_row(&row("Why it matters", category_info(f.rule.category).1));
    item.add_row(&row("What was seen", &f.observed));
    item.add_row(&row("Where", f.location));
    let (state, id) = (state.clone(), f.rule.id);
    let hidden = state.saved.borrow().accepted.contains(id);
    let (title, note, label) = if hidden {
        (
            "Accepted by you",
            "It is left out of the score.",
            "Stop accepting",
        )
    } else {
        (
            "Accept this risk",
            "Accepting removes it from the score. Audit remembers your choice.",
            "Accept",
        )
    };
    item.add_row(&button_row(title, note, label, move |_| {
        {
            let mut saved = state.saved.borrow_mut();
            if !saved.accepted.remove(id) {
                saved.accepted.insert(id.to_owned());
            }
            store::save(&saved);
        }
        let state = state.clone();
        glib::idle_add_local_once(move || render(&state));
    }));
    item.upcast()
}

fn group(
    state: &Rc<State>,
    title: &str,
    hint: &str,
    category: bool,
    mut list: Vec<&Finding>,
) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder()
        .title(title)
        .description(hint)
        .build();
    list.sort_by_key(|f| {
        let status = [Status::Fail, Status::Warn, Status::Unknown, Status::Pass];
        let severity = [Severity::High, Severity::Medium, Severity::Low];
        (
            status.iter().position(|s| *s == f.status),
            severity.iter().position(|s| *s == f.rule.severity),
        )
    });
    let (passed, shown): (Vec<_>, Vec<_>) =
        list.into_iter().partition(|f| f.status == Status::Pass);
    for f in shown {
        group.add(&finding_row(state, f, category));
    }
    if !passed.is_empty() {
        group.add(&passed_row(&passed));
    }
    group
}

fn tile(count: usize, name: &str, class: &str) -> gtk::Box {
    let tile = gtk::Box::new(gtk::Orientation::Vertical, 2);
    tile.add_css_class("tile");
    tile.set_hexpand(true);
    let number = gtk::Label::new(Some(&count.to_string()));
    number.add_css_class("tile-number");
    number.add_css_class(class);
    let caption = gtk::Label::new(Some(name));
    caption.add_css_class("dim-label");
    tile.append(&number);
    tile.append(&caption);
    tile
}

/// A ring that fills with the score. Static: nothing animates.
fn gauge(value: Option<u8>, (red, green, blue): (f64, f64, f64)) -> gtk::Overlay {
    let fraction = f64::from(value.unwrap_or(0)) / 100.0;
    let ring = gtk::DrawingArea::builder()
        .content_width(150)
        .content_height(150)
        .build();
    ring.set_draw_func(move |_, cr, width, height| {
        let (x, y) = (f64::from(width) / 2.0, f64::from(height) / 2.0);
        let radius = x.min(y) - 10.0;
        let top = -std::f64::consts::FRAC_PI_2;
        cr.set_line_width(12.0);
        cr.set_source_rgba(0.5, 0.5, 0.5, 0.2);
        cr.arc(x, y, radius, 0.0, std::f64::consts::TAU);
        let _ = cr.stroke();
        if fraction > 0.0 {
            cr.set_line_cap(gtk::cairo::LineCap::Round);
            cr.set_source_rgb(red, green, blue);
            cr.arc(x, y, radius, top, top + std::f64::consts::TAU * fraction);
            let _ = cr.stroke();
        }
    });
    let number = gtk::Label::new(Some(&value.map_or_else(|| "–".into(), |s| s.to_string())));
    number.add_css_class("score");
    let unit = gtk::Label::new(Some("out of 100"));
    unit.add_css_class("dim-label");
    unit.add_css_class("caption");
    let text = gtk::Box::new(gtk::Orientation::Vertical, 0);
    text.set_halign(gtk::Align::Center);
    text.set_valign(gtk::Align::Center);
    text.append(&number);
    text.append(&unit);
    let overlay = gtk::Overlay::new();
    overlay.set_child(Some(&ring));
    overlay.add_overlay(&text);
    overlay
}

fn score_card(
    counted: &[&Finding],
    raw: Option<u8>,
    hidden: usize,
    lock: Lock,
    changes: Option<Changes>,
) -> adw::PreferencesGroup {
    let value = score(counted.iter().copied());
    let (word, class, meaning) = rank(value);
    let color = match class {
        "error" => (0.75, 0.11, 0.16),
        "warning" => (0.80, 0.52, 0.0),
        "success" => (0.15, 0.55, 0.25),
        _ => (0.5, 0.5, 0.5),
    };
    let label = |text: &str, classes: &[&str]| {
        let l = gtk::Label::builder()
            .label(text)
            .wrap(true)
            .xalign(0.0)
            .build();
        for c in classes {
            l.add_css_class(c);
        }
        l
    };
    let count = |t: &str| counted.iter().filter(|f| tag(f) == t).count();
    let ran = counted
        .iter()
        .filter(|f| f.status != Status::Unknown)
        .count();
    let basis = if ran * 10 < counted.len() * 6 {
        format!(
            "Only {ran} of {} checks could run, so treat this score as a rough guide.",
            counted.len()
        )
    } else {
        format!("Based on {ran} of {} checks.", counted.len())
    };
    let since = changes.map_or_else(
        || "First scan on this computer.".to_owned(),
        |c| {
            let new = if c.worse == 1 {
                "new problem"
            } else {
                "new problems"
            };
            format!(
                "Since your last scan: {} fixed, {} {new}.",
                c.fixed, c.worse
            )
        },
    );
    let promise = match lock {
        Lock::Full => "Audit cannot write files or use the network. The kernel enforces it.",
        Lock::Partial => {
            "The kernel blocks Audit from writing files, but not from using the network."
        }
        Lock::Off => {
            "This kernel cannot lock Audit down. It still writes and sends nothing, by design."
        }
    };
    let headline = gtk::Box::new(gtk::Orientation::Vertical, 6);
    headline.set_valign(gtk::Align::Center);
    headline.set_hexpand(true);
    headline.append(&label(word, &["title-1", class]));
    headline.append(&label(meaning, &["title-4"]));
    headline.append(&label(&since, &["dim-label"]));
    headline.append(&label(promise, &["dim-label"]));
    let top = gtk::Box::new(gtk::Orientation::Horizontal, 24);
    top.append(&gauge(value, color));
    top.append(&headline);
    let tiles = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    tiles.set_homogeneous(true);
    tiles.append(&tile(count("Critical"), "Critical", "error"));
    tiles.append(&tile(count("Problem"), "Problems", "error"));
    tiles.append(&tile(count("Warning"), "Warnings", "warning"));
    tiles.append(&tile(count("Pass"), "Passed", "success"));
    let inner = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(16)
        .margin_top(20)
        .margin_bottom(20)
        .margin_start(20)
        .margin_end(20)
        .build();
    inner.append(&top);
    inner.append(&tiles);
    inner.append(&label(
        &format!("{basis} Not checked: {}.", count("Couldn't check")),
        &["dim-label"],
    ));
    if hidden > 0 {
        let raw = raw.map_or_else(|| "–".to_owned(), |r| r.to_string());
        let plural = if hidden == 1 { "risk is" } else { "risks are" };
        let text =
            format!("{hidden} accepted {plural} left out. Score if you accepted nothing: {raw}.");
        inner.append(&label(&text, &["dim-label"]));
    }
    let card = gtk::Box::new(gtk::Orientation::Vertical, 0);
    card.add_css_class("card");
    card.append(&inner);
    let group = adw::PreferencesGroup::new();
    group.add(&card);
    group
}

fn passed_row(passed: &[&Finding]) -> adw::ExpanderRow {
    let fold = adw::ExpanderRow::new();
    fold.set_use_markup(false);
    fold.set_title(&format!("Passed ({})", passed.len()));
    fold.set_subtitle("Checks that found nothing wrong");
    for f in passed {
        let line = row(f.rule.title, &f.observed);
        line.add_suffix(&badge(f));
        fold.add_row(&line);
    }
    fold
}

fn passed_group(passed: &[&Finding]) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::new();
    group.add(&passed_row(passed));
    group
}

fn page(state: &State, name: &str) -> adw::PreferencesPage {
    if let Some(page) = state
        .stack
        .child_by_name(name)
        .and_downcast::<adw::PreferencesPage>()
    {
        return page;
    }
    let page = adw::PreferencesPage::new();
    state.stack.add_named(&page, Some(name));
    page
}

fn set_title(state: &State, name: &str, title: &str) {
    state.stack.page(&page(state, name)).set_title(title);
}

/// Builds a page only when it is shown and out of date.
fn ensure(state: &Rc<State>, name: &str) {
    if state.built.borrow().get(name) == Some(&state.generation.get()) {
        return;
    }
    let page = page(state, name);
    for old in state.shown.borrow_mut().remove(name).unwrap_or_default() {
        page.remove(&old);
    }
    let all = state.findings.borrow();
    let hidden = accepted(state);
    let pick = |keep: &dyn Fn(&Finding) -> bool| -> Vec<&Finding> {
        all.iter()
            .filter(|f| !hidden.contains(f.rule.id) && keep(f))
            .collect()
    };
    let groups = match name {
        "Overview" => {
            let mut groups = vec![score_card(
                &pick(&|_| true),
                score(all.iter()),
                hidden.len(),
                state.lock.get(),
                state.changes.get(),
            )];
            let critical = pick(&|f| tag(f) == "Critical");
            let other = pick(&|f| matches!(tag(f), "Problem" | "Warning"));
            if critical.is_empty() && other.is_empty() {
                let done = adw::PreferencesGroup::new();
                done.add(&row(
                    "Nothing to fix",
                    "No open problem in the checks that could run.",
                ));
                groups.push(done);
            }
            if !critical.is_empty() {
                groups.push(group(
                    state,
                    "Fix these first",
                    "Open a row to see what you can do.",
                    true,
                    critical,
                ));
            }
            if !other.is_empty() {
                groups.push(group(
                    state,
                    "Then these",
                    "Each row explains the fix and its cost.",
                    true,
                    other,
                ));
            }
            let passed = pick(&|f| f.status == Status::Pass);
            if !passed.is_empty() {
                groups.push(passed_group(&passed));
            }
            groups
        }
        "Accepted" => {
            let list = all.iter().filter(|f| hidden.contains(f.rule.id)).collect();
            vec![group(
                state,
                "Accepted",
                "Risks you accepted. They stay out of the score until you stop accepting them.",
                true,
                list,
            )]
        }
        _ => CATEGORIES
            .iter()
            .find(|c| category_info(**c).0 == name)
            .map(|c| {
                let (title, why) = category_info(*c);
                vec![group(
                    state,
                    title,
                    why,
                    false,
                    pick(&|f| f.rule.category == *c),
                )]
            })
            .unwrap_or_default(),
    };
    for g in groups {
        page.add(&g);
        state
            .shown
            .borrow_mut()
            .entry(name.to_owned())
            .or_default()
            .push(g);
    }
    state
        .built
        .borrow_mut()
        .insert(name.to_owned(), state.generation.get());
}

fn render(state: &Rc<State>) {
    state.generation.set(state.generation.get() + 1);
    let titles: Vec<(String, String)> = {
        let all = state.findings.borrow();
        let hidden = accepted(state);
        let open = |c: Category| {
            let wanted = |f: &&Finding| f.rule.category == c && !hidden.contains(f.rule.id);
            all.iter()
                .filter(wanted)
                .filter(|f| matches!(f.status, Status::Fail | Status::Warn))
                .count()
        };
        let mut titles = vec![("Overview".to_owned(), "Overview".to_owned())];
        for c in CATEGORIES {
            let name = category_info(c).0;
            let n = open(c);
            titles.push((
                name.into(),
                if n == 0 {
                    name.into()
                } else {
                    format!("{name}  ({n})")
                },
            ));
        }
        titles.push(("Accepted".into(), format!("Accepted  ({})", hidden.len())));
        titles
    };
    for (name, title) in &titles {
        set_title(state, name, title);
    }
    let none_hidden = accepted(state).is_empty();
    state
        .stack
        .page(&page(state, "Accepted"))
        .set_visible(!none_hidden);
    if none_hidden && state.stack.visible_child_name().as_deref() == Some("Accepted") {
        state.stack.set_visible_child_name("Overview");
    }
    let shown = state
        .stack
        .visible_child_name()
        .map_or_else(|| "Overview".into(), |n| n.to_string());
    ensure(state, &shown);
}

fn accepted(state: &State) -> BTreeSet<String> {
    state.saved.borrow().accepted.clone()
}

fn text(content: &str, classes: &[&str]) -> gtk::Label {
    let label = gtk::Label::builder()
        .label(content)
        .wrap(true)
        .xalign(0.0)
        .build();
    for class in classes {
        label.add_css_class(class);
    }
    label
}

fn show_about(parent: &adw::ApplicationWindow) {
    const SECTIONS: [(&str, &str); 4] = [
        (
            "What Audit does",
            "Audit checks this computer's security and privacy settings: the kernel, disk encryption, files, network, firewall, accounts, camera and microphone, updates and app permissions. For each problem it shows why it matters and what you can do about it.",
        ),
        (
            "What it never does",
            "It never changes settings, never uses the network, and never reads passwords, keys or your files. It refuses to run as root.",
        ),
        (
            "What it saves",
            "One small file, ~/.local/state/audit/state, holds the risks you accepted and the last result of each check, so Audit can show what changed. Delete it to forget them.",
        ),
        (
            "The score",
            "0 to 100, weighted by how serious each check is. Any critical problem caps it at 40. Accepted risks are left out, and the overview also shows the score without accepting anything.",
        ),
    ];
    let body = gtk::Box::new(gtk::Orientation::Vertical, 16);
    body.set_margin_top(12);
    body.set_margin_bottom(28);
    body.set_margin_start(28);
    body.set_margin_end(28);
    body.append(&text("Audit", &["title-1"]));
    body.append(&text(
        &format!("Version {}", env!("CARGO_PKG_VERSION")),
        &["dim-label"],
    ));
    for (heading, paragraph) in SECTIONS {
        let section = gtk::Box::new(gtk::Orientation::Vertical, 4);
        section.append(&text(heading, &["heading"]));
        section.append(&text(paragraph, &[]));
        body.append(&section);
    }
    let scroll = gtk::ScrolledWindow::builder()
        .child(&body)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .propagate_natural_height(true)
        .build();
    let view = adw::ToolbarView::new();
    view.add_top_bar(&adw::HeaderBar::new());
    view.set_content(Some(&scroll));
    adw::Dialog::builder()
        .title("About Audit")
        .content_width(460)
        .child(&view)
        .build()
        .present(Some(parent));
}

fn rescan(state: Rc<State>, button: gtk::Button) {
    button.set_sensitive(false);
    button.set_label("Scanning…");
    state.title.set_subtitle("Scanning…");
    glib::spawn_future_local(async move {
        // A fresh thread takes the kernel lock and ends after the scan.
        let task = gio::spawn_blocking(|| {
            std::thread::spawn(|| {
                let lock = lock_thread();
                (audit_core::scan(&Fs::new("/"), SystemTime::now()), lock)
            })
            .join()
        });
        if let Ok(Ok((all, lock))) = task.await {
            state.lock.set(lock);
            if !state.loaded.replace(true) {
                let ids: Vec<&str> = all.iter().map(|f| f.rule.id).collect();
                state.saved.replace(store::load(&ids));
            }
            let changes = state.saved.borrow_mut().record(&all);
            state.changes.set(changes);
            store::save(&state.saved.borrow());
            state.findings.replace(all);
            render(&state);
            let time = glib::DateTime::now_local().and_then(|t| t.format("%H:%M:%S"));
            state.title.set_subtitle(&time.map_or_else(
                |_| String::new(),
                |t| format!("Last scan {t} · {} checks", state.findings.borrow().len()),
            ));
        } else {
            state.title.set_subtitle("Scan failed");
        }
        button.set_label("Scan again");
        button.set_sensitive(true);
    });
}

fn running_as_root() -> bool {
    let status = Fs::new("/").read("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .is_none_or(|ids| ids.split_whitespace().nth(1) == Some("0"))
}

fn window(app: &adw::Application) {
    if let Some(settings) = gtk::Settings::default() {
        settings.set_gtk_enable_animations(false);
    }
    if let Some(display) = gdk::Display::default() {
        let css = gtk::CssProvider::new();
        css.load_from_data(CSS);
        gtk::style_context_add_provider_for_display(
            &display,
            &css,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
    gtk::Window::set_default_icon_name(APP_ID);
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("Audit")
        .default_width(960)
        .default_height(700)
        .build();
    if running_as_root() {
        let page = adw::StatusPage::builder()
            .title("Do not run Audit as root")
            .description("Close this window and start Audit as your normal user.")
            .build();
        window.set_content(Some(&page));
        window.present();
        return;
    }

    let state = Rc::new(State::default());
    state.stack.set_hexpand(true);
    let sidebar = gtk::StackSidebar::builder()
        .stack(&state.stack)
        .width_request(230)
        .build();
    let scan = gtk::Button::with_label("Scan again");
    scan.add_css_class("suggested-action");
    let header = adw::HeaderBar::new();
    header.pack_start(&scan);
    let about = gtk::Button::with_label("About");
    header.pack_end(&about);
    let parent = window.clone();
    about.connect_clicked(move |_| show_about(&parent));
    state.title.set_title("Audit");
    header.set_title_widget(Some(&state.title));
    let body = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    body.append(&sidebar);
    body.append(&state.stack);
    body.set_vexpand(true);
    let view = adw::ToolbarView::new();
    view.set_top_bar_style(adw::ToolbarStyle::Flat);
    view.add_top_bar(&header);
    view.set_content(Some(&body));
    window.set_content(Some(&view));

    let lazy = state.clone();
    state.stack.connect_visible_child_name_notify(move |stack| {
        if let Some(name) = stack.visible_child_name() {
            ensure(&lazy, &name);
        }
    });
    let shared = state.clone();
    scan.connect_clicked(move |b| rescan(shared.clone(), b.clone()));
    rescan(state, scan);
    window.present();
}
