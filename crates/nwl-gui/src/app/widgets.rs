//! Small shared pieces: theme colors, dialogs, buttons, sortable headers, app
//! cells, quota bars, sparklines, the header's network and theme menus,
//! number and time formatting.

use super::*;
pub(super) use crate::words::short_bytes;

// Colors of the current theme (see `crate::theme`).
pub(super) fn col_down() -> Color32 {
    crate::theme::current().down
}

pub(super) fn col_up() -> Color32 {
    crate::theme::current().up
}

pub(super) fn col_accent() -> Color32 {
    crate::theme::current().accent
}

pub(super) fn col_bad() -> Color32 {
    crate::theme::current().bad
}

pub(super) fn col_ok() -> Color32 {
    crate::theme::current().ok
}

pub(super) fn col_on_accent() -> Color32 {
    crate::theme::current().on_accent
}

/// `color` as text on cards (readable in every theme).
pub(super) fn ink(color: Color32) -> Color32 {
    crate::theme::ink(color, crate::theme::current().panel)
}

/// The filled button for the main action of a view.
pub(super) fn primary(label: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(label).color(col_on_accent()).strong()).fill(col_accent())
}

/// A filled red button: blocking, or showing that something is blocked.
pub(super) fn danger(label: &str) -> egui::Button<'static> {
    let p = crate::theme::current();
    let text = if p.dark { p.bg } else { Color32::WHITE };
    egui::Button::new(RichText::new(label).color(text).strong()).fill(p.bad)
}

/// A button showing only a symbol; `name` is its tooltip and what screen
/// readers say.
pub(super) fn icon_button(ui: &mut Ui, symbol: &str, name: &str) -> egui::Response {
    named(ui.add(egui::Button::new(symbol).min_size(egui::vec2(26.0, 0.0))), name).on_hover_text(name)
}

/// One of several choices, looking like something to press.
pub(super) fn chip(ui: &mut Ui, selected: bool, label: &str) -> egui::Response {
    ui.add(egui::Button::new(label).selected(selected))
}

/// Names that more than one of these has.
pub(super) fn twins<'a>(names: impl Iterator<Item = &'a str>) -> std::collections::HashSet<String> {
    let mut seen = std::collections::HashSet::new();
    names.filter(|n| !seen.insert(*n)).map(String::from).collect()
}

/// Gives a widget without words of its own a name for screen readers.
pub(super) fn named(response: egui::Response, name: &str) -> egui::Response {
    let enabled = response.enabled();
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, name));
    response
}

/// A dialog over the dimmed app. Returns whether it stays open: Esc, `×` and
/// a click outside close it. Its content scrolls when there is no room.
pub(super) fn dialog(
    ctx: &egui::Context,
    id: &str,
    title: &str,
    width: f32,
    add: impl FnOnce(&mut Ui),
) -> bool {
    dialog_frame(ctx, id, title, width, false, |ui| dialog_body(ui, 0.0, add))
}

/// Like [`dialog`], for content that lays itself out: a [`dialog_body`] and,
/// always in view below it, the buttons. `keep`: a click outside doesn't
/// close it (typed input would be lost).
pub(super) fn dialog_frame(
    ctx: &egui::Context,
    id: &str,
    title: &str,
    width: f32,
    keep: bool,
    add: impl FnOnce(&mut Ui),
) -> bool {
    let p = crate::theme::current();
    let room = ctx.content_rect().size();
    let modal = egui::Modal::new(egui::Id::new(id))
        .backdrop_color(Color32::from_black_alpha(if p.dark { 150 } else { 90 }))
        .frame(
            egui::Frame::new()
                .fill(p.panel)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(12)
                .inner_margin(egui::Margin::same(16))
                .shadow(ctx.global_style().visuals.window_shadow),
        )
        .show(ctx, |ui| {
            ui.set_width(width.min(room.x - 48.0));
            // Else it stays as tall as last frame, cutting off what was added
            // since (a click there would count as outside).
            ui.set_max_height(room.y - 40.0);
            let mut close = false;
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    close = icon_button(ui, "×", "Close").clicked();
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(egui::Label::new(RichText::new(title).heading()).truncate());
                    });
                });
            });
            ui.add_space(6.0);
            add(ui);
            close
        });
    if modal.inner {
        return false;
    }
    // A click outside doesn't count when there is input to lose; Esc does.
    if keep && modal.backdrop_response.clicked() {
        return true;
    }
    !modal.should_close()
}

/// The scrolling part of a dialog, leaving `below` for what follows it.
pub(super) fn dialog_body(ui: &mut Ui, below: f32, add: impl FnOnce(&mut Ui)) {
    let room = ui.ctx().content_rect().height();
    egui::ScrollArea::vertical().max_height((room - 110.0 - below).max(100.0)).show(ui, |ui| {
        // Room for focus rings and the scroll bar.
        egui::Frame::new().inner_margin(egui::Margin { left: 2, right: 8, top: 2, bottom: 2 }).show(ui, add);
    });
}

/// A row of choices of which one is on: an accent-colored pill marks it.
/// Each choice is its value, label and a count (0: none shown).
pub(super) fn segmented<T: Copy + PartialEq>(
    ui: &mut Ui,
    current: &mut T,
    choices: &[(T, &str, usize)],
) -> bool {
    let p = crate::theme::current();
    let before = *current;
    egui::Frame::new().fill(p.surface).corner_radius(10).inner_margin(egui::Margin::same(3)).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            let shown = ui.id().with("shown");
            for (i, &(value, label, count)) in choices.iter().enumerate() {
                let selected = *current == value;
                let fg = if selected { p.on_accent } else { p.text };
                let mut job = egui::text::LayoutJob::default();
                let format = |size: f32, color: Color32| egui::TextFormat {
                    font_id: egui::FontId::proportional(size),
                    color,
                    valign: egui::Align::Center,
                    ..Default::default()
                };
                job.append(label, 0.0, format(14.0, fg));
                if count > 0 {
                    let weak = if selected { fg } else { crate::theme::ink(p.weak, p.surface) };
                    job.append(&count.to_string(), 7.0, format(12.0, weak));
                }
                let button = egui::Button::new(job)
                    .fill(if selected { p.accent } else { Color32::TRANSPARENT })
                    .stroke(Stroke::NONE)
                    .corner_radius(8)
                    .min_size(egui::vec2(0.0, 28.0));
                let response = ui.add(button);
                response.widget_info(|| {
                    egui::WidgetInfo::selected(egui::WidgetType::RadioButton, true, selected, label)
                });
                if response.clicked() {
                    *current = value;
                }
                // Chosen by a key, it may be out of view in a narrow window.
                if selected {
                    let before = ui.data(|d| d.get_temp::<usize>(shown));
                    ui.data_mut(|d| d.insert_temp(shown, i));
                    if before.is_some_and(|before| before != i) {
                        response.scroll_to_me(None);
                    }
                }
            }
        });
    });
    *current != before
}

/// How a table is sorted: a column and whether largest (or last) comes
/// first; `None` keeps the daemon's order (busiest first).
pub(super) type Sort<T> = Option<(T, bool)>;

/// A clickable column title. Each click moves on: `first_desc` order, the
/// other way round, then the default order again. True when it changed.
pub(super) fn sort_header<T: Copy + PartialEq>(
    ui: &mut Ui,
    title: &str,
    key: T,
    sort: &mut Sort<T>,
    first_desc: bool,
) -> bool {
    let on = sort.filter(|(k, _)| *k == key).map(|(_, desc)| desc);
    let text = match on {
        Some(true) => format!("{title} ▼"),
        Some(false) => format!("{title} ▲"),
        None => title.to_string(),
    };
    let color = if on.is_some() { ui.visuals().text_color() } else { crate::theme::current().weak };
    let button = egui::Button::new(RichText::new(text).small().strong().color(color)).frame(false);
    // Numbers are right-aligned, and so are their titles.
    let layout = if first_desc {
        egui::Layout::right_to_left(egui::Align::Center)
    } else {
        egui::Layout::left_to_right(egui::Align::Center)
    };
    let clicked =
        ui.with_layout(layout, |ui| ui.add(button).on_hover_text("Sort by this column").clicked()).inner;
    if clicked {
        *sort = next_sort(*sort, key, first_desc);
    }
    clicked
}

fn next_sort<T: Copy + PartialEq>(sort: Sort<T>, key: T, first_desc: bool) -> Sort<T> {
    match sort {
        Some((k, desc)) if k == key && desc == first_desc => Some((key, !desc)),
        Some((k, _)) if k == key => None,
        _ => Some((key, first_desc)),
    }
}

/// A table column title that doesn't sort.
pub(super) fn column_title(ui: &mut Ui, title: &str) {
    ui.label(RichText::new(title).small().weak());
}

/// Unticked boxes and radio buttons get an outline: without one they vanish
/// on light cards.
fn outlined(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> egui::Response) -> egui::Response {
    ui.scope(|ui| {
        let p = crate::theme::current();
        let w = &mut ui.visuals_mut().widgets;
        w.inactive.bg_fill = p.panel;
        w.inactive.bg_stroke = Stroke::new(1.0, p.weak);
        w.hovered.bg_stroke = Stroke::new(1.0, p.text);
        // Square, to tell them from radio buttons.
        for state in [&mut w.inactive, &mut w.hovered, &mut w.active, &mut w.noninteractive] {
            state.corner_radius = egui::CornerRadius::same(3);
        }
        add(ui)
    })
    .inner
}

pub(super) fn checkbox(ui: &mut Ui, on: &mut bool, text: impl Into<egui::WidgetText>) -> egui::Response {
    outlined(ui, |ui| ui.checkbox(on, text.into()))
}

pub(super) fn radio<T: PartialEq>(
    ui: &mut Ui,
    current: &mut T,
    value: T,
    text: impl Into<egui::WidgetText>,
) -> egui::Response {
    outlined(ui, |ui| ui.radio_value(current, value, text.into()))
}

/// One row laid out from its right end, for buttons there and text filling
/// the rest. (Outside a row, such a layout would take the full height.)
pub(super) fn end_first<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> egui::InnerResponse<R> {
    ui.horizontal(|ui| ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), add).inner)
}

/// A column of the given width inside a row (a plain `vertical` would take
/// all that is left).
pub(super) fn column(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui)) -> egui::Response {
    let size = egui::vec2(width, ui.spacing().interact_size.y);
    ui.allocate_ui_with_layout(size, egui::Layout::top_down(egui::Align::Min), |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        ui.set_width(width);
        add(ui);
    })
    .response
}

/// A search box with a button to clear it. `focus` moves the cursor in.
/// Returns whether Enter was pressed in it.
pub(super) fn search(ui: &mut Ui, text: &mut String, hint: &str, width: f32, focus: &mut bool) -> bool {
    let mut enter = false;
    ui.horizontal(|ui| {
        let clear = !text.is_empty();
        let w = (width - if clear { 44.0 } else { 0.0 }).max(80.0);
        let id = ui.make_persistent_id(hint);
        if std::mem::take(focus) {
            focus_all(ui, id, text);
        }
        let edit = ui.add(
            egui::TextEdit::singleline(text)
                .id(id)
                .hint_text(hint)
                .desired_width(w)
                .margin(egui::Margin::symmetric(8, 5)),
        );
        text_name(&edit, hint.trim_end_matches('…'));
        enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if clear && icon_button(ui, "×", "Clear the filter").clicked() {
            text.clear();
        }
    });
    enter
}

/// Puts the cursor in a text box about to be shown, so that nothing typed
/// meanwhile is lost, and selects what is there, to be typed over.
pub(super) fn focus_all(ui: &Ui, id: egui::Id, text: &str) {
    use egui::text::{CCursor, CCursorRange};
    ui.memory_mut(|m| m.request_focus(id));
    let mut state = egui::text_edit::TextEditState::load(ui.ctx(), id).unwrap_or_default();
    let all = CCursorRange::two(CCursor::new(0), CCursor::new(text.chars().count()));
    state.cursor.set_char_range(Some(all));
    state.store(ui.ctx(), id);
}

/// Centered text for an empty view, with what to do about it.
pub(super) fn empty(ui: &mut Ui, title: &str, hint: &str) {
    ui.add_space(30.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(title).size(16.0).strong());
        if !hint.is_empty() {
            ui.weak(hint);
        }
    });
}

/// A graph to read, not to drag or zoom, and so not a stop for Tab.
pub(super) fn graph(id: &str, height: f32) -> Plot<'static> {
    Plot::new(id)
        .height(height)
        .show_background(false)
        .show_grid([false, true])
        .sense(egui::Sense::hover())
        .allow_drag(false)
        .allow_zoom(false)
        .allow_scroll(false)
        .allow_axis_zoom_drag(false)
        .grid_color(crate::theme::current().border)
        .include_y(0.0)
}

/// Download is a filled area and upload a line, so that they are told apart
/// without their colors.
pub(super) fn download_line(points: Vec<[f64; 2]>) -> Line<'static> {
    Line::new("Download", points).color(col_down()).fill(0.0).width(1.5)
}

pub(super) fn upload_line(points: Vec<[f64; 2]>) -> Line<'static> {
    Line::new("Upload", points).color(col_up()).width(1.8)
}

/// Where on the time axis the pointer is.
pub(super) fn hover_x(at: &egui_plot::HoverPosition<'_>) -> f64 {
    match at {
        egui_plot::HoverPosition::NearDataPoint { position, .. }
        | egui_plot::HoverPosition::Elsewhere { position } => position.x,
    }
}

/// Lets Tab pass over what was just added if it can only be dragged (a graph's
/// axes): there is nothing to do there with the keyboard.
pub(super) fn skip_dragged(ctx: &egui::Context) {
    let Some(focused) = ctx.memory(|m| m.focused()).and_then(|id| ctx.read_response(id)) else { return };
    let tab = ctx.input(|i| i.key_pressed(egui::Key::Tab) && !i.modifiers.shift);
    if tab && focused.sense.senses_drag() && !focused.sense.senses_click() {
        ctx.memory_mut(|m| {
            m.surrender_focus(focused.id);
            m.move_focus(egui::FocusDirection::Next);
        });
    }
}

/// A text that does something when clicked. egui's own link is announced as
/// plain text (its selectable text overrides the role).
pub(super) fn link(ui: &mut Ui, text: impl Into<egui::WidgetText>) -> egui::Response {
    let link = ui.link(text);
    ui.ctx().accesskit_node_builder(link.id, |node| node.set_role(egui::accesskit::Role::Link));
    link
}

/// Opens a web page.
pub(super) fn web_link(ui: &mut Ui, text: impl Into<egui::WidgetText>, url: &str) {
    let link = ui.hyperlink_to(text, url);
    ui.ctx().accesskit_node_builder(link.id, |node| node.set_role(egui::accesskit::Role::Link));
}

/// Names a text box for screen readers, for where no label stands beside it.
pub(super) fn text_name(edit: &egui::Response, name: &str) {
    edit.ctx.accesskit_node_builder(edit.id, |node| node.set_label(name));
}

/// About `lines` horizontal grid lines at round values, each wide enough
/// apart to be labelled.
pub(super) fn nice_grid(lines: f64) -> impl Fn(egui_plot::GridInput) -> Vec<egui_plot::GridMark> {
    move |input| {
        let (low, high) = input.bounds;
        let step = nice_step((high - low) / lines);
        if !step.is_finite() || step <= 0.0 {
            return vec![];
        }
        let first = (low / step).ceil() as i64;
        let last = (high / step).floor() as i64;
        (first..=last.min(first + 50))
            .map(|i| egui_plot::GridMark { value: i as f64 * step, step_size: step })
            .collect()
    }
}

/// The round step (1, 2, 2.5 or 5 times a power of ten) at or above `raw`.
fn nice_step(raw: f64) -> f64 {
    if raw <= 0.0 || !raw.is_finite() {
        return 0.0;
    }
    let base = 10f64.powf(raw.log10().floor());
    [1.0, 2.0, 2.5, 5.0, 10.0]
        .into_iter()
        .map(|m| m * base)
        .find(|s| *s >= raw * 0.999)
        .unwrap_or(base * 10.0)
}

pub(super) fn rate(n: u64) -> String {
    if n == 0 {
        "–".into()
    } else {
        format!("{}/s", crate::words::live_bytes(n))
    }
}

pub(super) fn avatar_color(seed: &str) -> Color32 {
    let h = seed.bytes().fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(b as u32));
    let hue = (h % 360) as f32 / 360.0;
    egui::ecolor::Hsva::new(hue, 0.55, 0.62, 1.0).into()
}

/// "1 minute", "5 minutes", "1 hour", "6 hours", "1 day".
pub(super) fn step_label(secs: i64) -> String {
    match secs {
        s if s % 86_400 == 0 => plural(s / 86_400, "day"),
        s if s % 3600 == 0 => plural(s / 3600, "hour"),
        s => plural(s / 60, "minute"),
    }
}

pub(super) fn plural(n: i64, unit: &str) -> String {
    if n == 1 {
        format!("1 {unit}")
    } else {
        format!("{n} {unit}s")
    }
}

/// The user's Downloads folder, or their home folder.
#[cfg(not(target_arch = "wasm32"))]
pub(super) fn downloads_dir() -> std::path::PathBuf {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| ".".into());
    let downloads = home.join("Downloads");
    if downloads.is_dir() {
        downloads
    } else {
        home
    }
}

pub(super) fn local_time(unix_ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(unix_ms)
        .map(|t| t.with_timezone(&chrono::Local).format("%H:%M:%S").to_string())
        .unwrap_or_default()
}

/// A labelled figure above its value.
pub(super) fn total(ui: &mut Ui, label: &str, value: String, color: Color32, compact: bool) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 1.0;
        ui.set_min_width(if compact { 88.0 } else { 112.0 });
        ui.label(RichText::new(label).small().color(crate::theme::current().weak).strong());
        ui.label(RichText::new(value).size(if compact { 15.0 } else { 18.0 }).strong().color(color));
    });
}

/// Green, amber from 80%, red when used up.
pub(super) fn quota_color(q: &nwl_core::quota::QuotaStatus) -> Color32 {
    if q.exhausted {
        col_bad()
    } else if q.used as f64 >= q.limit as f64 * 0.8 {
        col_accent()
    } else {
        col_ok()
    }
}

/// A thin rounded progress bar.
pub(super) fn quota_bar(ui: &mut Ui, width: f32, frac: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 6.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 3.0, crate::theme::current().surface);
    let mut fill = rect;
    fill.set_width((rect.width() * frac.clamp(0.0, 1.0)).max(4.0));
    ui.painter().rect_filled(fill, 3.0, color);
}

/// How full a quota is: a bar, the amounts, and where it is heading.
pub(super) fn quota_line(ui: &mut Ui, q: &nwl_core::quota::QuotaStatus) {
    ui.horizontal_wrapped(|ui| {
        let color = quota_color(q);
        let width = (ui.available_width() - 260.0).clamp(60.0, 180.0);
        quota_bar(ui, width, q.used as f32 / q.limit.max(1) as f32, color);
        ui.label(RichText::new(crate::status::quota_text(q)).small().color(ink(color)));
        if let Some(f) = quota_forecast(q) {
            ui.weak(RichText::new(format!("· {f}")).small());
        }
    });
}

/// Where the quota is heading: "on pace for 30 GB", "runs out Tue 14:00".
pub(super) fn quota_forecast(q: &nwl_core::quota::QuotaStatus) -> Option<String> {
    use crate::words::{at_moment, moment};
    if q.exhausted {
        let after = match q.then_limit {
            Some(r) => format!("slowed to {}", crate::words::short_rate(r)),
            None => "blocked".into(),
        };
        return q.forecast.resets_at.map(|t| format!("used up: {after} until {}", moment(t)));
    }
    if let Some(t) = q.forecast.runs_out_at {
        return Some(format!("at this pace, used up {}", at_moment(t)));
    }
    let left = crate::words::short_bytes(q.limit.saturating_sub(q.used));
    q.forecast.resets_at.map(|t| format!("{left} left, starts over {}", at_moment(t)))
}

/// As much of the end of a path as fits: programs with the same name mostly
/// differ there.
fn path_tail(ui: &Ui, path: &str) -> String {
    let font = egui::TextStyle::Small.resolve(ui.style());
    let room = ui.available_width();
    let fits = |text: &str| {
        let line = ui.painter().layout_no_wrap(text.to_string(), font.clone(), Color32::WHITE);
        line.size().x <= room
    };
    let mut text = path.to_string();
    let mut rest = path;
    while !fits(&text) {
        let Some(at) = rest[1..].find(['/', '\\']) else { break };
        rest = &rest[at + 1..];
        text = format!("…{rest}");
    }
    text
}

/// An app's icon and name; `below` adds a small line under it (its path or
/// speeds). With `click` the name is a link (also for the keyboard); returns
/// whether it was used.
pub(super) fn app_cell(
    ui: &mut Ui,
    name: &str,
    path: &str,
    below: Option<&str>,
    icons: &std::collections::HashMap<AppId, String>,
    click: bool,
) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        // The app's own icon when the daemon has one, else a colored letter.
        match icons.get(&AppId(path.to_string())) {
            Some(uri) => {
                ui.add(egui::Image::from_uri(uri.clone()).fit_to_exact_size(egui::vec2(24.0, 24.0)));
            }
            None => {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
                ui.painter().rect_filled(rect, 6.0, avatar_color(path));
                let letter = name.chars().next().unwrap_or('?').to_uppercase().to_string();
                ui.painter().text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    letter,
                    egui::FontId::proportional(13.0),
                    Color32::WHITE,
                );
            }
        }
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.spacing_mut().interact_size.y = if below.is_some() { 17.0 } else { 24.0 };
            ui.horizontal(|ui| {
                // Not selectable, so a click on the name opens the row.
                let label = egui::Label::new(RichText::new(name).strong()).selectable(false).truncate();
                if click {
                    let link = ui.add(label.sense(egui::Sense::click()));
                    link.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Link, true, name));
                    clicked = link.on_hover_text(path).clicked();
                } else {
                    ui.add(label);
                }
            });
            if let Some(below) = below {
                let below = if below == path { path_tail(ui, path) } else { below.to_string() };
                let text = RichText::new(below).small().weak();
                ui.add(egui::Label::new(text).selectable(false).truncate()).on_hover_text(path);
            }
        });
    });
    clicked
}

/// The last minute of an app's traffic, scaled to its own peak.
pub(super) fn sparkline(ui: &mut Ui, history: &VecDeque<(u64, u64)>, size: egui::Vec2) {
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    // Shows how much time it covers while there is little history yet.
    let base = Stroke::new(1.0, ui.visuals().widgets.noninteractive.bg_stroke.color);
    ui.painter().hline(rect.x_range(), rect.bottom(), base);
    let max = history.iter().map(|&(u, d)| u.max(d)).max().unwrap_or(0).max(1) as f32;
    let n = history.len();
    let point = |i: usize, v: u64| {
        let x = rect.right() - (n - 1 - i) as f32 * rect.width() / (SPARK - 1) as f32;
        egui::pos2(x, rect.bottom() - 1.0 - (rect.height() - 2.0) * v as f32 / max)
    };
    if n >= 2 {
        let down: Vec<_> = history.iter().enumerate().map(|(i, s)| point(i, s.1)).collect();
        let up: Vec<_> = history.iter().enumerate().map(|(i, s)| point(i, s.0)).collect();
        ui.painter().add(egui::Shape::line(down, Stroke::new(1.4, col_down())));
        ui.painter().add(egui::Shape::line(up, Stroke::new(1.2, col_up())));
    }
}

/// An address with its country and network owner: `1.2.3.4:443 · US · Google LLC`.
pub(super) fn with_location(address: String, loc: &nwl_core::api::Location) -> String {
    let mut out = address;
    if let Some(c) = &loc.country {
        out += &format!(" · {c}");
    }
    if let Some(o) = &loc.org {
        out += &format!(" · {o}");
    }
    out
}

/// The location in words, for hover text.
pub(super) fn location_text(loc: &nwl_core::api::Location) -> String {
    let mut parts = Vec::new();
    if let Some(name) = loc.country_name.as_ref().or(loc.country.as_ref()) {
        parts.push(name.clone());
    }
    match (&loc.org, loc.asn) {
        (Some(o), Some(n)) => parts.push(format!("{o} (AS{n})")),
        (Some(o), None) => parts.push(o.clone()),
        (None, Some(n)) => parts.push(format!("AS{n}")),
        (None, None) => {}
    }
    parts.join(", ")
}

pub(super) fn metered_label(metered: Option<bool>) -> &'static str {
    match metered {
        None => "Any network",
        Some(true) => "Metered networks",
        Some(false) => "Networks not metered",
    }
}

/// The current network in the header, with the choice of treating it as
/// metered or not. Returns the choice made (`Some(None)`: as detected).
pub(super) fn network_menu(ui: &mut Ui, net: &nwl_core::api::NetworkView) -> Option<Option<bool>> {
    let name = net.name.as_deref().unwrap_or("Network");
    let p = crate::theme::current();
    let (text, color) = if net.metered {
        (format!("📶 {name} · metered"), p.accent)
    } else {
        (format!("📶 {name}"), p.weak)
    };
    let button = egui::Button::new(RichText::new(text).color(if net.metered { p.accent } else { p.text }))
        .fill(crate::theme::mix(p.panel, color, if net.metered { 0.16 } else { 0.08 }))
        .stroke(Stroke::new(1.0, crate::theme::mix(p.panel, color, 0.4)))
        .corner_radius(12);
    let mut choice = None;
    egui::containers::menu::MenuButton::from_button(button)
        .ui(ui, |ui| {
            ui.label(RichText::new(name).strong());
            let detected = match net.detected {
                Some(true) => "metered",
                Some(false) => "not metered",
                None => "unknown",
            };
            let source = if net.source.is_empty() || net.source == "none" {
                String::new()
            } else {
                format!(" by {}", net.source)
            };
            ui.weak(format!("Detected{source}: {detected}"));
            ui.separator();
            ui.label("Treat this network as");
            for (value, text) in
                [(None, "As detected"), (Some(true), "Metered"), (Some(false), "Not metered")]
            {
                if radio(ui, &mut { net.overridden }, value, text).clicked() {
                    choice = Some(value);
                    ui.close();
                }
            }
            ui.add_space(4.0);
            ui.weak("Rules can apply only on metered networks,\ne.g. a phone hotspot.");
        })
        .0
        .on_hover_text("The network rules see. Click to mark it metered or not.");
    choice
}

/// Every theme with its colors. Returns the choice made.
pub(super) fn theme_choices(ui: &mut Ui, mut current: &str) -> Option<String> {
    let mut choice = None;
    let system = crate::theme::SYSTEM;
    if radio(ui, &mut current, system, "Match the system (light or dark)").clicked() {
        choice = Some(system.to_string());
    }
    let columns = if ui.available_width() >= 420.0 { 2 } else { 1 };
    ui.columns(columns, |c| {
        for (i, palette) in crate::theme::THEMES.iter().enumerate() {
            c[i % columns].horizontal(|ui| {
                if radio(ui, &mut current, palette.id, palette.name).clicked() {
                    choice = Some(palette.id.to_string());
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_space(12.0);
                    crate::theme::swatch(ui, palette);
                });
            });
        }
    });
    choice
}

/// A number in a table: right-aligned, so sizes line up.
pub(super) fn number(ui: &mut Ui, text: impl Into<RichText>) {
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.add_space(6.0);
        ui.add(egui::Label::new(text.into().monospace()).selectable(false));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn axes_have_round_labels() {
        assert_eq!(nice_step(1_400_000.0), 2_000_000.0);
        assert_eq!(nice_step(2_000_000.0), 2_000_000.0);
        assert_eq!(nice_step(30.0), 50.0);
        assert_eq!(nice_step(0.0), 0.0);
        let marks = nice_grid(5.0)(egui_plot::GridInput { bounds: (0.0, 8_300_000.0), base_step_size: 1.0 });
        let values: Vec<f64> = marks.iter().map(|m| m.value).collect();
        assert_eq!(values, [0.0, 2_000_000.0, 4_000_000.0, 6_000_000.0, 8_000_000.0]);
        assert_eq!(short_bytes(2_000_000), "2 MB");
        assert_eq!(short_bytes(1_500_000), "1.5 MB");
        assert_eq!(short_bytes(200), "200 B");
    }

    #[test]
    fn sorting_cycles_back_to_the_default() {
        let first = next_sort(None, 'n', true);
        assert_eq!(first, Some(('n', true)));
        let second = next_sort(first, 'n', true);
        assert_eq!(second, Some(('n', false)));
        assert_eq!(next_sort(second, 'n', true), None);
        assert_eq!(next_sort(second, 'x', false), Some(('x', false)), "another column starts over");
    }
}
