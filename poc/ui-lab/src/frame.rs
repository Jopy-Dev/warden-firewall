// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The parts around every view: title bar with the protection control, and the navigation.

use crate::app::{App, APPS, OVERVIEW, VIEWS};
use crate::command::{Mode, PROFILES};
use crate::geometry::Rect;
use crate::input::focused;
use crate::scene::{Id, Kind, Pen, Ruler, Scene, Style};
use crate::theme::{Color, Palette};
use crate::{list, overview};

pub const TITLE_HEIGHT: i32 = 44;
/// Smallest window, in pixels of the design.
pub const LEAST: (i32, i32) = (640, 520);
const NAVIGATION_WIDTH: i32 = 188;
const NARROW_NAVIGATION: i32 = 48;
/// Below these widths the navigation, and then the tool bar, show icons only.
const NARROW: i32 = 940;
const NARROWEST: i32 = 700;
const CAPTION_WIDTH: i32 = 44;
const CONTROL_HEIGHT: i32 = 30;
const NAVIGATION_ROW: i32 = 28;
const HEADING_ROW: i32 = 29;
const GAP: i32 = 10;
const ICON: i32 = 16;
const CARET: i32 = 8;
const CAPTION_LINE: i32 = 16;
const RADIUS: i32 = 4;
const WINDOW_RADIUS: i32 = 8;

/// How much room the window has, in pixels of the design.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Room {
    Narrowest,
    Narrow,
    Wide,
}

/// Lays out the whole window.
pub fn compose(
    app: &App,
    size: (i32, i32),
    dpi: i32,
    palette: &Palette,
    ruler: &dyn Ruler,
) -> Scene {
    let scene = Scene {
        size,
        ..Scene::default()
    };
    let mut pen = Pen {
        scene,
        palette,
        ruler,
        dpi,
    };
    let room = if size.0 < pen.px(NARROWEST) {
        Room::Narrowest
    } else if size.0 < pen.px(NARROW) {
        Room::Narrow
    } else {
        Room::Wide
    };
    let window = Rect::new(0, 0, size.0, size.1);
    pen.clip(window);
    pen.fill(window, palette.background);
    title(&mut pen, app, room);
    let below = Rect {
        top: pen.px(TITLE_HEIGHT),
        ..window
    };
    let width = pen.px(if room == Room::Wide {
        NAVIGATION_WIDTH
    } else {
        NARROW_NAVIGATION
    });
    navigation(
        &mut pen,
        app,
        Rect {
            right: width,
            ..below
        },
        room,
    );
    let main = below.after(width);
    pen.fill(main, palette.line);
    let inside = main.after(1).inset(0, 1);
    let inside = Rect {
        bottom: main.bottom,
        ..inside
    };
    pen.fill(inside, palette.surface);
    corner(&mut pen, main);
    match app.view {
        OVERVIEW => overview::compose(&mut pen, app, inside, room),
        APPS => list::compose(&mut pen, app, inside, room),
        view => absent(&mut pen, inside, VIEWS[usize::from(view)].0),
    }
    pen.clip(window);
    focus(&mut pen, app);
    pen.scene
}

/// The upper left corner of the content is round, as in the design.
fn corner(pen: &mut Pen, main: Rect) {
    let size = pen.px(WINDOW_RADIUS);
    let square = Rect::new(main.left, main.top, size, size);
    let palette = pen.palette;
    pen.clip(square);
    pen.fill(square, palette.background);
    let larger = Rect::new(main.left, main.top, size * 4, size * 4);
    pen.framed(larger, WINDOW_RADIUS, palette.surface, palette.line);
    pen.clip(Rect::new(0, 0, pen.scene.size.0, pen.scene.size.1));
}

fn focus(pen: &mut Pen, app: &App) {
    if !app.focus_shown {
        return;
    }
    let id = focused(app);
    let Some(rect) = pen.scene.part(id).map(|part| part.rect) else {
        return;
    };
    let limits = if matches!(id.kind, Kind::Row | Kind::Brick) {
        rect.intersect(pen.scene.viewport)
    } else {
        rect
    };
    let color = match (id.kind, pen.palette.on_selected) {
        (Kind::Row, Some(color)) if app.selected.contains(&id.index) => color,
        _ => pen.palette.text,
    };
    pen.ring(limits, RADIUS, 2, color);
}

/// Name of the mark for the mode; without its file, the shield stands in.
pub fn mark(mode: Mode, large: bool) -> &'static str {
    match (large, mode) {
        (false, Mode::On) => "mark-small-on",
        (false, Mode::Pause) => "mark-small-pause",
        (false, Mode::Off) => "mark-small-off",
        (true, Mode::On) => "mark-large-on",
        (true, Mode::Pause) => "mark-large-pause",
        (true, Mode::Off) => "mark-large-off",
    }
}

fn title(pen: &mut Pen, app: &App, room: Room) {
    let bar = Rect::new(0, 0, pen.scene.size.0, pen.px(TITLE_HEIGHT));
    let palette = pen.palette;
    let mut x = pen.px(14);
    pen.icon(bar, x, mark(app.mode, false), 20, palette.text);
    x += pen.px(20 + GAP);
    if room > Room::Narrowest {
        let width = pen.width("warden", Style::Strong);
        pen.text(
            Rect::new(x, 0, width, bar.bottom),
            "warden",
            Style::Strong,
            palette.text,
        );
        x += width;
    }
    search(pen, bar, x + pen.px(24), room);
    let mut right = captions(pen, bar) - pen.px(16);
    right = profile(pen, app, bar, (right, room)) - pen.px(GAP);
    modes(pen, app, bar, (right, room));
}

fn search(pen: &mut Pen, bar: Rect, x: i32, room: Room) {
    let palette = pen.palette;
    let width = pen.px(if room == Room::Wide { 250 } else { 34 });
    let row = bar.square(x, pen.px(CONTROL_HEIGHT));
    let rect = Rect::new(x, row.top, width, row.height());
    pen.framed(rect, RADIUS, palette.surface, palette.line);
    pen.icon(rect, pen.px(8), "search", ICON, palette.muted);
    if room == Room::Wide {
        let inside = rect.inset(pen.px(10), 0);
        let after = inside.after(pen.px(ICON + 6));
        pen.text(after, "Search everything", Style::Body, palette.muted);
        pen.aligned(
            inside,
            "Ctrl+K",
            (Style::Caption, palette.muted),
            crate::scene::Align::Right,
        );
    }
    let part = pen.part(Id::of(Kind::Search), rect, "Search everything");
    part.shortcut = "Ctrl+K";
}

/// Draws the three buttons of the window and returns where they begin.
fn captions(pen: &mut Pen, bar: Rect) -> i32 {
    let palette = pen.palette;
    let width = pen.px(CAPTION_WIDTH);
    let buttons = [
        (Kind::Close, "close", "Close"),
        (Kind::Maximize, "maximize", "Maximize"),
        (Kind::Minimize, "minimize", "Minimize"),
    ];
    let mut left = bar.right;
    for (kind, icon, name) in buttons {
        left -= width;
        let rect = Rect::new(left, 0, width, bar.bottom);
        pen.icon(rect, (width - pen.px(10)) / 2, icon, 10, palette.text);
        pen.part(Id::of(kind), rect, name);
    }
    left
}

fn profile(pen: &mut Pen, app: &App, bar: Rect, (right, room): (i32, Room)) -> i32 {
    let palette = pen.palette;
    let name = PROFILES[usize::from(app.profile)];
    let text = if room == Room::Narrowest {
        0
    } else {
        pen.width(name, Style::Body) + pen.px(7)
    };
    let width = pen.px(12 + ICON + 7 + CARET + 12) + text;
    let row = bar.square(right - width, pen.px(CONTROL_HEIGHT));
    let rect = Rect::new(right - width, row.top, width, row.height());
    pen.framed(rect, RADIUS, palette.raised, palette.control);
    pen.icon(rect, pen.px(12), "profile", ICON, palette.text);
    let label = Rect::new(
        rect.left + pen.px(12 + ICON + 7),
        rect.top,
        text,
        rect.height(),
    );
    pen.text(
        label,
        if text > 0 { name } else { "" },
        Style::Body,
        palette.text,
    );
    pen.icon(
        rect,
        width - pen.px(12 + CARET),
        "caret",
        CARET,
        palette.text,
    );
    pen.part(Id::of(Kind::Profile), rect, format!("Profile: {name}"));
    rect.left
}

fn modes(pen: &mut Pen, app: &App, bar: Rect, (right, room): (i32, Room)) {
    let palette = pen.palette;
    let widths = Mode::ALL.map(|mode| {
        let text = if room == Room::Narrowest {
            0
        } else {
            pen.width(mode.text(), Style::Strong) + pen.px(6)
        };
        pen.px(GAP + ICON + GAP) + text
    });
    let total: i32 = widths.iter().sum();
    let row = bar.square(right - total, pen.px(CONTROL_HEIGHT));
    let group = Rect::new(right - total, row.top, total, row.height());
    pen.framed(group, RADIUS, palette.surface, palette.control);
    pen.part(Id::of(Kind::Modes), group, "Protection");
    let mut x = group.left;
    for ((mode, width), index) in Mode::ALL.into_iter().zip(widths).zip(0..) {
        let rect = Rect::new(x, group.top, width, group.height());
        if index > 0 {
            let line = Rect::new(x, group.top + 1, 1, group.height() - 2);
            pen.fill(line, palette.line);
        }
        mode_button(pen, rect, mode, (mode == app.mode, room));
        let part = pen.part(Id::at(Kind::Mode, index), rect, mode.text());
        part.chosen = Some(mode == app.mode);
        x += width;
    }
}

/// Soft and strong color of the mode that is chosen.
fn mode_colors(palette: &Palette, mode: Mode) -> (Color, Color) {
    match mode {
        Mode::On => (palette.accent_soft, palette.accent),
        Mode::Pause => (palette.pause_soft, palette.pause),
        Mode::Off => (palette.line, palette.muted),
    }
}

fn mode_button(pen: &mut Pen, rect: Rect, mode: Mode, (chosen, room): (bool, Room)) {
    let palette = pen.palette;
    let mut color = palette.text;
    if chosen {
        let (soft, strong) = mode_colors(palette, mode);
        let inside = rect.inset(1, 1);
        pen.fill(inside, soft);
        let top = inside.bottom - pen.px(2);
        pen.fill(Rect { top, ..inside }, strong);
        if mode == Mode::On {
            color = palette.on_selected.unwrap_or(color);
        }
    }
    pen.icon(rect, pen.px(GAP), mode.icon(), ICON, color);
    if room > Room::Narrowest {
        let style = if chosen { Style::Strong } else { Style::Body };
        let label = rect.after(pen.px(GAP + ICON + 6));
        pen.text(label, mode.text(), style, color);
    }
}

fn navigation(pen: &mut Pen, app: &App, area: Rect, room: Room) {
    pen.part(Id::of(Kind::Views), area, "Views");
    let row = pen.px(NAVIGATION_ROW);
    let side = pen.px(if room == Room::Wide { 8 } else { 6 });
    // A low window has no room for the headings; a gap takes their place.
    let count = |rows: usize| i32::try_from(rows).unwrap_or(0);
    let headings = VIEWS.iter().filter(|view| !view.2.is_empty()).count();
    let high = count(VIEWS.len()) * row + count(headings) * pen.px(HEADING_ROW);
    let has_headings = room == Room::Wide && area.height() >= high + side;
    let mut y = area.top + pen.px(4);
    for ((name, icon, heading), index) in VIEWS.into_iter().zip(0..) {
        if !heading.is_empty() {
            let height = pen.px(if has_headings { HEADING_ROW } else { GAP - 1 });
            if has_headings {
                let line = Rect::new(side + pen.px(GAP), y, area.width(), height);
                place_heading(pen, line, heading);
            }
            y += height;
        }
        let rect = Rect::new(side, y, area.width() - 2 * side, row);
        view(pen, app, rect, (index, name, icon, room));
        y += row;
    }
    let below = Rect { top: y, ..area }.after(side + pen.px(GAP));
    if room == Room::Wide {
        engine(pen, app.mode, below);
    }
}

fn place_heading(pen: &mut Pen, line: Rect, heading: &str) {
    let color = pen.palette.muted;
    let top = line.top + pen.px(GAP);
    pen.text(Rect { top, ..line }, heading, Style::Caption, color);
}

/// What the engine does, at the bottom when there is room.
fn engine(pen: &mut Pen, mode: Mode, area: Rect) {
    let color = pen.palette.muted;
    let line = pen.px(CAPTION_LINE);
    let top = area.bottom - 2 * line - pen.px(GAP);
    if top < area.top {
        return;
    }
    let filters = match mode {
        Mode::On => "214 filters active",
        Mode::Pause => "96 filters active",
        Mode::Off => "0 filters active",
    };
    let first = Rect::new(area.left, top, area.width(), line);
    pen.text(first, "Engine running", Style::Caption, color);
    pen.text(first.moved(0, line), filters, Style::Caption, color);
}

fn view(pen: &mut Pen, app: &App, rect: Rect, entry: (u16, &str, &'static str, Room)) {
    let (index, name, icon, room) = entry;
    let palette = pen.palette;
    let current = index == app.view;
    let id = Id::at(Kind::View, index);
    if current {
        pen.framed(rect, RADIUS, palette.surface, palette.line);
        let mark = rect.square(0, pen.px(14));
        pen.fill(
            Rect {
                right: rect.left + pen.px(3),
                ..mark
            },
            palette.accent,
        );
    } else if app.hover == Some(id) {
        pen.round(rect, RADIUS, palette.background.mix(palette.text, 0.06));
    }
    let new = if index == APPS { app.new_programs() } else { 0 };
    let mut spoken = String::from(name);
    if room == Room::Wide {
        pen.icon(rect, pen.px(10), icon, ICON, palette.text);
        let style = if current { Style::Strong } else { Style::Body };
        let text = rect.after(pen.px(10 + ICON + 10));
        pen.text(text, name, style, palette.text);
    } else {
        pen.icon(
            rect,
            (rect.width() - pen.px(ICON)) / 2,
            icon,
            ICON,
            palette.text,
        );
    }
    if new > 0 {
        spoken = format!("{name}, {new} new");
        if room == Room::Wide {
            let badge = rect.square(rect.width() - pen.px(28), pen.px(18));
            pen.round(badge, RADIUS, palette.pause_soft);
            pen.aligned(
                badge,
                &new.to_string(),
                (Style::Caption, palette.pause),
                crate::scene::Align::Center,
            );
        }
    }
    pen.part(id, rect, spoken).chosen = Some(current);
}

fn absent(pen: &mut Pen, area: Rect, name: &str) {
    let palette = pen.palette;
    let inside = area.inset(pen.px(22), pen.px(18));
    let heading = Rect::new(inside.left, inside.top, inside.width(), pen.px(28));
    pen.text(heading, name, Style::Subtitle, palette.text);
    pen.part(Id::of(Kind::Title), heading, name);
    let line = Rect::new(
        inside.left,
        heading.bottom + pen.px(8),
        inside.width(),
        pen.px(20),
    );
    pen.text(
        line,
        "Not part of this prototype.",
        Style::Body,
        palette.muted,
    );
    pen.part(Id::of(Kind::Status), line, "Not part of this prototype.");
}
