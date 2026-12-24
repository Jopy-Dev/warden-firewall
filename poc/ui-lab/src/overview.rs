// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The overview: the state of the protection, the wall of the last 24 hours, and two short lists.

use crate::app::App;
use crate::command::{Mode, PROFILES};
use crate::data::{brick_text, bricks, stopped, HOURS, WALL};
use crate::frame::{mark, Room};
use crate::geometry::Rect;
use crate::list::{program_icon, scroll_bar};
use crate::scene::{Align, Id, Kind, Pen, Style};
use crate::theme::Color;

const MARK: i32 = 80;
const COURSE: i32 = 24;
const GAP: i32 = 3;
/// Between the columns of the wall.
const SPACE: i32 = 12;
const NAMES: i32 = 116;
const TOTALS: i32 = 44;
const NAME_LINE: i32 = 24;
const BUTTON: i32 = 30;
const ICON: i32 = 16;
const LINE: i32 = 40;
const LISTED: usize = 4;
/// Share of the color of stopped connections per level of a brick.
const LEVELS: [f32; 5] = [0.0, 0.24, 0.48, 0.74, 1.0];
const AXIS: [&str; 7] = ["13:00", "17:00", "21:00", "01:00", "05:00", "09:00", "Now"];

pub fn compose(pen: &mut Pen, app: &App, area: Rect, room: Room) {
    pen.scene.viewport = area;
    pen.clip(area);
    let side = pen.px(if room == Room::Narrowest { 14 } else { 22 });
    let inside = area.inset(side, 0);
    let start = area.top + pen.px(18) - app.scroll;
    let mut y = status(
        pen,
        app,
        Rect {
            top: start,
            ..inside
        },
        room,
    );
    y = wall(pen, app, Rect { top: y, ..inside }, room);
    y = lists(pen, app, Rect { top: y, ..inside }, room);
    pen.scene.content_height = y + pen.px(18) - start;
    scroll_bar(pen, app);
}

fn sentences(app: &App) -> (String, String) {
    let new = app.new_programs();
    match app.mode {
        Mode::On => {
            let news = match new {
                0 => String::from("Nothing needs your attention."),
                1 => String::from("1 new program waits for your decision."),
                count => format!("{count} new programs wait for your decision."),
            };
            let profile = PROFILES[usize::from(app.profile)];
            (
                String::from("Protection is on"),
                format!("The {profile} profile is active. {news}"),
            )
        }
        Mode::Pause => (
            String::from("Paused"),
            String::from("Apps and services connect freely. Your rules, Privacy, and Windows Update protection stay active."),
        ),
        Mode::Off => (
            String::from("Protection is off"),
            String::from("warden blocks nothing. Windows Firewall works as before, and your settings are kept."),
        ),
    }
}

/// Mark, state in words, and the button for what comes next. Returns where the content goes on.
fn status(pen: &mut Pen, app: &App, area: Rect, room: Room) -> i32 {
    let palette = pen.palette;
    let block = Rect::new(area.left, area.top, area.width(), pen.px(MARK));
    pen.icon(block, 0, mark(app.mode, true), MARK, palette.text);
    let (title, line) = sentences(app);
    let text = block.after(pen.px(MARK + 18));
    let heading = Rect::new(
        text.left,
        text.top + pen.px(SPACE),
        text.width(),
        pen.px(36),
    );
    pen.text(heading, &title, Style::Title, palette.text);
    pen.part(Id::of(Kind::Title), heading, title);
    let mut below = Rect::new(text.left, heading.bottom, text.width(), pen.px(20));
    let mut bottom = block.bottom;
    if app.mode != Mode::On || app.new_programs() > 0 {
        let button = next_step(pen, app.mode, block, room);
        if button.top < block.bottom {
            below.right = button.left - pen.px(18);
        }
        bottom = bottom.max(button.bottom);
    }
    pen.text(below, &line, Style::Body, palette.muted);
    pen.part(Id::of(Kind::Status), below, line);
    bottom + pen.px(24)
}

/// The button at the side of the state; without room there, it has a line of its own.
fn next_step(pen: &mut Pen, mode: Mode, block: Rect, room: Room) -> Rect {
    let label = if mode == Mode::On {
        "Review new programs"
    } else {
        "Turn on"
    };
    let width = pen.width(label, Style::Strong) + pen.px(SPACE + ICON + 7 + SPACE);
    let height = pen.px(BUTTON);
    let button = if room > Room::Narrowest {
        let top = block.square(0, height).top;
        Rect::new(block.right - width, top, width, height)
    } else {
        Rect::new(block.left, block.bottom + pen.px(SPACE), width, height)
    };
    review(pen, button, label, mode == Mode::On);
    button
}

fn review(pen: &mut Pen, rect: Rect, label: &str, quiet: bool) {
    let palette = pen.palette;
    let color = if quiet {
        pen.framed(rect, 4, palette.raised, palette.control);
        palette.text
    } else {
        pen.round(rect, 4, palette.accent);
        palette.on_accent
    };
    let icon = if quiet { "fresh" } else { "shield" };
    pen.icon(rect, pen.px(SPACE), icon, ICON, color);
    let style = if quiet { Style::Body } else { Style::Strong };
    pen.text(rect.after(pen.px(SPACE + ICON + 7)), label, style, color);
    pen.part(Id::of(Kind::Review), rect, label);
}

fn heading(pen: &mut Pen, area: Rect, text: &str) -> i32 {
    let color = pen.palette.text;
    let rect = Rect::new(area.left, area.top, area.width(), pen.px(28));
    pen.text(rect, text, Style::Subtitle, color);
    rect.bottom
}

fn wall(pen: &mut Pen, app: &App, area: Rect, room: Room) -> i32 {
    let color = pen.palette.muted;
    let y = heading(pen, area, "Stopped in the last 24 hours");
    let note = Rect::new(area.left, y, area.width(), pen.px(20));
    let text = "Each brick is one hour. The stronger its color, the more was stopped.";
    pen.text(note, text, Style::Body, color);
    let names = pen.px(if room == Room::Narrowest {
        0
    } else {
        NAMES + SPACE
    });
    let first = Rect::new(
        area.left,
        note.bottom + pen.px(SPACE),
        area.width(),
        pen.px(COURSE),
    );
    // Without room at the side, each name has a line of its own above its bricks.
    let above = if names == 0 { pen.px(NAME_LINE) } else { 0 };
    let step = above + pen.px(COURSE) + pen.px(GAP);
    let count = i32::try_from(WALL.len()).unwrap_or(0);
    let bottom = first.top + step * count;
    let whole = Rect { bottom, ..first };
    pen.part(Id::of(Kind::Wall), whole, "Stopped connections per hour");
    for (index, down) in (0..WALL.len()).zip(0..) {
        let row = first.moved(0, step * down + above);
        wall_row(pen, app, row, (index, names));
    }
    let hours = Rect {
        left: area.left + names,
        right: area.right - pen.px(TOTALS + SPACE),
        top: bottom + pen.px(1),
        bottom: bottom + pen.px(17),
    };
    axis(pen, hours);
    let readout = Rect::new(area.left, bottom + pen.px(23), area.width(), pen.px(16));
    pen.text(readout, &told(app), Style::Caption, color);
    readout.bottom + pen.px(26)
}

/// The numbers of the brick under the pointer, or of the one with the focus.
fn told(app: &App) -> String {
    let hover = app.hover.filter(|id| id.kind == Kind::Brick);
    match hover.unwrap_or(app.focus) {
        Id {
            kind: Kind::Brick,
            index,
            column,
        } => brick_text(usize::from(index), usize::from(column)),
        _ => String::from("Point at a brick to see the numbers."),
    }
}

/// Name, bricks, and total of one group.
fn wall_row(pen: &mut Pen, app: &App, line: Rect, (index, names): (usize, i32)) {
    let palette = pen.palette;
    let height = pen.px(NAME_LINE);
    let name = if names > 0 {
        line
    } else {
        Rect::new(line.left, line.top - height, line.width(), height)
    };
    pen.text(name, WALL[index].0, Style::Body, palette.text);
    let field = Rect {
        left: line.left + names,
        right: line.right - pen.px(TOTALS + SPACE),
        ..line
    };
    course(pen, app, field, index);
    let total: usize = (0..bricks(index)).map(|brick| stopped(index, brick)).sum();
    let look = (Style::Body, palette.muted);
    pen.aligned(line, &total.to_string(), look, Align::Right);
}

/// Left edge of the brick that starts after `halves` half bricks.
fn brick_left(field: Rect, halves: usize) -> i32 {
    let halves = i32::try_from(halves).unwrap_or(0);
    let count = i32::try_from(HOURS * 2).unwrap_or(1);
    field.left + field.width() * halves / count
}

fn course(pen: &mut Pen, app: &App, field: Rect, index: usize) {
    let palette = pen.palette;
    let gap = pen.px(GAP);
    let empty = palette.surface.mix(palette.text, 0.05);
    let offset = index % 2;
    let shape = |from: usize, to: usize| Rect {
        left: brick_left(field, from),
        right: brick_left(field, to) - gap,
        ..field
    };
    if offset == 1 {
        pen.round(shape(0, 1), 2, empty);
        pen.round(shape(HOURS * 2 - 1, HOURS * 2), 2, empty);
    }
    for brick in 0..bricks(index) {
        let rect = shape(brick * 2 + offset, brick * 2 + offset + 2);
        let level = usize::from(WALL[index].1[brick]);
        let color = if level == 0 {
            empty
        } else {
            palette.surface.mix(palette.stop, LEVELS[level])
        };
        let id = Id {
            kind: Kind::Brick,
            index: u16::try_from(index).unwrap_or(0),
            column: u8::try_from(brick).unwrap_or(0),
        };
        pen.round(rect, 2, color);
        if palette.on_selected.is_some() {
            outline(pen, rect, level, palette.text);
        }
        if app.hover == Some(id) {
            pen.ring(rect, 2, 2, palette.text);
        }
        pen.part(id, rect, brick_text(index, brick));
    }
}

/// In a contrast theme the shades of the bricks are gone, so each one gets a border.
fn outline(pen: &mut Pen, rect: Rect, level: usize, color: Color) {
    if level > 0 {
        pen.ring(rect, 2, 1, color);
    }
}

fn axis(pen: &mut Pen, area: Rect) {
    let color = pen.palette.muted;
    let last = i32::try_from(AXIS.len() - 1).unwrap_or(1);
    for (text, index) in AXIS.into_iter().zip(0..) {
        let width = pen.width(text, Style::Caption);
        let left = area.left + (area.width() - width) * index / last;
        pen.text(
            Rect::new(left, area.top, width + 1, area.height()),
            text,
            Style::Caption,
            color,
        );
    }
}

fn lists(pen: &mut Pen, app: &App, area: Rect, room: Room) -> i32 {
    let gap = pen.px(32);
    let (width, side) = if room == Room::Narrowest {
        (area.width(), false)
    } else {
        ((area.width() - gap) / 2, true)
    };
    let mut open: Vec<u16> = (0..)
        .take(app.programs.len())
        .filter(|i| app.program(*i).open > 0)
        .collect();
    open.sort_by_key(|index| std::cmp::Reverse(app.program(*index).open));
    let mut held: Vec<u16> = (0..)
        .take(app.programs.len())
        .filter(|i| app.program(*i).stopped > 0)
        .collect();
    held.sort_by_key(|index| std::cmp::Reverse(app.program(*index).stopped));
    let left = Rect::new(area.left, area.top, width, 0);
    let end = short_list(pen, app, left, ("Connected now", &open, 0));
    let right = if side {
        left.moved(width + gap, 0)
    } else {
        left.moved(0, end + pen.px(26) - left.top)
    };
    end.max(short_list(
        pen,
        app,
        right,
        ("Stopped most today", &held, 1),
    ))
}

fn short_list(
    pen: &mut Pen,
    app: &App,
    area: Rect,
    (title, programs, side): (&str, &[u16], u8),
) -> i32 {
    let palette = pen.palette;
    let mut y = heading(pen, area, title);
    for (program, index) in programs.iter().take(LISTED).zip(0..) {
        let line = Rect::new(area.left, y, area.width(), pen.px(LINE));
        let entry = app.program(*program);
        program_icon(pen, app, line.square(0, pen.px(20)), *program);
        let value = if side == 0 {
            format!("{} open", entry.open)
        } else {
            entry.stopped.to_string()
        };
        pen.text(
            line.after(pen.px(32)).inset(0, 0),
            &entry.name,
            Style::Body,
            palette.text,
        );
        pen.aligned(line, &value, (Style::Body, palette.muted), Align::Right);
        pen.fill(
            Rect {
                top: line.bottom - 1,
                ..line
            },
            palette.line,
        );
        let id = Id {
            kind: Kind::Fact,
            index,
            column: side,
        };
        let spoken = format!("{title}: {}, {value}", entry.name);
        pen.part(id, line, spoken);
        y = line.bottom;
    }
    y
}
