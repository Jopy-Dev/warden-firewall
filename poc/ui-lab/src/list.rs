// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The list of programs: tool bar, columns, rows, and the row with the file of the selection.

use crate::app::{App, Column, APPS, COLUMNS, FILE_TOOLS, QUICK, TOOLS, VIEWS};
use crate::command::{describe, Command};
use crate::data::{Access, Program};
use crate::frame::Room;
use crate::geometry::Rect;
use crate::scene::{Align, Id, Key, Kind, Pen, Shape, Style};

const TOOL_BAR: i32 = 43;
const TOOL_HEIGHT: i32 = 30;
const HEADER: i32 = 28;
pub const ROW: i32 = 32;
const FILE_BAR: i32 = 39;
const FIND_WIDTH: i32 = 176;
const PADDING: i32 = 10;
const ICON: i32 = 16;
const PROGRAM_ICON: i32 = 20;
const CARET: i32 = 8;
const RADIUS: i32 = 4;
/// Programs from this index on have the icon of a file instead of a drawing.
pub const FIRST_FILE_ICON: u16 = 16;

pub fn compose(pen: &mut Pen, app: &App, area: Rect, room: Room) {
    let bar = Rect {
        bottom: area.top + pen.px(TOOL_BAR),
        ..area
    };
    tools(pen, app, bar, room);
    let file = Rect {
        top: area.bottom - pen.px(FILE_BAR),
        ..area
    };
    let grid = Rect {
        top: bar.bottom,
        bottom: file.top,
        ..area
    };
    rows(pen, app, grid);
    file_bar(pen, app, file);
}

fn separator(pen: &mut Pen, rect: Rect) {
    let color = pen.palette.line;
    pen.fill(rect, color);
}

/// Width of the tools and of the buttons after the search field, with or without words.
fn tool_widths(pen: &Pen, app: &App, room: Room) -> (i32, i32) {
    let tools = TOOLS.into_iter().map(|tool| {
        let width = match tool {
            Some(command) => tool_width(pen, app, command, room).0,
            None => pen.px(11),
        };
        width + pen.px(2)
    });
    let buttons = QUICK
        .iter()
        .map(|(access, ..)| quick_width(pen, app.count(*access)) + pen.px(2));
    (tools.sum::<i32>() + pen.px(13), buttons.sum())
}

fn tools(pen: &mut Pen, app: &App, bar: Rect, room: Room) {
    separator(
        pen,
        Rect {
            top: bar.bottom - 1,
            ..bar
        },
    );
    pen.part(Id::of(Kind::Tools), bar, "Commands for this list");
    let row = Rect::new(
        bar.left + pen.px(8),
        bar.top + pen.px(6),
        bar.width() - pen.px(16),
        pen.px(TOOL_HEIGHT),
    );
    let gap = pen.px(4);
    let fits = |(tools, buttons): (i32, i32)| tools + buttons + gap + pen.px(FIND_WIDTH);
    // Without room for the words the icons stay; then the search field gives way.
    let room = if fits(tool_widths(pen, app, room)) > row.width() {
        Room::Narrowest
    } else {
        room
    };
    let (_, buttons) = tool_widths(pen, app, room);
    let mut x = row.left;
    for (tool, index) in TOOLS.into_iter().zip(0..) {
        x += match tool {
            Some(command) => tool_button(pen, app, row, (x, index, command, room)),
            None => divider(pen, row, x),
        } + pen.px(2);
    }
    x += divider(pen, row, x) + pen.px(2);
    let width = pen.px(FIND_WIDTH).min(row.right - buttons - gap - x);
    let find = Rect::new(x, row.top, width, row.height());
    field(pen, app, find);
    x = find.right + gap;
    for ((access, icon, word), index) in QUICK.into_iter().zip(0..) {
        x += quick(pen, app, row, (x, index, access, icon, word)) + pen.px(2);
    }
}

/// The frame of the search field; the field itself is a control of Windows.
fn field(pen: &mut Pen, app: &App, rect: Rect) {
    let palette = pen.palette;
    pen.framed(rect, RADIUS, palette.raised, palette.control);
    pen.icon(rect, pen.px(9), "search", ICON, palette.muted);
    pen.scene.find = Rect {
        left: rect.left + pen.px(9 + ICON + 7),
        right: rect.right - pen.px(9),
        top: rect.top + pen.px(6),
        bottom: rect.bottom - pen.px(5),
    };
    if app.focus.kind == Kind::Find {
        pen.ring(rect, RADIUS, 2, palette.text);
    }
}

fn divider(pen: &mut Pen, row: Rect, x: i32) -> i32 {
    let line =
        Rect::new(row.left, row.top, row.width(), row.height()).square(x - row.left, pen.px(20));
    separator(pen, Rect::new(x + pen.px(5), line.top, 1, line.height()));
    pen.px(11)
}

/// The frame of a tool while the pointer is on it or while it is pressed.
fn tool_frame(pen: &mut Pen, app: &App, id: Id, rect: Rect, pressed: bool) {
    let palette = pen.palette;
    if pressed {
        pen.framed(rect, RADIUS, palette.accent_soft, palette.accent);
    } else if app.hover == Some(id) {
        pen.framed(rect, RADIUS, palette.background, palette.line);
    }
}

fn opens_menu(command: Command) -> bool {
    matches!(command, Command::Actions | Command::ChooseTime)
}

fn tool_word(command: Command, app: &App) -> String {
    if command == Command::Remove {
        String::from("Remove")
    } else {
        describe(command, app).text
    }
}

/// Width of a tool and of its word, which is 0 when only the icon is shown.
fn tool_width(pen: &Pen, app: &App, command: Command, room: Room) -> (i32, i32) {
    let text = if room == Room::Narrowest {
        0
    } else {
        pen.width(&tool_word(command, app), Style::Body) + pen.px(6)
    };
    let caret = if opens_menu(command) {
        pen.px(CARET + 6)
    } else {
        0
    };
    (pen.px(9 + ICON + 9) + text + caret, text)
}

fn tool_button(
    pen: &mut Pen,
    app: &App,
    row: Rect,
    (x, index, command, room): (i32, u16, Command, Room),
) -> i32 {
    let item = describe(command, app);
    let (width, text) = tool_width(pen, app, command, room);
    let has_menu = opens_menu(command);
    let rect = Rect::new(x, row.top, width, row.height());
    let id = Id::at(Kind::Tool, index);
    if item.enabled {
        tool_frame(pen, app, id, rect, false);
    }
    let palette = pen.palette;
    let color = if item.enabled {
        palette.text
    } else {
        palette.muted
    };
    let square = rect.square(pen.px(9), pen.px(ICON));
    pen.icon_state(square, item.icon, color, !item.enabled);
    if text > 0 {
        let word = tool_word(command, app);
        pen.text(rect.after(pen.px(9 + ICON + 6)), &word, Style::Body, color);
    }
    if has_menu {
        pen.icon(
            rect,
            rect.width() - pen.px(9 + CARET),
            "caret",
            CARET,
            color,
        );
    }
    let part = pen.part(id, rect, item.text);
    part.enabled = item.enabled;
    part.shortcut = item.shortcut;
    rect.width()
}

fn quick_width(pen: &Pen, count: usize) -> i32 {
    pen.px(9 + ICON + 6 + 9) + pen.width(&count.to_string(), Style::Body)
}

fn quick(
    pen: &mut Pen,
    app: &App,
    row: Rect,
    (x, index, access, icon, word): (i32, u16, Access, &'static str, &str),
) -> i32 {
    let count = app.count(access);
    let number = count.to_string();
    let width = quick_width(pen, count);
    let rect = Rect::new(x, row.top, width, row.height());
    let id = Id::at(Kind::Quick, index);
    let pressed = app.quick == Some(access);
    tool_frame(pen, app, id, rect, pressed);
    let palette = pen.palette;
    let color = match palette.on_selected {
        Some(color) if pressed => color,
        _ => palette.text,
    };
    pen.icon(rect, pen.px(9), icon, ICON, color);
    pen.text(
        rect.after(pen.px(9 + ICON + 6)),
        &number,
        Style::Body,
        color,
    );
    pen.part(id, rect, format!("Show only {word}, {count}"))
        .chosen = Some(pressed);
    width
}

/// The columns that fit, each with its left edge and width; the last one takes the rest.
fn columns(pen: &Pen, area: Rect) -> Vec<(usize, Rect)> {
    let mut fitting = Vec::new();
    let mut left = area.left;
    for (index, (_, _, width)) in COLUMNS.iter().enumerate() {
        let width = pen.px(*width);
        if index > 1 && left + width > area.right {
            break;
        }
        fitting.push((
            index,
            Rect {
                left,
                right: left + width,
                ..area
            },
        ));
        left += width;
    }
    if let Some((_, last)) = fitting.last_mut() {
        last.right = area.right;
    }
    fitting
}

fn rows(pen: &mut Pen, app: &App, area: Rect) {
    let palette = pen.palette;
    pen.part(Id::GRID, area, VIEWS[usize::from(APPS)].0);
    let header = Rect {
        bottom: area.top + pen.px(HEADER),
        ..area
    };
    let columns = columns(pen, header);
    for (index, rect) in &columns {
        heading(pen, app, *rect, *index);
    }
    separator(
        pen,
        Rect {
            top: header.bottom,
            bottom: header.bottom + 1,
            ..header
        },
    );
    let viewport = Rect {
        top: header.bottom + 1,
        ..area
    };
    let height = pen.px(ROW);
    pen.scene.viewport = viewport;
    pen.scene.content_height = height * i32::try_from(app.order.len()).unwrap_or(i32::MAX);
    pen.clip(viewport);
    let first = usize::try_from(app.scroll / height).unwrap_or(0);
    let mut top = viewport.top - app.scroll.rem_euclid(height);
    for program in app.order.iter().skip(first) {
        if top >= viewport.bottom {
            break;
        }
        row(
            pen,
            app,
            Rect {
                top,
                bottom: top + height,
                ..viewport
            },
            (*program, &columns),
        );
        top += height;
    }
    if app.order.is_empty() {
        let line = Rect::new(
            viewport.left + pen.px(22),
            viewport.top + pen.px(36),
            viewport.width(),
            pen.px(20),
        );
        let text = "Nothing matches. Clear the search field or the filter to see all entries.";
        pen.text(line, text, Style::Body, palette.muted);
        pen.part(Id::of(Kind::Fact), line, text);
    }
    scroll_bar(pen, app);
    pen.clip(Rect::new(0, 0, pen.scene.size.0, pen.scene.size.1));
}

fn heading(pen: &mut Pen, app: &App, rect: Rect, index: usize) {
    let palette = pen.palette;
    let (column, title, _) = COLUMNS[index];
    let id = Id::at(Kind::Header, u16::try_from(index).unwrap_or(0));
    let sorted = app.sort.0 == column;
    if app.hover == Some(id) {
        pen.fill(rect, palette.background);
    }
    if index > 0 {
        separator(
            pen,
            Rect {
                right: rect.left + 1,
                ..rect
            },
        );
    }
    let color = if sorted { palette.text } else { palette.muted };
    pen.text(rect.inset(pen.px(PADDING), 0), title, Style::Caption, color);
    if sorted {
        let caret = rect.width() - pen.px(PADDING + CARET);
        pen.icon(rect, caret, "caret", CARET, color);
    }
    let order = match (sorted, app.sort.1) {
        (false, _) => "",
        (true, true) => ", sorted ascending",
        (true, false) => ", sorted descending",
    };
    pen.part(id, rect, format!("{title}{order}"));
}

/// Icon, word, and whether the state stands out as stopped or as not final.
pub fn state(app: &App, program: u16) -> (&'static str, String) {
    match app.access(program) {
        Access::Allowed => ("allow", String::from("Allowed")),
        Access::Blocked => ("block", String::from("Blocked")),
        Access::Timed => {
            let left = app.program(program).minutes_left.unwrap_or(0);
            ("time", format!("{left} min left"))
        }
        Access::Fresh => ("fresh", String::from("New")),
        Access::Idle => ("block", String::from("Not applied")),
    }
}

/// The text of a cell, also for screen readers.
pub fn cell(app: &App, program: u16, column: Column) -> String {
    let entry = app.program(program);
    match column {
        Column::Name => entry.name.clone(),
        Column::State => state(app, program).1,
        Column::Decider => String::from(entry.decider.text()),
        Column::Activity => entry.activity(),
        Column::LastSeen => entry.last_seen(),
        Column::Path => entry.file.clone(),
    }
}

fn row(pen: &mut Pen, app: &App, rect: Rect, (program, columns): (u16, &[(usize, Rect)])) {
    let palette = pen.palette;
    let selected = app.selected.contains(&program);
    let id = Id::at(Kind::Row, program);
    if selected {
        pen.fill(rect, palette.accent_soft);
    } else if app
        .hover
        .is_some_and(|part| part.index == program && matches!(part.kind, Kind::Row | Kind::Cell))
    {
        pen.fill(rect, palette.background);
    }
    let special = if selected { palette.on_selected } else { None };
    pen.part(id, rect, app.program(program).name.clone()).chosen = Some(selected);
    for (index, column) in columns {
        let area = Rect {
            top: rect.top,
            bottom: rect.bottom,
            ..*column
        };
        let kind = COLUMNS[*index].0;
        let text = cell(app, program, kind);
        match kind {
            Column::Name => {
                let icon = area.square(pen.px(PADDING), pen.px(PROGRAM_ICON));
                program_icon(pen, app, icon, program);
                let after = area.after(pen.px(PADDING + PROGRAM_ICON + 9));
                pen.text(after, &text, Style::Body, special.unwrap_or(palette.text));
            }
            Column::State => state_button(pen, app, area, program),
            _ => pen.text(
                area.inset(pen.px(PADDING), 0),
                &text,
                Style::Body,
                special.unwrap_or(palette.muted),
            ),
        }
        let mut cell = Id::at(Kind::Cell, program);
        cell.column = u8::try_from(*index).unwrap_or(0);
        pen.part(cell, area, text);
    }
}

pub fn program_icon(pen: &mut Pen, app: &App, rect: Rect, program: u16) {
    let size = u16::try_from(rect.width()).unwrap_or(0);
    if program < FIRST_FILE_ICON {
        let color = pen.palette.text;
        pen.icon_state(rect, app.program(program).icon, color, false);
    } else {
        pen.scene.shapes.push(Shape::Picture {
            rect,
            key: Key::File {
                index: program - FIRST_FILE_ICON,
                size,
            },
            faded: false,
        });
    }
}

fn state_button(pen: &mut Pen, app: &App, area: Rect, program: u16) {
    let palette = pen.palette;
    let (icon, word) = state(app, program);
    let color = match app.access(program) {
        Access::Blocked => palette.stop,
        Access::Allowed => palette.text,
        _ => palette.pause,
    };
    let width = (pen.width(&word, Style::Body) + pen.px(7 + ICON + 6 + 9)).max(pen.px(104));
    let line = area.square(0, pen.px(26));
    let rect = Rect::new(area.left + pen.px(PADDING), line.top, width, line.height());
    pen.framed(rect, RADIUS, palette.raised, palette.line);
    pen.icon(rect, pen.px(7), icon, ICON, color);
    pen.text(rect.after(pen.px(7 + ICON + 6)), &word, Style::Body, color);
}

/// Where the thumb of the scroll bar is; empty when everything is visible.
pub fn thumb(viewport: Rect, content: i32, scroll: i32, width: i32) -> Rect {
    let visible = viewport.height();
    if content <= visible {
        return Rect::default();
    }
    let share = |value: i32| {
        i32::try_from(i64::from(value) * i64::from(visible) / i64::from(content)).unwrap_or(0)
    };
    let height = share(visible).max(width * 3);
    let room = i64::from(visible - height);
    let top = i32::try_from(i64::from(scroll) * room / i64::from(content - visible)).unwrap_or(0);
    Rect::new(
        viewport.right - width - width / 2,
        viewport.top + top,
        width,
        height,
    )
}

pub fn scroll_bar(pen: &mut Pen, app: &App) {
    let rect = thumb(
        pen.scene.viewport,
        pen.scene.content_height,
        app.scroll,
        pen.px(6),
    );
    if !rect.is_empty() {
        let color = pen.palette.control;
        pen.round(rect, 3, color);
    }
}

fn file_bar(pen: &mut Pen, app: &App, area: Rect) {
    let top = Rect {
        bottom: area.top + 1,
        ..area
    };
    separator(pen, top);
    let row = Rect::new(
        area.left + pen.px(8),
        area.top + pen.px(4),
        area.width() - pen.px(20),
        pen.px(TOOL_HEIGHT),
    );
    let chosen = app.chosen();
    if let [program] = chosen.as_slice() {
        file(pen, app, row, program);
        return;
    }
    let count = app.order.len();
    let text = if chosen.is_empty() {
        format!("{count} programs")
    } else {
        format!("{} of {count} programs selected", chosen.len())
    };
    let line = row.after(pen.px(8));
    let color = pen.palette.muted;
    pen.text(line, &text, Style::Body, color);
    pen.part(Id::of(Kind::Status), line, text);
}

/// Commands for the file of the selected program, its path, name, and publisher.
fn file(pen: &mut Pen, app: &App, row: Rect, program: &Program) {
    let palette = pen.palette;
    let mut x = row.left;
    for (command, index) in FILE_TOOLS.into_iter().zip(0..) {
        let item = describe(command, app);
        let rect = Rect::new(x, row.top, row.height(), row.height());
        let id = Id::at(Kind::File, index);
        tool_frame(pen, app, id, rect, false);
        pen.icon(rect, pen.px(7), item.icon, ICON, palette.text);
        pen.part(id, rect, item.text).shortcut = item.shortcut;
        x = rect.right + pen.px(4);
    }
    let gap = pen.px(16);
    let name = pen.width(&program.name, Style::Strong);
    let known = name + pen.width(program.publisher, Style::Body) + 2 * gap;
    let place = Rect {
        left: x + pen.px(8),
        right: row.right - known,
        ..row
    };
    pen.text(place, &program.file, Style::Body, palette.text);
    if place.width() > pen.px(120) {
        let label = Rect::new(place.right + gap, row.top, name, row.height());
        pen.text(label, &program.name, Style::Strong, palette.text);
        let look = (Style::Body, palette.muted);
        pen.aligned(row, program.publisher, look, Align::Right);
    }
    let Program {
        name, publisher, ..
    } = program;
    let spoken = format!("{}, {name}, {publisher}", program.file);
    let left = place.left;
    pen.part(Id::of(Kind::Status), Rect { left, ..row }, spoken);
}
