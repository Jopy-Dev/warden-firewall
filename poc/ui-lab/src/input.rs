// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! What keys, clicks, and commands do, without any call of Windows, so that it can be tested alone.

use crate::app::{App, Modifiers, APPS, COLUMNS, FILE_TOOLS, QUICK, TOOLS};
use crate::command::{apply, pause_items, profile_items, program_menu, Command, Entry, Item, Mode};
use crate::geometry::Rect;
use crate::list::ROW;
use crate::scene::{Id, Kind, Scene, DESIGN_DPI};

/// Rows that Page up and Page down move.
const PAGE: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Tab,
    Enter,
    Space,
    Escape,
    Delete,
    Home,
    End,
    PageUp,
    PageDown,
    Left,
    Right,
    Up,
    Down,
    Menu,
    Letter(char),
}

/// What the window has to do after an input. Everything else is in the state already.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    Menu { entries: Vec<Entry>, below: Rect },
    CloseWindow,
    Minimize,
    Maximize,
    FocusField,
    LeaveField,
}

pub struct Desk<'a> {
    pub app: &'a mut App,
    pub scene: &'a Scene,
    pub dpi: i32,
}

/// Kinds that the Tab key stops at, in this order. Arrow keys move inside a kind.
const STOPS: [Kind; 10] = [
    Kind::Search,
    Kind::Mode,
    Kind::Profile,
    Kind::View,
    Kind::Tool,
    Kind::Find,
    Kind::Quick,
    Kind::Review,
    Kind::Grid,
    Kind::Brick,
];
const AFTER_GRID: Kind = Kind::File;

fn entries(items: Vec<Item>) -> Vec<Entry> {
    items.into_iter().map(Entry::Item).collect()
}

/// The part that the focus is on, with the row itself instead of the list.
pub fn focused(app: &App) -> Id {
    if app.focus.kind == Kind::Grid && !app.order.is_empty() {
        Id::at(Kind::Row, app.current)
    } else {
        app.focus
    }
}

impl Desk<'_> {
    /// The parts of one kind that can have the focus.
    fn choices(&self, kind: Kind) -> Vec<Id> {
        self.scene
            .parts
            .iter()
            .filter(|part| part.id.kind == kind && part.enabled)
            .map(|part| part.id)
            .collect()
    }

    fn stops(&self) -> Vec<Kind> {
        STOPS
            .into_iter()
            .chain([AFTER_GRID])
            .filter(|kind| {
                (*kind == Kind::Find && self.app.view == APPS) || !self.choices(*kind).is_empty()
            })
            .collect()
    }

    /// Where the focus goes in a kind: to the chosen part, otherwise to the first one.
    fn entry(&self, kind: Kind) -> Id {
        let chosen = self
            .scene
            .parts
            .iter()
            .find(|part| part.id.kind == kind && part.chosen == Some(true));
        match (kind, chosen) {
            (Kind::Find | Kind::Grid, _) => Id::of(kind),
            (_, Some(part)) => part.id,
            _ => self.choices(kind).first().copied().unwrap_or(Id::WINDOW),
        }
    }

    fn tab(&mut self, backwards: bool) -> Option<Effect> {
        let stops = self.stops();
        let at = stops.iter().position(|kind| *kind == self.app.focus.kind);
        let next = match (at, backwards) {
            (Some(at), false) => (at + 1) % stops.len(),
            (Some(at), true) => (at + stops.len() - 1) % stops.len(),
            (None, _) => 0,
        };
        self.focus(self.entry(stops[next]))
    }

    /// Moves the focus and tells the window when the text field gets or loses it.
    pub fn focus(&mut self, id: Id) -> Option<Effect> {
        let was_field = self.app.focus.kind == Kind::Find;
        self.app.focus = id;
        match (was_field, id.kind == Kind::Find) {
            (false, true) => Some(Effect::FocusField),
            (true, false) => Some(Effect::LeaveField),
            _ => None,
        }
    }

    pub fn key(&mut self, key: Key, modifiers: Modifiers) -> Option<Effect> {
        self.app.focus_shown = true;
        if key == Key::Tab {
            return self.tab(modifiers.shift);
        }
        if key == Key::Menu {
            return self.context_menu(focused(self.app));
        }
        if let Some(command) = shortcut(key, modifiers) {
            return self.shortcut(command);
        }
        match key {
            Key::Letter('F') if modifiers.control => self.focus(Id::of(Kind::Find)),
            Key::Letter('A') if modifiers.control => {
                self.app.choose_all();
                None
            }
            Key::Enter | Key::Space => self.confirm(key),
            _ if self.app.focus.kind == Kind::Grid => {
                self.grid_key(key, modifiers);
                None
            }
            _ => {
                self.arrow(key);
                None
            }
        }
    }

    fn shortcut(&mut self, command: Command) -> Option<Effect> {
        if self.app.view == APPS && crate::command::describe(command, self.app).enabled {
            apply(command, self.app);
        }
        None
    }

    fn confirm(&mut self, key: Key) -> Option<Effect> {
        if self.app.focus.kind != Kind::Grid {
            return self.activate(self.app.focus);
        }
        if key == Key::Space {
            self.app.toggle(self.app.current);
        } else {
            apply(Command::Details, self.app);
        }
        None
    }

    fn grid_key(&mut self, key: Key, modifiers: Modifiers) {
        let at = self.app.position();
        let target = match key {
            Key::Down => at + 1,
            Key::Up => at.saturating_sub(1),
            Key::PageDown => at + PAGE,
            Key::PageUp => at.saturating_sub(PAGE),
            Key::Home => 0,
            Key::End => usize::MAX,
            _ => return,
        };
        self.app.go_to(target, modifiers);
        self.reveal(self.app.current);
    }

    /// Scrolls until the row of a program is completely visible.
    pub fn reveal(&mut self, program: u16) {
        let row = (ROW * self.dpi + DESIGN_DPI / 2) / DESIGN_DPI;
        let top = row * i32::try_from(self.app.place(program).unwrap_or(0)).unwrap_or(0);
        let visible = self.scene.viewport.height();
        self.app.scroll = self.app.scroll.clamp((top + row - visible).max(0), top);
    }

    fn arrow(&mut self, key: Key) {
        let focus = self.app.focus;
        let choices = self.choices(focus.kind);
        let Some(at) = choices.iter().position(|id| *id == focus) else {
            return;
        };
        let last = choices.len() - 1;
        let next = match key {
            Key::Left if focus.kind != Kind::Brick => at.saturating_sub(1),
            Key::Right if focus.kind != Kind::Brick => (at + 1).min(last),
            Key::Up | Key::Down | Key::Left | Key::Right if focus.kind == Kind::Brick => {
                neighbor(&choices, focus, key).unwrap_or(at)
            }
            Key::Up => at.saturating_sub(1),
            Key::Down => (at + 1).min(last),
            Key::Home => 0,
            Key::End => last,
            _ => return,
        };
        self.app.focus = choices[next];
    }

    /// What a click on a part, or Enter with the focus on it, does.
    pub fn activate(&mut self, id: Id) -> Option<Effect> {
        let below = self
            .scene
            .part(id)
            .map(|part| part.rect)
            .unwrap_or_default();
        let index = usize::from(id.index);
        match id.kind {
            Kind::Close => Some(Effect::CloseWindow),
            Kind::Minimize => Some(Effect::Minimize),
            Kind::Maximize => Some(Effect::Maximize),
            Kind::Profile => {
                let entries = entries(profile_items(self.app));
                Some(Effect::Menu { entries, below })
            }
            Kind::Mode => self.mode(Mode::ALL[index.min(2)], below),
            Kind::Tool => self.tool(TOOLS[index]?, below),
            _ => {
                self.change(id);
                None
            }
        }
    }

    /// The parts that change only what the window shows.
    fn change(&mut self, id: Id) {
        let index = usize::from(id.index);
        match id.kind {
            Kind::View => self.app.show(id.index),
            Kind::Quick => self.app.filter(QUICK[index].0),
            Kind::Header => self.app.sort_by(COLUMNS[index].0),
            Kind::File => apply(FILE_TOOLS[index], self.app),
            Kind::Review if self.app.mode == Mode::On => apply(Command::Review, self.app),
            Kind::Review => apply(Command::SetMode(Mode::On), self.app),
            Kind::Row => apply(Command::Details, self.app),
            _ => {}
        }
    }

    fn mode(&mut self, mode: Mode, below: Rect) -> Option<Effect> {
        if mode == Mode::Pause && self.app.mode != Mode::Pause {
            let entries = entries(pause_items());
            return Some(Effect::Menu { entries, below });
        }
        apply(Command::SetMode(mode), self.app);
        None
    }

    fn tool(&mut self, command: Command, below: Rect) -> Option<Effect> {
        let item = crate::command::describe(command, self.app);
        if !item.enabled {
            return None;
        }
        let entries = match command {
            Command::Actions => program_menu(self.app),
            Command::ChooseTime => item.items,
            _ => {
                apply(command, self.app);
                return None;
            }
        };
        Some(Effect::Menu { entries, below })
    }

    /// The menu of a part, for a right click and for the menu key.
    pub fn context_menu(&mut self, id: Id) -> Option<Effect> {
        if !matches!(id.kind, Kind::Row | Kind::Cell) {
            return None;
        }
        if !self.app.selected.contains(&id.index) {
            self.app.choose(id.index, Modifiers::default());
        }
        let below = self
            .scene
            .part(id)
            .map(|part| part.rect)
            .unwrap_or_default();
        Some(Effect::Menu {
            entries: program_menu(self.app),
            below,
        })
    }

    /// A click with the main button. The state button of a row is inside its cell.
    pub fn press(&mut self, x: i32, y: i32, modifiers: Modifiers) -> Option<Effect> {
        self.app.focus_shown = false;
        let id = self.scene.hit(x, y)?.id;
        match id.kind {
            Kind::Row | Kind::Cell => {
                let left = self.focus(Id::GRID);
                self.app.choose(id.index, modifiers);
                if self.on_state(id, x) {
                    self.app.toggle(id.index);
                }
                left
            }
            Kind::Window | Kind::Tools | Kind::Views | Kind::Status | Kind::Title => None,
            _ => {
                let left = if self.stops().contains(&id.kind) {
                    self.focus(id)
                } else {
                    None
                };
                self.activate(id).or(left)
            }
        }
    }

    fn on_state(&self, id: Id, x: i32) -> bool {
        let margin = 10 * self.dpi / DESIGN_DPI;
        let button = 104 * self.dpi / DESIGN_DPI;
        id.kind == Kind::Cell
            && COLUMNS[usize::from(id.column)].0 == crate::app::Column::State
            && self
                .scene
                .part(id)
                .is_some_and(|part| (margin..margin + button).contains(&(x - part.rect.left)))
    }

    /// Scrolls by whole pixels within the content.
    pub fn scroll_by(&mut self, distance: i32) {
        let most = (self.scene.content_height - self.scene.viewport.height()).max(0);
        self.app.scroll = (self.app.scroll + distance).clamp(0, most);
    }
}

/// The brick next to one, or the nearest one of the course above or below.
fn neighbor(choices: &[Id], from: Id, key: Key) -> Option<usize> {
    let (course, brick) = (i32::from(from.index), i32::from(from.column));
    let (course, brick) = match key {
        Key::Left => (course, brick - 1),
        Key::Right => (course, brick + 1),
        Key::Up => (course - 1, brick),
        _ => (course + 1, brick),
    };
    let find = |brick: i32| {
        choices
            .iter()
            .position(|id| i32::from(id.index) == course && i32::from(id.column) == brick)
    };
    // A course that is offset by half a brick has one less.
    find(brick).or_else(|| find(brick - 1).filter(|_| matches!(key, Key::Up | Key::Down)))
}

fn shortcut(key: Key, modifiers: Modifiers) -> Option<Command> {
    let Modifiers {
        control,
        shift,
        alt,
    } = modifiers;
    Some(match (key, control, shift, alt) {
        (Key::Letter('A'), false, false, true) => Command::Allow,
        (Key::Letter('B'), false, false, true) => Command::Block,
        (Key::Letter('O'), true, true, false) => Command::OpenFolder,
        (Key::Letter('C'), true, true, false) => Command::CopyPath,
        (Key::Letter('N'), true, false, false) => Command::CreateRule,
        (Key::Enter, false, false, true) => Command::FileProperties,
        (Key::Delete, false, false, false) => Command::Remove,
        _ => return None,
    })
}
