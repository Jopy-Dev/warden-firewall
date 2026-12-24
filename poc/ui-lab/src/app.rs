// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The state of the window and how input changes it. It knows no pixels except the scroll offset.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use crate::command::{Command, Mode, USER};
use crate::data::{programs, Access, Program};
use crate::scene::Id;

/// Name, icon, and heading of the group that starts with this view.
pub const VIEWS: [(&str, &str, &str); 15] = [
    ("Overview", "wall", ""),
    ("Apps", "apps", "Programs"),
    ("Services", "services", ""),
    ("Store apps", "store", ""),
    ("My rules", "rule", "Rules"),
    ("Privacy", "privacy", ""),
    ("Windows Update", "update", ""),
    ("Connections", "conns", "Activity"),
    ("Listening ports", "ports", ""),
    ("Events", "events", ""),
    ("Statistics", "stats", ""),
    ("Profiles", "profile", "System"),
    ("Settings", "gear", ""),
    ("Import and export", "transfer", ""),
    ("Diagnostics", "diag", ""),
];
pub const OVERVIEW: u16 = 0;
pub const APPS: u16 = 1;

/// The commands of the tool bar; `None` is a line between groups.
pub const TOOLS: [Option<Command>; 6] = [
    Some(Command::Actions),
    None,
    Some(Command::Allow),
    Some(Command::Block),
    Some(Command::ChooseTime),
    Some(Command::Remove),
];
pub const QUICK: [(Access, &str, &str); 4] = [
    (Access::Allowed, "allow", "allowed"),
    (Access::Blocked, "block", "blocked"),
    (Access::Timed, "time", "limited in time"),
    (Access::Fresh, "fresh", "new"),
];
/// Commands of the row below the list.
pub const FILE_TOOLS: [Command; 2] = [Command::CopyPath, Command::OpenFolder];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Column {
    Name,
    State,
    Decider,
    Activity,
    LastSeen,
    Path,
}

/// Title and width in pixels of the design; the last one that is shown takes the rest.
pub const COLUMNS: [(Column, &str, i32); 6] = [
    (Column::Name, "Name", 220),
    (Column::State, "State", 136),
    (Column::Decider, "Decided by", 158),
    (Column::Activity, "Activity", 134),
    (Column::LastSeen, "Last seen", 98),
    (Column::Path, "Path", 220),
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Modifiers {
    pub control: bool,
    pub shift: bool,
    pub alt: bool,
}

pub struct App {
    pub programs: Vec<Program>,
    /// Indexes of the programs that the list shows, in its order.
    pub order: Vec<u16>,
    pub selected: BTreeSet<u16>,
    /// The row that the keyboard acts on, by program, and the one where a range starts.
    pub current: u16,
    anchor: u16,
    pub view: u16,
    pub mode: Mode,
    pub profile: u8,
    pub silent: bool,
    pub quick: Option<Access>,
    pub find: String,
    pub sort: (Column, bool),
    pub scroll: i32,
    pub focus: Id,
    /// The focus frame appears only after the keyboard was used.
    pub focus_shown: bool,
    pub hover: Option<Id>,
    /// Programs that were taken out of the list; their indexes stay valid.
    removed: BTreeSet<u16>,
    /// The commands that ran, for the test.
    pub done: Vec<Command>,
}

/// The order of two programs in a column.
fn compare(app: &App, column: Column, a: u16, b: u16) -> Ordering {
    let (left, right) = (app.program(a), app.program(b));
    match column {
        Column::Name => left.name.to_lowercase().cmp(&right.name.to_lowercase()),
        Column::State => app.access(a).cmp(&app.access(b)),
        Column::Decider => left.decider.cmp(&right.decider),
        Column::Activity => (left.open, left.stopped).cmp(&(right.open, right.stopped)),
        Column::LastSeen => left.minutes_ago.cmp(&right.minutes_ago),
        Column::Path => left.file.cmp(&right.file),
    }
}

impl Default for App {
    fn default() -> App {
        App::new()
    }
}

impl App {
    pub fn new() -> App {
        let mut app = App {
            programs: programs(),
            order: Vec::new(),
            selected: BTreeSet::new(),
            current: 0,
            anchor: 0,
            view: APPS,
            mode: Mode::On,
            profile: 0,
            silent: false,
            quick: None,
            find: String::new(),
            sort: (Column::LastSeen, true),
            scroll: 0,
            focus: Id::GRID,
            focus_shown: false,
            hover: None,
            removed: BTreeSet::new(),
            done: Vec::new(),
        };
        app.arrange();
        app
    }

    pub fn program(&self, index: u16) -> &Program {
        &self.programs[usize::from(index)]
    }

    pub fn access(&self, index: u16) -> Access {
        self.program(index).access(self.mode == Mode::On)
    }

    pub fn new_programs(&self) -> usize {
        self.programs
            .iter()
            .filter(|program| program.is_new())
            .count()
    }

    pub fn count(&self, access: Access) -> usize {
        (0..)
            .take(self.programs.len())
            .filter(|index| self.access(*index) == access)
            .count()
    }

    pub fn chosen(&self) -> Vec<&Program> {
        self.selected
            .iter()
            .map(|index| self.program(*index))
            .collect()
    }

    fn matches(&self, index: u16, words: &[String]) -> bool {
        let program = self.program(index);
        let text =
            format!("{} {} {}", program.name, program.publisher, program.file).to_lowercase();
        !self.removed.contains(&index)
            && self.quick.is_none_or(|quick| self.access(index) == quick)
            && words.iter().all(|word| text.contains(word.as_str()))
    }

    /// Filters and sorts the list again after something changed.
    pub fn arrange(&mut self) {
        let words: Vec<String> = self
            .find
            .to_lowercase()
            .split_whitespace()
            .map(String::from)
            .collect();
        let mut order: Vec<u16> = (0..)
            .take(self.programs.len())
            .filter(|index| self.matches(*index, &words))
            .collect();
        let (column, ascending) = self.sort;
        order.sort_by(|a, b| {
            let ordering = compare(self, column, *a, *b);
            if ascending {
                ordering
            } else {
                ordering.reverse()
            }
        });
        self.order = order;
        if !self.order.contains(&self.current) {
            self.current = self.order.first().copied().unwrap_or(0);
        }
    }

    pub fn sort_by(&mut self, column: Column) {
        let ascending = self.sort.0 != column || !self.sort.1;
        self.sort = (column, ascending);
        self.arrange();
    }

    pub fn show(&mut self, view: u16) {
        self.view = view;
        self.scroll = 0;
        self.quick = None;
        self.arrange();
    }

    pub fn filter(&mut self, access: Access) {
        self.quick = if self.quick == Some(access) {
            None
        } else {
            Some(access)
        };
        self.scroll = 0;
        self.arrange();
    }

    pub fn search(&mut self, text: String) {
        self.find = text;
        self.scroll = 0;
        self.arrange();
    }

    /// Shows only the new programs and selects the first one.
    pub fn review(&mut self) {
        self.show(APPS);
        self.filter(Access::Fresh);
        self.current = self.order.first().copied().unwrap_or(0);
        self.choose(self.current, Modifiers::default());
        self.focus = Id::GRID;
    }

    /// Position of the current row in the list.
    pub fn position(&self) -> usize {
        self.place(self.current).unwrap_or(0)
    }

    pub fn place(&self, program: u16) -> Option<usize> {
        self.order.iter().position(|index| *index == program)
    }

    /// Selects a row: alone, in addition with Ctrl, or as the end of a range with Shift.
    pub fn choose(&mut self, program: u16, modifiers: Modifiers) {
        self.current = program;
        if modifiers.shift {
            let (Some(from), Some(to)) = (self.place(self.anchor), self.place(program)) else {
                return;
            };
            self.selected = self.order[from.min(to)..=from.max(to)]
                .iter()
                .copied()
                .collect();
            return;
        }
        self.anchor = program;
        if !modifiers.control {
            self.selected.clear();
        }
        if !self.selected.remove(&program) {
            self.selected.insert(program);
        }
    }

    pub fn choose_all(&mut self) {
        self.selected = self.order.iter().copied().collect();
    }

    /// Moves the current row to a position in the list and selects it.
    pub fn go_to(&mut self, position: usize, modifiers: Modifiers) {
        let last = self.order.len().saturating_sub(1);
        if let Some(program) = self.order.get(position.min(last)) {
            self.choose(*program, modifiers);
        }
    }

    pub fn toggle(&mut self, program: u16) {
        self.selected = BTreeSet::from([program]);
        self.current = program;
        let allowed = self.program(program).allowed;
        self.decide(!allowed, None);
        self.done.push(if allowed {
            Command::Block
        } else {
            Command::Allow
        });
    }

    pub fn decide(&mut self, allowed: bool, minutes_left: Option<u32>) {
        for index in &self.selected {
            let program = &mut self.programs[usize::from(*index)];
            program.allowed = allowed;
            program.decider = USER;
            program.minutes_left = minutes_left;
        }
        self.arrange();
    }

    pub fn remove(&mut self) {
        let at = self.position();
        self.removed.append(&mut self.selected);
        self.arrange();
        let last = self.order.len().saturating_sub(1);
        self.current = self.order.get(at.min(last)).copied().unwrap_or(0);
    }
}
