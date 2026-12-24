// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! What a person can do, and the menus that offer it. Tool bar, menus, and keys use the same table.

use crate::app::App;
use crate::data::{Decider, Program};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    On,
    Pause,
    Off,
}

impl Mode {
    pub const ALL: [Mode; 3] = [Mode::On, Mode::Pause, Mode::Off];

    pub fn text(self) -> &'static str {
        match self {
            Mode::On => "On",
            Mode::Pause => "Pause",
            Mode::Off => "Off",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Mode::On => "shield",
            Mode::Pause => "pause",
            Mode::Off => "off",
        }
    }
}

pub const PROFILES: [&str; 5] = [
    "Balance",
    "Maximum Privacy",
    "Gaming",
    "Development",
    "Lockdown",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Actions,
    Details,
    Allow,
    Block,
    AllowFor(u32),
    ChooseTime,
    CreateRule,
    ShowConnections,
    CheckConnection,
    OpenFolder,
    FileProperties,
    CopyPath,
    Remove,
    SetMode(Mode),
    SetProfile(u8),
    ShowView(u16),
    Review,
    SilenceAlerts,
    Quit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub icon: &'static str,
    pub text: String,
    pub shortcut: &'static str,
    pub enabled: bool,
    /// Runs on Enter and double click.
    pub is_default: bool,
    pub checked: bool,
    pub command: Command,
    pub items: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Separator,
    Item(Item),
}

impl Item {
    pub fn new(icon: &'static str, text: impl Into<String>, command: Command) -> Item {
        Item {
            icon,
            text: text.into(),
            shortcut: "",
            enabled: true,
            is_default: false,
            checked: false,
            command,
            items: Vec::new(),
        }
    }

    fn key(self, shortcut: &'static str) -> Item {
        Item { shortcut, ..self }
    }

    fn when(self, enabled: bool) -> Item {
        Item { enabled, ..self }
    }

    fn check(self, checked: bool) -> Item {
        Item { checked, ..self }
    }

    fn with(self, items: Vec<Item>) -> Item {
        Item {
            items: items.into_iter().map(Entry::Item).collect(),
            ..self
        }
    }
}

const TIMES: [(&str, u32); 3] = [("10 minutes", 10), ("1 hour", 60), ("Until tonight", 480)];
const PAUSES: [(&str, u32); 3] = [
    ("For 15 minutes", 15),
    ("For 1 hour", 60),
    ("Until I turn it on", u32::MAX),
];

/// Which programs have to be selected for a command.
#[derive(Clone, Copy)]
enum Needs {
    Some,
    One,
    /// One that is not allowed yet, or only for a time.
    Blocked,
    /// One that is not blocked yet, or not decided.
    Allowed,
}

type Description = (Command, &'static str, &'static str, &'static str, Needs);

const PROGRAM_COMMANDS: [Description; 12] = [
    (Command::Actions, "edit", "Actions", "", Needs::Some),
    (Command::Details, "info", "Details", "Enter", Needs::Some),
    (Command::Allow, "allow", "Allow", "Alt+A", Needs::Blocked),
    (Command::Block, "block", "Block", "Alt+B", Needs::Allowed),
    (
        Command::ChooseTime,
        "time",
        "Allow for a time",
        "",
        Needs::Some,
    ),
    (
        Command::CreateRule,
        "addrule",
        "Create rule",
        "Ctrl+N",
        Needs::One,
    ),
    (
        Command::ShowConnections,
        "conns",
        "Show connections",
        "",
        Needs::One,
    ),
    (
        Command::CheckConnection,
        "check",
        "Check a connection",
        "",
        Needs::One,
    ),
    (
        Command::OpenFolder,
        "folder",
        "Open containing folder",
        "Ctrl+Shift+O",
        Needs::One,
    ),
    (
        Command::FileProperties,
        "props",
        "File properties",
        "Alt+Enter",
        Needs::One,
    ),
    (
        Command::CopyPath,
        "copy",
        "Copy path",
        "Ctrl+Shift+C",
        Needs::One,
    ),
    (
        Command::Remove,
        "remove",
        "Remove from the list",
        "Del",
        Needs::Some,
    ),
];

fn has(needs: Needs, chosen: &[&Program]) -> bool {
    match needs {
        Needs::Some => !chosen.is_empty(),
        Needs::One => chosen.len() == 1,
        Needs::Blocked => chosen
            .iter()
            .any(|p| !p.allowed || p.minutes_left.is_some()),
        Needs::Allowed => chosen.iter().any(|p| p.allowed || p.is_new()),
    }
}

/// The entry of a command for the selected programs. The last one stands for all others.
pub fn describe(command: Command, app: &App) -> Item {
    let known = PROGRAM_COMMANDS.iter().find(|known| known.0 == command);
    let (_, icon, text, shortcut, needs) = *known.unwrap_or(&PROGRAM_COMMANDS[11]);
    let item = Item::new(icon, text, command)
        .key(shortcut)
        .when(has(needs, &app.chosen()));
    if command != Command::ChooseTime {
        return item;
    }
    let time =
        |(text, minutes): &(&str, u32)| Item::new("time", *text, Command::AllowFor(*minutes));
    item.with(TIMES.iter().map(time).collect())
}

/// The menu of the selected rows, in the order of the design. Its first entry is the default.
pub fn program_menu(app: &App) -> Vec<Entry> {
    let groups: [&[Command]; 5] = [
        &[Command::Details],
        &[Command::Allow, Command::Block, Command::ChooseTime],
        &[
            Command::CreateRule,
            Command::ShowConnections,
            Command::CheckConnection,
        ],
        &[
            Command::OpenFolder,
            Command::FileProperties,
            Command::CopyPath,
        ],
        &[Command::Remove],
    ];
    let mut entries = Vec::new();
    for group in groups {
        if !entries.is_empty() {
            entries.push(Entry::Separator);
        }
        entries.extend(
            group
                .iter()
                .map(|command| Entry::Item(describe(*command, app))),
        );
    }
    if let Some(Entry::Item(first)) = entries.first_mut() {
        first.is_default = true;
    }
    entries
}

pub fn pause_items() -> Vec<Item> {
    PAUSES
        .iter()
        .map(|(text, _)| Item::new("time", *text, Command::SetMode(Mode::Pause)))
        .collect()
}

pub fn profile_items(app: &App) -> Vec<Item> {
    PROFILES
        .iter()
        .zip(0..)
        .map(|(name, index)| {
            Item::new("profile", *name, Command::SetProfile(index)).check(app.profile == index)
        })
        .collect()
}

/// The menu of the tray icon.
pub fn tray_menu(app: &App) -> Vec<Entry> {
    let new = app.new_programs();
    let news = match new {
        0 => String::from("No new programs"),
        1 => String::from("1 new program"),
        count => format!("{count} new programs"),
    };
    let mode = |mode: Mode| {
        Item::new(mode.icon(), mode.text(), Command::SetMode(mode)).check(app.mode == mode)
    };
    let mut open = Item::new("shield", "Open warden", Command::ShowView(1));
    open.is_default = true;
    vec![
        Entry::Item(open),
        Entry::Item(Item::new("fresh", news, Command::Review).when(new > 0)),
        Entry::Separator,
        Entry::Item(mode(Mode::On)),
        Entry::Item(mode(Mode::Pause).with(pause_items())),
        Entry::Item(mode(Mode::Off)),
        Entry::Separator,
        Entry::Item(
            Item::new(
                "profile",
                format!("Profile: {}", PROFILES[usize::from(app.profile)]),
                Command::SetProfile(app.profile),
            )
            .with(profile_items(app)),
        ),
        Entry::Item(
            Item::new("bell", "Silence alerts for 1 hour", Command::SilenceAlerts)
                .check(app.silent),
        ),
        Entry::Separator,
        Entry::Item(Item::new("conns", "Connections", Command::ShowView(7))),
        Entry::Item(Item::new("gear", "Settings", Command::ShowView(12))),
        Entry::Separator,
        Entry::Item(Item::new("quit", "Quit", Command::Quit)),
    ]
}

/// Does what a command says. Commands without a change here belong to parts of the design that this
/// prototype leaves out.
pub fn apply(command: Command, app: &mut App) {
    match command {
        Command::Allow => app.decide(true, None),
        Command::Block => app.decide(false, None),
        Command::AllowFor(minutes) => app.decide(true, Some(minutes)),
        Command::Remove => app.remove(),
        Command::ShowView(view) => app.show(view),
        Command::Review => app.review(),
        _ => set(command, app),
    }
    app.done.push(command);
}

fn set(command: Command, app: &mut App) {
    match command {
        Command::SetMode(mode) => app.mode = mode,
        Command::SetProfile(index) => app.profile = index,
        Command::SilenceAlerts => app.silent = !app.silent,
        _ => {}
    }
}

pub const USER: Decider = Decider::User;
