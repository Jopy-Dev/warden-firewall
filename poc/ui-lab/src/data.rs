// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Made-up content: 300 programs and what was stopped in the last 24 hours. Nothing is read from
//! this computer.

/// Who decided about a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decider {
    Profile,
    Nobody,
    User,
}

impl Decider {
    pub fn text(self) -> &'static str {
        match self {
            Decider::Profile => "Balance profile",
            Decider::Nobody => "Not decided yet",
            Decider::User => "You",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Program {
    pub name: String,
    /// Name of a drawing.
    pub icon: &'static str,
    pub publisher: &'static str,
    pub file: String,
    pub allowed: bool,
    pub decider: Decider,
    pub minutes_ago: u32,
    pub open: u32,
    pub stopped: u32,
    /// Minutes for which it stays allowed, when that is limited.
    pub minutes_left: Option<u32>,
}

/// The state that the list shows for a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    Allowed,
    Blocked,
    Timed,
    Fresh,
    /// Blocked by the policy, which is not applied during a pause or while warden is off.
    Idle,
}

impl Program {
    pub fn is_new(&self) -> bool {
        self.decider == Decider::Nobody
    }

    pub fn access(&self, applied: bool) -> Access {
        if !self.allowed && !applied {
            Access::Idle
        } else if self.is_new() {
            Access::Fresh
        } else if self.minutes_left.is_some() {
            Access::Timed
        } else if self.allowed {
            Access::Allowed
        } else {
            Access::Blocked
        }
    }

    pub fn activity(&self) -> String {
        match (self.open, self.stopped) {
            (0, 0) => String::new(),
            (0, stopped) => format!("{stopped} stopped today"),
            (open, _) => format!("{open} open"),
        }
    }

    pub fn last_seen(&self) -> String {
        match self.minutes_ago {
            0 => String::from("Now"),
            minutes @ 1..60 => format!("{minutes} min ago"),
            minutes @ 60..1440 => format!("{} h ago", (minutes + 30) / 60),
            _ => String::from("Yesterday"),
        }
    }
}

/// Name, icon, publisher, folder and file, decision, minutes since, open, stopped, minutes left.
type Row = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    (bool, Decider),
    [u32; 4],
);

const ROWS: [Row; 16] = [
    (
        "Music Player",
        "music",
        "Contoso Audio",
        r"C:\Program Files\Contoso\Music\musicplayer.exe",
        (false, Decider::Nobody),
        [4, 0, 3, 0],
    ),
    (
        "Lantern Browser",
        "browser",
        "Lantern Project",
        r"C:\Program Files\Lantern\lantern.exe",
        (true, Decider::User),
        [0, 11, 0, 0],
    ),
    (
        "Orbit Games",
        "games",
        "Fabrikam Games",
        r"D:\Games\Orbit\orbit.exe",
        (true, Decider::Profile),
        [0, 4, 0, 0],
    ),
    (
        "Photo Importer",
        "camera",
        "Not signed",
        r"D:\Tools\PhotoImporter\import.exe",
        (false, Decider::User),
        [1, 0, 37, 0],
    ),
    (
        "Mail",
        "mail",
        "Contoso",
        r"C:\Program Files\Contoso\Mail\mail.exe",
        (true, Decider::Profile),
        [1, 3, 0, 0],
    ),
    (
        "Quill Editor",
        "editor",
        "Quill Software",
        r"%LOCALAPPDATA%\Programs\Quill\quill.exe",
        (true, Decider::User),
        [3, 2, 0, 0],
    ),
    (
        "Chat",
        "chat",
        "Northwind",
        r"%LOCALAPPDATA%\Northwind\Chat\chat.exe",
        (true, Decider::User),
        [6, 2, 0, 0],
    ),
    (
        "Setup Helper",
        "box",
        "Fabrikam",
        r"%TEMP%\setup-helper\setup.exe",
        (true, Decider::User),
        [22, 1, 0, 42],
    ),
    (
        "Meetings",
        "meeting",
        "Northwind",
        r"C:\Program Files\Northwind\Meetings\meetings.exe",
        (true, Decider::User),
        [48, 0, 0, 0],
    ),
    (
        "Printer Assistant",
        "printer",
        "Contoso Print",
        r"C:\Program Files\Contoso\Print\assistant.exe",
        (false, Decider::User),
        [97, 0, 12, 0],
    ),
    (
        "Game Launcher",
        "pad",
        "Fabrikam Games",
        r"C:\Program Files\Fabrikam\Launcher\launcher.exe",
        (false, Decider::Nobody),
        [110, 0, 8, 0],
    ),
    (
        "updater.exe",
        "none",
        "Not signed",
        r"%TEMP%\updater.exe",
        (false, Decider::Nobody),
        [205, 0, 1, 0],
    ),
    (
        "Notes",
        "notes",
        "Quill Software",
        r"C:\Program Files\Quill\Notes\notes.exe",
        (true, Decider::Profile),
        [260, 0, 0, 0],
    ),
    (
        "Terminal Tools",
        "terminal",
        "Quill Software",
        r"C:\Program Files\Quill\Terminal\term.exe",
        (true, Decider::User),
        [380, 0, 0, 0],
    ),
    (
        "Key Vault",
        "keys",
        "Lantern Project",
        r"C:\Program Files\KeyVault\keyvault.exe",
        (true, Decider::User),
        [900, 0, 0, 0],
    ),
    (
        "Backup Agent",
        "backup",
        "Northwind",
        r"C:\Program Files\Northwind\Agent\agent.exe",
        (true, Decider::User),
        [1500, 0, 0, 0],
    ),
];

pub const PROGRAMS: usize = 300;
/// Time between two of the programs after the first ones.
const STEP_MINUTES: usize = 7;

fn program((row, copy): (&Row, usize)) -> Program {
    let (name, icon, publisher, file, (allowed, decider), [ago, open, stopped, left]) = *row;
    let first = copy == 0;
    let later = u32::try_from(copy * STEP_MINUTES * ROWS.len()).unwrap_or(0);
    Program {
        name: if first {
            String::from(name)
        } else {
            format!("{name} {}", copy + 1)
        },
        icon,
        publisher,
        file: if first {
            String::from(file)
        } else {
            file.replace(".exe", &format!("{}.exe", copy + 1))
        },
        allowed,
        // Only the first ones are new; a list with dozens of new programs would not be typical.
        decider: if first || decider != Decider::Nobody {
            decider
        } else {
            Decider::User
        },
        minutes_ago: ago + later,
        open: if first { open } else { 0 },
        stopped: if first { stopped } else { stopped / 2 },
        minutes_left: (first && left > 0).then_some(left),
    }
}

pub fn programs() -> Vec<Program> {
    (0..PROGRAMS)
        .map(|index| program((&ROWS[index % ROWS.len()], index / ROWS.len())))
        .collect()
}

pub const HOURS: usize = 24;

/// How much each group stopped per hour: 0 for nothing, 4 for the most.
pub const WALL: [(&str, [u8; HOURS]); 5] = [
    (
        "Apps",
        [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 2, 1, 3, 2, 4,
        ],
    ),
    (
        "Services",
        [
            0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 0, 2, 1, 1, 1,
        ],
    ),
    (
        "My rules",
        [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1,
        ],
    ),
    (
        "Privacy",
        [
            2, 2, 1, 1, 2, 1, 0, 1, 0, 0, 0, 1, 0, 0, 1, 2, 2, 3, 2, 2, 3, 2, 2, 3,
        ],
    ),
    (
        "Windows Update",
        [
            1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 4, 2, 0, 0, 1, 0, 0, 0, 2, 0, 0, 1,
        ],
    ),
];
const FIRST_HOUR: usize = 13;
const LEAST: [usize; 5] = [0, 1, 4, 11, 26];

/// Connections that a brick stands for. Every second course is offset by half a brick and has one less.
pub fn stopped(course: usize, brick: usize) -> usize {
    let level = usize::from(WALL[course].1[brick]);
    if level == 0 {
        0
    } else {
        LEAST[level] + (brick * 7 + course) % (level * 2 + 1)
    }
}

pub fn bricks(course: usize) -> usize {
    HOURS - course % 2
}

/// The text that names a brick, for the pointer and for a screen reader.
pub fn brick_text(course: usize, brick: usize) -> String {
    let minutes = if course.is_multiple_of(2) { "00" } else { "30" };
    let hour = |later: usize| (FIRST_HOUR + brick + later) % HOURS;
    let count = match stopped(course, brick) {
        0 => String::from("nothing"),
        count => count.to_string(),
    };
    format!(
        "{}, {:02}:{minutes} to {:02}:{minutes}: {count} stopped",
        WALL[course].0,
        hour(0),
        hour(1)
    )
}
