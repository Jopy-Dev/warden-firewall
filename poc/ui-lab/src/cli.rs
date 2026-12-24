// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The command line of both programs.
//!
//! ```text
//! ui [--view NAME] [--scroll] [--seconds N] [--log FILE]
//! tray [--seconds N] [--log FILE]
//! icon --out FILE [--mode on|pause|off]
//! menu --out FILE [--tray]
//! picture --out FILE [--view NAME] [--size WIDTHxHEIGHT] [--mode on|pause|off] [--select ROW]
//! ```
//! Options of every command: `--theme light|dark|contrast` instead of the theme of Windows,
//! `--dpi N`, `--mark FILE` with the drawings of the mark, `--icons FILE` with paths of programs that
//! lend their icons, and `--software` to keep Direct2D off the graphics card. Exit codes: 0 done, 1 a
//! Windows call failed, 2 invalid arguments.

use windows::core::Result;

use crate::app::{App, Modifiers, VIEWS};
use crate::canvas::{Painter, Snapshot};
use crate::command::{program_menu, tray_menu, Mode};
use crate::frame::compose;
use crate::gallery::Gallery;
use crate::gdi::Gdi;
use crate::look::{Look, Theme};
use crate::popup;
use crate::report::Report;
use crate::scene::DESIGN_DPI;
use crate::tray;
use crate::window::{self, Plan};

/// Creates the way of drawing: pixels per inch, pictures, and whether to stay off the graphics card.
pub type Maker = fn(i32, Gallery, bool) -> Result<Box<dyn Painter>>;

const EXIT_FAILED_CALL: i32 = 1;
const EXIT_INVALID_ARGUMENTS: i32 = 2;
const WIDTH: i32 = 1180;
const HEIGHT: i32 = 740;
/// Bytes of the two headers of a picture file.
const HEADERS: u32 = 54;

pub struct Options {
    words: Vec<String>,
}

impl Options {
    pub fn text(&self, key: &str) -> Option<&str> {
        let at = self.words.iter().position(|word| word == key)?;
        self.words.get(at + 1).map(String::as_str)
    }

    pub fn number(&self, key: &str) -> Option<i32> {
        self.text(key)?.parse().ok()
    }

    pub fn has(&self, key: &str) -> bool {
        self.words.iter().any(|word| word == key)
    }

    pub fn look(&self) -> Look {
        let read = |key: &str| {
            let file = self
                .text(key)
                .and_then(|file| std::fs::read_to_string(file).ok());
            file.unwrap_or_default()
        };
        Look {
            theme: match self.text("--theme") {
                Some("light") => Theme::Light,
                Some("dark") => Theme::Dark,
                Some("contrast") => Theme::Contrast,
                _ => Theme::System,
            },
            dpi: self.number("--dpi").unwrap_or(0),
            mark: read("--mark"),
            files: read("--icons").lines().map(String::from).collect(),
            software: self.has("--software"),
        }
    }

    fn size(&self) -> (i32, i32) {
        self.text("--size")
            .and_then(|size| size.split_once('x'))
            .and_then(|(width, height)| Some((width.parse().ok()?, height.parse().ok()?)))
            .unwrap_or((WIDTH, HEIGHT))
    }

    /// The options that the tray program passes on to the program with the window.
    fn shared(&self) -> Vec<String> {
        let mut shared = Vec::new();
        for key in ["--theme", "--dpi", "--mark", "--icons"] {
            if let Some(value) = self.text(key) {
                shared.extend([String::from(key), String::from(value)]);
            }
        }
        if self.has("--software") {
            shared.push(String::from("--software"));
        }
        shared
    }

    /// The state that the first picture shows.
    pub fn app(&self) -> App {
        let mut app = App::new();
        if let Some(view) = self.text("--view") {
            let view = VIEWS
                .iter()
                .zip(0..)
                .find(|((name, ..), _)| name.eq_ignore_ascii_case(view));
            app.show(view.map_or(app.view, |(_, index)| index));
        }
        app.mode = match self.text("--mode") {
            Some("pause") => Mode::Pause,
            Some("off") => Mode::Off,
            _ => Mode::On,
        };
        app.arrange();
        if let Some(row) = self
            .number("--select")
            .and_then(|row| usize::try_from(row).ok())
        {
            app.go_to(row, Modifiers::default());
            app.focus_shown = self.has("--focus");
        }
        app
    }
}

fn picture(options: &Options, maker: Maker, path: &str) -> Result<()> {
    let look = options.look();
    let dpi = if look.dpi == 0 { DESIGN_DPI } else { look.dpi };
    let mut painter = maker(dpi, look.gallery(), look.software)?;
    let app = options.app();
    let scene = compose(&app, options.size(), dpi, &look.palette(), &*painter);
    painter.snapshot(&scene)?;
    // The first picture finds out which icons are missing.
    while painter.load_icon() {}
    std::fs::write(path, bitmap_file(&painter.snapshot(&scene)?))?;
    Ok(())
}

/// A picture of a menu as it looks with its fourth entry selected.
fn menu(options: &Options, path: &str) -> Result<()> {
    let look = options.look();
    let dpi = if look.dpi == 0 { DESIGN_DPI } else { look.dpi };
    let mut app = options.app();
    let entries = if options.has("--tray") {
        tray_menu(&app)
    } else {
        app.go_to(3, Modifiers::default());
        program_menu(&app)
    };
    let canvas = Gdi::new(dpi, look.gallery())?;
    let scene = popup::preview(&entries, canvas, look.palette(), dpi);
    let picture = Gdi::new(dpi, look.gallery())?.snapshot(&scene)?;
    std::fs::write(path, bitmap_file(&picture))?;
    Ok(())
}

/// The window, or the icon, that stays until the user or the plan ends it.
fn show(name: &str, options: &Options, maker: Maker) -> Option<Result<()>> {
    let plan = Plan {
        seconds: match options.text("--seconds") {
            Some(seconds) => seconds.parse().ok()?,
            None => 0,
        },
        scrolls: options.has("--scroll"),
    };
    let report = Report::new(options.text("--log"));
    let (look, app) = (options.look(), options.app());
    Some(if name == "ui" {
        window::run(maker, look, app, plan, report)
    } else {
        tray::run(look, app, options.shared(), plan, &report)
    })
}

fn write_icon(options: &Options, path: &str) -> Result<()> {
    std::fs::write(path, tray::icon_file(&options.look(), options.app().mode))?;
    Ok(())
}

/// The picture as a file of the format that every program for pictures reads.
fn bitmap_file(snapshot: &Snapshot) -> Vec<u8> {
    let size = u32::try_from(snapshot.pixels.len() * 4).unwrap_or(0);
    let mut file = Vec::from(*b"BM");
    let numbers = [
        size + HEADERS,
        0,
        HEADERS,
        40,
        snapshot.width.cast_unsigned(),
        (-snapshot.height).cast_unsigned(),
        1 | (32 << 16),
        0,
        size,
        0,
        0,
        0,
        0,
    ];
    for number in numbers.iter().chain(&snapshot.pixels) {
        file.extend(number.to_le_bytes());
    }
    file
}

/// `None` when the arguments are invalid.
fn command(name: &str, options: &Options, maker: Maker) -> Option<Result<()>> {
    match name {
        "ui" | "tray" => show(name, options, maker),
        "icon" => Some(write_icon(options, options.text("--out")?)),
        "menu" => Some(menu(options, options.text("--out")?)),
        "picture" => Some(picture(options, maker, options.text("--out")?)),
        _ => None,
    }
}

pub fn run(maker: Maker) {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let name = words.first().cloned().unwrap_or_default();
    let options = Options { words };
    match command(&name, &options, maker) {
        Some(Ok(())) => {}
        Some(Err(error)) => {
            eprintln!("{error}");
            std::process::exit(EXIT_FAILED_CALL);
        }
        None => std::process::exit(EXIT_INVALID_ARGUMENTS),
    }
}
