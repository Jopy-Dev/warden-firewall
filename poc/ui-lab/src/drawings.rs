// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Icons as text files: which shapes a drawing has, and how they become a picture of any size.

use crate::geometry::Point;
use crate::path::Outline;
use crate::raster::{real, Paint, Picture};
use crate::theme::{Color, Hue, Palette};

const COMMANDS: &str = include_str!("../drawings/commands.txt");
const PROGRAMS: &str = include_str!("../drawings/programs.txt");

/// The theme and the color of the text that a drawing stands next to.
pub struct Inks<'a> {
    pub palette: &'a Palette,
    pub current: Color,
}

/// The drawings of the program and, when given, those of another file.
pub struct Drawings {
    extra: String,
}

/// One color word: `RRGGBB`, `RRGGBB/0.5`, a hue letter, or `c` for the color of the text.
fn color(word: &str, light: bool, inks: &Inks) -> Option<(Color, f32)> {
    if word == "c" {
        return Some((inks.current, 1.0));
    }
    if let Some(hue) = Hue::from_letter(word) {
        let (strong, soft) = inks.palette.hue(hue);
        return Some((if light { soft } else { strong }, 1.0));
    }
    let (value, opacity) = word.split_once('/').unwrap_or((word, "1"));
    let value = u32::from_str_radix(value, 16).ok()?;
    Some((Color(value), opacity.parse().ok()?))
}

fn numbers<const COUNT: usize>(text: &str) -> Option<([f32; COUNT], &str)> {
    let mut values = [0.0; COUNT];
    let mut rest = text;
    for value in &mut values {
        let (word, tail) = rest.split_once(' ')?;
        *value = word.parse().ok()?;
        rest = tail;
    }
    Some((values, rest))
}

/// Adds one line of a drawing to the picture.
fn draw(line: &str, scale: f32, inks: &Inks, picture: &mut Picture) -> Option<()> {
    let (kind, rest) = line.split_once(' ')?;
    let (first, rest) = rest.split_once(' ')?;
    match kind {
        "fill" => {
            let (value, opacity) = color(first, true, inks)?;
            picture.fill(&Outline::parse(rest, scale)?, &Paint::Solid(value, opacity));
        }
        "line" => {
            let (value, opacity) = color(first, false, inks)?;
            let ([width], path) = numbers(rest)?;
            let outline = Outline::parse(path, scale)?;
            picture.stroke(&outline, width * scale, &Paint::Solid(value, opacity));
        }
        "grade" => {
            let (from, opacity) = color(first, true, inks)?;
            let (second, rest) = rest.split_once(' ')?;
            let ([x0, y0, x1, y1], path) = numbers(rest)?;
            let paint = Paint::Grade {
                colors: [from, color(second, true, inks)?.0],
                opacity,
                from: Point::new(x0 * scale, y0 * scale),
                to: Point::new(x1 * scale, y1 * scale),
            };
            picture.fill(&Outline::parse(path, scale)?, &paint);
        }
        _ => return None,
    }
    Some(())
}

impl Drawings {
    pub fn new(extra: String) -> Drawings {
        Drawings { extra }
    }

    #[cfg(test)]
    pub fn names(&self) -> impl Iterator<Item = &str> {
        [COMMANDS, PROGRAMS, &self.extra]
            .into_iter()
            .flat_map(str::lines)
            .filter_map(|line| line.strip_prefix("drawing ")?.split(' ').next())
    }

    /// The lines of a drawing and the size of its square.
    fn find(&self, name: &str) -> Option<(impl Iterator<Item = &str>, f32)> {
        [&self.extra, COMMANDS, PROGRAMS]
            .into_iter()
            .find_map(|text| {
                let mut lines = text.lines();
                let size = lines.by_ref().find_map(|line| {
                    let (known, size) = line.strip_prefix("drawing ")?.split_once(' ')?;
                    (known == name).then(|| size.parse().ok())?
                })?;
                Some((lines.take_while(|line| !line.is_empty()), size))
            })
    }

    /// `None` when there is no such drawing or its text is wrong.
    pub fn picture(&self, name: &str, size: usize, inks: &Inks) -> Option<Picture> {
        let (lines, square) = self.find(name)?;
        let mut picture = Picture::new(size);
        for line in lines {
            draw(line, real(size) / square, inks, &mut picture)?;
        }
        Some(picture)
    }
}
