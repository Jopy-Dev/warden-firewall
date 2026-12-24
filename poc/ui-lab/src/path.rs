// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Outlines from the path text of the drawings: absolute M, L, C, Q, A, and Z.

use std::f32::consts::{PI, TAU};

use crate::geometry::Point;

/// Longest piece of a flattened curve, in pixels.
const PIECE: f32 = 1.5;
const MAX_PIECES: f32 = 48.0;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Contour {
    pub points: Vec<Point>,
    pub closed: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Outline {
    pub contours: Vec<Contour>,
}

/// Reads numbers and commands; the text comes from files of this repository.
struct Reader<'a> {
    rest: &'a str,
}

impl Reader<'_> {
    fn command(&mut self) -> Option<char> {
        let text = self.rest.trim_start();
        let command = text.chars().next().filter(char::is_ascii_alphabetic)?;
        self.rest = &text[1..];
        Some(command)
    }

    fn number(&mut self) -> Option<f32> {
        let text = self.rest.trim_start();
        let end = text
            .char_indices()
            .find(|(at, c)| !(c.is_ascii_digit() || *c == '.' || (*c == '-' && *at == 0)))
            .map_or(text.len(), |(at, _)| at);
        let value = text[..end].parse().ok()?;
        self.rest = &text[end..];
        Some(value)
    }

    fn point(&mut self, scale: f32) -> Option<Point> {
        Some(Point::new(self.number()? * scale, self.number()? * scale))
    }
}

fn pieces(length: f32) -> impl Iterator<Item = f32> {
    let count = (length / PIECE).ceil().clamp(1.0, MAX_PIECES);
    std::iter::successors(Some(1.0_f32), |step| Some(step + 1.0))
        .take_while(move |step| *step <= count)
        .map(move |step| step / count)
}

/// An arc of an ellipse, as the SVG specification describes it (appendix B.2.4).
struct Arc {
    center: Point,
    radius: Point,
    turn: f32,
    from: f32,
    sweep: f32,
}

/// Half of the way from the end to the start, in the direction of the axes of the ellipse.
fn half_way(start: Point, end: Point, turn: f32) -> Point {
    let (sine, cosine) = turn.sin_cos();
    let (x, y) = ((start.x - end.x) / 2.0, (start.y - end.y) / 2.0);
    Point::new(cosine * x + sine * y, cosine * y - sine * x)
}

/// Radii that are too small for the distance grow until the arc fits.
fn grown(radius: Point, half: Point) -> Point {
    let needed = (half.x / radius.x).hypot(half.y / radius.y).max(1.0);
    Point::new(radius.x * needed, radius.y * needed)
}

/// Middle of the ellipse, seen from the middle of the way.
fn middle(radius: Point, half: Point, is_left: bool) -> Point {
    let product = (radius.x * radius.y).powi(2);
    let share = (radius.x * half.y).powi(2) + (radius.y * half.x).powi(2);
    let factor = ((product - share).max(0.0) / share.max(f32::MIN_POSITIVE)).sqrt();
    let factor = if is_left { factor } else { -factor };
    Point::new(
        factor * radius.x * half.y / radius.y,
        -factor * radius.y * half.x / radius.x,
    )
}

/// The angle that the arc covers; its sign is the direction.
fn swept(from: f32, to: f32, clockwise: bool) -> f32 {
    let sweep = to - from;
    match (clockwise, sweep < 0.0) {
        (true, true) => sweep + TAU,
        (false, false) => sweep - TAU,
        _ => sweep,
    }
}

impl Arc {
    fn new(start: Point, end: Point, radius: Point, turn: f32, flags: (bool, bool)) -> Arc {
        let (large, clockwise) = flags;
        let half = half_way(start, end, turn);
        let radius = grown(radius, half);
        let middle = middle(radius, half, large != clockwise);
        let angle = |x: f32, y: f32| {
            let (x, y) = ((x - middle.x) / radius.x, (y - middle.y) / radius.y);
            y.atan2(x)
        };
        let from = angle(half.x, half.y);
        let (sine, cosine) = turn.sin_cos();
        Arc {
            center: Point::new(
                cosine * middle.x - sine * middle.y + start.x.midpoint(end.x),
                sine * middle.x + cosine * middle.y + start.y.midpoint(end.y),
            ),
            radius,
            turn,
            from,
            sweep: swept(from, angle(-half.x, -half.y), clockwise),
        }
    }

    fn at(&self, share: f32) -> Point {
        let (sine, cosine) = self.turn.sin_cos();
        let (y, x) = (self.from + self.sweep * share).sin_cos();
        let (x, y) = (x * self.radius.x, y * self.radius.y);
        Point::new(
            self.center.x + cosine * x - sine * y,
            self.center.y + sine * x + cosine * y,
        )
    }

    fn length(&self) -> f32 {
        self.sweep.abs() * self.radius.x.max(self.radius.y)
    }
}

impl Outline {
    /// Flattens the path at `scale` pixels per unit. Text that is no path gives `None`.
    pub fn parse(text: &str, scale: f32) -> Option<Outline> {
        let mut reader = Reader { rest: text };
        let mut outline = Outline::default();
        while let Some(command) = reader.command() {
            outline.command(command, &mut reader, scale)?;
        }
        reader.rest.trim().is_empty().then_some(outline)
    }

    fn command(&mut self, command: char, reader: &mut Reader, scale: f32) -> Option<()> {
        if command == 'M' {
            self.contours.push(Contour {
                points: vec![reader.point(scale)?],
                closed: false,
            });
            return Some(());
        }
        let contour = self.contours.last_mut()?;
        let from = *contour.points.last()?;
        match command {
            'L' => contour.points.push(reader.point(scale)?),
            'C' => {
                let (a, b, to) = (
                    reader.point(scale)?,
                    reader.point(scale)?,
                    reader.point(scale)?,
                );
                contour.cubic([from, a, b, to]);
            }
            'Q' => {
                let (a, to) = (reader.point(scale)?, reader.point(scale)?);
                contour.cubic([
                    from,
                    from.between(a, 2.0 / 3.0),
                    to.between(a, 2.0 / 3.0),
                    to,
                ]);
            }
            'A' => {
                let radius = reader.point(scale)?;
                let turn = reader.number()? * PI / 180.0;
                let flags = (reader.number()? > 0.0, reader.number()? > 0.0);
                let arc = Arc::new(from, reader.point(scale)?, radius, turn, flags);
                let length = arc.length();
                contour
                    .points
                    .extend(pieces(length).map(|share| arc.at(share)));
            }
            'Z' => contour.closed = true,
            _ => return None,
        }
        Some(())
    }
}

impl Contour {
    fn cubic(&mut self, [from, a, b, to]: [Point; 4]) {
        let length = from.distance(a) + a.distance(b) + b.distance(to);
        self.points.extend(pieces(length).map(|share| {
            let (left, middle, right) = (
                from.between(a, share),
                a.between(b, share),
                b.between(to, share),
            );
            left.between(middle, share)
                .between(middle.between(right, share), share)
        }));
    }
}
