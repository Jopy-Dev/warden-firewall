// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Turns outlines into pictures with smooth edges.
//!
//! Each edge adds the area it covers to the cells it crosses; the running sum along a row is the
//! coverage. Pieces of a stroke have the same orientation, so where they overlap the sum is cut at 1.

use std::f32::consts::TAU;

use crate::geometry::Point;
use crate::path::{Contour, Outline};
use crate::theme::Color;

/// Pixels of a round end or corner of a stroke, per pixel of its radius.
const ROUND_SIDES: f32 = 6.0;
const MIN_SIDES: f32 = 8.0;

/// How a shape is colored.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Paint {
    Solid(Color, f32),
    Grade {
        colors: [Color; 2],
        opacity: f32,
        from: Point,
        to: Point,
    },
}

impl Paint {
    fn at(&self, x: f32, y: f32) -> (Color, f32) {
        match *self {
            Paint::Solid(color, opacity) => (color, opacity),
            Paint::Grade {
                colors,
                opacity,
                from,
                to,
            } => {
                let (dx, dy) = (to.x - from.x, to.y - from.y);
                let along = (x - from.x) * dx + (y - from.y) * dy;
                let share = along / (dx * dx + dy * dy).max(f32::MIN_POSITIVE);
                (colors[0].mix(colors[1], share.clamp(0.0, 1.0)), opacity)
            }
        }
    }
}

/// A square picture with premultiplied alpha, one `0xAARRGGBB` per pixel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Picture {
    pub size: usize,
    pub pixels: Vec<u32>,
}

/// Lays `color` with `alpha` over a premultiplied pixel.
pub fn blend(under: u32, color: Color, alpha: f32) -> u32 {
    let keep = 1.0 - alpha;
    [24, 16, 8, 0].into_iter().fold(0, |pixel, shift| {
        let over = if shift == 24 {
            255.0
        } else {
            f32::from(color.channel(shift))
        };
        let below = f32::from(byte(under >> shift));
        pixel | (u32::from(to_byte(over * alpha + below * keep)) << shift)
    })
}

/// Lays a premultiplied pixel over an opaque one.
pub fn over(under: u32, pixel: u32) -> u32 {
    let keep = 255 - u32::from(byte(pixel >> 24));
    [16, 8, 0].into_iter().fold(0, |result, shift| {
        let below = u32::from(byte(under >> shift)) * keep;
        let sum = u32::from(byte(pixel >> shift)) + (below + 127) / 255;
        result | (sum.min(255) << shift)
    })
}

fn byte(value: u32) -> u8 {
    value.to_le_bytes()[0]
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the value is clamped to a byte"
)]
fn to_byte(value: f32) -> u8 {
    value.round().clamp(0.0, 255.0) as u8
}

/// Whole part and rest of a coordinate that is not negative.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "coordinates are clipped to the picture before"
)]
fn cell(value: f32) -> usize {
    value.floor() as usize
}

#[expect(
    clippy::cast_precision_loss,
    reason = "pictures have at most a few hundred pixels per side"
)]
pub fn real(value: usize) -> f32 {
    value as f32
}

struct Coverage {
    size: usize,
    /// One row per line, with two cells more for what an edge adds beyond the right side.
    cells: Vec<f32>,
}

impl Coverage {
    fn new(size: usize) -> Coverage {
        Coverage {
            size,
            cells: vec![0.0; (size + 2) * size],
        }
    }

    fn outline(&mut self, outline: &Outline) {
        for contour in &outline.contours {
            let points = &contour.points;
            for (index, point) in points.iter().enumerate() {
                self.edge(*point, points[(index + 1) % points.len()]);
            }
        }
    }

    fn edge(&mut self, a: Point, b: Point) {
        let (direction, top, bottom) = if a.y < b.y { (1.0, a, b) } else { (-1.0, b, a) };
        let slope = (bottom.x - top.x) / (bottom.y - top.y);
        let (from, to) = (top.y.max(0.0), bottom.y.min(real(self.size)));
        if from >= to {
            return;
        }
        let limit = real(self.size);
        for row in cell(from)..self.size.min(cell(to.ceil())) {
            let (start, end) = (from.max(real(row)), to.min(real(row + 1)));
            let x = |y: f32| (top.x + (y - top.y) * slope).clamp(0.0, limit);
            self.span(row, (x(start), x(end)), (end - start) * direction);
        }
    }

    /// Adds an edge that crosses one row between two positions and covers `height` of it.
    fn span(&mut self, row: usize, (a, b): (f32, f32), height: f32) {
        let (left, right) = (a.min(b), a.max(b));
        let first = cell(left);
        let line = row * (self.size + 2);
        let cells = &mut self.cells[line..line + self.size + 2];
        if right <= real(first + 1) {
            let middle = left.midpoint(right) - real(first);
            cells[first] += height * (1.0 - middle);
            cells[first + 1] += height * middle;
            return;
        }
        let per_pixel = height / (right - left);
        let mut before = 0.0;
        for (index, cell) in cells.iter_mut().enumerate().skip(first) {
            let (start, end) = (
                real(index).clamp(left, right),
                real(index + 1).clamp(left, right),
            );
            // Lines whose crossing lies to the left cover the whole cell, the others a part of it.
            let part = (end - start) * (real(index + 1) - start.midpoint(end));
            let covered = per_pixel * (start - left + part);
            *cell += covered - before;
            before = covered;
            if start >= right {
                break;
            }
        }
    }

    fn paint(&self, picture: &mut Picture, paint: &Paint) {
        for row in 0..self.size {
            let line = row * (self.size + 2);
            let mut sum = 0.0;
            for column in 0..self.size {
                sum += self.cells[line + column];
                let alpha = sum.abs().min(1.0);
                if alpha > 1.0 / 512.0 {
                    let (color, opacity) = paint.at(real(column) + 0.5, real(row) + 0.5);
                    let pixel = &mut picture.pixels[row * self.size + column];
                    *pixel = blend(*pixel, color, alpha * opacity);
                }
            }
        }
    }
}

impl Picture {
    pub fn new(size: usize) -> Picture {
        Picture {
            size,
            pixels: vec![0; size * size],
        }
    }

    pub fn fill(&mut self, outline: &Outline, paint: &Paint) {
        let mut coverage = Coverage::new(self.size);
        coverage.outline(outline);
        coverage.paint(self, paint);
    }

    /// Strokes the outline with round ends and corners.
    pub fn stroke(&mut self, outline: &Outline, width: f32, paint: &Paint) {
        self.fill(&stroke(outline, width / 2.0), paint);
    }
}

/// The area that a round pen of this radius covers, as pieces of the same orientation.
fn stroke(outline: &Outline, radius: f32) -> Outline {
    let mut pieces = Vec::new();
    for contour in &outline.contours {
        let points = &contour.points;
        pieces.extend(points.iter().map(|point| dot(*point, radius)));
        let last = usize::from(!contour.closed);
        for (index, from) in points.iter().take(points.len() - last).enumerate() {
            let to = points[(index + 1) % points.len()];
            pieces.extend(bar(*from, to, radius));
        }
    }
    Outline { contours: pieces }
}

fn dot(center: Point, radius: f32) -> Contour {
    let sides = (radius * ROUND_SIDES).ceil().max(MIN_SIDES);
    let points = std::iter::successors(Some(0.0_f32), |side| Some(side + 1.0))
        .take_while(|side| *side < sides)
        .map(|side| {
            let (y, x) = (side / sides * TAU).sin_cos();
            Point::new(center.x + x * radius, center.y + y * radius)
        })
        .collect();
    Contour {
        points,
        closed: true,
    }
}

fn bar(from: Point, to: Point, radius: f32) -> Option<Contour> {
    let length = from.distance(to);
    if length < f32::EPSILON {
        return None;
    }
    let (x, y) = (
        (to.x - from.x) / length * radius,
        (to.y - from.y) / length * radius,
    );
    Some(Contour {
        points: vec![
            Point::new(from.x + y, from.y - x),
            Point::new(to.x + y, to.y - x),
            Point::new(to.x - y, to.y + x),
            Point::new(from.x - y, from.y + x),
        ],
        closed: true,
    })
}
