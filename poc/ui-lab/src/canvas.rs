// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! What a way of drawing has to offer. Everything above this file is the same for all of them.

use windows::core::Result;
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Gdi::HDC;

use crate::geometry::Rect;
use crate::scene::{Align, Key, Ruler, Scene, Shape, Style};
use crate::theme::Color;

/// Font, color, and side of a text.
pub type TextLook = (Style, Color, Align);

pub trait Canvas: Ruler {
    fn fill(&mut self, rect: Rect, color: Color);
    fn round(&mut self, rect: Rect, radius: i32, ring: Option<i32>, color: Color);
    fn text(&mut self, rect: Rect, text: &str, look: TextLook);
    fn picture(&mut self, rect: Rect, key: &Key, faded: bool);
    fn clip(&mut self, rect: Rect);
}

/// Draws the shapes that touch `within`.
pub fn show(scene: &Scene, within: Rect, canvas: &mut dyn Canvas) {
    let mut limits = within;
    for shape in &scene.shapes {
        let touches = |rect: &Rect| !rect.intersect(limits).is_empty();
        match shape {
            Shape::Clip(rect) => {
                limits = rect.intersect(within);
                canvas.clip(limits);
            }
            Shape::Fill(rect, color) if touches(rect) => canvas.fill(*rect, *color),
            Shape::Round {
                rect,
                radius,
                ring,
                color,
            } if touches(rect) => canvas.round(*rect, *radius, *ring, *color),
            Shape::Text {
                rect,
                text,
                style,
                color,
                align,
            } if touches(rect) => canvas.text(*rect, text, (*style, *color, *align)),
            Shape::Picture { rect, key, faded } if touches(rect) => {
                canvas.picture(*rect, key, *faded);
            }
            _ => {}
        }
    }
}

/// A picture of the whole window, for looking at it without showing it.
pub struct Snapshot {
    pub width: i32,
    pub height: i32,
    /// `0x00RRGGBB`, rows from top to bottom.
    pub pixels: Vec<u32>,
}

/// A way of drawing, with the resources it keeps between two paints.
pub trait Painter: Ruler {
    /// Draws the part of the window that changed. `dc` is the one that Windows gives for painting.
    fn paint(&mut self, window: HWND, dc: HDC, scene: &Scene, dirty: Rect) -> Result<()>;
    fn snapshot(&mut self, scene: &Scene) -> Result<Snapshot>;
    /// Loads one icon that the last paint had to leave out; false when none is missing.
    fn load_icon(&mut self) -> bool;
}
