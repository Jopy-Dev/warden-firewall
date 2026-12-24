// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! What a window shows, as a list of shapes for the drawing layer and a list of parts for the
//! pointer, the keyboard, and screen readers. Both come from the same layout code.

use crate::geometry::Rect;
use crate::theme::{Color, Palette};

/// Pixels per inch at which one pixel of the design is one pixel of the screen.
pub const DESIGN_DPI: i32 = 96;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Window,
    Title,
    Search,
    Modes,
    Mode,
    Profile,
    Minimize,
    Maximize,
    Close,
    Views,
    View,
    Tools,
    Tool,
    Find,
    Quick,
    Grid,
    Header,
    Row,
    Cell,
    File,
    Status,
    Review,
    Wall,
    Brick,
    Fact,
}

/// Names a part for as long as the program runs. The index of a row is that of its program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Id {
    pub kind: Kind,
    pub index: u16,
    pub column: u8,
}

impl Id {
    pub const WINDOW: Id = Id::of(Kind::Window);
    pub const GRID: Id = Id::of(Kind::Grid);

    pub const fn of(kind: Kind) -> Id {
        Id::at(kind, 0)
    }

    pub const fn at(kind: Kind, index: u16) -> Id {
        Id {
            kind,
            index,
            column: 0,
        }
    }

    /// The kind of part that contains parts of this kind.
    pub fn parent(self) -> Id {
        Id::of(match self.kind {
            Kind::Mode => Kind::Modes,
            Kind::View => Kind::Views,
            Kind::Tool | Kind::Quick => Kind::Tools,
            Kind::Header | Kind::Row => Kind::Grid,
            Kind::Brick => Kind::Wall,
            Kind::Cell => return Id::at(Kind::Row, self.index),
            _ => Kind::Window,
        })
    }
}

/// A part that a person can point at, move the focus to, or hear about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub id: Id,
    pub rect: Rect,
    pub name: String,
    /// Shortcut, spoken after the name.
    pub shortcut: &'static str,
    pub enabled: bool,
    /// Pressed, current, or selected; `None` for parts without such a state.
    pub chosen: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Style {
    Caption,
    Body,
    Strong,
    Subtitle,
    Title,
}

impl Style {
    pub const ALL: [Style; 5] = [
        Style::Caption,
        Style::Body,
        Style::Strong,
        Style::Subtitle,
        Style::Title,
    ];

    /// Height of the font in pixels of the design, and whether it is semibold.
    pub fn font(self) -> (i32, bool) {
        match self {
            Style::Caption => (12, false),
            Style::Body => (14, false),
            Style::Strong => (14, true),
            Style::Subtitle => (20, true),
            Style::Title => (28, true),
        }
    }

    pub fn is_display(self) -> bool {
        matches!(self, Style::Subtitle | Style::Title)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
    Left,
    Center,
    Right,
}

/// Which picture to show; also the key under which a drawing layer keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    Drawing {
        name: &'static str,
        size: u16,
        current: Color,
    },
    /// The icon in the file of a program, by the index of the program.
    File { index: u16, size: u16 },
}

#[derive(Clone, Debug, PartialEq)]
pub enum Shape {
    Fill(Rect, Color),
    /// A rectangle with round corners; with `ring` only a line of this width inside its edge.
    Round {
        rect: Rect,
        radius: i32,
        ring: Option<i32>,
        color: Color,
    },
    Text {
        rect: Rect,
        text: String,
        style: Style,
        color: Color,
        align: Align,
    },
    Picture {
        rect: Rect,
        key: Key,
        faded: bool,
    },
    /// Following shapes are cut to this rectangle.
    Clip(Rect),
}

/// Measures text the way the drawing layer will draw it.
pub trait Ruler {
    fn width(&self, text: &str, style: Style) -> i32;
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Scene {
    pub size: (i32, i32),
    pub shapes: Vec<Shape>,
    pub parts: Vec<Part>,
    /// Where the rows or the content that scrolls are, and how high all of it is.
    pub viewport: Rect,
    pub content_height: i32,
    /// The input field for searching the list, a control of Windows.
    pub find: Rect,
}

impl Scene {
    pub fn part(&self, id: Id) -> Option<&Part> {
        self.parts.iter().find(|part| part.id == id)
    }

    /// The part under a position; parts inside others come later in the list.
    pub fn hit(&self, x: i32, y: i32) -> Option<&Part> {
        self.parts
            .iter()
            .rev()
            .find(|part| part.rect.contains(x, y))
    }
}

/// Adds shapes and parts to a scene, in pixels of the design.
pub struct Pen<'a> {
    pub scene: Scene,
    pub palette: &'a Palette,
    pub ruler: &'a dyn Ruler,
    pub dpi: i32,
}

impl Pen<'_> {
    /// Pixels of the screen for pixels of the design, rounded.
    pub fn px(&self, value: i32) -> i32 {
        (value * self.dpi + DESIGN_DPI / 2).div_euclid(DESIGN_DPI)
    }

    pub fn fill(&mut self, rect: Rect, color: Color) {
        self.scene.shapes.push(Shape::Fill(rect, color));
    }

    pub fn clip(&mut self, rect: Rect) {
        self.scene.shapes.push(Shape::Clip(rect));
    }

    pub fn round(&mut self, rect: Rect, radius: i32, color: Color) {
        let radius = self.px(radius);
        self.scene.shapes.push(Shape::Round {
            rect,
            radius,
            ring: None,
            color,
        });
    }

    pub fn ring(&mut self, rect: Rect, radius: i32, width: i32, color: Color) {
        let (radius, width) = (self.px(radius), self.px(width));
        self.scene.shapes.push(Shape::Round {
            rect,
            radius,
            ring: Some(width),
            color,
        });
    }

    /// A box with a border, as buttons and fields have.
    pub fn framed(&mut self, rect: Rect, radius: i32, inside: Color, border: Color) {
        self.round(rect, radius, inside);
        self.ring(rect, radius, 1, border);
    }

    pub fn text(&mut self, rect: Rect, text: &str, style: Style, color: Color) {
        self.aligned(rect, text, (style, color), Align::Left);
    }

    pub fn aligned(
        &mut self,
        rect: Rect,
        text: &str,
        (style, color): (Style, Color),
        align: Align,
    ) {
        if !rect.is_empty() && !text.is_empty() {
            self.scene.shapes.push(Shape::Text {
                rect,
                text: String::from(text),
                style,
                color,
                align,
            });
        }
    }

    /// A drawing of `size` design pixels, `x` screen pixels from the left edge of `rect`.
    pub fn icon(&mut self, rect: Rect, x: i32, name: &'static str, size: i32, current: Color) {
        self.icon_state(rect.square(x, self.px(size)), name, current, false);
    }

    pub fn icon_state(&mut self, rect: Rect, name: &'static str, current: Color, faded: bool) {
        let size = u16::try_from(rect.width()).unwrap_or(0);
        self.scene.shapes.push(Shape::Picture {
            rect,
            key: Key::Drawing {
                name,
                size,
                current,
            },
            faded,
        });
    }

    pub fn part(&mut self, id: Id, rect: Rect, name: impl Into<String>) -> &mut Part {
        let at = self.scene.parts.len();
        self.scene.parts.push(Part {
            id,
            rect,
            name: name.into(),
            shortcut: "",
            enabled: true,
            chosen: None,
        });
        &mut self.scene.parts[at]
    }

    pub fn width(&self, text: &str, style: Style) -> i32 {
        self.ruler.width(text, style)
    }
}
