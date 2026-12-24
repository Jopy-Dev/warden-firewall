// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The state of the window, behind a lock: screen readers ask from threads of their own.
//!
//! The lock is held only while something is read or changed, never during a call of Windows that can
//! come back to this program.

use std::sync::{Mutex, PoisonError};

use crate::app::App;
use crate::scene::{Id, Kind, Part, Scene};

pub struct Shared {
    pub app: App,
    pub scene: Scene,
    pub dpi: i32,
}

static SHARED: Mutex<Option<Shared>> = Mutex::new(None);

pub fn set(shared: Shared) {
    *SHARED.lock().unwrap_or_else(PoisonError::into_inner) = Some(shared);
}

pub fn with<R>(act: impl FnOnce(&mut Shared) -> R) -> Option<R> {
    let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
    shared.as_mut().map(act)
}

impl Shared {
    /// The parts inside a part, in reading order. The list has all its rows, also those that are not
    /// visible.
    pub fn children(&self, id: Id) -> Vec<Id> {
        let of_kind = |kind: Kind| self.scene.parts.iter().filter(move |p| p.id.kind == kind);
        match id.kind {
            Kind::Grid => {
                let headers = of_kind(Kind::Header).map(|part| part.id);
                let rows = self.app.order.iter().map(|index| Id::at(Kind::Row, *index));
                headers.chain(rows).collect()
            }
            Kind::Row => of_kind(Kind::Header)
                .map(|header| Id {
                    kind: Kind::Cell,
                    index: id.index,
                    column: u8::try_from(header.id.index).unwrap_or(0),
                })
                .collect(),
            _ => self
                .scene
                .parts
                .iter()
                .map(|part| part.id)
                .filter(|child| child.parent() == id && *child != id)
                .collect(),
        }
    }

    /// A part with its position, or without one when it is scrolled out of view.
    pub fn describe(&self, id: Id) -> Option<Part> {
        if let Some(part) = self.scene.part(id) {
            let mut part = part.clone();
            if matches!(id.kind, Kind::Row | Kind::Cell | Kind::Brick | Kind::Fact) {
                part.rect = part.rect.intersect(self.scene.viewport);
            }
            return Some(self.named(part));
        }
        let hidden =
            matches!(id.kind, Kind::Row | Kind::Cell) && self.app.place(id.index).is_some();
        hidden.then(|| {
            self.named(Part {
                id,
                rect: crate::geometry::Rect::default(),
                name: String::new(),
                shortcut: "",
                enabled: true,
                chosen: (id.kind == Kind::Row).then(|| self.app.selected.contains(&id.index)),
            })
        })
    }

    /// Rows are named with their state, so that one word tells what matters most.
    fn named(&self, part: Part) -> Part {
        let name = match part.id.kind {
            Kind::Row => {
                let program = &self.app.program(part.id.index).name;
                let (_, state) = crate::list::state(&self.app, part.id.index);
                format!("{program}, {state}")
            }
            Kind::Cell => {
                let column = crate::app::COLUMNS[usize::from(part.id.column)].0;
                crate::list::cell(&self.app, part.id.index, column)
            }
            _ => return part,
        };
        Part { name, ..part }
    }
}
