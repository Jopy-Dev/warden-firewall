// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! PoC-18: the interface of the design, drawn in two ways with everything else shared, to measure
//! what each way costs in memory, time, and accessibility.

use canvas::Painter;

mod access;
mod app;
mod audit;
mod canvas;
mod cli;
mod command;
mod data;
mod direct;
mod drawings;
mod frame;
mod gallery;
mod gdi;
mod geometry;
mod input;
mod list;
mod look;
mod overview;
mod path;
mod popup;
mod raster;
mod report;
mod scene;
mod shared;
#[cfg(test)]
mod tests;
mod theme;
mod tray;
mod window;

/// The program that draws with GDI. Its options are described in `cli`.
pub fn run_gdi() {
    cli::run(|dpi, gallery, _| Ok(Box::new(gdi::Gdi::new(dpi, gallery)?) as Box<dyn Painter>));
}

/// The program that draws with Direct2D, on the graphics card or with `--software`.
pub fn run_direct() {
    cli::run(|dpi, gallery, software| {
        Ok(Box::new(direct::Direct::new(dpi, gallery, software)?) as Box<dyn Painter>)
    });
}

/// The program that checks a window from outside.
pub fn run_audit() {
    audit::run();
}
