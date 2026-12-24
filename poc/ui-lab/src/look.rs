// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! How the program looks for its user: theme, size, and pictures.

use windows::Win32::Graphics::Gdi::{
    GetSysColor, COLOR_BTNFACE, COLOR_HIGHLIGHT, COLOR_HIGHLIGHTTEXT, COLOR_WINDOW,
    COLOR_WINDOWTEXT, SYS_COLOR_INDEX,
};
use windows::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows::Win32::UI::WindowsAndMessaging::{
    SystemParametersInfoW, SPI_GETHIGHCONTRAST, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
};
use windows::UI::ViewManagement::{UIColorType, UISettings};

use crate::drawings::Drawings;
use crate::gallery::Gallery;
use crate::theme::{Color, Palette, SystemColors};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Theme {
    /// What the user chose in Windows, a contrast theme included.
    System,
    Light,
    Dark,
    /// Stands in for a contrast theme.
    Contrast,
}

#[derive(Clone, Debug)]
pub struct Look {
    pub theme: Theme,
    pub dpi: i32,
    /// Text of the file with the drawings of the mark.
    pub mark: String,
    /// Files whose icons the made-up programs borrow.
    pub files: Vec<String>,
    pub software: bool,
}

fn system_color(index: SYS_COLOR_INDEX) -> Color {
    // SAFETY: the call has no preconditions.
    let value = unsafe { GetSysColor(index) };
    // COLORREF has red in the lowest byte.
    Color(value.swap_bytes() >> 8)
}

fn is_contrast_on() -> bool {
    let size = u32::try_from(size_of::<HIGHCONTRASTW>()).unwrap_or(0);
    let mut contrast = HIGHCONTRASTW {
        cbSize: size,
        ..HIGHCONTRASTW::default()
    };
    // SAFETY: the structure is a valid local with its size set.
    let result = unsafe {
        SystemParametersInfoW(
            SPI_GETHIGHCONTRAST,
            size,
            Some((&raw mut contrast).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    };
    result.is_ok() && contrast.dwFlags.contains(HCF_HIGHCONTRASTON)
}

/// Windows names no theme; a light text color means a dark one.
fn is_dark() -> bool {
    UISettings::new()
        .and_then(|settings| settings.GetColorValue(UIColorType::Foreground))
        .is_ok_and(|color| u32::from(color.R) + u32::from(color.G) + u32::from(color.B) > 382)
}

impl Look {
    pub fn palette(&self) -> Palette {
        match self.theme {
            Theme::Dark => Palette::dark(),
            Theme::Contrast => Palette::contrast(&SystemColors::example()),
            Theme::System if is_contrast_on() => Palette::contrast(&SystemColors {
                window: system_color(COLOR_WINDOW),
                text: system_color(COLOR_WINDOWTEXT),
                button: system_color(COLOR_BTNFACE),
                highlight: system_color(COLOR_HIGHLIGHT),
                on_highlight: system_color(COLOR_HIGHLIGHTTEXT),
            }),
            Theme::System if is_dark() => Palette::dark(),
            Theme::Light | Theme::System => Palette::light(),
        }
    }

    pub fn gallery(&self) -> Gallery {
        Gallery::new(
            Drawings::new(self.mark.clone()),
            self.palette(),
            self.files.clone(),
        )
    }
}
