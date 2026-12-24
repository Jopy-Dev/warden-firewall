// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Where pictures come from: drawings, and the icons in the files of programs.
//!
//! An icon from a file is not loaded while painting. The paint notes that it is missing and shows a
//! neutral one, and the window loads the missing ones afterwards, one at a time.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::mem::size_of;

use poc_win::wide;
use windows::core::PCWSTR;
use windows::Win32::Graphics::Gdi::{
    DeleteObject, GetDC, GetDIBits, ReleaseDC, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS,
    HBITMAP,
};
use windows::Win32::UI::Shell::SHDefExtractIconW;
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

use crate::drawings::{Drawings, Inks};
use crate::raster::Picture;
use crate::scene::Key;
use crate::theme::Palette;

/// Shown for a program whose file has no icon, or whose icon is not loaded yet.
const NEUTRAL: &str = "none";
/// Shown when a drawing does not exist, such as the mark without its file.
const FALLBACK: &str = "shield";

pub struct Gallery {
    drawings: Drawings,
    palette: Palette,
    /// Files whose icons stand in for those of the made-up programs.
    files: Vec<String>,
    missing: VecDeque<Key>,
    /// Loaded icons that no paint has taken yet.
    loaded: HashMap<Key, Option<Picture>>,
}

/// What a canvas gets for a key.
pub enum Found {
    Picture(Picture),
    /// Not loaded yet; the picture is the neutral one and must not be kept.
    Later(Picture),
}

impl Gallery {
    pub fn new(drawings: Drawings, palette: Palette, files: Vec<String>) -> Gallery {
        Gallery {
            drawings,
            palette,
            files,
            missing: VecDeque::new(),
            loaded: HashMap::new(),
        }
    }

    fn drawing(&self, name: &str, key: &Key) -> Picture {
        let (size, current) = match *key {
            Key::Drawing { size, current, .. } => (size, current),
            Key::File { size, .. } => (size, self.palette.text),
        };
        let inks = Inks {
            palette: &self.palette,
            current,
        };
        let size = usize::from(size);
        self.drawings
            .picture(name, size, &inks)
            .or_else(|| self.drawings.picture(FALLBACK, size, &inks))
            .unwrap_or_else(|| Picture::new(size))
    }

    pub fn find(&mut self, key: &Key) -> Found {
        match key {
            Key::Drawing { name, .. } => Found::Picture(self.drawing(name, key)),
            Key::File { index, .. } if usize::from(*index) >= self.files.len() => {
                Found::Picture(self.drawing(NEUTRAL, key))
            }
            Key::File { .. } => {
                if let Some(picture) = self.loaded.remove(key) {
                    return Found::Picture(picture.unwrap_or_else(|| self.drawing(NEUTRAL, key)));
                }
                if !self.missing.contains(key) {
                    self.missing.push_back(*key);
                }
                Found::Later(self.drawing(NEUTRAL, key))
            }
        }
    }

    /// Loads one missing icon; false when there is none.
    pub fn load_one(&mut self) -> bool {
        let Some(key) = self.missing.pop_front() else {
            return false;
        };
        if let Key::File { index, size } = key {
            let picture = file_icon(&self.files[usize::from(index)], size);
            self.loaded.insert(key, picture);
        }
        true
    }
}

/// The icon in a file, or `None` when the file has none.
fn file_icon(path: &str, size: u16) -> Option<Picture> {
    let path = wide(path);
    let mut icon = HICON::default();
    // SAFETY: the path is NUL-terminated and the out-pointer is a valid local.
    let result = unsafe {
        SHDefExtractIconW(
            PCWSTR(path.as_ptr()),
            0,
            0,
            Some(&raw mut icon),
            None,
            u32::from(size),
        )
    };
    if result.is_err() || icon.is_invalid() {
        return None;
    }
    let picture = icon_pixels(icon, usize::from(size));
    // SAFETY: the icon was created by the call above and is used nowhere else.
    let _ = unsafe { DestroyIcon(icon) };
    picture
}

fn icon_pixels(icon: HICON, size: usize) -> Option<Picture> {
    let mut parts = ICONINFO::default();
    // SAFETY: the icon is valid; the out-pointer is a valid local.
    unsafe { GetIconInfo(icon, &raw mut parts) }.ok()?;
    let colors = bitmap_pixels(parts.hbmColor, size);
    let mask = bitmap_pixels(parts.hbmMask, size);
    // SAFETY: GetIconInfo hands both bitmaps over to the caller.
    unsafe {
        let _ = DeleteObject(parts.hbmColor.into());
        let _ = DeleteObject(parts.hbmMask.into());
    }
    let (colors, mask) = (colors?, mask?);
    // Old icons have no alpha channel; their mask says what is transparent.
    let has_alpha = colors.iter().any(|pixel| pixel >> 24 != 0);
    let pixels = colors
        .into_iter()
        .zip(mask)
        .map(|(pixel, mask)| {
            if has_alpha {
                premultiply(pixel)
            } else if mask.trailing_zeros() >= 24 {
                pixel | 0xFF00_0000
            } else {
                0
            }
        })
        .collect();
    Some(Picture { size, pixels })
}

fn premultiply(pixel: u32) -> u32 {
    let alpha = pixel >> 24;
    [16, 8, 0].into_iter().fold(alpha << 24, |result, shift| {
        result | ((((pixel >> shift) & 0xFF) * alpha + 127) / 255) << shift
    })
}

/// Header of a 32-bit picture whose rows run from top to bottom.
pub fn picture_header(width: i32, height: i32) -> BITMAPINFO {
    BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: u32::try_from(size_of::<BITMAPINFOHEADER>()).unwrap_or(0),
            biWidth: width,
            biHeight: -height,
            biPlanes: 1,
            biBitCount: 32,
            ..BITMAPINFOHEADER::default()
        },
        ..BITMAPINFO::default()
    }
}

fn bitmap_pixels(bitmap: HBITMAP, size: usize) -> Option<Vec<u32>> {
    let rows = i32::try_from(size).ok()?;
    let mut header = picture_header(rows, rows);
    let mut pixels = vec![0_u32; size * size];
    // SAFETY: the buffer has room for the rows that the header describes.
    let lines = unsafe {
        let screen = GetDC(None);
        let lines = GetDIBits(
            screen,
            bitmap,
            0,
            rows.unsigned_abs(),
            Some(pixels.as_mut_ptr().cast()),
            &raw mut header,
            DIB_RGB_COLORS,
        );
        ReleaseDC(None, screen);
        lines
    };
    (lines == rows).then_some(pixels)
}

/// Keeps the most recent entries, at most `limit` of them.
pub struct Cache<K, V> {
    entries: HashMap<K, V>,
    ages: VecDeque<K>,
    limit: usize,
}

impl<K: Copy + Eq + Hash, V> Cache<K, V> {
    pub fn new(limit: usize) -> Cache<K, V> {
        Cache {
            entries: HashMap::new(),
            ages: VecDeque::new(),
            limit,
        }
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key)
    }

    pub fn put(&mut self, key: K, value: V) {
        if self.entries.insert(key, value).is_none() {
            self.ages.push_back(key);
        }
        if self.ages.len() > self.limit {
            if let Some(oldest) = self.ages.pop_front() {
                self.entries.remove(&oldest);
            }
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}
