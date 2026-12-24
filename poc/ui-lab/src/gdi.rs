// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Drawing with GDI. Text and plain rectangles are calls of GDI; round corners and pictures are
//! written into the pixels directly, because GDI has no smooth edges.
//!
//! The window is drawn in horizontal bands through one small buffer, so the memory for drawing does
//! not grow with the height of the window.

use std::cell::Cell;
use std::ffi::c_void;
use std::ops::Range;
use std::ptr::null_mut;
use std::rc::Rc;

use poc_win::wide;
use windows::core::{w, Result, PCWSTR};
use windows::Win32::Foundation::{COLORREF, HWND, RECT, SIZE};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, CreateFontW, DeleteDC, DeleteObject, DrawTextW,
    ExtTextOutW, GdiFlush, GetTextExtentPoint32W, IntersectClipRect, SelectClipRgn, SelectObject,
    SetBkColor, SetBkMode, SetTextColor, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET,
    DIB_RGB_COLORS, DRAW_TEXT_FORMAT, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_RIGHT,
    DT_SINGLELINE, DT_VCENTER, ETO_OPAQUE, FW_NORMAL, FW_SEMIBOLD, HBITMAP, HDC, HFONT, HGDIOBJ,
    OUT_DEFAULT_PRECIS, SRCCOPY, TRANSPARENT,
};

use crate::canvas::{show, Canvas, Painter, Snapshot, TextLook};
use crate::gallery::{picture_header, Cache, Found, Gallery};
use crate::geometry::Rect;
use crate::raster::{blend, over, Picture};
use crate::scene::{Align, Key, Ruler, Scene, Style, DESIGN_DPI};
use crate::theme::Color;

/// Rows of the buffer.
const BAND: i32 = 64;
const PICTURES: usize = 160;
const FONTS: usize = Style::ALL.len();
/// Strength of the icon of a command that is not available.
const FADED: f32 = 0.4;

/// `COLORREF` has red in the lowest byte.
fn native(color: Color) -> COLORREF {
    COLORREF(color.0.swap_bytes() >> 8)
}

fn native_rect(rect: Rect) -> RECT {
    RECT {
        left: rect.left,
        top: rect.top,
        right: rect.right,
        bottom: rect.bottom,
    }
}

struct Buffer {
    dc: HDC,
    bitmap: HBITMAP,
    before: HGDIOBJ,
    pixels: *mut u32,
    width: i32,
    height: i32,
}

impl Buffer {
    fn new(width: i32, height: i32) -> Result<Buffer> {
        let header = picture_header(width, height);
        let mut pixels: *mut c_void = null_mut();
        // SAFETY: the header describes a valid picture; the handles are checked and owned here.
        unsafe {
            let dc = CreateCompatibleDC(None);
            let bitmap = CreateDIBSection(
                Some(dc),
                &raw const header,
                DIB_RGB_COLORS,
                &raw mut pixels,
                None,
                0,
            )?;
            let before = SelectObject(dc, bitmap.into());
            SetBkMode(dc, TRANSPARENT);
            Ok(Buffer {
                dc,
                bitmap,
                before,
                pixels: pixels.cast(),
                width,
                height,
            })
        }
    }

    /// All pixels, row by row. GDI collects its calls, so they are finished first.
    fn pixels(&mut self) -> &mut [u32] {
        let length = index(self.width) * index(self.height);
        // SAFETY: the buffer has `height` rows of `width` pixels, lives as long as `self`, and is
        // borrowed mutably; GdiFlush ends all drawing into it.
        unsafe {
            let _ = GdiFlush();
            std::slice::from_raw_parts_mut(self.pixels, length)
        }
    }

    /// The pixels of a rectangle that lies inside, one slice per row.
    fn rows(&mut self, area: Rect) -> impl Iterator<Item = (i32, &mut [u32])> {
        let width = index(self.width);
        let (from, to) = (index(area.left), index(area.right));
        let first = area.top;
        self.pixels()
            .chunks_mut(width)
            .skip(index(first))
            .take(index(area.height()))
            .map(move |row| &mut row[from..to])
            .zip(first..)
            .map(|(row, y)| (y, row))
    }
}

fn index(value: i32) -> usize {
    usize::try_from(value).unwrap_or(0)
}

impl Drop for Buffer {
    fn drop(&mut self) {
        // SAFETY: the handles were created in `new` and are not used afterwards.
        unsafe {
            SelectObject(self.dc, self.before);
            let _ = DeleteObject(self.bitmap.into());
            let _ = DeleteDC(self.dc);
        }
    }
}

/// Pictures that were drawn before, and where new ones come from.
struct Pictures {
    gallery: Gallery,
    known: Cache<Key, Rc<Picture>>,
}

impl Pictures {
    fn find(&mut self, key: &Key) -> Rc<Picture> {
        if let Some(picture) = self.known.get(key) {
            return Rc::clone(picture);
        }
        match self.gallery.find(key) {
            Found::Picture(picture) => {
                let picture = Rc::new(picture);
                self.known.put(*key, Rc::clone(&picture));
                picture
            }
            Found::Later(picture) => Rc::new(picture),
        }
    }
}

/// The font that is selected into the buffer.
type Chosen = Cell<Option<Style>>;

/// The buffer with everything that is needed to draw into it.
struct Sheet {
    buffer: Buffer,
    fonts: [HFONT; FONTS],
    pictures: Pictures,
    /// Position of the buffer in the window.
    origin: (i32, i32),
    limits: Rect,
    selected: Chosen,
}

pub struct Gdi {
    sheet: Sheet,
}

fn font(style: Style, dpi: i32) -> HFONT {
    let (height, semibold) = style.font();
    let family: PCWSTR = if style.is_display() {
        w!("Segoe UI Variable Display")
    } else {
        w!("Segoe UI Variable Text")
    };
    let weight = if semibold { FW_SEMIBOLD } else { FW_NORMAL };
    // SAFETY: the family name is static and NUL-terminated; GDI falls back to another font.
    unsafe {
        CreateFontW(
            -(height * dpi / DESIGN_DPI),
            0,
            0,
            0,
            i32::try_from(weight.0).unwrap_or(0),
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            0,
            family,
        )
    }
}

impl Sheet {
    fn select(&self, style: Style) {
        if self.selected.replace(Some(style)) != Some(style) {
            // SAFETY: the font belongs to this sheet and outlives its use in the buffer.
            unsafe { SelectObject(self.buffer.dc, self.fonts[style as usize].into()) };
        }
    }

    fn local(&self, rect: Rect) -> Rect {
        rect.moved(-self.origin.0, -self.origin.1)
    }

    fn widen(&mut self, width: i32) -> Result<()> {
        if self.buffer.width < width {
            self.buffer = Buffer::new(width, BAND)?;
            self.selected.set(None);
        }
        Ok(())
    }
}

fn new_sheet(dpi: i32, gallery: Gallery) -> Result<Sheet> {
    Ok(Sheet {
        buffer: Buffer::new(1, BAND)?,
        fonts: Style::ALL.map(|style| font(style, dpi)),
        pictures: Pictures {
            gallery,
            known: Cache::new(PICTURES),
        },
        origin: (0, 0),
        limits: Rect::default(),
        selected: Chosen::new(None),
    })
}

impl Gdi {
    pub fn new(dpi: i32, gallery: Gallery) -> Result<Gdi> {
        Ok(Gdi {
            sheet: new_sheet(dpi, gallery)?,
        })
    }

    /// Draws `area` through the buffer and copies every band to `target`.
    pub fn draw(&mut self, target: HDC, scene: &Scene, area: Rect) -> Result<()> {
        let sheet = &mut self.sheet;
        sheet.widen(area.width())?;
        let mut top = area.top;
        while top < area.bottom {
            let band = Rect::new(area.left, top, area.width(), BAND.min(area.bottom - top));
            sheet.origin = (band.left, band.top);
            sheet.clip(band);
            show(scene, band, sheet);
            let (width, height) = (band.width(), band.height());
            let source = Some(sheet.buffer.dc);
            // SAFETY: both device contexts are valid; the buffer holds at least this band.
            unsafe {
                BitBlt(
                    target, band.left, band.top, width, height, source, 0, 0, SRCCOPY,
                )?;
            }
            top += BAND;
        }
        Ok(())
    }
}

impl Drop for Sheet {
    fn drop(&mut self) {
        for font in self.fonts {
            // SAFETY: the font was created by this canvas; the buffer goes away right after.
            let _ = unsafe { DeleteObject(font.into()) };
        }
    }
}

impl Ruler for Gdi {
    fn width(&self, text: &str, style: Style) -> i32 {
        self.sheet.width(text, style)
    }
}

impl Ruler for Sheet {
    fn width(&self, text: &str, style: Style) -> i32 {
        self.select(style);
        let text: Vec<u16> = text.encode_utf16().collect();
        let mut size = SIZE::default();
        // SAFETY: the text and the out-pointer are valid locals.
        let _ = unsafe { GetTextExtentPoint32W(self.buffer.dc, &text, &raw mut size) };
        size.cx
    }
}

/// How much of a pixel a round corner covers; `distance` is from the middle of its circle.
fn inside(radius: f32, distance: f32) -> f32 {
    (radius - distance + 0.5).clamp(0.0, 1.0)
}

#[expect(
    clippy::cast_precision_loss,
    reason = "positions and radii are far below the limit of a float"
)]
fn float(value: i32) -> f32 {
    value as f32
}

/// Coverage of the pixel at `x`, `y` of a rectangle with round corners.
fn coverage(size: (i32, i32), radius: i32, ring: Option<i32>, x: i32, y: i32) -> f32 {
    let along = |at: i32, length: i32| {
        let from_edge = at.min(length - 1 - at);
        (float(radius) - float(from_edge) - 0.5).max(0.0)
    };
    let (dx, dy) = (along(x, size.0), along(y, size.1));
    let edge = x.min(y).min(size.0 - 1 - x).min(size.1 - 1 - y);
    let corner = dx > 0.0 && dy > 0.0;
    let distance = dx.hypot(dy);
    let outer = if corner {
        inside(float(radius), distance)
    } else {
        1.0
    };
    match ring {
        None => outer,
        Some(width) if corner => outer - inside(float(radius - width), distance),
        Some(width) if edge < width => 1.0,
        Some(_) => 0.0,
    }
}

/// The part of a row that has one color, and whether it is filled there. Between the corners that is
/// the whole row; a ring has only its two ends there.
fn middle(size: (i32, i32), radius: i32, ring: Option<i32>, y: i32) -> (Range<i32>, bool) {
    let is_between = (radius..size.1 - radius).contains(&y);
    let margin = match ring {
        Some(width) if is_between => width,
        None if is_between => 0,
        _ => radius,
    };
    let is_filled = ring.is_none_or(|width| y < width || y >= size.1 - width);
    (margin..size.0 - margin, is_filled)
}

/// Most pixels are covered completely or not at all, and need no calculation.
fn paint_over(under: u32, color: Color, alpha: f32) -> u32 {
    if alpha <= 0.0 {
        under
    } else if alpha >= 1.0 {
        color.0
    } else {
        blend(under, color, alpha)
    }
}

fn side(align: Align) -> DRAW_TEXT_FORMAT {
    match align {
        Align::Left => DT_LEFT,
        Align::Center => DT_CENTER,
        Align::Right => DT_RIGHT,
    }
}

impl Canvas for Sheet {
    fn fill(&mut self, rect: Rect, color: Color) {
        let rect = native_rect(self.local(rect));
        // SAFETY: the rectangle is a valid local; an empty text with ETO_OPAQUE fills it.
        unsafe {
            SetBkColor(self.buffer.dc, native(color));
            let _ = ExtTextOutW(
                self.buffer.dc,
                0,
                0,
                ETO_OPAQUE,
                Some(&raw const rect),
                PCWSTR::null(),
                0,
                None,
            );
        }
    }

    fn round(&mut self, rect: Rect, radius: i32, ring: Option<i32>, color: Color) {
        let visible = self.local(rect.intersect(self.limits));
        let local = self.local(rect);
        let size = (rect.width(), rect.height());
        if visible.is_empty() {
            return;
        }
        let left = visible.left - local.left;
        for (y, row) in self.buffer.rows(visible) {
            let y = y - local.top;
            let (middle, is_filled) = middle(size, radius, ring, y);
            for (x, pixel) in (left..).zip(row) {
                let alpha = if middle.contains(&x) {
                    f32::from(u8::from(is_filled))
                } else {
                    coverage(size, radius, ring, x, y)
                };
                *pixel = paint_over(*pixel, color, alpha);
            }
        }
    }

    fn text(&mut self, rect: Rect, text: &str, (style, color, align): TextLook) {
        self.select(style);
        let mut text: Vec<u16> = text.encode_utf16().collect();
        let mut rect = native_rect(self.local(rect));
        // SAFETY: text and rectangle are valid locals.
        unsafe {
            SetTextColor(self.buffer.dc, native(color));
            DrawTextW(
                self.buffer.dc,
                &mut text,
                &raw mut rect,
                side(align) | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS,
            );
        }
    }

    fn picture(&mut self, rect: Rect, key: &Key, faded: bool) {
        let picture = self.pictures.find(key);
        let visible = self.local(rect.intersect(self.limits));
        let local = self.local(rect);
        if visible.is_empty() {
            return;
        }
        for (y, row) in self.buffer.rows(visible) {
            let start = index(y - local.top) * picture.size + index(visible.left - local.left);
            let Some(pixels) = picture.pixels.get(start..start + row.len()) else {
                continue;
            };
            for (under, pixel) in row.iter_mut().zip(pixels) {
                let mixed = over(*under, *pixel);
                *under = if faded {
                    let before = Color(*under & 0x00FF_FFFF);
                    before.mix(Color(mixed & 0x00FF_FFFF), FADED).0
                } else {
                    mixed
                };
            }
        }
    }

    fn clip(&mut self, rect: Rect) {
        self.limits = rect;
        let local = self.local(rect);
        // SAFETY: the device context is valid; no region means no limit before the next call.
        unsafe {
            SelectClipRgn(self.buffer.dc, None);
            IntersectClipRect(
                self.buffer.dc,
                local.left,
                local.top,
                local.right,
                local.bottom,
            );
        }
    }
}

impl Painter for Gdi {
    fn paint(&mut self, _window: HWND, dc: HDC, scene: &Scene, dirty: Rect) -> Result<()> {
        self.draw(dc, scene, dirty)
    }

    fn snapshot(&mut self, scene: &Scene) -> Result<Snapshot> {
        let (width, height) = scene.size;
        let whole = Rect::new(0, 0, width, height);
        capture((width, height), |dc| self.draw(dc, scene, whole))
    }

    fn load_icon(&mut self) -> bool {
        self.sheet.pictures.gallery.load_one()
    }
}

fn copy(mut buffer: Buffer) -> Snapshot {
    let (width, height) = (buffer.width, buffer.height);
    let pixels = buffer.pixels().to_vec();
    Snapshot {
        width,
        height,
        pixels,
    }
}

/// A picture that another way of drawing fills through a device context.
pub fn capture(size: (i32, i32), draw: impl FnOnce(HDC) -> Result<()>) -> Result<Snapshot> {
    let buffer = Buffer::new(size.0, size.1)?;
    draw(buffer.dc)?;
    Ok(copy(buffer))
}

/// The pixel buffer of a text field needs the same font as the canvas.
pub fn body_font(dpi: i32) -> HFONT {
    font(Style::Body, dpi)
}

pub fn native_color(color: Color) -> COLORREF {
    native(color)
}

/// Text with its NUL, for calls that read until there.
pub fn terminated(text: &str) -> Vec<u16> {
    wide(text)
}
