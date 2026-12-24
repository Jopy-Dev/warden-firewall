// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Drawing with Direct2D and DirectWrite, on the graphics card or in software.

use windows::core::{w, Interface, Result, PCWSTR};
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_IGNORE, D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_COLOR_F, D2D1_PIXEL_FORMAT,
    D2D_RECT_F, D2D_SIZE_U,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1Bitmap, ID2D1Factory, ID2D1HwndRenderTarget, ID2D1RenderTarget,
    ID2D1SolidColorBrush, D2D1_ANTIALIAS_MODE_ALIASED, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
    D2D1_BITMAP_PROPERTIES, D2D1_DRAW_TEXT_OPTIONS_CLIP, D2D1_FACTORY_TYPE_SINGLE_THREADED,
    D2D1_FEATURE_LEVEL_DEFAULT, D2D1_HWND_RENDER_TARGET_PROPERTIES, D2D1_PRESENT_OPTIONS_NONE,
    D2D1_RENDER_TARGET_PROPERTIES, D2D1_RENDER_TARGET_TYPE, D2D1_RENDER_TARGET_TYPE_DEFAULT,
    D2D1_RENDER_TARGET_TYPE_SOFTWARE, D2D1_RENDER_TARGET_USAGE_NONE, D2D1_ROUNDED_RECT,
};
use windows::Win32::Graphics::DirectWrite::{
    DWriteCreateFactory, IDWriteFactory, IDWriteTextFormat, DWRITE_FACTORY_TYPE_SHARED,
    DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_WEIGHT_NORMAL,
    DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_MEASURING_MODE_NATURAL, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
    DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_TEXT_ALIGNMENT_TRAILING,
    DWRITE_TEXT_METRICS, DWRITE_TRIMMING, DWRITE_TRIMMING_GRANULARITY_CHARACTER,
    DWRITE_WORD_WRAPPING_NO_WRAP,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Gdi::HDC;

use crate::canvas::{show, Canvas, Painter, Snapshot, TextLook};
use crate::gallery::{Cache, Found, Gallery};
use crate::gdi::capture;
use crate::geometry::Rect;
use crate::raster::Picture;
use crate::scene::{Align, Key, Ruler, Scene, Style, DESIGN_DPI};
use crate::theme::Color;

const PICTURES: usize = 160;
const FADED: f32 = 0.4;
/// Pixels of the design per inch, so that one unit of Direct2D is one pixel.
const PIXELS: f32 = 96.0;
const WIDEST: f32 = 10_000.0;

#[expect(
    clippy::cast_precision_loss,
    reason = "positions are far below the limit of a float"
)]
fn float(value: i32) -> f32 {
    value as f32
}

fn area(rect: Rect) -> D2D_RECT_F {
    D2D_RECT_F {
        left: float(rect.left),
        top: float(rect.top),
        right: float(rect.right),
        bottom: float(rect.bottom),
    }
}

fn ink(color: Color) -> D2D1_COLOR_F {
    let part = |shift| f32::from(color.channel(shift)) / 255.0;
    D2D1_COLOR_F {
        r: part(16),
        g: part(8),
        b: part(0),
        a: 1.0,
    }
}

/// A target with the resources that belong to it.
struct Surface {
    target: ID2D1RenderTarget,
    brush: ID2D1SolidColorBrush,
    pictures: Cache<Key, ID2D1Bitmap>,
    clipped: bool,
}

impl Surface {
    fn new(target: ID2D1RenderTarget) -> Result<Surface> {
        let black = ink(Color(0));
        // SAFETY: the target is valid and the color is a valid local.
        let brush = unsafe { target.CreateSolidColorBrush(&raw const black, None)? };
        Ok(Surface {
            target,
            brush,
            pictures: Cache::new(PICTURES),
            clipped: false,
        })
    }

    fn bitmap(&self, picture: &Picture) -> Result<ID2D1Bitmap> {
        let side = u32::try_from(picture.size).unwrap_or(0);
        let properties = D2D1_BITMAP_PROPERTIES {
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            },
            dpiX: PIXELS,
            dpiY: PIXELS,
        };
        // SAFETY: the picture has `side` rows of `side` pixels of four bytes.
        unsafe {
            self.target.CreateBitmap(
                D2D_SIZE_U {
                    width: side,
                    height: side,
                },
                Some(picture.pixels.as_ptr().cast()),
                side * 4,
                &raw const properties,
            )
        }
    }
}

pub struct Direct {
    factory: ID2D1Factory,
    write: IDWriteFactory,
    formats: [IDWriteTextFormat; Style::ALL.len()],
    gallery: Gallery,
    kind: D2D1_RENDER_TARGET_TYPE,
    window: Option<(ID2D1HwndRenderTarget, Surface)>,
}

fn format(write: &IDWriteFactory, style: Style, dpi: i32) -> Result<IDWriteTextFormat> {
    let (height, semibold) = style.font();
    let family: PCWSTR = if style.is_display() {
        w!("Segoe UI Variable Display")
    } else {
        w!("Segoe UI Variable Text")
    };
    let weight = if semibold {
        DWRITE_FONT_WEIGHT_SEMI_BOLD
    } else {
        DWRITE_FONT_WEIGHT_NORMAL
    };
    let trimming = DWRITE_TRIMMING {
        granularity: DWRITE_TRIMMING_GRANULARITY_CHARACTER,
        ..DWRITE_TRIMMING::default()
    };
    // SAFETY: names are static; the trimming is a valid local and is copied.
    unsafe {
        let format = write.CreateTextFormat(
            family,
            None,
            weight,
            DWRITE_FONT_STYLE_NORMAL,
            DWRITE_FONT_STRETCH_NORMAL,
            float(height * dpi / DESIGN_DPI),
            w!("en-us"),
        )?;
        format.SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP)?;
        format.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER)?;
        let sign = write.CreateEllipsisTrimmingSign(&format)?;
        format.SetTrimming(&raw const trimming, &sign)?;
        Ok(format)
    }
}

impl Direct {
    pub fn new(dpi: i32, gallery: Gallery, software: bool) -> Result<Direct> {
        // SAFETY: both factories are created for this thread.
        let (factory, write): (ID2D1Factory, IDWriteFactory) = unsafe {
            (
                D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)?,
                DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)?,
            )
        };
        let formats = [
            format(&write, Style::Caption, dpi)?,
            format(&write, Style::Body, dpi)?,
            format(&write, Style::Strong, dpi)?,
            format(&write, Style::Subtitle, dpi)?,
            format(&write, Style::Title, dpi)?,
        ];
        Ok(Direct {
            factory,
            write,
            formats,
            gallery,
            kind: if software {
                D2D1_RENDER_TARGET_TYPE_SOFTWARE
            } else {
                D2D1_RENDER_TARGET_TYPE_DEFAULT
            },
            window: None,
        })
    }

    fn properties(&self) -> D2D1_RENDER_TARGET_PROPERTIES {
        D2D1_RENDER_TARGET_PROPERTIES {
            r#type: self.kind,
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_IGNORE,
            },
            dpiX: PIXELS,
            dpiY: PIXELS,
            usage: D2D1_RENDER_TARGET_USAGE_NONE,
            minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
        }
    }

    /// The target of the window, new or with its new size.
    fn attach(&mut self, window: HWND, size: D2D_SIZE_U) -> Result<()> {
        if let Some((target, _)) = &self.window {
            // SAFETY: the target is valid; the sizes are valid locals.
            unsafe {
                if target.GetPixelSize() != size {
                    target.Resize(&raw const size)?;
                }
            }
            return Ok(());
        }
        let properties = self.properties();
        let place = D2D1_HWND_RENDER_TARGET_PROPERTIES {
            hwnd: window,
            pixelSize: size,
            presentOptions: D2D1_PRESENT_OPTIONS_NONE,
        };
        // SAFETY: the window belongs to this thread; both structures are valid locals.
        let target = unsafe {
            self.factory
                .CreateHwndRenderTarget(&raw const properties, &raw const place)?
        };
        let surface = Surface::new(target.cast()?)?;
        self.window = Some((target, surface));
        Ok(())
    }
}

/// Draws a scene and gives the surface back with the result.
fn draw(direct: &mut Direct, surface: Surface, scene: &Scene) -> (Surface, Result<()>) {
    let target = surface.target.clone();
    // SAFETY: the target is valid; every BeginDraw has its EndDraw below.
    unsafe { target.BeginDraw() };
    let whole = Rect::new(0, 0, scene.size.0, scene.size.1);
    let mut drawing = Drawing { direct, surface };
    show(scene, whole, &mut drawing);
    let mut surface = drawing.surface;
    // SAFETY: as above; the last clip is taken back before the end.
    let result = unsafe {
        if std::mem::take(&mut surface.clipped) {
            target.PopAxisAlignedClip();
        }
        target.EndDraw(None, None)
    };
    (surface, result)
}

impl Ruler for Direct {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the width of a line of text in pixels"
    )]
    fn width(&self, text: &str, style: Style) -> i32 {
        let text: Vec<u16> = text.encode_utf16().collect();
        let mut metrics = DWRITE_TEXT_METRICS::default();
        // SAFETY: the text and the out-pointer are valid locals.
        let result = unsafe {
            self.write
                .CreateTextLayout(&text, &self.formats[style as usize], WIDEST, WIDEST)
                .and_then(|layout| layout.GetMetrics(&raw mut metrics))
        };
        result.map_or(0, |()| {
            metrics.widthIncludingTrailingWhitespace.ceil() as i32
        })
    }
}

/// Draws into one surface with the formats and the gallery of the painter.
struct Drawing<'a> {
    direct: &'a mut Direct,
    surface: Surface,
}

impl Ruler for Drawing<'_> {
    fn width(&self, text: &str, style: Style) -> i32 {
        self.direct.width(text, style)
    }
}

impl Drawing<'_> {
    fn found(&mut self, key: &Key) -> Option<ID2D1Bitmap> {
        if let Some(bitmap) = self.surface.pictures.get(key) {
            return Some(bitmap.clone());
        }
        match self.direct.gallery.find(key) {
            Found::Picture(picture) => {
                let bitmap = self.surface.bitmap(&picture).ok()?;
                self.surface.pictures.put(*key, bitmap.clone());
                Some(bitmap)
            }
            Found::Later(picture) => self.surface.bitmap(&picture).ok(),
        }
    }
}

impl Canvas for Drawing<'_> {
    fn fill(&mut self, rect: Rect, color: Color) {
        let (place, color) = (area(rect), ink(color));
        let Surface {
            target, brush: pen, ..
        } = &self.surface;
        // SAFETY: called between BeginDraw and EndDraw with valid locals.
        unsafe {
            pen.SetColor(&raw const color);
            target.FillRectangle(&raw const place, pen);
        }
    }

    fn round(&mut self, rect: Rect, radius: i32, ring: Option<i32>, color: Color) {
        let Surface {
            target, brush: pen, ..
        } = &self.surface;
        let mut shape = D2D1_ROUNDED_RECT {
            rect: area(rect),
            radiusX: float(radius),
            radiusY: float(radius),
        };
        let color = ink(color);
        // SAFETY: called between BeginDraw and EndDraw with valid locals.
        unsafe {
            pen.SetColor(&raw const color);
            let Some(ring) = ring else {
                target.FillRoundedRectangle(&raw const shape, pen);
                return;
            };
            // The line lies on both sides of its path, so the path moves in by half of it.
            let half = float(ring) / 2.0;
            shape.rect.left += half;
            shape.rect.top += half;
            shape.rect.right -= half;
            shape.rect.bottom -= half;
            shape.radiusX = float(radius) - half;
            shape.radiusY = shape.radiusX;
            target.DrawRoundedRectangle(&raw const shape, pen, float(ring), None);
        }
    }

    fn text(&mut self, rect: Rect, text: &str, (style, color, align): TextLook) {
        let text: Vec<u16> = text.encode_utf16().collect();
        let format = &self.direct.formats[style as usize];
        let side = match align {
            Align::Left => DWRITE_TEXT_ALIGNMENT_LEADING,
            Align::Center => DWRITE_TEXT_ALIGNMENT_CENTER,
            Align::Right => DWRITE_TEXT_ALIGNMENT_TRAILING,
        };
        let (place, color) = (area(rect), ink(color));
        let Surface {
            target, brush: pen, ..
        } = &self.surface;
        // SAFETY: called between BeginDraw and EndDraw with valid locals.
        unsafe {
            let _ = format.SetTextAlignment(side);
            pen.SetColor(&raw const color);
            target.DrawText(
                &text,
                format,
                &raw const place,
                pen,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );
        }
    }

    fn picture(&mut self, rect: Rect, key: &Key, faded: bool) {
        let Some(bitmap) = self.found(key) else {
            return;
        };
        let place = area(rect);
        // SAFETY: called between BeginDraw and EndDraw with valid locals.
        unsafe {
            self.surface.target.DrawBitmap(
                &bitmap,
                Some(&raw const place),
                if faded { FADED } else { 1.0 },
                D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
                None,
            );
        }
    }

    fn clip(&mut self, rect: Rect) {
        let limits = area(rect);
        // SAFETY: every push has its pop: here for the clip before, in `draw` for the last one.
        unsafe {
            if self.surface.clipped {
                self.surface.target.PopAxisAlignedClip();
            }
            self.surface
                .target
                .PushAxisAlignedClip(&raw const limits, D2D1_ANTIALIAS_MODE_ALIASED);
        }
        self.surface.clipped = true;
    }
}

impl Painter for Direct {
    /// Direct2D draws the whole window each time; it keeps nothing of the last picture.
    fn paint(&mut self, window: HWND, _dc: HDC, scene: &Scene, _dirty: Rect) -> Result<()> {
        let pixels = |value: i32| u32::try_from(value).unwrap_or(0).max(1);
        let size = D2D_SIZE_U {
            width: pixels(scene.size.0),
            height: pixels(scene.size.1),
        };
        self.attach(window, size)?;
        let Some((target, surface)) = self.window.take() else {
            return Ok(());
        };
        let (surface, result) = draw(self, surface, scene);
        // After an error, such as a lost graphics card, the next paint starts with a new target.
        if result.is_ok() {
            self.window = Some((target, surface));
        }
        result
    }

    fn snapshot(&mut self, scene: &Scene) -> Result<Snapshot> {
        let properties = self.properties();
        let (width, height) = scene.size;
        capture((width, height), |dc| {
            let whole = RECT {
                left: 0,
                top: 0,
                right: width,
                bottom: height,
            };
            // SAFETY: the device context holds a picture of this size.
            let target = unsafe {
                let target = self.factory.CreateDCRenderTarget(&raw const properties)?;
                target.BindDC(dc, &raw const whole)?;
                target
            };
            draw(self, Surface::new(target.cast()?)?, scene).1
        })
    }

    fn load_icon(&mut self) -> bool {
        self.gallery.load_one()
    }
}
