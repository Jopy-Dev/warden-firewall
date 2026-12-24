// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Menus of Windows whose entries this program draws, so that they have the icons and the colors of
//! the design in both themes. Windows still opens, moves, and closes them, and handles their keys.

use std::cell::RefCell;

use windows::core::{Result, PWSTR};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::{CreateSolidBrush, DeleteObject, ExcludeClipRect, HBRUSH, HDC};
use windows::Win32::UI::Accessibility::{MSAAMENUINFO, MSAA_MENU_SIG};
use windows::Win32::UI::Controls::{DRAWITEMSTRUCT, MEASUREITEMSTRUCT, ODS_SELECTED, ODT_MENU};
use windows::Win32::UI::WindowsAndMessaging::{
    CreatePopupMenu, DestroyMenu, GetMenuItemCount, GetMenuItemInfoW, InsertMenuItemW, SetMenuInfo,
    TrackPopupMenuEx, HMENU, MENUINFO, MENUITEMINFOW, MFS_CHECKED, MFS_DEFAULT, MFS_DISABLED,
    MFT_OWNERDRAW, MFT_RADIOCHECK, MFT_SEPARATOR, MIIM_DATA, MIIM_FTYPE, MIIM_ID, MIIM_STATE,
    MIIM_SUBMENU, MIM_BACKGROUND, MNC_EXECUTE, TPM_RETURNCMD, TPM_RIGHTBUTTON,
};

use crate::command::{Command, Entry, Item};
use crate::gdi::{native_color, terminated, Gdi};
use crate::geometry::Rect;
use crate::scene::{Align, Pen, Ruler, Scene, Style};
use crate::theme::Palette;

const ROW: i32 = 30;
const SEPARATOR: i32 = 9;
const ICON: i32 = 16;
const TEXT: i32 = 38;
const CARET: i32 = 8;
const PADDING: i32 = 10;
const LEAST_WIDTH: i32 = 232;

/// What Windows hands back for each entry. The first member is how screen readers find its name.
#[repr(C)]
struct Data {
    spoken: MSAAMENUINFO,
    /// Holds the text that `spoken` points to.
    _name: Vec<u16>,
    entry: Entry,
}

/// Windows keeps the address of each `Data`, so each has its own box.
type Entries = Vec<Box<Data>>;

struct Open {
    canvas: Gdi,
    palette: Palette,
    dpi: i32,
    data: Entries,
}

thread_local! {
    static OPEN: RefCell<Option<Open>> = const { RefCell::new(None) };
}

fn size_u32<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(0)
}

fn data_of(entry: &Entry) -> Box<Data> {
    let text = match entry {
        Entry::Separator => "",
        Entry::Item(item) => &item.text,
    };
    let mut name = terminated(text);
    let length = u32::try_from(name.len() - 1).unwrap_or(0);
    // The text lives in its own allocation, so its address stays the same when the box moves.
    let pointer = PWSTR(name.as_mut_ptr());
    Box::new(Data {
        spoken: MSAAMENUINFO {
            dwMSAASignature: MSAA_MENU_SIG.cast_unsigned(),
            cchWText: length,
            pszWText: pointer,
        },
        _name: name,
        entry: entry.clone(),
    })
}

/// Builds a menu; the command of an entry is found through its place in `data`, from 1.
fn build(entries: &[Entry], background: HBRUSH, data: &mut Entries) -> Result<HMENU> {
    // SAFETY: the menu is owned by the caller; every structure is a valid local, and the data that
    // the entries point to is kept in `data` until the menu is gone.
    unsafe {
        let menu = CreatePopupMenu()?;
        let look = MENUINFO {
            cbSize: size_u32::<MENUINFO>(),
            fMask: MIM_BACKGROUND,
            hbrBack: background,
            ..MENUINFO::default()
        };
        SetMenuInfo(menu, &raw const look)?;
        for (place, entry) in entries.iter().enumerate() {
            let boxed = data_of(entry);
            let mut info = MENUITEMINFOW {
                cbSize: size_u32::<MENUITEMINFOW>(),
                fMask: MIIM_FTYPE | MIIM_DATA | MIIM_ID | MIIM_STATE,
                fType: MFT_OWNERDRAW,
                dwItemData: std::ptr::from_ref(boxed.as_ref()) as usize,
                ..MENUITEMINFOW::default()
            };
            data.push(boxed);
            info.wID = u32::try_from(data.len()).unwrap_or(0);
            match entry {
                Entry::Separator => info.fType |= MFT_SEPARATOR,
                Entry::Item(item) => describe(item, &mut info, background, data)?,
            }
            InsertMenuItemW(
                menu,
                u32::try_from(place).unwrap_or(0),
                true,
                &raw const info,
            )?;
        }
        Ok(menu)
    }
}

fn describe(
    item: &Item,
    info: &mut MENUITEMINFOW,
    background: HBRUSH,
    data: &mut Entries,
) -> Result<()> {
    if !item.enabled {
        info.fState |= MFS_DISABLED;
    }
    if item.is_default {
        info.fState |= MFS_DEFAULT;
    }
    if item.checked {
        info.fState |= MFS_CHECKED;
        info.fType |= MFT_RADIOCHECK;
    }
    if !item.items.is_empty() {
        info.fMask |= MIIM_SUBMENU;
        info.hSubMenu = build(&item.items, background, data)?;
    }
    Ok(())
}

/// Shows a menu and waits until it closes. Returns the chosen command.
pub fn track(
    window: HWND,
    entries: &[Entry],
    at: POINT,
    (canvas, palette, dpi): (Gdi, Palette, i32),
) -> Result<Option<Command>> {
    let mut data = Vec::new();
    // SAFETY: the brush and the menu are released below, after the menu has closed.
    let (background, menu) = unsafe {
        let background = CreateSolidBrush(native_color(palette.raised));
        (background, build(entries, background, &mut data)?)
    };
    OPEN.with(|open| {
        open.replace(Some(Open {
            canvas,
            palette,
            dpi,
            data,
        }))
    });
    // SAFETY: window and menu are valid.
    let chosen = unsafe {
        let flags = (TPM_RETURNCMD | TPM_RIGHTBUTTON).0;
        let chosen = TrackPopupMenuEx(menu, flags, at.x, at.y, window, None);
        let _ = DestroyMenu(menu);
        let _ = DeleteObject(background.into());
        chosen.0
    };
    let open = OPEN.with(RefCell::take);
    let place = usize::try_from(chosen)
        .ok()
        .and_then(|id| id.checked_sub(1));
    Ok(place.and_then(|place| match &open?.data.get(place)?.entry {
        Entry::Item(item) if item.items.is_empty() => Some(item.command),
        _ => None,
    }))
}

fn with_entry<R>(data: usize, act: impl FnOnce(&mut Open, &Entry) -> R) -> Option<R> {
    OPEN.with(|open| {
        let mut open = open.try_borrow_mut().ok()?;
        let open = open.as_mut()?;
        let entry = open
            .data
            .iter()
            .find(|known| std::ptr::from_ref(known.as_ref()) as usize == data)?
            .entry
            .clone();
        Some(act(open, &entry))
    })
}

/// Answers how large an entry is. False when the message is not about a menu.
pub fn measure(lparam: LPARAM) -> bool {
    // SAFETY: WM_MEASUREITEM carries a pointer to this structure.
    let request = unsafe { &mut *(lparam.0 as *mut MEASUREITEMSTRUCT) };
    if request.CtlType != ODT_MENU {
        return false;
    }
    with_entry(request.itemData, |open, entry| {
        let px = |value: i32| value * open.dpi / 96;
        let (width, height) = match entry {
            Entry::Separator => (0, px(SEPARATOR)),
            Entry::Item(item) => {
                let style = if item.is_default {
                    Style::Strong
                } else {
                    Style::Body
                };
                let text = open.canvas.width(&item.text, style);
                let key = open.canvas.width(item.shortcut, Style::Caption);
                (px(TEXT) + text + px(28) + key + px(PADDING), px(ROW))
            }
        };
        request.itemWidth = width.max(px(LEAST_WIDTH)).unsigned_abs();
        request.itemHeight = height.unsigned_abs();
    })
    .is_some()
}

/// Draws an entry. False when the message is not about a menu.
pub fn draw(lparam: LPARAM) -> bool {
    // SAFETY: WM_DRAWITEM carries a pointer to this structure.
    let request = unsafe { &*(lparam.0 as *const DRAWITEMSTRUCT) };
    if request.CtlType != ODT_MENU {
        return false;
    }
    let place = Rect {
        left: request.rcItem.left,
        top: request.rcItem.top,
        right: request.rcItem.right,
        bottom: request.rcItem.bottom,
    };
    let selected = request.itemState.0 & ODS_SELECTED.0 != 0;
    with_entry(request.itemData, |open, entry| {
        let scene = scene(open, entry, place, selected);
        paint(open, request.hDC, &scene, place);
    });
    true
}

fn paint(open: &mut Open, dc: HDC, scene: &Scene, place: Rect) {
    let _ = open.canvas.draw(dc, scene, place);
    // Windows would draw its own arrow for a submenu on top, in a color that does not fit.
    // SAFETY: the device context belongs to the menu and is valid during the message.
    unsafe { ExcludeClipRect(dc, place.left, place.top, place.right, place.bottom) };
}

fn scene(open: &Open, entry: &Entry, place: Rect, selected: bool) -> Scene {
    let palette = &open.palette;
    let mut pen = Pen {
        scene: Scene::default(),
        palette,
        ruler: &open.canvas,
        dpi: open.dpi,
    };
    pen.fill(place, palette.raised);
    match entry {
        Entry::Separator => {
            let line = place.inset(pen.px(8), place.height() / 2);
            pen.fill(
                Rect {
                    bottom: line.top + 1,
                    ..line
                },
                palette.line,
            );
        }
        Entry::Item(item) => row(&mut pen, item, place, selected),
    }
    pen.scene
}

fn row(pen: &mut Pen, item: &Item, place: Rect, selected: bool) {
    let palette = pen.palette;
    let mut color = if item.enabled {
        palette.text
    } else {
        palette.muted
    };
    if selected {
        let bar = place.inset(pen.px(4), 0);
        pen.framed(bar, 4, palette.accent_soft, palette.accent);
        color = palette.on_selected.unwrap_or(color);
    }
    let icon = place.square(pen.px(12), pen.px(ICON));
    pen.icon_state(icon, item.icon, color, !item.enabled);
    let style = if item.is_default || item.checked {
        Style::Strong
    } else {
        Style::Body
    };
    pen.text(place.after(pen.px(TEXT)), &item.text, style, color);
    let right = place.inset(pen.px(PADDING), 0);
    let muted = if selected {
        palette.on_selected.unwrap_or(palette.muted)
    } else {
        palette.muted
    };
    if !item.items.is_empty() {
        let at = place.width() - pen.px(PADDING + CARET);
        pen.icon(place, at, "next", CARET, color);
    } else if item.checked {
        pen.icon(
            place,
            place.width() - pen.px(PADDING + ICON),
            "tick",
            ICON,
            color,
        );
    }
    pen.aligned(right, item.shortcut, (Style::Caption, muted), Align::Right);
}

/// Chooses the entry that starts with a letter. Windows asks, because it does not know the texts.
pub fn letter(wparam: WPARAM, lparam: LPARAM) -> Option<LRESULT> {
    let typed = char::from_u32(u32::try_from(wparam.0 & 0xFFFF).ok()?)?;
    let menu = HMENU(lparam.0 as *mut _);
    // SAFETY: Windows sends the menu that is open.
    let count = unsafe { GetMenuItemCount(Some(menu)) };
    OPEN.with(|open| {
        let open = open.try_borrow().ok()?;
        let data = &open.as_ref()?.data;
        let place = (0..count).find(|place| {
            entry_at(menu, *place)
                .and_then(|index| data.get(index))
                .is_some_and(|data| starts_with(&data.entry, typed))
        })?;
        let action = isize::try_from(MNC_EXECUTE).ok()? << 16;
        Some(LRESULT(action | isize::try_from(place).ok()?))
    })
}

fn starts_with(entry: &Entry, typed: char) -> bool {
    match entry {
        Entry::Separator => false,
        Entry::Item(item) => {
            let first = item.text.chars().next();
            item.enabled && first.is_some_and(|first| first.eq_ignore_ascii_case(&typed))
        }
    }
}

/// Place in `data` of the entry at a position of a menu.
fn entry_at(menu: HMENU, place: i32) -> Option<usize> {
    let mut info = MENUITEMINFOW {
        cbSize: size_u32::<MENUITEMINFOW>(),
        fMask: MIIM_ID,
        ..MENUITEMINFOW::default()
    };
    // SAFETY: the menu is open and the structure is a valid local.
    unsafe { GetMenuItemInfoW(menu, u32::try_from(place).ok()?, true, &raw mut info) }.ok()?;
    usize::try_from(info.wID).ok()?.checked_sub(1)
}

/// A picture of a whole menu, for looking at it without opening it.
pub fn preview(entries: &[Entry], canvas: Gdi, palette: Palette, dpi: i32) -> Scene {
    let open = Open {
        canvas,
        palette,
        dpi,
        data: Vec::new(),
    };
    let px = |value: i32| value * dpi / 96;
    let mut whole = Scene::default();
    let mut y = px(4);
    let width = px(330);
    for (index, entry) in entries.iter().enumerate() {
        let height = px(if *entry == Entry::Separator {
            SEPARATOR
        } else {
            ROW
        });
        let place = Rect::new(0, y, width, height);
        whole
            .shapes
            .extend(scene(&open, entry, place, index == 3).shapes);
        y += height;
    }
    whole.size = (width, y + px(4));
    whole
}
