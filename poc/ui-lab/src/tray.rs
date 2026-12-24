// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The tray program: the icon with its menu, and nothing else. A click starts the program with the
//! window, which ends when its window closes.

use std::cell::RefCell;
use std::process::{Child, Command as Program};

use windows::core::{w, Error, Result, PCWSTR};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::{CreateBitmap, DeleteObject};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{GetDpiForSystem, GetSystemMetricsForDpi};
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NIM_SETVERSION, NIN_SELECT, NOTIFYICONDATAW, NOTIFYICONDATAW_0,
    NOTIFYICON_VERSION_4, NOTIFY_ICON_MESSAGE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyWindow,
    DispatchMessageW, GetMessageW, PostMessageW, PostQuitMessage, RegisterClassExW,
    RegisterWindowMessageW, SetForegroundWindow, SetTimer, TranslateMessage, HICON, ICONINFO, MSG,
    SM_CXSMICON, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_DRAWITEM,
    WM_MEASUREITEM, WM_MENUCHAR, WM_NULL, WM_TIMER, WNDCLASSEXW,
};

use crate::app::App;
use crate::command::{apply, tray_menu, Command, Mode};
use crate::gallery::Found;
use crate::gdi::{terminated, Gdi};
use crate::look::Look;
use crate::popup;
use crate::raster::Picture;
use crate::report::Report;
use crate::scene::Key;
use crate::window::Plan;

const CLASS: PCWSTR = w!("WardenTrayLab");
const WM_TRAY: u32 = WM_APP + 3;
/// Enter or Space on the icon; the headers define it as `NIN_SELECT | NINF_KEY`.
const NIN_KEYSELECT: u32 = NIN_SELECT | 1;
const ICON_ID: u32 = 1;
const MS_PER_SECOND: u32 = 1000;

struct Tray {
    app: App,
    look: Look,
    icon: HICON,
    /// Options for the program with the window.
    options: Vec<String>,
    window_program: Option<Child>,
    /// Windows sends this message after its taskbar was restarted.
    taskbar_created: u32,
}

thread_local! {
    static TRAY: RefCell<Option<Tray>> = const { RefCell::new(None) };
}

fn tray<R>(act: impl FnOnce(&mut Tray) -> R) -> Option<R> {
    TRAY.with(|tray| tray.try_borrow_mut().ok()?.as_mut().map(act))
}

/// The mark for a mode as an icon of Windows.
fn icon(look: &Look, mode: Mode, size: i32) -> Result<HICON> {
    let palette = look.palette();
    let key = Key::Drawing {
        name: crate::frame::mark(mode, size >= 32),
        size: u16::try_from(size).unwrap_or(16),
        current: palette.text,
    };
    match look.gallery().find(&key) {
        Found::Picture(picture) | Found::Later(picture) => to_icon(&picture),
    }
}

/// Icons have straight alpha, the pictures of this program premultiplied one.
fn straight(pixel: u32) -> u32 {
    let alpha = (pixel >> 24).max(1);
    [16, 8, 0]
        .into_iter()
        .fold(pixel & 0xFF00_0000, |result, shift| {
            result | (((((pixel >> shift) & 0xFF) * 255 + alpha / 2) / alpha).min(255) << shift)
        })
}

pub fn to_icon(picture: &Picture) -> Result<HICON> {
    let side = i32::try_from(picture.size).unwrap_or(0);
    let pixels: Vec<u32> = picture
        .pixels
        .iter()
        .map(|pixel| straight(*pixel))
        .collect();
    // One bit per pixel, rows filled up to 16 bits. With an alpha channel, Windows does not use it.
    let mask = vec![0_u8; picture.size.div_ceil(16) * 2 * picture.size];
    // SAFETY: both buffers have the size that the calls name; the bitmaps are released after the
    // icon has copied them.
    unsafe {
        let color = CreateBitmap(side, side, 1, 32, Some(pixels.as_ptr().cast()));
        let mask = CreateBitmap(side, side, 1, 1, Some(mask.as_ptr().cast()));
        let info = ICONINFO {
            fIcon: true.into(),
            hbmMask: mask,
            hbmColor: color,
            ..ICONINFO::default()
        };
        let icon = CreateIconIndirect(&raw const info);
        let _ = DeleteObject(color.into());
        let _ = DeleteObject(mask.into());
        icon
    }
}

fn notify(window: HWND, message: NOTIFY_ICON_MESSAGE) -> bool {
    let text = tray(|tray| {
        let state = match tray.app.mode {
            Mode::On => "protection is on",
            Mode::Pause => "paused",
            Mode::Off => "off",
        };
        let new = tray.app.new_programs();
        (format!("warden: {state}, {new} new programs"), tray.icon)
    });
    let Some((text, icon)) = text else {
        return false;
    };
    let mut data = NOTIFYICONDATAW {
        cbSize: u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
        hWnd: window,
        uID: ICON_ID,
        uFlags: NIF_ICON | NIF_TIP | NIF_SHOWTIP | NIF_MESSAGE,
        uCallbackMessage: WM_TRAY,
        hIcon: icon,
        Anonymous: NOTIFYICONDATAW_0 {
            uVersion: NOTIFYICON_VERSION_4,
        },
        ..NOTIFYICONDATAW::default()
    };
    for (target, unit) in data.szTip.iter_mut().zip(terminated(&text)) {
        *target = unit;
    }
    // SAFETY: the structure is a valid local that names the icon of this program.
    unsafe { Shell_NotifyIconW(message, &raw const data) }.as_bool()
}

fn add(window: HWND) -> bool {
    notify(window, NIM_ADD) && notify(window, NIM_SETVERSION)
}

/// Starts the program with the window, unless it still runs.
fn open(view: &str) {
    tray(|tray| {
        let runs = tray
            .window_program
            .as_mut()
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)));
        if runs {
            return;
        }
        let program = std::env::current_exe().unwrap_or_default();
        tray.window_program = Program::new(program)
            .args(["ui", "--view", view])
            .args(&tray.options)
            .spawn()
            .ok();
    });
}

fn menu(window: HWND, at: POINT) {
    let parts = tray(|tray| {
        let palette = tray.look.palette();
        let canvas = Gdi::new(tray.look.dpi, tray.look.gallery()).ok()?;
        Some((tray_menu(&tray.app), (canvas, palette, tray.look.dpi)))
    });
    let Some((entries, look)) = parts.flatten() else {
        return;
    };
    // SAFETY: the window belongs to this thread. A menu of the taskbar closes on a click elsewhere only
    // when its window is in front, and needs the empty message after it, as the page of
    // TrackPopupMenuEx says.
    let chosen = unsafe {
        let _ = SetForegroundWindow(window);
        let chosen = popup::track(window, &entries, at, look);
        let _ = PostMessageW(Some(window), WM_NULL, WPARAM(0), LPARAM(0));
        chosen
    };
    if let Ok(Some(command)) = chosen {
        run_command(window, command);
    }
}

fn run_command(window: HWND, command: Command) {
    tray(|tray| apply(command, &mut tray.app));
    match command {
        Command::Quit => {
            // SAFETY: the window belongs to this thread.
            let _ = unsafe { DestroyWindow(window) };
        }
        Command::ShowView(_) | Command::Review => open("Apps"),
        Command::SetMode(mode) => {
            tray(|tray| {
                // SAFETY: the call only reads a setting.
                let size =
                    unsafe { GetSystemMetricsForDpi(SM_CXSMICON, tray.look.dpi.unsigned_abs()) };
                if let Ok(new) = icon(&tray.look, mode, size) {
                    let old = std::mem::replace(&mut tray.icon, new);
                    // SAFETY: the taskbar keeps a copy, and the program does not use it any more.
                    let _ = unsafe { DestroyIcon(old) };
                }
            });
            notify(window, NIM_MODIFY);
        }
        _ => {}
    }
}

fn on_icon(window: HWND, wparam: WPARAM, lparam: LPARAM) {
    let event = u32::try_from(lparam.0 & 0xFFFF).unwrap_or(0);
    let part = |shift: usize| {
        let bytes = (wparam.0 >> shift).to_le_bytes();
        i32::from(i16::from_le_bytes([bytes[0], bytes[1]]))
    };
    match event {
        NIN_SELECT | NIN_KEYSELECT => open("Apps"),
        WM_CONTEXTMENU => menu(
            window,
            POINT {
                x: part(0),
                y: part(16),
            },
        ),
        _ => {}
    }
}

unsafe extern "system" fn procedure(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_TRAY => on_icon(window, wparam, lparam),
        WM_MEASUREITEM if popup::measure(lparam) => return LRESULT(1),
        WM_DRAWITEM if popup::draw(lparam) => return LRESULT(1),
        WM_MENUCHAR => {
            if let Some(result) = popup::letter(wparam, lparam) {
                return result;
            }
        }
        WM_TIMER => {
            // SAFETY: the window belongs to this thread.
            let _ = unsafe { DestroyWindow(window) };
        }
        WM_DESTROY => {
            notify(window, NIM_DELETE);
            // SAFETY: called on the thread of the message loop.
            unsafe { PostQuitMessage(0) };
        }
        _ if tray(|tray| tray.taskbar_created) == Some(message) => {
            add(window);
        }
        // SAFETY: forwards the arguments of this call.
        _ => return unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
    LRESULT(0)
}

/// Shows the icon until the user quits or the time of the plan is over.
pub fn run(
    mut look: Look,
    app: App,
    options: Vec<String>,
    plan: Plan,
    report: &Report,
) -> Result<()> {
    // SAFETY: names and procedure are static, and all calls stay on this thread.
    let (window, taskbar_created) = unsafe {
        let instance = GetModuleHandleW(None)?.into();
        let class = WNDCLASSEXW {
            cbSize: u32::try_from(size_of::<WNDCLASSEXW>()).unwrap_or(0),
            lpfnWndProc: Some(procedure),
            hInstance: instance,
            lpszClassName: CLASS,
            ..WNDCLASSEXW::default()
        };
        if RegisterClassExW(&raw const class) == 0 {
            return Err(Error::from_thread());
        }
        if look.dpi == 0 {
            look.dpi = i32::try_from(GetDpiForSystem()).unwrap_or(96);
        }
        // Never shown; it receives what happens to the icon.
        let window = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            CLASS,
            w!("warden"),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            None,
            None,
            Some(instance),
            None,
        )?;
        (window, RegisterWindowMessageW(w!("TaskbarCreated")))
    };
    // SAFETY: the call only reads a setting.
    let size = unsafe { GetSystemMetricsForDpi(SM_CXSMICON, look.dpi.unsigned_abs()) };
    let made = Tray {
        icon: icon(&look, app.mode, size)?,
        app,
        look,
        options,
        window_program: None,
        taskbar_created,
    };
    TRAY.with(|tray| tray.replace(Some(made)));
    let shown = add(window);
    report.ready();
    let mut message = MSG::default();
    // SAFETY: the message is a valid local; all calls stay on this thread.
    unsafe {
        if plan.seconds > 0 {
            SetTimer(Some(window), 1, plan.seconds * MS_PER_SECOND, None);
        }
        while GetMessageW(&raw mut message, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&raw const message);
            DispatchMessageW(&raw const message);
        }
    }
    report.line("end", &[("tray", u64::from(shown))]);
    Ok(())
}

/// A file with the mark in the usual sizes, in the format that Windows uses for program icons.
pub fn icon_file(look: &Look, mode: Mode) -> Vec<u8> {
    const SIZES: [u16; 7] = [16, 20, 24, 32, 48, 64, 256];
    const DIRECTORY: usize = 6;
    const ENTRY: usize = 16;
    let palette = look.palette();
    let mut gallery = look.gallery();
    let mut header = Vec::from([0_u8, 0, 1, 0, 7, 0]);
    let mut images: Vec<u8> = Vec::new();
    for size in SIZES {
        let key = Key::Drawing {
            name: crate::frame::mark(mode, size >= 32),
            size,
            current: palette.text,
        };
        let (Found::Picture(picture) | Found::Later(picture)) = gallery.find(&key);
        let image = icon_image(&picture);
        // A size of 256 is written as 0.
        let side = size.to_le_bytes()[0];
        header.extend([side, side, 0, 0, 1, 0, 32, 0]);
        let at = DIRECTORY + ENTRY * SIZES.len() + images.len();
        for number in [image.len(), at] {
            header.extend(u32::try_from(number).unwrap_or(0).to_le_bytes());
        }
        images.extend(image);
    }
    header.extend(images);
    header
}

/// Header, pixels from bottom to top, and an empty mask.
fn icon_image(picture: &Picture) -> Vec<u8> {
    let side = u32::try_from(picture.size).unwrap_or(0);
    let mask = picture.size.div_ceil(32) * 4 * picture.size;
    let mut image = Vec::new();
    for number in [40, side, side * 2, 1 | (32 << 16), 0, 0, 0, 0, 0, 0] {
        image.extend(number.to_le_bytes());
    }
    for row in picture.pixels.chunks(picture.size.max(1)).rev() {
        for pixel in row {
            image.extend(straight(*pixel).to_le_bytes());
        }
    }
    image.extend(vec![0; mask]);
    image
}
