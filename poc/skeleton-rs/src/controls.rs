// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Thin wrappers over the native controls the window uses.

use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use poc_win::{last_error, wide};
use windows_sys::core::PCWSTR;
use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{CreateFontIndirectW, HFONT};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, HIMAGELIST, ICC_BAR_CLASSES, ICC_LISTVIEW_CLASSES, ICC_TAB_CLASSES,
    INITCOMMONCONTROLSEX, LVCF_TEXT, LVCF_WIDTH, LVCOLUMNW, LVITEMW, LVM_INSERTCOLUMNW,
    LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETIMAGELIST, LVSIL_SMALL, LVS_EX_DOUBLEBUFFER,
    LVS_EX_FULLROWSELECT, LVS_OWNERDATA, LVS_REPORT, LVS_SHAREIMAGELISTS, LVS_SHOWSELALWAYS,
    STATUSCLASSNAMEW, TCIF_TEXT, TCITEMW, TCM_INSERTITEMW, WC_LISTVIEWW, WC_TABCONTROLW,
};
use windows_sys::Win32::UI::Shell::{
    SHGetFileInfoW, Shell_NotifyIconW, NIF_ICON, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    SHFILEINFOW, SHGFI_SMALLICON, SHGFI_SYSICONINDEX, SHGFI_USEFILEATTRIBUTES,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, LoadIconW, SendMessageW, SystemParametersInfoW, IDI_SHIELD, NONCLIENTMETRICSW,
    SPI_GETNONCLIENTMETRICS, WINDOW_STYLE, WM_SETFONT, WS_CHILD, WS_TABSTOP, WS_VISIBLE,
};

const COLUMN_WIDTH: i32 = 170;
const TRAY_ICON_ID: u32 = 1;

fn size_u32<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(u32::MAX)
}

pub fn send(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> isize {
    // SAFETY: callers pass a control of this program and arguments that match the message.
    unsafe { SendMessageW(window, message, wparam, lparam) }
}

/// Address of a value as a message parameter.
fn pointer<T>(value: &T) -> LPARAM {
    std::ptr::from_ref(value) as LPARAM
}

pub fn initialize() {
    let classes = INITCOMMONCONTROLSEX {
        dwSize: size_u32::<INITCOMMONCONTROLSEX>(),
        dwICC: ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES,
    };
    // SAFETY: the structure is valid and names existing classes.
    unsafe { InitCommonControlsEx(&raw const classes) };
}

fn child(parent: HWND, class: PCWSTR, style: WINDOW_STYLE) -> Result<HWND, u32> {
    // SAFETY: the class names are static; the parent is a window of this thread.
    let window = unsafe {
        CreateWindowExW(
            0,
            class,
            null(),
            WS_CHILD | WS_VISIBLE | style,
            0,
            0,
            0,
            0,
            parent,
            null_mut(),
            GetModuleHandleW(null()),
            null(),
        )
    };
    if window.is_null() {
        Err(last_error())
    } else {
        Ok(window)
    }
}

/// The font Windows uses in message boxes.
pub fn message_font() -> HFONT {
    // SAFETY: a zeroed structure with its size set is what the call expects.
    unsafe {
        let mut metrics: NONCLIENTMETRICSW = zeroed();
        metrics.cbSize = size_u32::<NONCLIENTMETRICSW>();
        SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            metrics.cbSize,
            (&raw mut metrics).cast(),
            0,
        );
        CreateFontIndirectW(&raw const metrics.lfMessageFont)
    }
}

pub fn tabs(parent: HWND, font: HFONT, titles: &[&str]) -> Result<HWND, u32> {
    let window = child(parent, WC_TABCONTROLW, WS_TABSTOP)?;
    send(window, WM_SETFONT, font as WPARAM, 0);
    for (index, title) in titles.iter().enumerate() {
        let mut text = wide(title);
        // SAFETY: a zeroed item with a mask is valid.
        let mut item: TCITEMW = unsafe { zeroed() };
        item.mask = TCIF_TEXT;
        item.pszText = text.as_mut_ptr();
        send(window, TCM_INSERTITEMW, index, pointer(&item));
    }
    Ok(window)
}

pub fn status_bar(parent: HWND) -> Result<HWND, u32> {
    child(parent, STATUSCLASSNAMEW, 0)
}

/// The system image list and the index of the generic program icon.
pub fn program_icon() -> (HIMAGELIST, i32) {
    let name = wide("program.exe");
    // SAFETY: with SHGFI_USEFILEATTRIBUTES the file need not exist; the structure is valid.
    unsafe {
        let mut info: SHFILEINFOW = zeroed();
        let list = SHGetFileInfoW(
            name.as_ptr(),
            FILE_ATTRIBUTE_NORMAL,
            &raw mut info,
            size_u32::<SHFILEINFOW>(),
            SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES,
        );
        (list.cast_signed(), info.iIcon)
    }
}

/// A list that asks for its content while drawing (`LVS_OWNERDATA`).
pub fn list(parent: HWND, font: HFONT, images: HIMAGELIST, columns: &[&str]) -> Result<HWND, u32> {
    let style = LVS_REPORT | LVS_OWNERDATA | LVS_SHOWSELALWAYS | LVS_SHAREIMAGELISTS;
    let window = child(parent, WC_LISTVIEWW, WS_TABSTOP | style)?;
    send(window, WM_SETFONT, font as WPARAM, 0);
    let extended = LVS_EX_DOUBLEBUFFER | LVS_EX_FULLROWSELECT;
    send(
        window,
        LVM_SETEXTENDEDLISTVIEWSTYLE,
        0,
        LPARAM::try_from(extended).unwrap_or(0),
    );
    send(window, LVM_SETIMAGELIST, LVSIL_SMALL as WPARAM, images);
    for (index, title) in columns.iter().enumerate() {
        let mut text = wide(title);
        // SAFETY: a zeroed column with a mask is valid.
        let mut column: LVCOLUMNW = unsafe { zeroed() };
        column.mask = LVCF_TEXT | LVCF_WIDTH;
        column.cx = COLUMN_WIDTH;
        column.pszText = text.as_mut_ptr();
        send(window, LVM_INSERTCOLUMNW, index, pointer(&column));
    }
    Ok(window)
}

/// Copies `text` into the buffer the list view provides, cut to its size.
pub fn copy_text(item: &mut LVITEMW, text: &str) {
    let capacity = usize::try_from(item.cchTextMax).unwrap_or(0);
    if capacity == 0 || item.pszText.is_null() {
        return;
    }
    // SAFETY: the list view provides `cchTextMax` writable UTF-16 units at `pszText`.
    let buffer = unsafe { std::slice::from_raw_parts_mut(item.pszText, capacity) };
    let mut length = 0;
    for unit in text.encode_utf16().take(capacity - 1) {
        buffer[length] = unit;
        length += 1;
    }
    buffer[length] = 0;
}

/// Adds the tray icon; false when no taskbar exists, as in session 0.
pub fn add_tray_icon(owner: HWND) -> bool {
    // SAFETY: a zeroed structure with size, owner, and flags is valid; the icon is a system icon.
    unsafe {
        let mut icon = notification(owner);
        icon.uFlags = NIF_ICON | NIF_TIP;
        icon.hIcon = LoadIconW(null_mut(), IDI_SHIELD);
        for (target, unit) in icon.szTip.iter_mut().zip(wide("warden skeleton")) {
            *target = unit;
        }
        Shell_NotifyIconW(NIM_ADD, &raw const icon) != 0
    }
}

pub fn remove_tray_icon(owner: HWND) {
    let icon = notification(owner);
    // SAFETY: the structure names the icon that `add_tray_icon` added.
    unsafe { Shell_NotifyIconW(NIM_DELETE, &raw const icon) };
}

fn notification(owner: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_u32::<NOTIFYICONDATAW>(),
        hWnd: owner,
        uID: TRAY_ICON_ID,
        ..NOTIFYICONDATAW::default()
    }
}
