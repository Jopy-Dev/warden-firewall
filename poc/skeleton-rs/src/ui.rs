// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The interface part: a tray icon that is always there, and a window with a virtual list.
//!
//! The window and its data exist only while it is open. The connection view replaces all rows once
//! per second and redraws the visible ones. Windows are shown without taking the focus.

use std::cell::{Cell, RefCell};
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use poc_win::{last_error, wide};
use windows_sys::core::{w, PCWSTR};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{DeleteObject, UpdateWindow, COLOR_WINDOW, HBRUSH, HFONT};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{
    LVIF_IMAGE, LVIF_TEXT, LVITEMW, LVM_REDRAWITEMS, LVM_SETITEMCOUNT, LVN_GETDISPINFOW, NMHDR,
    NMLVDISPINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetWindowRect, IsDialogMessageW, MoveWindow, PostQuitMessage, RegisterClassExW, SetTimer,
    ShowWindow, TranslateMessage, CW_USEDEFAULT, MSG, SW_SHOWNOACTIVATE, WM_DESTROY, WM_NOTIFY,
    WM_SIZE, WM_TIMER, WNDCLASSEXW, WNDPROC, WS_OVERLAPPEDWINDOW,
};

use crate::controls;
use crate::report::Report;
use crate::rows::{Rows, APP_COLUMNS, CONNECTION_COLUMNS};

const OWNER_CLASS: PCWSTR = w!("WardenSkeletonOwner");
const WINDOW_CLASS: PCWSTR = w!("WardenSkeletonWindow");
const TAB_TITLES: [&str; 3] = ["Applications", "Connections", "Events"];
const WINDOW_WIDTH: i32 = 1100;
const WINDOW_HEIGHT: i32 = 700;
const TAB_HEIGHT: i32 = 30;
const TIMER_END: usize = 1;
const TIMER_CLOSE: usize = 2;
const TIMER_REFRESH: usize = 3;
const REFRESH_MS: u32 = 1000;
/// In the `closed` view the window is open this long before it closes again.
const CLOSE_AFTER_MS: u32 = 2000;
const MS_PER_SECOND: u64 = 1000;

/// What the program shows while it is measured.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum View {
    /// Tray icon only; the window was never open.
    #[default]
    Tray,
    Apps,
    Connections,
    /// Tray icon only; the application list was open before.
    Closed,
}

impl View {
    pub fn from_name(name: &str) -> Option<View> {
        match name {
            "tray" => Some(View::Tray),
            "apps" => Some(View::Apps),
            "connections" => Some(View::Connections),
            "closed" => Some(View::Closed),
            _ => None,
        }
    }
}

/// Handles of the open window; all null while it is closed.
#[derive(Clone, Copy)]
struct Window {
    frame: HWND,
    tabs: HWND,
    list: HWND,
    status: HWND,
    font: HFONT,
}

impl Default for Window {
    fn default() -> Window {
        Window {
            frame: null_mut(),
            tabs: null_mut(),
            list: null_mut(),
            status: null_mut(),
            font: null_mut(),
        }
    }
}

#[derive(Default)]
struct State {
    window: Cell<Window>,
    rows: RefCell<Rows>,
    icon: Cell<i32>,
    refreshes: Cell<u32>,
    cells_drawn: Cell<u64>,
}

thread_local! {
    static STATE: State = State::default();
}

fn fill_item(state: &State, item: &mut LVITEMW) {
    if item.mask & LVIF_TEXT != 0 {
        let row = usize::try_from(item.iItem).unwrap_or(usize::MAX);
        let column = usize::try_from(item.iSubItem).unwrap_or(0);
        controls::copy_text(item, &state.rows.borrow().text(row, column));
        state.cells_drawn.set(state.cells_drawn.get() + 1);
    }
    if item.mask & LVIF_IMAGE != 0 {
        item.iImage = state.icon.get();
    }
}

fn on_notify(lparam: LPARAM) {
    // SAFETY: WM_NOTIFY carries a pointer to a structure that starts with NMHDR.
    let code = unsafe { (*(lparam as *const NMHDR)).code };
    if code == LVN_GETDISPINFOW {
        // SAFETY: this notification code means the structure is an NMLVDISPINFOW.
        let info = unsafe { &mut *(lparam as *mut NMLVDISPINFOW) };
        STATE.with(|state| fill_item(state, &mut info.item));
    }
}

fn layout(frame: HWND) {
    let window = STATE.with(|state| state.window.get());
    if window.list.is_null() {
        return;
    }
    let (mut client, mut status) = (RECT::default(), RECT::default());
    // SAFETY: all handles are children of `frame`; the rectangles are valid locals.
    unsafe {
        controls::send(window.status, WM_SIZE, 0, 0);
        GetClientRect(frame, &raw mut client);
        GetWindowRect(window.status, &raw mut status);
        let bottom = client.bottom - (status.bottom - status.top);
        MoveWindow(window.tabs, 0, 0, client.right, TAB_HEIGHT, 1);
        MoveWindow(
            window.list,
            0,
            TAB_HEIGHT,
            client.right,
            bottom - TAB_HEIGHT,
            1,
        );
    }
}

/// Replaces the connection rows and redraws the visible ones.
fn refresh() {
    let list = STATE.with(|state| {
        state.refreshes.set(state.refreshes.get() + 1);
        state.rows.replace(Rows::connections(state.refreshes.get()));
        state.window.get().list
    });
    let end_row = STATE
        .with(|state| state.rows.borrow().len())
        .saturating_sub(1);
    controls::send(
        list,
        LVM_REDRAWITEMS,
        0,
        LPARAM::try_from(end_row).unwrap_or(0),
    );
    // SAFETY: the list exists while the refresh timer of its window runs.
    unsafe { UpdateWindow(list) };
}

fn on_destroy() {
    STATE.with(|state| {
        let window = state.window.replace(Window::default());
        state.rows.replace(Rows::None);
        // SAFETY: the font was created for this window, whose controls are gone.
        unsafe { DeleteObject(window.font) };
    });
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_NOTIFY => on_notify(lparam),
        WM_SIZE => layout(window),
        WM_TIMER => refresh(),
        WM_DESTROY => on_destroy(),
        // SAFETY: forwards the arguments of this call.
        _ => return unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
    0
}

unsafe extern "system" fn owner_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match (message, wparam) {
        // SAFETY: called on the thread that owns the message loop and the window.
        (WM_TIMER, TIMER_END) => unsafe { PostQuitMessage(0) },
        (WM_TIMER, TIMER_CLOSE) => {
            let frame = STATE.with(|state| state.window.get().frame);
            if !frame.is_null() {
                // SAFETY: the frame belongs to this thread and is destroyed once.
                unsafe { DestroyWindow(frame) };
            }
        }
        // SAFETY: forwards the arguments of this call.
        _ => return unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
    0
}

fn register(class: PCWSTR, procedure: WNDPROC) -> Result<(), u32> {
    // SAFETY: a zeroed class with the fields below is valid; names and procedures are static.
    let atom = unsafe {
        let mut description: WNDCLASSEXW = zeroed();
        description.cbSize = u32::try_from(size_of::<WNDCLASSEXW>()).unwrap_or(0);
        description.lpfnWndProc = procedure;
        description.hInstance = GetModuleHandleW(null());
        description.hbrBackground = (COLOR_WINDOW + 1) as HBRUSH;
        description.lpszClassName = class;
        RegisterClassExW(&raw const description)
    };
    if atom == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

fn create_frame(class: PCWSTR, title: &str) -> Result<HWND, u32> {
    let title = wide(title);
    // SAFETY: the class is registered; the title is NUL-terminated.
    let window = unsafe {
        CreateWindowExW(
            0,
            class,
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            WINDOW_WIDTH,
            WINDOW_HEIGHT,
            null_mut(),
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

/// Opens the window with `rows` and draws it once.
fn open_window(rows: Rows) -> Result<(), u32> {
    let live = matches!(rows, Rows::Connections(_));
    let columns: &[&str] = if live {
        &CONNECTION_COLUMNS
    } else {
        &APP_COLUMNS
    };
    let count = rows.len();
    let frame = create_frame(WINDOW_CLASS, "warden skeleton")?;
    let font = controls::message_font();
    let (images, icon) = controls::program_icon();
    let window = Window {
        frame,
        tabs: controls::tabs(frame, font, &TAB_TITLES)?,
        list: controls::list(frame, font, images, columns)?,
        status: controls::status_bar(frame)?,
        font,
    };
    STATE.with(|state| {
        state.rows.replace(rows);
        state.icon.set(icon);
        state.window.set(window);
    });
    controls::send(window.list, LVM_SETITEMCOUNT, count, 0);
    layout(frame);
    // SAFETY: the frame and its list belong to this thread.
    unsafe {
        ShowWindow(frame, SW_SHOWNOACTIVATE);
        UpdateWindow(frame);
        UpdateWindow(window.list);
        if live {
            SetTimer(frame, TIMER_REFRESH, REFRESH_MS, None);
        }
    }
    Ok(())
}

fn message_loop() {
    // SAFETY: a zeroed MSG is valid; all calls stay on this thread.
    unsafe {
        let mut message: MSG = zeroed();
        while GetMessageW(&raw mut message, null_mut(), 0, 0) > 0 {
            let frame = STATE.with(|state| state.window.get().frame);
            if frame.is_null() || IsDialogMessageW(frame, &raw const message) == 0 {
                TranslateMessage(&raw const message);
                DispatchMessageW(&raw const message);
            }
        }
    }
}

/// Shows `view` for `seconds`, then writes the counters.
pub fn run(view: View, seconds: u64, report: &mut Report) -> Result<(), u32> {
    controls::initialize();
    register(OWNER_CLASS, Some(owner_proc))?;
    register(WINDOW_CLASS, Some(window_proc))?;
    // Never shown; it owns the tray icon and the timers.
    let owner = create_frame(OWNER_CLASS, "")?;
    let tray = controls::add_tray_icon(owner);
    match view {
        View::Tray => {}
        View::Apps | View::Closed => open_window(Rows::apps())?,
        View::Connections => open_window(Rows::connections(0))?,
    }
    let run_ms = u32::try_from(seconds * MS_PER_SECOND).unwrap_or(u32::MAX);
    // SAFETY: the owner window exists until the message loop has ended.
    unsafe {
        SetTimer(owner, TIMER_END, run_ms, None);
        if view == View::Closed {
            SetTimer(owner, TIMER_CLOSE, CLOSE_AFTER_MS, None);
        }
    }
    report.ready();
    message_loop();
    controls::remove_tray_icon(owner);
    STATE.with(|state| {
        report.line(
            "end",
            &[
                ("tray", u64::from(tray)),
                (
                    "rows",
                    u64::try_from(state.rows.borrow().len()).unwrap_or(0),
                ),
                ("refreshes", u64::from(state.refreshes.get())),
                ("cells_drawn", state.cells_drawn.get()),
            ],
        );
    });
    Ok(())
}
