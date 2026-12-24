// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The window: takes messages, changes the state, and draws it again.

use std::cell::RefCell;

use windows::core::{w, Result, BSTR, PCWSTR};
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DwmExtendFrameIntoClientArea, DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, ClientToScreen, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint, GetDC,
    InvalidateRect, ReleaseDC, ScreenToClient, SelectObject, SetBkColor, SetBkMode, SetTextColor,
    UpdateWindow, DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE, HBRUSH, HDC, HFONT, PAINTSTRUCT,
    TRANSPARENT,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Accessibility::{
    CAccPropServices, IAccPropServices, Name_Property_GUID, UiaRootObjectId,
};
use windows::Win32::UI::Controls::{EM_GETRECT, MARGINS, WM_MOUSELEAVE};
use windows::Win32::UI::HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, ReleaseCapture, SetCapture, SetFocus, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
    VIRTUAL_KEY, VK_CONTROL, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_HOME, VK_LEFT, VK_MENU,
    VK_NEXT, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
};
use windows::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetWindowRect, GetWindowTextLengthW, GetWindowTextW, IsZoomed, LoadCursorW, PostMessageW,
    PostQuitMessage, RegisterClassExW, SendMessageW, SetTimer, SetWindowPos, ShowWindow,
    TranslateMessage, CHILDID_SELF, CS_DBLCLKS, CW_USEDEFAULT, EN_CHANGE, EN_KILLFOCUS,
    EN_SETFOCUS, ES_AUTOHSCROLL, HMENU, HTCAPTION, HTCLIENT, HTTOP, IDC_ARROW, MINMAXINFO, MSG,
    NCCALCSIZE_PARAMS, OBJID_CLIENT, SM_CXPADDEDBORDER, SM_CYSIZEFRAME, SWP_FRAMECHANGED,
    SWP_NOACTIVATE, SWP_NOZORDER, SW_HIDE, SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE, SW_SHOWNOACTIVATE,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CHAR, WM_COMMAND, WM_CONTEXTMENU, WM_CTLCOLOREDIT,
    WM_DESTROY, WM_DPICHANGED, WM_DRAWITEM, WM_ERASEBKGND, WM_GETMINMAXINFO, WM_GETOBJECT,
    WM_KEYDOWN, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MEASUREITEM, WM_MENUCHAR,
    WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NCCALCSIZE, WM_NCHITTEST, WM_PAINT, WM_SETFONT,
    WM_SETTINGCHANGE, WM_SIZE, WM_SYSCHAR, WM_SYSKEYDOWN, WM_TIMER, WNDCLASSEXW, WS_CHILD,
    WS_CLIPCHILDREN, WS_OVERLAPPEDWINDOW,
};

use crate::access::{self, tell, unpack, Act, News, WM_ACT};
use crate::app::{App, Modifiers, APPS};
use crate::canvas::Painter;
use crate::cli::Maker;
use crate::command::{apply, Command, Entry};
use crate::frame::{compose, LEAST};
use crate::gdi::{body_font, native_color, Gdi};
use crate::geometry::Rect;
use crate::input::{Desk, Effect, Key};
use crate::list::{thumb, ROW};
use crate::look::{Look, Theme};
use crate::popup;
use crate::report::{clock_us, Report};
use crate::scene::{Id, Kind, Scene, DESIGN_DPI};
use crate::shared::{self, with, Shared};
use crate::theme::Palette;

const CLASS: PCWSTR = w!("WardenInterfaceLab");
const WM_ICON: u32 = WM_APP + 2;
const TIMER_END: usize = 1;
const TIMER_SCROLL: usize = 2;
/// Shortest time of a timer; about 64 steps per second.
const SCROLL_MS: u32 = 10;
const MS_PER_SECOND: u32 = 1000;
const WIDTH: i32 = 1180;
const HEIGHT: i32 = 740;
const WHEEL_STEP: i32 = 120;
const WHEEL_ROWS: i32 = 3;

/// What the program does while it is measured.
#[derive(Clone, Copy, Debug, Default)]
pub struct Plan {
    /// Ends after this many seconds; 0 waits for the user.
    pub seconds: u32,
    /// Scrolls the list up and down all the time.
    pub scrolls: bool,
}

struct Ui {
    field: HWND,
    maker: Maker,
    look: Look,
    palette: Palette,
    painter: Box<dyn Painter>,
    font: HFONT,
    /// Background of the text field.
    brush: HBRUSH,
    report: Report,
    down: bool,
    /// Distance between the pointer and the top of the thumb while it is dragged.
    drag: Option<i32>,
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
}

fn ui<R>(act: impl FnOnce(&mut Ui) -> R) -> Option<R> {
    UI.with(|ui| ui.try_borrow_mut().ok()?.as_mut().map(act))
}

fn low(value: isize) -> i32 {
    i32::from(i16::from_le_bytes([
        value.to_le_bytes()[0],
        value.to_le_bytes()[1],
    ]))
}

fn high(value: isize) -> i32 {
    i32::from(i16::from_le_bytes([
        value.to_le_bytes()[2],
        value.to_le_bytes()[3],
    ]))
}

fn client(window: HWND) -> (i32, i32) {
    let mut rect = RECT::default();
    // SAFETY: the window is valid and the rectangle is a valid local.
    let _ = unsafe { GetClientRect(window, &raw mut rect) };
    (rect.right, rect.bottom)
}

/// Lays the window out again and asks Windows for a paint of everything.
fn refresh(window: HWND) {
    arrange(window);
    // SAFETY: the window belongs to this thread.
    let _ = unsafe { InvalidateRect(Some(window), None, false) };
}

/// After scrolling, only the content that moved is drawn again.
fn refresh_content(window: HWND) {
    arrange(window);
    let area = with(|shared| native(shared.scene.viewport)).unwrap_or_default();
    // SAFETY: the window belongs to this thread; the rectangle is a valid local.
    let _ = unsafe { InvalidateRect(Some(window), Some(&raw const area), false) };
}

fn native(rect: Rect) -> RECT {
    RECT {
        left: rect.left,
        top: rect.top,
        right: rect.right,
        bottom: rect.bottom,
    }
}

fn arrange(window: HWND) {
    let place = ui(|ui| {
        with(|shared| {
            shared.scene = compose(
                &shared.app,
                client(window),
                shared.dpi,
                &ui.palette,
                &*ui.painter,
            );
            (ui.field, shared.scene.find)
        })
    })
    .flatten();
    if let Some((field, place)) = place {
        move_field(field, place);
    }
}

fn move_field(field: HWND, place: Rect) {
    let flags = SWP_NOZORDER | SWP_NOACTIVATE;
    // SAFETY: the field is a child of the window of this thread.
    unsafe {
        if place.is_empty() {
            let _ = ShowWindow(field, SW_HIDE);
        } else {
            let (left, top) = (place.left, place.top);
            let _ = SetWindowPos(field, None, left, top, place.width(), place.height(), flags);
            let _ = ShowWindow(field, SW_SHOWNOACTIVATE);
        }
    }
}

/// The parts of the state whose change a screen reader has to hear about.
fn outline(shared: &Shared) -> (Id, Vec<u16>, usize, crate::command::Mode) {
    (
        crate::input::focused(&shared.app),
        shared.app.order.clone(),
        shared.app.done.len(),
        shared.app.mode,
    )
}

/// Changes the state, then draws, tells, and does what is left to do.
fn update(window: HWND, change: impl FnOnce(&mut Desk) -> Option<Effect>) {
    let result = with(|shared| {
        let before = outline(shared);
        let Shared { app, scene, dpi } = shared;
        let effect = change(&mut Desk {
            app,
            scene,
            dpi: *dpi,
        });
        (before, outline(shared), effect)
    });
    let Some((before, after, effect)) = result else {
        return;
    };
    refresh(window);
    let mut news = Vec::new();
    if before.1 != after.1 {
        news.push(News::Rows);
    }
    if before.0 != after.0 {
        news.push(News::Focus(after.0));
        if after.0.kind == Kind::Row {
            news.push(News::Selected(after.0));
        }
    }
    if before.2 != after.2 {
        news.extend(with(said).flatten().map(News::Said));
    }
    tell(window, &news);
    if let Some(effect) = effect {
        perform(window, effect);
    }
}

/// The result of the last command in words.
fn said(shared: &mut Shared) -> Option<String> {
    let name = shared
        .app
        .chosen()
        .first()
        .map(|program| program.name.clone());
    Some(match (shared.app.done.last()?, name) {
        (Command::Allow | Command::AllowFor(_), Some(name)) => format!("{name} is allowed."),
        (Command::Block, Some(name)) => format!("{name} is blocked."),
        (Command::SetMode(mode), _) => format!("Protection: {}.", mode.text()),
        _ => return None,
    })
}

fn perform(window: HWND, effect: Effect) {
    let field = ui(|ui| ui.field);
    // SAFETY: all calls are for windows of this thread; no state is borrowed.
    unsafe {
        match effect {
            Effect::Menu { entries, below } => {
                let mut at = POINT {
                    x: below.left,
                    y: below.bottom,
                };
                let _ = ClientToScreen(window, &raw mut at);
                menu(window, &entries, at);
            }
            Effect::CloseWindow => {
                let _ = DestroyWindow(window);
            }
            Effect::Minimize => {
                let _ = ShowWindow(window, SW_MINIMIZE);
            }
            Effect::Maximize => {
                let zoomed = IsZoomed(window).as_bool();
                let _ = ShowWindow(window, if zoomed { SW_RESTORE } else { SW_MAXIMIZE });
            }
            Effect::FocusField => {
                let _ = SetFocus(field);
            }
            Effect::LeaveField => {
                let _ = SetFocus(Some(window));
            }
        }
    }
}

fn menu(window: HWND, entries: &[Entry], at: POINT) {
    let made = ui(|ui| {
        let canvas = Gdi::new(ui.look.dpi, ui.look.gallery()).ok()?;
        Some((canvas, ui.palette.clone(), ui.look.dpi))
    });
    let Some(look) = made.flatten() else {
        return;
    };
    if let Ok(Some(command)) = popup::track(window, entries, at, look) {
        update(window, |desk| {
            apply(command, desk.app);
            None
        });
    }
}

fn paint(window: HWND) {
    let mut paint = PAINTSTRUCT::default();
    // SAFETY: BeginPaint and EndPaint belong together; the structure is a valid local.
    let dc: HDC = unsafe { BeginPaint(window, &raw mut paint) };
    let dirty = Rect {
        left: paint.rcPaint.left,
        top: paint.rcPaint.top,
        right: paint.rcPaint.right,
        bottom: paint.rcPaint.bottom,
    };
    let missing = ui(|ui| {
        let started = clock_us();
        with(|shared| ui.painter.paint(window, dc, &shared.scene, dirty));
        let spent = u32::try_from(clock_us() - started).unwrap_or(u32::MAX);
        if ui.report.paints.is_empty() {
            ui.report.ready();
        }
        ui.report.paints.push(spent);
    });
    // SAFETY: as above; the message asks for the icons that this paint left out.
    unsafe {
        let _ = EndPaint(window, &raw const paint);
        if missing.is_some() {
            let _ = PostMessageW(Some(window), WM_ICON, WPARAM(0), LPARAM(0));
        }
    }
}

/// Loads the icons that are missing, a few at a time, so that input is not held up.
fn load_icons(window: HWND) {
    let started = clock_us();
    let mut loaded = false;
    while clock_us() - started < 8_000 && ui(|ui| ui.painter.load_icon()) == Some(true) {
        loaded = true;
    }
    if loaded {
        // SAFETY: the window belongs to this thread.
        let _ = unsafe { InvalidateRect(Some(window), None, false) };
    }
}

fn modifiers() -> Modifiers {
    // SAFETY: the call has no preconditions.
    let held = |key: VIRTUAL_KEY| unsafe { GetKeyState(i32::from(key.0)) } < 0;
    Modifiers {
        control: held(VK_CONTROL),
        shift: held(VK_SHIFT),
        alt: held(VK_MENU),
    }
}

/// A, B, and Enter, as characters.
const COMMAND_KEYS: [usize; 5] = [0x41, 0x42, 0x61, 0x62, 0x0D];

const KEYS: [(VIRTUAL_KEY, Key); 13] = [
    (VK_TAB, Key::Tab),
    (VK_RETURN, Key::Enter),
    (VK_SPACE, Key::Space),
    (VK_ESCAPE, Key::Escape),
    (VK_DELETE, Key::Delete),
    (VK_HOME, Key::Home),
    (VK_END, Key::End),
    (VK_PRIOR, Key::PageUp),
    (VK_NEXT, Key::PageDown),
    (VK_LEFT, Key::Left),
    (VK_RIGHT, Key::Right),
    (VK_UP, Key::Up),
    (VK_DOWN, Key::Down),
];

fn key_of(wparam: WPARAM) -> Option<Key> {
    let code = u16::try_from(wparam.0).ok()?;
    if let Some((_, key)) = KEYS.iter().find(|(known, _)| known.0 == code) {
        return Some(*key);
    }
    // Windows uses the capital letters as the numbers of their keys.
    let letter = char::from(u8::try_from(code).ok()?);
    letter.is_ascii_uppercase().then_some(Key::Letter(letter))
}

/// Handles a key; false leaves it to Windows.
fn press_key(window: HWND, wparam: WPARAM) -> bool {
    let held = modifiers();
    let Some(key) = key_of(wparam) else {
        return false;
    };
    let is_command = matches!(key, Key::Letter('A' | 'B') | Key::Enter);
    if held.alt && !is_command || matches!(key, Key::Letter(_)) && !(held.control || held.alt) {
        return false;
    }
    update(window, |desk| desk.key(key, held));
    true
}

/// Keys that leave the text field; false gives the key to the field.
fn field_key(window: HWND, wparam: WPARAM) -> bool {
    let held = modifiers();
    match key_of(wparam) {
        Some(key @ Key::Tab) => update(window, |desk| desk.key(key, held)),
        Some(Key::Down) => update(window, |desk| {
            desk.app.focus_shown = true;
            desk.focus(Id::GRID)
        }),
        Some(Key::Escape) => {
            let field = ui(|ui| ui.field).unwrap_or_default();
            // SAFETY: the field belongs to this thread; the text is static.
            let _ =
                unsafe { windows::Win32::UI::WindowsAndMessaging::SetWindowTextW(field, w!("")) };
        }
        _ => return false,
    }
    true
}

fn field_changed(window: HWND, code: u32) {
    match code {
        EN_CHANGE => {
            let field = ui(|ui| ui.field).unwrap_or_default();
            // SAFETY: the field belongs to this thread; the buffer is a valid local.
            let text = unsafe {
                let length = usize::try_from(GetWindowTextLengthW(field)).unwrap_or(0);
                let mut text = vec![0_u16; length + 1];
                let copied = GetWindowTextW(field, &mut text);
                String::from_utf16_lossy(&text[..usize::try_from(copied).unwrap_or(0)])
            };
            // The hint comes with an empty field and goes with the first letter.
            if text.chars().count() < 2 {
                // SAFETY: the field belongs to this thread.
                let _ = unsafe { InvalidateRect(Some(field), None, true) };
            }
            update(window, |desk| {
                desk.app.search(text);
                None
            });
        }
        EN_SETFOCUS | EN_KILLFOCUS => {
            with(|shared| {
                let inside = shared.app.focus.kind == Kind::Find;
                if code == EN_SETFOCUS {
                    shared.app.focus = Id::of(Kind::Find);
                } else if inside {
                    shared.app.focus = Id::GRID;
                }
            });
            refresh(window);
        }
        _ => {}
    }
}

/// The thumb of the scroll bar and how far the content can move.
fn bar(shared: &Shared) -> (Rect, i32) {
    let Scene {
        viewport,
        content_height,
        ..
    } = shared.scene;
    let width = 6 * shared.dpi / DESIGN_DPI;
    let thumb = thumb(viewport, content_height, shared.app.scroll, width);
    (thumb, (content_height - viewport.height()).max(0))
}

fn press(window: HWND, x: i32, y: i32) {
    // SAFETY: the window belongs to this thread.
    let _ = unsafe { SetFocus(Some(window)) };
    let grab = with(|shared| {
        let (thumb, _) = bar(shared);
        thumb.inset(-8, 0).contains(x, y).then_some(y - thumb.top)
    });
    if let Some(offset) = grab.flatten() {
        ui(|ui| ui.drag = Some(offset));
        // SAFETY: as above.
        unsafe { SetCapture(window) };
        return;
    }
    let held = modifiers();
    update(window, |desk| desk.press(x, y, held));
}

fn drag(window: HWND, y: i32, offset: i32) {
    with(|shared| {
        let (thumb, most) = bar(shared);
        let track = (shared.scene.viewport.height() - thumb.height()).max(1);
        let top = (y - offset - shared.scene.viewport.top).clamp(0, track);
        let scroll = i64::from(top) * i64::from(most) / i64::from(track);
        shared.app.scroll = i32::try_from(scroll).unwrap_or(0);
    });
    refresh_content(window);
}

fn hover(window: HWND, at: Option<(i32, i32)>) {
    if let (Some((_, y)), Some(offset)) = (at, ui(|ui| ui.drag).flatten()) {
        drag(window, y, offset);
        return;
    }
    let changed = with(|shared| {
        let part = at
            .and_then(|(x, y)| shared.scene.hit(x, y))
            .map(|part| part.id);
        std::mem::replace(&mut shared.app.hover, part) != part
    });
    if changed == Some(true) {
        refresh(window);
    }
    if at.is_some() {
        let mut request = TRACKMOUSEEVENT {
            cbSize: u32::try_from(size_of::<TRACKMOUSEEVENT>()).unwrap_or(0),
            dwFlags: TME_LEAVE,
            hwndTrack: window,
            dwHoverTime: 0,
        };
        // SAFETY: the structure is a valid local.
        let _ = unsafe { TrackMouseEvent(&raw mut request) };
    }
}

fn context_menu(window: HWND, lparam: LPARAM) {
    let (x, y) = (low(lparam.0), high(lparam.0));
    if (x, y) == (-1, -1) {
        update(window, |desk| {
            desk.app.focus_shown = true;
            desk.context_menu(crate::input::focused(desk.app))
        });
        return;
    }
    let mut at = POINT { x, y };
    // SAFETY: the window belongs to this thread and the point is a valid local.
    let _ = unsafe { ScreenToClient(window, &raw mut at) };
    let entries = with(|shared| {
        let id = shared.scene.hit(at.x, at.y)?.id;
        let Shared { app, scene, dpi } = shared;
        let mut desk = Desk {
            app,
            scene,
            dpi: *dpi,
        };
        match desk.context_menu(id)? {
            Effect::Menu { entries, .. } => Some(entries),
            _ => None,
        }
    });
    if let Some(entries) = entries.flatten() {
        refresh(window);
        menu(window, &entries, POINT { x, y });
    }
}

fn act(window: HWND, wparam: WPARAM, lparam: LPARAM) {
    let (Some(id), Some(act)) = (unpack(wparam.0), Act::from_number(lparam.0)) else {
        return;
    };
    update(window, |desk| {
        match act {
            Act::Focus | Act::Select if id.kind == Kind::Row => {
                desk.app.choose(id.index, Modifiers::default());
                desk.app.focus = Id::GRID;
                desk.reveal(id.index);
            }
            Act::Focus => return desk.focus(id),
            Act::Invoke | Act::Select => return desk.activate(id),
            Act::AddToSelection => {
                let control = Modifiers {
                    control: true,
                    ..Modifiers::default()
                };
                desk.app.choose(id.index, control);
            }
            Act::ScrollIntoView => desk.reveal(id.index),
        }
        None
    });
}

/// One step of the test that scrolls: down to the end, up again, and so on.
fn scroll_step(window: HWND) {
    ui(|ui| {
        with(|shared| {
            let row = ROW * shared.dpi / DESIGN_DPI;
            let Shared { app, scene, dpi } = shared;
            let before = app.scroll;
            let distance = if ui.down { row } else { -row };
            Desk {
                app,
                scene,
                dpi: *dpi,
            }
            .scroll_by(distance);
            if app.scroll == before {
                ui.down = !ui.down;
            }
        });
    });
    refresh_content(window);
    // SAFETY: the window belongs to this thread; the paint happens now and is measured.
    let _ = unsafe { UpdateWindow(window) };
}

fn wheel(window: HWND, wparam: WPARAM) {
    let turned = high(wparam.0.cast_signed());
    with(|shared| {
        let row = ROW * shared.dpi / DESIGN_DPI;
        let Shared { app, scene, dpi } = shared;
        let mut desk = Desk {
            app,
            scene,
            dpi: *dpi,
        };
        desk.scroll_by(-turned * WHEEL_ROWS * row / WHEEL_STEP);
    });
    refresh_content(window);
}

/// Height of the border at which the window can be resized.
fn border(window: HWND) -> i32 {
    // SAFETY: the window is valid; the calls only read settings.
    unsafe {
        let dpi = GetDpiForWindow(window);
        GetSystemMetricsForDpi(SM_CYSIZEFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi)
    }
}

/// Takes the title bar into the area that this program draws; the other borders stay.
fn frame_size(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // SAFETY: with a true `wparam`, the message carries this structure.
    unsafe {
        let top = (*(lparam.0 as *const NCCALCSIZE_PARAMS)).rgrc[0].top;
        let result = DefWindowProcW(window, message, wparam, lparam);
        let params = &mut *(lparam.0 as *mut NCCALCSIZE_PARAMS);
        params.rgrc[0].top = if IsZoomed(window).as_bool() {
            top + border(window)
        } else {
            top
        };
        result
    }
}

fn frame_hit(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // SAFETY: forwards the arguments of this call; the point is a valid local.
    let (result, at, zoomed) = unsafe {
        let mut at = POINT {
            x: low(lparam.0),
            y: high(lparam.0),
        };
        let result = DefWindowProcW(window, message, wparam, lparam);
        let _ = ScreenToClient(window, &raw mut at);
        (result, at, IsZoomed(window).as_bool())
    };
    if result.0 != isize::try_from(HTCLIENT).unwrap_or(0) {
        return result;
    }
    let title = with(|shared| {
        let height = crate::frame::TITLE_HEIGHT * shared.dpi / DESIGN_DPI;
        at.y < height && shared.scene.hit(at.x, at.y).is_none()
    });
    let code = if at.y < border(window) / 2 && !zoomed {
        HTTOP
    } else if title == Some(true) {
        HTCAPTION
    } else {
        HTCLIENT
    };
    LRESULT(isize::try_from(code).unwrap_or(0))
}

/// Another screen or another theme: everything that depends on them is made again.
fn renew(window: HWND, dpi: Option<i32>) {
    let fields = ui(|ui| {
        ui.look.dpi = dpi.unwrap_or(ui.look.dpi);
        ui.palette = ui.look.palette();
        if let Ok(painter) = (ui.maker)(ui.look.dpi, ui.look.gallery(), ui.look.software) {
            ui.painter = painter;
        }
        // SAFETY: font and brush belong to this window and are replaced at once.
        unsafe {
            let _ = DeleteObject(ui.brush.into());
            ui.brush = CreateSolidBrush(native_color(ui.palette.raised));
        }
        let old = std::mem::replace(&mut ui.font, body_font(ui.look.dpi));
        (ui.field, ui.font, old, ui.look.dpi)
    });
    if let Some((field, font, old, dpi)) = fields {
        with(|shared| shared.dpi = dpi);
        // SAFETY: the field gets the new font before the old one goes.
        unsafe {
            SendMessageW(
                field,
                WM_SETFONT,
                Some(WPARAM(font.0 as usize)),
                Some(LPARAM(1)),
            );
            let _ = DeleteObject(old.into());
        }
    }
    refresh(window);
}

fn end(report: &Report) {
    let paints = u64::try_from(report.paints.len()).unwrap_or(0);
    let (rows, done) =
        with(|shared| (shared.app.order.len(), shared.app.done.len())).unwrap_or_default();
    report.line(
        "end",
        &[
            ("rows", u64::try_from(rows).unwrap_or(0)),
            ("paints", paints),
            ("paint_us_p50", report.percentile(50)),
            ("paint_us_p95", report.percentile(95)),
            ("paint_us_max", report.percentile(100)),
            ("commands", u64::try_from(done).unwrap_or(0)),
        ],
    );
}

fn pointer(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) {
    let (x, y) = (low(lparam.0), high(lparam.0));
    match message {
        WM_LBUTTONDOWN => press(window, x, y),
        WM_LBUTTONDBLCLK => update(window, |desk| {
            let id = desk.scene.hit(x, y)?.id;
            matches!(id.kind, Kind::Row | Kind::Cell)
                .then(|| desk.activate(Id::at(Kind::Row, id.index)))
                .flatten()
        }),
        WM_LBUTTONUP => {
            if ui(|ui| ui.drag.take()).flatten().is_some() {
                // SAFETY: the capture was set when the thumb was grabbed.
                let _ = unsafe { ReleaseCapture() };
            }
        }
        WM_MOUSEMOVE => hover(window, Some((x, y))),
        WM_MOUSELEAVE => hover(window, None),
        _ => wheel(window, wparam),
    }
}

/// Colors of the text field.
fn field_colors(wparam: WPARAM) -> LRESULT {
    let brush = ui(|ui| {
        let dc = HDC(wparam.0 as *mut _);
        // SAFETY: Windows gives the device context of the field for this message.
        unsafe {
            SetTextColor(dc, native_color(ui.palette.text));
            let _: COLORREF = SetBkColor(dc, native_color(ui.palette.raised));
        }
        ui.brush.0 as isize
    });
    LRESULT(brush.unwrap_or(0))
}

fn timer(window: HWND, wparam: WPARAM) {
    if wparam.0 == TIMER_SCROLL {
        scroll_step(window);
    } else {
        // SAFETY: the window belongs to this thread.
        let _ = unsafe { DestroyWindow(window) };
    }
}

fn dpi_changed(window: HWND, wparam: WPARAM, lparam: LPARAM) {
    // SAFETY: the message carries the rectangle that Windows suggests.
    let place = unsafe { *(lparam.0 as *const RECT) };
    renew(window, i32::try_from(wparam.0 & 0xFFFF).ok());
    let (width, height) = (place.right - place.left, place.bottom - place.top);
    let flags = SWP_NOZORDER | SWP_NOACTIVATE;
    // SAFETY: the window belongs to this thread.
    let _ = unsafe { SetWindowPos(window, None, place.left, place.top, width, height, flags) };
}

fn least_size(lparam: LPARAM) {
    if let Some(dpi) = with(|shared| shared.dpi) {
        // SAFETY: the message carries this structure.
        let limits = unsafe { &mut *(lparam.0 as *mut MINMAXINFO) };
        limits.ptMinTrackSize = POINT {
            x: LEAST.0 * dpi / DESIGN_DPI,
            y: LEAST.1 * dpi / DESIGN_DPI,
        };
    }
}

fn closed(window: HWND) {
    access::release(window);
    ui(|ui| end(&ui.report));
    // SAFETY: called on the thread of the message loop.
    unsafe { PostQuitMessage(0) };
}

/// Messages that need an answer of their own; `None` leaves the message to `handle`.
fn answer(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> Option<LRESULT> {
    Some(match message {
        WM_NCCALCSIZE if wparam.0 != 0 => frame_size(window, message, wparam, lparam),
        WM_NCHITTEST => frame_hit(window, message, wparam, lparam),
        // Windows compares only the lower half of the number.
        WM_GETOBJECT if low(lparam.0) == UiaRootObjectId && high(lparam.0) < 0 => {
            access::answer(window, wparam, lparam)
        }
        WM_CTLCOLOREDIT => field_colors(wparam),
        WM_KEYDOWN | WM_SYSKEYDOWN if press_key(window, wparam) => LRESULT(0),
        WM_ERASEBKGND => LRESULT(1),
        _ => return answer_menu(message, wparam, lparam),
    })
}

fn answer_menu(message: u32, wparam: WPARAM, lparam: LPARAM) -> Option<LRESULT> {
    match message {
        WM_MENUCHAR => popup::letter(wparam, lparam),
        WM_MEASUREITEM => popup::measure(lparam).then_some(LRESULT(1)),
        WM_DRAWITEM => popup::draw(lparam).then_some(LRESULT(1)),
        // Keeps Windows from its signal sound for a key that was a command.
        WM_SYSCHAR if COMMAND_KEYS.contains(&wparam.0) => Some(LRESULT(0)),
        _ => None,
    }
}

/// Messages without an answer; false when Windows has to handle them.
fn handle(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> bool {
    match message {
        WM_PAINT => paint(window),
        WM_LBUTTONDOWN | WM_LBUTTONUP | WM_LBUTTONDBLCLK | WM_MOUSEMOVE | WM_MOUSELEAVE
        | WM_MOUSEWHEEL => pointer(window, message, wparam, lparam),
        WM_CONTEXTMENU => context_menu(window, lparam),
        WM_COMMAND => field_changed(window, high(wparam.0.cast_signed()).cast_unsigned()),
        WM_ICON => load_icons(window),
        WM_ACT => act(window, wparam, lparam),
        WM_TIMER => timer(window, wparam),
        _ => return handle_change(window, message, wparam, lparam),
    }
    true
}

/// Messages about the window itself and its surroundings.
fn handle_change(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> bool {
    match message {
        WM_SIZE => refresh(window),
        WM_DPICHANGED => dpi_changed(window, wparam, lparam),
        WM_GETMINMAXINFO => least_size(lparam),
        WM_SETTINGCHANGE if ui(|ui| ui.look.theme) == Some(Theme::System) => renew(window, None),
        WM_DESTROY => closed(window),
        _ => return false,
    }
    true
}

unsafe extern "system" fn procedure(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(result) = answer(window, message, wparam, lparam) {
        result
    } else if handle(window, message, wparam, lparam) {
        LRESULT(0)
    } else {
        // SAFETY: forwards the arguments of this call.
        unsafe { DefWindowProcW(window, message, wparam, lparam) }
    }
}

fn instance() -> Result<HINSTANCE> {
    // SAFETY: without a name, the call gives the handle of this program.
    Ok(unsafe { GetModuleHandleW(None)? }.into())
}

fn create(class: PCWSTR, title: PCWSTR, style: WINDOW_STYLE, parent: Option<HWND>) -> Result<HWND> {
    let size = if parent.is_some() {
        (0, 0, 0, 0)
    } else {
        (CW_USEDEFAULT, CW_USEDEFAULT, WIDTH, HEIGHT)
    };
    // SAFETY: the class exists; the texts are static.
    unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            title,
            style,
            size.0,
            size.1,
            size.2,
            size.3,
            parent,
            None::<HMENU>,
            Some(instance()?),
            None,
        )
    }
}

fn register() -> Result<()> {
    // SAFETY: name and procedure are static; the cursor is one of Windows.
    unsafe {
        let class = WNDCLASSEXW {
            cbSize: u32::try_from(size_of::<WNDCLASSEXW>()).unwrap_or(0),
            style: CS_DBLCLKS,
            lpfnWndProc: Some(procedure),
            hInstance: instance()?,
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            lpszClassName: CLASS,
            ..WNDCLASSEXW::default()
        };
        if RegisterClassExW(&raw const class) == 0 {
            return Err(windows::core::Error::from_thread());
        }
    }
    Ok(())
}

const HINT: &str = "Find in this list";

/// Draws the hint of the empty text field. Windows could do this too, but in a gray that is hard to
/// read in a dark theme (contrast 2.1, measured) and cannot be chosen.
fn paint_hint(field: HWND) {
    let look = ui(|ui| (ui.palette.muted, ui.font));
    let Some((color, font)) = look else {
        return;
    };
    let mut place = RECT::default();
    let mut text: Vec<u16> = HINT.encode_utf16().collect();
    // SAFETY: the field belongs to this thread; the device context is given back; the font outlives
    // its use.
    unsafe {
        SendMessageW(
            field,
            EM_GETRECT,
            None,
            Some(LPARAM(&raw mut place as isize)),
        );
        let dc = GetDC(Some(field));
        let before = SelectObject(dc, font.into());
        SetTextColor(dc, native_color(color));
        SetBkMode(dc, TRANSPARENT);
        DrawTextW(
            dc,
            &mut text,
            &raw mut place,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        SelectObject(dc, before);
        ReleaseDC(Some(field), dc);
    }
}

unsafe extern "system" fn field_procedure(
    field: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _id: usize,
    _data: usize,
) -> LRESULT {
    // SAFETY: forwards the arguments of this call.
    let result = unsafe { DefSubclassProc(field, message, wparam, lparam) };
    // SAFETY: the field belongs to this thread.
    if message == WM_PAINT && unsafe { GetWindowTextLengthW(field) } == 0 {
        paint_hint(field);
    }
    result
}

/// The text field, a control of Windows: it brings input methods and its own accessibility.
fn text_field(window: HWND, font: HFONT) -> Result<HWND> {
    let style = WS_CHILD | WINDOW_STYLE(ES_AUTOHSCROLL.cast_unsigned());
    let field = create(w!("EDIT"), w!(""), style, Some(window))?;
    // SAFETY: the field is valid; the name is copied.
    unsafe {
        SendMessageW(
            field,
            WM_SETFONT,
            Some(WPARAM(font.0 as usize)),
            Some(LPARAM(0)),
        );
        SetWindowSubclass(field, Some(field_procedure), 1, 0).ok()?;
        let names: IAccPropServices =
            CoCreateInstance(&CAccPropServices, None, CLSCTX_INPROC_SERVER)?;
        names.SetHwndPropStr(
            field,
            OBJID_CLIENT.0.cast_unsigned(),
            CHILDID_SELF,
            Name_Property_GUID,
            &BSTR::from(HINT),
        )?;
    }
    Ok(field)
}

/// The size in pixels of this screen, without moving the window.
fn resize(window: HWND, size: (i32, i32), dpi: i32) {
    let px = |value: i32| value * dpi / DESIGN_DPI;
    let mut place = RECT::default();
    let flags = SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED;
    // SAFETY: the window belongs to this thread; the rectangle is a valid local.
    unsafe {
        let _ = GetWindowRect(window, &raw mut place);
        let (left, top) = (place.left, place.top);
        let _ = SetWindowPos(window, None, left, top, px(size.0), px(size.1), flags);
    }
}

fn message_loop(window: HWND) {
    let mut message = MSG::default();
    // SAFETY: the message is a valid local; all calls stay on this thread.
    unsafe {
        while GetMessageW(&raw mut message, None, 0, 0).as_bool() {
            let is_field = ui(|ui| ui.field) == Some(message.hwnd);
            let is_key = message.message == WM_KEYDOWN;
            if is_field && is_key && field_key(window, message.wParam) {
                continue;
            }
            // Escape and Tab would only make the field sound.
            if is_field && message.message == WM_CHAR && matches!(message.wParam.0, 0x09 | 0x1B) {
                continue;
            }
            let _ = TranslateMessage(&raw const message);
            DispatchMessageW(&raw const message);
        }
    }
}

/// Shows the window without taking the focus from the program that has it, until it is closed.
pub fn run(maker: Maker, mut look: Look, app: App, plan: Plan, report: Report) -> Result<()> {
    // SAFETY: the thread uses COM only for the names of the text field and for the theme.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()? };
    register()?;
    let window = create(
        CLASS,
        w!("warden"),
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        None,
    )?;
    if look.dpi == 0 {
        // SAFETY: the window is valid.
        look.dpi = i32::try_from(unsafe { GetDpiForWindow(window) }).unwrap_or(DESIGN_DPI);
    }
    let palette = look.palette();
    let font = body_font(look.dpi);
    let dark = windows::core::BOOL::from(
        palette.background.contrast(palette.text) > 1.0
            && palette.text.channel(8) > palette.background.channel(8),
    );
    let edge = MARGINS {
        cyTopHeight: 1,
        ..MARGINS::default()
    };
    // SAFETY: the window belongs to this thread; the structures are valid locals.
    let brush = unsafe {
        DwmSetWindowAttribute(
            window,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const dark).cast(),
            u32::try_from(size_of::<windows::core::BOOL>()).unwrap_or(0),
        )?;
        DwmExtendFrameIntoClientArea(window, &raw const edge)?;
        CreateSolidBrush(native_color(palette.raised))
    };
    let dpi = look.dpi;
    let shows_field = app.view == APPS;
    shared::set(Shared {
        app,
        scene: Scene::default(),
        dpi,
    });
    let made = Ui {
        field: text_field(window, font)?,
        maker,
        painter: maker(dpi, look.gallery(), look.software)?,
        palette,
        look,
        font,
        brush,
        report,
        down: true,
        drag: None,
    };
    UI.with(|ui| ui.replace(Some(made)));
    resize(window, (WIDTH, HEIGHT), dpi);
    refresh(window);
    // SAFETY: as above.
    unsafe {
        let _ = ShowWindow(window, SW_SHOWNOACTIVATE);
        let _ = UpdateWindow(window);
        if plan.seconds > 0 {
            SetTimer(Some(window), TIMER_END, plan.seconds * MS_PER_SECOND, None);
        }
        if plan.scrolls && shows_field {
            SetTimer(Some(window), TIMER_SCROLL, SCROLL_MS, None);
        }
    }
    message_loop(window);
    // Everything of the drawing layer goes before the thread ends.
    UI.with(RefCell::take);
    Ok(())
}
