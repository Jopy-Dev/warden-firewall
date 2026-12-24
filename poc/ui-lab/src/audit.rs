// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Looks at a window of the prototypes from another process, through the interface that screen
//! readers use (UI Automation), and presses keys in it by message, so that it never needs the focus.
//!
//! ```text
//! ui-audit PROCESS-ID
//! ```
//! Prints one line per check: `pass` or `FAIL`, its name, and what was seen. Exit codes: 0 all
//! passed, 1 a check failed, 2 invalid arguments or no window.

#![allow(
    clippy::inline_always,
    clippy::ref_as_ptr,
    reason = "in the code that the macro `implement` generates"
)]

use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant};

use windows::core::{implement, Interface, Ref, Result, BOOL};
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationFocusChangedEventHandler,
    IUIAutomationFocusChangedEventHandler_Impl, IUIAutomationGridPattern,
    IUIAutomationInvokePattern, IUIAutomationScrollItemPattern, IUIAutomationSelectionItemPattern,
    IUIAutomationTablePattern, IUIAutomationTogglePattern, TreeScope_Children,
    TreeScope_Descendants, UIA_ButtonControlTypeId, UIA_ControlTypePropertyId,
    UIA_DataGridControlTypeId, UIA_DataItemControlTypeId, UIA_EditControlTypeId, UIA_GridPatternId,
    UIA_HasKeyboardFocusPropertyId, UIA_HeaderItemControlTypeId, UIA_InvokePatternId,
    UIA_ListControlTypeId, UIA_ListItemControlTypeId, UIA_MenuItemControlTypeId,
    UIA_NamePropertyId, UIA_ScrollItemPatternId, UIA_SelectionItemPatternId, UIA_TablePatternId,
    UIA_TextControlTypeId, UIA_TogglePatternId, UIA_CONTROLTYPE_ID, UIA_PROPERTY_ID,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    VIRTUAL_KEY, VK_DOWN, VK_END, VK_HOME, VK_SPACE, VK_TAB,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, GetWindowThreadProcessId, IsWindowVisible, PostMessageW,
    WM_CANCELMODE, WM_CONTEXTMENU, WM_KEYDOWN,
};

const PATIENCE: Duration = Duration::from_millis(1500);
const PAUSE: Duration = Duration::from_millis(20);
const ROWS: i32 = 300;
const FAR_ROW: i32 = 250;
const MENU: [&str; 11] = [
    "Details",
    "Allow",
    "Block",
    "Allow for a time",
    "Create rule",
    "Show connections",
    "Check a connection",
    "Open containing folder",
    "File properties",
    "Copy path",
    "Remove from the list",
];

/// Tells how many focus events arrived; the test reads the names from the elements themselves.
#[implement(IUIAutomationFocusChangedEventHandler)]
struct Listener {
    heard: Arc<Mutex<Vec<String>>>,
}

impl IUIAutomationFocusChangedEventHandler_Impl for Listener_Impl {
    fn HandleFocusChangedEvent(&self, sender: Ref<IUIAutomationElement>) -> Result<()> {
        // SAFETY: the element is valid during the call.
        let name = unsafe { sender.ok()?.CurrentName()? };
        if let Ok(mut heard) = self.heard.lock() {
            heard.push(name.to_string());
        }
        Ok(())
    }
}

struct Audit {
    automation: IUIAutomation,
    window: HWND,
    failed: usize,
}

struct Search {
    process: u32,
    class: &'static str,
    found: Option<HWND>,
}

unsafe extern "system" fn is_wanted(window: HWND, search: LPARAM) -> BOOL {
    // SAFETY: `find_window` passes its own structure and waits for the end of the enumeration.
    let search = unsafe { &mut *(search.0 as *mut Search) };
    let (mut process, mut name) = (0, [0_u16; 64]);
    // SAFETY: the out-pointers are valid locals.
    let length = unsafe {
        GetWindowThreadProcessId(window, Some(&raw mut process));
        GetClassNameW(window, &mut name)
    };
    let class = String::from_utf16_lossy(&name[..usize::try_from(length).unwrap_or(0)]);
    // SAFETY: the call only reads.
    let visible = unsafe { IsWindowVisible(window) }.as_bool();
    if process == search.process && class == search.class && visible {
        search.found = Some(window);
    }
    BOOL::from(search.found.is_none())
}

fn find_window(process: u32, class: &'static str) -> Option<HWND> {
    let mut search = Search {
        process,
        class,
        found: None,
    };
    // SAFETY: the structure outlives the call. Stopping early counts as an error, which is fine.
    let _ = unsafe { EnumWindows(Some(is_wanted), LPARAM(&raw mut search as isize)) };
    search.found
}

/// Tries until the answer is there or the patience is over.
fn wait_for<T>(mut get: impl FnMut() -> Option<T>) -> Option<T> {
    let end = Instant::now() + PATIENCE;
    loop {
        let value = get();
        if value.is_some() || Instant::now() > end {
            return value;
        }
        sleep(PAUSE);
    }
}

impl Audit {
    fn check(&mut self, name: &str, passed: bool, seen: impl std::fmt::Display) {
        println!("{} {name}: {seen}", if passed { "pass" } else { "FAIL" });
        self.failed += usize::from(!passed);
    }

    fn root(&self) -> Result<IUIAutomationElement> {
        // SAFETY: the window handle comes from Windows; a closed window gives an error.
        unsafe { self.automation.ElementFromHandle(self.window) }
    }

    fn all(&self, property: UIA_PROPERTY_ID, value: &VARIANT) -> Result<Vec<IUIAutomationElement>> {
        // SAFETY: all objects come from Windows and are valid.
        unsafe {
            let condition = self.automation.CreatePropertyCondition(property, value)?;
            let found = self.root()?.FindAll(TreeScope_Descendants, &condition)?;
            (0..found.Length()?)
                .map(|at| found.GetElement(at))
                .collect()
        }
    }

    fn of_type(&self, kind: UIA_CONTROLTYPE_ID) -> Result<Vec<IUIAutomationElement>> {
        self.all(UIA_ControlTypePropertyId, &VARIANT::from(kind.0))
    }

    fn named(&self, name: &str) -> Result<Option<IUIAutomationElement>> {
        let name = VARIANT::from(windows::core::BSTR::from(name));
        Ok(self.all(UIA_NamePropertyId, &name)?.into_iter().next())
    }

    fn focused(&self) -> Option<IUIAutomationElement> {
        let yes = VARIANT::from(true);
        self.all(UIA_HasKeyboardFocusPropertyId, &yes).ok()?.pop()
    }

    fn focus(&self) -> Option<String> {
        self.focused().as_ref().map(name_of)
    }

    fn is_on_row(&self) -> bool {
        // SAFETY: the element is valid.
        let kind = self
            .focused()
            .map(|element| unsafe { element.CurrentControlType() });
        matches!(kind, Some(Ok(kind)) if kind == UIA_DataItemControlTypeId)
    }

    fn press(&self, key: VIRTUAL_KEY) {
        let key = WPARAM(usize::from(key.0));
        // SAFETY: a key message to the window of the prototype.
        let _ = unsafe { PostMessageW(Some(self.window), WM_KEYDOWN, key, LPARAM(1)) };
        sleep(PAUSE * 2);
    }
}

fn name_of(element: &IUIAutomationElement) -> String {
    // SAFETY: the element is valid.
    unsafe { element.CurrentName() }.map_or_else(|_| String::new(), |name| name.to_string())
}

fn pattern<T: Interface>(
    element: &IUIAutomationElement,
    pattern: windows::Win32::UI::Accessibility::UIA_PATTERN_ID,
) -> Result<T> {
    // SAFETY: the element is valid; a missing pattern gives an error.
    unsafe { element.GetCurrentPattern(pattern)?.cast() }
}

/// Every element that matters has a name, and the text field is a real one.
fn names(audit: &mut Audit) -> Result<()> {
    let mut nameless = 0;
    let mut count = 0;
    for kind in [
        UIA_ButtonControlTypeId,
        UIA_ListItemControlTypeId,
        UIA_ListControlTypeId,
        UIA_HeaderItemControlTypeId,
        UIA_DataGridControlTypeId,
        UIA_EditControlTypeId,
    ] {
        let elements = audit.of_type(kind)?;
        count += elements.len();
        nameless += elements.iter().filter(|e| name_of(e).is_empty()).count();
    }
    let seen = format!("{count} controls, {nameless} without a name");
    audit.check("controls have names", count >= 30 && nameless == 0, seen);
    let field = audit.of_type(UIA_EditControlTypeId)?;
    let name = field.first().map(name_of).unwrap_or_default();
    audit.check("text field", name == "Find in this list", name);
    Ok(())
}

/// The list can be read as a table, also the rows that are not visible.
fn table(audit: &mut Audit) -> Result<()> {
    let grids = audit.of_type(UIA_DataGridControlTypeId)?;
    let Some(grid) = grids.first() else {
        audit.check("list", false, "there is none");
        return Ok(());
    };
    let cells: IUIAutomationGridPattern = pattern(grid, UIA_GridPatternId)?;
    let headers: IUIAutomationTablePattern = pattern(grid, UIA_TablePatternId)?;
    // SAFETY: all objects come from Windows and are valid.
    unsafe {
        let rows = cells.CurrentRowCount()?;
        let columns = cells.CurrentColumnCount()?;
        audit.check("rows", rows == ROWS, rows);
        let named = headers.GetCurrentColumnHeaders()?.Length()?;
        audit.check("columns", columns >= 4 && named == columns, columns);
        let cell = cells.GetItem(FAR_ROW, 0)?;
        let hidden = cell.CurrentIsOffscreen()?.as_bool();
        let name = name_of(&cell);
        audit.check("cell out of view", hidden && !name.is_empty(), &name);
        let walker = audit.automation.ControlViewWalker()?;
        let row = walker.GetParentElement(&cell)?;
        let scroll: IUIAutomationScrollItemPattern = pattern(&row, UIA_ScrollItemPatternId)?;
        scroll.ScrollIntoView()?;
        let place = row.CurrentBoundingRectangle()?;
        let shown = !row.CurrentIsOffscreen()?.as_bool() && place.bottom > place.top;
        audit.check("scroll into view", shown, name_of(&row));
        let choice: IUIAutomationSelectionItemPattern = pattern(&row, UIA_SelectionItemPatternId)?;
        choice.Select()?;
        let chosen = choice.CurrentIsSelected()?.as_bool();
        audit.check("select a row", chosen, format!("{} of {ROWS}", FAR_ROW + 1));
    }
    Ok(())
}

/// Buttons work without a pointer: a filter goes on and off, and a view opens and closes.
fn actions(audit: &mut Audit) -> Result<()> {
    let quick = audit
        .of_type(UIA_ButtonControlTypeId)?
        .into_iter()
        .find(|button| name_of(button).starts_with("Show only blocked"));
    let grids = audit.of_type(UIA_DataGridControlTypeId)?;
    if let (Some(quick), Some(grid)) = (quick, grids.first()) {
        let cells: IUIAutomationGridPattern = pattern(grid, UIA_GridPatternId)?;
        let toggle: IUIAutomationTogglePattern = pattern(&quick, UIA_TogglePatternId)?;
        // SAFETY: all objects come from Windows and are valid.
        let (fewer, all) = unsafe {
            toggle.Toggle()?;
            let fewer = cells.CurrentRowCount()?;
            toggle.Toggle()?;
            (fewer, cells.CurrentRowCount()?)
        };
        let passed = fewer > 0 && fewer < ROWS && all == ROWS;
        audit.check("filter", passed, format!("{fewer} rows, then {all}"));
    }
    for (view, sign) in [
        ("Overview", "Stopped connections per hour"),
        ("Apps, 3 new", "Apps"),
    ] {
        let Some(item) = audit.named(view)? else {
            audit.check("view", false, view);
            continue;
        };
        let button: IUIAutomationInvokePattern = pattern(&item, UIA_InvokePatternId)?;
        // SAFETY: the element is valid.
        unsafe { button.Invoke() }?;
        let opened = wait_for(|| audit.named(sign).ok().flatten());
        audit.check("view", opened.is_some(), view);
    }
    Ok(())
}

/// The Tab key walks through all groups, arrow keys through the rows, and a listener hears it.
fn keyboard(audit: &mut Audit) -> Result<()> {
    let heard: Arc<Mutex<Vec<String>>> = Arc::default();
    let listener: IUIAutomationFocusChangedEventHandler = Listener {
        heard: Arc::clone(&heard),
    }
    .into();
    // SAFETY: the listener lives until it is removed below.
    let result = unsafe {
        audit
            .automation
            .AddFocusChangedEventHandler(None, &listener)
    };
    result?;
    let mut stops: Vec<String> = Vec::new();
    for _ in 0..12 {
        audit.press(VK_TAB);
        let Some(name) = audit.focus() else {
            continue;
        };
        if stops.first() == Some(&name) {
            break;
        }
        stops.push(name);
    }
    audit.check("tab stops", stops.len() >= 7, stops.join(" > "));
    // Back to the list, whatever had the focus last.
    for _ in 0..12 {
        if audit.is_on_row() {
            break;
        }
        audit.press(VK_TAB);
    }
    audit.press(VK_HOME);
    audit.press(VK_DOWN);
    audit.press(VK_DOWN);
    let third = audit.focus().unwrap_or_default();
    audit.check("arrow keys", third.starts_with("Photo Importer"), &third);
    audit.press(VK_SPACE);
    let after = audit.focus().unwrap_or_default();
    let turned = after.starts_with("Photo Importer, Allowed");
    audit.check("space allows and blocks", turned, &after);
    audit.press(VK_SPACE);
    audit.press(VK_END);
    let last = audit.focus().unwrap_or_default();
    audit.check("end of the list", last != third && !last.is_empty(), &last);
    // SAFETY: the listener was added above.
    unsafe { audit.automation.RemoveFocusChangedEventHandler(&listener) }?;
    let heard = heard.lock().map(|names| names.clone()).unwrap_or_default();
    let told = heard.iter().any(|name| name.starts_with("Photo Importer"));
    let seen = format!("{} focus changes were told", heard.len());
    audit.check("focus events", told, seen);
    Ok(())
}

/// The menu of a row opens by key and has a name for every entry.
fn menu(audit: &mut Audit, process: u32) -> Result<()> {
    let at_focus = LPARAM(-1);
    // SAFETY: the message that Windows sends for the menu key.
    unsafe { PostMessageW(Some(audit.window), WM_CONTEXTMENU, WPARAM(0), at_focus)? };
    let Some(menu) = wait_for(|| find_window(process, "#32768")) else {
        audit.check("menu", false, "it did not open");
        return Ok(());
    };
    // SAFETY: all objects come from Windows and are valid.
    let names = unsafe {
        let kind = VARIANT::from(UIA_MenuItemControlTypeId.0);
        let condition = audit
            .automation
            .CreatePropertyCondition(UIA_ControlTypePropertyId, &kind)?;
        let element = audit.automation.ElementFromHandle(menu)?;
        let items = element.FindAll(TreeScope_Children, &condition)?;
        let names: Result<Vec<String>> = (0..items.Length()?)
            .map(|at| Ok(name_of(&items.GetElement(at)?)))
            .collect();
        PostMessageW(Some(audit.window), WM_CANCELMODE, WPARAM(0), LPARAM(0))?;
        names?
    };
    let missing: Vec<_> = MENU
        .iter()
        .filter(|name| !names.iter().any(|seen| seen == *name))
        .collect();
    let seen = format!("{} entries, missing {missing:?}", names.len());
    audit.check("menu", missing.is_empty(), seen);
    let closed = wait_for(|| find_window(process, "#32768").is_none().then_some(()));
    audit.check("menu closes", closed.is_some(), closed.is_some());
    Ok(())
}

fn audit(process: u32) -> Result<Option<usize>> {
    let Some(window) = wait_for(|| find_window(process, "WardenInterfaceLab")) else {
        return Ok(None);
    };
    // SAFETY: called once on this thread before any other use of COM.
    let automation = unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
        CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)?
    };
    let mut audit = Audit {
        automation,
        window,
        failed: 0,
    };
    names(&mut audit)?;
    table(&mut audit)?;
    actions(&mut audit)?;
    keyboard(&mut audit)?;
    menu(&mut audit, process)?;
    let texts = audit.of_type(UIA_TextControlTypeId)?.len();
    audit.check("texts", texts > 100, texts);
    Ok(Some(audit.failed))
}

pub fn run() {
    let process = std::env::args().nth(1).and_then(|id| id.parse().ok());
    let code = match process.map(audit) {
        Some(Ok(Some(0))) => 0,
        Some(Ok(Some(_))) => 1,
        Some(Err(error)) => {
            println!("FAIL error: {error}");
            1
        }
        Some(Ok(None)) | None => 2,
    };
    std::process::exit(code);
}
