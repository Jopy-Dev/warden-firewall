// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The window for screen readers and other tools of accessibility (UI Automation).
//!
//! Every part of the scene is an element of its own. An element holds only the name of its part and
//! looks everything else up when it is asked, so nothing has to be kept up to date.

#![expect(
    non_upper_case_globals,
    reason = "constants of the Windows headers in patterns"
)]
#![allow(
    clippy::inline_always,
    clippy::ref_as_ptr,
    reason = "in the code that the macro `implement` generates"
)]

use std::ffi::c_void;

use windows::core::{implement, IUnknown, Interface, Result, BSTR};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::{ClientToScreen, ScreenToClient};
use windows::Win32::System::Com::SAFEARRAY;
use windows::Win32::System::Ole::{SafeArrayCreateVector, SafeArrayPutElement};
use windows::Win32::System::Variant::{VARIANT, VT_I4, VT_UNKNOWN};
use windows::Win32::UI::Accessibility::{
    HeadingLevel1, IGridItemProvider, IGridItemProvider_Impl, IGridProvider, IGridProvider_Impl,
    IInvokeProvider, IInvokeProvider_Impl, IRawElementProviderFragment,
    IRawElementProviderFragmentRoot, IRawElementProviderFragmentRoot_Impl,
    IRawElementProviderFragment_Impl, IRawElementProviderSimple, IRawElementProviderSimple_Impl,
    IScrollItemProvider, IScrollItemProvider_Impl, ISelectionItemProvider,
    ISelectionItemProvider_Impl, ISelectionProvider, ISelectionProvider_Impl, ITableItemProvider,
    ITableItemProvider_Impl, ITableProvider, ITableProvider_Impl, IToggleProvider,
    IToggleProvider_Impl, NavigateDirection, NavigateDirection_FirstChild,
    NavigateDirection_LastChild, NavigateDirection_NextSibling, NavigateDirection_Parent,
    NavigateDirection_PreviousSibling, NotificationKind_ActionCompleted,
    NotificationProcessing_MostRecent, ProviderOptions, ProviderOptions_ServerSideProvider,
    RowOrColumnMajor, RowOrColumnMajor_RowMajor, StructureChangeType_ChildrenInvalidated,
    ToggleState, ToggleState_Off, ToggleState_On, UIA_AcceleratorKeyPropertyId,
    UIA_AutomationFocusChangedEventId, UIA_AutomationIdPropertyId, UIA_ButtonControlTypeId,
    UIA_ControlTypePropertyId, UIA_DataGridControlTypeId, UIA_DataItemControlTypeId,
    UIA_GridItemPatternId, UIA_GridPatternId, UIA_GroupControlTypeId,
    UIA_HasKeyboardFocusPropertyId, UIA_HeaderItemControlTypeId, UIA_HeadingLevelPropertyId,
    UIA_InvokePatternId, UIA_IsEnabledPropertyId, UIA_IsKeyboardFocusablePropertyId,
    UIA_IsOffscreenPropertyId, UIA_ListControlTypeId, UIA_ListItemControlTypeId,
    UIA_NamePropertyId, UIA_PositionInSetPropertyId, UIA_RadioButtonControlTypeId,
    UIA_ScrollItemPatternId, UIA_SelectionItemPatternId, UIA_SelectionItem_ElementSelectedEventId,
    UIA_SelectionPatternId, UIA_SizeOfSetPropertyId, UIA_TableItemPatternId, UIA_TablePatternId,
    UIA_TextControlTypeId, UIA_TogglePatternId, UIA_ToolBarControlTypeId, UIA_WindowControlTypeId,
    UiaAppendRuntimeId, UiaClientsAreListening, UiaHostProviderFromHwnd, UiaRaiseAutomationEvent,
    UiaRaiseNotificationEvent, UiaRaiseStructureChangedEvent, UiaRect, UiaReturnRawElementProvider,
    UIA_CONTROLTYPE_ID, UIA_E_ELEMENTNOTAVAILABLE, UIA_PATTERN_ID, UIA_PROPERTY_ID,
};
use windows::Win32::UI::WindowsAndMessaging::{SendMessageW, WM_APP};

use crate::geometry::Rect;
use crate::input::focused;
use crate::scene::{Id, Kind, Part};
use crate::shared::{with, Shared};

/// A screen reader wants something done; the window does it on its own thread.
pub const WM_ACT: u32 = WM_APP + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Invoke = 0,
    Focus = 1,
    Select = 2,
    AddToSelection = 3,
    ScrollIntoView = 4,
}

impl Act {
    pub fn from_number(number: isize) -> Option<Act> {
        [
            Act::Invoke,
            Act::Focus,
            Act::Select,
            Act::AddToSelection,
            Act::ScrollIntoView,
        ]
        .into_iter()
        .find(|act| *act as isize == number)
    }
}

const KINDS: [Kind; 25] = [
    Kind::Window,
    Kind::Title,
    Kind::Search,
    Kind::Modes,
    Kind::Mode,
    Kind::Profile,
    Kind::Minimize,
    Kind::Maximize,
    Kind::Close,
    Kind::Views,
    Kind::View,
    Kind::Tools,
    Kind::Tool,
    Kind::Find,
    Kind::Quick,
    Kind::Grid,
    Kind::Header,
    Kind::Row,
    Kind::Cell,
    Kind::File,
    Kind::Status,
    Kind::Review,
    Kind::Wall,
    Kind::Brick,
    Kind::Fact,
];

/// An ID as one number, for a window message.
pub fn pack(id: Id) -> usize {
    (id.kind as usize) << 24 | usize::from(id.index) << 8 | usize::from(id.column)
}

pub fn unpack(number: usize) -> Option<Id> {
    Some(Id {
        kind: *KINDS.get(number >> 24)?,
        index: u16::try_from(number >> 8 & 0xFFFF).ok()?,
        column: u8::try_from(number & 0xFF).ok()?,
    })
}

fn gone() -> windows::core::Error {
    windows::core::Error::from_hresult(windows::core::HRESULT(
        UIA_E_ELEMENTNOTAVAILABLE.cast_signed(),
    ))
}

/// `Ok` with a null pointer: the answer "there is none".
fn none<T>() -> Result<T> {
    Err(windows::core::Error::empty())
}

#[implement(
    IRawElementProviderSimple,
    IRawElementProviderFragment,
    IRawElementProviderFragmentRoot,
    IInvokeProvider,
    IToggleProvider,
    ISelectionProvider,
    ISelectionItemProvider,
    IScrollItemProvider,
    IGridProvider,
    IGridItemProvider,
    ITableProvider,
    ITableItemProvider
)]
struct Element {
    /// The handle as a number, because the calls come from other threads.
    window: isize,
    id: Id,
}

impl Element {
    fn window(&self) -> HWND {
        HWND(self.window as *mut c_void)
    }

    fn other(&self, id: Id) -> Element {
        Element {
            window: self.window,
            id,
        }
    }

    fn part(&self) -> Result<Part> {
        with(|shared| shared.describe(self.id))
            .flatten()
            .ok_or_else(gone)
    }

    fn act(&self, act: Act) {
        let place = WPARAM(pack(self.id));
        // SAFETY: the window belongs to this process; the message carries only numbers.
        unsafe {
            SendMessageW(
                self.window(),
                WM_ACT,
                Some(place),
                Some(LPARAM(act as isize)),
            )
        };
    }

    fn array(&self, ids: &[Id]) -> Result<*mut SAFEARRAY> {
        let count = u32::try_from(ids.len()).unwrap_or(0);
        // SAFETY: the array has `count` places for interface pointers and takes its own reference
        // of each; the caller owns the array.
        unsafe {
            let array = SafeArrayCreateVector(VT_UNKNOWN, 0, count);
            for (place, id) in (0_i32..).zip(ids) {
                let provider: IRawElementProviderSimple = self.other(*id).into();
                SafeArrayPutElement(array, &raw const place, provider.as_raw())?;
            }
            Ok(array)
        }
    }
}

/// The role of each kind that is not a button.
const ROLES: [(Kind, UIA_CONTROLTYPE_ID); 16] = [
    (Kind::Window, UIA_WindowControlTypeId),
    (Kind::Modes, UIA_GroupControlTypeId),
    (Kind::Mode, UIA_RadioButtonControlTypeId),
    (Kind::Views, UIA_ListControlTypeId),
    (Kind::Wall, UIA_ListControlTypeId),
    (Kind::View, UIA_ListItemControlTypeId),
    (Kind::Brick, UIA_ListItemControlTypeId),
    (Kind::Tools, UIA_ToolBarControlTypeId),
    (Kind::Grid, UIA_DataGridControlTypeId),
    (Kind::Header, UIA_HeaderItemControlTypeId),
    (Kind::Row, UIA_DataItemControlTypeId),
    (Kind::Title, UIA_TextControlTypeId),
    (Kind::Status, UIA_TextControlTypeId),
    (Kind::Fact, UIA_TextControlTypeId),
    (Kind::Cell, UIA_TextControlTypeId),
    (Kind::Find, UIA_TextControlTypeId),
];

fn role(kind: Kind) -> UIA_CONTROLTYPE_ID {
    let role = ROLES.iter().find(|(known, _)| *known == kind);
    role.map_or(UIA_ButtonControlTypeId, |(_, role)| *role)
}

/// What can be done with each kind, besides pressing a button.
const PATTERNS: [(UIA_PATTERN_ID, &[Kind]); 9] = [
    (UIA_InvokePatternId, &[Kind::View, Kind::Header, Kind::Row]),
    (UIA_TogglePatternId, &[Kind::Quick]),
    (
        UIA_SelectionItemPatternId,
        &[Kind::Mode, Kind::View, Kind::Row],
    ),
    (
        UIA_SelectionPatternId,
        &[Kind::Grid, Kind::Modes, Kind::Views],
    ),
    (UIA_ScrollItemPatternId, &[Kind::Row]),
    (UIA_GridPatternId, &[Kind::Grid]),
    (UIA_TablePatternId, &[Kind::Grid]),
    (UIA_GridItemPatternId, &[Kind::Cell]),
    (UIA_TableItemPatternId, &[Kind::Cell]),
];

fn supports(kind: Kind, pattern: UIA_PATTERN_ID) -> bool {
    let is_button = role(kind) == UIA_ButtonControlTypeId && kind != Kind::Quick;
    let listed = PATTERNS
        .iter()
        .any(|(known, kinds)| *known == pattern && kinds.contains(&kind));
    listed || is_button && pattern == UIA_InvokePatternId
}

fn can_focus(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Search
            | Kind::Mode
            | Kind::Profile
            | Kind::View
            | Kind::Tool
            | Kind::Quick
            | Kind::Row
            | Kind::File
            | Kind::Review
            | Kind::Brick
    )
}

/// Place among the rows or bricks of the same group, from 1, and how many there are.
fn place(shared: &Shared, id: Id) -> Option<(usize, usize)> {
    if !matches!(id.kind, Kind::Row | Kind::View | Kind::Mode | Kind::Brick) {
        return None;
    }
    let mut group = shared.children(id.parent());
    group.retain(|other| other.kind == id.kind);
    let at = group.iter().position(|other| *other == id)?;
    Some((at + 1, group.len()))
}

fn text(value: &str) -> VARIANT {
    VARIANT::from(BSTR::from(value))
}

/// The properties that are texts.
fn words(part: &Part, property: UIA_PROPERTY_ID) -> Option<VARIANT> {
    let Id {
        kind,
        index,
        column,
    } = part.id;
    match property {
        UIA_NamePropertyId => Some(text(&part.name)),
        UIA_AutomationIdPropertyId => Some(text(&format!("{kind:?}-{index}-{column}"))),
        UIA_AcceleratorKeyPropertyId if !part.shortcut.is_empty() => Some(text(part.shortcut)),
        _ => None,
    }
}

/// The properties that say what a part can do and what it is right now.
fn state(part: &Part, property: UIA_PROPERTY_ID) -> Option<VARIANT> {
    let value = match property {
        UIA_IsEnabledPropertyId => part.enabled,
        UIA_IsKeyboardFocusablePropertyId => can_focus(part.id.kind) && part.enabled,
        UIA_HasKeyboardFocusPropertyId => {
            with(|shared| focused(&shared.app) == part.id) == Some(true)
        }
        UIA_IsOffscreenPropertyId => part.rect.is_empty(),
        UIA_HeadingLevelPropertyId if part.id.kind == Kind::Title => {
            return Some(VARIANT::from(HeadingLevel1.0));
        }
        _ => return None,
    };
    Some(VARIANT::from(value))
}

/// "3 of 300", in two properties.
fn order(id: Id, property: UIA_PROPERTY_ID) -> Option<VARIANT> {
    let wants_place = property == UIA_PositionInSetPropertyId;
    if !wants_place && property != UIA_SizeOfSetPropertyId {
        return None;
    }
    let (at, count) = with(|shared| place(shared, id)).flatten()?;
    Some(number(if wants_place { at } else { count }))
}

fn number(value: usize) -> VARIANT {
    VARIANT::from(i32::try_from(value).unwrap_or(i32::MAX))
}

impl IRawElementProviderSimple_Impl for Element_Impl {
    fn ProviderOptions(&self) -> Result<ProviderOptions> {
        Ok(ProviderOptions_ServerSideProvider)
    }

    fn GetPatternProvider(&self, pattern: UIA_PATTERN_ID) -> Result<IUnknown> {
        if supports(self.id.kind, pattern) {
            let provider: IRawElementProviderSimple = self.other(self.id).into();
            provider.cast()
        } else {
            none()
        }
    }

    fn GetPropertyValue(&self, property: UIA_PROPERTY_ID) -> Result<VARIANT> {
        let kind = self.id.kind;
        if property == UIA_ControlTypePropertyId {
            return Ok(VARIANT::from(role(kind).0));
        }
        if kind == Kind::Window {
            return Ok(if property == UIA_NamePropertyId {
                text("warden")
            } else {
                VARIANT::default()
            });
        }
        let part = self.part()?;
        Ok(words(&part, property)
            .or_else(|| state(&part, property))
            .or_else(|| order(self.id, property))
            .unwrap_or_default())
    }

    fn HostRawElementProvider(&self) -> Result<IRawElementProviderSimple> {
        if self.id == Id::WINDOW {
            // SAFETY: the window belongs to this process.
            unsafe { UiaHostProviderFromHwnd(self.window()) }
        } else {
            none()
        }
    }
}

/// The part that follows from another one in a direction.
fn neighbor(shared: &Shared, id: Id, direction: NavigateDirection) -> Option<Id> {
    match direction {
        NavigateDirection_FirstChild => shared.children(id).first().copied(),
        NavigateDirection_LastChild => shared.children(id).last().copied(),
        // Windows itself knows what is around the window.
        _ if id == Id::WINDOW => None,
        NavigateDirection_Parent => Some(id.parent()),
        NavigateDirection_NextSibling | NavigateDirection_PreviousSibling => {
            let siblings = shared.children(id.parent());
            let at = siblings.iter().position(|other| *other == id)?;
            let next = if direction == NavigateDirection_NextSibling {
                at.checked_add(1)
            } else {
                at.checked_sub(1)
            };
            siblings.get(next?).copied()
        }
        _ => None,
    }
}

impl IRawElementProviderFragment_Impl for Element_Impl {
    fn Navigate(&self, direction: NavigateDirection) -> Result<IRawElementProviderFragment> {
        match with(|shared| neighbor(shared, self.id, direction)).flatten() {
            Some(id) => Ok(self.other(id).into()),
            None => none(),
        }
    }

    fn GetRuntimeId(&self) -> Result<*mut SAFEARRAY> {
        if self.id == Id::WINDOW {
            return Ok(std::ptr::null_mut());
        }
        let numbers = [
            UiaAppendRuntimeId.cast_signed(),
            self.id.kind as i32,
            i32::from(self.id.index),
            i32::from(self.id.column),
        ];
        // SAFETY: the array has four places for numbers; the caller owns it.
        unsafe {
            let array = SafeArrayCreateVector(VT_I4, 0, 4);
            for (place, number) in (0_i32..).zip(&numbers) {
                SafeArrayPutElement(array, &raw const place, std::ptr::from_ref(number).cast())?;
            }
            Ok(array)
        }
    }

    fn BoundingRectangle(&self) -> Result<UiaRect> {
        if self.id == Id::WINDOW {
            return Ok(UiaRect::default());
        }
        Ok(on_screen(self.window(), self.part()?.rect))
    }

    fn GetEmbeddedFragmentRoots(&self) -> Result<*mut SAFEARRAY> {
        Ok(std::ptr::null_mut())
    }

    fn SetFocus(&self) -> Result<()> {
        self.act(Act::Focus);
        Ok(())
    }

    fn FragmentRoot(&self) -> Result<IRawElementProviderFragmentRoot> {
        Ok(self.other(Id::WINDOW).into())
    }
}

fn on_screen(window: HWND, rect: Rect) -> UiaRect {
    if rect.is_empty() {
        return UiaRect::default();
    }
    let mut corner = POINT {
        x: rect.left,
        y: rect.top,
    };
    // SAFETY: the window belongs to this process and the point is a valid local.
    let _ = unsafe { ClientToScreen(window, &raw mut corner) };
    UiaRect {
        left: f64::from(corner.x),
        top: f64::from(corner.y),
        width: f64::from(rect.width()),
        height: f64::from(rect.height()),
    }
}

impl IRawElementProviderFragmentRoot_Impl for Element_Impl {
    #[expect(clippy::cast_possible_truncation, reason = "positions on a screen")]
    fn ElementProviderFromPoint(&self, x: f64, y: f64) -> Result<IRawElementProviderFragment> {
        let mut point = POINT {
            x: x as i32,
            y: y as i32,
        };
        // SAFETY: the window belongs to this process and the point is a valid local.
        let _ = unsafe { ScreenToClient(self.window(), &raw mut point) };
        let hit = with(|shared| shared.scene.hit(point.x, point.y).map(|part| part.id));
        match hit.flatten() {
            Some(id) => Ok(self.other(id).into()),
            None => none(),
        }
    }

    fn GetFocus(&self) -> Result<IRawElementProviderFragment> {
        match with(|shared| focused(&shared.app)) {
            Some(id) if can_focus(id.kind) => Ok(self.other(id).into()),
            _ => none(),
        }
    }
}

impl IInvokeProvider_Impl for Element_Impl {
    fn Invoke(&self) -> Result<()> {
        self.part()?;
        self.act(Act::Invoke);
        Ok(())
    }
}

impl IToggleProvider_Impl for Element_Impl {
    fn Toggle(&self) -> Result<()> {
        self.act(Act::Invoke);
        Ok(())
    }

    fn ToggleState(&self) -> Result<ToggleState> {
        Ok(if self.part()?.chosen == Some(true) {
            ToggleState_On
        } else {
            ToggleState_Off
        })
    }
}

impl ISelectionProvider_Impl for Element_Impl {
    fn GetSelection(&self) -> Result<*mut SAFEARRAY> {
        let chosen = with(|shared| {
            let mut children = shared.children(self.id);
            children.retain(|id| {
                shared
                    .describe(*id)
                    .is_some_and(|part| part.chosen == Some(true))
            });
            children
        });
        self.array(&chosen.unwrap_or_default())
    }

    fn CanSelectMultiple(&self) -> Result<windows::core::BOOL> {
        Ok((self.id.kind == Kind::Grid).into())
    }

    fn IsSelectionRequired(&self) -> Result<windows::core::BOOL> {
        Ok((self.id.kind != Kind::Grid).into())
    }
}

impl ISelectionItemProvider_Impl for Element_Impl {
    fn Select(&self) -> Result<()> {
        self.act(Act::Select);
        Ok(())
    }

    fn AddToSelection(&self) -> Result<()> {
        self.act(Act::AddToSelection);
        Ok(())
    }

    fn RemoveFromSelection(&self) -> Result<()> {
        if self.part()?.chosen == Some(true) {
            self.act(Act::AddToSelection);
        }
        Ok(())
    }

    fn IsSelected(&self) -> Result<windows::core::BOOL> {
        Ok((self.part()?.chosen == Some(true)).into())
    }

    fn SelectionContainer(&self) -> Result<IRawElementProviderSimple> {
        Ok(self.other(self.id.parent()).into())
    }
}

impl IScrollItemProvider_Impl for Element_Impl {
    fn ScrollIntoView(&self) -> Result<()> {
        self.act(Act::ScrollIntoView);
        Ok(())
    }
}

fn count(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

fn headers(shared: &Shared) -> Vec<Id> {
    let mut ids = shared.children(Id::GRID);
    ids.retain(|id| id.kind == Kind::Header);
    ids
}

impl IGridProvider_Impl for Element_Impl {
    fn GetItem(&self, row: i32, column: i32) -> Result<IRawElementProviderSimple> {
        let id = with(|shared| {
            let row = usize::try_from(row).ok()?;
            let column = usize::try_from(column).ok()?;
            Some(Id {
                kind: Kind::Cell,
                index: *shared.app.order.get(row)?,
                column: u8::try_from(headers(shared).get(column)?.index).ok()?,
            })
        });
        Ok(self.other(id.flatten().ok_or_else(gone)?).into())
    }

    fn RowCount(&self) -> Result<i32> {
        Ok(with(|shared| count(shared.app.order.len())).unwrap_or(0))
    }

    fn ColumnCount(&self) -> Result<i32> {
        Ok(with(|shared| count(headers(shared).len())).unwrap_or(0))
    }
}

impl IGridItemProvider_Impl for Element_Impl {
    fn Row(&self) -> Result<i32> {
        let place = with(|shared| shared.app.place(self.id.index)).flatten();
        place.map(count).ok_or_else(gone)
    }

    fn Column(&self) -> Result<i32> {
        Ok(i32::from(self.id.column))
    }

    fn RowSpan(&self) -> Result<i32> {
        Ok(1)
    }

    fn ColumnSpan(&self) -> Result<i32> {
        Ok(1)
    }

    fn ContainingGrid(&self) -> Result<IRawElementProviderSimple> {
        Ok(self.other(Id::GRID).into())
    }
}

impl ITableProvider_Impl for Element_Impl {
    fn GetRowHeaders(&self) -> Result<*mut SAFEARRAY> {
        self.array(&[])
    }

    fn GetColumnHeaders(&self) -> Result<*mut SAFEARRAY> {
        self.array(&with(|shared| headers(shared)).unwrap_or_default())
    }

    fn RowOrColumnMajor(&self) -> Result<RowOrColumnMajor> {
        Ok(RowOrColumnMajor_RowMajor)
    }
}

impl ITableItemProvider_Impl for Element_Impl {
    fn GetRowHeaderItems(&self) -> Result<*mut SAFEARRAY> {
        self.array(&[])
    }

    fn GetColumnHeaderItems(&self) -> Result<*mut SAFEARRAY> {
        self.array(&[Id::at(Kind::Header, u16::from(self.id.column))])
    }
}

fn element(window: HWND, id: Id) -> IRawElementProviderSimple {
    Element {
        window: window.0 as isize,
        id,
    }
    .into()
}

/// Answers a tool that asks for the elements of the window.
pub fn answer(window: HWND, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // SAFETY: the element is valid; Windows takes its own reference.
    unsafe { UiaReturnRawElementProvider(window, wparam, lparam, &element(window, Id::WINDOW)) }
}

/// Lets go of everything that Windows keeps for the window.
pub fn release(window: HWND) {
    // SAFETY: a call without an element is the documented way to do this when a window goes.
    unsafe { UiaReturnRawElementProvider(window, WPARAM(0), LPARAM(0), None) };
}

/// What changed, for those who listen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum News {
    Focus(Id),
    Selected(Id),
    Rows,
    Said(String),
}

pub fn tell(window: HWND, news: &[News]) {
    // SAFETY: elements and texts are valid during the calls; no lock is held.
    unsafe {
        if !UiaClientsAreListening().as_bool() {
            return;
        }
        for item in news {
            let _ = match item {
                News::Focus(id) => {
                    let element = element(window, *id);
                    UiaRaiseAutomationEvent(&element, UIA_AutomationFocusChangedEventId)
                }
                News::Selected(id) => {
                    let element = element(window, *id);
                    UiaRaiseAutomationEvent(&element, UIA_SelectionItem_ElementSelectedEventId)
                }
                News::Rows => UiaRaiseStructureChangedEvent(
                    &element(window, Id::GRID),
                    StructureChangeType_ChildrenInvalidated,
                    std::ptr::null_mut(),
                    0,
                ),
                News::Said(text) => UiaRaiseNotificationEvent(
                    &element(window, Id::WINDOW),
                    NotificationKind_ActionCompleted,
                    NotificationProcessing_MostRecent,
                    &BSTR::from(text.as_str()),
                    &BSTR::from("result"),
                ),
            };
        }
    }
}
