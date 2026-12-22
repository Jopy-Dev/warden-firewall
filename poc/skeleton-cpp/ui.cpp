// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

// The interface part: a tray icon that is always there, and a window with a virtual list.
// The window and its data exist only while it is open. The connection view replaces all rows once
// per second and redraws the visible ones. Windows are shown without taking the focus.

#include "common.h"

#include <commctrl.h>
#include <shellapi.h>

#include <algorithm>
#include <iterator>
#include <variant>
#include <vector>

namespace {

constexpr uint32_t kAppRows = 300;
constexpr uint32_t kConnectionRows = 1000;
constexpr const wchar_t* kAppColumns[] = {L"Name", L"Policy", L"Type", L"Publisher", L"Path"};
constexpr const wchar_t* kConnectionColumns[] = {L"Application", L"Protocol", L"Local address",
                                                 L"Remote address", L"State",    L"Process ID"};
constexpr const wchar_t* kTabTitles[] = {L"Applications", L"Connections", L"Events"};
constexpr wchar_t kOwnerClass[] = L"WardenSkeletonOwner";
constexpr wchar_t kWindowClass[] = L"WardenSkeletonWindow";
constexpr int kWindowWidth = 1100;
constexpr int kWindowHeight = 700;
constexpr int kTabHeight = 30;
constexpr int kColumnWidth = 170;
constexpr UINT kTrayIconId = 1;
constexpr UINT_PTR kTimerEnd = 1;
constexpr UINT_PTR kTimerClose = 2;
constexpr UINT_PTR kTimerRefresh = 3;
constexpr UINT kRefreshMs = 1000;
constexpr UINT kCloseAfterMs = 2000;

// Made-up list content, the same as in skeleton-rs/src/rows.rs.
struct App {
    std::wstring name;
    std::wstring path;
    std::wstring publisher;
    bool service;
    bool allowed;
};

struct Connection {
    uint32_t app;
    bool udp;
    uint16_t local_port;
    uint32_t remote;
    uint16_t remote_port;
    bool established;
    uint32_t process_id;
};

using Apps = std::vector<App>;
using Connections = std::vector<Connection>;
using Rows = std::variant<std::monostate, Apps, Connections>;

std::wstring Padded(uint32_t value, size_t width) {
    std::wstring digits = std::to_wstring(value);
    return digits.size() < width ? std::wstring(width - digits.size(), L'0') + digits : digits;
}

App MakeApp(uint32_t row) {
    const std::wstring number = Padded(row, 3);
    App app;
    app.publisher = L"Publisher " + Padded(row % 40, 2) + L" Software GmbH";
    app.name = L"application-" + number + L".exe";
    app.path = L"C:\\Program Files\\" + app.publisher + L"\\Application " + number + L"\\bin\\" + app.name;
    app.service = row % 3 == 0;
    app.allowed = row % 4 != 0;
    return app;
}

Connection MakeConnection(uint32_t row, uint32_t tick) {
    const uint32_t shifted = row + tick;
    return {row % kAppRows,
            row % 5 == 0,
            static_cast<uint16_t>(49'152 + shifted % 16'000),
            0xC6336400u + 1 + shifted % 250,  // 198.51.100.0/24, reserved for documentation
            443,
            shifted % 7 != 0,
            (row + 1) * 4};
}

Rows MakeApps() {
    Apps apps;
    apps.reserve(kAppRows);
    for (uint32_t row = 0; row < kAppRows; ++row) apps.push_back(MakeApp(row));
    return apps;
}

Rows MakeConnections(uint32_t tick) {
    Connections connections;
    connections.reserve(kConnectionRows);
    for (uint32_t row = 0; row < kConnectionRows; ++row) connections.push_back(MakeConnection(row, tick));
    return connections;
}

std::wstring Text(const App& app, int column) {
    switch (column) {
        case 0: return app.name;
        case 1: return app.allowed ? L"Allow" : L"Block";
        case 2: return app.service ? L"Service" : L"Application";
        case 3: return app.publisher;
        default: return app.path;
    }
}

std::wstring Address(uint32_t address, uint16_t port) {
    std::wstring text;
    for (int shift = 24; shift >= 0; shift -= 8) {
        text += std::to_wstring((address >> shift) & 0xFF);
        text += shift > 0 ? L'.' : L':';
    }
    return text + std::to_wstring(port);
}

std::wstring Text(const Connection& connection, int column) {
    switch (column) {
        case 0: return L"application-" + Padded(connection.app, 3) + L".exe";
        case 1: return connection.udp ? L"UDP" : L"TCP";
        case 2: return Address(0xC000020Au, connection.local_port);  // 192.0.2.10
        case 3: return Address(connection.remote, connection.remote_port);
        case 4: return connection.established ? L"Established" : L"Closing";
        default: return std::to_wstring(connection.process_id);
    }
}

template <typename Row>
std::wstring RowText(const std::vector<Row>& rows, int row, int column) {
    return row >= 0 && static_cast<size_t>(row) < rows.size() ? Text(rows[row], column) : std::wstring();
}

std::wstring RowText(const Rows& rows, int row, int column) {
    if (const auto* apps = std::get_if<Apps>(&rows)) return RowText(*apps, row, column);
    if (const auto* connections = std::get_if<Connections>(&rows)) return RowText(*connections, row, column);
    return {};
}

size_t RowCount(const Rows& rows) {
    if (const auto* apps = std::get_if<Apps>(&rows)) return apps->size();
    if (const auto* connections = std::get_if<Connections>(&rows)) return connections->size();
    return 0;
}

struct State {
    HWND frame = nullptr;
    HWND tabs = nullptr;
    HWND list = nullptr;
    HWND status = nullptr;
    HFONT font = nullptr;
    Rows rows;
    int icon = 0;
    uint32_t refreshes = 0;
    uint64_t cells_drawn = 0;
};

State g_state;

void FillItem(LVITEMW& item) {
    if ((item.mask & LVIF_TEXT) && item.pszText && item.cchTextMax > 0) {
        const std::wstring text = RowText(g_state.rows, item.iItem, item.iSubItem);
        const size_t length = std::min(text.size(), static_cast<size_t>(item.cchTextMax) - 1);
        wmemcpy(item.pszText, text.data(), length);
        item.pszText[length] = L'\0';
        ++g_state.cells_drawn;
    }
    if (item.mask & LVIF_IMAGE) item.iImage = g_state.icon;
}

void Layout() {
    if (!g_state.list) return;
    SendMessageW(g_state.status, WM_SIZE, 0, 0);
    RECT client{}, status{};
    GetClientRect(g_state.frame, &client);
    GetWindowRect(g_state.status, &status);
    const int bottom = client.bottom - (status.bottom - status.top);
    MoveWindow(g_state.tabs, 0, 0, client.right, kTabHeight, TRUE);
    MoveWindow(g_state.list, 0, kTabHeight, client.right, bottom - kTabHeight, TRUE);
}

void Refresh() {
    g_state.rows = MakeConnections(++g_state.refreshes);
    SendMessageW(g_state.list, LVM_REDRAWITEMS, 0, static_cast<LPARAM>(RowCount(g_state.rows)) - 1);
    UpdateWindow(g_state.list);
}

void OnDestroy() {
    DeleteObject(g_state.font);
    g_state.frame = g_state.tabs = g_state.list = g_state.status = nullptr;
    g_state.font = nullptr;
    g_state.rows = std::monostate{};
}

LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    switch (message) {
        case WM_NOTIFY:
            if (reinterpret_cast<const NMHDR*>(lparam)->code == LVN_GETDISPINFOW) {
                FillItem(reinterpret_cast<NMLVDISPINFOW*>(lparam)->item);
            }
            return 0;
        case WM_SIZE: Layout(); return 0;
        case WM_TIMER: Refresh(); return 0;
        case WM_DESTROY: OnDestroy(); return 0;
        default: return DefWindowProcW(window, message, wparam, lparam);
    }
}

LRESULT CALLBACK OwnerProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    if (message == WM_TIMER && wparam == kTimerEnd) {
        PostQuitMessage(0);
        return 0;
    }
    if (message == WM_TIMER && wparam == kTimerClose) {
        if (g_state.frame) DestroyWindow(g_state.frame);
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

DWORD Register(const wchar_t* name, WNDPROC procedure) {
    WNDCLASSEXW description{sizeof(description)};
    description.lpfnWndProc = procedure;
    description.hInstance = GetModuleHandleW(nullptr);
    description.hbrBackground = reinterpret_cast<HBRUSH>(static_cast<INT_PTR>(COLOR_WINDOW + 1));
    description.lpszClassName = name;
    return RegisterClassExW(&description) ? 0 : GetLastError();
}

HWND CreateFrame(const wchar_t* name, const wchar_t* title) {
    return CreateWindowExW(0, name, title, WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, kWindowWidth,
                           kWindowHeight, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
}

HWND CreateChild(HWND parent, const wchar_t* name, DWORD style) {
    return CreateWindowExW(0, name, nullptr, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, parent, nullptr,
                           GetModuleHandleW(nullptr), nullptr);
}

HFONT MessageFont() {
    NONCLIENTMETRICSW metrics{sizeof(metrics)};
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(metrics), &metrics, 0);
    return CreateFontIndirectW(&metrics.lfMessageFont);
}

void AddTabs(HWND tabs) {
    SendMessageW(tabs, WM_SETFONT, reinterpret_cast<WPARAM>(g_state.font), 0);
    for (size_t index = 0; index < std::size(kTabTitles); ++index) {
        TCITEMW item{};
        item.mask = TCIF_TEXT;
        item.pszText = const_cast<wchar_t*>(kTabTitles[index]);
        SendMessageW(tabs, TCM_INSERTITEMW, index, reinterpret_cast<LPARAM>(&item));
    }
}

void SetUpList(HWND list, const wchar_t* const* columns, size_t count) {
    SHFILEINFOW info{};
    const DWORD_PTR images = SHGetFileInfoW(L"program.exe", FILE_ATTRIBUTE_NORMAL, &info, sizeof(info),
                                            SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES);
    g_state.icon = info.iIcon;
    SendMessageW(list, WM_SETFONT, reinterpret_cast<WPARAM>(g_state.font), 0);
    SendMessageW(list, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_DOUBLEBUFFER | LVS_EX_FULLROWSELECT);
    SendMessageW(list, LVM_SETIMAGELIST, LVSIL_SMALL, static_cast<LPARAM>(images));
    for (size_t index = 0; index < count; ++index) {
        LVCOLUMNW column{};
        column.mask = LVCF_TEXT | LVCF_WIDTH;
        column.cx = kColumnWidth;
        column.pszText = const_cast<wchar_t*>(columns[index]);
        SendMessageW(list, LVM_INSERTCOLUMNW, index, reinterpret_cast<LPARAM>(&column));
    }
}

DWORD OpenMainWindow(Rows rows) {
    const bool live = std::holds_alternative<Connections>(rows);
    const HWND frame = CreateFrame(kWindowClass, L"warden skeleton");
    if (!frame) return GetLastError();
    g_state.font = MessageFont();
    const HWND tabs = CreateChild(frame, WC_TABCONTROLW, WS_TABSTOP);
    const HWND list = CreateChild(frame, WC_LISTVIEWW,
                                  WS_TABSTOP | LVS_REPORT | LVS_OWNERDATA | LVS_SHOWSELALWAYS | LVS_SHAREIMAGELISTS);
    const HWND status = CreateChild(frame, STATUSCLASSNAMEW, 0);
    if (!tabs || !list || !status) return GetLastError();
    AddTabs(tabs);
    if (live) {
        SetUpList(list, kConnectionColumns, std::size(kConnectionColumns));
    } else {
        SetUpList(list, kAppColumns, std::size(kAppColumns));
    }
    g_state.rows = std::move(rows);
    g_state.frame = frame;
    g_state.tabs = tabs;
    g_state.list = list;
    g_state.status = status;
    SendMessageW(list, LVM_SETITEMCOUNT, RowCount(g_state.rows), 0);
    Layout();
    ShowWindow(frame, SW_SHOWNOACTIVATE);
    UpdateWindow(frame);
    UpdateWindow(list);
    if (live) SetTimer(frame, kTimerRefresh, kRefreshMs, nullptr);
    return 0;
}

NOTIFYICONDATAW TrayIcon(HWND owner) {
    NOTIFYICONDATAW icon{sizeof(icon)};
    icon.hWnd = owner;
    icon.uID = kTrayIconId;
    return icon;
}

// False when no taskbar exists, as in session 0.
bool AddTrayIcon(HWND owner) {
    NOTIFYICONDATAW icon = TrayIcon(owner);
    icon.uFlags = NIF_ICON | NIF_TIP;
    icon.hIcon = LoadIconW(nullptr, IDI_SHIELD);
    wcscpy_s(icon.szTip, L"warden skeleton");
    return Shell_NotifyIconW(NIM_ADD, &icon) != FALSE;
}

}  // namespace

DWORD RunUi(View view, uint64_t seconds, Report& report) {
    const INITCOMMONCONTROLSEX classes{sizeof(classes), ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES};
    InitCommonControlsEx(&classes);
    if (const DWORD error = Register(kOwnerClass, OwnerProc)) return error;
    if (const DWORD error = Register(kWindowClass, WindowProc)) return error;
    // Never shown; it owns the tray icon and the timers.
    const HWND owner = CreateFrame(kOwnerClass, L"");
    if (!owner) return GetLastError();
    const bool tray = AddTrayIcon(owner);

    DWORD error = 0;
    if (view == View::Apps || view == View::Closed) error = OpenMainWindow(MakeApps());
    if (view == View::Connections) error = OpenMainWindow(MakeConnections(0));
    if (error != 0) return error;

    SetTimer(owner, kTimerEnd, static_cast<UINT>(seconds * 1000), nullptr);
    if (view == View::Closed) SetTimer(owner, kTimerClose, kCloseAfterMs, nullptr);
    report.Ready();

    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        if (!g_state.frame || !IsDialogMessageW(g_state.frame, &message)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    NOTIFYICONDATAW icon = TrayIcon(owner);
    Shell_NotifyIconW(NIM_DELETE, &icon);
    report.Line("end", {{"tray", tray ? 1u : 0u},
                        {"rows", RowCount(g_state.rows)},
                        {"refreshes", g_state.refreshes},
                        {"cells_drawn", g_state.cells_drawn}});
    return 0;
}
