// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

// M1 proof of concept: the smallest useful engine and window of a firewall, in C++.
// Same command line and same result file as skeleton-rs; see poc/skeleton-rs/src/main.rs.
// Exit codes: 0 done, 1 a Windows call failed, 2 invalid arguments.

#include "common.h"

#include <cstdio>
#include <optional>
#include <string_view>

namespace {

constexpr uint64_t kDefaultSeconds = 10;
constexpr uint64_t kTicksPerUs = 10;
constexpr int kExitFailedCall = 1;
constexpr int kExitInvalidArguments = 2;

uint64_t Ticks(const FILETIME& time) {
    return (static_cast<uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

uint64_t SinceProcessStartUs() {
    FILETIME created{}, exited{}, kernel{}, user{}, now{};
    GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user);
    GetSystemTimePreciseAsFileTime(&now);
    return (Ticks(now) - Ticks(created)) / kTicksPerUs;
}

const wchar_t* Option(int count, wchar_t** args, std::wstring_view key) {
    for (int index = 1; index + 1 < count; ++index) {
        if (key == args[index]) return args[index + 1];
    }
    return nullptr;
}

std::optional<View> ViewFromName(std::wstring_view name) {
    if (name == L"tray") return View::Tray;
    if (name == L"apps") return View::Apps;
    if (name == L"connections") return View::Connections;
    if (name == L"closed") return View::Closed;
    return std::nullopt;
}

}  // namespace

Report::Report(const wchar_t* path) {
    if (path) {
        file_ = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
    }
}

Report::~Report() {
    if (file_ != INVALID_HANDLE_VALUE) CloseHandle(file_);
}

void Report::Line(const char* name, std::initializer_list<std::pair<const char*, uint64_t>> values) {
    std::string text(name);
    for (const auto& [key, value] : values) {
        text += ' ';
        text += key;
        text += '=';
        text += std::to_string(value);
    }
    text += '\n';
    if (file_ != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(file_, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    }
}

void Report::Ready() { Line("ready", {{"startup_us", SinceProcessStartUs()}}); }

int WINAPI wWinMain(_In_ HINSTANCE, _In_opt_ HINSTANCE, _In_ PWSTR, _In_ int) {
    const int count = __argc;
    wchar_t** args = __wargv;
    if (count < 2) return kExitInvalidArguments;

    uint64_t seconds = kDefaultSeconds;
    if (const wchar_t* text = Option(count, args, L"--seconds")) {
        wchar_t* end = nullptr;
        seconds = wcstoull(text, &end, 10);
        if (end == text || *end != L'\0') return kExitInvalidArguments;
    }

    Report report(Option(count, args, L"--log"));
    const std::wstring_view mode = args[1];
    DWORD error = 0;
    if (mode == L"engine") {
        error = RunEngine(seconds, report);
    } else if (mode == L"ui") {
        const wchar_t* name = Option(count, args, L"--view");
        const std::optional<View> view = name ? ViewFromName(name) : std::nullopt;
        if (!view) return kExitInvalidArguments;
        error = RunUi(*view, seconds, report);
    } else {
        return kExitInvalidArguments;
    }
    if (error != 0) {
        report.Line("error", {{"code", error}});
        return kExitFailedCall;
    }
    return 0;
}
