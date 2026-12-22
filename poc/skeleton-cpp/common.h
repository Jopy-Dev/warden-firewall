// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

// Shared declarations of skeleton-cpp, the C++ twin of skeleton-rs. Same work, same Windows calls,
// same limits; the difference between the two programs is what the language costs.

#pragma once

#ifndef UNICODE
#define UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <cstdint>
#include <initializer_list>
#include <string>
#include <utility>

// The result file: `name key=value key=value` per line, the same format as in skeleton-rs.
class Report {
public:
    explicit Report(const wchar_t* path);
    ~Report();
    Report(const Report&) = delete;
    Report& operator=(const Report&) = delete;

    void Line(const char* name, std::initializer_list<std::pair<const char*, uint64_t>> values);
    // The line a test waits for: everything is set up and the first paint is done.
    void Ready();

private:
    HANDLE file_ = INVALID_HANDLE_VALUE;
};

enum class View { Tray, Apps, Connections, Closed };

// Both return a Win32 or WFP error code; 0 means success.
DWORD RunEngine(uint64_t seconds, Report& report);
DWORD RunUi(View view, uint64_t seconds, Report& report);
