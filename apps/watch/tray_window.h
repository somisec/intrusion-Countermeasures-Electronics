// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "finding.h"
#include "finding_filter.h"
#include "findings_file.h"
#include "inbox.h"

#include <windows.h>
// This one only works after windows.h.
#include <shellapi.h>

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

// What the window needs from the rest of the program.
struct Program {
    Inbox& inbox;
    FindingFilter& filter;
    FindingsFile& findings_file;
    const std::atomic<std::uint64_t>& checked_files;
};

// The ice cube next to the clock, and everything that the user can do with it. There is
// a window behind it that nobody can see, because Windows needs one for its messages.
class TrayWindow {
public:
    explicit TrayWindow(const Program& program);
    ~TrayWindow();

    // Windows knows this object by its address, so it has to stay where it is.
    TrayWindow(const TrayWindow&) = delete;
    TrayWindow& operator=(const TrayWindow&) = delete;

    // Works until the user or ice.exe stops it.
    void run();

private:
    static LRESULT CALLBACK on_message(HWND window, UINT message, WPARAM wparam, LPARAM lparam);
    [[nodiscard]] bool handle(UINT message, WPARAM wparam, LPARAM lparam);
    void on_icon(UINT event, POINT position);

    [[nodiscard]] NOTIFYICONDATAW icon_data() const;
    void add_icon();
    void update_icon();
    void show_message(const std::string& title, const std::string& text, DWORD kind);

    void show_news();
    void remember(std::vector<Finding> findings);
    void show_findings();
    void show_menu(POINT position);
    void offer_quarantine(const std::vector<Finding>& findings);
    void move_to_quarantine(const std::vector<Finding>& findings);
    void open_findings_file();

    Program program_;
    std::string started_at_;
    HICON normal_icon_;
    HICON suspicious_icon_; // with a yellow dot
    HICON malicious_icon_;  // with a red dot
    HWND window_ = nullptr;
    UINT taskbar_created_;
    int tries_ = 0;              // how often the taskbar didn't take the icon
    ULONGLONG last_message_ = 0; // in milliseconds since Windows started
    bool news_waiting_ = false;
    bool dialog_open_ = false;
    std::vector<Finding> new_findings_; // the user hasn't looked at these yet
};
