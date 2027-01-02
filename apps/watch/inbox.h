// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "finding.h"
#include "notice.h"

#include <windows.h>

#include <cstddef>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

// Everything that the scan has for the user. The scan works in its own threads, and only
// the thread of the window may show something.
class Inbox {
public:
    void add(Finding finding)
    {
        const std::scoped_lock lock(mutex_);
        if (findings_.size() < most_findings) { // all of them are in findings.txt
            findings_.push_back(std::move(finding));
        }
        tell_window();
    }

    void add(Notice notice)
    {
        const std::scoped_lock lock(mutex_);
        if (notices_.size() < most_findings) {
            notices_.push_back(std::move(notice));
        }
        tell_window();
    }

    void add_problem(std::string message)
    {
        const std::scoped_lock lock(mutex_);
        problems_.push_back(std::move(message));
        tell_window();
    }

    [[nodiscard]] std::vector<Finding> take_findings()
    {
        const std::scoped_lock lock(mutex_);
        return std::exchange(findings_, {});
    }

    [[nodiscard]] std::vector<Notice> take_notices()
    {
        const std::scoped_lock lock(mutex_);
        return std::exchange(notices_, {});
    }

    [[nodiscard]] std::vector<std::string> take_problems()
    {
        const std::scoped_lock lock(mutex_);
        return std::exchange(problems_, {});
    }

    // From now on, this window gets a message whenever there is something new. nullptr
    // ends that.
    void set_window(HWND window, UINT message)
    {
        const std::scoped_lock lock(mutex_);
        window_ = window;
        message_ = message;
        if (!findings_.empty() || !notices_.empty() || !problems_.empty()) {
            tell_window();
        }
    }

private:
    static constexpr std::size_t most_findings = 1'000;

    void tell_window() const
    {
        if (window_ != nullptr) {
            PostMessageW(window_, message_, 0, 0);
        }
    }

    std::mutex mutex_;
    std::vector<Finding> findings_;
    std::vector<Notice> notices_;
    std::vector<std::string> problems_;
    HWND window_ = nullptr;
    UINT message_ = 0;
};
