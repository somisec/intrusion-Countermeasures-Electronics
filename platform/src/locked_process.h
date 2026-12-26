// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "unique_handle.h"

#include <windows.h>

#include <cstdint>
#include <filesystem>

namespace ice::platform {

// A program that Windows keeps locked up, for as long as this object exists. Then it ends.
//
// It can use the processor and some memory, and talk to ICE through one pipe. It can't open
// a file of the user or a part of the registry, use the network, show a window, start another
// program, or look at one. docs/sandbox.md explains how, and sandbox_test.cpp tries it all.
class LockedProcess {
public:
    struct Settings {
        // Without the lock, it's a program like any other. Only tests need that.
        bool locked = true;

        // Whether other programs should get the memory first.
        bool in_background = false;
    };

    // The program gets this handle, and its number as the only word on the command line.
    // Nothing else from ICE reaches it. Throws WindowsError if Windows can't start the
    // program, or can't lock it up.
    LockedProcess(const std::filesystem::path& program, HANDLE handle, const Settings& settings);

    [[nodiscard]] HANDLE handle() const noexcept { return process_.get(); }
    [[nodiscard]] bool has_ended() const noexcept;

    // Ends the program right now. If it was faster and has crashed, this gives the error, such
    // as 0xC0000005, and otherwise 0.
    std::uint32_t end() const noexcept;

private:
    // When the last handle to the job is gone, Windows ends the program. So it can't outlive
    // ICE, even if somebody kills ICE in the Task Manager.
    UniqueHandle job_;
    UniqueHandle process_;
};

} // namespace ice::platform
