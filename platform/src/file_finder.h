// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/command_line.h"

#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ice::platform {

// Finds the files behind a command, in the same folders where Windows looks for them.
//
// It never asks another computer for a file. Somebody could write the address of a computer into a
// command, and then ICE would connect to it.
class FileFinder {
public:
    // Commands can have variables such as %APPDATA% in them. `profile` is the folder of the user
    // that they belong to, such as C:\Users\me. Without one, they belong to Windows.
    explicit FileFinder(const std::filesystem::path& profile = {});

    // The program, and everything in its arguments that Windows could run as well, such as a script
    // or a library. The program comes first, if it exists.
    //
    // `folder` is where the command starts, if anybody knows that.
    [[nodiscard]] std::vector<std::filesystem::path>
    files_of(std::string_view command, const std::filesystem::path& folder = {}) const;

    // The same, if it's clear where the arguments start.
    [[nodiscard]] std::vector<std::filesystem::path>
    files_of(const Command& command, const std::filesystem::path& folder = {}) const;

    // Windows knows libraries and drivers by their names. Gives nothing if there is no such file.
    [[nodiscard]] std::optional<std::filesystem::path> library(std::wstring_view name) const;
    [[nodiscard]] std::optional<std::filesystem::path> driver(std::wstring_view name) const;

    // Puts folders in the place of variables.
    [[nodiscard]] std::wstring expand(std::wstring_view text) const;

private:
    [[nodiscard]] std::wstring with_normal_start(std::wstring path) const;
    [[nodiscard]] std::optional<std::filesystem::path>
    find(std::wstring_view name, const std::filesystem::path& folder) const;
    void add_arguments(std::vector<std::filesystem::path>& files, const Command& command,
                       const std::filesystem::path& folder) const;

    std::filesystem::path windows_;
    std::vector<std::filesystem::path> search_path_;
    std::map<std::wstring, std::wstring, std::less<>> variables_; // in small letters
};

[[nodiscard]] std::wstring in_small_letters(std::wstring_view text);

// Whether Windows can open this file without a connection to another computer.
[[nodiscard]] bool is_on_this_pc(const std::filesystem::path& path);

} // namespace ice::platform
