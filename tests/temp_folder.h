// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/platform/paths.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <format>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>

// Gives every test its own empty folder and removes it afterwards. The folder
// is a \\?\ path, so tests can use very long and unusual names.
class TempFolder : public testing::Test {
protected:
    TempFolder()
        : folder_(ice::platform::to_long_path(
                      std::filesystem::temp_directory_path() /
                      std::format("ice-test-{}-{}", GetCurrentProcessId(),
                                  testing::UnitTest::GetInstance()->current_test_info()->name()))
                      .wstring())
    {
        CreateDirectoryW(folder_.c_str(), nullptr);
    }

    ~TempFolder() override
    {
        std::error_code ignored;
        std::filesystem::remove_all(folder_, ignored);
    }

    [[nodiscard]] std::filesystem::path folder() const { return folder_; }

    // The full path of something in the folder: in_folder(L"one/a.txt")
    [[nodiscard]] std::filesystem::path in_folder(std::wstring name) const
    {
        std::replace(name.begin(), name.end(), L'/', L'\\');
        return folder_ + L'\\' + name;
    }

    // Writes a file, after making the folders that lead to it.
    std::filesystem::path write(const std::wstring& name, std::string_view content) const
    {
        const std::wstring path = in_folder(name).wstring();
        for (std::size_t end = path.find(L'\\', folder_.size() + 1); end != std::wstring::npos;
             end = path.find(L'\\', end + 1)) {
            CreateDirectoryW(path.substr(0, end).c_str(), nullptr);
        }

        const std::filesystem::path file = path;
        std::ofstream(file, std::ios::binary) << content;
        return file;
    }

private:
    std::wstring folder_;
};
