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

// Wine can run these tests on Linux, but it does a few things differently.
[[nodiscard]] inline bool on_wine()
{
    return GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "wine_get_version") != nullptr;
}

// Gives every test its own empty folder and removes it afterwards. The folder
// is a \\?\ path, so tests can use very long and unusual names.
class TempFolder : public testing::Test {
protected:
    TempFolder()
        : folder_(ice::platform::to_long_path(
                      real_name(std::filesystem::temp_directory_path()) /
                      std::format("ice-test-{}-{}", GetTickCount64(), name_of_this_test()))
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

    // The path of the temp folder can have a short name in it, such as RUNNER~1. ICE
    // reports the real names, so the tests need them too.
    [[nodiscard]] static std::filesystem::path real_name(const std::filesystem::path& path)
    {
        std::wstring name(32'768, L'\0');
        name.resize(GetLongPathNameW(path.c_str(), name.data(), static_cast<DWORD>(name.size())));
        return name;
    }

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
    // A test with several values has a / in its name.
    [[nodiscard]] static std::string name_of_this_test()
    {
        std::string name = testing::UnitTest::GetInstance()->current_test_info()->name();
        std::replace(name.begin(), name.end(), '/', '-');
        return name;
    }

    std::wstring folder_;
};
