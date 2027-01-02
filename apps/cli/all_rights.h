// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <filesystem>
#include <functional>
#include <string>

// Changes something for the whole PC. That needs the rights of an administrator. If this program
// doesn't have them, Windows asks the user, and runs it once more with the same command, such as
// "scripts on". Throws std::runtime_error if the user says no, or if it doesn't work.
void with_all_rights(const std::wstring& command, const std::function<void()>& work);

// Where all programs of ICE are.
[[nodiscard]] std::filesystem::path folder_of_ice();
