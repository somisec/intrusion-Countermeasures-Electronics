// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace ice::platform {

// How ice-service.exe tells ICE in the background about programs. Every user has a pipe of their
// own, and only the service can write into it.

// Windows gives every service an account with its name. This one has nothing except for the right
// to hear about programs.
inline constexpr wchar_t name_of_service[] = L"ICEPrograms";
inline constexpr wchar_t account_of_service[] = LR"(NT SERVICE\ICEPrograms)";

// This is the first message, as a number with 32 bits. The service stays where it is when somebody
// gets a new version of ICE, so the two can be of a different age. The number has to change with
// ice/program_news.h.
inline constexpr std::uint32_t version_of_news = 1;

// In bytes. There are four texts in a message, and Windows never writes more than 64 KB at once.
inline constexpr std::size_t largest_news = 512 * 1024;

inline constexpr wchar_t start_of_news_pipes[] = L"\\\\.\\pipe\\ICE programs ";

// The number of an account, such as S-1-5-80-... for NT SERVICE\ICEPrograms. Empty if there is no
// such account.
[[nodiscard]] std::wstring id_of_account(const wchar_t* name);

} // namespace ice::platform
