// SPDX-License-Identifier: GPL-3.0-or-later
#include "wording.h"

#include "ice/platform/paths.h"
#include "ice/platform/text.h"

#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <format>

std::string with_commas(std::uint64_t number)
{
    std::string text = std::to_string(number);
    for (std::size_t end = text.size(); end > 3;) {
        end -= 3;
        text.insert(end, 1, ',');
    }
    return text;
}

std::string count(std::uint64_t number, std::string_view one, std::string_view many)
{
    return std::format("{} {}", with_commas(number), number == 1 ? one : many);
}

std::string size_text(std::uint64_t bytes)
{
    const double number = static_cast<double>(bytes);
    if (number >= 1e9) {
        return std::format("{:.1f} GB", number / 1e9);
    }
    if (number >= 1e6) {
        return std::format("{:.1f} MB", number / 1e6);
    }
    if (number >= 1e3) {
        return std::format("{:.1f} KB", number / 1e3);
    }
    return count(bytes, "byte", "bytes");
}

std::string local_time(std::uint64_t windows_time)
{
    // Steps of 100 nanoseconds since the year 1601.
    const FILETIME steps{static_cast<DWORD>(windows_time & 0xFFFFFFFF),
                         static_cast<DWORD>(windows_time >> 32)};
    SYSTEMTIME utc{};
    SYSTEMTIME local{};
    if (!FileTimeToSystemTime(&steps, &utc) ||
        !SystemTimeToTzSpecificLocalTime(nullptr, &utc, &local)) {
        return "unknown time    ";
    }
    return std::format("{:04}-{:02}-{:02} {:02}:{:02}", local.wYear, local.wMonth, local.wDay,
                       local.wHour, local.wMinute);
}

std::string name_inside(std::string_view name)
{
    constexpr std::size_t longest = 200;
    std::wstring text = ice::platform::to_utf16(name);
    if (text.size() > longest) {
        text.replace(0, text.size() - longest, L"[...]");
    }
    return ice::platform::to_safe_utf8(std::move(text));
}

std::string describe_reason(const ice::Reason& reason)
{
    const std::string where =
        reason.file_inside.empty() ? "" : std::format("in {}: ", name_inside(reason.file_inside));
    std::string text = std::format("    {}{}: {}", where, reason.source, reason.detail);
    for (const std::string& line : reason.more) {
        text += std::format("\n        {}", line);
    }
    return text;
}

std::string worst_reason(const ice::ScanResult& result)
{
    const auto worst = std::ranges::max_element(result.reasons(), {}, &ice::Reason::verdict);
    return worst == result.reasons().end() ? "" : worst->detail;
}

std::string describe(const std::filesystem::path& path, const ice::ScanResult& result)
{
    const bool ignored = !result.dismissed_because().empty();
    const bool incomplete = result.verdict() == ice::Verdict::clean && !result.gaps().empty();
    std::string text = std::format("{}: {}",
                                   ignored      ? "ignored"
                                   : incomplete ? "incomplete"
                                                : ice::to_string(result.verdict()),
                                   ice::platform::to_display(path));
    for (const ice::Reason& reason : result.reasons()) {
        text += '\n' + describe_reason(reason);
    }
    if (ignored) {
        text += std::format("\n    but {}", result.dismissed_because());
    }
    for (const std::string& gap : result.gaps()) {
        text += "\n    " + gap;
    }
    return text;
}
