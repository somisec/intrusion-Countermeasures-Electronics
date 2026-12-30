// SPDX-License-Identifier: GPL-3.0-or-later
#include "archive_text.h"

#include "wording.h"

#include "ice/file_type.h"

#include <format>
#include <string_view>

namespace {

using Inside = ice::platform::FileDetails::Inside;

std::string_view what_it_is(const Inside& file)
{
    using State = ice::FileInside::State;
    switch (file.state) {
    case State::missing:
        return "missing";
    case State::needs_password:
        return "needs a password";
    case State::unknown_method:
        return "ICE can't unpack it";
    default:
        return to_string(file.type);
    }
}

} // namespace

std::string describe_archive(const std::vector<Inside>& files, std::uint64_t file_count)
{
    std::string text = std::format("Inside, there {} {}:\n\n    {:>10}  {:34}  Name",
                                   file_count == 1 ? "is" : "are",
                                   count(file_count, "file", "files"), "Size", "Type");
    for (const Inside& file : files) {
        text += std::format("\n    {:>10}  {:34}  {}", size_text(file.size), what_it_is(file),
                            name_inside(file.name));
        if (file.state == ice::FileInside::State::damaged) {
            text += " (damaged)";
        }
        if (!file.is_listed) {
            text += " (hidden: it isn't on the list of files)";
        }
    }
    if (file_count > files.size()) {
        text +=
            std::format("\n\nAnd {}.", count(file_count - files.size(), "more file", "more files"));
    }
    return text;
}
