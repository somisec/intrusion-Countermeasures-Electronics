// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/shortcut_reader.h"

#include "ice/byte_io.h"
#include "utf8.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>

namespace ice {
namespace {

// A shortcut is a header, and then up to four parts. The header says which ones there are:
//
//   1. a list of folders, from "This PC" down to the target
//   2. the path of the target, and the drive or the network folder that it's on
//   3. up to five texts, such as the arguments
//   4. blocks with more details, and a zero at the end
constexpr std::size_t size_of_header = 76;
constexpr std::array<std::uint8_t, 20> start_of_header{
    0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46};
constexpr std::uint32_t has_folders = 1;
constexpr std::uint32_t has_path = 2;
constexpr std::uint32_t first_text = 4; // and the next four bits for the other ones
constexpr std::uint32_t has_utf16 = 128;

// Which of the five texts is which.
constexpr int text_with_relative_target = 1;
constexpr int text_with_arguments = 3;
constexpr int texts = 5;

// A target with variables in it, such as %SystemRoot%. First there is an old text, and then the
// same in UTF-16. Windows refuses a shortcut if they have another size.
constexpr std::uint32_t block_with_target = 0xA0000001;
constexpr std::size_t size_of_old_target = 260;
constexpr std::size_t size_of_target = 520;

// Windows only uses the first one of these blocks. With thousands of them, somebody could keep ICE
// busy.
constexpr std::size_t most_targets = 10;

// More than any real path or list needs.
constexpr std::size_t longest_part = 256 * 1024;
constexpr int most_blocks = 1000;

// The lowest byte comes first. After the end of the bytes, there are only zeros.
std::uint32_t number(std::span<const std::uint8_t> bytes, std::size_t place, std::size_t size = 4)
{
    std::uint32_t result = 0;
    for (std::size_t i = size; i > 0; --i) {
        const std::size_t next = place + i - 1;
        result = result << 8 | (next < bytes.size() ? bytes[next] : 0);
    }
    return result;
}

std::span<const std::uint8_t> from(std::span<const std::uint8_t> bytes, std::size_t place)
{
    return bytes.subspan(std::min(place, bytes.size()));
}

// Old texts are in the code page of whoever made the shortcut, and nobody knows which one that was.
// So this only gets the letters of Western Europe right. For all others, Windows adds the same text
// as UTF-16.
std::string from_old_text(std::span<const std::uint8_t> bytes)
{
    std::string text;
    for (const std::uint8_t byte : bytes) {
        if (byte == 0) {
            break;
        }
        append_utf8(text, byte >= 0x80 && byte < 0xA0 ? 0xFFFD : byte);
    }
    return text;
}

std::string join(std::string folder, std::string_view name)
{
    if (!folder.empty() && !folder.ends_with('\\')) {
        folder += '\\';
    }
    return folder += name;
}

// The name in one step of the list of folders. Every step has a short name from the time of DOS,
// and the real one follows in an extra part.
std::string name_in(std::span<const std::uint8_t> step)
{
    constexpr std::uint32_t mark_of_name = 0xBEEF0004;
    if (step.size() >= 2) {
        // The last number says where the extra part starts. Newer versions of Windows have put more
        // and more numbers before the name.
        const std::span extra = from(step, number(step, step.size() - 2, 2));
        const std::uint32_t version = number(extra, 2, 2);
        if (number(extra, 4) == mark_of_name && version >= 3) {
            const std::size_t place = 20U + (version >= 7 ? 18U : 0U) + (version >= 8 ? 4U : 0U) +
                                      (version >= 9 ? 4U : 0U);
            if (std::string name = utf8_from_utf16(from(extra, place)); !name.empty()) {
                return name;
            }
        }
    }
    const bool is_utf16 = (number(step, 2, 1) & 4) != 0;
    const std::span name = from(step, 14);
    return is_utf16 ? utf8_from_utf16(name) : from_old_text(name);
}

// Follows the list from a drive down to the target. If there is a step in it that isn't a folder on
// the disk, such as the Control Panel, there is no path.
std::string path_in_folders(std::span<const std::uint8_t> list)
{
    std::string path;
    while (number(list, 0, 2) > 2) {
        const std::size_t size = std::min<std::size_t>(number(list, 0, 2), list.size());
        const std::span step = list.first(size);
        list = list.subspan(size);
        const std::uint32_t kind = number(step, 2, 1) & 0x70;
        if (kind == 0x20 && path.empty()) {
            path = from_old_text(from(step, 3));
            if (path.size() < 2 || path[1] != ':') { // it has to be a drive
                return {};
            }
        } else if (kind == 0x30 && !path.empty()) {
            path = join(std::move(path), name_in(step));
        } else if (kind != 0x10 || !path.empty()) { // that one is "This PC"
            return {};
        }
    }
    return path;
}

// The path of the target. If it's on another computer, this starts with \\ and its name.
std::string path_in_details(std::span<const std::uint8_t> part)
{
    const bool has_newer_texts = number(part, 4) >= 0x24;
    const auto text_at = [part, has_newer_texts](std::size_t old_place, std::size_t newer_place) {
        if (has_newer_texts) {
            const std::uint32_t place = number(part, newer_place);
            if (std::string text = utf8_from_utf16(from(part, place));
                place != 0 && !text.empty()) {
                return text;
            }
        }
        const std::uint32_t place = number(part, old_place);
        return place != 0 ? from_old_text(from(part, place)) : std::string();
    };
    const std::uint32_t kind = number(part, 8);
    const std::string rest = text_at(24, 32);
    if ((kind & 1) != 0) {
        const std::string start = text_at(16, 28);
        return rest.empty() ? start : join(start, rest);
    }
    if ((kind & 2) != 0) {
        const std::span network = from(part, number(part, 20));
        const std::uint32_t place = number(network, 8);
        // With more than the normal 20 bytes, there is a newer text as well.
        std::string start = place > 20 ? utf8_from_utf16(from(network, number(network, 20))) : "";
        if (start.empty()) {
            start = from_old_text(from(network, place));
        }
        return join(start, rest);
    }
    return {};
}

// Reads one part after another.
class Cursor {
public:
    explicit Cursor(Contents& contents) : contents_(contents) {}

    [[nodiscard]] std::uint64_t place() const noexcept { return place_; }

    // Gives the next bytes, but doesn't go on. At the end of the file, there can be fewer.
    [[nodiscard]] std::vector<std::uint8_t> peek(std::uint64_t size) const
    {
        const std::uint64_t left = contents_.size() - place_;
        std::vector<std::uint8_t> bytes(
            static_cast<std::size_t>(std::min<std::uint64_t>({size, left, longest_part})));
        bytes.resize(contents_.read(place_, bytes));
        return bytes;
    }

    void skip(std::uint64_t size) { place_ += std::min(size, contents_.size() - place_); }

    [[nodiscard]] std::vector<std::uint8_t> take(std::uint64_t size)
    {
        std::vector<std::uint8_t> bytes = peek(size);
        skip(size);
        return bytes;
    }

private:
    Contents& contents_;
    std::uint64_t place_ = 0;
};

// Windows doesn't tell capitals from small letters.
bool is_same_path(std::string_view one, std::string_view other)
{
    const auto to_small = [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
    };
    return std::ranges::equal(one, other, {}, to_small, to_small);
}

} // namespace

ShortcutInfo read_shortcut(Contents& contents)
{
    Cursor cursor(contents);
    const std::vector<std::uint8_t> header = cursor.take(size_of_header);
    if (header.size() < size_of_header ||
        !std::ranges::equal(std::span(header).first(start_of_header.size()), start_of_header)) {
        throw DamagedData("this is no shortcut");
    }
    const std::uint32_t flags = number(header, 20);

    std::string in_folders;
    if ((flags & has_folders) != 0) {
        in_folders = path_in_folders(cursor.take(number(cursor.take(2), 0, 2)));
    }
    std::string in_details;
    if ((flags & has_path) != 0) {
        const std::uint32_t size = number(cursor.peek(4), 0);
        in_details = path_in_details(cursor.take(size));
    }

    ShortcutInfo info;
    for (int i = 0; i < texts; ++i) {
        if ((flags & first_text << i) != 0) {
            const std::uint32_t length = number(cursor.take(2), 0, 2);
            const bool is_utf16 = (flags & has_utf16) != 0;
            const std::vector<std::uint8_t> bytes = cursor.take(is_utf16 ? length * 2 : length);
            std::string text = is_utf16 ? utf8_from_utf16(bytes) : from_old_text(bytes);
            if (i == text_with_relative_target) {
                info.relative_target = std::move(text);
            } else if (i == text_with_arguments) {
                info.arguments = std::move(text);
            }
        }
    }

    std::vector<std::string> targets;
    for (int i = 0; i < most_blocks; ++i) {
        const std::vector<std::uint8_t> start = cursor.peek(8);
        const std::uint32_t size = number(start, 0);
        if (size < 4) {
            break;
        }
        if (number(start, 4) == block_with_target && targets.size() < most_targets) {
            const std::vector<std::uint8_t> block = cursor.peek(
                std::min<std::size_t>(size, start.size() + size_of_old_target + size_of_target));
            const std::span texts_in_it = from(block, start.size());
            targets.push_back(utf8_from_utf16(from(texts_in_it, size_of_old_target)));
            targets.push_back(
                from_old_text(texts_in_it.first(std::min(texts_in_it.size(), size_of_old_target))));
        }
        cursor.skip(size);
    }
    cursor.skip(4); // the zero at the end
    info.extra_bytes = contents.size() - cursor.place();

    targets.push_back(std::move(in_folders));
    targets.push_back(std::move(in_details));
    for (std::string& target : targets) {
        const bool is_known =
            std::ranges::any_of(info.targets, [&target](const std::string& other) {
                return is_same_path(target, other);
            });
        if (!target.empty() && !is_known) {
            info.targets.push_back(std::move(target));
        }
    }
    return info;
}

} // namespace ice
