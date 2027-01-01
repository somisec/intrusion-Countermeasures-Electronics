// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/byte_io.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// Makes a shortcut (.lnk), piece by piece. Leave out what the test doesn't need.
struct TestShortcut {
    // The list of folders, from the drive to the target.
    std::vector<std::u16string> folders{};
    int version_of_names = 9;
    bool has_long_names = true;

    // The path and its details.
    std::string local_path{};
    std::u16string newer_path{}; // the same in UTF-16
    std::string network_folder{};
    std::string rest_of_path{};

    // The texts, in this order.
    std::u16string description{};
    std::u16string relative_target{};
    std::u16string folder{};
    std::u16string arguments{};
    std::u16string icon{};
    bool has_old_texts = false;

    std::u16string target_with_variables{};
    std::string old_target_with_variables{};

    std::string after_the_end{};

    [[nodiscard]] std::vector<std::uint8_t> build() const
    {
        ice::ByteWriter file;
        file.bytes(std::array<std::uint8_t, 20>{0x4C, 0, 0,    0, 0x01, 0x14, 0x02, 0, 0, 0,
                                                0,    0, 0xC0, 0, 0,    0,    0,    0, 0, 0x46});
        const bool has_details =
            !local_path.empty() || !newer_path.empty() || !network_folder.empty();
        const std::array texts{&description, &relative_target, &folder, &arguments, &icon};
        std::uint32_t flags =
            (folders.empty() ? 0U : 1U) | (has_details ? 2U : 0U) | (has_old_texts ? 0U : 128U);
        for (std::size_t i = 0; i < texts.size(); ++i) {
            flags |= texts[i]->empty() ? 0U : 4U << i;
        }
        file.number32(flags);
        file.bytes(std::vector<std::uint8_t>(52));
        if (!folders.empty()) {
            write_folders(file);
        }
        if (has_details) {
            write_details(file);
        }
        for (const std::u16string* const text : texts) {
            if (!text->empty()) {
                file.number16(static_cast<std::uint16_t>(text->size()));
                if (has_old_texts) {
                    file.bytes(old_text(*text));
                } else {
                    write(file, *text);
                }
            }
        }
        if (!target_with_variables.empty() || !old_target_with_variables.empty()) {
            file.number32(0x314);
            file.number32(0xA0000001);
            write_padded(file, bytes_of(old_target_with_variables), 260);
            ice::ByteWriter newer;
            write(newer, target_with_variables);
            write_padded(file, newer.result(), 520);
        }
        file.number32(0);
        file.bytes(bytes_of(after_the_end));
        return file.result();
    }

private:
    static std::span<const std::uint8_t> bytes_of(std::string_view text)
    {
        return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
    }

    static std::vector<std::uint8_t> old_text(std::u16string_view text)
    {
        std::vector<std::uint8_t> result;
        for (const char16_t letter : text) {
            result.push_back(static_cast<std::uint8_t>(letter));
        }
        return result;
    }

    static void write(ice::ByteWriter& file, std::u16string_view text)
    {
        for (const char16_t letter : text) {
            file.number16(letter);
        }
    }

    static void write_padded(ice::ByteWriter& file, std::span<const std::uint8_t> bytes,
                             std::size_t size)
    {
        file.bytes(bytes);
        file.bytes(std::vector<std::uint8_t>(size - bytes.size()));
    }

    void write_folders(ice::ByteWriter& file) const
    {
        ice::ByteWriter list;
        // "This PC"
        list.number16(20);
        list.number16(0x501F);
        list.bytes(std::vector<std::uint8_t>(16, 0xAA));
        for (std::size_t i = 0; i < folders.size(); ++i) {
            if (i == 0) {
                write_drive(list, folders[0]);
            } else {
                write_step(list, folders[i], i + 1 == folders.size());
            }
        }
        list.number16(0);
        file.number16(static_cast<std::uint16_t>(list.result().size()));
        file.bytes(list.result());
    }

    static void write_drive(ice::ByteWriter& list, std::u16string_view name)
    {
        list.number16(25);
        list.bytes(std::array<std::uint8_t, 1>{0x2F});
        write_padded(list, old_text(name), 22);
    }

    void write_step(ice::ByteWriter& list, std::u16string_view name, bool is_file) const
    {
        ice::ByteWriter step;
        step.number16(is_file ? 0x32 : 0x31);
        step.number32(1234); // size
        step.number32(0);    // date
        step.number16(0x20); // attributes
        step.bytes(bytes_of("SHORT~1"));
        step.bytes(std::array<std::uint8_t, 1>{});
        const auto start_of_extra = static_cast<std::uint16_t>(step.result().size() + 2);
        if (has_long_names) {
            ice::ByteWriter extra;
            extra.number16(static_cast<std::uint16_t>(version_of_names));
            extra.number32(0xBEEF0004);
            extra.bytes(std::vector<std::uint8_t>(10)); // dates, and which Windows it was
            if (version_of_names >= 7) {
                extra.bytes(std::vector<std::uint8_t>(18));
            }
            extra.number16(0);
            if (version_of_names >= 9) {
                extra.number32(0);
            }
            if (version_of_names >= 8) {
                extra.number32(0);
            }
            write(extra, name);
            extra.number16(0);
            step.number16(static_cast<std::uint16_t>(extra.result().size() + 4));
            step.bytes(extra.result());
        }
        step.number16(start_of_extra);
        list.number16(static_cast<std::uint16_t>(step.result().size() + 2));
        list.bytes(step.result());
    }

    void write_details(ice::ByteWriter& file) const
    {
        const std::uint32_t size_of_start = newer_path.empty() ? 0x1C : 0x24;
        ice::ByteWriter network;
        if (!network_folder.empty()) {
            network.number32(static_cast<std::uint32_t>(20 + network_folder.size() + 1));
            network.number32(2);
            network.number32(20);
            network.number32(0);
            network.number32(0x20000);
            network.bytes(bytes_of(network_folder));
            network.bytes(std::array<std::uint8_t, 1>{});
        }
        ice::ByteWriter newer;
        write(newer, newer_path);
        newer.number16(0);

        const std::uint32_t place_of_path = size_of_start;
        const auto place_of_network =
            static_cast<std::uint32_t>(place_of_path + local_path.size() + 1);
        const auto place_of_rest =
            static_cast<std::uint32_t>(place_of_network + network.result().size());
        const auto place_of_newer =
            static_cast<std::uint32_t>(place_of_rest + rest_of_path.size() + 1);
        const auto size = static_cast<std::uint32_t>(
            place_of_newer + (newer_path.empty() ? 0 : newer.result().size()));
        file.number32(size);
        file.number32(size_of_start);
        file.number32(network_folder.empty() ? 1 : 2);
        file.number32(0);
        file.number32(network_folder.empty() ? place_of_path : 0);
        file.number32(network_folder.empty() ? 0 : place_of_network);
        file.number32(place_of_rest);
        if (!newer_path.empty()) {
            file.number32(place_of_newer);
            file.number32(0);
        }
        file.bytes(bytes_of(local_path));
        file.bytes(std::array<std::uint8_t, 1>{});
        file.bytes(network.result());
        file.bytes(bytes_of(rest_of_path));
        file.bytes(std::array<std::uint8_t, 1>{});
        if (!newer_path.empty()) {
            file.bytes(newer.result());
        }
    }
};
