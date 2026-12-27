// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// The lowest byte comes first, like everywhere in a Windows program.
inline std::string to_bytes_of(std::uint64_t number, std::size_t size)
{
    std::string bytes;
    for (std::size_t i = 0; i < size; ++i) {
        bytes += static_cast<char>(number & 0xFF);
        number >>= 8;
    }
    return bytes;
}

// Writes a number over what is there.
inline void put(std::string& program, std::size_t place, std::uint64_t number, std::size_t size)
{
    program.replace(place, size, to_bytes_of(number, size));
}

[[nodiscard]] inline std::uint32_t number_at(const std::string& program, std::size_t place)
{
    std::uint32_t number = 0;
    for (std::size_t i = 4; i > 0; --i) {
        number = number << 8 | static_cast<std::uint8_t>(program.at(place + i - 1));
    }
    return number;
}

// Puts together a small Windows program for a test. There is no code in it, so it can't do
// anything.
struct TestProgram {
    static constexpr std::uint32_t can_run = 0x6000'0000; // and Windows can read it
    static constexpr std::uint32_t can_read = 0x4000'0000;
    static constexpr std::uint32_t can_write = 0xC000'0000; // the same here

    struct Section {
        std::string name;
        std::string data;
        std::uint32_t rights = can_read;
        std::uint32_t memory_size = 0; // 0 is as large as the data
    };
    struct Library {
        std::string name;
        std::vector<std::string> functions; // "#17" asks for number 17
    };
    struct Function {
        std::string name; // can be empty
        std::string forwarded_to;
    };

    bool is_64_bit = true;
    bool is_library = false;
    std::vector<Section> sections{{".text", std::string(600, 'c'), can_run}};
    std::vector<Library> imports;
    std::vector<Library> delayed_imports;
    std::vector<Function> exports; // the first one gets number 5
    std::string overlay;           // behind the last section
    std::string signature;         // behind that

    // Where things are in the finished program.
    static constexpr std::size_t start = 0x80; // of the real headers
    [[nodiscard]] std::size_t directory(std::size_t number) const
    {
        return start + 24 + (is_64_bit ? 112 : 96) + 8 * number;
    }
    [[nodiscard]] std::size_t section(std::size_t number) const
    {
        return directory(16) + 40 * number;
    }

    [[nodiscard]] std::string build() const;

private:
    // The data of a section. It gives the address of everything that somebody adds.
    class Data {
    public:
        explicit Data(std::uint32_t address) : address_(address) {}

        std::uint32_t add(std::string_view more)
        {
            const auto address = static_cast<std::uint32_t>(address_ + bytes_.size());
            bytes_ += more;
            return address;
        }
        std::uint32_t add_text(std::string_view text) { return add(std::string(text) + '\0'); }
        std::uint32_t next() const { return address_ + static_cast<std::uint32_t>(bytes_.size()); }
        const std::string& bytes() const { return bytes_; }

    private:
        std::uint32_t address_;
        std::string bytes_;
    };

    [[nodiscard]] std::string list_of(Data& data, const Library& library) const
    {
        const std::size_t size = is_64_bit ? 8 : 4;
        std::string list;
        for (const std::string& function : library.functions) {
            if (function.starts_with('#')) {
                list += to_bytes_of(
                    std::stoull(function.substr(1)) | std::uint64_t{1} << (8 * size - 1), size);
            } else {
                const std::uint32_t name = data.add(std::string(2, '\0'));
                data.add_text(function);
                list += to_bytes_of(name, size);
            }
        }
        return list + std::string(size, '\0');
    }

    std::uint32_t add_imports(Data& data) const
    {
        std::string table;
        for (const Library& library : imports) {
            const std::uint32_t name = data.add_text(library.name);
            const std::string list = list_of(data, library);
            table += to_bytes_of(data.add(list), 4) + std::string(8, '\0');
            table += to_bytes_of(name, 4) + to_bytes_of(data.add(list), 4);
        }
        return data.add(table + std::string(20, '\0'));
    }

    std::uint32_t add_delayed_imports(Data& data) const
    {
        std::string table;
        for (const Library& library : delayed_imports) {
            const std::uint32_t name = data.add_text(library.name);
            const std::uint32_t list = data.add(list_of(data, library));
            table += to_bytes_of(1, 4) + to_bytes_of(name, 4) + std::string(8, '\0');
            table += to_bytes_of(list, 4) + std::string(12, '\0');
        }
        return data.add(table + std::string(32, '\0'));
    }

    // Everything between the start and the end of this belongs to the list, so the texts of
    // forwarded functions have to be in there too.
    std::uint32_t add_exports(Data& data) const
    {
        const std::uint32_t begin = data.next();
        const std::uint32_t after_table = begin + 40;
        Data rest(after_table);
        const std::uint32_t own_name = rest.add_text("test.dll");
        std::string addresses;
        std::string names;
        std::string numbers;
        std::uint32_t name_count = 0;
        for (std::size_t i = 0; i < exports.size(); ++i) {
            const Function& function = exports[i];
            addresses += to_bytes_of(
                function.forwarded_to.empty() ? 0x1000 : rest.add_text(function.forwarded_to), 4);
            if (!function.name.empty()) {
                names += to_bytes_of(rest.add_text(function.name), 4);
                numbers += to_bytes_of(i, 2);
                ++name_count;
            }
        }
        const std::uint32_t address_list = rest.add(addresses);
        const std::uint32_t name_list = rest.add(names);
        const std::uint32_t number_list = rest.add(numbers);
        data.add(std::string(12, '\0') + to_bytes_of(own_name, 4) + to_bytes_of(5, 4) +
                 to_bytes_of(exports.size(), 4) + to_bytes_of(name_count, 4) +
                 to_bytes_of(address_list, 4) + to_bytes_of(name_list, 4) +
                 to_bytes_of(number_list, 4));
        data.add(rest.bytes());
        return begin;
    }
};

inline std::string TestProgram::build() const
{
    // The first section starts at 0x400 in the file and at 0x1000 in memory, unless the headers
    // need more space because there are a lot of sections.
    const std::size_t section_count = sections.size() + (imports.empty() ? 0U : 1U) +
                                      (delayed_imports.empty() ? 0U : 1U) +
                                      (exports.empty() ? 0U : 1U);
    const std::size_t size_of_headers =
        std::max<std::size_t>((section(section_count) + 511) / 512 * 512, 0x400);
    const auto first_address =
        static_cast<std::uint32_t>((size_of_headers + 0xFFF) / 0x1000 * 0x1000);

    std::string directories(128, '\0');
    std::vector<Section> all = sections;
    const auto next_address = [&all, first_address] {
        std::uint32_t address = first_address;
        for (const Section& one : all) {
            const auto size =
                std::max(one.memory_size, static_cast<std::uint32_t>(one.data.size()));
            address += (size + 0xFFF) / 0x1000 * 0x1000;
        }
        return address;
    };
    const auto add_list = [&](const char* name, std::size_t number, auto add) {
        Data data(next_address());
        const std::uint32_t address = add(data);
        put(directories, 8 * number, address, 4);
        put(directories, 8 * number + 4, data.next() - address, 4);
        all.push_back({name, data.bytes(), can_read, 0});
    };
    if (!imports.empty()) {
        add_list(".idata", 1, [this](Data& data) { return add_imports(data); });
    }
    if (!delayed_imports.empty()) {
        add_list(".didat", 13, [this](Data& data) { return add_delayed_imports(data); });
    }
    if (!exports.empty()) {
        add_list(".edata", 0, [this](Data& data) { return add_exports(data); });
    }

    std::string table;
    std::string contents;
    std::uint32_t address = first_address;
    for (const Section& one : all) {
        std::string data = one.data;
        data.resize((data.size() + 511) / 512 * 512);
        const std::size_t memory_size = one.memory_size != 0 ? one.memory_size : one.data.size();
        std::string name = one.name;
        name.resize(8);
        table += name + to_bytes_of(memory_size, 4) + to_bytes_of(address, 4);
        table += to_bytes_of(data.size(), 4);
        table += to_bytes_of(data.empty() ? 0 : size_of_headers + contents.size(), 4);
        table += std::string(12, '\0') + to_bytes_of(one.rights, 4);
        contents += data;
        address += static_cast<std::uint32_t>((std::max(memory_size, one.data.size()) + 0xFFF) /
                                              0x1000 * 0x1000);
    }
    contents += overlay;
    if (!signature.empty()) {
        contents.resize((contents.size() + 7) / 8 * 8);
        put(directories, 32, size_of_headers + contents.size(), 4);
        put(directories, 36, signature.size() + 8, 4);
        contents += to_bytes_of(signature.size() + 8, 4) + to_bytes_of(0x200, 2);
        contents += to_bytes_of(2, 2) + signature;
    }

    std::string program = "MZ" + std::string(58, '\0') + to_bytes_of(start, 4);
    program.resize(start);
    program += std::string("PE\0\0", 4) + to_bytes_of(is_64_bit ? 0x8664 : 0x14C, 2);
    program += to_bytes_of(all.size(), 2) + to_bytes_of(1'700'000'000, 4) + std::string(8, '\0');
    program += to_bytes_of(is_64_bit ? 240 : 224, 2) + to_bytes_of(is_library ? 0x2022 : 0x22, 2);
    program += to_bytes_of(is_64_bit ? 0x20B : 0x10B, 2) + std::string(14, '\0');
    // The first code that runs, and the start of all code
    program += to_bytes_of(first_address + 0x10, 4) + to_bytes_of(first_address, 4);
    program +=
        is_64_bit ? to_bytes_of(0x1'4000'0000, 8) : to_bytes_of(0, 4) + to_bytes_of(0x40'0000, 4);
    program += to_bytes_of(0x1000, 4) + to_bytes_of(0x200, 4) + to_bytes_of(6, 8);
    program += to_bytes_of(6, 8) + to_bytes_of(address, 4) + to_bytes_of(size_of_headers, 4);
    program += std::string(4, '\0') + to_bytes_of(3, 2) + std::string(2, '\0');
    for (const std::uint32_t memory : {0x10'0000U, 0x1000U, 0x10'0000U, 0x1000U}) {
        program += to_bytes_of(memory, is_64_bit ? 8 : 4); // for the program to work with
    }
    program += std::string(4, '\0') + to_bytes_of(16, 4);
    program += directories + table;
    program.resize(size_of_headers);
    return program + contents;
}
