// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/program_reader.h"

#include "ice/byte_io.h"
#include "ice/entropy.h"

#include <algorithm>
#include <array>
#include <exception>
#include <format>
#include <iterator>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace ice {
namespace {

// Windows gives out memory in pages of this size, also for a program.
constexpr std::uint64_t memory_page = 4096;

// If a name is longer, the rest is left out.
constexpr std::size_t longest_name = 4096;

// A list leads out of the program, or to nothing that makes sense.
class LeadsNowhere : public std::exception {};

// There is more than the limits allow.
class TooMuch : public DamagedData {
public:
    TooMuch() : DamagedData("it is too large for ICE") {}
};

// A step of 0 doesn't change the number. It can come from the file.
constexpr std::uint64_t round_down(std::uint64_t number, std::uint64_t step)
{
    return step != 0 ? number - number % step : number;
}

constexpr std::uint64_t round_up(std::uint64_t number, std::uint64_t step)
{
    return step != 0 ? round_down(number + step - 1, step) : number;
}

// A header, or one line of a table. The numbers in it are at fixed places.
template <std::size_t size> class Record {
public:
    [[nodiscard]] std::span<std::uint8_t> bytes() noexcept { return bytes_; }

    [[nodiscard]] std::uint16_t number16(std::size_t place) const
    {
        return static_cast<std::uint16_t>(number(place, 2));
    }
    [[nodiscard]] std::uint32_t number32(std::size_t place) const
    {
        return static_cast<std::uint32_t>(number(place, 4));
    }
    [[nodiscard]] std::uint64_t number64(std::size_t place) const { return number(place, 8); }

    // The lowest byte comes first.
    [[nodiscard]] std::uint64_t number(std::size_t place, std::size_t length) const
    {
        std::uint64_t result = 0;
        for (std::size_t i = length; i > 0; --i) {
            result = result << 8 | bytes_.at(place + i - 1);
        }
        return result;
    }

private:
    std::array<std::uint8_t, size> bytes_{};
};

// Names can have any bytes in them. This way, they can't do anything to the screen of the user.
void add_printable(std::string& text, std::uint8_t byte)
{
    if (byte >= 0x20 && byte < 0x7F) {
        text += static_cast<char>(byte);
    } else {
        text += std::format("\\x{:02x}", byte);
    }
}

// Reads small things from all over the file. Most of them are next to each other, so it keeps
// the last blocks in memory.
class File {
public:
    File(Contents& contents, std::size_t most_reads)
        : contents_(contents), size_(contents.size()), reads_left_(most_reads)
    {
    }

    [[nodiscard]] std::uint64_t size() const noexcept { return size_; }

    // Fills as much of `into` as there is from this place on, and gives how much that was.
    [[nodiscard]] std::size_t read(std::uint64_t place, std::span<std::uint8_t> into)
    {
        std::size_t done = 0;
        while (done < into.size() && place < size_) {
            const std::span<const std::uint8_t> block = block_at(place / block_size);
            const auto skip = static_cast<std::size_t>(place % block_size);
            if (skip >= block.size()) {
                break; // somebody has made the file shorter in the meantime
            }
            const std::size_t count = std::min(block.size() - skip, into.size() - done);
            std::ranges::copy(block.subspan(skip, count), into.subspan(done).begin());
            done += count;
            place += count;
        }
        return done;
    }

private:
    static constexpr std::size_t block_size = 16 * 1024;
    static constexpr std::size_t most_blocks = 16;

    struct Block {
        std::uint64_t number = 0;
        std::vector<std::uint8_t> bytes;
    };

    [[nodiscard]] std::span<const std::uint8_t> block_at(std::uint64_t number)
    {
        auto block = std::ranges::find(blocks_, number, &Block::number);
        if (block == blocks_.end()) {
            if (reads_left_ == 0) {
                throw TooMuch();
            }
            --reads_left_;
            Block fresh;
            if (blocks_.size() == most_blocks) {
                fresh =
                    std::move(blocks_.back()); // nobody has needed this one for the longest time
                blocks_.pop_back();
            }
            fresh.number = number;
            fresh.bytes.resize(block_size);
            fresh.bytes.resize(contents_.read(number * block_size, fresh.bytes));
            blocks_.push_back(std::move(fresh));
            block = std::prev(blocks_.end());
        }
        std::rotate(blocks_.begin(), block, std::next(block)); // to the front
        return blocks_.front().bytes;
    }

    Contents& contents_;
    const std::uint64_t size_;
    std::size_t reads_left_;
    std::vector<Block> blocks_; // the last one that was in use comes first
};

// Where Windows finds a list, and how large it is.
struct Directory {
    std::uint32_t address = 0;
    std::uint32_t size = 0;
};

struct Headers {
    std::uint16_t machine = 0;
    std::uint16_t characteristics = 0;
    std::uint32_t date = 0;
    std::uint32_t symbols_start = 0;
    std::uint32_t symbols_count = 0;
    std::uint64_t section_table = 0; // the place in the file
    std::uint16_t section_count = 0;

    bool is_64_bit = false;
    std::uint32_t entry_point = 0;
    std::uint64_t base = 0; // where the program would like to be in memory
    std::uint32_t section_alignment = 0;
    std::uint32_t file_alignment = 0;
    std::uint32_t size_in_memory = 0;
    std::uint32_t size_of_headers = 0;
    std::uint16_t subsystem = 0;
    BuildInfo build;

    // The place of every list in here is fixed.
    std::array<Directory, 16> directories{};
    [[nodiscard]] const Directory& exports() const { return directories[0]; }
    [[nodiscard]] const Directory& imports() const { return directories[1]; }
    [[nodiscard]] const Directory& signature() const { return directories[4]; }
    [[nodiscard]] const Directory& debug() const { return directories[6]; }
    [[nodiscard]] const Directory& addresses() const { return directories[12]; }
    [[nodiscard]] const Directory& delayed_imports() const { return directories[13]; }
    [[nodiscard]] const Directory& dotnet() const { return directories[14]; }

    // Normally, every section starts with a new page in memory.
    [[nodiscard]] bool has_pages() const { return section_alignment >= memory_page; }
    [[nodiscard]] bool is_driver() const { return subsystem == 1; }
};

struct Section {
    ProgramSection info;
    std::uint32_t size_in_headers = 0; // how much of it should be in the file
};

Headers read_headers(File& file)
{
    // This part is still from DOS. It says where the real start is.
    Record<64> dos;
    if (file.read(0, dos.bytes()) < 64 || dos.number16(0) != 0x5A4D) { // MZ
        throw DamagedData("it doesn't start like a Windows program");
    }
    const std::uint64_t start = dos.number32(60);

    Headers headers;
    Record<24> first;
    if (file.read(start, first.bytes()) < 24 || first.number32(0) != 0x4550) { // PE
        throw DamagedData("its headers are missing");
    }
    headers.machine = first.number16(4);
    headers.section_count = first.number16(6);
    headers.date = first.number32(8);
    headers.symbols_start = first.number32(12);
    headers.symbols_count = first.number32(16);
    headers.section_table = start + 24 + first.number16(20);
    headers.characteristics = first.number16(22);
    headers.build.headers_start = dos.number32(60);
    headers.build.characteristics = headers.characteristics;

    Record<240> second;
    const std::size_t count = file.read(start + 24, second.bytes());
    const std::uint16_t format = second.number16(0);
    if (format != 0x10B && format != 0x20B) {
        throw DamagedData("its headers have a format that ICE doesn't know");
    }
    headers.is_64_bit = format == 0x20B;
    const std::size_t place_of_directories = headers.is_64_bit ? 112 : 96;
    if (count < place_of_directories) {
        throw DamagedData("the file ends in the middle of its headers");
    }
    headers.entry_point = second.number32(16);
    headers.base = headers.is_64_bit ? second.number64(24) : second.number32(28);
    headers.section_alignment = second.number32(32);
    headers.file_alignment = second.number32(36);
    headers.size_in_memory = second.number32(56);
    headers.size_of_headers = second.number32(60);
    headers.subsystem = second.number16(68);

    BuildInfo& build = headers.build;
    build.linker = {static_cast<std::uint16_t>(second.number(2, 1)),
                    static_cast<std::uint16_t>(second.number(3, 1))};
    build.code_size = second.number32(4);
    build.data_size = second.number32(8);
    build.zeros_size = second.number32(12);
    build.base = headers.base;
    build.windows = {second.number16(40), second.number16(42)};
    build.own = {second.number16(44), second.number16(46)};
    build.subsystem = {second.number16(48), second.number16(50)};
    build.headers_size = headers.size_of_headers;
    build.has_checksum = second.number32(64) != 0;
    build.protections = second.number16(70);
    build.stack_size = headers.is_64_bit ? second.number64(72) : second.number32(72);

    // Some files say that there are more, but Windows doesn't look at those.
    const std::size_t directories = std::min<std::size_t>(second.number32(place_of_directories - 4),
                                                          headers.directories.size());
    for (std::size_t i = 0; i < directories; ++i) {
        const std::size_t place = place_of_directories + 8 * i;
        headers.directories.at(i) = {second.number32(place), second.number32(place + 4)};
    }
    return headers;
}

// Visual Studio writes a list of its tools between the part from DOS and the real headers. The
// list ends with the word Rich, and then comes the number that all of it is scrambled with.
//
// Normally, it starts at 0x80. In one of 1,000 programs, it doesn't, and then this finds nonsense.
// That's on purpose: pefile does the same, so the learned model knows these programs like that.
void read_tools(File& file, BuildInfo& build)
{
    constexpr std::uint64_t start = 0x80;
    constexpr std::uint64_t most_bytes = 64 * 1024;
    constexpr std::size_t first_tool = 16;
    constexpr std::array<std::uint8_t, 4> last_word{'R', 'i', 'c', 'h'};

    const std::uint64_t end = std::uint64_t{build.headers_start} + 24;
    if (end <= start) {
        return;
    }
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(std::min(end - start, most_bytes)));
    bytes.resize(file.read(start, bytes));
    const auto word = std::ranges::search(bytes, last_word);
    const auto size = static_cast<std::size_t>(word.begin() - bytes.begin());
    Record<4> key;
    if (word.empty() || size % 4 != 0 || file.read(start + size + 4, key.bytes()) < 4) {
        return;
    }
    // Every tool has eight bytes. The first two are its version.
    for (std::size_t place = first_tool; place < size; place += 8) {
        const int scrambled = bytes[place] | bytes[place + 1] << 8;
        const auto version = static_cast<std::uint16_t>(scrambled ^ key.number16(0));
        build.newest_tool = std::max(build.newest_tool, version);
        ++build.tool_count;
    }
}

void add_problem(ProgramInfo& info, ProgramProblem problem)
{
    if (std::ranges::find(info.problems, problem) == info.problems.end()) {
        info.problems.push_back(problem);
    }
}

std::string section_name(const Record<40>& line)
{
    std::size_t size = 8;
    while (size > 0 && line.number(size - 1, 1) == 0) {
        --size;
    }
    std::string name;
    for (std::size_t i = 0; i < size; ++i) {
        add_printable(name, static_cast<std::uint8_t>(line.number(i, 1)));
    }
    return name;
}

std::vector<Section> read_sections(File& file, const Headers& headers, ProgramInfo& info)
{
    std::vector<Section> sections;
    for (std::size_t i = 0; i < headers.section_count; ++i) {
        Record<40> line;
        if (file.read(headers.section_table + 40 * i, line.bytes()) < 40) {
            add_problem(info, ProgramProblem::file_ends_early);
            break;
        }
        ProgramSection section;
        section.name = section_name(line);
        section.memory_size = line.number32(8);
        section.address = line.number32(12);
        const std::uint32_t rights = line.number32(36);
        section.can_run = (rights & 0x2000'0000) != 0;
        section.can_read = (rights & 0x4000'0000) != 0;
        section.can_write = (rights & 0x8000'0000) != 0;

        const std::uint32_t size = line.number32(16);
        const std::uint32_t start = line.number32(20);
        if (size != 0 && start != 0) {
            // Windows rounds the start down to 512 bytes. A file can have another number there,
            // so that other programs look at the wrong place.
            const std::uint64_t real_start = headers.has_pages() ? round_down(start, 512) : start;
            const std::uint64_t end = std::uint64_t{start} + size;
            if (end > file.size()) {
                add_problem(info, ProgramProblem::file_ends_early);
            }
            if (real_start < file.size()) {
                section.in_file = {real_start, std::min(end, file.size()) - real_start};
            }
        }
        sections.push_back({std::move(section), size});
    }
    return sections;
}

// Finds things by their address in memory, as if Windows had loaded the program.
class Image {
public:
    Image(File& file, const Headers& headers, const std::vector<Section>& sections) : file_(file)
    {
        // Some drivers are so small that several sections share a page. Then Windows doesn't
        // load them one by one, but takes the whole file as it is.
        const auto is_in_place = [](const Section& section) {
            return section.info.in_file.size == 0 ||
                   section.info.in_file.start == section.info.address;
        };
        if (!headers.has_pages() && std::ranges::all_of(sections, is_in_place)) {
            regions_.push_back({.size = round_up(headers.size_in_memory, memory_page),
                                .in_file = {0, file.size()}});
            return;
        }
        regions_.push_back({.size = round_up(headers.size_of_headers, memory_page),
                            .in_file = {0, headers.size_of_headers}});
        for (const auto& [section, size_in_headers] : sections) {
            Region region;
            region.address = section.address;
            region.size = round_up(
                section.memory_size != 0 ? section.memory_size : section.in_file.size, memory_page);
            region.in_file = section.in_file;
            // Windows also loads what is left of the last step in the file.
            region.in_file.size =
                round_up(section.in_file.start + section.in_file.size, headers.file_alignment) -
                section.in_file.start;
            regions_.push_back(region);
        }
        std::ranges::stable_sort(regions_, {}, &Region::address);
    }

    // Throws LeadsNowhere if there isn't enough at this address.
    template <std::size_t size> [[nodiscard]] Record<size> record(std::uint64_t address)
    {
        Record<size> result;
        if (read(address, result.bytes()) < size) {
            throw LeadsNowhere();
        }
        return result;
    }

    // Gives a name, up to the zero byte at its end. Throws LeadsNowhere if there is none.
    [[nodiscard]] std::string text(std::uint64_t address)
    {
        std::string result;
        std::array<std::uint8_t, 64> bytes{};
        for (std::size_t size = 0; size < longest_name; size += bytes.size()) {
            const std::size_t count = read(address + size, bytes);
            for (std::size_t i = 0; i < count; ++i) {
                if (bytes.at(i) == 0) {
                    return result;
                }
                add_printable(result, bytes.at(i));
            }
            if (count < bytes.size()) {
                throw LeadsNowhere();
            }
        }
        return result + "...";
    }

private:
    struct Region {
        std::uint64_t address = 0;
        std::uint64_t size = 0;
        FilePart in_file; // the rest of the region is zeros
    };

    [[nodiscard]] const Region* find(std::uint64_t address) const
    {
        const auto next = std::ranges::upper_bound(regions_, address, {}, &Region::address);
        if (next == regions_.begin()) {
            return nullptr;
        }
        const Region& region = *std::prev(next);
        return address - region.address < region.size ? &region : nullptr;
    }

    // Fills as much of `into` as there is from this address on, and gives how much that was.
    [[nodiscard]] std::size_t read(std::uint64_t address, std::span<std::uint8_t> into)
    {
        std::size_t done = 0;
        while (done < into.size()) {
            const Region* const region = find(address + done);
            if (region == nullptr) {
                break;
            }
            const std::uint64_t offset = address + done - region->address;
            const std::span<std::uint8_t> part =
                into.subspan(done, static_cast<std::size_t>(std::min<std::uint64_t>(
                                       into.size() - done, region->size - offset)));
            fill(*region, offset, part);
            done += part.size();
        }
        return done;
    }

    void fill(const Region& region, std::uint64_t offset, std::span<std::uint8_t> part)
    {
        std::size_t from_file = 0;
        if (offset < region.in_file.size) {
            from_file = static_cast<std::size_t>(
                std::min<std::uint64_t>(part.size(), region.in_file.size - offset));
            from_file = file_.read(region.in_file.start + offset, part.first(from_file));
        }
        std::ranges::fill(part.subspan(from_file), std::uint8_t{0});
    }

    File& file_;
    std::vector<Region> regions_; // sorted by address
};

// How much ICE may still read of a list.
class Allowance {
public:
    explicit Allowance(const ProgramLimits& limits)
        : functions_(limits.functions), text_(limits.text)
    {
    }

    void use_one()
    {
        if (functions_ == 0) {
            throw TooMuch();
        }
        --functions_;
    }

    [[nodiscard]] std::string use(std::string text)
    {
        if (text.size() > text_) {
            throw TooMuch();
        }
        text_ -= text.size();
        return text;
    }

private:
    std::size_t functions_;
    std::size_t text_;
};

// Reads what a program uses from one library, up to the zero at the end of the list. In a normal
// program, the places of the names count from its start, and `base` is 0.
void read_functions(Image& image, std::uint64_t address, std::uint64_t base, bool is_64_bit,
                    Allowance& allowance, std::vector<ImportedFunction>& functions)
{
    const std::size_t size = is_64_bit ? 8 : 4;
    const std::uint64_t only_a_number = std::uint64_t{1} << (8 * size - 1);
    for (;; address += size) {
        const std::uint64_t entry =
            is_64_bit ? image.record<8>(address).number64(0) : image.record<4>(address).number32(0);
        if (entry == 0) {
            return;
        }
        allowance.use_one();
        if ((entry & only_a_number) != 0) {
            functions.push_back({.name = {}, .number = static_cast<std::uint16_t>(entry)});
            continue;
        }
        // In front of the name, there is a hint for Windows where to look for it first.
        const std::uint64_t name =
            (base == 0 ? std::uint64_t{static_cast<std::uint32_t>(entry)} : entry - base) + 2;
        functions.push_back({.name = allowance.use(image.text(name)), .number = 0});
        if (functions.back().name.empty()) {
            functions.pop_back();
            throw LeadsNowhere();
        }
    }
}

// Windows doesn't always look at the list of libraries. If the headers don't say where the
// addresses of the functions belong, the list has to start in a section, and in the part of it
// that the headers have promised. Drivers are different, because another part of Windows loads
// them.
bool does_windows_read_imports(const Headers& headers, const std::vector<Section>& sections)
{
    const std::uint32_t start = headers.imports().address;
    return headers.addresses().address != 0 || headers.is_driver() ||
           std::ranges::any_of(sections, [start](const Section& section) {
               return start >= section.info.address &&
                      start - section.info.address < section.size_in_headers;
           });
}

// The way through this list is exactly the one of Windows, so nobody can show ICE other functions
// than those that the program really gets. windows_loader_test.cpp compares both.
void read_imports(Image& image, const Headers& headers, const std::vector<Section>& sections,
                  Allowance& allowance, ProgramInfo& info)
{
    if (headers.imports().address != 0 && !does_windows_read_imports(headers, sections)) {
        const Record<20> line = image.record<20>(headers.imports().address);
        if (line.number32(12) != 0 && line.number32(16) != 0) {
            add_problem(info, ProgramProblem::ignored_imports);
        }
        return;
    }
    const auto is_empty = [&](std::uint32_t list) {
        return (headers.is_64_bit ? image.record<8>(list).number64(0)
                                  : image.record<4>(list).number32(0)) == 0;
    };
    for (std::uint64_t address = headers.imports().address; address != 0; address += 20) {
        const Record<20> line = image.record<20>(address);
        const std::uint32_t names = line.number32(0);
        const std::uint32_t name = line.number32(12);
        const std::uint32_t functions = line.number32(16);
        if (name == 0 || functions == 0) {
            return; // here, Windows stops too
        }
        allowance.use_one();
        // There are two lists with the same functions, because Windows writes over the second
        // one. Some old programs only have that, and then Windows uses it for both.
        const bool has_both = names != 0 && names <= headers.size_in_memory;
        if (is_empty(functions) && !headers.is_driver()) {
            if (has_both && !is_empty(names)) {
                add_problem(info, ProgramProblem::ignored_imports);
            }
            continue; // Windows doesn't even load this library
        }
        ImportedLibrary& library = info.imports.emplace_back();
        library.name = allowance.use(image.text(name));
        read_functions(image, has_both ? names : functions, 0, headers.is_64_bit, allowance,
                       library.functions);
    }
}

void read_delayed_imports(Image& image, const Headers& headers, Allowance& allowance,
                          ProgramInfo& info)
{
    for (std::uint64_t address = headers.delayed_imports().address; address != 0; address += 32) {
        const Record<32> line = image.record<32>(address);
        if (line.number32(4) == 0) {
            return;
        }
        // Programs from Visual C++ 6 have complete addresses in here, and in the list as well.
        const std::uint64_t base = (line.number32(0) & 1) != 0 ? 0 : headers.base;
        allowance.use_one();
        ImportedLibrary& library = info.imports.emplace_back();
        library.delayed = true;
        library.name = allowance.use(image.text(line.number32(4) - base));
        read_functions(image, line.number32(16) - base, base, headers.is_64_bit, allowance,
                       library.functions);
    }
}

void read_exports(Image& image, const Headers& headers, Allowance& allowance, ProgramInfo& info)
{
    const std::uint64_t start = headers.exports().address;
    if (start == 0) {
        return;
    }
    const Record<40> table = image.record<40>(start);
    const std::uint32_t first_number = table.number32(16);
    const std::uint32_t name_count = table.number32(24);
    const std::uint64_t addresses = table.number32(28);
    const std::uint64_t names = table.number32(32);
    const std::uint64_t numbers = table.number32(36);
    if (table.number32(12) != 0) {
        info.own_name = allowance.use(image.text(table.number32(12)));
    }

    // If the address of a function is in the list itself, there is a text instead of code. It
    // says which function in another library does the work.
    const auto add = [&](std::string name, std::uint32_t index, std::uint32_t address) {
        ExportedFunction function{std::move(name), first_number + index, {}};
        if (address >= start && address - start < headers.exports().size) {
            function.forwarded_to = allowance.use(image.text(address));
        }
        info.exports.push_back(std::move(function));
    };
    const auto address_of = [&](std::uint32_t index) {
        return image.record<4>(addresses + 4 * std::uint64_t{index}).number32(0);
    };

    // Nobody can ask for a higher number than this.
    constexpr std::uint32_t most_functions = 65'536;
    const std::uint32_t function_count = std::min(table.number32(20), most_functions);
    std::vector<bool> has_name(function_count);
    for (std::uint32_t i = 0; i < name_count; ++i) {
        allowance.use_one();
        const std::uint32_t index = image.record<2>(numbers + 2 * std::uint64_t{i}).number16(0);
        if (index >= function_count) {
            throw LeadsNowhere();
        }
        has_name[index] = true;
        const std::uint32_t name = image.record<4>(names + 4 * std::uint64_t{i}).number32(0);
        if (const std::uint32_t address = address_of(index); address != 0) {
            add(allowance.use(image.text(name)), index, address);
        }
    }
    for (std::uint32_t index = 0; index < function_count; ++index) {
        if (const std::uint32_t address = address_of(index); address != 0 && !has_name[index]) {
            allowance.use_one();
            add({}, index, address);
        }
    }
    if (table.number32(20) > most_functions) {
        throw TooMuch();
    }
}

// Whether there is only a number that looks like a date. That way, everybody who builds the
// program gets the same file.
bool has_no_date(Image& image, const Headers& headers)
{
    constexpr std::uint32_t size_of_line = 28;
    const std::uint32_t count = std::min(headers.debug().size / size_of_line, 100U);
    for (std::uint32_t i = 0; i < count; ++i) {
        const std::uint64_t address = headers.debug().address + std::uint64_t{size_of_line} * i;
        if (image.record<size_of_line>(address).number32(12) == 16) {
            return true;
        }
    }
    return false;
}

bool is_dotnet(Image& image, const Headers& headers)
{
    constexpr std::uint32_t size_of_header = 72;
    return headers.dotnet().address != 0 &&
           image.record<size_of_header>(headers.dotnet().address).number32(0) >= size_of_header;
}

// Reads one part of the program. If it's damaged, the others can still be fine.
template <typename Read> void try_to_read(ProgramInfo& info, ProgramProblem if_damaged, Read read)
{
    try {
        read();
    } catch (const LeadsNowhere&) {
        add_problem(info, if_damaged);
    } catch (const TooMuch&) {
        add_problem(info, ProgramProblem::too_many_functions);
    }
}

// The same for a question that has a simple answer.
template <typename Ask> bool is_true(Ask ask)
{
    try {
        return ask();
    } catch (const LeadsNowhere&) {
        return false;
    } catch (const TooMuch&) {
        return false;
    }
}

FilePart find_signature(File& file, const Headers& headers)
{
    // This is the only list with a place in the file. Windows doesn't load it into memory.
    const FilePart part{headers.signature().address, headers.signature().size};
    Record<8> start;
    const bool is_there = part.start != 0 && part.size >= 8 &&
                          part.start + part.size <= file.size() &&
                          file.read(part.start, start.bytes()) == 8;
    return is_there && start.number16(6) == 2 ? part : FilePart{};
}

FilePart find_symbols(File& file, const Headers& headers)
{
    if (headers.symbols_start == 0 || headers.symbols_count == 0) {
        return {};
    }
    FilePart part{headers.symbols_start, std::uint64_t{18} * headers.symbols_count};
    // Long names come after that, with their size at the start.
    Record<4> size;
    if (file.read(part.start + part.size, size.bytes()) == 4) {
        part.size += size.number32(0);
    }
    return part.start + part.size <= file.size() ? part : FilePart{};
}

// What is left of some parts if `known` doesn't count.
std::vector<FilePart> without(const std::vector<FilePart>& parts, const FilePart& known)
{
    std::vector<FilePart> result;
    const std::uint64_t known_end = known.start + known.size;
    for (const FilePart& part : parts) {
        const std::uint64_t end = part.start + part.size;
        const std::uint64_t left = std::clamp(known.start, part.start, end);
        const std::uint64_t right = std::clamp(known_end, left, end);
        result.push_back({part.start, left - part.start});
        result.push_back({right, end - right});
    }
    // A few bytes only fill up the space in front of the next part.
    std::erase_if(result, [](const FilePart& part) { return part.size < 8; });
    return result;
}

std::vector<FilePart> find_overlay(const File& file, const Headers& headers,
                                   const std::vector<Section>& sections, const ProgramInfo& info)
{
    std::uint64_t end = std::min<std::uint64_t>(headers.size_of_headers, file.size());
    for (const Section& section : sections) {
        end = std::max(end, section.info.in_file.start + section.info.in_file.size);
    }
    return without(without({{end, file.size() - end}}, info.signature), info.symbols);
}

// PyInstaller puts a program in Python behind the last section, and this mark is close to the end
// of it.
bool is_python(File& file, const std::vector<FilePart>& overlay)
{
    constexpr std::array<std::uint8_t, 8> mark{'M', 'E', 'I', 0x0C, 0x0B, 0x0A, 0x0B, 0x0E};
    if (overlay.empty()) {
        return false;
    }
    std::array<std::uint8_t, 4096> buffer{};
    const FilePart& last = overlay.back();
    const std::uint64_t size = std::min<std::uint64_t>(last.size, buffer.size());
    const std::size_t count = file.read(last.start + last.size - size,
                                        std::span(buffer).first(static_cast<std::size_t>(size)));
    return !std::ranges::search(std::span(buffer).first(count), mark).empty();
}

// Measures the entropy of parts of the file. Many sections can share the same large part, so the
// more there are, the smaller are the pieces that this takes from each. It never leaves one out,
// because then somebody could hide a section behind many others.
class Meter {
public:
    Meter(Contents& contents, const ProgramLimits& limits, std::size_t part_count)
        : contents_(contents),
          most_per_part_(std::min(limits.measured_per_section,
                                  limits.measured / std::max<std::size_t>(part_count, 1))),
          block_(static_cast<std::size_t>(std::clamp<std::uint64_t>(most_per_part_, 1, 64 * 1024)))
    {
    }

    [[nodiscard]] std::optional<double> measure(const std::vector<FilePart>& parts)
    {
        Entropy entropy;
        for (const FilePart& part : parts) {
            add(entropy, part);
        }
        return entropy.result();
    }

private:
    void add(Entropy& entropy, const FilePart& part)
    {
        const std::uint64_t block_size = block_.size();
        const bool completely = part.size <= most_per_part_;
        const std::uint64_t count =
            completely ? round_up(part.size, block_size) / block_size : most_per_part_ / block_size;
        for (std::uint64_t i = 0; i < count; ++i) {
            // The first block is at the start of the part, and the last one at its end.
            const std::uint64_t offset =
                completely ? i * block_size
                           : (part.size - block_size) / std::max<std::uint64_t>(count - 1, 1) * i;
            const std::uint64_t size = std::min(block_size, part.size - offset);
            const std::span<std::uint8_t> block =
                std::span(block_).first(static_cast<std::size_t>(size));
            entropy.add(block.first(contents_.read(part.start + offset, block)));
        }
    }

    Contents& contents_;
    const std::uint64_t most_per_part_;
    std::vector<std::uint8_t> block_;
};

Processor to_processor(std::uint16_t machine)
{
    switch (machine) {
    case 0x014C:
        return Processor::x86;
    case 0x8664:
        return Processor::x64;
    case 0x01C0:
    case 0x01C2:
    case 0x01C4:
        return Processor::arm;
    case 0xAA64:
        return Processor::arm64;
    default:
        return Processor::other;
    }
}

ProgramKind to_kind(const Headers& headers)
{
    if ((headers.characteristics & 0x2000) != 0) {
        return ProgramKind::library;
    }
    switch (headers.subsystem) {
    case 1:
        return ProgramKind::driver;
    case 2:
        return ProgramKind::window;
    case 3:
        return ProgramKind::terminal;
    case 10:
    case 11:
    case 12:
    case 13:
    case 16:
        return ProgramKind::firmware;
    default:
        return ProgramKind::other;
    }
}

} // namespace

ProgramInfo read_program(Contents& contents, const ProgramLimits& limits)
{
    File file(contents, limits.reads);
    const Headers headers = read_headers(file);
    ProgramInfo info;
    info.processor = to_processor(headers.machine);
    info.kind = to_kind(headers);
    info.is_64_bit = headers.is_64_bit;
    info.entry_point = headers.entry_point;
    info.memory_size = headers.size_in_memory;
    info.memory_step = headers.section_alignment;
    std::ranges::transform(headers.directories, info.list_sizes.begin(), &Directory::size);
    info.file_size = file.size();
    info.build = headers.build;
    read_tools(file, info.build);
    const std::vector<Section> sections = read_sections(file, headers, info);
    for (const Section& section : sections) {
        if (info.sections.size() == limits.sections) {
            add_problem(info, ProgramProblem::too_many_sections);
            break;
        }
        info.sections.push_back(section.info);
    }

    Image image(file, headers, sections);
    info.is_dotnet = is_true([&] { return is_dotnet(image, headers); });
    if (headers.date != 0 && !is_true([&] { return has_no_date(image, headers); })) {
        info.date = headers.date;
    }
    info.signature = find_signature(file, headers);
    info.symbols = find_symbols(file, headers);

    Allowance for_imports(limits);
    try_to_read(info, ProgramProblem::imports_damaged,
                [&] { read_imports(image, headers, sections, for_imports, info); });
    try_to_read(info, ProgramProblem::imports_damaged,
                [&] { read_delayed_imports(image, headers, for_imports, info); });
    Allowance for_exports(limits);
    try_to_read(info, ProgramProblem::exports_damaged,
                [&] { read_exports(image, headers, for_exports, info); });

    const std::vector<FilePart> overlay = find_overlay(file, headers, sections, info);
    Meter meter(contents, limits, info.sections.size() + overlay.size());
    for (ProgramSection& section : info.sections) {
        section.entropy = meter.measure({section.in_file});
    }
    info.is_python = is_python(file, overlay);
    if (!overlay.empty()) {
        info.overlay.start = overlay.front().start;
        for (const FilePart& part : overlay) {
            info.overlay.size += part.size;
        }
        info.overlay_entropy = meter.measure(overlay);
    }
    return info;
}

} // namespace ice
