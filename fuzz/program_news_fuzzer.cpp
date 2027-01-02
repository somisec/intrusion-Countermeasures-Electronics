// SPDX-License-Identifier: GPL-3.0-or-later
//
// Throws random reports about programs at the class that turns them into news for the user, and
// random messages at the function that reads the news. ice-service.exe does the first of these, and
// it has more rights than the rest of ICE.
#include "../tests/test_windows_report.h"
#include "ice/byte_io.h"
#include "ice/program_news.h"
#include "ice/running_programs.h"
#include "ice/windows_reports.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace {

void check(const std::optional<ice::RunningPrograms::News>& news)
{
    if (!news) {
        return;
    }
    if (!news->user.starts_with("S-1-5-21-") && !news->user.starts_with("S-1-12-1-")) {
        std::abort(); // that isn't a person
    }
    if (ice::read_program_news(to_bytes(news->news)) != news->news) {
        std::abort();
    }
}

// The first byte says what it is, and the next two how long it is.
void take_reports(std::span<const std::uint8_t> data)
{
    ice::RunningPrograms programs(u"\\Device\\HarddiskVolume3\\Windows");
    ice::ByteReader reader(data);
    while (reader.bytes_left() > 3) {
        const int kind = reader.bytes(1)[0] % 5;
        const std::size_t size = std::min<std::size_t>(reader.number16(), reader.bytes_left());
        const std::span<const std::uint8_t> report = reader.bytes(size);
        try {
            switch (kind) {
            case 0:
                programs.was_running(ice::read_process_report(report));
                break;
            case 1: {
                const ice::ProcessReport program = ice::read_process_report(report);
                programs.has_started(program, program.parent ^ (report.back() & 4), 1);
                break;
            }
            case 2:
                programs.has_ended(ice::read_process_report(report));
                break;
            case 3:
                check(programs.had_loaded(ice::read_load_report(report)));
                break;
            default:
                check(programs.has_loaded(ice::read_load_report(report)));
                break;
            }
        } catch (const ice::DamagedData&) {
            // That's the right answer to nonsense.
        }
    }
    for (const std::string& user : programs.users()) {
        for (const ice::ProgramNews& news : programs.programs_of(user)) {
            check(ice::RunningPrograms::News{user, news});
        }
    }
}

void add(std::vector<std::uint8_t>& all, std::uint8_t kind, const std::vector<std::uint8_t>& report)
{
    ice::ByteWriter writer;
    writer.bytes({&kind, 1});
    writer.number16(static_cast<std::uint16_t>(report.size()));
    writer.bytes(report);
    all.insert(all.end(), writer.result().begin(), writer.result().end());
}

std::vector<std::uint8_t> intact_input(unsigned int seed)
{
    std::vector<std::uint8_t> all;
    switch (seed % 3) {
    case 0:
        add(all, 0, process_report(4, 0, 0, "System", u""));
        add(all, 0, process_report(8, 4, 1001, "a.exe", u"a.exe"));
        add(all, 3, load_report(8, u"\\Device\\HarddiskVolume3\\a.exe"));
        add(all, 1, process_report(12, 8, 1001, "b.exe", u"b.exe"));
        add(all, 4, load_report(12, u"\\Device\\HarddiskVolume3\\b.exe"));
        add(all, 4, load_report(12, u"\\Device\\HarddiskVolume3\\Windows\\System32\\a.dll"));
        add(all, 2, process_report(8, 4, 1001, "a.exe", u"a.exe"));
        return all;
    case 1:
        return to_bytes(ice::ProgramStarted{.process = 1, .file = u"a.exe", .command = u"a b"});
    default:
        return to_bytes(ice::CodeLoaded{1, u"a.dll"});
    }
}

} // namespace

// Random data hardly ever gets deep into a report. So this begins with intact ones, and comes back
// to them now and then.
extern "C" std::size_t LLVMFuzzerMutate(std::uint8_t* data, std::size_t size, std::size_t most);
extern "C" std::size_t LLVMFuzzerCustomMutator(std::uint8_t* data, std::size_t size,
                                               std::size_t most, unsigned int seed)
{
    if (size < 10 || seed % 5000 == 0) {
        const std::vector<std::uint8_t> input = intact_input(seed / 5000);
        if (input.size() <= most) {
            std::ranges::copy(input, data);
            return input.size();
        }
    }
    return LLVMFuzzerMutate(data, size, most);
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    take_reports({data, size});
    try {
        const ice::ProgramNews news = ice::read_program_news({data, size});
        if (ice::read_program_news(to_bytes(news)) != news) {
            std::abort();
        }
    } catch (const ice::DamagedData&) {
        // The same here.
    }
    return 0;
}
