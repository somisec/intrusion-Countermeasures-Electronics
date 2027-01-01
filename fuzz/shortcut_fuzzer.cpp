// SPDX-License-Identifier: GPL-3.0-or-later
//
// Throws random data at the reader for shortcuts.
#include "../tests/test_shortcut.h"
#include "ice/byte_io.h"
#include "ice/command_tricks.h"
#include "ice/contents.h"
#include "ice/scan_messages.h"
#include "ice/shortcut_reader.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace {

// One with everything in it, or one that leaves out some of the parts.
std::vector<std::uint8_t> intact_shortcut(unsigned int seed)
{
    TestShortcut shortcut{.version_of_names = static_cast<int>(3 + seed / 64 % 7),
                          .has_long_names = seed / 32 % 2 == 0};
    if (seed % 2 == 0) {
        shortcut.folders = {u"C:\\", u"Program Files", u"app.exe"};
    }
    if (seed / 2 % 2 == 0) {
        shortcut.local_path = "C:\\other.exe";
        shortcut.newer_path = u"C:\\other.exe";
    } else if (seed / 4 % 2 == 0) {
        shortcut.network_folder = "\\\\server\\share";
        shortcut.rest_of_path = "a.exe";
    }
    if (seed / 8 % 2 == 0) {
        shortcut.description = u"text";
        shortcut.relative_target = u"..\\app.exe";
        shortcut.arguments = u"/c \"start 1\" C:\\a b\\c.cmd";
        shortcut.has_old_texts = seed / 16 % 2 == 0;
        shortcut.target_with_variables = u"%windir%\\System32\\cmd.exe";
    }
    return shortcut.build();
}

} // namespace

// Random data hardly ever gets behind the header. So this begins with intact shortcuts, and comes
// back to them now and then.
extern "C" std::size_t LLVMFuzzerMutate(std::uint8_t* data, std::size_t size, std::size_t most);
extern "C" std::size_t LLVMFuzzerCustomMutator(std::uint8_t* data, std::size_t size,
                                               std::size_t most, unsigned int seed)
{
    if (size < 76 || seed % 5000 == 0) {
        const std::vector<std::uint8_t> shortcut = intact_shortcut(seed / 5000);
        if (shortcut.size() <= most) {
            std::ranges::copy(shortcut, data);
            return shortcut.size();
        }
    }
    return LLVMFuzzerMutate(data, size, most);
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    ice::MemoryContents contents({data, size});
    ice::FileReport report;
    try {
        report.shortcut = ice::read_shortcut(contents);
    } catch (const ice::DamagedData&) {
        return 0;
    }
    if (report.shortcut->extra_bytes > size) {
        std::abort();
    }
    // ICE has to accept everything that the worker can say about a shortcut.
    report.matches = ice::tricks_in(*report.shortcut);
    const std::size_t targets = report.shortcut->targets.size();
    const auto answer = ice::read_worker_answer(to_bytes(ice::WorkerAnswer(std::move(report))));
    if (std::get<ice::FileReport>(answer).shortcut->targets.size() != targets) {
        std::abort();
    }
    return 0;
}
