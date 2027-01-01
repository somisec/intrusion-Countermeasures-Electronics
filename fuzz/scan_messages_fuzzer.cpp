// SPDX-License-Identifier: GPL-3.0-or-later
//
// Throws random data at the messages between ICE and its worker. If a file takes over the
// worker, that's what ICE gets to read.
#include "../tests/test_report.h"
#include "ice/byte_io.h"
#include "ice/scan_messages.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

namespace {

// Whatever ICE accepts has to survive another trip.
template <typename Read> void read_twice(std::span<const std::uint8_t> message, Read read)
{
    try {
        const auto bytes = to_bytes(read(message));
        if (to_bytes(read(bytes)) != bytes) {
            std::abort();
        }
    } catch (const ice::DamagedData&) {
        // That's the right answer to nonsense.
    }
}

std::vector<std::uint8_t> intact_message(unsigned int seed)
{
    switch (seed % 7) {
    case 0:
        return to_bytes(ice::WorkerAnswer(example_report()));
    case 1:
        return to_bytes(ice::WorkerAnswer(
            ice::FileInside{.name = "a.zip > b.exe", .report = example_report()}));
    case 2:
        return to_bytes(ice::WorkerAnswer(ice::ReadSoFar{}));
    case 3:
        return to_bytes(ice::WorkerReady{"a problem", {1, 2, 3}});
    case 4:
        return to_bytes(ice::WorkerSetup{"1.0", ice::Engine::ice, true, {{"a.yar", "rule a"}}});
    case 5:
        return to_bytes(ice::WorkerAnswer(example_report_about_a_shortcut()));
    default:
        return to_bytes(ice::ScanOrder{1, 2, true, 3, ".exe", false, "text"});
    }
}

} // namespace

// Random data hardly ever gets deep into a message. So this begins with intact ones, and comes back
// to them now and then.
extern "C" std::size_t LLVMFuzzerMutate(std::uint8_t* data, std::size_t size, std::size_t most);
extern "C" std::size_t LLVMFuzzerCustomMutator(std::uint8_t* data, std::size_t size,
                                               std::size_t most, unsigned int seed)
{
    if (size < 10 || seed % 5000 == 0) {
        const std::vector<std::uint8_t> message = intact_message(seed / 5000);
        if (message.size() <= most) {
            std::ranges::copy(message, data);
            return message.size();
        }
    }
    return LLVMFuzzerMutate(data, size, most);
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const std::span<const std::uint8_t> message(data, size);
    read_twice(message, ice::read_worker_answer);
    read_twice(message, ice::read_worker_ready);
    read_twice(message, ice::read_worker_setup);
    read_twice(message, ice::read_scan_order);
    return 0;
}
