// SPDX-License-Identifier: GPL-3.0-or-later
//
// Throws random data at the messages between ICE and its worker. If a file takes over the
// worker, that's what ICE gets to read.
#include "ice/byte_io.h"
#include "ice/scan_messages.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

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

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const std::span<const std::uint8_t> message(data, size);
    read_twice(message, ice::read_worker_answer);
    read_twice(message, ice::read_worker_ready);
    read_twice(message, ice::read_worker_setup);
    read_twice(message, ice::read_scan_order);
    return 0;
}
