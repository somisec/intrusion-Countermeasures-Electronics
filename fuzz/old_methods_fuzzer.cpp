// SPDX-License-Identifier: GPL-3.0-or-later
//
// Throws random data at the methods that ZIP files had before 1993. The first byte says which one.
#include "../tests/test_zip.h"
#include "ice/contents.h"
#include "ice/old_methods.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

// Random data hardly ever starts with codes that make sense. So this begins with data that is
// intact, and comes back to it now and then.
extern "C" std::size_t LLVMFuzzerMutate(std::uint8_t* data, std::size_t size, std::size_t most);
extern "C" std::size_t LLVMFuzzerCustomMutator(std::uint8_t* data, std::size_t size,
                                               std::size_t most, unsigned int seed)
{
    if (size < 10 || seed % 5000 == 0) {
        const unsigned int method = seed / 5000 % 9;
        const std::string packed = method == 0   ? shrunk("hello hello")
                                   : method <= 4 ? reduced("hello hello")
                                                 : imploded("hello hello");
        if (packed.size() < most) {
            data[0] = static_cast<std::uint8_t>(method);
            std::ranges::copy(packed, data + 1);
            return packed.size() + 1;
        }
    }
    return LLVMFuzzerMutate(data, size, most);
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size == 0) {
        return 0;
    }
    constexpr std::size_t most = 100'000;
    ice::MemoryContents contents({data, size});
    ice::ByteStream packed(contents, 1, size);
    const unsigned method = data[0] % 9U;
    std::vector<std::uint8_t> result;
    if (method == 0) {
        result = ice::unpack_shrunk(packed, most);
    } else if (method <= 4) {
        result = ice::unpack_reduced(packed, most, method);
    } else {
        result = ice::unpack_imploded(packed, most, method % 2 == 0, method >= 7);
    }
    if (result.size() > most || packed.place() > size) {
        std::abort();
    }
    return 0;
}
