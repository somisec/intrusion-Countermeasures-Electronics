// SPDX-License-Identifier: GPL-3.0-or-later
//
// Throws random scripts at the function that gets them ready for the rules. Every web page can have
// a script, so everybody can choose what is in there. script.dict has the words that it knows.
#include "ice/script_text.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const std::string text = ice::readable_script({data, size});
    // A short script must not turn into a gigantic text. Otherwise, somebody could use up the
    // memory of the worker.
    if (!text.starts_with('\n') || text.size() > 20 * size + 1'000'000) {
        std::abort();
    }
    return 0;
}
