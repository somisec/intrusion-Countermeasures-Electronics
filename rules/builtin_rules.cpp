// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/builtin_rules.h"

#include "embedded_files.h"

#include <cstdint>
#include <string>

namespace ice {

std::vector<RuleFile> builtin_rules(Engine engine)
{
    std::vector<RuleFile> files;
    for (const EmbeddedFile& file : embedded_files) {
        if (file.needs_yara_x && engine != Engine::yara_x) {
            continue;
        }
        std::vector<std::uint8_t> bytes(file.scrambled.begin(), file.scrambled.end());
        scramble(bytes, embedded_key, 0);
        files.push_back({std::string(file.name), std::string(bytes.begin(), bytes.end())});
    }
    return files;
}

} // namespace ice
