// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/builtin_rules.h"

#include "embedded_files.h"

#include <cstdint>
#include <string>

namespace ice {
namespace {

std::vector<std::uint8_t> unscramble(EmbeddedBytes pieces)
{
    std::vector<std::uint8_t> bytes;
    for (const std::string_view piece : pieces) {
        bytes.insert(bytes.end(), piece.begin(), piece.end());
    }
    scramble(bytes, embedded_key, 0); // doing it twice gives the original again
    return bytes;
}

} // namespace

std::vector<RuleFile> builtin_rules(Engine engine)
{
    std::vector<RuleFile> files;
    for (const EmbeddedFile& file : embedded_files) {
        if (file.needs_yara_x && engine != Engine::yara_x) {
            continue;
        }
        const std::vector<std::uint8_t> bytes = unscramble(file.text);
        files.push_back({std::string(file.name), std::string(bytes.begin(), bytes.end())});
    }
    return files;
}

CompiledRules family_rules()
{
    if (embedded_families.empty()) {
        return {};
    }
    return [] { return unscramble(embedded_families); };
}

} // namespace ice
