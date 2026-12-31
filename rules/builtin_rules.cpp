// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/builtin_rules.h"

#include "embedded_files.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ice {
namespace {

std::vector<std::uint8_t> read(EmbeddedBytes pieces)
{
    std::vector<std::uint8_t> bytes;
    for (const std::string_view piece : pieces) {
        bytes.insert(bytes.end(), piece.begin(), piece.end());
    }
    std::ranges::transform(bytes, bytes.begin(), undisguise);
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
        const std::vector<std::uint8_t> bytes = read(file.text);
        files.push_back({std::string(file.name), std::string(bytes.begin(), bytes.end())});
    }
    return files;
}

CompiledRules family_rules()
{
    if (embedded_families.empty()) {
        return {};
    }
    return [] { return read(embedded_families); };
}

} // namespace ice
