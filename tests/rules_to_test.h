// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/builtin_rules.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

// What the tests for the built-in rules have in common.

using Names = std::vector<std::string>;

// A piece of attack code. The sign ~ cuts it into harmless parts, and this puts them
// together. In one piece, this file or the test program would look like malware to ICE
// and to others. Defender already wanted to remove this file because of half a sample.
inline std::string sample(std::string text)
{
    std::erase(text, '~');
    return text;
}

// Every letter with a zero behind it, as Windows stores text in many places.
inline std::string wide(const std::string& text)
{
    std::string result;
    for (const char c : text) {
        result += c;
        result += '\0';
    }
    return result;
}

// Built-in rules that are ready to use.
class Rules {
public:
    Rules(const std::vector<ice::RuleFile>& files, ice::Engine engine)
        : rules_(ice::load_rules(files, engine)), scan_(rules_->new_scan())
    {
    }

    [[nodiscard]] std::size_t size() const { return rules_->rules().size(); }

    // The rules that match a text.
    [[nodiscard]] std::vector<ice::RuleInfo> scan(const std::string& text) const
    {
        scan_->start(text.size());
        scan_->add(std::vector<std::uint8_t>(text.begin(), text.end()));
        return scan_->finish();
    }

    // Only their names.
    [[nodiscard]] Names matches(const std::string& text) const
    {
        Names names;
        for (const ice::RuleInfo& rule : scan(text)) {
            names.push_back(rule.name);
        }
        return names;
    }

private:
    std::unique_ptr<const ice::RuleEngine> rules_;
    std::unique_ptr<ice::RuleScan> scan_;
};
