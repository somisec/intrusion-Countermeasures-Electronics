// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/verdict.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace ice {

// Two engines can run rules. This file has what they share, so the rest of ICE
// doesn't need to know which one it uses.
enum class Engine {
    ice,    // our own one, which knows the most common part of the YARA language
    yara_x, // YARA-X, which knows all of it. The released version uses this one
};

// Building YARA-X needs Rust, so it can be left out: -D ICE_YARA_X=OFF
#ifdef ICE_YARA_X
inline constexpr bool has_yara_x = true;
#else
inline constexpr bool has_yara_x = false;
#endif
inline constexpr Engine default_engine = has_yara_x ? Engine::yara_x : Engine::ice;

// A file with rules in the YARA language.
struct RuleFile {
    std::string name; // for messages, such as "my-rules.yar"
    std::string text;
};

// What the user gets to know about a rule.
struct RuleInfo {
    std::string name;
    std::string description; // from its "meta" part, in plain words
    Verdict verdict = Verdict::suspicious;
    std::size_t file = 0; // which of the files it comes from

    bool operator==(const RuleInfo&) const = default;
};

// The rules need far too long for a file. No normal file does that, but somebody can make
// one on purpose, because nobody knows what comes after the slow part.
class RulesTooSlow : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Checks one file after another against the rules. Every thread needs its own.
//
// A file can have any size. With a limit, an attacker would only have to add enough
// useless bytes to a file, and no rule would look at it anymore.
class RuleScan {
public:
    RuleScan() = default;
    virtual ~RuleScan() = default;
    RuleScan(const RuleScan&) = delete;
    RuleScan& operator=(const RuleScan&) = delete;

    // Call this before every file. It forgets everything about the last one. `size`
    // is how large the file is, as far as anybody knows. If the engine needs memory
    // for the file, this waits until there is enough.
    virtual void start(std::uint64_t size) = 0;

    // Takes the next piece of the file. The pieces can have any size.
    virtual void add(std::span<const std::uint8_t> piece) = 0;

    // Call this at the end of the file. Gives the rules that match it.
    //
    // Throws std::runtime_error if the engine couldn't finish its work, and nothing
    // matched until then. If the only reason is the time, that's RulesTooSlow.
    [[nodiscard]] virtual std::vector<RuleInfo> finish() = 0;
};

// Rules that are ready to use. They never change after that, so every thread can
// use them at the same time.
class RuleEngine {
public:
    RuleEngine() = default;
    virtual ~RuleEngine() = default;
    RuleEngine(const RuleEngine&) = delete;
    RuleEngine& operator=(const RuleEngine&) = delete;

    // Without the compiled rules, because an engine only loads those when it needs them.
    [[nodiscard]] virtual const std::vector<RuleInfo>& rules() const noexcept = 0;

    // The engine has to stay in memory as long as the scan is in use.
    [[nodiscard]] virtual std::unique_ptr<RuleScan> new_scan() const = 0;
};

// Rules that YARA-X has already compiled. There are about two thousand rules for malware
// families, and compiling them takes two seconds and 150 MB. So that happens once, when ICE
// is built. An engine calls this as soon as it needs them.
using CompiledRules = std::function<std::vector<std::uint8_t>()>;

// Gets rules ready for one of the engines. Two files may have a rule with the same
// name. `for_programs` are more rules, only for Windows programs. ICE's own engine can't
// use them.
//
// Throws std::runtime_error with an explanation if there is a mistake in a file, or
// something that the engine doesn't know. A rule that is quietly left out would be
// a hole.
[[nodiscard]] std::unique_ptr<const RuleEngine> load_rules(std::vector<RuleFile> files,
                                                           Engine engine = default_engine,
                                                           CompiledRules for_programs = {});

// Compiles rules with YARA-X, for `for_programs`. Throws std::runtime_error like load_rules().
[[nodiscard]] std::vector<std::uint8_t> compile_rules(const std::vector<RuleFile>& files);

// What a rule says about itself with ice_verdict = "suspicious" or "malicious".
// Gives nothing for any other text.
[[nodiscard]] std::optional<Verdict> to_rule_verdict(std::string_view text);

} // namespace ice
