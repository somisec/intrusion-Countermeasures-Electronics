// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/yara_x_rules.h"

// A header for C. Without extern "C", C++ would look for functions with other names.
extern "C" {
#include <yara_x.h>
}

#include <cstddef>
#include <cstdint>
#include <exception>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace ice {
namespace {

// The contents of large files, for all threads together. Small files don't count: most
// files are small, and every thread keeps that memory for the next one, because
// getting new memory for each of them would slow the scan down.
constexpr std::size_t memory_for_files = 128 * 1024 * 1024;
constexpr std::size_t small_file = 4 * 1024 * 1024;
static_assert(memory_for_files >= largest_file_for_rules);

// Every function of YARA-X says whether it worked.
void check(YRX_RESULT result)
{
    if (result != YRX_SUCCESS) {
        const char* const message = yrx_last_error();
        throw std::runtime_error(message != nullptr ? message : "YARA-X stopped with an error");
    }
}

std::string to_string(const std::uint8_t* text, std::size_t length)
{
    return {reinterpret_cast<const char*>(text), length};
}

// YARA-X calls the functions below with one rule or one line of "meta" after the
// other. It is Rust code, and a C++ exception can't pass through that. So the
// exception waits here until YARA-X is done.
template <typename Result> struct Collected {
    Result result{};
    std::exception_ptr problem;

    template <typename Work> void collect(Work work) noexcept
    {
        try {
            if (!problem) {
                work(result);
            }
        } catch (...) {
            problem = std::current_exception();
        }
    }

    // Gives everything that was collected, and starts again with nothing.
    Result take()
    {
        if (problem) {
            std::rethrow_exception(std::exchange(problem, nullptr));
        }
        return std::exchange(result, {});
    }
};

extern "C" void on_meta(const YRX_METADATA* meta, void* collected) noexcept
{
    static_cast<Collected<RuleInfo>*>(collected)->collect([meta](RuleInfo& rule) {
        if (meta->value_type != YRX_STRING) {
            return;
        }
        const std::string_view name = meta->identifier;
        if (name == "description") {
            rule.description = meta->value.string;
        } else if (name == "ice_verdict") {
            // A rule can't have the verdict "error", so that marks a mistake here.
            rule.verdict = to_rule_verdict(meta->value.string).value_or(Verdict::error);
        }
    });
}

RuleInfo read_info(const YRX_RULE* rule)
{
    const std::uint8_t* text = nullptr;
    std::size_t length = 0;
    Collected<RuleInfo> info;

    check(yrx_rule_identifier(rule, &text, &length));
    info.result.name = to_string(text, length);
    check(yrx_rule_namespace(rule, &text, &length));
    info.result.file = std::stoull(to_string(text, length)); // see the constructor
    check(yrx_rule_iter_metadata(rule, on_meta, &info));
    return info.take();
}

extern "C" void on_rule(const YRX_RULE* rule, void* collected) noexcept
{
    static_cast<Collected<std::vector<RuleInfo>>*>(collected)->collect(
        [rule](std::vector<RuleInfo>& rules) { rules.push_back(read_info(rule)); });
}

struct DestroyCompiler {
    void operator()(YRX_COMPILER* compiler) const noexcept { yrx_compiler_destroy(compiler); }
};
struct DestroyScanner {
    void operator()(YRX_SCANNER* scanner) const noexcept { yrx_scanner_destroy(scanner); }
};

} // namespace

// Checks files with YARA-X.
class YaraXRules::Scan final : public RuleScan {
public:
    Scan(const YRX_RULES* rules, unsigned seconds_per_file, MemoryBudget& memory)
        : seconds_per_file_(seconds_per_file), memory_(memory)
    {
        YRX_SCANNER* scanner = nullptr;
        check(yrx_scanner_create(rules, &scanner));
        scanner_.reset(scanner);
        check(yrx_scanner_set_timeout(scanner, seconds_per_file));
        // ICE only needs to know which rules match, and not every single place.
        check(yrx_scanner_fast_scan(scanner, true));
        check(yrx_scanner_on_matching_rule(scanner, on_rule, &matches_));
    }

    void start(std::uint64_t size) override
    {
        forget_file(); // reading the last one could have stopped halfway
        too_large_ = size > largest_file_for_rules;
        if (!too_large_) {
            if (size > small_file) {
                share_ = memory_.take(static_cast<std::size_t>(size));
            }
            file_.reserve(static_cast<std::size_t>(size));
        }
    }

    void add(std::span<const std::uint8_t> piece) override
    {
        // A file can grow while ICE reads it, so start() doesn't always know this.
        if (too_large_ || piece.size() > largest_file_for_rules - file_.size()) {
            too_large_ = true;
            return;
        }
        file_.insert(file_.end(), piece.begin(), piece.end());
    }

    [[nodiscard]] std::vector<RuleInfo> finish() override
    {
        if (too_large_) {
            return {};
        }
        const YRX_RESULT result = yrx_scanner_scan(scanner_.get(), file_.data(), file_.size());
        forget_file(); // other threads may be waiting for the memory
        std::vector<RuleInfo> matches = matches_.take();
        if (result == YRX_SCAN_TIMEOUT) {
            throw std::runtime_error("the rules took longer than " +
                                     std::to_string(seconds_per_file_) + " seconds");
        }
        check(result);
        return matches;
    }

private:
    void forget_file()
    {
        file_.clear();
        if (file_.capacity() > small_file) {
            file_ = std::vector<std::uint8_t>(); // clear() alone would keep the memory
        }
        share_ = MemoryBudget::Share();
    }

    unsigned seconds_per_file_;
    MemoryBudget& memory_;
    std::unique_ptr<YRX_SCANNER, DestroyScanner> scanner_;
    std::vector<std::uint8_t> file_; // all of it
    MemoryBudget::Share share_;      // the memory for a large file
    bool too_large_ = false;
    Collected<std::vector<RuleInfo>> matches_;
};

YaraXRules::YaraXRules(const std::vector<RuleFile>& files, unsigned seconds_per_file)
    : seconds_per_file_(seconds_per_file), memory_(memory_for_files)
{
    // With "include", a rule file could make ICE read any other file on the PC.
    YRX_COMPILER* new_compiler = nullptr;
    check(yrx_compiler_create(YRX_DISABLE_INCLUDES, &new_compiler));
    const std::unique_ptr<YRX_COMPILER, DestroyCompiler> compiler(new_compiler);

    for (std::size_t i = 0; i < files.size(); ++i) {
        // Every file gets its own space for names, which is called after its number.
        // So two files can have a rule with the same name, and read_info knows which
        // file a rule comes from.
        check(yrx_compiler_new_namespace(compiler.get(), std::to_string(i).c_str()));
        if (yrx_compiler_add_source_with_origin(compiler.get(), files[i].text.c_str(),
                                                files[i].name.c_str()) != YRX_SUCCESS) {
            std::string problem =
                "YARA-X can't use the rules in " + files[i].name + ":\n\n" + yrx_last_error();
            if (problem.find("unknown module") != std::string::npos) {
                problem += "\n\nICE leaves out the modules that read the inside of files, such as "
                           "pe, until they can\nrun in a sandbox.";
            }
            throw std::runtime_error(problem);
        }
    }
    rules_.reset(yrx_compiler_build(compiler.get()));

    Collected<std::vector<RuleInfo>> all;
    check(yrx_rules_iter(rules_.get(), on_rule, &all));
    infos_ = all.take();
    for (const RuleInfo& rule : infos_) {
        if (rule.verdict == Verdict::error) {
            throw std::runtime_error(files[rule.file].name + ": the ice_verdict of " + rule.name +
                                     " has to be \"suspicious\" or \"malicious\"");
        }
    }
}

std::unique_ptr<RuleScan> YaraXRules::new_scan() const
{
    return std::make_unique<Scan>(rules_.get(), seconds_per_file_, memory_);
}

void YaraXRules::Destroy::operator()(YRX_RULES* rules) const noexcept
{
    yrx_rules_destroy(rules);
}

} // namespace ice
