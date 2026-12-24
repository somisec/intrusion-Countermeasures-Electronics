// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/yara_x_rules.h"

// A header for C. Without extern "C", C++ would look for functions with other names.
extern "C" {
#include <yara_x.h>
}

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace ice {
namespace {

using Clock = std::chrono::steady_clock;

// The contents of whole files, for all threads together. Small files don't count: most
// files are small, and every thread keeps that memory for the next one, because
// getting new memory for each of them would slow the scan down.
constexpr std::size_t memory_for_files = 128 * 1024 * 1024;
constexpr std::size_t small_file = 4 * 1024 * 1024;

// Even with a slow USB stick, a large file is much faster than this.
constexpr std::uint64_t slowest_bytes_per_second = 4 * 1024 * 1024;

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
    Scan(const YRX_RULES* rules, const Settings& settings, MemoryBudget& memory)
        : rules_(rules), settings_(settings), memory_(memory), for_files_(new_scanner())
    {
    }

    void start(std::uint64_t size) override
    {
        forget_file(); // reading the last one could have stopped halfway
        if (size > settings_.largest_whole_file) {
            start_with_pieces(size);
            return;
        }
        if (size > small_file) {
            share_ = memory_.take(static_cast<std::size_t>(size));
        }
        file_.reserve(static_cast<std::size_t>(size));
    }

    void add(std::span<const std::uint8_t> data) override
    {
        if (!in_pieces_) {
            if (data.size() <= settings_.largest_whole_file - file_.size()) {
                file_.insert(file_.end(), data.begin(), data.end());
                return;
            }
            // The file has grown while ICE reads it. What is here already is the first piece.
            start_with_pieces(file_.size() + data.size());
            check_piece();
            file_ = std::vector(file_.begin(), file_.end()); // the copy only has what it needs
            share_ = MemoryBudget::Share();
        }
        while (!data.empty()) {
            if (file_.size() >= settings_.piece) {
                check_piece();
            }
            const auto next = data.first(std::min(data.size(), settings_.piece - file_.size()));
            file_.insert(file_.end(), next.begin(), next.end());
            data = data.subspan(next.size());
        }
    }

    [[nodiscard]] std::vector<RuleInfo> finish() override
    {
        std::uint64_t seconds = settings_.seconds_per_file;
        YRX_RESULT result = YRX_SUCCESS;
        if (in_pieces_) {
            check_piece();
            seconds = most_seconds(offset_ + file_.size());
            in_pieces_ = false;
            const YRX_RESULT end = yrx_scanner_finish(for_pieces_.get());
            result = problem_ != YRX_SUCCESS ? problem_ : end;
        } else {
            result = yrx_scanner_scan(for_files_.get(), file_.data(), file_.size());
        }
        forget_file(); // other threads may be waiting for the memory

        std::vector<RuleInfo> matches = matches_.take();
        if (!matches.empty()) {
            return matches; // even if the rules didn't get through all of the file
        }
        if (result == YRX_SCAN_TIMEOUT) {
            throw RulesTooSlow("the rules took longer than " + std::to_string(seconds) +
                               " seconds");
        }
        check(result);
        return matches;
    }

private:
    using Scanner = std::unique_ptr<YRX_SCANNER, DestroyScanner>;

    [[nodiscard]] Scanner new_scanner()
    {
        YRX_SCANNER* created = nullptr;
        check(yrx_scanner_create(rules_, &created));
        Scanner scanner(created);
        check(yrx_scanner_set_timeout(created, settings_.seconds_per_file));
        // ICE only needs to know which rules match, and not every single place.
        check(yrx_scanner_fast_scan(created, true));
        check(yrx_scanner_on_matching_rule(created, on_rule, &matches_));
        return scanner;
    }

    void start_with_pieces(std::uint64_t size)
    {
        // YARA-X can't use the same scanner for whole files and for pieces.
        if (!for_pieces_) {
            for_pieces_ = new_scanner();
        }
        // The clock of YARA-X also counts the time until the next piece comes, and reading a
        // file can be slow. So it gets ten times as long, and check_piece() has a better clock.
        check(yrx_scanner_set_timeout(for_pieces_.get(), 10 * most_seconds(size)));
        in_pieces_ = true;
    }

    // Checks what is in the memory, and keeps the end of it for the next piece.
    void check_piece()
    {
        if (problem_ == YRX_SUCCESS) {
            const Clock::time_point start = Clock::now();
            problem_ = yrx_scanner_scan_block(for_pieces_.get(), static_cast<std::size_t>(offset_),
                                              file_.data(), file_.size());
            time_ += Clock::now() - start;
            if (time_ > std::chrono::seconds(most_seconds(offset_ + file_.size()))) {
                problem_ = YRX_SCAN_TIMEOUT;
            }
        }
        const std::size_t done = file_.size() - std::min(file_.size(), settings_.overlap);
        file_.erase(file_.begin(), file_.begin() + static_cast<std::ptrdiff_t>(done));
        offset_ += done;
    }

    [[nodiscard]] std::uint64_t most_seconds(std::uint64_t bytes) const
    {
        return settings_.seconds_per_file + bytes / slowest_bytes_per_second;
    }

    void forget_file()
    {
        if (in_pieces_) {
            // Reading the file stopped halfway. Without this, YARA-X would think that the
            // next file is the rest of this one.
            in_pieces_ = false;
            static_cast<void>(yrx_scanner_finish(for_pieces_.get()));
            matches_ = {};
        }
        file_.clear();
        if (file_.capacity() > small_file) {
            file_ = std::vector<std::uint8_t>(); // clear() alone would keep the memory
        }
        share_ = MemoryBudget::Share();
        problem_ = YRX_SUCCESS;
        offset_ = 0;
        time_ = {};
    }

    const YRX_RULES* rules_;
    const Settings& settings_;
    MemoryBudget& memory_;
    Collected<std::vector<RuleInfo>> matches_;
    Scanner for_files_;
    Scanner for_pieces_; // most threads never need it

    std::vector<std::uint8_t> file_; // all of it, or one piece
    MemoryBudget::Share share_;      // the memory for a whole file, if it isn't small

    // Only for a file in pieces.
    bool in_pieces_ = false;
    YRX_RESULT problem_ = YRX_SUCCESS;
    std::uint64_t offset_ = 0; // where the piece in the memory starts
    Clock::duration time_{};   // how long the rules needed so far
};

YaraXRules::YaraXRules(const std::vector<RuleFile>& files, const Settings& settings)
    : settings_(settings), memory_(std::max(memory_for_files, settings.largest_whole_file))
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
    return std::make_unique<Scan>(rules_.get(), settings_, memory_);
}

void YaraXRules::Destroy::operator()(YRX_RULES* rules) const noexcept
{
    yrx_rules_destroy(rules);
}

} // namespace ice
