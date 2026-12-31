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
#include <optional>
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

using Matches = Collected<std::vector<RuleInfo>>;

struct DestroyCompiler {
    void operator()(YRX_COMPILER* compiler) const noexcept { yrx_compiler_destroy(compiler); }
};
struct DestroyScanner {
    void operator()(YRX_SCANNER* scanner) const noexcept { yrx_scanner_destroy(scanner); }
};
struct DestroyBuffer {
    void operator()(YRX_BUFFER* buffer) const noexcept { yrx_buffer_destroy(buffer); }
};

std::shared_ptr<const YRX_RULES> compile_files(const std::vector<RuleFile>& files)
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
                problem += "\n\nICE doesn't have the modules that read the inside of files yet, "
                           "such as pe.";
            }
            throw std::runtime_error(problem);
        }
    }
    return {yrx_compiler_build(compiler.get()), yrx_rules_destroy};
}

// Windows only starts a program if its first two bytes are the initials of Mark Zbikowski.
bool can_be_program(std::span<const std::uint8_t> start)
{
    return start.size() >= 2 && start[0] == 'M' && start[1] == 'Z';
}

} // namespace

// What a scan needs for one set of rules. YARA-X can't use the same scanner for whole files
// and for pieces.
class YaraXRules::Scanners {
public:
    // `matches` has to stay at the same place in memory.
    Scanners(Rules rules, Matches& matches) : rules_(std::move(rules)), matches_(matches) {}

    [[nodiscard]] YRX_RESULT scan_file(std::span<const std::uint8_t> file, unsigned seconds)
    {
        if (!for_files_) {
            for_files_ = new_scanner(seconds);
        }
        return yrx_scanner_scan(for_files_.get(), file.data(), file.size());
    }

    // Call finish() after the last piece, and also if the rest of the file never comes.
    // Without that, YARA-X would think that the next file is the rest of this one.
    [[nodiscard]] YRX_RESULT scan_piece(std::span<const std::uint8_t> piece, std::uint64_t offset)
    {
        if (!for_pieces_) {
            // The clock of YARA-X also counts the time until the next piece comes, and reading
            // a file can be slow. So it gets very long, and Scan has a better clock.
            for_pieces_ = new_scanner(24 * 60 * 60);
        }
        in_pieces_ = true;
        return yrx_scanner_scan_block(for_pieces_.get(), static_cast<std::size_t>(offset),
                                      piece.data(), piece.size());
    }
    YRX_RESULT finish() noexcept
    {
        return std::exchange(in_pieces_, false) ? yrx_scanner_finish(for_pieces_.get())
                                                : YRX_SUCCESS;
    }

private:
    using Scanner = std::unique_ptr<YRX_SCANNER, DestroyScanner>;

    [[nodiscard]] Scanner new_scanner(unsigned seconds)
    {
        YRX_SCANNER* created = nullptr;
        check(yrx_scanner_create(rules_.get(), &created));
        Scanner scanner(created);
        check(yrx_scanner_set_timeout(created, seconds));
        // ICE only needs to know which rules match, and not every single place.
        check(yrx_scanner_fast_scan(created, true));
        check(yrx_scanner_on_matching_rule(created, on_rule, &matches_));
        return scanner;
    }

    Rules rules_;
    Matches& matches_;
    Scanner for_files_;
    Scanner for_pieces_; // most threads never need it
    bool in_pieces_ = false;
};

// Checks files with YARA-X.
class YaraXRules::Scan final : public RuleScan {
public:
    explicit Scan(const YaraXRules& engine)
        : engine_(engine), settings_(engine.settings_), for_all_files_(engine.rules_, matches_)
    {
    }

    void start(std::uint64_t size) override
    {
        forget_file(); // reading the last one could have stopped halfway
        in_pieces_ = size > settings_.largest_whole_file;
        if (in_pieces_) {
            return;
        }
        if (size > small_file) {
            share_ = engine_.memory_.take(static_cast<std::size_t>(size));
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
            in_pieces_ = true;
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
        const std::uint64_t seconds = most_seconds(in_pieces_ ? offset_ + file_.size() : 0);
        if (in_pieces_) {
            check_piece();
            note(for_all_files_.finish());
            note(for_programs_ ? for_programs_->finish() : YRX_SUCCESS);
        } else {
            note(for_all_files_.scan_file(file_, settings_.seconds_per_file));
            if (can_be_program(file_) && get_rules_for_programs()) {
                note(for_programs_->scan_file(file_, settings_.seconds_per_file));
            }
        }
        const YRX_RESULT problem = problem_;
        std::vector<RuleInfo> matches = matches_.take();
        forget_file(); // other threads may be waiting for the memory

        if (!matches.empty()) {
            return matches; // even if the rules didn't get through all of the file
        }
        if (problem == YRX_SCAN_TIMEOUT) {
            throw RulesTooSlow("the rules took longer than " + std::to_string(seconds) +
                               " seconds");
        }
        check(problem);
        return matches;
    }

private:
    // Checks what is in the memory, and keeps the end of it for the next piece.
    void check_piece()
    {
        if (offset_ == 0) {
            is_program_ = can_be_program(file_) && get_rules_for_programs();
        }
        if (problem_ == YRX_SUCCESS) {
            const Clock::time_point start = Clock::now();
            note(for_all_files_.scan_piece(file_, offset_));
            if (is_program_) {
                note(for_programs_->scan_piece(file_, offset_));
            }
            // If the PC goes to sleep in the middle of a piece, the clock goes on. So a single
            // one never uses up all of the time.
            const std::chrono::milliseconds all = std::chrono::seconds(settings_.seconds_per_file);
            time_ += std::min<Clock::duration>(Clock::now() - start, all / 2);
            if (time_ > std::chrono::seconds(most_seconds(offset_ + file_.size()))) {
                note(YRX_SCAN_TIMEOUT);
            }
        }
        const std::size_t done = file_.size() - std::min(file_.size(), settings_.overlap);
        file_.erase(file_.begin(), file_.begin() + static_cast<std::ptrdiff_t>(done));
        offset_ += done;
    }

    // Loads them for the first program. Gives false if there are none.
    bool get_rules_for_programs()
    {
        if (!for_programs_) {
            if (Rules rules = engine_.rules_for_programs()) {
                for_programs_.emplace(std::move(rules), matches_);
            }
        }
        return for_programs_.has_value();
    }

    // Only the first problem counts.
    void note(YRX_RESULT result) noexcept
    {
        if (problem_ == YRX_SUCCESS) {
            problem_ = result;
        }
    }

    [[nodiscard]] std::uint64_t most_seconds(std::uint64_t bytes) const
    {
        return settings_.seconds_per_file + bytes / slowest_bytes_per_second;
    }

    void forget_file()
    {
        for_all_files_.finish();
        if (for_programs_) {
            for_programs_->finish();
        }
        matches_ = {};
        file_.clear();
        if (file_.capacity() > small_file) {
            file_ = std::vector<std::uint8_t>(); // clear() alone would keep the memory
        }
        share_ = MemoryBudget::Share();
        problem_ = YRX_SUCCESS;
        in_pieces_ = false;
        is_program_ = false;
        offset_ = 0;
        time_ = {};
    }

    const YaraXRules& engine_;
    const Settings& settings_;
    Matches matches_;
    Scanners for_all_files_;
    std::optional<Scanners> for_programs_;

    std::vector<std::uint8_t> file_; // all of it, or one piece
    MemoryBudget::Share share_;      // the memory for a whole file, if it isn't small
    YRX_RESULT problem_ = YRX_SUCCESS;

    // Only for a file in pieces.
    bool in_pieces_ = false;
    bool is_program_ = false;
    std::uint64_t offset_ = 0; // where the piece in the memory starts
    Clock::duration time_{};   // how long the rules needed so far
};

YaraXRules::YaraXRules(const std::vector<RuleFile>& files, const Settings& settings,
                       CompiledRules for_programs)
    : settings_(settings), rules_(compile_files(files)), compiled_(std::move(for_programs)),
      memory_(std::max(memory_for_files, settings.largest_whole_file))
{
    Matches all;
    check(yrx_rules_iter(rules_.get(), on_rule, &all));
    infos_ = all.take();
    for (const RuleInfo& rule : infos_) {
        if (rule.verdict == Verdict::error) {
            throw std::runtime_error(files[rule.file].name + ": the ice_verdict of " + rule.name +
                                     " has to be \"suspicious\" or \"malicious\"");
        }
    }
}

std::vector<std::uint8_t> YaraXRules::compile(const std::vector<RuleFile>& files)
{
    const YaraXRules rules(files); // also checks what the rules say about themselves
    YRX_BUFFER* created = nullptr;
    check(yrx_rules_serialize(rules.rules_.get(), &created));
    const std::unique_ptr<YRX_BUFFER, DestroyBuffer> buffer(created);
    return {buffer->data, buffer->data + buffer->length};
}

YaraXRules::Rules YaraXRules::rules_for_programs() const
{
    const std::scoped_lock lock(mutex_);
    Rules rules = for_programs_.lock();
    if (!rules && compiled_) {
        const std::vector<std::uint8_t> data = compiled_();
        YRX_RULES* loaded = nullptr;
        check(yrx_rules_deserialize(data.data(), data.size(), &loaded));
        rules.reset(loaded, yrx_rules_destroy);
        for_programs_ = rules;
    }
    return rules;
}

std::unique_ptr<RuleScan> YaraXRules::new_scan() const
{
    return std::make_unique<Scan>(*this);
}

} // namespace ice
