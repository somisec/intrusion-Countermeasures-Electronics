// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_scan.h"

#include "file_state.h"
#include "ice/file_type.h"
#include "ice/misleading_name.h"
#include "ice/platform/clock.h"
#include "ice/platform/paths.h"
#include "ice/platform/signature.h"
#include "ice/platform/text.h"
#include "ice/platform/windows_error.h"
#include "open_file.h"
#include "sha256_stream.h"

#include <algorithm>
#include <cstddef>
#include <exception>
#include <format>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace ice::platform {
namespace {

// Smaller ones are checked like every other file.
constexpr std::uint64_t large_virtual_disk = 64 * 1024 * 1024;

// How much go_on() reads.
constexpr std::uint64_t bytes_per_step = 8 * 1024 * 1024;

// In the unit of Windows, steps of 100 nanoseconds.
constexpr std::uint64_t one_minute = 60ULL * 10'000'000;

// Whether ICE can remember a file the way it is now. It can't while some program is able to
// write to it. And there's no point in it for a file that changed just now: most likely, it
// will change again soon, and the question could get in the way of whoever writes to it.
bool is_finished(const OpenFile& file)
{
    const auto changed =
        static_cast<std::uint64_t>(file.times_and_attributes().LastWriteTime.QuadPart);
    const std::uint64_t now = windows_time();
    const bool just_now = changed <= now && now - changed < one_minute;
    return !just_now && !can_somebody_write(file);
}

std::string extension_of(const std::filesystem::path& path)
{
    return to_utf8(path.extension().native());
}

std::string name_of(const std::filesystem::path& path)
{
    return to_utf8(path.filename().native());
}

} // namespace

ScanResult result_without_contents(const WindowsError& error)
{
    ScanResult result;
    if (error.code() == ERROR_VIRUS_INFECTED || error.code() == ERROR_VIRUS_DELETED) {
        result.add({Verdict::malicious, "another antivirus",
                    "it blocks this file, because it found malware or unwanted software in it"});
    } else {
        result.add({Verdict::error, "file reader", error.what()});
    }
    return result;
}

// Everything about one file, from its first byte to the result.
class FileScanner::Contents {
public:
    explicit Contents(const Knowledge& knowledge)
        : knowledge_(knowledge), rules_(knowledge.rules->new_scan())
    {
    }

    // Forgets the last file. `size` is how large the new one is right now.
    void start(const std::filesystem::path& path, std::uint64_t size)
    {
        path_ = path;
        size_ = size;
        bytes_ = 0;
        type_ = FileType::unknown;
        rules_left_out_ = false;
        sha256_.emplace();
        if (size == 0) {
            rules_->start(0);
        }
    }

    // The file is only read once, for its hash and the rules. That is faster, and nobody
    // can change it in between.
    void add(std::span<const std::uint8_t> block)
    {
        if (bytes_ == 0) {
            type_ = type_of(block.first(std::min(block.size(), start_for_type)));
            rules_left_out_ =
                size_ > large_virtual_disk && is_virtual_disk(type_, extension_of(path_));
            if (!rules_left_out_) {
                rules_->start(size_);
            }
        }
        bytes_ += block.size();
        sha256_->update(block);
        if (!rules_left_out_) {
            rules_->add(block);
        }
    }

    [[nodiscard]] std::uint64_t bytes() const noexcept { return bytes_; }
    [[nodiscard]] FileType type() const noexcept { return type_; }

    // Call this when the file is closed again. The rules can need some time here, and until
    // then, no other program can put a new version in its place.
    [[nodiscard]] ScanResult result()
    {
        const Sha256Digest hash = sha256_->finish();
        std::vector<RuleInfo> matches;
        std::string problem;
        if (!rules_left_out_) {
            try {
                matches = rules_->finish();
            } catch (const RulesTooSlow& error) {
                matches.push_back({.name = "too_slow",
                                   .description = std::string(error.what()) +
                                                  ". Somebody can make a file like that to hide "
                                                  "something in it",
                                   .verdict = Verdict::suspicious});
            } catch (const std::exception& error) {
                problem = to_display(path_) + ": " + error.what();
            }
        }
        const std::string trick = misleading_name(type_, name_of(path_));
        if (!trick.empty()) {
            matches.push_back(
                {.name = "misleading_name", .description = trick, .verdict = Verdict::suspicious});
        }
        ScanResult result = judge(hash, matches, knowledge_);

        // Attackers use files from Windows too, so those end up on lists of malware. And a rule
        // can be wrong about any file. But if a program from Windows has a misleading name,
        // somebody has made a copy to hide what it is.
        if (result.verdict() != Verdict::clean && trick.empty() &&
            is_part_of_windows(path_, hash)) {
            result.dismiss("it's part of Windows, and Microsoft's signature on it is intact");
        }
        // Without the rules, only half of the work is done, so the file isn't clean.
        // For a dismissed file, that makes no difference.
        if (!problem.empty() && result.dismissed_because().empty()) {
            result.add({Verdict::error, "rules", problem});
        }
        if (rules_left_out_) {
            result.set_rules_left_out();
        }
        return result;
    }

private:
    const Knowledge& knowledge_;
    std::unique_ptr<RuleScan> rules_;

    std::filesystem::path path_;
    std::uint64_t size_ = 0;  // at the start
    std::uint64_t bytes_ = 0; // that were read so far
    FileType type_ = FileType::unknown;
    bool rules_left_out_ = false;
    std::optional<Sha256Stream> sha256_;
};

class FileScanner::Steps {
public:
    Steps(const std::filesystem::path& path, Contents& contents) : path_(path), contents_(contents)
    {
    }

    // Reads the next part. Gives false at the end of the file.
    [[nodiscard]] bool read_more(std::vector<std::uint8_t>& block)
    {
        OpenFile file = open_for_reading(path_);
        const FileNumber number = number_of(file);
        if (!number_) {
            number_ = number;
            contents_.start(path_, file.size());
        } else if (*number_ != number) {
            throw std::runtime_error(
                std::format("somebody has put another file in the place of {}", to_display(path_)));
        }
        file.go_to(contents_.bytes());
        for (std::uint64_t left = bytes_per_step; left > 0;) {
            const std::size_t count = file.read(block);
            if (count == 0) {
                return false;
            }
            contents_.add(std::span(block).first(count));
            left -= std::min<std::uint64_t>(left, count);
        }
        return true;
    }

private:
    std::filesystem::path path_;
    Contents& contents_;
    std::optional<FileNumber> number_;
};

namespace {

// Gives the result of `work`, or what its exception says about the file.
template <typename Work> auto result_of(Work work) -> decltype(work())
{
    try {
        return work();
    } catch (const WindowsError& error) {
        return result_without_contents(error);
    } catch (const std::exception& error) {
        ScanResult result;
        result.add({Verdict::error, "file reader", error.what()});
        return result;
    }
}

} // namespace

FileScanner::FileScanner(const Knowledge& knowledge, CheckedFiles* checked)
    : knowledge_(knowledge), checked_(checked), block_(size_of_block),
      contents_(std::make_unique<Contents>(knowledge))
{
}

FileScanner::~FileScanner() = default;

// Gives nullptr if ICE has to read the file.
const CheckedFiles::File* FileScanner::find_unchanged(const std::filesystem::path& path) const
{
    if (checked_ == nullptr || !checked_->can_find_files()) {
        return nullptr;
    }
    const std::optional<FileMark> mark = mark_of(path);
    const CheckedFiles::File* const file = mark ? checked_->find(*mark) : nullptr;
    if (file == nullptr) {
        return nullptr; // it's new, or somebody has changed it
    }
    // The same file can have a second name, and that one can make a difference.
    if (!misleading_name(file->type, name_of(path)).empty() ||
        (file->rules_left_out && !is_virtual_disk(file->type, extension_of(path)))) {
        return nullptr;
    }
    // A new list can have a file on it that was clean before.
    const bool on_a_list = std::ranges::any_of(
        knowledge_.malware, [file](const HashList& list) { return list.contains(file->hash); });
    return on_a_list ? nullptr : file;
}

ScanResult FileScanner::scan(const std::filesystem::path& path, std::uint64_t largest_size)
{
    return result_of([&]() -> ScanResult {
        if (const CheckedFiles::File* const file = find_unchanged(path)) {
            ScanResult result;
            result.set_unchanged();
            if (file->rules_left_out) {
                result.set_rules_left_out();
            }
            return result;
        }

        std::optional<FileMark> mark;
        bool remember = false;
        {
            OpenFile file = open_for_reading(path);
            if (checked_ != nullptr) {
                mark = mark_of(file);
            }
            contents_->start(path, file.size());
            while (const std::size_t count = file.read(block_)) {
                if (contents_->bytes() + count > largest_size) {
                    throw std::runtime_error(std::format("{} is too large", to_display(path)));
                }
                contents_->add(std::span(block_).first(count));
            }
            // Somebody could have changed the file while ICE was reading it.
            remember = mark && is_finished(file) && mark == mark_of(file);
        }
        ScanResult result = contents_->result();
        if (mark && !result.reasons().empty()) {
            checked_->forget(*mark);
        } else if (remember) {
            checked_->add(
                {*mark, start_of(*result.sha256()), contents_->type(), result.rules_left_out()});
        }
        return result;
    });
}

void FileScanner::start(const std::filesystem::path& path)
{
    steps_ = std::make_unique<Steps>(path, *contents_);
}

std::optional<ScanResult> FileScanner::go_on()
{
    std::optional<ScanResult> result = result_of([this]() -> std::optional<ScanResult> {
        if (steps_->read_more(block_)) {
            return std::nullopt;
        }
        return contents_->result();
    });
    if (result) {
        steps_.reset();
    }
    return result;
}

} // namespace ice::platform
