// SPDX-License-Identifier: GPL-3.0-or-later
#include "file_inspector.h"

#include "ice/misleading_name.h"
#include "ice/platform/windows_error.h"
#include "open_file.h"

#include <algorithm>
#include <limits>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace ice::platform {
namespace {

using Clock = std::chrono::steady_clock;

// The rules can be slow with every single file in an archive. So there is also a limit for all of
// them together. It's far more than they normally need.
constexpr auto longest_time = std::chrono::minutes(2);
constexpr std::uint64_t slowest_bytes_per_second = 4 * 1024 * 1024;

// If the PC goes to sleep in the middle of a step, the clock goes on. So a single one never uses up
// all of the time.
constexpr auto longest_step = longest_time / 2;

std::string extension_of(std::string_view name)
{
    const std::size_t dot = name.rfind('.');
    return dot != std::string_view::npos ? std::string(name.substr(dot)) : std::string();
}

// ICE warns about names that lie. If a file has several names, that's the one to report.
const std::string& name_to_report(const ArchivedFile& file, FileType type, bool is_archive)
{
    const auto lies = [type, is_archive](const std::string& name) {
        return !misleading_name(type, last_name_of(name), is_archive).empty();
    };
    const auto liar = std::ranges::find_if(file.other_names, lies);
    return liar != file.other_names.end() ? *liar : file.name;
}

} // namespace

FileInspector::FileInspector(const RuleEngine& rules) : inspector_(rules), block_(size_of_block) {}

void FileInspector::start(std::uint64_t size, std::string extension, bool look_inside)
{
    extension_ = std::move(extension);
    inspector_.start(size, extension_);
    state_ = State::reading;
    look_inside_ = look_inside;
    file_bytes_ = 0;
    bytes_in_block_ = 0;
    file_inside_ = nullptr;
    archive_.reset();
    time_ = {};
}

bool FileInspector::read(HANDLE file, std::uint64_t most_bytes, const Listener& listener)
{
    if (state_ == State::nothing) {
        throw std::logic_error("nobody knows what came before this part of the file");
    }
    const std::uint64_t left = std::numeric_limits<std::uint64_t>::max() - bytes();
    const std::uint64_t stop_at = bytes() + std::min(most_bytes, left);
    if (state_ == State::reading && !read_file(file, stop_at, listener)) {
        return false;
    }
    contents_ = FileContents(file, file_bytes_);
    if (std::exchange(state_, State::at_the_end) == State::reading) {
        inspector_.look_again(contents_, look_inside_);
        if (!inspector_.rules_left_out()) {
            open_archive();
        }
    }
    while (archive_ && bytes() < stop_at) {
        const Clock::time_point start = Clock::now();
        if (!read_archive(listener)) {
            return true;
        }
        time_ += std::min<Clock::duration>(Clock::now() - start, longest_step);
        listener.on_progress();
    }
    return !archive_;
}

void FileInspector::read_text(std::string_view text)
{
    start(text.size(), {}, false);
    inspector_.add({reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
    state_ = State::at_the_end;
}

bool FileInspector::read_file(HANDLE file, std::uint64_t stop_at, const Listener& listener)
{
    while (file_bytes_ < stop_at) {
        const auto size =
            static_cast<DWORD>(std::min<std::uint64_t>(block_.size(), stop_at - file_bytes_));
        DWORD count = 0;
        if (!ReadFile(file, block_.data(), size, &count, nullptr)) {
            throw WindowsError("can't read the file", GetLastError());
        }
        if (count == 0) {
            return true;
        }
        inspector_.add(std::span(block_).first(count));
        file_bytes_ += count;
        bytes_in_block_ = count;
        listener.on_progress();
    }
    return false;
}

void FileInspector::open_archive()
{
    // Most files fit into one block, and then it's still there. Without this mark near the end,
    // they can't be an archive.
    if (bytes_in_block_ == file_bytes_ && inspector_.type() != FileType::zip &&
        !is_called_zip(extension_)) {
        const std::string_view all(reinterpret_cast<const char*>(block_.data()), bytes_in_block_);
        if (all.rfind("PK\x05\x06") == std::string_view::npos) {
            return;
        }
    }
    archive_ = ArchiveReader::open(contents_, extension_);
    if (archive_) {
        report_ = inspector_.report(); // from here on, the inspector is there for the other files
        report_.is_archive = true;
    }
}

// Does one step, and gives false at the end.
bool FileInspector::read_archive(const Listener& listener)
{
    const auto end = [this](std::optional<ArchiveProblem> problem) {
        if (archive_->is_list_damaged()) {
            report_.archive_problems.push_back(ArchiveProblem::list_damaged);
        }
        if (archive_->has_too_many_files()) {
            report_.archive_problems.push_back(ArchiveProblem::too_many_files);
        }
        if (archive_->is_too_deep()) {
            report_.archive_problems.push_back(ArchiveProblem::too_deep);
        }
        if (problem) {
            report_.archive_problems.push_back(*problem);
        }
        if (archive_->has_large_old_file()) {
            report_.archive_problems.push_back(ArchiveProblem::old_method);
        }
        return false;
    };
    if (time_ > longest_time + std::chrono::seconds(bytes() / slowest_bytes_per_second)) {
        return end(ArchiveProblem::too_slow);
    }
    try {
        if (file_inside_ == nullptr) {
            file_inside_ = archive_->next();
            place_ = 0;
            if (file_inside_ == nullptr) {
                return end({});
            }
            if (file_inside_->contents) {
                inspector_.start(file_inside_->contents->size(), extension_of(file_inside_->name));
            }
        }
        if (file_inside_->contents) {
            const std::size_t count = file_inside_->contents->read(place_, block_);
            place_ += count;
            if (count > 0) {
                inspector_.add(std::span(block_).first(count));
            }
            if (count == block_.size()) {
                return true; // there can be more
            }
        }
        end_file_inside(listener);
    } catch (const TooMuchToUnpack&) {
        if (file_inside_ != nullptr) {
            // The rules have seen the first part of this one, and that can be enough.
            tell(listener, FileInside::State::damaged, false);
        }
        return end(ArchiveProblem::too_much);
    }
    return true;
}

void FileInspector::end_file_inside(const Listener& listener)
{
    const ArchivedFile& file = *file_inside_;
    if (!file.contents) {
        listener.on_file_inside({
            .name = name_to_report(file, type_from_name(last_name_of(file.name)), false),
            .is_listed = file.is_listed,
            .state = file.state,
            .size = file.size,
            .report = {},
        });
        file_inside_ = nullptr;
        return;
    }
    inspector_.look_again(*file.contents, false);
    const bool is_damaged = file.contents->is_damaged();
    if (!file.is_listed && is_damaged && place_ == 0) {
        file_inside_ = nullptr; // it only looked like a file
        return;
    }
    // From here on, the next file comes from this archive.
    const bool is_archive = !inspector_.rules_left_out() && archive_->enter();
    tell(listener, is_damaged ? FileInside::State::damaged : FileInside::State::complete,
         is_archive);
}

void FileInspector::tell(const Listener& listener, FileInside::State state, bool is_archive)
{
    const ArchivedFile& file = *std::exchange(file_inside_, nullptr);
    FileInside inside{.name = name_to_report(file, inspector_.type(), is_archive),
                      .is_listed = file.is_listed,
                      .state = state,
                      .size = place_,
                      .report = inspector_.report()};
    inside.report->is_archive = is_archive;
    listener.on_file_inside(inside);
}

FileReport FileInspector::report()
{
    state_ = State::nothing; // the next file has to start from the beginning
    if (!archive_) {
        return inspector_.report();
    }
    archive_.reset();
    return std::move(report_);
}

} // namespace ice::platform
