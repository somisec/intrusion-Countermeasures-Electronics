// SPDX-License-Identifier: GPL-3.0-or-later
#include "file_inspector.h"

#include "file_contents.h"
#include "ice/byte_io.h"
#include "ice/learned_model.h"
#include "ice/platform/windows_error.h"
#include "ice/program_reader.h"
#include "ice/signs.h"
#include "open_file.h"

#include <algorithm>
#include <exception>
#include <stdexcept>
#include <utility>

namespace ice::platform {
namespace {

// Smaller ones are checked like every other file.
constexpr std::uint64_t large_virtual_disk = 64 * 1024 * 1024;

} // namespace

FileInspector::FileInspector(const RuleEngine& rules)
    : rules_(rules.new_scan()), block_(size_of_block)
{
}

void FileInspector::start(std::uint64_t size, std::string extension, bool look_inside)
{
    extension_ = std::move(extension);
    size_ = size;
    bytes_ = 0;
    type_ = FileType::unknown;
    rules_left_out_ = false;
    look_inside_ = look_inside;
    signs_.clear();
    learned_.reset();
    program_.reset();
    program_problem_.clear();
    sha256_.emplace();
    if (size == 0) {
        rules_->start(0);
    }
}

bool FileInspector::read(HANDLE file, std::uint64_t most_bytes,
                         const std::function<void()>& on_block)
{
    if (!sha256_) {
        throw std::logic_error("nobody knows what came before this part of the file");
    }
    for (std::uint64_t left = most_bytes; left > 0;) {
        const auto size = static_cast<DWORD>(std::min<std::uint64_t>(block_.size(), left));
        DWORD count = 0;
        if (!ReadFile(file, block_.data(), size, &count, nullptr)) {
            throw WindowsError("can't read the file", GetLastError());
        }
        if (count == 0) {
            if (type_ == FileType::windows_program) {
                read_program_in(file);
            }
            return true;
        }
        add(std::span(block_).first(count));
        left -= count;
        on_block();
    }
    return false;
}

// The file is only read once, for its hash and the rules. That is faster, and nobody can
// change it in between.
void FileInspector::add(std::span<const std::uint8_t> block)
{
    if (bytes_ == 0) {
        type_ = type_of(block.first(std::min(block.size(), start_for_type)));
        rules_left_out_ = size_ > large_virtual_disk && is_virtual_disk(type_, extension_);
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

// Windows still has the file in memory at this point, so this hardly takes any time.
void FileInspector::read_program_in(HANDLE file)
{
    FileContents contents(file, bytes_);
    try {
        ProgramInfo program = read_program(contents);
        signs_ = find_signs(program);
        if (!program.is_dotnet) {
            learned_ = ask_model(program);
        }
        if (look_inside_) {
            program_ = std::move(program);
        }
    } catch (const DamagedData& error) {
        if (look_inside_) {
            program_problem_ = error.what();
        }
    }
}

FileReport FileInspector::report()
{
    FileReport report;
    report.hash = sha256_->finish();
    sha256_.reset(); // the next file has to start from the beginning
    report.type = type_;
    report.rules_left_out = rules_left_out_;
    report.signs = std::move(signs_);
    report.learned = std::move(learned_);
    report.program = std::move(program_);
    report.program_problem = std::move(program_problem_);
    if (rules_left_out_) {
        return report;
    }
    try {
        report.matches = rules_->finish();
    } catch (const RulesTooSlow& error) {
        report.matches.push_back({.name = "too_slow",
                                  .description = std::string(error.what()) +
                                                 ". Somebody can make a file like that to hide "
                                                 "something in it",
                                  .verdict = Verdict::suspicious});
    } catch (const std::exception& error) {
        report.problem = error.what();
    }
    return report;
}

} // namespace ice::platform
