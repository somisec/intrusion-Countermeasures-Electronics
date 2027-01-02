// SPDX-License-Identifier: GPL-3.0-or-later
#include "contents_inspector.h"

#include "ice/byte_io.h"
#include "ice/command_tricks.h"
#include "ice/learned_model.h"
#include "ice/program_reader.h"
#include "ice/shortcut_reader.h"
#include "ice/signs.h"

#include <algorithm>
#include <exception>
#include <iterator>
#include <utility>

namespace ice::platform {
namespace {

// Smaller ones are checked like every other file.
constexpr std::uint64_t large_virtual_disk = 64 * 1024 * 1024;

// See RuleInfo::only_in_small_files. Hardly any script is larger than this.
constexpr std::uint64_t largest_small_file = 10 * 1024 * 1024;

} // namespace

void ContentsInspector::start(std::uint64_t size, std::string extension)
{
    extension_ = std::move(extension);
    size_ = size;
    bytes_ = 0;
    is_file_ = true;
    type_ = FileType::unknown;
    rules_left_out_ = false;
    signs_.clear();
    learned_.reset();
    has_signature_ = false;
    program_.reset();
    program_problem_.clear();
    shortcut_.reset();
    sha256_.emplace();
}

void ContentsInspector::read_text(std::string_view text)
{
    start(text.size(), {});
    is_file_ = false;
    add({reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
}

void ContentsInspector::add(std::span<const std::uint8_t> block)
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

void ContentsInspector::look_again(Contents& contents, bool look_inside)
{
    if (type_ == FileType::windows_program) {
        read_program(contents, look_inside);
    } else if (type_ == FileType::shortcut) {
        try {
            shortcut_ = read_shortcut(contents);
        } catch (const DamagedData&) {
            // Windows can't open it either.
        }
    }
}

void ContentsInspector::read_program(Contents& contents, bool look_inside)
{
    try {
        ProgramInfo program = ice::read_program(contents);
        signs_ = find_signs(program);
        if (!program.is_dotnet) {
            learned_ = ask_model(program);
        }
        has_signature_ = program.signature.size > 0;
        if (look_inside) {
            program_ = std::move(program);
        }
    } catch (const DamagedData& error) {
        if (look_inside) {
            program_problem_ = error.what();
        }
    }
}

FileReport ContentsInspector::report()
{
    FileReport report;
    report.hash = sha256_->finish();
    sha256_.reset(); // the next file has to start from the beginning
    report.type = type_;
    report.rules_left_out = rules_left_out_;
    report.signs = std::move(signs_);
    report.learned = std::move(learned_);
    report.has_signature = has_signature_;
    report.program = std::move(program_);
    report.program_problem = std::move(program_problem_);
    report.shortcut = std::move(shortcut_);
    if (rules_left_out_) {
        return report;
    }
    try {
        if (bytes_ == 0) {
            rules_->start(0);
        }
        report.matches = rules_->finish();
        if (is_file_ && bytes_ > largest_small_file) {
            std::erase_if(report.matches,
                          [](const RuleInfo& rule) { return rule.only_in_small_files; });
        }
        // In a write-up, commands are only words. But in a program, or in a document with macros,
        // they can be a part of something that runs.
        if (type_ != FileType::unknown && type_ != FileType::sqlite) {
            for (RuleInfo& rule : report.matches) {
                rule.is_about_scripts = false;
            }
        }
    } catch (const RulesTooSlow& error) {
        report.matches.push_back({.name = "too_slow",
                                  .description = std::string(error.what()) +
                                                 ". Somebody can make a file like that to hide "
                                                 "something in it",
                                  .verdict = Verdict::suspicious});
    } catch (const std::exception& error) {
        report.problem = error.what();
    }
    if (report.shortcut) {
        std::ranges::move(tricks_in(*report.shortcut), std::back_inserter(report.matches));
    }
    return report;
}

} // namespace ice::platform
