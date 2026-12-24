// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_scan.h"

#include "ice/platform/paths.h"
#include "ice/platform/signature.h"
#include "ice/platform/windows_error.h"
#include "open_file.h"
#include "sha256_stream.h"

#include <cstddef>
#include <exception>
#include <format>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace ice::platform {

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

FileScanner::FileScanner(const Knowledge& knowledge)
    : knowledge_(knowledge), rules_(knowledge.rules->new_scan()), block_(size_of_block)
{
}

Sha256Digest FileScanner::read(const std::filesystem::path& path, std::uint64_t largest_size)
{
    // The file is only read once, for its hash and the rules. That is faster, and nobody
    // can change it in between. It gets closed again before the rules do their work,
    // because until then, no other program can put a new version in its place.
    OpenFile file = open_for_reading(path);
    rules_->start(file.size());
    Sha256Stream sha256;
    std::uint64_t size = 0;
    while (const std::size_t count = file.read(block_)) {
        size += count;
        if (size > largest_size) {
            throw std::runtime_error(std::format("{} is too large", to_display(path)));
        }
        const auto block = std::span(block_).first(count);
        sha256.update(block);
        rules_->add(block);
    }
    return sha256.finish();
}

ScanResult FileScanner::scan(const std::filesystem::path& path, std::uint64_t largest_size)
{
    try {
        const Sha256Digest hash = read(path, largest_size);

        std::vector<RuleInfo> matches;
        std::string problem;
        try {
            matches = rules_->finish();
        } catch (const std::exception& error) {
            problem = to_display(path) + ": " + error.what();
        }
        ScanResult result = judge(hash, matches, knowledge_);

        // Attackers use files from Windows too, so those end up on lists of
        // malware. And a rule can be wrong about any file.
        if (result.verdict() != Verdict::clean && is_part_of_windows(path, hash)) {
            result.dismiss("it's part of Windows, and Microsoft's signature on it is intact");
        }
        // Without the rules, only half of the work is done, so the file isn't clean.
        // For a dismissed file, that makes no difference.
        if (!problem.empty() && result.dismissed_because().empty()) {
            result.add({Verdict::error, "rules", problem});
        }
        return result;
    } catch (const WindowsError& error) {
        return result_without_contents(error);
    } catch (const std::exception& error) {
        ScanResult result;
        result.add({Verdict::error, "file reader", error.what()});
        return result;
    }
}

} // namespace ice::platform
