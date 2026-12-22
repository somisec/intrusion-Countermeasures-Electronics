// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/quarantine_record.h"
#include "ice/sha256.h"

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace ice::platform {

// A file in quarantine, as the user gets to see it.
struct QuarantinedFile {
    unsigned number = 0;
    QuarantineRecord record;
    std::string problem; // why it can't be restored, or empty if it can
};

// A folder that keeps malware where it can't run. Every file in it can go back
// to where it came from. ICE never deletes a file without a checked copy.
class Quarantine {
public:
    explicit Quarantine(const std::filesystem::path& folder);

    // Moves a file into quarantine and gives the number it gets there.
    //
    // `expected` is the hash from the scan. If the contents are different by
    // now, the file stays where it is: nobody has checked those contents.
    // Throws std::runtime_error with the reason if the file can't be moved. The
    // original is still in its place then.
    unsigned add(const std::filesystem::path& path, const Sha256Digest& expected,
                 std::string_view reason);

    // Everything in quarantine, sorted by number.
    [[nodiscard]] std::vector<QuarantinedFile> list() const;

    // Puts a file back and gives its path. It never overwrites another file.
    // Throws std::runtime_error with the reason if that doesn't work. The file
    // is still in quarantine then.
    std::filesystem::path restore(unsigned number);

    [[nodiscard]] const std::filesystem::path& folder() const noexcept { return folder_; }

private:
    [[nodiscard]] std::vector<unsigned> numbers() const;

    std::filesystem::path folder_;
};

// The quarantine of the current user, in their local app data.
[[nodiscard]] std::filesystem::path default_quarantine_folder();

} // namespace ice::platform
