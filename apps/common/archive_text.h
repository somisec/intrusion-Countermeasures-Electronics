// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/platform/file_scan.h"

#include <cstdint>
#include <string>
#include <vector>

// A table with the files in an archive, without a line break at the end. `count` is how many there
// are. That can be more than the table has.
[[nodiscard]] std::string
describe_archive(const std::vector<ice::platform::FileDetails::Inside>& files, std::uint64_t count);
