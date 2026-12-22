// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/hash_list.h"
#include "ice/platform/file_walk.h"
#include "ice/verdict.h"

#include <functional>
#include <span>

namespace ice::platform {

// Gets every file with the result of its scan.
using OnResult = std::function<void(const FoundFile&, const ScanResult&)>;

// Scans all files from a walk with several threads at the same time, so every
// processor core can help. docs/speed.md has the measurements.
//
// `on_result` is called from those threads, but never twice at the same time,
// so it doesn't need a lock of its own. The order of the files can change.
// If it throws, the scan ends early and scan_files passes the exception on.
void scan_files(FileWalker& files, std::span<const HashList> lists, unsigned thread_count,
                const OnResult& on_result);

// As many threads as the processor can run at the same time.
[[nodiscard]] unsigned default_thread_count();

} // namespace ice::platform
