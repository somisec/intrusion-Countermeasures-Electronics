// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/checked_files.h"
#include "ice/knowledge.h"
#include "ice/platform/file_scan.h"
#include "ice/platform/file_walk.h"
#include "ice/platform/scan_worker.h"

#include <filesystem>
#include <functional>
#include <vector>

namespace ice::platform {

// Gets every file with the result of its scan.
using OnResult = std::function<void(const FoundFile&, const ScanResult&)>;

// Scans all files from a walk with several threads at the same time, so every
// processor core can help. docs/speed.md has the measurements.
//
// `on_result` is called from those threads, but never twice at the same time,
// so it doesn't need a lock of its own. The order of the files can change.
// If it throws, the scan ends early and scan_files passes the exception on.
//
// With `checked`, it leaves out clean files that haven't changed. See FileScanner. Like that
// one, it throws NoWorker if nothing can look into files anymore.
void scan_files(FileWalker& files, const Knowledge& knowledge, ScanWorkers& workers,
                unsigned thread_count, const OnResult& on_result, CheckedFiles* checked = nullptr);

// Inspects a list of files with several threads. The answers have the same order as the files. They
// have nothing about the inside of programs, because nobody reads that for hundreds of files.
// `on_file` is called after every file, and never twice at the same time.
[[nodiscard]] std::vector<FileDetails>
inspect_files(const std::vector<std::filesystem::path>& files, const Knowledge& knowledge,
              ScanWorkers& workers, unsigned thread_count, const std::function<void()>& on_file);

// As many threads as the processor can run at the same time.
[[nodiscard]] unsigned default_thread_count();

} // namespace ice::platform
