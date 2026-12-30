// SPDX-License-Identifier: GPL-3.0-or-later
#include "remembered_files.h"

#include "cli.h"

#include "ice/byte_io.h"
#include "ice/platform/background.h"
#include "ice/platform/clock.h"
#include "ice/platform/file_hash.h"
#include "ice/platform/paths.h"

#include <windows.h>

#include <exception>
#include <format>

namespace {

// Windows calls on_end from another thread, and it can only use global variables.
std::mutex guard;
RememberedFiles* current = nullptr;

BOOL WINAPI on_end(DWORD /*event*/)
{
    const std::scoped_lock lock(guard);
    if (current != nullptr && current->save()) {
        print_line(stdout, "\nStopped. ICE remembers the clean files that it has read so far.");
        std::fflush(stdout);
    }
    return FALSE; // now Windows ends the program
}

// The memory only fits to these rules, and to this version of ICE.
ice::platform::CheckedFilesStore store_for(const ice::platform::WorkerSettings& settings,
                                           const ice::Knowledge& knowledge)
{
    ice::ByteWriter rules;
    rules.bytes(ice::platform::hash_bytes(to_bytes(settings.to_setup())));
    rules.bytes(ice::platform::hash_file(settings.program));
    rules.bytes(ice::platform::hash_file(ice::platform::path_of_this_program()));
    ice::ByteWriter lists;
    for (const ice::HashList& list : knowledge.malware) {
        lists.bytes(ice::platform::hash_bytes(list.bytes()));
    }
    return {ice::platform::user_data_folder(),
            {ice::platform::hash_bytes(rules.result()), ice::platform::hash_bytes(lists.result())}};
}

ice::CheckedFiles load(const std::optional<ice::platform::CheckedFilesStore>& store)
{
    try {
        if (store) {
            return store->load();
        }
    } catch (const std::exception& error) {
        print_line(stdout, std::format("ICE can't use what it remembers about clean files, so it "
                                       "reads all files again. The reason: {}",
                                       error.what()));
    }
    return ice::CheckedFiles(ice::platform::windows_time());
}

} // namespace

RememberedFiles::RememberedFiles(const ice::platform::WorkerSettings& settings,
                                 const ice::Knowledge& knowledge,
                                 const std::filesystem::path& target, bool check_all)
    : built_in_drive_(ice::platform::is_on_built_in_drive(target)),
      counted_(ice::platform::drive_counts_changes(target)),
      store_(built_in_drive_ && counted_ ? std::optional(store_for(settings, knowledge))
                                         : std::nullopt),
      files_(load(store_)), knew_nothing_(files_.size() == 0)
{
    if (check_all) {
        files_.check_everything_again();
    }
    const std::scoped_lock lock(guard);
    current = this;
    SetConsoleCtrlHandler(on_end, TRUE);
}

RememberedFiles::~RememberedFiles()
{
    SetConsoleCtrlHandler(on_end, FALSE);
    const std::scoped_lock lock(guard);
    current = nullptr;
}

bool RememberedFiles::save()
{
    const std::scoped_lock lock(one_at_a_time_);
    if (saved_ || !store_ || !files_.has_changed()) {
        return false;
    }
    try {
        store_->save(files_);
        saved_ = true;
    } catch (const std::exception& error) {
        print_line(stdout, std::format("ICE can't write down which files are clean, so the next "
                                       "scan reads them again. The reason: {}",
                                       error.what()));
    }
    return saved_;
}
