// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/changed_files.h"

#include <algorithm>

namespace ice {
namespace {

// That takes about three minutes.
constexpr int attempts_before_a_message = 6;

} // namespace

bool ChangedFiles::add(const std::filesystem::path& path, bool appeared, Clock::time_point now)
{
    auto file = files_.find(path.native());
    if (file == files_.end()) {
        file = remember(path);
        if (file == files_.end()) {
            return false;
        }
        file->second.first_change = now;
    } else if (!file->second.waiting) {
        // It was checked a moment ago, and now it's different again.
        file->second.first_change = now;
        file->second.failed_attempts = 0;
        take_pause(file->second, file->second.last_turn);
    }

    Entry& entry = file->second;
    if (appeared) {
        entry.appeared = now;
    }
    const Clock::time_point quiet =
        std::min(now + settings_.quiet_time, entry.first_change + settings_.longest_wait);
    wait(file, std::max(quiet, entry.not_before));
    return true;
}

std::optional<ChangedFiles::Item> ChangedFiles::next(Clock::time_point now)
{
    while (!resting_.empty() && resting_.begin()->first.first <= now) {
        forget(resting_.begin()->second);
    }
    if (waiting_.empty() || waiting_.begin()->first.first > now) {
        return std::nullopt;
    }

    const Files::iterator file = waiting_.begin()->second;
    Entry& entry = file->second;
    Item item{file->first, entry.appeared};
    entry.appeared.reset();
    entry.last_turn = now;
    entry.checked = now;
    rest(file, now);
    return item;
}

bool ChangedFiles::try_again(const std::filesystem::path& path, Clock::time_point now)
{
    auto file = files_.find(path.native());
    if (file == files_.end()) {
        file = remember(path);
        if (file == files_.end()) {
            return false;
        }
    }
    Entry& entry = file->second;
    if (entry.waiting) {
        return true; // it changed in the meantime, so it gets another turn anyway
    }
    // This never gives up. Otherwise, malware could keep a file locked until nobody looks
    // at it anymore.
    entry.checked = Clock::time_point::min();
    entry.first_change = now;
    take_pause(entry, now);
    wait(file, entry.not_before);
    return ++entry.failed_attempts != attempts_before_a_message;
}

void ChangedFiles::not_checked(const std::filesystem::path& path)
{
    const auto file = files_.find(path.native());
    if (file != files_.end()) {
        file->second.checked = Clock::time_point::min();
    }
}

bool ChangedFiles::found(const std::filesystem::path& path, Clock::time_point since,
                         Clock::time_point now)
{
    auto file = files_.find(path.native());
    if (file != files_.end()) {
        Entry& entry = file->second;
        if (entry.waiting) {
            // Maybe only its contents changed so far. But it's in a place where it
            // wasn't before, so a folder needs a look at everything in it.
            entry.appeared = std::max(entry.appeared.value_or(since), since);
            return false;
        }
        if (entry.checked >= since) {
            return false;
        }
    } else {
        file = remember(path);
        if (file == files_.end()) {
            return true;
        }
    }
    file->second.last_turn = now;
    file->second.checked = now;
    rest(file, now);
    return true;
}

std::optional<ChangedFiles::Clock::time_point> ChangedFiles::next_time() const
{
    std::optional<Clock::time_point> time;
    for (const Turns* turns : {&waiting_, &resting_}) {
        if (!turns->empty()) {
            const Clock::time_point first = turns->begin()->first.first;
            time = std::min(time.value_or(first), first);
        }
    }
    return time;
}

void ChangedFiles::take_pause(Entry& entry, Clock::time_point since) const
{
    entry.pause = std::clamp(2 * entry.pause, settings_.first_pause, settings_.longest_pause);
    entry.not_before = since + entry.pause;
}

void ChangedFiles::wait(Files::iterator file, Clock::time_point turn)
{
    Entry& entry = file->second;
    (entry.waiting ? waiting_ : resting_).erase(entry.turn);
    entry.waiting = true;
    entry.turn = {turn, ++last_number_};
    waiting_.emplace(entry.turn, file);
}

// Remembers a file for at least a minute. All of them are forgotten on the full minute,
// so ICE doesn't have to wake up for every single one.
void ChangedFiles::rest(Files::iterator file, Clock::time_point now)
{
    Entry& entry = file->second;
    const Clock::time_point end = std::chrono::ceil<std::chrono::minutes>(
        now + std::max<Clock::duration>(std::chrono::minutes(1), 2 * entry.pause));
    (entry.waiting ? waiting_ : resting_).erase(entry.turn);
    entry.waiting = false;
    entry.turn = {end, ++last_number_};
    resting_.emplace(entry.turn, file);
}

void ChangedFiles::forget(Files::iterator file)
{
    memory_ -= memory_for(file->first);
    resting_.erase(file->second.turn);
    files_.erase(file);
}

// Gives files_.end() if there is no room. Files that were already checked make room for
// a new one.
ChangedFiles::Files::iterator ChangedFiles::remember(const std::filesystem::path& path)
{
    const std::size_t needed = memory_for(path);
    while (memory_ + needed > settings_.most_memory) {
        if (resting_.empty()) {
            return files_.end();
        }
        forget(resting_.begin()->second);
    }
    memory_ += needed;
    return files_.try_emplace(path.native()).first;
}

std::size_t ChangedFiles::memory_for(const std::filesystem::path& path)
{
    // Every std::map needs some memory of its own for each entry.
    constexpr std::size_t for_the_maps = 160;
    return path.native().size() * sizeof(std::filesystem::path::value_type) +
           sizeof(Files::value_type) + sizeof(Turns::value_type) + for_the_maps;
}

} // namespace ice
