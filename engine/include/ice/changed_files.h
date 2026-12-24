// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <utility>

namespace ice {

// The files that changed and still have to be checked.
//
// A file often changes many times in a row, for example while a browser downloads
// it. So this waits until a file has been quiet for a moment. Some files never stop
// changing, such as the database of a browser. They get checked as well, but with
// longer and longer pauses in between.
//
// Nobody can tell from the name whether something is a file or a folder, so folders
// get a place in here too.
//
// This class doesn't look at the clock itself. That way, a test can play through a
// whole hour in no time.
class ChangedFiles {
public:
    using Clock = std::chrono::steady_clock;

    struct Settings {
        // How long nothing may happen to a file before it is checked.
        Clock::duration quiet_time = std::chrono::seconds(1);
        // A file that is never quiet for that long is checked anyway.
        Clock::duration longest_wait = std::chrono::minutes(1);
        // The pause between two checks of the same file starts small and doubles.
        Clock::duration first_pause = std::chrono::seconds(5);
        Clock::duration longest_pause = std::chrono::minutes(10);
        // About how many bytes all of this may need. Unpacking a huge archive must not
        // fill the memory with names. This is enough for more than 10,000 files.
        std::size_t most_memory = 8 * 1024 * 1024;
    };

    struct Item {
        std::filesystem::path path;
        // When it turned up in this place or under this name. Without a time, only
        // its contents have changed. The difference matters for a folder: one that
        // came from somewhere else can be full of files that nobody has checked.
        std::optional<Clock::time_point> appeared;
    };

    explicit ChangedFiles(const Settings& settings) : settings_(settings) {}

    // The lists point into each other, so a copy would be wrong.
    ChangedFiles(const ChangedFiles&) = delete;
    ChangedFiles& operator=(const ChangedFiles&) = delete;

    // Something happened to a file. Gives false if there is no room for it.
    [[nodiscard]] bool add(const std::filesystem::path& path, bool appeared, Clock::time_point now);

    // The next one that is ready to be checked, if there is one.
    [[nodiscard]] std::optional<Item> next(Clock::time_point now);

    // For a file that couldn't be checked, maybe because another program is using it. It
    // gets another turn later. Gives false if this went wrong so often that it's worth a
    // message, or if there is no room for it.
    [[nodiscard]] bool try_again(const std::filesystem::path& path, Clock::time_point now);

    // For a folder from next() that nobody looked into, because only its contents had
    // changed.
    void not_checked(const std::filesystem::path& path);

    // Somebody goes through a whole folder and comes across this. Gives true if they
    // have to check it now. If it was checked after `since`, or gets its own turn soon,
    // they can leave it out.
    [[nodiscard]] bool found(const std::filesystem::path& path, Clock::time_point since,
                             Clock::time_point now);

    // When it makes sense to call next() again. Nothing if there is nothing left.
    [[nodiscard]] std::optional<Clock::time_point> next_time() const;

    // About how many bytes it takes to remember this file.
    [[nodiscard]] static std::size_t memory_for(const std::filesystem::path& path);

private:
    // The number keeps the order if two of them have the same time.
    using Turn = std::pair<Clock::time_point, std::uint64_t>;

    struct Entry {
        // Either it waits for its turn, or it had one a moment ago. In that case, it
        // stays here for a while, to notice if it keeps changing.
        bool waiting = false;
        std::optional<Clock::time_point> appeared;
        int failed_attempts = 0;
        Clock::time_point first_change;
        Clock::time_point last_turn;
        Clock::time_point checked = Clock::time_point::min();
        Clock::duration pause{0};
        Clock::time_point not_before = Clock::time_point::min(); // the pause ends here
        Turn turn;
    };
    using Files = std::map<std::filesystem::path::string_type, Entry>;
    using Turns = std::map<Turn, Files::iterator>; // the earliest one first

    void take_pause(Entry& entry, Clock::time_point since) const;
    void wait(Files::iterator file, Clock::time_point turn);
    void rest(Files::iterator file, Clock::time_point now);
    void forget(Files::iterator file);
    [[nodiscard]] Files::iterator remember(const std::filesystem::path& path);

    Settings settings_;
    Files files_;
    std::size_t memory_ = 0;
    Turns waiting_; // when they get checked
    Turns resting_; // when they are forgotten
    std::uint64_t last_number_ = 0;
};

} // namespace ice
