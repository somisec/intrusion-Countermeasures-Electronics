// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/changed_files.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <random>
#include <set>
#include <string>
#include <vector>

namespace {

using ice::ChangedFiles;
using std::chrono::milliseconds;
using namespace std::chrono_literals;

// Plays through time, starting at 0.
class ChangedFilesTest : public testing::Test {
protected:
    void change(const std::string& path, milliseconds when, bool appeared = false)
    {
        EXPECT_TRUE(files_.add(path, appeared, start_ + when));
    }

    // Everything that is ready at this moment.
    std::vector<std::string> ready(milliseconds when)
    {
        std::vector<std::string> paths;
        while (const auto file = files_.next(start_ + when)) {
            paths.push_back(file->path.string());
        }
        return paths;
    }

    using Paths = std::vector<std::string>;
    const ChangedFiles::Clock::time_point start_ = ChangedFiles::Clock::now();
    ChangedFiles files_{
        ChangedFiles::Settings{.most_memory = 100 * ChangedFiles::memory_for("ab")}};
};

TEST_F(ChangedFilesTest, WaitUntilAFileIsQuiet)
{
    change("a", 0ms);
    EXPECT_EQ(ready(999ms), Paths{});
    EXPECT_EQ(files_.next_time(), start_ + 1s);
    EXPECT_EQ(ready(1000ms), Paths{"a"});
    EXPECT_EQ(ready(1000ms), Paths{}) << "one check is enough";
}

TEST_F(ChangedFilesTest, WaitLongerWhileADownloadIsRunning)
{
    for (milliseconds now = 0ms; now < 10s; now += 500ms) {
        change("download", now);
        EXPECT_EQ(ready(now), Paths{});
    }
    EXPECT_EQ(ready(10'499ms), Paths{});
    EXPECT_EQ(ready(10'500ms), Paths{"download"});
}

TEST_F(ChangedFilesTest, ComeInTheOrderOfTheirChanges)
{
    change("d", 0ms);
    change("c", 0ms);
    change("b", 10ms);
    change("a", 20ms);
    change("d", 30ms);

    EXPECT_EQ(ready(5s), (Paths{"c", "b", "a", "d"}));
}

// Without pauses, ICE would read the database of a browser again and again. But the
// pauses must not get too long either, or malware could hide in such a file.
TEST_F(ChangedFilesTest, GetLongerPausesWhenTheyNeverStopChanging)
{
    std::vector<milliseconds> checks;
    for (milliseconds now = 0ms; now < 2h; now += 100ms) {
        change("database", now);
        if (!ready(now).empty()) {
            checks.push_back(now);
        }
    }

    ASSERT_GT(checks.size(), 10U);
    EXPECT_LT(checks.size(), 25U);
    EXPECT_EQ(checks[0], 1min);
    for (std::size_t i = 1; i < checks.size(); ++i) {
        EXPECT_GE(checks[i] - checks[i - 1], 1min);
        EXPECT_LE(checks[i] - checks[i - 1], 10min);
    }
}

TEST_F(ChangedFilesTest, StartAgainWithoutPausesAfterAQuietTime)
{
    change("a", 0s);
    EXPECT_EQ(ready(1s), Paths{"a"});
    change("a", 2s);
    EXPECT_EQ(ready(5s), Paths{}) << "the first pause isn't over yet";
    EXPECT_EQ(ready(6s), Paths{"a"});

    EXPECT_EQ(ready(1h), Paths{});
    EXPECT_FALSE(files_.next_time().has_value()) << "something is left in memory";
    change("a", 1h);
    EXPECT_EQ(ready(1h + 1s), Paths{"a"});
}

// Every timer wakes up the processor, and that costs battery.
TEST_F(ChangedFilesTest, AreForgottenTogether)
{
    for (int i = 0; i < 50; ++i) {
        change(std::to_string(i), i * 1s);
        EXPECT_EQ(ready(i * 1s + 1s).size(), 1U);
    }

    int wake_ups = 0;
    while (const auto time = files_.next_time()) {
        ASSERT_LT(++wake_ups, 5);
        EXPECT_FALSE(files_.next(*time).has_value());
    }
}

// Malware could lock its files until ICE gives up. So it never does.
TEST_F(ChangedFilesTest, GetMoreAttemptsWhenTheyAreInUse)
{
    change("locked", 0s);
    milliseconds now = 1s;
    int messages = 0;
    for (int attempt = 1; attempt < 50; ++attempt) {
        ASSERT_EQ(ready(now), Paths{"locked"});
        if (!files_.try_again("locked", start_ + now)) {
            ++messages;
            EXPECT_GT(now, 2min) << "many programs need a file for a while";
            EXPECT_LT(now, 10min);
        }
        EXPECT_EQ(ready(now + 4s), Paths{}) << "it needs a pause first";
        const auto next =
            std::chrono::duration_cast<milliseconds>(files_.next_time().value() - start_);
        EXPECT_LE(next - now, 10min);
        now = next;
    }
    EXPECT_EQ(messages, 1);
}

TEST_F(ChangedFilesTest, NeedNoSecondAttemptIfTheyChangedAnyway)
{
    change("a", 0s);
    EXPECT_EQ(ready(1s), Paths{"a"});
    change("a", 1s);

    EXPECT_TRUE(files_.try_again("a", start_ + 1s));
    EXPECT_EQ(ready(6s), Paths{"a"});
    EXPECT_EQ(ready(1h), Paths{});
}

TEST_F(ChangedFilesTest, RememberWhenSomethingTurnedUp)
{
    change("folder", 0ms, true);
    change("folder", 10ms, true);
    change("folder", 20ms);

    const auto folder = files_.next(start_ + 2s);
    ASSERT_TRUE(folder.has_value());
    EXPECT_EQ(folder->appeared, start_ + 10ms);

    change("folder", 3s);
    const auto again = files_.next(start_ + 1min);
    ASSERT_TRUE(again.has_value());
    EXPECT_FALSE(again->appeared.has_value());
}

// Many programs make a folder and then put files in it. Those files get checked
// because they are new. Then the folder has its turn, and ICE looks what's in it.
TEST_F(ChangedFilesTest, AreNotCheckedAgainWithTheirFolder)
{
    change("folder", 0ms, true);
    change("checked", 10ms, true);
    change("folder", 500ms);
    EXPECT_EQ(ready(1200ms), Paths{"checked"});
    change("waiting", 1300ms, true);

    const auto folder = files_.next(start_ + 1500ms);
    ASSERT_TRUE(folder.has_value());
    const auto since = folder->appeared.value();
    EXPECT_FALSE(files_.found("checked", since, start_ + 1500ms));
    EXPECT_FALSE(files_.found("waiting", since, start_ + 1500ms));
    EXPECT_TRUE(files_.found("nobody saw this one", since, start_ + 1500ms));

    EXPECT_FALSE(files_.found("nobody saw this one", since, start_ + 1600ms)) << "once is enough";
    EXPECT_EQ(ready(3s), Paths{"waiting"});
}

// "folder\a" was harmless. Then somebody renames the folder and moves another one to
// its place, with a different "a" in it.
TEST_F(ChangedFilesTest, AreCheckedAgainIfTheirFolderIsAnotherOne)
{
    change("folder\\a", 0s, true);
    EXPECT_EQ(ready(1s), Paths{"folder\\a"});
    change("folder", 2s, true);

    const auto folder = files_.next(start_ + 3s);
    ASSERT_TRUE(folder.has_value());
    EXPECT_TRUE(files_.found("folder\\a", folder->appeared.value(), start_ + 3s));
}

// A folder inside of a folder that came from somewhere else. A change in it must not
// hide that nobody has looked at the rest of its files.
TEST_F(ChangedFilesTest, DoNotHideAFolderThatNobodyLookedInto)
{
    change("inner", 0s);
    EXPECT_EQ(ready(1s), Paths{"inner"});
    files_.not_checked("inner");
    EXPECT_TRUE(files_.found("inner", start_, start_ + 2s));

    change("other", 0s);
    EXPECT_FALSE(files_.found("other", start_ + 500ms, start_ + 600ms));
    const auto other = files_.next(start_ + 2s);
    ASSERT_TRUE(other.has_value());
    EXPECT_EQ(other->appeared, start_ + 500ms) << "its turn has to cover all of its files";
}

TEST_F(ChangedFilesTest, HaveALimit)
{
    for (int i = 100; i < 200; ++i) {
        change(std::to_string(i).substr(1), 0s);
    }
    EXPECT_FALSE(files_.add("one too many", true, start_));
    change("07", 0s); // that one is there already
    EXPECT_TRUE(files_.found("one too many", start_, start_)) << "somebody has to check it";
    EXPECT_FALSE(files_.try_again("one too many", start_));

    EXPECT_EQ(ready(1s).size(), 100U);
    for (char name = 'a'; name <= 'z'; ++name) {
        change(std::string(2, name), 2s); // the checked ones make room
    }
    EXPECT_EQ(ready(3s).size(), 26U);
}

// A path can have more than 30,000 characters, so the number of files says little.
TEST_F(ChangedFilesTest, NeedMoreMemoryForLongNames)
{
    EXPECT_FALSE(files_.add(std::string(100'000, 'x'), true, start_));

    ChangedFiles files(ChangedFiles::Settings{});
    int count = 0;
    while (files.add(std::to_string(count) + std::string(30'000, 'x'), true, start_)) {
        ASSERT_LT(++count, 300);
    }
    EXPECT_GT(count, 100);
}

// All of it in a random order. Whatever happens, a change must never be forgotten.
TEST_F(ChangedFilesTest, AreNeverForgotten)
{
    ChangedFiles files(ChangedFiles::Settings{.most_memory = 20 * ChangedFiles::memory_for("ab")});
    std::mt19937 random(1); // a fixed start, so every run does the same
    std::set<std::string> changed;
    ChangedFiles::Clock::time_point now = start_;

    for (int i = 0; i < 100'000; ++i) {
        now += milliseconds(random() % 3000);
        const std::string path = std::to_string(10 + random() % 30);
        const unsigned action = random() % 10;
        if (action < 6) {
            if (files.add(path, action == 0, now)) {
                changed.insert(path);
            } else {
                EXPECT_EQ(changed.size(), 20U) << "there was still room";
            }
        } else if (action < 9) {
            while (const auto item = files.next(now)) {
                EXPECT_EQ(changed.erase(item->path.string()), 1U) << "nothing happened to it";
                if (random() % 4 == 0) {
                    static_cast<void>(files.try_again(item->path, now));
                    changed.insert(item->path.string());
                }
            }
        } else if (files.found(path, now - milliseconds(random() % 3000), now)) {
            EXPECT_FALSE(changed.contains(path)) << "it still waits for its turn";
        }
    }

    while (const auto time = files.next_time()) {
        while (const auto item = files.next(*time)) {
            EXPECT_EQ(changed.erase(item->path.string()), 1U);
        }
    }
    EXPECT_TRUE(changed.empty());
}

} // namespace
