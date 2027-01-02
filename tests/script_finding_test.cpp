// SPDX-License-Identifier: GPL-3.0-or-later
#include "script_finding.h"

#include <gtest/gtest.h>

#include <string>

namespace {

using ice::Verdict;
using ice::platform::FoundScript;
using namespace std::chrono_literals;

FoundScript found(Verdict verdict, std::uint8_t hash = 1)
{
    FoundScript script{.program = "powershell.exe",
                       .name = "C:\\a.ps1",
                       .start = "do evil things",
                       .result = {},
                       .was_blocked = verdict == Verdict::malicious,
                       .to_trust = {hash}};
    script.result.add({Verdict::suspicious, "rule", "It looks strange (strange)"});
    if (verdict == Verdict::malicious) {
        script.result.add({Verdict::malicious, "rule", "It is evil (evil)"});
    }
    return script;
}

TEST(ScriptFinding, SaysWhatItIs)
{
    FoundScript script = found(Verdict::malicious);
    EXPECT_EQ(describe(script), "blocked: a script in powershell.exe\n"
                                "    rule: It looks strange (strange)\n"
                                "    rule: It is evil (evil)\n"
                                "    file: C:\\a.ps1\n"
                                "    script: do evil things");
    EXPECT_EQ(reason_for(script), "It is evil (evil)");
    EXPECT_EQ(name_of(script), "C:\\a.ps1");

    script = found(Verdict::suspicious);
    script.name.clear();
    EXPECT_EQ(describe(script), "suspicious: a script in powershell.exe\n"
                                "    rule: It looks strange (strange)\n"
                                "    script: do evil things");
    EXPECT_EQ(name_of(script), "powershell.exe: do evil things");

    script.is_program = true;
    EXPECT_EQ(describe(script), "suspicious: a program in the memory of powershell.exe\n"
                                "    rule: It looks strange (strange)");
    EXPECT_EQ(name_of(script), "a program in the memory of powershell.exe");
}

// A program can start the same script every second.
TEST(ScriptFilter, DoesNotRepeatItselfAllTheTime)
{
    ScriptFilter filter;
    const ScriptFilter::Clock::time_point start = ScriptFilter::Clock::now();
    EXPECT_TRUE(filter.is_news(found(Verdict::malicious), start));
    EXPECT_FALSE(filter.is_news(found(Verdict::malicious), start + 1s));
    EXPECT_TRUE(filter.is_news(found(Verdict::malicious, 2), start + 1s));
    EXPECT_FALSE(filter.is_news(found(Verdict::malicious), start + 59s));
    // Somebody tries it again, and wants to know why it doesn't run.
    EXPECT_TRUE(filter.is_news(found(Verdict::malicious), start + 60s));
    EXPECT_FALSE(filter.is_news(found(Verdict::malicious), start + 61s));

    EXPECT_TRUE(filter.is_news(found(Verdict::suspicious, 3), start));
    EXPECT_FALSE(filter.is_news(found(Verdict::suspicious, 3), start + 1h));
    EXPECT_TRUE(filter.is_news(found(Verdict::malicious, 3), start + 2h)) << "that's worse";
}

TEST(ScriptFilter, DoesNotFillTheMemory)
{
    ScriptFilter filter;
    const ScriptFilter::Clock::time_point now = ScriptFilter::Clock::now();
    FoundScript script = found(Verdict::suspicious);
    for (int i = 0; i < 10'000; ++i) {
        script.to_trust[1] = static_cast<std::uint8_t>(i & 0xFF);
        script.to_trust[2] = static_cast<std::uint8_t>(i >> 8);
        ASSERT_TRUE(filter.is_news(script, now));
    }
    ASSERT_TRUE(filter.is_news(script, now)) << "it has forgotten everything by now";
    ASSERT_FALSE(filter.is_news(script, now));
}

} // namespace
