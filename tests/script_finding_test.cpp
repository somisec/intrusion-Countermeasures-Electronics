// SPDX-License-Identifier: GPL-3.0-or-later
#include "script_finding.h"

#include <gtest/gtest.h>

#include <string>

namespace {

using ice::Verdict;
using ice::platform::FoundScript;

FoundScript found(Verdict verdict)
{
    FoundScript script{.program = "powershell.exe",
                       .name = "C:\\a.ps1",
                       .start = "do evil things",
                       .result = {},
                       .was_blocked = verdict == Verdict::malicious,
                       .to_trust = {1}};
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

    script = found(Verdict::suspicious);
    script.name.clear();
    EXPECT_EQ(describe(script), "suspicious: a script in powershell.exe\n"
                                "    rule: It looks strange (strange)\n"
                                "    script: do evil things");

    script.is_program = true;
    EXPECT_EQ(describe(script), "suspicious: a program in the memory of powershell.exe\n"
                                "    rule: It looks strange (strange)");
}

TEST(ScriptFinding, TellsTheUserWhatToDo)
{
    const Notice blocked = to_notice(found(Verdict::malicious));
    EXPECT_TRUE(blocked.is_malicious);
    EXPECT_EQ(blocked.title, "ICE has blocked a script");
    EXPECT_EQ(blocked.message, "powershell.exe: It is evil (evil)");
    EXPECT_EQ(blocked.trust_it, "Allow it");
    EXPECT_EQ(blocked.name, "C:\\a.ps1");

    FoundScript script = found(Verdict::suspicious);
    script.name.clear();
    const Notice suspicious = to_notice(script);
    EXPECT_FALSE(suspicious.is_malicious);
    EXPECT_EQ(suspicious.trust_it, "I trust it");
    EXPECT_EQ(suspicious.name, "powershell.exe: do evil things");
    script.is_program = true;
    EXPECT_EQ(to_notice(script).title, "ICE found a suspicious program");
    EXPECT_EQ(to_notice(script).name, "a program in the memory of powershell.exe");
}

} // namespace
