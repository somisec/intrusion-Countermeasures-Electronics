// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/score.h"

#include <gtest/gtest.h>

#include <array>
#include <string>
#include <vector>

namespace {

using ice::FoundSign;
using ice::Sign;
using ice::SignatureInfo;
using State = SignatureInfo::State;

const SignatureInfo not_signed;
const SignatureInfo by_mozilla{State::genuine, "Mozilla Corporation", false};
const SignatureInfo not_from_mozilla{State::changed, "Mozilla Corporation", false};

// Every normal program can have these.
constexpr std::array signs_of_programs{
    Sign::random_code,         Sign::changes_its_code,   Sign::random_data,
    Sign::random_and_changing, Sign::protector,          Sign::strange_start,
    Sign::strange_name,        Sign::same_name,          Sign::no_resources,
    Sign::large_overlay,       Sign::gets_into_programs, Sign::downloads_and_starts,
};

std::vector<FoundSign> with(const std::vector<Sign>& signs)
{
    std::vector<FoundSign> found;
    for (const Sign sign : signs) {
        found.push_back({sign, ""});
    }
    return found;
}

int points(const std::vector<Sign>& signs, const SignatureInfo& signature = not_signed)
{
    return ice::score_of(with(signs), signature).points;
}

bool is_warning(const std::vector<Sign>& signs, const SignatureInfo& signature = not_signed)
{
    return points(signs, signature) >= ice::warning_from;
}

TEST(Score, IsZeroWithoutASign)
{
    EXPECT_EQ(points({}), 0);
    EXPECT_EQ(points({}, by_mozilla), 0);
    EXPECT_FALSE(ice::signature_matters({}));
    const ice::Reason reason = to_reason(ice::score_of({}, by_mozilla));
    EXPECT_EQ(reason.detail, "0 points. ICE warns from 100 on");
    EXPECT_TRUE(reason.more.empty());
}

TEST(Score, NeverWarnsBecauseOfOneSign)
{
    for (int i = 0; i <= static_cast<int>(ice::last_sign); ++i) {
        EXPECT_FALSE(is_warning({static_cast<Sign>(i)})) << i;
    }
    EXPECT_FALSE(is_warning({}, not_from_mozilla));
}

// The most important rule. All numbers in docs/score.md depend on it.
TEST(Score, WarnsFromThreeSignsOn)
{
    for (const Sign first : signs_of_programs) {
        for (const Sign second : signs_of_programs) {
            if (first == second) {
                continue;
            }
            EXPECT_FALSE(is_warning({first, second}))
                << static_cast<int>(first) << " and " << static_cast<int>(second);
            for (const Sign third : signs_of_programs) {
                if (third != first && third != second) {
                    EXPECT_TRUE(is_warning({first, second, third}))
                        << static_cast<int>(first) << ", " << static_cast<int>(second) << " and "
                        << static_cast<int>(third);
                }
            }
        }
    }
}

TEST(Score, CountsAListThatWindowsIgnoresTwice)
{
    EXPECT_FALSE(is_warning({Sign::ignored_imports}));
    EXPECT_TRUE(is_warning({Sign::ignored_imports, Sign::no_resources}));
    EXPECT_FALSE(is_warning({Sign::damaged_imports, Sign::no_resources}));
}

TEST(Score, KnowsThatDotnetIsDifferent)
{
    EXPECT_TRUE(is_warning({Sign::random_dotnet, Sign::dotnet_without_debug_info}));
    EXPECT_TRUE(is_warning({Sign::dotnet_overlay, Sign::dotnet_without_debug_info}));
    EXPECT_FALSE(is_warning({Sign::dotnet_sections, Sign::dotnet_without_debug_info}));
    EXPECT_FALSE(is_warning({Sign::random_dotnet, Sign::dotnet_overlay}));
    EXPECT_TRUE(is_warning({Sign::random_dotnet, Sign::dotnet_overlay, Sign::dotnet_sections}));
}

// Many harmless tools are packed with UPX. They have all of these, but it's only one property.
TEST(Score, DoesNotWarnBecauseOfAWellKnownPacker)
{
    const std::vector<Sign> packed{Sign::random_code, Sign::changes_its_code,
                                   Sign::random_and_changing, Sign::strange_start,
                                   Sign::no_resources};
    EXPECT_TRUE(is_warning(packed));
    std::vector<Sign> with_upx = packed;
    with_upx.push_back(Sign::packer);
    EXPECT_FALSE(is_warning(with_upx));
    EXPECT_TRUE(is_warning(with_upx, not_from_mozilla));

    // UPX doesn't do any of this.
    std::vector<Sign> more = with_upx;
    more.push_back(Sign::gets_into_programs);
    EXPECT_TRUE(is_warning(more));
    more = with_upx;
    more.push_back(Sign::damaged_imports);
    EXPECT_TRUE(is_warning(more));

    EXPECT_EQ(points({Sign::random_code, Sign::packer}), points({Sign::random_code}));
}

// A library that is packed or protected is nothing special, and nobody can start it by mistake.
TEST(Score, NeedsMoreForALibrary)
{
    std::vector<Sign> signs{Sign::random_code,   Sign::changes_its_code, Sign::random_and_changing,
                            Sign::strange_start, Sign::strange_name,     Sign::not_startable};
    EXPECT_FALSE(is_warning(signs)); // like a library that many music players have
    signs.push_back(Sign::same_name);
    EXPECT_TRUE(is_warning(signs));
}

// A signature proves who has made a program, but not that it's harmless.
TEST(Score, IsMuchLowerWithAGenuineSignature)
{
    std::vector<Sign> signs{Sign::random_code,   Sign::changes_its_code, Sign::random_and_changing,
                            Sign::strange_start, Sign::strange_name,     Sign::same_name,
                            Sign::protector};
    EXPECT_FALSE(is_warning(signs, by_mozilla));
    EXPECT_GT(points(signs, by_mozilla), 0);
    signs.push_back(Sign::gets_into_programs);
    EXPECT_TRUE(is_warning(signs, by_mozilla));

    EXPECT_EQ(points({Sign::no_resources}, by_mozilla), 0); // never below that
}

TEST(Score, CountsAWrongSignatureAsASign)
{
    EXPECT_FALSE(is_warning({Sign::random_code}, not_from_mozilla));
    EXPECT_TRUE(is_warning({Sign::random_code, Sign::no_resources}, not_from_mozilla));
}

// Anybody can make a signature that Windows doesn't trust. So it doesn't help, but there are
// harmless reasons for it as well, such as an old certificate.
TEST(Score, DoesNotCareAboutADoubtfulSignature)
{
    const std::vector<Sign> signs{Sign::random_code, Sign::no_resources};
    EXPECT_EQ(points(signs, {State::not_trusted, "Mozilla Corporation", false}), points(signs));
}

TEST(Score, OnlyNeedsTheSignatureNearAWarning)
{
    const auto matters = [](const std::vector<Sign>& signs) {
        return ice::signature_matters(with(signs));
    };
    EXPECT_FALSE(matters({Sign::random_data}));
    EXPECT_TRUE(matters({Sign::random_data, Sign::no_resources})); // a wrong one is the third sign
    EXPECT_FALSE(matters({Sign::random_data, Sign::no_resources, Sign::not_startable}));
}

TEST(Score, ExplainsItself)
{
    std::vector<FoundSign> signs{
        {Sign::random_code, ".text"},
        {Sign::same_name, ".text"},
        {Sign::gets_into_programs, "WriteProcessMemory, CreateRemoteThread"}};
    ice::Reason reason = to_reason(ice::score_of(signs, not_signed));
    EXPECT_EQ(reason.verdict, ice::Verdict::suspicious);
    EXPECT_EQ(reason.source, "score");
    EXPECT_EQ(reason.detail,
              "120 points, because its real code seems to be hidden, it isn't built like most "
              "programs, and it's able to do what malware often does. ICE warns from 100 on");
    EXPECT_EQ(reason.more, (std::vector<std::string>{
                               "+40: a part of its code looks random (.text)",
                               "+40: two sections have the same name (.text)",
                               "+40: it can put code into other programs (WriteProcessMemory, "
                               "CreateRemoteThread)"}));

    signs = {{Sign::random_code, "UPX1"},
             {Sign::changes_its_code, "UPX1"},
             {Sign::no_resources, ""},
             {Sign::packer, "UPX"},
             {Sign::not_startable, ""}};
    reason = to_reason(ice::score_of(signs, by_mozilla));
    EXPECT_EQ(reason.detail, "0 points. ICE warns from 100 on");
    EXPECT_EQ(
        reason.more,
        (std::vector<std::string>{
            "+40: a part of its code looks random (UPX1)", "+40: it can change its own code (UPX1)",
            "+40: it has no icon, no version and nothing else like that",
            "-40: it's packed with UPX, and that alone isn't a reason for a warning",
            "-120: nobody can start it directly, because it's only a part for other programs",
            "-200: it's signed by Mozilla Corporation, and nobody has changed it since"}));

    reason = to_reason(
        ice::score_of(with({Sign::random_code, Sign::changes_its_code}), not_from_mozilla));
    EXPECT_EQ(reason.detail, "120 points, because its real code seems to be hidden, and its "
                             "signature doesn't fit. ICE warns from 100 on");
    EXPECT_EQ(reason.more.back(), "+40: somebody has changed it since Mozilla Corporation signed "
                                  "it, or the signature comes from another program");

    // This is exactly 100.
    reason = to_reason(
        ice::score_of(with({Sign::random_dotnet, Sign::dotnet_without_debug_info}), not_signed));
    EXPECT_EQ(reason.detail, "100 points, because its real code seems to be hidden, and it isn't "
                             "built like most programs. ICE warns from 100 on");

    // With only one kind of sign, there is no "and".
    reason = to_reason(ice::score_of(
        with({Sign::random_code, Sign::changes_its_code, Sign::random_data}), not_signed));
    EXPECT_EQ(reason.detail,
              "120 points, because its real code seems to be hidden. ICE warns from 100 on");
}

} // namespace
