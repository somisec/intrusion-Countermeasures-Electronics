// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/score.h"

#include <gtest/gtest.h>

#include <optional>
#include <string>
#include <vector>

namespace {

using ice::FoundSign;
using ice::LearnedScore;
using ice::Sign;
using ice::SignatureInfo;
using ice::Topic;
using State = SignatureInfo::State;

const SignatureInfo not_signed;
const SignatureInfo by_mozilla{State::genuine, "Mozilla Corporation", false};
const SignatureInfo not_from_mozilla{State::changed, "Mozilla Corporation", false};
const std::optional<LearnedScore> is_dotnet; // the model doesn't know those

LearnedScore learned(int points)
{
    LearnedScore score;
    score.points = points;
    if (points > 0) {
        score.evidence = {{Topic::randomness, points, ".text: 7.98 of 8"}};
    }
    return score;
}

std::vector<FoundSign> with(const std::vector<Sign>& signs)
{
    std::vector<FoundSign> found;
    for (const Sign sign : signs) {
        found.push_back({sign, ""});
    }
    return found;
}

int points(const std::optional<LearnedScore>& score, const std::vector<Sign>& signs = {},
           const SignatureInfo& signature = not_signed)
{
    return ice::score_of(with(signs), score, signature).points;
}

TEST(Score, IsTheOneFromTheModel)
{
    EXPECT_EQ(points(learned(137)), 137);
    EXPECT_EQ(points(learned(1)), 1);
    EXPECT_EQ(points(learned(0)), 0);
    EXPECT_EQ(points(learned(-250)), 0);
}

// The model already knows these. They only explain what it says.
TEST(Score, DoesNotCountMostSignsAgain)
{
    const std::vector<Sign> signs{
        Sign::random_code,         Sign::changes_its_code, Sign::random_data,
        Sign::random_and_changing, Sign::protector,        Sign::strange_start,
        Sign::strange_name,        Sign::same_name,        Sign::no_resources,
        Sign::large_overlay,       Sign::not_startable,    Sign::gets_into_programs,
        Sign::downloads_and_starts};
    EXPECT_EQ(points(learned(60), signs), 60);
    EXPECT_EQ(points(learned(-60), signs), 0);
}

// Nobody could tell the model about these.
TEST(Score, AddsTheSignsThatTheModelDoesNotKnow)
{
    EXPECT_EQ(points(learned(30), {Sign::ignored_imports}), 110);
    EXPECT_EQ(points(learned(30), {Sign::damaged_imports}), 70);
    EXPECT_EQ(points(learned(30), {Sign::too_many_sections}), 110);
    EXPECT_EQ(points(learned(-250), {Sign::ignored_imports}), 80)
        << "a harmless look doesn't help a program that wants to mislead";
}

TEST(Score, NeverWarnsBecauseOfOneSign)
{
    for (int i = 0; i <= static_cast<int>(ice::last_sign); ++i) {
        EXPECT_LT(points(learned(0), {static_cast<Sign>(i)}), ice::warning_from) << i;
        EXPECT_LT(points(is_dotnet, {static_cast<Sign>(i)}), ice::warning_from) << i;
    }
    EXPECT_LT(points(learned(0), {}, not_from_mozilla), ice::warning_from);
}

TEST(Score, KnowsThatDotnetIsDifferent)
{
    const auto is_warning = [](const std::vector<Sign>& signs) {
        return points(is_dotnet, signs) >= ice::warning_from;
    };
    EXPECT_TRUE(is_warning({Sign::random_dotnet, Sign::dotnet_without_debug_info}));
    EXPECT_TRUE(is_warning({Sign::dotnet_overlay, Sign::dotnet_without_debug_info}));
    EXPECT_FALSE(is_warning({Sign::dotnet_sections, Sign::dotnet_without_debug_info}));
    EXPECT_FALSE(is_warning({Sign::random_dotnet, Sign::dotnet_overlay}));
    EXPECT_TRUE(is_warning({Sign::random_dotnet, Sign::dotnet_overlay, Sign::dotnet_sections}));
    EXPECT_FALSE(is_warning(
        {Sign::random_dotnet, Sign::dotnet_overlay, Sign::dotnet_sections, Sign::not_startable}));

    // All of them together, and it's a library
    EXPECT_EQ(points(is_dotnet, {Sign::random_dotnet, Sign::dotnet_overlay, Sign::dotnet_sections,
                                 Sign::dotnet_without_debug_info, Sign::ignored_imports}),
              240);
    EXPECT_EQ(points(is_dotnet,
                     {Sign::random_dotnet, Sign::dotnet_overlay, Sign::dotnet_sections,
                      Sign::dotnet_without_debug_info, Sign::ignored_imports, Sign::not_startable}),
              120);
}

TEST(Score, NeedsMoreIfAWellKnownPackerWasThere)
{
    EXPECT_EQ(points(learned(149), {Sign::packer}), 99);
    EXPECT_EQ(points(learned(150), {Sign::packer}), 100);
    EXPECT_EQ(points(learned(20), {Sign::packer}), 0);
    EXPECT_EQ(points(learned(-20), {Sign::packer, Sign::ignored_imports}), 30);
}

// A signature proves who has made a program, but not that it's harmless.
TEST(Score, IsMuchLowerWithAGenuineSignature)
{
    EXPECT_EQ(points(learned(180), {}, by_mozilla), 0);
    EXPECT_EQ(points(learned(300), {}, by_mozilla), 100);
}

// ICE can't check the signature of a program in an archive. It could be genuine, or a fake.
TEST(Score, IsLowerWithASignatureThatNobodyCanCheck)
{
    EXPECT_EQ(points(learned(199), {}, {State::unchecked, "", false}), 99);
    EXPECT_EQ(points(learned(200), {}, {State::unchecked, "", false}), 100);
}

TEST(Score, IsHigherWithAWrongSignature)
{
    EXPECT_EQ(points(learned(60), {}, not_from_mozilla), 100);
    EXPECT_EQ(points(learned(-60), {}, not_from_mozilla), 40);
}

// Anybody can make a signature that Windows doesn't trust. So it doesn't help, but there are
// harmless reasons for it as well, such as an old certificate.
TEST(Score, DoesNotCareAboutADoubtfulSignature)
{
    EXPECT_EQ(points(learned(80), {}, {State::not_trusted, "Mozilla Corporation", false}), 80);
}

TEST(Score, OnlyNeedsTheSignatureNearAWarning)
{
    EXPECT_FALSE(ice::signature_matters({}, learned(59)));
    EXPECT_TRUE(ice::signature_matters({}, learned(60))); // a wrong one makes it 100
    EXPECT_FALSE(ice::signature_matters({}, is_dotnet));
    EXPECT_TRUE(ice::signature_matters(with({Sign::dotnet_without_debug_info}), is_dotnet));
}

using Lines = std::vector<std::string>;

TEST(Score, ExplainsItself)
{
    const std::vector<FoundSign> signs{
        {Sign::random_code, ".text"},
        {Sign::changes_its_code, ".text"},
        {Sign::same_name, ".text"},
        {Sign::gets_into_programs, "WriteProcessMemory, CreateRemoteThread"}};
    LearnedScore score{.points = 124,
                       .evidence = {{Topic::randomness, 60, ".text: 7.98 of 8"},
                                    {Topic::functions, 20, "WriteProcessMemory"},
                                    {Topic::form, 52, "4 sections"},
                                    {Topic::size, 0, "50 KB"},
                                    {Topic::build, -8, "linker 14.36"}}};
    ice::Reason reason = to_reason(ice::score_of(signs, score, not_signed));
    EXPECT_EQ(reason.verdict, ice::Verdict::suspicious);
    EXPECT_EQ(reason.source, "score");
    EXPECT_EQ(reason.detail,
              "124 points, because its real code seems to be hidden, it isn't built like most "
              "programs, and it's able to do what malware often does. ICE warns from 100 on");
    EXPECT_EQ(reason.more,
              (Lines{"+60: how random its parts are (.text: 7.98 of 8): a part of its code looks "
                     "random",
                     "+52: how it's put together (4 sections): it can change its own code, two "
                     "sections have the same name",
                     "+20: the functions that it uses (WriteProcessMemory): it can put code into "
                     "other programs",
                     "-8: how somebody has built it (linker 14.36)"}));

    // Without a sign, nobody knows whether something is hidden in there, or what the functions
    // are for.
    reason = to_reason(ice::score_of({}, learned(100), not_signed));
    EXPECT_EQ(reason.detail,
              "100 points, because it isn't built like most programs. ICE warns from 100 on");
    score.evidence = {{Topic::randomness, 19, ""}, {Topic::functions, 105, "recv"}};
    reason = to_reason(ice::score_of(signs, score, not_signed));
    EXPECT_EQ(reason.detail,
              "124 points, because it's able to do what malware often does. ICE warns from 100 on");
    reason = to_reason(ice::score_of({}, score, not_signed));
    EXPECT_EQ(reason.detail,
              "124 points, because it isn't built like most programs. ICE warns from 100 on");
}

// Two topics can stand for the same thing.
TEST(Score, SaysEverythingOnlyOnce)
{
    const LearnedScore score{.points = 120,
                             .evidence = {{Topic::form, 70, ""}, {Topic::size, 50, ""}}};
    EXPECT_EQ(to_reason(ice::score_of({}, score, not_signed)).detail,
              "120 points, because it isn't built like most programs. ICE warns from 100 on");
}

TEST(Score, ExplainsWhatSpeaksForTheProgram)
{
    const ice::Reason reason =
        to_reason(ice::score_of({{{Sign::packer, "UPX"}}}, learned(120), by_mozilla));
    EXPECT_EQ(reason.detail, "0 points. ICE warns from 100 on");
    EXPECT_EQ(reason.more,
              (Lines{"+120: how random its parts are (.text: 7.98 of 8)",
                     "-50: it's packed with UPX, and many harmless programs are too",
                     "-200: it's signed by Mozilla Corporation, and nobody has changed it since"}));
}

TEST(Score, ExplainsAWrongSignature)
{
    const ice::Reason reason =
        to_reason(ice::score_of(with({Sign::ignored_imports}), learned(-90), not_from_mozilla));
    EXPECT_EQ(reason.detail,
              "120 points, because it seems to mislead programs that look into it, and its "
              "signature doesn't fit. ICE warns from 100 on");
    EXPECT_EQ(reason.more,
              (Lines{"+80: it has a list of functions that Windows ignores",
                     "+40: somebody has changed it since Mozilla Corporation signed it, or the "
                     "signature comes from another program"}));
}

TEST(Score, ExplainsAProgramForDotnet)
{
    const ice::Reason reason = to_reason(
        ice::score_of({{{Sign::random_dotnet, ".text"}, {Sign::dotnet_without_debug_info, ""}}},
                      is_dotnet, not_signed));
    EXPECT_EQ(reason.detail, "100 points, because its real code seems to be hidden, and it isn't "
                             "built like most programs. ICE warns from 100 on");
    EXPECT_EQ(reason.more, (Lines{"+40: a large part of it looks completely random (.text)",
                                  "+60: it doesn't say where its debug information is"}));
}

TEST(Score, HasNothingToExplainForANormalProgram)
{
    const ice::Score score = ice::score_of({}, learned(-120), by_mozilla);
    EXPECT_EQ(score.points, 0);
    EXPECT_TRUE(score.parts.empty());
    EXPECT_EQ(to_reason(score).detail, "0 points. ICE warns from 100 on");
}

} // namespace
