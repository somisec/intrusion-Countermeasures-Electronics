// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/score.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace {

using ice::FoundSign;
using ice::Score;
using ice::Sign;
using ice::SignatureInfo;
using State = SignatureInfo::State;

const SignatureInfo not_signed;
const SignatureInfo by_mozilla{State::genuine, "Mozilla Corporation", false};
const SignatureInfo not_from_mozilla{State::changed, "Mozilla Corporation", false};

int points(const std::vector<FoundSign>& signs, const SignatureInfo& signature = not_signed)
{
    return ice::score_of(signs, signature).points;
}

// The harmless tools that are packed with UPX have all of these.
const std::vector<FoundSign> packed_with_upx{
    {Sign::random_code, "UPX1"},
    {Sign::changes_its_code, "UPX1"},
    {Sign::code_only_in_memory, "UPX0"},
    {Sign::packer, "UPX"},
    {Sign::strange_start, "UPX1"},
    {Sign::few_functions, "3"},
    {Sign::looks_up_functions, "LoadLibrary, GetProcAddress"},
};

TEST(Score, IsZeroWithoutASign)
{
    EXPECT_EQ(points({}), 0);
    EXPECT_EQ(points({}, by_mozilla), 0);
    EXPECT_FALSE(ice::signature_matters({}));
    const ice::Reason reason = to_reason(ice::score_of({}, by_mozilla));
    EXPECT_EQ(reason.detail, "0 points. ICE warns from 100 on");
    EXPECT_TRUE(reason.more.empty());
}

// The most important rule: one property alone is never enough for a warning, no matter how many
// signs of it there are.
TEST(Score, NeedsMoreThanOneKindOfSign)
{
    EXPECT_LT(points(packed_with_upx), ice::warning_from);

    std::vector<FoundSign> all_of_one_kind;
    for (int i = 0; i <= static_cast<int>(Sign::looks_up_functions); ++i) {
        all_of_one_kind.push_back({static_cast<Sign>(i), ""});
    }
    EXPECT_LT(points(all_of_one_kind), ice::warning_from);
    EXPECT_LT(points({{Sign::gets_into_programs, ""},
                      {Sign::downloads_and_starts, ""},
                      {Sign::spies, ""},
                      {Sign::reads_passwords, ""}}),
              ice::warning_from);
    EXPECT_LT(points({{Sign::ignored_imports, ""}, {Sign::damaged_imports, ""}}),
              ice::warning_from);
    EXPECT_LT(points({}, not_from_mozilla), ice::warning_from);
}

TEST(Score, IsHighIfTwoKindsComeTogether)
{
    std::vector<FoundSign> signs = packed_with_upx;
    signs.push_back({Sign::gets_into_programs, ""});
    EXPECT_GE(points(signs), ice::warning_from);

    signs = packed_with_upx;
    signs.push_back({Sign::ignored_imports, ""});
    EXPECT_GE(points(signs), ice::warning_from);

    EXPECT_GE(points(packed_with_upx, not_from_mozilla), ice::warning_from);
}

// A signature proves who has made a program, but not that it's harmless.
TEST(Score, IsLowerButNotZeroWithASignature)
{
    std::vector<FoundSign> signs = packed_with_upx;
    signs.push_back({Sign::gets_into_programs, ""});
    const int unsigned_points = points(signs);
    EXPECT_LT(points(signs, by_mozilla), ice::warning_from);
    EXPECT_GT(points(signs, by_mozilla), 0);

    signs.push_back({Sign::downloads_and_starts, ""});
    signs.push_back({Sign::spies, ""});
    EXPECT_GE(points(signs, by_mozilla), ice::warning_from);
    EXPECT_GT(points(signs), unsigned_points);

    EXPECT_EQ(points({{Sign::reads_passwords, ""}}, by_mozilla), 0); // never below that
}

// Anybody can make a signature that Windows doesn't trust. So it doesn't help, but there are
// harmless reasons for it as well, such as an old certificate.
TEST(Score, DoesNotCareAboutADoubtfulSignature)
{
    EXPECT_EQ(points(packed_with_upx, {State::not_trusted, "Mozilla Corporation", false}),
              points(packed_with_upx));
}

TEST(Score, OnlyNeedsTheSignatureNearAWarning)
{
    EXPECT_FALSE(ice::signature_matters(std::vector<FoundSign>{{Sign::random_data, ".rsrc"}}));
    EXPECT_TRUE(ice::signature_matters(packed_with_upx)); // a wrong one would make a warning
}

TEST(Score, ExplainsItself)
{
    const std::vector<FoundSign> signs{
        {Sign::random_code, ".text"},
        {Sign::few_functions, "3"},
        {Sign::gets_into_programs, "WriteProcessMemory, CreateRemoteThread"}};
    const ice::Reason reason = to_reason(ice::score_of(signs, by_mozilla));
    EXPECT_EQ(reason.verdict, ice::Verdict::suspicious);
    EXPECT_EQ(reason.source, "score");
    EXPECT_EQ(reason.detail, "70 points, because its real code seems to be hidden, and it's able "
                             "to do what malware often does. ICE warns from 100 on");
    EXPECT_EQ(reason.more,
              (std::vector<std::string>{
                  "+80: a part of its code looks random (.text)",
                  "     it hardly says which functions it uses (3)",
                  "+40: it can put code into other programs (WriteProcessMemory, "
                  "CreateRemoteThread)",
                  "-50: it's signed by Mozilla Corporation, and nobody has changed it since"}));

    std::vector<FoundSign> more = signs;
    more.push_back({Sign::ignored_imports, ""});
    EXPECT_EQ(to_reason(ice::score_of(more, not_signed)).detail,
              "180 points, because its real code seems to be hidden, it seems to mislead programs "
              "that look into it, and it's able to do what malware often does. ICE warns from 100 "
              "on");

    const ice::Reason changed = to_reason(ice::score_of({}, not_from_mozilla));
    EXPECT_EQ(changed.detail, "40 points, because its signature doesn't fit. ICE warns from 100 "
                              "on");
}

} // namespace
