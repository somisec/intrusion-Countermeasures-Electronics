// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/score.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <format>
#include <utility>

namespace ice {
namespace {

// Nearly all signs are worth the same, and it takes three of them for a warning. That sounds
// too simple, but the best points for more than two million programs hardly found more malware.
constexpr int one_sign = 40;

enum class Kind { hidden, unusual, misleading, able, harmless };

struct Weight {
    Sign sign;
    Kind kind;
    int points;
    std::string_view text; // the detail comes after it, in brackets
};

constexpr std::array weights{
    Weight{Sign::random_code, Kind::hidden, one_sign, "a part of its code looks random"},
    Weight{Sign::changes_its_code, Kind::hidden, one_sign, "it can change its own code"},
    Weight{Sign::random_data, Kind::hidden, one_sign, "a large part of its data looks random"},
    Weight{Sign::random_and_changing, Kind::hidden, one_sign,
           "a part that it can change looks random"},
    Weight{Sign::protector, Kind::hidden, one_sign, "a special program has hidden its code"},
    Weight{Sign::strange_start, Kind::unusual, one_sign,
           "it doesn't start where programs normally do"},
    Weight{Sign::strange_name, Kind::unusual, one_sign, "a section has a strange name"},
    Weight{Sign::same_name, Kind::unusual, one_sign, "two sections have the same name"},
    Weight{Sign::no_resources, Kind::unusual, one_sign,
           "it has no icon, no version and nothing else like that"},
    Weight{Sign::large_overlay, Kind::unusual, one_sign,
           "more than half of the file comes after its end"},
    // There are only a few signs for .NET, so here it matters which ones a program has.
    Weight{Sign::random_dotnet, Kind::hidden, 40, "a large part of it looks completely random"},
    Weight{Sign::dotnet_overlay, Kind::unusual, 40, "somebody has added something after its end"},
    Weight{Sign::dotnet_sections, Kind::unusual, 20,
           "it has more sections than the compilers for .NET make"},
    Weight{Sign::dotnet_without_debug_info, Kind::unusual, 60,
           "it doesn't say where its debug information is"},
    // Only a program that wants to mislead has this one.
    Weight{Sign::ignored_imports, Kind::misleading, 2 * one_sign,
           "it has a list of functions that Windows ignores"},
    Weight{Sign::damaged_imports, Kind::misleading, one_sign, "its list of functions is damaged"},
    Weight{Sign::gets_into_programs, Kind::able, one_sign, "it can put code into other programs"},
    Weight{Sign::downloads_and_starts, Kind::able, one_sign, "it can download a file and start it"},
    Weight{Sign::packer, Kind::harmless, 0, ""}, // see limit_if_packed
    Weight{Sign::not_startable, Kind::harmless, -3 * one_sign,
           "nobody can start it directly, because it's only a part for other programs"},
};

constexpr int points_if_changed = one_sign;

// Many companies hide the code of their programs, and among signed programs, the signs hardly
// tell harmless ones from malware. So it takes a lot more there.
constexpr int points_if_genuine = -5 * one_sign;

// A packer leaves many signs at once, but that's only one property.
constexpr int most_points_if_packed = 2 * one_sign;

constexpr std::string_view summary_of(Kind kind)
{
    switch (kind) {
    case Kind::hidden:
        return "its real code seems to be hidden";
    case Kind::unusual:
        return "it isn't built like most programs";
    case Kind::misleading:
        return "it seems to mislead programs that look into it";
    case Kind::able:
        return "it's able to do what malware often does";
    case Kind::harmless:
        break;
    }
    return "";
}

constexpr const Weight& weight_of(Sign sign)
{
    return *std::ranges::find(weights, sign, &Weight::sign);
}

constexpr bool every_sign_has_a_weight()
{
    for (int i = 0; i <= static_cast<int>(last_sign); ++i) {
        if (std::ranges::count(weights, static_cast<Sign>(i), &Weight::sign) != 1) {
            return false;
        }
    }
    return true;
}
static_assert(every_sign_has_a_weight());
static_assert(std::ranges::all_of(weights, [](const Weight& weight) {
    return weight.points < warning_from;
}));

std::string name_of_signer(const SignatureInfo& signature)
{
    return signature.signer.empty() ? "somebody without a name" : signature.signer;
}

// The free tools Rufus and TeraCopy, for example, are packed. So are many others.
void limit_if_packed(std::span<const FoundSign> signs, Score& score)
{
    const auto packer = std::ranges::find(signs, Sign::packer, &FoundSign::sign);
    if (packer == signs.end()) {
        return;
    }
    int from_the_packer = 0;
    for (const FoundSign& found : signs) {
        const Weight& weight = weight_of(found.sign);
        if (weight.kind == Kind::hidden || weight.kind == Kind::unusual) {
            from_the_packer += weight.points;
        }
    }
    if (from_the_packer > most_points_if_packed) {
        score.parts.push_back(
            {most_points_if_packed - from_the_packer,
             std::format("it's packed with {}, and that alone isn't a reason for a warning",
                         packer->detail)});
    }
}

} // namespace

Score score_of(std::span<const FoundSign> signs, const SignatureInfo& signature)
{
    Score score;
    const auto add_summary = [&score](std::string_view text) {
        if (std::ranges::find(score.summary, text) == score.summary.end()) {
            score.summary.push_back(text);
        }
    };
    for (const FoundSign& found : signs) {
        const Weight& weight = weight_of(found.sign);
        if (weight.points > 0) {
            score.parts.push_back(
                {weight.points, found.detail.empty()
                                    ? std::string(weight.text)
                                    : std::format("{} ({})", weight.text, found.detail)});
            add_summary(summary_of(weight.kind));
        }
    }
    if (signature.state == SignatureInfo::State::changed) {
        score.parts.push_back(
            {points_if_changed, std::format("somebody has changed it since {} signed it, or the "
                                            "signature comes from another program",
                                            name_of_signer(signature))});
        add_summary("its signature doesn't fit");
    }
    if (score.parts.empty()) {
        return score;
    }
    // Everything from here on takes points away. Attackers can pack their programs with UPX as
    // well, so ICE has to learn how to unpack that. The other two don't help them much: nobody
    // can start a library, and a signature needs a certificate that Windows trusts.
    limit_if_packed(signs, score);
    if (std::ranges::find(signs, Sign::not_startable, &FoundSign::sign) != signs.end()) {
        const Weight& weight = weight_of(Sign::not_startable);
        score.parts.push_back({weight.points, std::string(weight.text)});
    }
    if (signature.state == SignatureInfo::State::genuine) {
        score.parts.push_back(
            {points_if_genuine, std::format("it's signed by {}, and nobody has changed it since",
                                            name_of_signer(signature))});
    }
    for (const Score::Part& part : score.parts) {
        score.points += part.points;
    }
    score.points = std::max(score.points, 0);
    return score;
}

bool signature_matters(std::span<const FoundSign> signs)
{
    SignatureInfo worst;
    worst.state = SignatureInfo::State::changed;
    return score_of(signs, worst).points >= warning_from;
}

Reason to_reason(const Score& score)
{
    Reason reason{Verdict::suspicious, "score", {}};
    for (const Score::Part& part : score.parts) {
        reason.more.push_back(std::format("{:+}: {}", part.points, part.text));
    }
    reason.detail = std::format("{} points", score.points);
    if (score.points >= warning_from) {
        for (std::size_t i = 0; i < score.summary.size(); ++i) {
            reason.detail += i == 0 ? ", because " : i + 1 < score.summary.size() ? ", " : ", and ";
            reason.detail += score.summary[i];
        }
    }
    reason.detail += std::format(". ICE warns from {} on", warning_from);
    return reason;
}

} // namespace ice
