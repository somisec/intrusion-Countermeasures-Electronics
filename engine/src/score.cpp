// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/score.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <format>
#include <string_view>
#include <utility>

namespace ice {
namespace {

enum class Kind { hidden, misleading, able };

struct KindOfSign {
    Kind kind;
    int most_points;
    std::string_view what;
};

constexpr std::array kinds{
    KindOfSign{Kind::hidden, 80, "its real code seems to be hidden"},
    KindOfSign{Kind::misleading, 80, "it seems to mislead programs that look into it"},
    KindOfSign{Kind::able, 80, "it's able to do what malware often does"},
};

struct Weight {
    Sign sign;
    Kind kind;
    int points;
    std::string_view text; // the detail comes after it, in brackets
};

// docs/score.md says where these numbers come from.
constexpr std::array weights{
    Weight{Sign::random_code, Kind::hidden, 60, "a part of its code looks random"},
    Weight{Sign::random_dotnet, Kind::hidden, 45, "most of it looks random"},
    Weight{Sign::random_data, Kind::hidden, 20, "a large part of its data looks random"},
    Weight{Sign::changes_its_code, Kind::hidden, 25, "it can change its own code"},
    Weight{Sign::code_only_in_memory, Kind::hidden, 10,
           "it has room for code that isn't in the file"},
    Weight{Sign::packer, Kind::hidden, 10, "it has the name of a packer in it"},
    Weight{Sign::strange_start, Kind::hidden, 20, "it doesn't start where programs normally do"},
    Weight{Sign::strange_name, Kind::hidden, 15, "a section has a strange name"},
    Weight{Sign::no_functions, Kind::hidden, 35, "it doesn't say which functions it uses"},
    Weight{Sign::few_functions, Kind::hidden, 20, "it hardly says which functions it uses"},
    Weight{Sign::looks_up_functions, Kind::hidden, 15, "it looks up functions while it runs"},
    Weight{Sign::ignored_imports, Kind::misleading, 60,
           "it has a list of functions that Windows ignores"},
    Weight{Sign::damaged_imports, Kind::misleading, 40, "its list of functions is damaged"},
    Weight{Sign::gets_into_programs, Kind::able, 40, "it can put code into other programs"},
    Weight{Sign::downloads_and_starts, Kind::able, 35, "it can download a file and start it"},
    Weight{Sign::spies, Kind::able, 30, "it can watch what the user does, and send it away"},
    Weight{Sign::reads_passwords, Kind::able, 15, "it can read passwords"},
};

constexpr int points_if_genuine = -50;
constexpr int points_if_changed = 40;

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

constexpr bool one_kind_is_never_enough()
{
    return std::ranges::all_of(
        kinds, [](const KindOfSign& kind) { return kind.most_points < warning_from; });
}
static_assert(one_kind_is_never_enough() && points_if_changed < warning_from);

std::string name_of_signer(const SignatureInfo& signature)
{
    return signature.signer.empty() ? "somebody without a name" : signature.signer;
}

Score::Part part_of(const KindOfSign& kind, std::span<const FoundSign> signs)
{
    Score::Part part;
    part.what = kind.what;
    for (const FoundSign& found : signs) {
        const Weight& weight = weight_of(found.sign);
        if (weight.kind == kind.kind) {
            part.points += weight.points;
            part.details.push_back(found.detail.empty()
                                       ? std::string(weight.text)
                                       : std::format("{} ({})", weight.text, found.detail));
        }
    }
    part.points = std::min(part.points, kind.most_points);
    return part;
}

} // namespace

Score score_of(std::span<const FoundSign> signs, const SignatureInfo& signature)
{
    Score score;
    for (const KindOfSign& kind : kinds) {
        if (Score::Part part = part_of(kind, signs); part.points > 0) {
            score.parts.push_back(std::move(part));
        }
    }
    if (signature.state == SignatureInfo::State::changed) {
        score.parts.push_back({points_if_changed,
                               "its signature doesn't fit",
                               {std::format("somebody has changed it since {} signed it, or the "
                                            "signature comes from another program",
                                            name_of_signer(signature))}});
    }
    // Nothing else can take points away, because an attacker could add it to any program.
    if (signature.state == SignatureInfo::State::genuine && !score.parts.empty()) {
        score.parts.push_back({points_if_genuine,
                               "it has a genuine signature",
                               {std::format("it's signed by {}, and nobody has changed it since",
                                            name_of_signer(signature))}});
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
    std::vector<std::string_view> why;
    for (const Score::Part& part : score.parts) {
        if (part.points > 0) {
            why.push_back(part.what);
        }
        std::string points = std::format("{:+}: ", part.points);
        for (const std::string& detail : part.details) {
            reason.more.push_back(points + detail);
            points.assign(points.size(), ' '); // the other lines belong to the same points
        }
    }
    reason.detail = std::format("{} points", score.points);
    for (std::size_t i = 0; i < why.size(); ++i) {
        reason.detail += i == 0 ? ", because " : i + 1 < why.size() ? ", " : ", and ";
        reason.detail += why[i];
    }
    reason.detail += std::format(". ICE warns from {} on", warning_from);
    return reason;
}

} // namespace ice
