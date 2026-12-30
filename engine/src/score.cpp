// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/score.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <format>
#include <functional>
#include <utility>

namespace ice {
namespace {

// In a few words, what speaks against a program. The user gets to read this first.
constexpr std::string_view is_hidden = "its real code seems to be hidden";
constexpr std::string_view is_unusual = "it isn't built like most programs";
constexpr std::string_view is_misleading = "it seems to mislead programs that look into it";
constexpr std::string_view is_able = "it's able to do what malware often does";
constexpr std::string_view is_changed = "its signature doesn't fit";

struct Meaning {
    Sign sign;
    std::string_view text; // the detail comes after it, in brackets

    // The learned model already knows most signs. Then they only help to explain what it says
    // about this topic.
    std::optional<Topic> topic;

    // The other ones give points of their own.
    int points = 0;
    std::string_view summary{};
};

constexpr std::array meanings{
    Meaning{Sign::random_code, "a part of its code looks random", Topic::randomness},
    Meaning{Sign::changes_its_code, "it can change its own code", Topic::form},
    Meaning{Sign::random_data, "a large part of its data looks random", Topic::randomness},
    Meaning{Sign::random_and_changing, "a part that it can change looks random", Topic::randomness},
    Meaning{Sign::protector, "a special program has hidden its code", Topic::randomness},
    Meaning{Sign::strange_start, "it doesn't start where programs normally do", Topic::form},
    Meaning{Sign::strange_name, "a section has a strange name", Topic::form},
    Meaning{Sign::same_name, "two sections have the same name", Topic::form},
    Meaning{Sign::no_resources, "it has no icon, no version and nothing else like that",
            Topic::form},
    Meaning{Sign::large_overlay, "more than half of the file comes after its end", Topic::size},
    Meaning{Sign::gets_into_programs, "it can put code into other programs", Topic::functions},
    Meaning{Sign::downloads_and_starts, "it can download a file and start it", Topic::functions},

    // The model doesn't know programs for .NET, and there are only a few signs for them.
    Meaning{Sign::random_dotnet, "a large part of it looks completely random", {}, 40, is_hidden},
    Meaning{Sign::dotnet_overlay, "somebody has added something after its end", {}, 40, is_unusual},
    Meaning{Sign::dotnet_sections,
            "it has more sections than the compilers for .NET make",
            {},
            20,
            is_unusual},
    Meaning{Sign::dotnet_without_debug_info,
            "it doesn't say where its debug information is",
            {},
            60,
            is_unusual},

    // The programs that the model has learned from don't have these. Only a program that wants
    // to mislead has the first one or the last one.
    Meaning{Sign::ignored_imports,
            "it has a list of functions that Windows ignores",
            {},
            80,
            is_misleading},
    Meaning{Sign::damaged_imports, "its list of functions is damaged", {}, 40, is_misleading},
    Meaning{Sign::too_many_sections,
            "it has so many sections that ICE can't look at all of them",
            {},
            80,
            is_misleading},

    // These take points away, see below.
    Meaning{Sign::packer, "", {}},
    Meaning{Sign::not_startable, "", {}},
};

constexpr const Meaning& meaning_of(Sign sign)
{
    return *std::ranges::find(meanings, sign, &Meaning::sign);
}

constexpr bool every_sign_has_a_meaning()
{
    for (int i = 0; i <= static_cast<int>(last_sign); ++i) {
        if (std::ranges::count(meanings, static_cast<Sign>(i), &Meaning::sign) != 1) {
            return false;
        }
    }
    return true;
}
static_assert(every_sign_has_a_meaning());
static_assert(std::ranges::all_of(meanings, [](const Meaning& meaning) {
    return meaning.points < warning_from; // one sign is never enough
}));
static_assert(std::ranges::all_of(meanings, [](const Meaning& meaning) {
    return !meaning.topic || meaning.points == 0; // otherwise, it would count twice
}));

constexpr int points_if_changed = 40;

// Many companies hide the code of their programs, and among signed programs, that hardly tells
// harmless ones from malware. No program without other signs gets past this.
constexpr int points_if_genuine = -200;

// Nobody can check the signature of a program in an archive, and everybody can write a fake one.
// Without these points, ICE would warn about harmless programs that are fine as soon as somebody
// unpacks them. With them, malware needs twice as many points in there. But when it gets unpacked,
// ICE looks at it again, together with its signature.
constexpr int points_if_unchecked = -100;

// The free tools Rufus, GPU-Z and ImgBurn, for example, are packed with UPX, and many tools in
// Python are made with PyInstaller. Without this, every fifth harmless program like that would
// get a warning.
constexpr int points_if_packed = -50;

constexpr int points_if_not_startable = -120;

std::string_view text_of(Topic topic)
{
    switch (topic) {
    case Topic::randomness:
        return "how random its parts are";
    case Topic::functions:
        return "the functions that it uses";
    case Topic::form:
        return "how it's put together";
    case Topic::size:
        return "how large its parts are";
    case Topic::build:
        break;
    }
    return "how somebody has built it";
}

std::string with_detail(std::string_view text, std::string_view detail)
{
    return detail.empty() ? std::string(text) : std::format("{} ({})", text, detail);
}

std::string name_of_signer(const SignatureInfo& signature)
{
    return signature.signer.empty() ? "somebody without a name" : signature.signer;
}

bool has(std::span<const FoundSign> signs, Sign sign)
{
    return std::ranges::find(signs, sign, &FoundSign::sign) != signs.end();
}

// Puts the score together, part by part.
class Sum {
public:
    void add(int points, std::string text, std::string_view summary = {})
    {
        score_.points += points;
        score_.parts.push_back({points, std::move(text)});
        const bool is_new = std::ranges::find(score_.summary, summary) == score_.summary.end();
        if (!summary.empty() && is_new) {
            score_.summary.push_back(summary);
        }
    }

    // What the model says, and the signs that explain it.
    void add(const Evidence& evidence, std::span<const FoundSign> signs)
    {
        std::string text = with_detail(text_of(evidence.topic), evidence.detail);
        bool has_signs = false;
        for (const FoundSign& found : signs) {
            const Meaning& meaning = meaning_of(found.sign);
            if (meaning.topic == evidence.topic) {
                text += has_signs ? ", " : ": ";
                text += meaning.text;
                has_signs = true;
            }
        }
        std::string_view summary;
        if (evidence.points >= enough_for_summary) {
            summary = is_unusual;
            if (has_signs && evidence.topic == Topic::randomness) {
                summary = is_hidden;
            } else if (has_signs && evidence.topic == Topic::functions) {
                summary = is_able;
            }
        }
        add(evidence.points, std::move(text), summary);
    }

    [[nodiscard]] bool empty() const { return score_.parts.empty(); }

    [[nodiscard]] Score result() &&
    {
        score_.points = std::max(score_.points, 0);
        return std::move(score_);
    }

private:
    static constexpr int enough_for_summary = 20;

    Score score_;
};

} // namespace

Score score_of(std::span<const FoundSign> signs, const std::optional<LearnedScore>& learned,
               const SignatureInfo& signature)
{
    Sum sum;
    if (learned) {
        std::vector<Evidence> evidence = learned->evidence;
        std::ranges::stable_sort(evidence, std::greater<>(), &Evidence::points);
        for (const Evidence& one : evidence) {
            if (one.points != 0) {
                sum.add(one, signs);
            }
        }
    }
    for (const FoundSign& found : signs) {
        const Meaning& meaning = meaning_of(found.sign);
        if (meaning.points > 0) {
            sum.add(meaning.points, with_detail(meaning.text, found.detail), meaning.summary);
        }
    }
    if (signature.state == SignatureInfo::State::changed) {
        sum.add(points_if_changed,
                std::format("somebody has changed it since {} signed it, or the signature comes "
                            "from another program",
                            name_of_signer(signature)),
                is_changed);
    }
    if (sum.empty()) {
        return {};
    }
    // Everything from here on takes points away. Attackers can pack their programs with UPX as
    // well, so ICE has to learn how to unpack that. The others don't help them much: nobody can
    // start a library, and a signature needs a certificate that Windows trusts.
    if (const auto packer = std::ranges::find(signs, Sign::packer, &FoundSign::sign);
        packer != signs.end()) {
        sum.add(points_if_packed, std::format("it's packed with {}, and many harmless programs "
                                              "are too",
                                              packer->detail));
    }
    if (!learned && has(signs, Sign::not_startable)) { // the model already knows this
        sum.add(points_if_not_startable,
                "nobody can start it directly, because it's only a part for other programs");
    }
    if (signature.state == SignatureInfo::State::unchecked) {
        sum.add(points_if_unchecked, "it has a signature. ICE can only check that after somebody "
                                     "has unpacked the program");
    }
    if (signature.state == SignatureInfo::State::genuine) {
        sum.add(points_if_genuine, std::format("it's signed by {}, and nobody has changed it since",
                                               name_of_signer(signature)));
    }
    return std::move(sum).result();
}

bool signature_matters(std::span<const FoundSign> signs, const std::optional<LearnedScore>& learned)
{
    SignatureInfo worst;
    worst.state = SignatureInfo::State::changed;
    return score_of(signs, learned, worst).points >= warning_from;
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
