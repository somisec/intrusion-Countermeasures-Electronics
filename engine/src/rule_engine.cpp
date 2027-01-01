// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/rule_engine.h"

#include "ice/rule_parser.h"
#include "ice/rule_set.h"
#ifdef ICE_YARA_X
#include "ice/yara_x_rules.h"
#endif

#include <stdexcept>
#include <utility>

namespace ice {

std::unique_ptr<const RuleEngine> load_rules(std::vector<RuleFile> files, Engine engine,
                                             [[maybe_unused]] CompiledRules for_programs)
{
    for (RuleFile& file : files) {
        // Text files can start with an invisible mark that tells their encoding.
        if (file.text.starts_with("\xEF\xBB\xBF")) {
            file.text.erase(0, 3);
        }
        // Some editors, and ">" in the old PowerShell, save text as UTF-16. Half of
        // its bytes are zero, and to YARA-X the first one looks like the end.
        if (file.text.find('\0') != std::string::npos) {
            throw std::runtime_error(file.name + " isn't a plain text file. Save it as UTF-8");
        }
    }

    if (engine == Engine::yara_x) {
#ifdef ICE_YARA_X
        return std::make_unique<YaraXRules>(files, YaraXRules::Settings(), std::move(for_programs));
#else
        throw std::runtime_error("this version of ICE was built without YARA-X");
#endif
    }

    std::vector<Rule> all;
    for (std::size_t i = 0; i < files.size(); ++i) {
        for (Rule& rule : parse_rules(files[i].text, files[i].name)) {
            rule.file = i;
            all.push_back(std::move(rule));
        }
    }
    return std::make_unique<RuleSet>(std::move(all));
}

std::vector<std::uint8_t> compile_rules([[maybe_unused]] const std::vector<RuleFile>& files)
{
#ifdef ICE_YARA_X
    return YaraXRules::compile(files);
#else
    throw std::runtime_error("this version of ICE was built without YARA-X");
#endif
}

std::string take_over(RuleInfo& rule, std::string_view name, std::string text)
{
    if (name == "description") {
        rule.description = std::move(text);
    } else if (name == "ice_verdict") {
        if (text != to_string(Verdict::suspicious) && text != to_string(Verdict::malicious)) {
            return "ice_verdict has to be \"suspicious\" or \"malicious\"";
        }
        rule.verdict =
            text == to_string(Verdict::malicious) ? Verdict::malicious : Verdict::suspicious;
    } else if (name == "ice_about") {
        if (text != "scripts") {
            return "ice_about can only be \"scripts\"";
        }
        rule.is_about_scripts = true;
    }
    return {};
}

} // namespace ice
