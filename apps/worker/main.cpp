// SPDX-License-Identifier: GPL-3.0-or-later
// ice-worker, the only program of ICE that looks into files. The others start it when they
// need it, and Windows keeps it locked up. docs/sandbox.md explains why.

#include "ice/builtin_rules.h"
#include "ice/platform/scan_service.h"
#include "ice/rule_engine.h"
#include "ice/scan_messages.h"

#include <cstddef>
#include <cstdio>
#include <utility>
#include <vector>

namespace {

ice::platform::LoadedRules load_rules(const ice::WorkerSetup& setup)
{
    std::vector<ice::RuleFile> files;
    ice::CompiledRules families;
    if (setup.builtin_rules) {
        files = ice::builtin_rules(setup.engine);
        families = ice::family_rules();
    }
    const std::size_t builtin = files.size();
    files.insert(files.end(), setup.rule_files.begin(), setup.rule_files.end());
    return {ice::load_rules(std::move(files), setup.engine, std::move(families)), builtin};
}

} // namespace

int wmain(int argc, wchar_t**)
{
    if (argc != 2) {
        std::fputs("ICE starts this program when it needs it. To scan something, use ice.exe.\n",
                   stderr);
        return 1;
    }
    return ice::platform::serve_scans(load_rules);
}
