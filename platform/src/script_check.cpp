// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/script_check.h"

#include "ice/platform/file_hash.h"
#include "ice/platform/paths.h"
#include "ice/platform/text.h"
#include "ice/platform/windows_error.h"
#include "ice/sha256.h"
#include "processor.h"
#include "protected_folder.h"
#include "registry_key.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace ice::platform {
namespace {

// The number of the class in the DLL, see apps/amsi/main.cpp.
constexpr wchar_t id[] = L"{1CEB1668-B6C2-47BB-B704-CAAF86525A72}";

// Both kinds of programs have their own part of the registry.
struct Kind {
    const wchar_t* dll; // without its ending
    const wchar_t* software;
};
constexpr std::array kinds{Kind{L"ice-amsi", LR"(Software\)"},
                           Kind{L"ice-amsi-32", LR"(Software\WOW6432Node\)"}};
constexpr wchar_t classes[] = LR"(Classes\CLSID\)";
constexpr wchar_t providers[] = LR"(Microsoft\AMSI\Providers\)";

// All files of this part have it in their names.
constexpr wchar_t name_of_dlls[] = L"ice-amsi";

std::filesystem::path dll_in(const std::filesystem::path& folder, const Kind& kind)
{
    return folder / (std::wstring(kind.dll) + L".dll");
}

// Programs can have the old DLL open for days, and then nobody can replace it. So every version has
// a name of its own, with the start of its hash.
std::filesystem::path protected_dll(const Kind& kind, std::span<const std::uint8_t> contents)
{
    const std::string hash = to_hex(hash_bytes(contents)).substr(0, 8);
    return protected_folder() / std::format(L"{}-{}.dll", kind.dll, to_utf16(hash));
}

void write_to_registry(const std::wstring& key, const wchar_t* name, std::wstring_view text)
{
    const std::wstring value(text);
    const LSTATUS code =
        RegSetKeyValueW(HKEY_LOCAL_MACHINE, key.c_str(), name, REG_SZ, value.c_str(),
                        static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    if (code != ERROR_SUCCESS) {
        throw WindowsError("can't write to the registry", static_cast<std::uint32_t>(code));
    }
}

// Gives false if there was no such key.
bool remove_from_registry(const std::wstring& key)
{
    const LSTATUS code = RegDeleteTreeW(HKEY_LOCAL_MACHINE, key.c_str());
    if (code != ERROR_SUCCESS && code != ERROR_FILE_NOT_FOUND) {
        throw WindowsError("can't remove a key from the registry",
                           static_cast<std::uint32_t>(code));
    }
    return code == ERROR_SUCCESS;
}

// The DLL that Windows loads for this kind of program. Empty if there is none.
std::filesystem::path registered_dll(const Kind& kind)
{
    const std::wstring software = kind.software;
    if (!RegistryKey::open(HKEY_LOCAL_MACHINE, software + providers + id)) {
        return {};
    }
    const std::optional<RegistryKey> server =
        RegistryKey::open(HKEY_LOCAL_MACHINE, software + classes + id + LR"(\InprocServer32)");
    return server ? server->text(L"") : std::wstring();
}

} // namespace

bool can_check_scripts()
{
    return !has_arm_processor();
}

ScriptCheck look_at_script_check(const std::filesystem::path& folder_of_ice)
{
    ScriptCheck check{.is_on = true, .is_up_to_date = true};
    for (const Kind& kind : kinds) {
        const std::filesystem::path dll = registered_dll(kind);
        std::error_code error;
        if (dll.empty() || !std::filesystem::exists(dll, error)) {
            return {};
        }
        try {
            check.is_up_to_date =
                check.is_up_to_date &&
                CompareStringOrdinal(
                    dll.c_str(), -1,
                    protected_dll(kind, contents_of(dll_in(folder_of_ice, kind))).c_str(), -1,
                    TRUE) == CSTR_EQUAL;
        } catch (const WindowsError&) {
            check.is_up_to_date = false; // it's missing in the folder of ICE
        }
    }
    constexpr std::uint32_t only_with_signature = 2;
    const std::optional<RegistryKey> settings =
        RegistryKey::open(HKEY_LOCAL_MACHINE, LR"(Software\Microsoft\AMSI)");
    check.needs_signature =
        settings && (settings->number(L"FeatureBits").value_or(0) & only_with_signature) != 0;
    return check;
}

void turn_on_script_check(const std::filesystem::path& folder_of_ice)
{
    if (!can_check_scripts()) {
        throw std::runtime_error("ICE can't check scripts on a PC with an ARM processor yet");
    }
    // Everything that can go wrong with the files should do so before the registry changes.
    std::array<std::filesystem::path, kinds.size()> dlls;
    std::error_code error;
    for (std::size_t i = 0; i < kinds.size(); ++i) {
        const std::vector<std::uint8_t> contents = contents_of(dll_in(folder_of_ice, kinds[i]));
        dlls[i] = protected_dll(kinds[i], contents);
        if (std::filesystem::exists(dlls[i], error) && contents_of(dlls[i]) == contents) {
            continue; // programs may use it right now
        }
        write_to_protected_folder(dlls[i].filename(), contents);
    }
    for (std::size_t i = 0; i < kinds.size(); ++i) {
        const std::wstring software = kinds[i].software;
        const std::wstring server = software + classes + id + LR"(\InprocServer32)";
        write_to_registry(software + classes + id, nullptr, L"ICE antivirus");
        write_to_registry(server, nullptr, dlls[i].native());
        write_to_registry(server, L"ThreadingModel", L"Both");
        write_to_registry(software + providers + id, nullptr, L"ICE antivirus");
    }
    delete_from_protected_folder(name_of_dlls, dlls);
}

bool turn_off_script_check()
{
    bool was_on = false;
    for (const Kind& kind : kinds) {
        // From here on, Windows doesn't load the DLL anymore.
        const std::wstring software = kind.software;
        was_on = remove_from_registry(software + providers + id) || was_on;
        remove_from_registry(software + classes + id);
    }
    delete_from_protected_folder(name_of_dlls);
    return was_on;
}

} // namespace ice::platform
