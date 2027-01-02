// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/command_line.h"
#include "ice/command_tricks.h"
#include "ice/hidden_word.h"
#include "ice/platform/paths.h"
#include "ice/platform/text.h"
#include "registry_key.h"
#include "startup_places.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cwctype>
#include <format>
#include <iterator>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

namespace ice::platform {
namespace {

// Who has this key.
enum class Of { everybody, user, both };

// Where it is. The word Microsoft means Software\Microsoft, and so on. See path_of().
enum class Below { top, microsoft, windows, windows_nt, control };

// In which keys Windows looks for the values.
enum class In { this_key, keys_below, all_keys_below };

// What is in a value. There can be a comma between several commands, and a blank between libraries.
// A boot command is for a program that runs before there is a desktop. A class only has a number
// here, and there is another key that says which library it's in.
enum class Holds { command, commands, boot_command, library, libraries, class_of_library };

struct Place {
    Of of;
    Below below;
    const wchar_t* key;
    In in;
    Holds holds;
    std::array<const wchar_t*, 4> values; // empty for every value, or for the names of the keys
    const wchar_t* folder = L"";          // where a library is, seen from System32
};
using enum Of;
using enum Below;
using enum In;
using enum Holds;

constexpr Place at_sign_in[] = {
    {both, windows, L"Run", this_key, command, {}},
    {both, windows, L"RunOnce", this_key, command, {}},
    {both, windows, L"RunOnceEx", all_keys_below, command, {}},
    {both, windows, LR"(Policies\Explorer\Run)", this_key, command, {}},
    {both, windows, LR"(Policies\System)", this_key, commands, {L"Shell"}},
    {both, windows, LR"(Group Policy\Scripts)", all_keys_below, command, {L"Script"}},
    {both,
     windows_nt,
     L"Winlogon",
     this_key,
     commands,
     {L"Shell", L"Userinit", L"Taskman", L"VmApplet"}},
    {user, windows_nt, L"Windows", this_key, commands, {L"Load", L"Run"}},
    {user, top, L"Environment", this_key, command, {L"UserInitMprLogonScript"}},
    {everybody,
     microsoft,
     LR"(Active Setup\Installed Components)",
     keys_below,
     command,
     {L"StubPath"}},
    {everybody, control, LR"(Terminal Server\Wds\rdpwd)", this_key, commands, {L"StartupPrograms"}},
    {everybody, control, L"SafeBoot", this_key, command, {L"AlternateShell"}},
    {both, windows, L"ShellServiceObjectDelayLoad", this_key, class_of_library, {}},
    {everybody, windows, LR"(Explorer\ShellServiceObjects)", keys_below, class_of_library, {}},
    {everybody,
     windows,
     LR"(Authentication\Credential Providers)",
     keys_below,
     class_of_library,
     {}},
    {everybody,
     windows,
     LR"(Authentication\Credential Provider Filters)",
     keys_below,
     class_of_library,
     {}},
    {everybody, windows, LR"(Authentication\PLAP Providers)", keys_below, class_of_library, {}},
};

constexpr Place with_windows[] = {
    {everybody,
     control,
     L"Session Manager",
     this_key,
     boot_command,
     {L"BootExecute", L"SetupExecute", L"Execute"}},
    {everybody,
     control,
     L"Lsa",
     this_key,
     libraries,
     {L"Authentication Packages", L"Notification Packages", L"Security Packages"}},
    {everybody, control, LR"(Lsa\OSConfig)", this_key, libraries, {L"Security Packages"}},
    {everybody, control, L"SecurityProviders", this_key, libraries, {L"SecurityProviders"}},
    {everybody, control, LR"(LsaExtensionConfig\LsaSrv)", this_key, libraries, {L"Extensions"}},
    {everybody,
     top,
     LR"(System\CurrentControlSet\Services\NTDS)",
     this_key,
     library,
     {L"LsaDbExtPt", L"DirectoryServiceExtPt"}},
    {everybody, control, LR"(Print\Monitors)", keys_below, library, {L"Driver"}},
    {everybody, control, LR"(Print\Providers)", keys_below, library, {L"Name"}},
    {everybody,
     control,
     LR"(Print\Environments\Windows x64\Print Processors)",
     keys_below,
     library,
     {L"Driver"},
     LR"(spool\prtprocs\x64\)"},
    {everybody,
     control,
     LR"(Print\Environments\Windows ARM64\Print Processors)",
     keys_below,
     library,
     {L"Driver"},
     LR"(spool\prtprocs\ARM64\)"},
    {everybody,
     top,
     LR"(System\CurrentControlSet\Services\W32Time\TimeProviders)",
     keys_below,
     library,
     {L"DllName"}},
    {everybody, windows_nt, LR"(Winlogon\GPExtensions)", keys_below, library, {L"DllName"}},
    {everybody, control, L"BootVerificationProgram", this_key, command, {L"ImagePath"}},
    {everybody, top, LR"(System\Setup)", this_key, command, {L"CmdLine"}},
};

// Mostly, these end up inside of the other program.
constexpr Place with_other_programs[] = {
    {everybody, windows_nt, L"Windows", this_key, libraries, {L"AppInit_DLLs"}},
    {everybody, control, LR"(Session Manager\AppCertDlls)", this_key, library, {}},
    {everybody, windows_nt, L"Image File Execution Options", keys_below, command, {L"Debugger"}},
    {everybody,
     windows_nt,
     L"Image File Execution Options",
     keys_below,
     libraries,
     {L"VerifierDlls"}},
    {everybody, windows_nt, L"SilentProcessExit", keys_below, command, {L"MonitorProcess"}},
    {both, microsoft, L"Command Processor", this_key, command, {L"AutoRun"}},
    {everybody, microsoft, L"NetSh", this_key, library, {}},
    // Everything that wants to see scripts before they run, such as an antivirus. PowerShell loads
    // it, and so do many others.
    {everybody, microsoft, LR"(AMSI\Providers)", keys_below, class_of_library, {}},
    {everybody,
     top,
     LR"(System\CurrentControlSet\Services\WinSock2\Parameters)",
     this_key,
     library,
     {L"AutodialDLL"}},

    // For programs that need .NET
    {user,
     top,
     L"Environment",
     this_key,
     library,
     {L"COR_PROFILER_PATH", L"CORECLR_PROFILER_PATH", L"DOTNET_STARTUP_HOOKS"}},
    {everybody,
     control,
     LR"(Session Manager\Environment)",
     this_key,
     library,
     {L"COR_PROFILER_PATH", L"CORECLR_PROFILER_PATH", L"DOTNET_STARTUP_HOOKS"}},
    {user, top, L"Environment", this_key, class_of_library, {L"COR_PROFILER", L"CORECLR_PROFILER"}},
    {everybody,
     control,
     LR"(Session Manager\Environment)",
     this_key,
     class_of_library,
     {L"COR_PROFILER", L"CORECLR_PROFILER"}},

    // Remote Desktop, and Office
    {both, microsoft, L"Terminal Server Client", this_key, library, {L"ClxDllPath"}},
    {both, microsoft, LR"(Terminal Server Client\Default\AddIns)", keys_below, library, {L"Name"}},
    {everybody, control, LR"(Terminal Server\AddIns)", keys_below, library, {L"Path"}},
    {both, microsoft, LR"(Office test\Special\Perf)", this_key, library, {L""}},
};

// After some time without a key, if another program breaks, or if somebody needs help with reading
// or typing.
constexpr Place now_and_then[] = {
    {user, top, LR"(Control Panel\Desktop)", this_key, command, {L"SCRNSAVE.EXE"}},
    {everybody, windows_nt, L"AeDebug", this_key, command, {L"Debugger"}},
    {everybody,
     microsoft,
     LR"(Windows\Windows Error Reporting\Hangs)",
     this_key,
     command,
     {L"Debugger"}},
    {everybody, windows_nt, LR"(Accessibility\ATs)", keys_below, command, {L"StartExe"}},
};

constexpr int most_keys_below = 4;

bool is_same(std::wstring_view one, std::wstring_view other)
{
    return CompareStringOrdinal(one.data(), static_cast<int>(one.size()), other.data(),
                                static_cast<int>(other.size()), TRUE) == CSTR_EQUAL;
}

// Old programs with 32 bits have their own keys in Software. Windows starts what is in there as
// well.
std::wstring path_of(const Place& place, bool for_32_bits)
{
    const std::wstring microsoft_key =
        for_32_bits ? LR"(Software\WOW6432Node\Microsoft\)" : LR"(Software\Microsoft\)";
    switch (place.below) {
    case microsoft:
        return microsoft_key + place.key;
    case windows:
        return microsoft_key + LR"(Windows\CurrentVersion\)" + place.key;
    case windows_nt:
        return microsoft_key + LR"(Windows NT\CurrentVersion\)" + place.key;
    case control:
        return std::wstring(LR"(System\CurrentControlSet\Control\)") + place.key;
    default:
        return place.key;
    }
}

bool can_be_for_32_bits(const Place& place)
{
    return !(place.below == top || place.below == control);
}

// The parts of a text between these characters. Everything in quotes stays together.
std::vector<std::wstring> split(std::wstring_view text, std::wstring_view borders)
{
    std::vector<std::wstring> parts;
    std::wstring part;
    bool in_quotes = false;
    const auto end_part = [&parts, &part] {
        const std::size_t start = part.find_first_not_of(L' ');
        if (start != std::wstring::npos) {
            parts.push_back(part.substr(start, part.find_last_not_of(L' ') + 1 - start));
        }
        part.clear();
    };
    for (const wchar_t c : text) {
        in_quotes ^= c == L'"';
        if (!in_quotes && borders.find(c) != std::wstring_view::npos) {
            end_part();
        } else {
            part += c;
        }
    }
    end_part();
    return parts;
}

// The user can turn off a program in Task Manager. Windows leaves it where it is, and writes that
// down somewhere else.
bool is_turned_off(const RegistryRoot& root, const wchar_t* list, const std::wstring& name)
{
    const std::optional<RegistryKey> key = RegistryKey::open(
        root.key,
        std::wstring(LR"(Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\)") +
            list);
    const std::optional<RegistryKey::Value> value = key ? key->value(name) : std::nullopt;
    return value && !value->data.empty() && value->data[0] % 2 == 1;
}

RuleInfo to_trick(std::string name, std::string explanation)
{
    return {.name = std::move(name),
            .description = std::move(explanation),
            .verdict = Verdict::suspicious};
}

// These help people who can't use a keyboard or a screen like others. Everybody can start them
// before signing in, and Windows gives them all rights.
bool is_on_lock_screen(const std::wstring& program)
{
    constexpr auto programs =
        hidden_words("sethc", "utilman", "osk", "magnify", "narrator", "displayswitch", "atbroker");
    return is_one_of(short_name_of(to_utf8(program)), programs);
}

constexpr const wchar_t* all_classes = LR"(Software\Classes\CLSID\)";
constexpr const wchar_t* classes_for_32_bits = LR"(Software\WOW6432Node\Classes\CLSID\)";

// The library or program in a class. Empty if this isn't a class. A class can also be a script, and
// then this is a library of Windows that runs scripts, with the script behind it.
std::wstring server_of_class(HKEY root, const std::wstring& id,
                             const wchar_t* classes = all_classes)
{
    const auto text_in = [&](const wchar_t* name) {
        const std::optional<RegistryKey> key = RegistryKey::open(root, classes + id + L'\\' + name);
        return key ? key->text(L"") : std::wstring();
    };
    for (const wchar_t* const kind : {L"InprocServer32", L"LocalServer32"}) {
        if (const std::wstring server = text_in(kind); !server.empty()) {
            const std::wstring script = text_in(L"ScriptletURL");
            return script.empty() ? server : server + L' ' + script;
        }
    }
    return {};
}

std::vector<std::filesystem::path> files_of_server(const std::wstring& server,
                                                   const FileFinder& files)
{
    if (std::optional file = files.library(server)) {
        return {std::move(*file)};
    }
    return files.files_of(to_utf8(server));
}

// A class can also send everybody to another one.
std::wstring next_class(HKEY root, const std::wstring& id)
{
    const std::optional<RegistryKey> key =
        RegistryKey::open(root, LR"(Software\Classes\CLSID\)" + id + LR"(\TreatAs)");
    return key ? key->text(L"") : std::wstring();
}

// The name of a class for people. Most of them have one.
std::wstring name_of_class(const std::wstring& id, const RegistryRoot& machine)
{
    const std::optional<RegistryKey> key =
        RegistryKey::open(machine.key, LR"(Software\Classes\CLSID\)" + id);
    return key ? key->text(L"") : std::wstring();
}

// Reads one place, and all the keys below it.
class PlaceReader {
public:
    PlaceReader(StartsWith when, const Place& place, const RegistryRoot& root,
                const RegistryRoot& machine, StartupList& list)
        : when_(when), place_(place), root_(root), machine_(machine), list_(list)
    {
    }

    void read(const std::wstring& path)
    {
        bool is_denied = false;
        const std::optional<RegistryKey> key = RegistryKey::open(root_.key, path, &is_denied);
        if (is_denied) {
            list_.unreadable.push_back(name_of(path));
        }
        if (!key) {
            return;
        }
        if (place_.in == In::this_key) {
            read_values(*key, path, {});
        } else {
            read_keys_below(*key, path, place_.in == In::keys_below ? 1 : most_keys_below);
        }
    }

private:
    [[nodiscard]] bool wants_every_value() const { return place_.values[0] == nullptr; }

    [[nodiscard]] std::string name_of(const std::wstring& path) const
    {
        return root_.name + '\\' + to_safe_utf8(path);
    }

    void read_keys_below(const RegistryKey& key, const std::wstring& path, int depth)
    {
        for (const std::wstring& name : key.keys()) {
            if (const std::optional<RegistryKey> below = RegistryKey::open(key.get(), name)) {
                const std::wstring path_below = path + L'\\' + name;
                read_values(*below, path_below, name);
                if (depth > 1) {
                    read_keys_below(*below, path_below, depth - 1);
                }
            }
        }
    }

    // `owner` is the name of the key if there are many of them, such as one for every program.
    void read_values(const RegistryKey& key, const std::wstring& path, const std::wstring& owner)
    {
        if (place_.holds == class_of_library && !owner.empty()) {
            add_class(path, owner);
            return;
        }
        if (wants_every_value()) {
            for (const RegistryKey::Value& value : key.values()) {
                add(key, path, value, value.name);
            }
            return;
        }
        // Names such as {89820200-...} mean nothing to people, but there can be a better one.
        std::wstring name = owner.starts_with(L'{') ? key.text(L"") : std::wstring();
        if (name.empty()) {
            name = owner;
        }
        for (const wchar_t* const wanted : place_.values) {
            if (wanted != nullptr) {
                if (const std::optional<RegistryKey::Value> value = key.value(wanted)) {
                    add(key, path, *value, name.empty() ? value->name : name);
                }
            }
        }
    }

    void add(const RegistryKey& key, const std::wstring& path, const RegistryKey::Value& value,
             const std::wstring& name)
    {
        for (const std::wstring& text : value.texts()) {
            if (text.find_first_not_of(L"0123456789") == std::wstring::npos) {
                continue; // a setting, and not a program
            }
            switch (place_.holds) {
            case Holds::command:
                add_command(key, path, value, name, text);
                break;
            case Holds::commands:
                for (const std::wstring& one : split(text, L",")) {
                    add_command(key, path, value, name, one);
                }
                break;
            case Holds::boot_command: {
                // The first word is only a name for the log of Windows.
                constexpr std::wstring_view usual_name = L"autocheck ";
                const std::wstring_view command = std::wstring_view(text).substr(
                    text.starts_with(usual_name) ? usual_name.size() : 0);
                add_entry(path, name, text, root_.files.files_of(to_utf8(command)));
                break;
            }
            case Holds::class_of_library:
                add_class(path, text);
                break;
            case Holds::library: // or several of them in a variable
                for (const std::wstring& one : split(text, L";")) {
                    add_library(key, path, value, name, one);
                }
                break;
            case Holds::libraries:
                for (const std::wstring& one :
                     value.type == REG_MULTI_SZ ? std::vector{text} : split(text, L", ")) {
                    add_library(key, path, value, name, one);
                }
                break;
            }
        }
    }

    StartupEntry& add_entry(const std::wstring& path, const std::wstring& name,
                            const std::wstring& command, std::vector<std::filesystem::path> files)
    {
        // Windows uses all other places for its own programs as well.
        const bool is_for_programs = place_.holds == Holds::command &&
                                     (place_.below == windows || when_ == StartsWith::program);
        return platform::add_entry(list_, {.when = when_,
                                           .name = name.empty() ? "(no name)" : to_safe_utf8(name),
                                           .place = name_of(path),
                                           .command = to_utf8(command),
                                           .files = std::move(files),
                                           .is_from_others = root_.is_user || is_for_programs});
    }

    void add_command(const RegistryKey& key, const std::wstring& path,
                     const RegistryKey::Value& value, const std::wstring& name,
                     const std::wstring& command)
    {
        // This one isn't for a program, but for the language of cmd.exe.
        const bool is_for_cmd = is_same(value.name, L"AutoRun");
        const std::string text = (is_for_cmd ? "cmd.exe /c " : "") + to_utf8(command);
        StartupEntry& entry = add_entry(path, name, to_utf16(text), root_.files.files_of(text));
        entry.tricks = tricks_in(text);
        if (value.name.find(L'\0') != std::wstring::npos) {
            entry.tricks.push_back(to_trick(
                "hidden_name", "there is a character in its name that hides it from the registry "
                               "editor of Windows"));
        }
        if (is_same(value.name, L"Debugger") && is_on_lock_screen(name)) {
            entry.tricks.push_back(
                to_trick("lock_screen", "it takes the place of a program that everybody can start "
                                        "without a password, before signing in"));
        }
        if (is_same(value.name, L"SCRNSAVE.EXE")) {
            entry.is_on = key.text(L"ScreenSaveActive") != L"0";
        }
        if (is_same(value.name, L"CmdLine")) {
            entry.is_on = key.number(L"SetupType").value_or(0) != 0;
        }
        // Task Manager only knows this key. Somebody could use the same name in another one.
        if (path.ends_with(LR"(\CurrentVersion\Run)")) {
            const bool is_old = path.find(L"WOW6432Node") != std::wstring::npos;
            entry.is_on = !is_turned_off(root_, is_old ? L"Run32" : L"Run", value.name);
        }
    }

    void add_library(const RegistryKey& key, const std::wstring& path,
                     const RegistryKey::Value& value, const std::wstring& name,
                     const std::wstring& library)
    {
        std::wstring file = library;
        std::erase(file, L'"');
        if (file.empty()) {
            return; // Windows has such a list with nothing in it
        }
        std::vector<std::filesystem::path> files;
        if (std::optional found = root_.files.library(place_.folder + file)) {
            files.push_back(std::move(*found));
        }
        StartupEntry& entry = add_entry(path, name, library, std::move(files));
        if (is_same(value.name, L"AppInit_DLLs")) {
            entry.is_on = key.number(L"LoadAppInit_DLLs").value_or(0) != 0;
        }
    }

    void add_class(const std::wstring& path, const std::wstring& id)
    {
        // A class can have another library for old programs.
        const bool is_old = path.find(L"WOW6432Node") != std::wstring::npos;
        std::string library =
            is_old ? to_utf8(server_of_class(machine_.key, id, classes_for_32_bits)) : "";
        if (library.empty()) {
            library = command_of_class(id, root_.is_user ? &root_ : nullptr, machine_);
        }
        const std::wstring name = name_of_class(id, machine_);
        add_entry(path, name.empty() ? id : name, library.empty() ? id : to_utf16(library),
                  files_of_server(to_utf16(library), root_.files))
            .tricks = tricks_in(library);
    }

    const StartsWith when_;
    const Place& place_;
    const RegistryRoot& root_;
    const RegistryRoot& machine_;
    StartupList& list_;
};

// Some keys for old programs are only another name for the same key. Then, everything would be in
// the list twice. The first key has the entries from `first` on, and the other one those from
// `second` on.
void remove_repeated(StartupList& list, std::size_t first, std::size_t second)
{
    const std::vector<StartupEntry> known(list.entries.begin() + static_cast<std::ptrdiff_t>(first),
                                          list.entries.begin() +
                                              static_cast<std::ptrdiff_t>(second));
    const auto is_known = [&known](const StartupEntry& entry) {
        return std::ranges::any_of(known, [&entry](const StartupEntry& other) {
            return other.name == entry.name && other.command == entry.command;
        });
    };
    list.entries.erase(std::remove_if(list.entries.begin() + static_cast<std::ptrdiff_t>(second),
                                      list.entries.end(), is_known),
                       list.entries.end());
}

// These libraries take part in every sign-in, because other computers in the network can ask for
// the password as well. Some of them belong to a service, and others only look like one.
void read_network_providers(const RegistryRoot& machine, StartupList& list)
{
    const std::optional<RegistryKey> order = RegistryKey::open(
        machine.key, LR"(System\CurrentControlSet\Control\NetworkProvider\Order)");
    for (const std::wstring& name : split(order ? order->text(L"ProviderOrder") : L"", L",")) {
        const std::wstring path =
            LR"(System\CurrentControlSet\Services\)" + name + LR"(\NetworkProvider)";
        const std::optional<RegistryKey> provider = RegistryKey::open(machine.key, path);
        const std::wstring library = provider ? provider->text(L"ProviderPath") : std::wstring();
        if (library.empty()) {
            continue;
        }
        std::vector<std::filesystem::path> files;
        if (std::optional file = machine.files.library(library)) {
            files.push_back(std::move(*file));
        }
        add_entry(list, {.when = StartsWith::sign_in,
                         .name = to_safe_utf8(name),
                         .place = machine.name + '\\' + to_safe_utf8(path),
                         .command = to_utf8(library),
                         .files = std::move(files)});
    }
}

// If somebody opens a program, Windows looks up here what to do. Normally, it starts the program
// itself, which is called %1 in there. But another one can take its place.
void read_types_of_programs(const RegistryRoot& root, const RegistryRoot& machine,
                            StartupList& list)
{
    const auto command_of = [](const RegistryRoot& one, const std::wstring& type) {
        const std::optional<RegistryKey> key =
            RegistryKey::open(one.key, LR"(Software\Classes\)" + type + LR"(\shell\open\command)");
        return key ? key->text(L"") : std::wstring();
    };
    const auto read = [&](const std::wstring& type, const char* trick, const char* explanation) {
        const std::wstring command = command_of(root, type);
        const bool is_usual = root.is_user && is_same(command, command_of(machine, type));
        if (command.empty() || command.starts_with(LR"("%1")") || is_usual) {
            return;
        }
        StartupEntry& entry =
            add_entry(list, {.when = StartsWith::program,
                             .name = to_safe_utf8(type),
                             .place = root.name + R"(\Software\Classes\)" + to_safe_utf8(type),
                             .command = to_utf8(command),
                             .files = root.files.files_of(to_utf8(command)),
                             .is_from_others = true,
                             .tricks = tricks_in(to_utf8(command))});
        entry.tricks.push_back(to_trick(trick, explanation));
    };

    constexpr const char* trick = "every_program";
    constexpr const char* explanation = "it starts first, whenever somebody opens a program";
    constexpr auto types =
        hidden_words("exefile", "comfile", "batfile", "cmdfile", "piffile", "scrfile");
    for (const HiddenWord& type : types) {
        read(to_utf16(type.word()), trick, explanation);
    }
    // Somebody can also say that programs are of another type.
    const std::optional<RegistryKey> programs =
        RegistryKey::open(root.key, LR"(Software\Classes\.exe)");
    const std::wstring other = programs ? programs->text(L"") : std::wstring();
    if (!other.empty() && !is_same(other, to_utf16(types[0].word()))) {
        read(other, trick, explanation);
    }

    // Some parts of Windows get the rights of an administrator without a question, and look here
    // for what they should start.
    if (root.is_user) {
        for (const HiddenWord& type : {HiddenWord("ms-settings"), HiddenWord("mscfile"),
                                       HiddenWord("launcher.systemsettings")}) {
            read(to_utf16(type.word()), "stolen_rights",
                 "a part of Windows with the rights of an administrator starts it, so it gets "
                 "them as well, and nobody gets asked");
        }
    }
}

// Programs look up the folder of Windows in a variable. Normally, nobody else may have a say in
// that, but a user can have a variable with the same name.
void read_fake_windows_folder(const RegistryRoot& user, StartupList& list)
{
    constexpr const wchar_t* key = L"Environment";
    const std::optional<RegistryKey> environment = RegistryKey::open(user.key, key);
    if (!environment) {
        return;
    }
    for (const wchar_t* const name : {L"windir", L"SystemRoot"}) {
        if (const std::wstring folder = environment->text(name); !folder.empty()) {
            add_entry(
                list,
                {.when = StartsWith::program,
                 .name = to_utf8(name),
                 .place = user.name + "\\Environment",
                 .command = to_utf8(folder),
                 .files = user.files.files_of(to_utf8(folder)),
                 .tricks = {to_trick("fake_windows_folder",
                                     "it says that the folder of Windows is somewhere else, so "
                                     "that Windows starts the wrong programs")}});
        }
    }
}

} // namespace

void read_registry_places(const RegistryRoot& root, const RegistryRoot& machine, StartupList& list)
{
    const auto read_all = [&](StartsWith when, std::span<const Place> places) {
        for (const Place& place : places) {
            if (place.of != both && (place.of == user) != root.is_user) {
                continue;
            }
            PlaceReader reader(when, place, root, machine, list);
            const std::size_t first = list.entries.size();
            reader.read(path_of(place, false));
            const std::size_t second = list.entries.size();
            if (!root.is_user && can_be_for_32_bits(place)) {
                reader.read(path_of(place, true));
                remove_repeated(list, first, second);
            }
        }
    };
    read_all(StartsWith::sign_in, at_sign_in);
    read_all(StartsWith::windows, with_windows);
    read_all(StartsWith::program, with_other_programs);
    read_all(StartsWith::time_or_event, now_and_then);
    read_types_of_programs(root, machine, list);
    if (root.is_user) {
        read_fake_windows_folder(root, list);
    } else {
        read_network_providers(root, list);
    }
}

std::string command_of_class(const std::wstring& id, const RegistryRoot* user,
                             const RegistryRoot& machine)
{
    std::wstring server;
    if (user != nullptr) {
        server = server_of_class(user->key, id);
    }
    return to_utf8(!server.empty() ? server : server_of_class(machine.key, id));
}

void read_replaced_classes(const RegistryRoot& user, const RegistryRoot& machine, StartupList& list)
{
    constexpr const wchar_t* path = LR"(Software\Classes\CLSID)";
    const std::optional<RegistryKey> classes = RegistryKey::open(user.key, path);
    if (!classes) {
        return;
    }
    for (const std::wstring& id : classes->keys()) {
        std::wstring server = server_of_class(user.key, id);
        if (server.empty()) {
            if (const std::wstring next = next_class(user.key, id); !next.empty()) {
                server = server_of_class(user.key, next);
            }
        }
        const std::wstring usual = server_of_class(machine.key, id);
        if (server.empty() || usual.empty() || is_same(server, usual)) {
            continue;
        }
        const std::wstring name = name_of_class(id, machine);
        add_entry(list, {.when = StartsWith::program,
                         .name = to_safe_utf8(name.empty() ? id : name),
                         .place = user.name + '\\' + to_safe_utf8(std::wstring(path) + L'\\' + id),
                         .command = to_utf8(server),
                         .files = files_of_server(server, user.files),
                         .tricks = tricks_in(to_utf8(server))});
    }
}

void read_startup_folder(const std::filesystem::path& folder, const RegistryRoot& root,
                         StartupList& list)
{
    if (folder.empty()) {
        return; // this user has none
    }
    if (!is_on_this_pc(folder)) {
        list.unreadable.push_back(to_display(folder)); // companies can have it on a server
        return;
    }
    std::error_code error;
    for (std::filesystem::directory_iterator i(folder, error), end; !error && i != end;
         i.increment(error)) {
        const std::filesystem::path file = i->path().filename();
        if (!i->is_regular_file(error) || is_same(file.native(), L"desktop.ini")) {
            continue;
        }
        // Windows never shows the ending of a shortcut.
        const bool is_shortcut = is_same(file.extension().native(), L".lnk");
        add_entry(list, {.when = StartsWith::sign_in,
                         .name = to_safe_utf8((is_shortcut ? file.stem() : file).native()),
                         .place = to_display(folder),
                         .command = to_utf8(i->path().native()),
                         .files = {to_long_path(i->path())},
                         .is_from_others = true,
                         .is_on = !is_turned_off(root, L"StartupFolder", file)});
    }
}

} // namespace ice::platform
