// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/started_program.h"

#include "command_text.h"
#include "ice/command_line.h"
#include "ice/command_tricks.h"
#include "ice/hidden_word.h"
#include "names.h"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <format>
#include <optional>
#include <string_view>
#include <utility>

namespace ice {
namespace {

// Programs that run whatever somebody writes into a file, or into their command.
constexpr auto script_programs =
    hidden_words("cmd", "powershell", "pwsh", "mshta", "wscript", "cscript");

// Programs that show documents. There can be malware in those, and it needs one of the programs
// above for its next step.
constexpr auto document_programs = hidden_words(
    "winword", "excel", "powerpnt", "outlook", "olk", "onenote", "onenotem", "msaccess", "mspub",
    "visio", "wordpad", "acrord32", "acrobat", "foxitpdfreader", "foxitreader", "sumatrapdf");

// What people use to start something by hand: the desktop with its box for commands, and browsers.
constexpr auto desktop_programs =
    hidden_words("explorer", "chrome", "msedge", "firefox", "brave", "opera", "vivaldi");

// These belong to Windows, and get the rights of an administrator without a question. They only
// open some settings.
constexpr auto programs_with_all_rights =
    hidden_words("fodhelper", "computerdefaults", "wsreset", "sdclt", "eventvwr");

// The services and programs that protect Windows.
constexpr auto services_of_defender = hidden_words(
    "windefend", "wdfilter", "wdboot", "wdnissvc", "wdnisdrv", "securityhealthservice", "wscsvc",
    "sysmondrv", "sysmon", "sysmon64", "windows defender", "microsoft defender");
constexpr auto programs_of_defender =
    hidden_words("msmpeng", "nissrv", "mssense", "securityhealthservice", "sysmon", "sysmon64");

// One started program, and everything that this file finds out about it.
class Start {
public:
    explicit Start(const StartedProgram& program)
        : program_(program), name_(short_name_of(program.file)),
          parent_(short_name_of(program.parent)),
          real_command_(is(names_of_powershell) ? scrambled_for_powershell(program.command)
                                                : std::nullopt),
          text_(program.command + (real_command_ ? ' ' + *real_command_ : std::string()))
    {
    }

    [[nodiscard]] const StartedProgram& program() const noexcept { return program_; }
    [[nodiscard]] const CommandText& command() const noexcept { return text_; }
    [[nodiscard]] bool is_scrambled() const noexcept { return real_command_.has_value(); }

    // Whether it's one of these, or its parent is.
    [[nodiscard]] bool is(const auto& programs) const { return is_one_of(name_, programs); }
    [[nodiscard]] bool has_parent(const auto& programs) const
    {
        return is_one_of(parent_, programs);
    }

    // Whether the command has all of these in it.
    [[nodiscard]] bool has_words(const auto& words) const { return text_.has_every_word(words); }
    [[nodiscard]] bool has_parts(const auto& parts) const { return text_.has_every_part(parts); }

    // Whether it has one of them.
    [[nodiscard]] bool has_a_word(const auto& words) const { return text_.has_word(words); }
    [[nodiscard]] bool has_a_part(const auto& parts) const { return text_.has_part(parts); }

    [[nodiscard]] bool has_address() const
    {
        return has_a_part(hidden_words("http://", "https://", "ftp://"));
    }
    [[nodiscard]] bool writes_to_registry() const
    {
        return is(hidden_words("reg")) && has_words(hidden_words("add"));
    }

    void add(std::string_view name, Verdict verdict, std::string explanation)
    {
        found_.push_back(
            {.name = std::string(name), .description = std::move(explanation), .verdict = verdict});
    }

    [[nodiscard]] bool has_findings() const noexcept { return !found_.empty(); }
    [[nodiscard]] std::vector<RuleInfo> take() { return std::move(found_); }

private:
    const StartedProgram& program_;
    std::string name_; // such as "powershell"
    std::string parent_;
    std::optional<std::string> real_command_;
    CommandText text_;
    std::vector<RuleInfo> found_;
};

constexpr Verdict malicious = Verdict::malicious;
constexpr Verdict suspicious = Verdict::suspicious;

// Ransomware encrypts all files and wants money for the key. Before that, it removes everything
// that could bring the files back without it.
bool deletes_backups(const Start& start)
{
    if (start.is(hidden_words("vssadmin"))) {
        return start.has_words(hidden_words("delete", "shadows")) &&
               start.has_a_word(hidden_words("/all", "/quiet"));
    }
    if (start.is(hidden_words("wmic"))) {
        return start.has_parts(hidden_words("shadowcopy", "delete"));
    }
    if (start.is(names_of_powershell)) {
        return start.has_parts(hidden_words("win32_shadowcopy")) &&
               start.has_a_part(hidden_words("delete", "remove-"));
    }
    return start.is(hidden_words("wbadmin")) && start.has_words(hidden_words("delete")) &&
           (start.has_words(hidden_words("catalog")) ||
            start.has_parts(hidden_words("systemstatebackup", "-keepversions:0")));
}

bool turns_off_repair(const Start& start)
{
    return start.is(hidden_words("bcdedit")) &&
           ((start.has_words(hidden_words("recoveryenabled")) &&
             start.has_a_word(hidden_words("no", "off", "false"))) ||
            start.has_words(hidden_words("bootstatuspolicy", "ignoreallfailures")));
}

void look_for_damage(Start& start)
{
    if (deletes_backups(start)) {
        start.add("deletes_backups", malicious,
                  "it deletes the copies that Windows keeps of your files. Ransomware does that "
                  "first, so that nobody gets the files back without paying");
    }
    if (turns_off_repair(start)) {
        start.add("turns_off_repair", suspicious,
                  "it turns off the repair of Windows. Ransomware does that as well, so that "
                  "nobody gets the files back");
    }
}

// Whether it writes this number into the registry. Both 1 and 0x1 mean the same.
bool writes_number(const Start& start, unsigned number)
{
    const std::vector<std::string_view>& words = start.command().words();
    const auto option = std::ranges::find(words, "/d");
    if (!start.writes_to_registry() || option == words.end() || option + 1 == words.end()) {
        return false;
    }
    std::string_view text = *(option + 1);
    const bool is_hex = text.starts_with("0x");
    text.remove_prefix(is_hex ? 2 : 0);
    const char* const end = text.data() + text.size();
    unsigned value = 0;
    const std::from_chars_result result =
        std::from_chars(text.data(), end, value, is_hex ? 16 : 10);
    return result.ec == std::errc() && result.ptr == end && value == number;
}

// An attacker wants to make sure that nobody watches.
bool turns_off_protection(const Start& start)
{
    if (start.is(hidden_words("sc", "net"))) {
        return start.has_a_part(services_of_defender) &&
               start.has_a_word(hidden_words("stop", "delete", "disabled", "sdset", "pause"));
    }
    if (start.is(hidden_words("taskkill"))) {
        return start.has_a_word(programs_of_defender);
    }
    if (start.is(hidden_words("fltmc"))) {
        return start.has_words(hidden_words("unload")) && start.has_a_part(services_of_defender);
    }
    if (start.is(hidden_words("dism"))) {
        return start.has_parts(hidden_words("disable-feature", "windows-defender"));
    }
    if (start.is(names_of_powershell)) {
        return start.has_parts(hidden_words("set-mppreference", "-disable")) &&
               start.has_a_part(hidden_words("$true", " 1", ":1", " true"));
    }
    return start.has_parts(hidden_words("windows defender")) &&
           ((writes_number(start, 1) &&
             start.has_a_part(hidden_words("disableanti", "disablerealtime", "disablebehavior",
                                           "disableioav", "disableonaccess", "disablescan",
                                           "disablescript", "disableblockatfirst"))) ||
            (writes_number(start, 0) &&
             start.has_a_word(hidden_words("tamperprotection", "enabled"))));
}

// Programmers do this for their own folders, because it makes their work faster.
bool hides_from_defender(const Start& start)
{
    return (start.is(names_of_powershell) &&
            start.has_parts(hidden_words("add-mppreference", "-exclusion"))) ||
           (start.is(hidden_words("wmic")) &&
            start.has_parts(hidden_words("msft_mppreference", "exclusion")));
}

bool turns_off_firewall(const Start& start)
{
    if (start.is(hidden_words("netsh"))) {
        return start.has_parts(hidden_words("advfirewall", "state off")) ||
               (start.has_words(hidden_words("firewall", "opmode")) &&
                start.has_a_part(hidden_words("disable")));
    }
    return writes_number(start, 0) && start.has_words(hidden_words("enablefirewall"));
}

bool deletes_traces(const Start& start)
{
    if (start.is(hidden_words("wevtutil"))) {
        return start.has_a_word(hidden_words("cl", "clear-log")) ||
               start.has_a_part(hidden_words("/e:false", "/enabled:false"));
    }
    if (start.is(hidden_words("auditpol"))) {
        return start.has_a_word(hidden_words("/clear", "/remove")) ||
               start.has_parts(hidden_words("/set", ":disable"));
    }
    return start.is(hidden_words("fsutil")) &&
           start.has_words(hidden_words("usn", "deletejournal"));
}

void look_for_blinding(Start& start)
{
    if (turns_off_protection(start)) {
        start.add("turns_off_protection", malicious,
                  "it turns off the protection of Windows, so that nobody sees what comes next");
    }
    if (hides_from_defender(start)) {
        start.add("hides_from_defender", suspicious,
                  "it tells Microsoft Defender not to check some files anymore");
    }
    if (turns_off_firewall(start)) {
        start.add("turns_off_firewall", suspicious,
                  "it turns off the firewall of Windows, so that other computers can reach "
                  "everything on this one");
    }
    if (deletes_traces(start)) {
        start.add("deletes_traces", suspicious,
                  "it deletes what Windows has written down, or stops that. Attackers do it to "
                  "hide their traces, and a few programs for cleaning up as well");
    }
}

// Windows keeps the passwords of all accounts in two parts of the registry, and everybody else's in
// the files below.
bool steals_passwords(const Start& start)
{
    if (start.is(hidden_words("reg"))) {
        return (start.has_a_word(hidden_words("save", "export")) &&
                start.has_a_part(hidden_words("hklm\\sam", "hklm\\security",
                                              "hkey_local_machine\\sam",
                                              "hkey_local_machine\\security"))) ||
               (start.has_words(hidden_words("uselogoncredential")) && writes_number(start, 1));
    }
    if (start.is(hidden_words("ntdsutil"))) {
        return start.has_a_part(hidden_words("ifm", "ac i ntds", "activate instance ntds"));
    }
    if (start.is(hidden_words("esentutl"))) {
        return start.has_a_part(hidden_words("login data", "web data", "\\config\\sam",
                                             "/config/sam", "\\config\\security", "ntds.dit"));
    }
    if (start.is(hidden_words("rundll32"))) {
        return start.has_parts(hidden_words("comsvcs")) &&
               start.has_a_part(hidden_words("minidump", "#24", "#+24"));
    }
    // The files are in use. But Windows can make a copy of the whole drive, and there they aren't.
    if (start.has_parts(hidden_words("harddiskvolumeshadowcopy")) &&
        start.has_a_part(hidden_words("\\config\\sam", "\\config\\security", "ntds.dit"))) {
        return true;
    }
    // This program of Windows has the passwords of everybody who is signed in, and these options
    // are for writing its whole memory into a file.
    return start.has_words(hidden_words("lsass")) &&
           start.has_a_word(hidden_words("-ma", "-mm", "-mp", "/ma", "/mm", "/mp"));
}

// Mimikatz can read every password that Windows has in its memory. Somebody who only looks for its
// commands in a file doesn't need two of them, or an "exit" at the end.
bool is_mimikatz(const Start& start)
{
    constexpr auto commands =
        hidden_words("sekurlsa::", "lsadump::", "privilege::debug", "kerberos::ptt",
                     "kerberos::g"
                     "olden",
                     "sid::patch");
    const auto count = std::ranges::count_if(commands, [&start](const HiddenWord& command) {
        return has(start.command().text(), command.word());
    });
    return !does_what_arguments_say(start.program().file) &&
           (count >= 2 || (count == 1 && start.has_words(hidden_words("exit"))));
}

void look_for_passwords(Start& start)
{
    if (steals_passwords(start) || is_mimikatz(start)) {
        start.add("steals_passwords", malicious,
                  "it collects the passwords that are saved on this PC");
    }
    if (start.is(hidden_words("netsh")) && start.has_words(hidden_words("wlan", "show")) &&
        start.has_parts(hidden_words("key=clear"))) {
        start.add("shows_wlan_password", suspicious,
                  "it reads the password of your wireless network");
    }
}

// A program needs the rights of an administrator to change Windows, and normally Windows asks the
// user first.
bool gets_all_rights(const Start& start)
{
    // A few programs of Windows look up in the registry what they should start, and every program
    // can write something else there.
    if (start.writes_to_registry() &&
        (start.has_a_part(hidden_words("ms-settings\\shell\\open", "ms-settings\\curver",
                                       "mscfile\\shell\\open", "exefile\\shell\\open",
                                       "exefile\\shell\\runas", "folder\\shell\\open\\command")) ||
         start.has_words(hidden_words("hkcu\\environment", "windir")))) {
        return true;
    }
    // Windows trusts its own folder. This one has a blank at its end, and everybody can make it.
    if (has(in_small_letters(start.program().file), "\\windows \\") ||
        (start.is(script_programs) && start.has_parts(hidden_words("\\windows \\system32")))) {
        return true;
    }
    return start.has_parent(programs_with_all_rights) && start.is(script_programs);
}

void look_for_rights(Start& start)
{
    if (gets_all_rights(start)) {
        start.add("gets_all_rights", malicious,
                  "it uses a trick to become administrator without asking you");
    }
    if (writes_number(start, 0) &&
        start.has_a_word(hidden_words("enablelua", "consentpromptbehavioradmin"))) {
        start.add("turns_off_questions", suspicious,
                  "from now on, Windows doesn't ask you anymore when a program wants the rights of "
                  "an administrator");
    }
}

// Everybody can start these programs in front of the screen where people sign in. With another one
// in their place, nobody needs a password.
bool opens_door(const Start& start)
{
    constexpr auto helpers = hidden_words("sethc.exe", "utilman.exe", "osk.exe", "narrator.exe",
                                          "magnify.exe", "displayswitch.exe", "atbroker.exe");
    return start.has_a_part(helpers) &&
           (start.is(hidden_words("takeown", "icacls")) ||
            (start.writes_to_registry() &&
             start.has_parts(hidden_words("image file execution options", "debugger"))));
}

bool starts_later(const Start& start)
{
    return (start.is(hidden_words("bitsadmin")) &&
            start.has_words(hidden_words("/setnotifycmdline"))) ||
           (start.writes_to_registry() && start.has_words(hidden_words("userinitmprlogonscript")));
}

// Malware wants to come back, and attackers want a door of their own.
void look_for_doors(Start& start)
{
    if (opens_door(start)) {
        start.add("opens_door", malicious,
                  "it lets everybody into this PC without a password, as soon as they see the "
                  "screen for signing in");
    }
    if (starts_later(start)) {
        start.add("starts_later", malicious,
                  "it makes sure that something starts again later, in a way that only malware "
                  "uses");
    }
    if (start.is(hidden_words("net")) && start.has_words(hidden_words("/add"))) {
        if (start.has_words(hidden_words("localgroup")) &&
            start.has_a_part(hidden_words("administrat"))) {
            start.add("new_rights", suspicious, "it gives an account all rights on this PC");
        } else if (start.has_words(hidden_words("user"))) {
            start.add("new_account", suspicious, "it makes a new account on this PC");
        }
    }
    if (writes_number(start, 0) && start.has_words(hidden_words("fdenytsconnections"))) {
        start.add("remote_control", suspicious,
                  "from now on, other computers can control this one, if they know a password");
    }
    if (start.writes_to_registry() && start.has_parts(hidden_words("specialaccounts\\userlist"))) {
        start.add("hidden_account", suspicious,
                  "it hides an account, so that nobody sees it on the screen for signing in");
    }
}

bool runs_script_from_internet(const Start& start)
{
    if (start.is(hidden_words("mshta", "regsvr32"))) {
        return start.has_address();
    }
    if (start.is(hidden_words("wmic"))) {
        return start.has_parts(hidden_words("/format:")) && start.has_address();
    }
    return start.is(hidden_words("cscript", "wscript")) &&
           start.has_parts(hidden_words("pubprn", "script:"));
}

bool has_script_in_disguise(const Start& start)
{
    if (start.is(hidden_words("rundll32"))) {
        return start.has_a_part(hidden_words("javascript:", "vbscript:"));
    }
    return start.is(hidden_words("syncappvpublishingserver", "cscript", "wscript")) &&
           start.has_parts(hidden_words("syncappvpublishingserver", ";"));
}

// Windows can treat a web page like a folder, as in \\example.com@80\files\a.exe
bool is_from_web_folder(const Start& start)
{
    const std::string file = in_small_letters(start.program().file);
    return file.starts_with("\\\\") &&
           (has(file, "@ssl\\") || has(file, "@80\\") || has(file, "\\davwwwroot\\"));
}

bool is_rare_trick(const Start& start)
{
    if (start.is(hidden_words("certutil"))) {
        return start.has_address() &&
               start.has_a_word(hidden_words("-urlcache", "/urlcache", "-verifyctl", "/verifyctl"));
    }
    return (start.is(hidden_words("hh")) && start.has_address()) ||
           (start.is(hidden_words("mavinject")) &&
            start.has_words(hidden_words("/injectrunning"))) ||
           (start.is(hidden_words("cmstp")) && start.has_words(hidden_words("/s", "/au")));
}

// Programs of Windows that start something else if they get the right command. Hardly any antivirus
// looks at them, because they belong to Windows.
void look_for_detours(Start& start)
{
    if (runs_script_from_internet(start)) {
        start.add("script_from_internet", malicious,
                  "it runs a script straight from the internet, in a way that harmless programs "
                  "don't use");
    }
    if (has_script_in_disguise(start)) {
        start.add("script_in_disguise", malicious,
                  "there is a script in its command, and it uses a part of Windows that wasn't "
                  "made for that");
    }
    if (is_from_web_folder(start)) {
        start.add("program_from_web_folder", malicious,
                  "it comes straight from a web page that Windows treats like a folder");
    }
    if (is_rare_trick(start)) {
        start.add("rare_trick", suspicious,
                  "it uses a part of Windows in a way that attackers like, and hardly anybody "
                  "else");
    }
}

// Web pages ask people to prove that they are human. A fake one tells them to press Windows+R, to
// paste something and to press Enter. What they have pasted is a command for malware, and at its
// end, there is something that looks harmless, because that's all that they see of it.
bool is_from_fake_captcha(const Start& start)
{
    return does_what_arguments_say(start.program().file) &&
           start.has_a_part(hidden_words("not a robot", "captcha verif", "recaptcha id",
                                         "captcha id", "verification id", "verification code",
                                         "verification hash", "human verif", "verify you are human",
                                         "cloudflare verif", "cloudflare id", "ray id"));
}

// What tricks_in() knows about all commands. Here, there is more to go by.
void look_for_tricks(Start& start)
{
    if (start.has_parent(document_programs) && start.is(script_programs)) {
        start.add("started_by_document", suspicious,
                  std::format("{} has started it. Documents do that if there is malware in them",
                              short_name_of(start.program().parent)));
    }
    if (!does_what_arguments_say(start.program().file)) {
        return;
    }
    std::vector<RuleInfo> tricks = tricks_in(start.program().command);
    const auto has_trick = [&tricks](std::string_view name) {
        return std::ranges::find(tricks, name, &RuleInfo::name) != tricks.end();
    };
    // Many harmless programs give PowerShell a scrambled command, because then they don't have to
    // think about quotes. ICE has read the real one, so that's fine.
    const bool is_hidden = has_trick("hidden_command");
    if (start.is_scrambled()) {
        std::erase_if(tricks, [](const RuleInfo& trick) { return trick.name == "hidden_command"; });
    }

    if (is_from_fake_captcha(start)) {
        start.add("fake_captcha", malicious,
                  "a web page has most likely told you to paste this command. No real page does "
                  "that, and the command runs malware");
    } else if (has_trick("download_and_run")) {
        const bool has_no_window =
            start.is(names_of_powershell) && hides_window_of_powershell(start.program().command);
        if (is_hidden || has_no_window) {
            start.add("hidden_download", malicious,
                      "it runs something straight from the internet, and tries to hide that");
        } else if (start.has_parent(desktop_programs)) {
            start.add("pasted_download", malicious,
                      "it runs something straight from the internet. If a web page or a message "
                      "has told you to paste this command, it's an attack");
        } else if (start.has_parent(document_programs)) {
            start.add("download_by_document", malicious,
                      "a document has started it, and it runs something straight from the "
                      "internet");
        }
    }
    if (!start.has_findings()) {
        for (RuleInfo& trick : tricks) {
            start.add(trick.name, trick.verdict, std::move(trick.description));
        }
    }
}

} // namespace

std::vector<RuleInfo> attacks_in(const StartedProgram& program)
{
    Start start(program);
    look_for_damage(start);
    look_for_blinding(start);
    look_for_passwords(start);
    look_for_rights(start);
    look_for_doors(start);
    look_for_detours(start);
    look_for_tricks(start);
    return start.take();
}

} // namespace ice
