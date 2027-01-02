// SPDX-License-Identifier: GPL-3.0-or-later
#include "tray_window.h"

#include "script_finding.h"
#include "wording.h"

#include "ice/platform/background.h"
#include "ice/platform/clock.h"
#include "ice/platform/paths.h"
#include "ice/platform/quarantine.h"
#include "ice/platform/text.h"
#include "ice/platform/windows_error.h"

#include <commctrl.h>
#include <objbase.h>
#include <windowsx.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <format>
#include <span>
#include <string_view>
#include <system_error>
#include <utility>

using ice::Verdict;
using ice::platform::FoundScript;
using ice::platform::to_display;
using ice::platform::to_utf16;
using ice::platform::WindowsError;

namespace {

// The icons in the program. CMakeLists.txt puts them there in this order.
constexpr int normal_icon = 1;
constexpr int suspicious_icon = 2;
constexpr int malicious_icon = 3;

constexpr UINT icon_message = WM_APP + 1;
constexpr UINT news_message = WM_APP + 2;

// Timers, in milliseconds. When an archive is unpacked, there can be many findings at
// once, and they should only give one message.
constexpr UINT_PTR icon_timer = 1;
constexpr UINT time_until_next_try = 5'000;
constexpr int most_tries = 20;
constexpr UINT_PTR news_timer = 2;
constexpr UINT time_to_collect = 1'500;
constexpr UINT time_between_messages = 15'000;

enum Button : int { button_quarantine = 100, button_leave, button_trust };
enum MenuItem : UINT { menu_show_findings = 1, menu_open_file, menu_stop };

constexpr std::size_t most_new_findings = 1'000;
constexpr std::size_t most_files_in_a_dialog = 6;
constexpr std::size_t most_dialogs_about_scripts = 3;
constexpr std::size_t longest_path_in_a_dialog = 150;
constexpr std::size_t longest_reason_in_a_dialog = 400;
constexpr std::size_t longest_script_in_a_dialog = 350;

bool is_malicious(const Finding& finding)
{
    return finding.verdict == Verdict::malicious;
}

HICON load_icon(int number)
{
    return static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(number),
                                         IMAGE_ICON, GetSystemMetrics(SM_CXSMICON),
                                         GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
}

// Leaves out the middle of a text that is too long, because the end of a path says more.
std::wstring shorten(const std::wstring& text, std::size_t length)
{
    if (text.size() <= length) {
        return text;
    }
    const std::size_t start = length / 3;
    return text.substr(0, start) + L"\u2026" + text.substr(text.size() - (length - start - 1));
}

// Windows gives these texts a fixed size.
void copy_to(std::span<wchar_t> target, const std::wstring& text)
{
    const std::wstring fitting = shorten(text, target.size() - 1);
    *std::copy(fitting.begin(), fitting.end(), target.begin()) = L'\0';
}

// The first files with their reasons, and how many there are apart from those.
std::wstring list_of(const std::vector<Finding>& findings)
{
    std::wstring list;
    const std::size_t shown = std::min(findings.size(), most_files_in_a_dialog);
    for (const Finding& finding : std::span(findings).first(shown)) {
        list += shorten(to_utf16(to_display(finding.path)), longest_path_in_a_dialog);
        list += L"\n" + shorten(to_utf16(finding.reason), longest_reason_in_a_dialog) + L"\n\n";
    }
    if (findings.size() > shown) {
        list += to_utf16(std::format("And {}. The list of findings has all of them.\n\n",
                                     count(findings.size() - shown, "more file", "more files")));
    }
    return list;
}

// Shows a dialog and gives the button that the user pressed. The last button is the
// normal one, so nothing bad happens if somebody presses Enter by mistake.
int show_dialog(HWND window, PCWSTR icon, const std::wstring& title, const std::wstring& text,
                std::span<const TASKDIALOG_BUTTON> buttons)
{
    TASKDIALOGCONFIG dialog{};
    dialog.cbSize = sizeof(dialog);
    dialog.hwndParent = window;
    dialog.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_SIZE_TO_CONTENT;
    dialog.pszWindowTitle = L"ICE";
    dialog.pszMainIcon = icon;
    dialog.pszMainInstruction = title.c_str();
    dialog.pszContent = text.c_str();
    dialog.cButtons = static_cast<UINT>(buttons.size());
    dialog.pButtons = buttons.data();
    dialog.nDefaultButton = buttons.back().nButtonID;

    int pressed = 0;
    SetForegroundWindow(window);
    const HRESULT result = TaskDialogIndirect(&dialog, &pressed, nullptr, nullptr);
    return SUCCEEDED(result) ? pressed : 0;
}

constexpr std::array ok_button{TASKDIALOG_BUTTON{IDOK, L"OK"}};

// Something that is only true until the end of the scope.
class TrueForNow {
public:
    explicit TrueForNow(bool& value) noexcept : value_(value) { value_ = true; }
    ~TrueForNow() { value_ = false; }

    TrueForNow(const TrueForNow&) = delete;
    TrueForNow& operator=(const TrueForNow&) = delete;

private:
    bool& value_;
};

} // namespace

TrayWindow::TrayWindow(const Program& program)
    : program_(program), started_at_(local_time(ice::platform::windows_time())),
      normal_icon_(load_icon(normal_icon)), suspicious_icon_(load_icon(suspicious_icon)),
      malicious_icon_(load_icon(malicious_icon)),
      taskbar_created_(RegisterWindowMessageW(L"TaskbarCreated"))
{
    WNDCLASSW window_class{};
    window_class.lpfnWndProc = on_message;
    window_class.hInstance = GetModuleHandleW(nullptr);
    window_class.lpszClassName = ice::platform::background_window;
    RegisterClassW(&window_class);

    CreateWindowExW(0, window_class.lpszClassName, L"ICE", WS_POPUP, 0, 0, 0, 0, nullptr, nullptr,
                    window_class.hInstance, this);
    if (window_ == nullptr) {
        const DWORD code = GetLastError();
        throw WindowsError("can't make a window", code);
    }
    add_icon();
    program_.inbox.set_window(window_, news_message);
}

TrayWindow::~TrayWindow()
{
    program_.inbox.set_window(nullptr, 0);
    if (window_ != nullptr) {
        DestroyWindow(window_);
    }
    for (const HICON icon : {normal_icon_, suspicious_icon_, malicious_icon_}) {
        DestroyIcon(icon);
    }
}

void TrayWindow::run()
{
    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        DispatchMessageW(&message);
    }
}

// Windows calls this for every message. The first one brings the object that belongs to
// the window, and the window keeps it for all others.
LRESULT CALLBACK TrayWindow::on_message(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == WM_NCCREATE) {
        auto* const self = static_cast<TrayWindow*>(
            reinterpret_cast<const CREATESTRUCTW*>(lparam)->lpCreateParams);
        self->window_ = window;
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    auto* const self = reinterpret_cast<TrayWindow*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    if (self != nullptr) {
        // An exception must not leave this function, because Windows has called it.
        try {
            if (self->handle(message, wparam, lparam)) {
                return 0;
            }
        } catch (const std::exception& error) {
            self->program_.findings_file.add(std::format("problem: {}", error.what()));
            self->show_message("ICE has a problem", error.what(), NIIF_WARNING);
            return 0;
        }
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

// Gives false for a message that Windows should take care of itself.
bool TrayWindow::handle(UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == taskbar_created_) {
        tries_ = 0;
        add_icon(); // the taskbar has just started
        return true;
    }
    switch (message) {
    case icon_message:
        on_icon(LOWORD(lparam), {GET_X_LPARAM(wparam), GET_Y_LPARAM(wparam)});
        return true;
    case news_message:
        if (!news_waiting_) {
            const ULONGLONG passed = GetTickCount64() - last_message_;
            const UINT time =
                passed < time_between_messages ? time_between_messages : time_to_collect;
            news_waiting_ = SetTimer(window_, news_timer, time, nullptr) != 0;
        }
        return true;
    case WM_TIMER:
        KillTimer(window_, wparam);
        if (wparam == icon_timer) {
            add_icon();
        } else {
            news_waiting_ = false;
            show_news();
        }
        return true;
    case WM_DESTROY: {
        NOTIFYICONDATAW data = icon_data();
        Shell_NotifyIconW(NIM_DELETE, &data);
        window_ = nullptr;
        PostQuitMessage(0);
        return true;
    }
    default:
        return false; // closing the window destroys it, for example
    }
}

void TrayWindow::on_icon(UINT event, POINT position)
{
    switch (event) {
    case NIN_SELECT: // a click
    case NIN_KEYSELECT:
        if (has_news()) {
            show_findings();
        } else {
            show_menu(position);
        }
        break;
    case NIN_BALLOONUSERCLICK: // a click on a message
        show_findings();
        break;
    case WM_CONTEXTMENU:
        show_menu(position);
        break;
    default:
        break;
    }
}

NOTIFYICONDATAW TrayWindow::icon_data() const
{
    NOTIFYICONDATAW data{};
    data.cbSize = sizeof(data);
    data.hWnd = window_;
    data.uID = 1;
    return data;
}

// Right after the user signs in, the taskbar can be too busy to answer. Then this tries
// again later.
void TrayWindow::add_icon()
{
    NOTIFYICONDATAW data = icon_data();
    data.uFlags = NIF_MESSAGE;
    data.uCallbackMessage = icon_message;
    if (!Shell_NotifyIconW(NIM_ADD, &data) && !Shell_NotifyIconW(NIM_MODIFY, &data)) {
        if (++tries_ < most_tries) {
            SetTimer(window_, icon_timer, time_until_next_try, nullptr);
        }
        return;
    }
    tries_ = 0;
    data.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &data);
    update_icon();
}

void TrayWindow::update_icon()
{
    NOTIFYICONDATAW data = icon_data();
    data.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    if (!has_news()) {
        data.hIcon = normal_icon_;
        copy_to(data.szTip, L"ICE checks new and changed files");
    } else if (std::ranges::any_of(new_scripts_, &FoundScript::was_blocked)) {
        data.hIcon = malicious_icon_;
        copy_to(data.szTip, L"ICE has blocked a script. Click here to see it");
    } else if (std::ranges::any_of(new_findings_, is_malicious)) {
        data.hIcon = malicious_icon_;
        copy_to(data.szTip, L"ICE found malware. Click here to see it");
    } else {
        data.hIcon = suspicious_icon_;
        copy_to(data.szTip, L"ICE found something suspicious. Click here to see it");
    }
    Shell_NotifyIconW(NIM_MODIFY, &data);
}

void TrayWindow::show_message(const std::string& title, const std::string& text, DWORD kind)
{
    last_message_ = GetTickCount64();
    NOTIFYICONDATAW data = icon_data();
    data.uFlags = NIF_INFO;
    data.dwInfoFlags = kind;
    copy_to(data.szInfoTitle, to_utf16(title));
    copy_to(data.szInfo, to_utf16(text));
    Shell_NotifyIconW(NIM_MODIFY, &data);
}

void TrayWindow::show_news()
{
    const std::vector<std::string> problems = program_.inbox.take_problems();
    if (!problems.empty()) {
        show_message("ICE has a problem", problems.front(), NIIF_WARNING);
    }
    std::vector<Finding> findings = program_.inbox.take_findings();
    std::vector<FoundScript> scripts = program_.inbox.take_scripts();
    // Windows only shows the last message. Somebody waits for a script right now, so that comes
    // after the files.
    if (!findings.empty()) {
        show_news_about_files(findings);
    }
    if (!scripts.empty()) {
        show_news_about_scripts(scripts);
    }
    if (!findings.empty() || !scripts.empty()) {
        remember(std::move(findings), std::move(scripts));
        update_icon();
    }
}

bool TrayWindow::has_news() const
{
    return !new_findings_.empty() || !new_scripts_.empty();
}

void TrayWindow::show_news_about_files(const std::vector<Finding>& findings)
{
    const auto malicious = static_cast<std::size_t>(std::ranges::count_if(findings, is_malicious));
    const Finding& first = *std::ranges::max_element(findings, {}, &Finding::verdict);
    const std::string title =
        malicious > 0 ? std::format("ICE found malware in {}", count(malicious, "file", "files"))
                      : std::format("ICE found {}",
                                    count(findings.size(), "suspicious file", "suspicious files"));
    std::string text = to_display(first.path.filename());
    if (findings.size() > 1) {
        text += std::format(" and {}", count(findings.size() - 1, "other", "others"));
    }
    // About suspicious files, one message is enough until the user has looked at them. A
    // browser keeps every page on the disk, so somebody who reads about hacking would get
    // one message after the other.
    if (malicious > 0 || new_findings_.empty()) {
        show_message(title, text + "\nClick here to see more.",
                     malicious > 0 ? NIIF_ERROR : NIIF_WARNING);
    }
}

void TrayWindow::show_news_about_scripts(const std::vector<FoundScript>& scripts)
{
    const auto blocked =
        static_cast<std::size_t>(std::ranges::count_if(scripts, &FoundScript::was_blocked));
    const FoundScript& first = *std::ranges::max_element(scripts, {}, &FoundScript::was_blocked);
    const std::string one = first.is_program ? "program" : "script";
    const std::string many = one + 's';
    const std::string title =
        blocked > 0 ? std::format("ICE has blocked {}", count(blocked, one, many))
                    : std::format("ICE found {}",
                                  count(scripts.size(), "suspicious " + one, "suspicious " + many));
    show_message(title,
                 std::format("{}: {}\nClick here to see more.", first.program, reason_for(first)),
                 blocked > 0 ? NIIF_ERROR : NIIF_WARNING);
}

// All of them are in findings.txt too, so it's enough to keep the first ones here.
void TrayWindow::remember(std::vector<Finding> findings, std::vector<FoundScript> scripts)
{
    const auto add = [](auto& all, auto& more) {
        const std::size_t space = most_new_findings - all.size();
        for (auto& one : std::span(more).first(std::min(more.size(), space))) {
            all.push_back(std::move(one));
        }
    };
    add(new_findings_, findings);
    add(new_scripts_, scripts);
}

void TrayWindow::show_findings()
{
    // New findings can turn up while a dialog is open. They get a message of their own.
    if (dialog_open_) {
        return;
    }
    // Maybe there are some that nobody knows about yet. They would have got a message soon.
    remember(program_.inbox.take_findings(), program_.inbox.take_scripts());
    if (!has_news()) {
        return;
    }
    std::vector<FoundScript> scripts = std::exchange(new_scripts_, {});
    std::vector<Finding> suspicious = std::exchange(new_findings_, {});
    std::vector<Finding> malicious;
    const auto rest = std::ranges::stable_partition(
        suspicious, [](const Finding& finding) { return !is_malicious(finding); });
    malicious.assign(rest.begin(), rest.end());
    suspicious.erase(rest.begin(), rest.end());
    update_icon();

    const TrueForNow dialog_open(dialog_open_);
    show_scripts(std::move(scripts));
    if (!malicious.empty() && window_ != nullptr) {
        offer_quarantine(malicious);
    }
    if (!suspicious.empty() && window_ != nullptr) {
        show_suspicious_files(suspicious);
    }
}

void TrayWindow::show_suspicious_files(const std::vector<Finding>& findings)
{
    show_dialog(window_, TD_WARNING_ICON,
                findings.size() == 1 ? L"ICE isn't sure about this file"
                                     : L"ICE isn't sure about these files",
                list_of(findings) +
                    L"This can be a false alarm, so ICE leaves the decision to you. The README "
                    L"explains how to check a file, and how to tell ICE that you trust it.",
                ok_button);
}

// Every script gets a dialog of its own, because the user can allow one and not the other.
void TrayWindow::show_scripts(std::vector<FoundScript> scripts)
{
    std::ranges::stable_partition(scripts, &FoundScript::was_blocked);
    const std::size_t shown = std::min(scripts.size(), most_dialogs_about_scripts);
    for (std::size_t i = 0; i < shown && window_ != nullptr; ++i) {
        show_script(scripts[i], i + 1 == shown ? scripts.size() - shown : 0);
    }
}

void TrayWindow::show_script(const FoundScript& script, std::size_t more)
{
    std::string text = std::format(
        "\n\n{}\n\n{}", reason_for(script),
        script.was_blocked ? "If you know it and trust it, you can allow it, and start it again."
                           : "This can be a false alarm, so ICE has let it run.");
    if (more > 0) {
        text += std::format("\n\nThe list of findings has {} more.", more);
    }
    const std::wstring what = script.is_program ? L"this program" : L"this script";
    const std::array buttons{
        TASKDIALOG_BUTTON{button_trust, script.was_blocked ? L"Allow it" : L"I trust it"},
        TASKDIALOG_BUTTON{button_leave, script.was_blocked ? L"Keep blocking it" : L"OK"}};
    const int pressed = show_dialog(
        window_, script.was_blocked ? TD_ERROR_ICON : TD_WARNING_ICON,
        (script.was_blocked ? L"ICE has blocked " : L"ICE isn't sure about ") + what,
        shorten(to_utf16(name_of(script)), longest_script_in_a_dialog) + to_utf16(text), buttons);
    if (pressed == button_trust) {
        program_.trusted.add(script.to_trust, name_of(script));
        program_.findings_file.add(std::format("trusted: {}", name_of(script)));
    }
}

void TrayWindow::offer_quarantine(const std::vector<Finding>& findings)
{
    constexpr std::array buttons{TASKDIALOG_BUTTON{button_quarantine, L"Move to quarantine"},
                                 TASKDIALOG_BUTTON{button_leave, L"Don't do anything"}};
    const int pressed =
        show_dialog(window_, TD_ERROR_ICON,
                    findings.size() == 1 ? L"ICE found malware in this file"
                                         : L"ICE found malware in these files",
                    list_of(findings) + to_utf16(warning_about_archives(findings)) +
                        L"In quarantine, a file can't run. You can still put it back later.",
                    buttons);
    if (pressed == button_quarantine) {
        move_to_quarantine(findings);
    }
}

void TrayWindow::move_to_quarantine(const std::vector<Finding>& findings)
{
    ice::platform::Quarantine quarantine(ice::platform::default_quarantine_folder());
    std::vector<Finding> not_moved;
    for (const Finding& finding : findings) {
        try {
            const unsigned number = quarantine.add(finding.path, finding.sha256, finding.reason);
            program_.filter.forget(finding.path);
            program_.findings_file.add(std::format("moved to quarantine as number {}: {}", number,
                                                   to_display(finding.path)));
        } catch (const std::exception& error) {
            not_moved.push_back(finding);
            not_moved.back().reason = error.what();
        }
    }

    if (findings.size() > not_moved.size()) {
        show_message("Moved to quarantine",
                     count(findings.size() - not_moved.size(), "file", "files"), NIIF_INFO);
    }
    if (!not_moved.empty()) {
        show_dialog(window_, TD_WARNING_ICON, L"ICE couldn't move everything", list_of(not_moved),
                    ok_button);
    }
}

void TrayWindow::show_menu(POINT position)
{
    const HMENU menu = CreatePopupMenu();
    if (has_news()) {
        AppendMenuW(menu, MF_STRING, menu_show_findings, L"Show what ICE found");
        SetMenuDefaultItem(menu, menu_show_findings, FALSE);
    }
    std::error_code ignored;
    const bool has_file = std::filesystem::exists(program_.findings_file.path(), ignored);
    AppendMenuW(menu, has_file ? MF_STRING : MF_STRING | MF_GRAYED, menu_open_file,
                L"Open the list of all findings");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    const std::string checked =
        std::format("{} since {}", count(program_.checked_files, "check", "checks"), started_at_);
    AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, to_utf16(checked).c_str());
    AppendMenuW(menu, MF_STRING, menu_stop, L"Stop ICE until I sign in again");

    // Without the first of these, the menu would stay open when the user clicks elsewhere.
    SetForegroundWindow(window_);
    const BOOL chosen = TrackPopupMenuEx(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                                         position.x, position.y, window_, nullptr);
    DestroyMenu(menu);
    switch (chosen) {
    case menu_show_findings:
        show_findings();
        break;
    case menu_open_file:
        open_findings_file();
        break;
    case menu_stop:
        PostMessageW(window_, WM_CLOSE, 0, 0);
        break;
    default:
        break;
    }
}

void TrayWindow::open_findings_file()
{
    const HRESULT ready = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    ShellExecuteW(window_, L"open", program_.findings_file.path().c_str(), nullptr, nullptr,
                  SW_SHOWNORMAL);
    if (SUCCEEDED(ready)) {
        CoUninitialize();
    }
}
