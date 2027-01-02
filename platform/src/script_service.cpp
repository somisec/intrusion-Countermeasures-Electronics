// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/script_service.h"

#include "file_finder.h"
#include "ice/bounded_queue.h"
#include "ice/platform/file_hash.h"
#include "ice/platform/file_scan.h"
#include "ice/platform/paths.h"
#include "ice/platform/text.h"
#include "ice/platform/windows_error.h"
#include "ice/scan_messages.h"
#include "open_file.h"
#include "script_pipe.h"
#include "unique_handle.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <deque>
#include <exception>
#include <filesystem>
#include <format>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace ice::platform {
namespace {

using Clock = std::chrono::steady_clock;

// The DLL waits for five seconds, and then it lets the script run. So ICE has to be faster than
// that. Normally, it needs a few milliseconds.
constexpr std::chrono::milliseconds longest_silence{3'000};
constexpr std::chrono::milliseconds no_second_chance_after{1'000};
constexpr ULONGLONG longest_exchange = 5'000;

// So many programs can wait for their turn.
constexpr std::size_t longest_queue = 64;

// PowerShell runs the same modules again and again, and ICE has to look at each of them only once.
constexpr std::size_t most_clean_scripts = 2'000;

// ICE has only one of these in its memory at the same time.
constexpr std::uint32_t large_script = 8 * 1024 * 1024;

// Nobody trusts a larger one.
constexpr std::uint64_t largest_file = 16 * 1024 * 1024;

constexpr std::size_t longest_start = 300;

constexpr DWORD size_of_buffer = 64 * 1024;

// What the DLL gives to ICE.
struct Script {
    std::string program;         // that wants to run it, such as powershell.exe
    std::wstring interface_name; // what the program calls itself
    std::wstring name;
    std::string contents; // the bytes from the memory of the program
    bool is_cut = false;

    // .NET gives ICE whole programs, if they aren't in a file.
    [[nodiscard]] TextKind kind() const
    {
        return interface_name == L"DotNet" || interface_name == L"coreclr" ? TextKind::program
                                                                           : TextKind::script;
    }

    // For these, it isn't the script, but a list of everything that it has done so far.
    [[nodiscard]] bool is_only_a_list() const
    {
        return interface_name == L"JScript" || interface_name == L"VBScript" ||
               interface_name == L"OFFICE_VBA";
    }

    [[nodiscard]] std::span<const std::uint8_t> bytes() const
    {
        return {reinterpret_cast<const std::uint8_t*>(contents.data()), contents.size()};
    }
};

// The program at the other end, such as powershell.exe. Only for the user to read.
std::string program_behind(HANDLE pipe)
{
    ULONG id = 0;
    if (!GetNamedPipeClientProcessId(pipe, &id)) {
        return {};
    }
    const UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, id));
    std::wstring path(32'768, L'\0');
    auto size = static_cast<DWORD>(path.size());
    if (!process.valid() || !QueryFullProcessImageNameW(process.get(), 0, path.data(), &size)) {
        return {};
    }
    path.resize(size);
    return to_safe_utf8(std::filesystem::path(path).filename().native());
}

// The first words, in one line. ICE puts them into its lists.
std::string start_of_script(const Script& script)
{
    const std::size_t letters =
        std::min(script.contents.size() / sizeof(wchar_t), longest_start + 1);
    std::wstring all(letters, L'\0');
    std::copy_n(script.contents.data(), letters * sizeof(wchar_t),
                reinterpret_cast<char*>(all.data()));
    std::wstring line;
    for (const wchar_t letter : all) {
        const bool is_blank = letter == L' ' || (letter >= L'\t' && letter <= L'\r');
        if (!is_blank) {
            line += letter;
        } else if (!line.empty() && line.back() != L' ') {
            line += L' ';
        }
    }
    // Microsoft has made a harmless text that every antivirus reports. Defender also does that in a
    // file, and then it would take away the list. These first words alone are no problem.
    constexpr std::wstring_view test = L"AMSI Test Sample";
    const std::size_t place = line.find(test);
    const bool is_test = place != std::wstring::npos;
    if (is_test) {
        line.resize(place + test.size());
    }
    return to_safe_utf8(std::move(line)) + (is_test || letters > longest_start ? "..." : "");
}

// Whether a script is exactly what is in a file. PowerShell has it as UTF-16, and a file can have
// it in several forms.
bool is_same_text(const Script& script, std::string_view file)
{
    if (file.starts_with("\xFF\xFE")) {
        return file.substr(2) == script.contents;
    }
    std::wstring text(script.contents.size() / sizeof(wchar_t), L'\0');
    std::copy_n(script.contents.data(), text.size() * sizeof(wchar_t),
                reinterpret_cast<char*>(text.data()));
    if (file.starts_with("\xEF\xBB\xBF")) {
        return file.substr(3) == to_utf8(text);
    }
    if (file == to_utf8(text)) {
        return true;
    }
    // The old PowerShell takes the letters of the country that Windows is set to.
    const auto length = static_cast<int>(text.size());
    std::string old(static_cast<std::size_t>(WideCharToMultiByte(CP_ACP, 0, text.data(), length,
                                                                 nullptr, 0, nullptr, nullptr)),
                    '\0');
    WideCharToMultiByte(CP_ACP, 0, text.data(), length, old.data(), static_cast<int>(old.size()),
                        nullptr, nullptr);
    return file == old;
}

// What is in the file that a script comes from. Empty if there is none on this PC.
std::string file_behind(const Script& script)
{
    try {
        if (!is_on_this_pc(script.name)) {
            return {};
        }
        OpenFile file = open_for_reading(to_long_path(script.name));
        if (file.size() > largest_file) {
            return {};
        }
        std::string contents(static_cast<std::size_t>(file.size()), '\0');
        contents.resize(
            file.read({reinterpret_cast<std::uint8_t*>(contents.data()), contents.size()}));
        return contents;
    } catch (const WindowsError&) {
        return {};
    }
}

// Whoever trusts a script wants to do that only once.
Sha256Digest what_to_trust(const Script& script, const Sha256Digest& hash)
{
    const std::string file = file_behind(script);
    const bool is_the_file =
        !file.empty() && (script.is_only_a_list() || is_same_text(script, file));
    return is_the_file
               ? hash_bytes({reinterpret_cast<const std::uint8_t*>(file.data()), file.size()})
               : hash;
}

// Scripts that ICE has found nothing in.
class CleanScripts {
public:
    [[nodiscard]] bool contain(TextKind kind, const Sha256Digest& hash)
    {
        const std::scoped_lock lock(mutex_);
        return scripts_.contains({kind, hash});
    }

    void add(TextKind kind, const Sha256Digest& hash)
    {
        const std::scoped_lock lock(mutex_);
        if (!scripts_.emplace(kind, hash).second) {
            return;
        }
        in_order_.emplace_back(kind, hash);
        if (in_order_.size() > most_clean_scripts) {
            scripts_.erase(in_order_.front());
            in_order_.pop_front();
        }
    }

private:
    // The same bytes can be harmless as a program and not as a script.
    using Item = std::pair<TextKind, Sha256Digest>;

    std::mutex mutex_;
    std::set<Item> scripts_;
    std::deque<Item> in_order_; // the oldest one comes first
};

} // namespace

WorkerSettings settings_for_scripts(WorkerSettings settings)
{
    settings.longest_silence = longest_silence;
    return settings;
}

std::wstring ScriptService::Settings::name_for_this_user()
{
    return script_pipe_of(id_of_user_as_text());
}

// One thread lets the programs in, and the others answer their questions.
class ScriptService::Service {
public:
    Service(const Knowledge& knowledge, const TrustedFiles& trusted, ScanWorkers& workers,
            OnFound on_found, OnProblem on_problem, const Settings& settings)
        : knowledge_(knowledge), trusted_(trusted), workers_(workers), settings_(settings),
          on_found_(std::move(on_found)), on_problem_(std::move(on_problem))
    {
        UniqueHandle first = new_pipe(true);
        threads_.emplace_back([this](UniqueHandle pipe) { let_programs_in(std::move(pipe)); },
                              std::move(first));
        for (std::size_t i = 0; i < settings.threads; ++i) {
            threads_.emplace_back([this] { answer_questions(); });
        }
    }

private:
    // Tells the threads to stop. Without this, their destructors would wait forever.
    class StopAtTheEnd {
    public:
        explicit StopAtTheEnd(Service& service) noexcept : service_(service) {}
        ~StopAtTheEnd()
        {
            SetEvent(service_.stop_.get());
            service_.programs_.close();
        }

        StopAtTheEnd(const StopAtTheEnd&) = delete;
        StopAtTheEnd& operator=(const StopAtTheEnd&) = delete;

    private:
        Service& service_;
    };

    [[nodiscard]] bool should_stop() const { return WaitForSingleObject(stop_.get(), 0) == 0; }

    [[nodiscard]] UniqueHandle new_pipe(bool is_first) const;
    [[nodiscard]] bool wait_for_program(HANDLE pipe) const;
    void let_programs_in(UniqueHandle first);

    [[nodiscard]] std::optional<UniqueHandle> next_program(std::optional<FileScanner>& scanner);
    void answer_questions();
    void answer(UniqueHandle pipe, std::optional<FileScanner>& scanner);
    [[nodiscard]] bool receive(TimedPipe& program, Script& script,
                               std::unique_lock<std::mutex>& large_script_lock);
    [[nodiscard]] bool is_trusted(const Sha256Digest& hash) const;
    void report_problem(const std::string& message);

    const Knowledge& knowledge_;
    const TrustedFiles& trusted_;
    ScanWorkers& workers_;
    const Settings settings_;
    CleanScripts clean_;
    std::mutex one_large_script_;

    std::mutex one_at_a_time_; // guards these two functions
    const OnFound on_found_;
    const OnProblem on_problem_;
    std::string last_problem_;

    const UniqueHandle stop_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    const UniqueHandle connected_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    BoundedQueue<UniqueHandle> programs_{longest_queue}; // that wait for an answer

    // C++ cleans up in reverse order, so these two have to come last.
    std::vector<std::jthread> threads_;
    const StopAtTheEnd stop_at_the_end_{*this};
};

UniqueHandle ScriptService::Service::new_pipe(bool is_first) const
{
    // Only this user may open it. The owner is important as well, see belongs_to().
    const std::wstring user = id_of_user_as_text();
    const std::wstring rights = L"O:" + user + L"D:P(A;;GA;;;" + user + L")";
    PSECURITY_DESCRIPTOR security = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(rights.c_str(), SDDL_REVISION_1,
                                                              &security, nullptr)) {
        throw WindowsError("can't decide who may ask ICE about scripts", GetLastError());
    }
    const std::unique_ptr<void, decltype(&LocalFree)> memory(security, LocalFree);
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), security, FALSE};
    UniqueHandle pipe(CreateNamedPipeW(
        settings_.name_of_pipe.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (is_first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
        PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES, size_of_buffer,
        size_of_buffer, 0, &attributes));
    if (!pipe.valid()) {
        const DWORD error = GetLastError();
        if (is_first && error == ERROR_ACCESS_DENIED) {
            throw std::runtime_error("another program answers the questions about scripts already");
        }
        throw WindowsError("can't wait for questions about scripts", error);
    }
    return pipe;
}

// Gives false when it's time to stop.
bool ScriptService::Service::wait_for_program(HANDLE pipe) const
{
    OVERLAPPED operation{};
    operation.hEvent = connected_.get();
    ResetEvent(connected_.get());
    if (ConnectNamedPipe(pipe, &operation) || GetLastError() != ERROR_IO_PENDING) {
        return !should_stop(); // it was faster, or it has come and gone already
    }
    const std::array events{stop_.get(), connected_.get()};
    const DWORD event =
        WaitForMultipleObjects(static_cast<DWORD>(events.size()), events.data(), FALSE, INFINITE);
    if (event == WAIT_OBJECT_0 + 1) {
        return true;
    }
    // Until the operation is really over, Windows still uses the memory for it.
    DWORD ignored = 0;
    CancelIoEx(pipe, &operation);
    GetOverlappedResult(pipe, &operation, &ignored, TRUE);
    return false;
}

void ScriptService::Service::let_programs_in(UniqueHandle first)
{
    std::optional<UniqueHandle> pipe(std::move(first));
    while (wait_for_program(pipe->get())) {
        // The next program has to find a pipe at any time. Otherwise, it thinks that ICE isn't
        // there, and nobody checks its script.
        std::optional<UniqueHandle> next;
        while (!next && !should_stop()) {
            try {
                next.emplace(new_pipe(false));
            } catch (const std::exception& error) {
                report_problem(error.what()); // most likely, there is no memory left
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }
        }
        programs_.push(std::move(*pipe));
        if (!next) {
            return;
        }
        pipe.emplace(std::move(*next));
    }
}

// Gives nothing when it's time to stop.
std::optional<UniqueHandle>
ScriptService::Service::next_program(std::optional<FileScanner>& scanner)
{
    if (scanner) {
        if (std::optional<UniqueHandle> program = programs_.pop_within(settings_.stay_ready_for)) {
            return program;
        }
        scanner.reset(); // without this, the worker would never end
    }
    return programs_.pop();
}

void ScriptService::Service::answer_questions()
{
    std::optional<FileScanner> scanner;
    while (std::optional<UniqueHandle> program = next_program(scanner)) {
        if (should_stop()) {
            continue; // these don't get an answer anymore, and the DLL doesn't need one
        }
        try {
            answer(std::move(*program), scanner);
        } catch (const std::exception& error) {
            report_problem(error.what());
        }
    }
}

bool ScriptService::Service::receive(TimedPipe& program, Script& script,
                                     std::unique_lock<std::mutex>& large_script_lock)
{
    std::uint32_t version = 0;
    if (!program.read(&version, sizeof(version))) {
        return false;
    }
    if (version != version_of_questions) {
        report_problem("The part of ICE inside of PowerShell and other programs belongs to another "
                       "version of ICE, so nobody checks their scripts. To repair that, use: ice "
                       "scripts on");
        return false;
    }
    ScriptQuestion question;
    if (!program.read(&question, sizeof(question)) || question.size_of_program > longest_name ||
        question.size_of_name > longest_name || question.size_of_script > largest_script ||
        question.size_of_program % sizeof(wchar_t) != 0 ||
        question.size_of_name % sizeof(wchar_t) != 0) {
        return false;
    }
    if (question.size_of_script > large_script) {
        large_script_lock = std::unique_lock(one_large_script_);
    }
    script.interface_name.resize(question.size_of_program / sizeof(wchar_t));
    script.name.resize(question.size_of_name / sizeof(wchar_t));
    script.contents.resize(question.size_of_script);
    script.is_cut = question.is_cut != 0;
    return program.read(script.interface_name.data(), question.size_of_program) &&
           program.read(script.name.data(), question.size_of_name) &&
           program.read(script.contents.data(), question.size_of_script);
}

bool ScriptService::Service::is_trusted(const Sha256Digest& hash) const
{
    try {
        return trusted_.read().contains(hash);
    } catch (const std::exception&) {
        return false; // the list is damaged
    }
}

void ScriptService::Service::answer(UniqueHandle pipe, std::optional<FileScanner>& scanner)
{
    Script script;
    script.program = program_behind(pipe.get());
    TimedPipe program(std::move(pipe), GetTickCount64() + longest_exchange);
    std::unique_lock<std::mutex> large_script_lock;
    if (!receive(program, script, large_script_lock)) {
        return;
    }
    bool has_answered = false;
    const auto send = [&program, &has_answered](ScriptAnswer answer) {
        if (!std::exchange(has_answered, true)) {
            static_cast<void>(program.write(&answer, sizeof(answer)));
        }
    };

    const Sha256Digest hash = hash_bytes(script.bytes());
    if (clean_.contain(script.kind(), hash)) {
        send(ScriptAnswer::go_on);
        return;
    }
    if (!scanner) {
        scanner.emplace(knowledge_, workers_);
    }
    const Clock::time_point start = Clock::now();
    const std::vector<RuleInfo> matches =
        scanner->check_text(script.contents, script.kind(), [&start, &send] {
            // If the worker was quick to break, there is time for a second chance.
            if (Clock::now() - start > no_second_chance_after) {
                send(ScriptAnswer::go_on);
            }
        });
    FoundScript found;
    found.result = judge(hash, matches, {}, knowledge_);
    if (script.is_cut) {
        found.result.add({Verdict::suspicious, "script",
                          std::format("it's larger than {} MB, so ICE has only seen its start",
                                      largest_script / (1024 * 1024))});
    }
    if (found.result.verdict() == Verdict::clean) {
        send(ScriptAnswer::go_on);
        clean_.add(script.kind(), hash);
        return;
    }
    found.to_trust = what_to_trust(script, hash);
    if (is_trusted(found.to_trust) || is_trusted(hash)) {
        send(ScriptAnswer::go_on);
        return;
    }
    found.was_blocked = found.result.verdict() == Verdict::malicious && !has_answered;
    send(found.was_blocked ? ScriptAnswer::block : ScriptAnswer::go_on);

    found.program = script.program.empty() ? "a program" : std::move(script.program);
    found.name = to_safe_utf8(script.name);
    found.is_program = script.kind() == TextKind::program;
    found.start = found.is_program ? "" : start_of_script(script);
    const std::scoped_lock lock(one_at_a_time_);
    on_found_(found);
}

// If the same thing goes wrong again and again, the user only hears about it once.
void ScriptService::Service::report_problem(const std::string& message)
{
    const std::scoped_lock lock(one_at_a_time_);
    if (message != last_problem_) {
        last_problem_ = message;
        on_problem_(message);
    }
}

ScriptService::ScriptService(const Knowledge& knowledge, const TrustedFiles& trusted,
                             ScanWorkers& workers, OnFound on_found, OnProblem on_problem,
                             const Settings& settings)
    : service_(std::make_unique<Service>(knowledge, trusted, workers, std::move(on_found),
                                         std::move(on_problem), settings))
{
}

ScriptService::~ScriptService() = default;

} // namespace ice::platform
