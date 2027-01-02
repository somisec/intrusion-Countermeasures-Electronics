// SPDX-License-Identifier: GPL-3.0-or-later
//
// PowerShell and other programs ask ICE before they run a script. Here, the tests take the place of
// these programs, and sometimes also the place of ICE.
#include "ice/platform/file_hash.h"
#include "ice/platform/script_service.h"
#include "ice/platform/text.h"
#include "ice/platform/trusted_files.h"

#include "accounts.h"
#include "script_pipe.h"
#include "temp_folder.h"
#include "worker_settings.h"

#include <gtest/gtest.h>

#include <windows.h>
// These only work after windows.h.
#include <amsi.h>
#include <objbase.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using ice::Verdict;
using ice::platform::FoundScript;
using ice::platform::ScanWorkers;
using ice::platform::ScriptAnswer;
using ice::platform::ScriptQuestion;
using ice::platform::ScriptService;
using ice::platform::TimedPipe;
using ice::platform::to_utf16;
using ice::platform::UniqueHandle;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

// This is how a program has a script in its memory.
std::string as_utf16(std::string_view text)
{
    const std::wstring wide = to_utf16(text);
    return {reinterpret_cast<const char*>(wide.data()), wide.size() * sizeof(wchar_t)};
}

UniqueHandle connect_to(const std::wstring& name)
{
    while (true) {
        UniqueHandle pipe(CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                      OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr));
        if (pipe.valid() || GetLastError() != ERROR_PIPE_BUSY) {
            return pipe;
        }
        WaitNamedPipeW(name.c_str(), 1000);
    }
}

constexpr const char* rules = R"(
    rule evil { meta: description = "Something evil" ice_verdict = "malicious"
                strings: $a = "EVIL" condition: $a }
    rule strange { meta: description = "Something strange"
                   strings: $a = "STRANGE" condition: $a }
    rule words { meta: description = "Only words in a file" ice_when_running = "malicious"
                 strings: $a = "WORDS" condition: $a }
    rule file_only { meta: ice_when_running = "clean" strings: $a = "FILE" condition: $a }
    rule together { meta: ice_verdict = "malicious" ice_in_large_files = "clean"
                    strings: $a = "ONE" $b = "TWO" condition: all of them }
)";

class Scripts : public TempFolder {
protected:
    Scripts()
        : settings_{.name_of_pipe = std::format(L"\\\\.\\pipe\\{}", folder().filename().native())}
    {
    }

    void start()
    {
        workers_.emplace(ice::platform::settings_for_scripts(worker_));
        service_.emplace(
            knowledge_, trusted_, *workers_,
            [this](const FoundScript& script) {
                const std::scoped_lock lock(mutex_);
                found_.push_back(script);
            },
            [this](const std::string& problem) {
                const std::scoped_lock lock(mutex_);
                problems_.push_back(problem);
            },
            settings_);
    }

    // Nothing if ICE closes the pipe without an answer.
    std::optional<ScriptAnswer> ask(std::string_view contents, const std::wstring& name = L"",
                                    const std::wstring& program = L"PowerShell_test")
    {
        if (!service_) {
            start();
        }
        TimedPipe ice(connect_to(settings_.name_of_pipe), GetTickCount64() + 30'000);
        const ScriptQuestion question{
            .size_of_program = static_cast<std::uint32_t>(program.size() * sizeof(wchar_t)),
            .size_of_name = static_cast<std::uint32_t>(name.size() * sizeof(wchar_t)),
            .size_of_script = static_cast<std::uint32_t>(contents.size())};
        ScriptAnswer answer{};
        const bool has_answer =
            ice.write(&ice::platform::version_of_questions, sizeof(std::uint32_t)) &&
            ice.write(&question, sizeof(question)) &&
            ice.write(program.data(), question.size_of_program) &&
            ice.write(name.data(), question.size_of_name) &&
            ice.write(contents.data(), contents.size()) && ice.read(&answer, sizeof(answer));
        return has_answer ? std::optional(answer) : std::nullopt;
    }

    [[nodiscard]] bool is_blocked(std::string_view script, const std::wstring& name = L"",
                                  const std::wstring& program = L"PowerShell_test")
    {
        const std::optional<ScriptAnswer> answer = ask(as_utf16(script), name, program);
        EXPECT_TRUE(answer.has_value()) << script;
        return answer == ScriptAnswer::block;
    }

    // ICE tells the user after it has answered the program.
    std::vector<FoundScript> found(std::size_t count)
    {
        const Clock::time_point start = Clock::now();
        while (Clock::now() - start < 20s) {
            {
                const std::scoped_lock lock(mutex_);
                if (found_.size() >= count) {
                    return found_;
                }
            }
            std::this_thread::sleep_for(5ms);
        }
        ADD_FAILURE() << "there should be " << count << " findings";
        return std::vector<FoundScript>(count);
    }

    std::string first_problem()
    {
        const Clock::time_point start = Clock::now();
        while (Clock::now() - start < 20s) {
            {
                const std::scoped_lock lock(mutex_);
                if (!problems_.empty()) {
                    return problems_.front();
                }
            }
            std::this_thread::sleep_for(5ms);
        }
        return "no problem";
    }

    ice::Knowledge knowledge_;
    ice::platform::TrustedFiles trusted_{in_folder(L"trusted.txt")};
    ice::platform::WorkerSettings worker_ = worker_with_rules(rules);
    ScriptService::Settings settings_;
    std::optional<ScanWorkers> workers_;

    std::mutex mutex_;
    std::vector<FoundScript> found_;
    std::vector<std::string> problems_;

    std::optional<ScriptService> service_; // has to end before the others
};

TEST_F(Scripts, AreOnlyBlockedIfTheyAreMalicious)
{
    EXPECT_FALSE(is_blocked("Get-Date"));
    EXPECT_TRUE(is_blocked("Get-Date; EVIL"));
    EXPECT_FALSE(is_blocked("STRANGE"));
    EXPECT_FALSE(is_blocked("Get-Date"));

    const std::vector<FoundScript> scripts = found(2);
    ASSERT_EQ(scripts.size(), 2U);
    EXPECT_TRUE(scripts[0].was_blocked);
    EXPECT_EQ(scripts[0].result.verdict(), Verdict::malicious);
    EXPECT_EQ(scripts[0].result.reasons()[0].detail, "Something evil (evil)");
    EXPECT_EQ(scripts[0].start, "Get-Date; EVIL");
    EXPECT_EQ(scripts[0].name, "");
    EXPECT_TRUE(scripts[0].program.ends_with(".exe")) << scripts[0].program;
    EXPECT_FALSE(scripts[1].was_blocked);
    EXPECT_EQ(scripts[1].result.verdict(), Verdict::suspicious);
}

// In a write-up, a command is harmless. Here, it's about to run.
TEST_F(Scripts, AreAboutToRun)
{
    EXPECT_TRUE(is_blocked("some WORDS"));
    EXPECT_FALSE(is_blocked("some FILE"));
    EXPECT_TRUE(is_blocked("'EV' + 'IL'"));
    EXPECT_TRUE(is_blocked("EVIL", L"", L"VBScript"));
    EXPECT_EQ(found(3).size(), 3U);
}

TEST_F(Scripts, CanBeWholePrograms)
{
    EXPECT_EQ(ask("MZ EVIL", L"", L"DotNet"), ScriptAnswer::block);
    EXPECT_EQ(ask("MZ harmless", L"", L"coreclr"), ScriptAnswer::go_on);
    EXPECT_EQ(found(1)[0].start, "");

    // ICE remembers harmless scripts. But somebody could show it the same bytes as a program first.
    EXPECT_EQ(ask(as_utf16("EVIL"), L"", L"DotNet"), ScriptAnswer::go_on);
    EXPECT_EQ(ask(as_utf16("EVIL")), ScriptAnswer::block);
}

TEST_F(Scripts, CanBeOnAListOfKnownMalware)
{
    const std::string program = "MZ nobody has a rule for this";
    const ice::Sha256Digest hash = ice::platform::hash_bytes(
        {reinterpret_cast<const std::uint8_t*>(program.data()), program.size()});
    knowledge_.malware.emplace_back("list", std::vector{ice::start_of(hash)});
    EXPECT_EQ(ask(program, L"", L"DotNet"), ScriptAnswer::block);
}

TEST_F(Scripts, AreNotBlockedIfTheUserTrustsThem)
{
    EXPECT_TRUE(is_blocked("EVIL 1"));
    trusted_.add(found(1)[0].to_trust, "a script");
    EXPECT_FALSE(is_blocked("EVIL 1"));
    EXPECT_TRUE(is_blocked("EVIL 2"));

    write(L"trusted.txt", "this isn't a list anymore");
    EXPECT_TRUE(is_blocked("EVIL 1"));
}

TEST_F(Scripts, BelongToTheFileThatTheyComeFrom)
{
    const std::string text = "EVIL \xC3\xA5\r\n";
    const std::string old_text = "EVIL \xE5\r\n"; // with the letters of Western Europe
    for (const std::string& contents :
         {text, "\xEF\xBB\xBF" + text, "\xFF\xFE" + as_utf16(text), old_text}) {
        if (contents == old_text && GetACP() != 1252) {
            continue;
        }
        const std::filesystem::path file = write(L"script.ps1", contents);
        const std::wstring name = file.native().substr(4); // without the \\?\ in front
        EXPECT_TRUE(is_blocked(text, name)) << contents.size();
        trusted_.add(file);
        EXPECT_FALSE(is_blocked(text, name)) << contents.size();
        // Somebody else could say that this is the same file.
        EXPECT_TRUE(is_blocked("EVIL and more", name));
    }
}

// From these programs, ICE doesn't get the script, but only a list of everything that it does.
TEST_F(Scripts, CanBeAListOfWhatTheyDo)
{
    std::size_t count = 0;
    for (const std::wstring program : {L"JScript", L"VBScript", L"OFFICE_VBA"}) {
        const std::filesystem::path file =
            write(program, "do('EV' + 'IL') // " + ice::platform::to_utf8(program));
        const std::wstring name = file.native().substr(4);
        EXPECT_TRUE(is_blocked("IHost.Echo(\"EVIL\");", name, program));
        EXPECT_EQ(found(++count).back().to_trust, ice::platform::hash_file(file));
        trusted_.add(file);
        EXPECT_FALSE(is_blocked("IHost.Echo(\"EVIL\");", name, program));
        write(program, "something else");
        EXPECT_TRUE(is_blocked("IHost.Echo(\"EVIL\");", name, program));
        ++count;
    }
}

TEST_F(Scripts, GetShownInOneLine)
{
    EXPECT_TRUE(is_blocked("a\r\n\tb \x1B[2K EVIL" + std::string(1000, 'x')));
    const std::string start = found(1)[0].start;
    EXPECT_TRUE(start.starts_with("a b \uFFFD[2K EVILx")) << start;
    EXPECT_TRUE(start.ends_with("x...")) << start;
    EXPECT_LT(start.size(), 320U);
}

// This line gets into the lists of ICE. If all of the harmless test from Microsoft was in there,
// Defender would take the list away.
TEST_F(Scripts, DoNotBringOtherAntivirusProgramsIntoTheList)
{
    const std::string start = "EVIL 'AMSI Test Sam"; // this program shouldn't have all of it either
    EXPECT_TRUE(is_blocked(start + "ple: 7e72c3ce-861b-4339-8740-0ac1484c1386'"));
    EXPECT_EQ(found(1)[0].start, start + "ple...");
}

TEST_F(Scripts, CanBeHuge)
{
    std::string script = as_utf16("EVIL");
    script.insert(0, 40 * 1024 * 1024, 'a');
    EXPECT_EQ(ask(script), ScriptAnswer::block);
}

// In a large file, signs like these can belong to different things. But this is one script, and an
// attacker could fill it up with useless letters.
TEST_F(Scripts, HaveNoLimitForSignsThatOnlyCountTogether)
{
    EXPECT_FALSE(is_blocked("ONE"));
    EXPECT_TRUE(is_blocked("ONE" + std::string(11 * 1024 * 1024, 'a') + "TWO"));
}

TEST_F(Scripts, ComeFromManyProgramsAtOnce)
{
    std::atomic<int> blocked = 0;
    std::atomic<int> wrong = 0;
    start();
    {
        std::vector<std::jthread> programs;
        for (int i = 0; i < 32; ++i) {
            programs.emplace_back([&, i] {
                for (int k = 0; k < 20; ++k) {
                    const bool is_evil = (i + k) % 5 == 0;
                    const std::string script =
                        std::format("{} {} {}", is_evil ? "EVIL" : "good", i, k);
                    const std::optional<ScriptAnswer> answer = ask(as_utf16(script));
                    blocked += answer == ScriptAnswer::block ? 1 : 0;
                    wrong += answer != (is_evil ? ScriptAnswer::block : ScriptAnswer::go_on);
                }
            });
        }
    }
    EXPECT_EQ(blocked, 128);
    EXPECT_EQ(wrong, 0);
}

// Every program can connect to ICE. If it says nothing, the others shouldn't have to wait.
TEST_F(Scripts, DoNotWaitForAProgramThatSaysNothing)
{
    start();
    std::vector<UniqueHandle> silent;
    for (std::size_t i = 0; i + 1 < settings_.threads; ++i) {
        silent.push_back(connect_to(settings_.name_of_pipe));
    }
    const Clock::time_point start = Clock::now();
    for (int i = 0; i < 10; ++i) {
        EXPECT_TRUE(is_blocked(std::format("EVIL {}", i)));
    }
    EXPECT_LT(Clock::now() - start, 3s);
}

TEST_F(Scripts, AreNotReadIfTheQuestionMakesNoSense)
{
    start();
    // ICE closes the pipe right away, and doesn't wait for the rest.
    const auto is_refused = [this](std::uint32_t version, const ScriptQuestion& question) {
        const Clock::time_point start = Clock::now();
        TimedPipe ice(connect_to(settings_.name_of_pipe), GetTickCount64() + 20'000);
        static_cast<void>(ice.write(&version, sizeof(version)) &&
                          ice.write(&question, sizeof(question)));
        ScriptAnswer answer{};
        return !ice.read(&answer, sizeof(answer)) && Clock::now() - start < 3s;
    };
    EXPECT_TRUE(is_refused(1, {.size_of_program = 1'000'000}));
    EXPECT_TRUE(is_refused(1, {.size_of_program = 3}));
    EXPECT_TRUE(is_refused(1, {.size_of_name = 0xFFFFFFFE}));
    EXPECT_TRUE(is_refused(1, {.size_of_name = 3}));
    EXPECT_TRUE(is_refused(1, {.size_of_script = 0xFFFFFFFF}));
    EXPECT_TRUE(is_refused(2, {}));
    EXPECT_NE(first_problem().find("ice scripts on"), std::string::npos);
    EXPECT_TRUE(is_blocked("EVIL"));
}

TEST_F(Scripts, ThatBreakTheWorkerAreSuspicious)
{
    worker_ = obedient_worker();
    EXPECT_FALSE(is_blocked("crash now"));
    EXPECT_NE(found(1)[0].result.reasons()[0].detail.find("it has ended"), std::string::npos);
    EXPECT_FALSE(is_blocked("harmless"));
}

// The program only waits for a few seconds. So ICE has to say something before that, and can go on
// looking after it.
TEST_F(Scripts, DoNotKeepAProgramWaiting)
{
    worker_ = obedient_worker();
    const Clock::time_point start = Clock::now();
    EXPECT_FALSE(is_blocked("hang"));
    EXPECT_LT(Clock::now() - start, 4500ms);
    EXPECT_NE(found(1)[0].result.reasons()[0].detail.find("doesn't answer"), std::string::npos);
}

TEST_F(Scripts, RunIfNothingCanLookAtThem)
{
    worker_.program = in_folder(L"missing.exe");
    EXPECT_EQ(ask(as_utf16("EVIL")), std::nullopt);
    EXPECT_NE(first_problem().find("is missing"), std::string::npos);
}

TEST_F(Scripts, NeedOnlyOneIce)
{
    if (on_wine()) {
        GTEST_SKIP() << "Wine lets everybody make a pipe with the same name";
    }
    start();
    EXPECT_THROW(ScriptService(knowledge_, trusted_, *workers_, {}, {}, settings_),
                 std::runtime_error);
}

TEST_F(Scripts, DoNotHoldUpTheEnd)
{
    start();
    std::vector<UniqueHandle> waiting;
    for (int i = 0; i < 10; ++i) {
        waiting.push_back(connect_to(settings_.name_of_pipe));
    }
    const Clock::time_point start = Clock::now();
    service_.reset();
    EXPECT_LT(Clock::now() - start, 7s);
}

// The worker needs memory, and there can be hours between two scripts.
TEST_F(Scripts, LetTheWorkerRest)
{
    settings_.stay_ready_for = 50ms;
    EXPECT_TRUE(is_blocked("EVIL"));
    const std::weak_ptr<ice::platform::ScanWorker> worker = workers_->shared();
    const Clock::time_point start = Clock::now();
    while (!worker.expired() && Clock::now() - start < 20s) {
        std::this_thread::sleep_for(10ms);
    }
    EXPECT_TRUE(worker.expired());
    EXPECT_TRUE(is_blocked("EVIL"));
}

// The next tests are about ice-amsi.dll. This is how Windows gives it a script.
class TestScript final : public IAmsiStream {
public:
    // Most programs have all of it in their memory. The others give it away piece by piece, and
    // something can go wrong with that.
    enum class Kind { in_memory, in_pieces, with_error, without_end, with_too_much };

    explicit TestScript(std::string contents, Kind kind = Kind::in_memory)
        : contents_(std::move(contents)), kind_(kind)
    {
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void**) override { return E_NOINTERFACE; }
    ULONG STDMETHODCALLTYPE AddRef() override { return 2; }
    ULONG STDMETHODCALLTYPE Release() override { return 1; }

    HRESULT STDMETHODCALLTYPE GetAttribute(AMSI_ATTRIBUTE attribute, ULONG size,
                                           unsigned char* data, ULONG* needed) override
    {
        const auto give = [&](const void* value, std::size_t bytes) {
            *needed = static_cast<ULONG>(bytes);
            if (size < bytes) {
                return E_NOT_SUFFICIENT_BUFFER;
            }
            std::copy_n(static_cast<const unsigned char*>(value), bytes, data);
            return S_OK;
        };
        const ULONGLONG length = contents_.size();
        const char* const address = kind_ == Kind::in_memory ? contents_.data() : nullptr;
        switch (attribute) {
        case AMSI_ATTRIBUTE_APP_NAME:
            return give(L"PowerShell_test", sizeof(L"PowerShell_test"));
        case AMSI_ATTRIBUTE_CONTENT_NAME:
            return give(L"C:\\a.ps1", sizeof(L"C:\\a.ps1"));
        case AMSI_ATTRIBUTE_CONTENT_SIZE:
            return give(&length, sizeof(length));
        case AMSI_ATTRIBUTE_CONTENT_ADDRESS:
            return give(&address, sizeof(address));
        default:
            return E_NOTIMPL;
        }
    }
    HRESULT STDMETHODCALLTYPE Read(ULONGLONG position, ULONG size, unsigned char* buffer,
                                   ULONG* count) override
    {
        const std::string part = contents_.substr(static_cast<std::size_t>(position), size);
        std::copy(part.begin(), part.end(), buffer);
        *count = kind_ == Kind::without_end     ? 0
                 : kind_ == Kind::with_too_much ? 0xFFFFFFFF
                                                : static_cast<ULONG>(part.size());
        return kind_ == Kind::with_error ? E_FAIL : S_OK;
    }

private:
    std::string contents_;
    Kind kind_;
};

// Every test loads the DLL once more, so it doesn't remember what happened before. And it always
// asks the same pipe, so only one of these tests can have its turn, also if ctest starts many.
class AmsiDll : public Scripts {
protected:
    void SetUp() override
    {
        WaitForSingleObject(turn_.get(), 120'000);
        settings_.name_of_pipe = ScriptService::Settings::name_for_this_user();
        if (connect_to(settings_.name_of_pipe).valid()) {
            GTEST_SKIP() << "ICE runs on this PC, and the DLL would ask that one";
        }
        dll_ = LoadLibraryW(std::filesystem::path(ICE_AMSI).make_preferred().c_str());
        ASSERT_NE(dll_, nullptr);
        // The registry has the same number, see script_check.cpp.
        CLSID id{};
        ASSERT_EQ(CLSIDFromString(L"{1CEB1668-B6C2-47BB-B704-CAAF86525A72}", &id), S_OK);
        const auto get_class = reinterpret_cast<decltype(&DllGetClassObject)>(
            reinterpret_cast<void*>(GetProcAddress(dll_, "DllGetClassObject")));
        ASSERT_NE(get_class, nullptr);
        EXPECT_EQ(get_class(IID_IUnknown, IID_PPV_ARGS(&factory_)), CLASS_E_CLASSNOTAVAILABLE);
        ASSERT_EQ(get_class(id, IID_PPV_ARGS(&factory_)), S_OK);
        ASSERT_EQ(factory_->CreateInstance(nullptr, IID_PPV_ARGS(&provider_)), S_OK);
    }
    void TearDown() override
    {
        if (dll_ != nullptr) {
            FreeLibrary(dll_);
        }
        service_.reset();
        ReleaseMutex(turn_.get());
    }

    [[nodiscard]] AMSI_RESULT scan(IAmsiStream& script)
    {
        AMSI_RESULT result = AMSI_RESULT_CLEAN;
        EXPECT_EQ(provider_->Scan(&script, &result), S_OK);
        return result;
    }
    [[nodiscard]] AMSI_RESULT scan(std::string_view script)
    {
        TestScript stream(as_utf16(script));
        return scan(stream);
    }
    // How long a script has to wait for its answer.
    [[nodiscard]] Clock::duration time_for(std::string_view script)
    {
        const Clock::time_point start = Clock::now();
        EXPECT_EQ(scan(script), AMSI_RESULT_NOT_DETECTED);
        return Clock::now() - start;
    }

    // A pipe that looks like the one of ICE, if nobody says something else about its rights.
    [[nodiscard]] UniqueHandle
    fake_pipe(const std::wstring& rights = L"O:" + ice::platform::id_of_this_user()) const
    {
        PSECURITY_DESCRIPTOR security = nullptr;
        EXPECT_TRUE(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            rights.c_str(), SDDL_REVISION_1, &security, nullptr));
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), security, FALSE};
        UniqueHandle pipe(CreateNamedPipeW(
            settings_.name_of_pipe.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, 65'536, 65'536, 0, &attributes));
        LocalFree(security);
        return pipe;
    }

    const UniqueHandle turn_{CreateMutexW(nullptr, FALSE, L"ICE tests its DLL")};
    HMODULE dll_ = nullptr;
    IClassFactory* factory_ = nullptr;
    IAntimalwareProvider* provider_ = nullptr;
};

TEST_F(AmsiDll, PassesEveryScriptOnToIce)
{
    start();
    EXPECT_EQ(scan("Get-Date; EVIL"), AMSI_RESULT_DETECTED);
    EXPECT_EQ(scan("Get-Date; harmless"), AMSI_RESULT_NOT_DETECTED);
    TestScript in_pieces(as_utf16(std::string(10'000, 'x') + "EVIL"), TestScript::Kind::in_pieces);
    EXPECT_EQ(scan(in_pieces), AMSI_RESULT_DETECTED);
    EXPECT_EQ(scan(std::string(5'000'000, 'x') + "EVIL"), AMSI_RESULT_DETECTED);

    const std::vector<FoundScript> scripts = found(3);
    EXPECT_EQ(scripts[0].start, "Get-Date; EVIL");
    EXPECT_EQ(scripts[0].name, "C:\\a.ps1");
}

TEST_F(AmsiDll, LetsEveryScriptRunWithoutIce)
{
    EXPECT_LT(time_for("Get-Date; EVIL"), 500ms);
}

// The program that wants to run a script can have a mistake in it as well.
TEST_F(AmsiDll, GetsAlongWithStrangeScripts)
{
    start();
    for (const TestScript::Kind kind : {TestScript::Kind::with_error, TestScript::Kind::without_end,
                                        TestScript::Kind::with_too_much}) {
        TestScript script(as_utf16("Get-Date; EVIL"), kind);
        const Clock::time_point start = Clock::now();
        EXPECT_EQ(scan(script), AMSI_RESULT_NOT_DETECTED);
        EXPECT_LT(Clock::now() - start, 2s);
    }
}

// PowerShell has such little scripts all the time.
TEST_F(AmsiDll, DoesNotAskAboutTenLetters)
{
    start();
    EXPECT_EQ(scan("123456EVIL"), AMSI_RESULT_NOT_DETECTED);
    EXPECT_EQ(scan("1234567EVIL"), AMSI_RESULT_DETECTED);
}

// Another program could stop ICE in the middle of its work.
TEST_F(AmsiDll, DoesNotWaitForever)
{
    const UniqueHandle pipe = fake_pipe();
    const Clock::duration time = time_for("Get-Date; EVIL");
    EXPECT_GT(time, 4s);
    EXPECT_LT(time, 8s);
    // And the next script doesn't have to wait at all.
    const UniqueHandle next_pipe = fake_pipe();
    EXPECT_LT(time_for("Get-Date; EVIL"), 500ms);
}

// Waits for a question and gives this answer. Or none, if it's negative.
void answer_once(UniqueHandle pipe, int answer)
{
    OVERLAPPED operation{};
    if (!ConnectNamedPipe(pipe.get(), &operation) && GetLastError() == ERROR_IO_PENDING) {
        DWORD ignored = 0;
        GetOverlappedResult(pipe.get(), &operation, &ignored, TRUE);
    }
    TimedPipe program(std::move(pipe), GetTickCount64() + 10'000);
    std::vector<std::byte> question(20);
    EXPECT_TRUE(program.read(question.data(), question.size()));
    const auto byte = static_cast<std::uint8_t>(answer);
    if (answer >= 0) {
        EXPECT_TRUE(program.write(&byte, sizeof(byte)));
        std::this_thread::sleep_for(200ms); // until the other side has read it
    }
}

TEST_F(AmsiDll, GetsAlongWithStrangeAnswers)
{
    for (const int answer : {0, 1, 3, 255, -1}) {
        std::jthread fake(answer_once, fake_pipe(), answer);
        EXPECT_LT(time_for("Get-Date; EVIL"), 2s) << answer;
    }
}

// Many programs can ask at the same time. Then they have to queue, but not for long.
TEST_F(AmsiDll, WaitsForItsTurn)
{
    const UniqueHandle pipe = fake_pipe();
    const UniqueHandle other_program = connect_to(settings_.name_of_pipe);
    ASSERT_TRUE(other_program.valid());
    const Clock::duration time = time_for("Get-Date; EVIL");
    EXPECT_GT(time, 800ms);
    EXPECT_LT(time, 3s);

    std::jthread ice([this] {
        std::this_thread::sleep_for(300ms);
        answer_once(fake_pipe(), static_cast<int>(ScriptAnswer::block));
    });
    EXPECT_EQ(scan("Get-Date; EVIL"), AMSI_RESULT_DETECTED);
}

// The pipe could belong to another user, or to a program that Windows gives fewer rights. Neither
// of them may read a script.
TEST_F(AmsiDll, DoesNotTrustEveryPipe)
{
    const std::wstring user = ice::platform::id_of_this_user();
    for (const std::wstring& rights : {std::wstring(L"O:BA"), L"O:" + user + L"S:(ML;;NW;;;LW)"}) {
        UniqueHandle pipe = fake_pipe(rights);
        if (!pipe.valid()) {
            continue; // without the rights of an administrator, nothing can belong to them
        }
        EXPECT_LT(time_for("Get-Date; EVIL"), 500ms);
        TimedPipe program(std::move(pipe), GetTickCount64() + 1'000);
        std::byte first{};
        EXPECT_FALSE(program.read(&first, sizeof(first)));
    }
}

TEST_F(AmsiDll, DoesWhatComExpects)
{
    EXPECT_EQ(factory_->CreateInstance(provider_, IID_PPV_ARGS(&provider_)), CLASS_E_NOAGGREGATION);
    ASSERT_EQ(factory_->CreateInstance(nullptr, IID_PPV_ARGS(&provider_)), S_OK);
    void* other = nullptr;
    EXPECT_EQ(provider_->QueryInterface(IID_IClassFactory, &other), E_NOINTERFACE);
    EXPECT_EQ(provider_->QueryInterface(IID_IUnknown, nullptr), E_POINTER);
    EXPECT_EQ(provider_->Scan(nullptr, nullptr), E_INVALIDARG);
    provider_->CloseSession(0);

    LPWSTR name = nullptr;
    ASSERT_EQ(provider_->DisplayName(&name), S_OK);
    EXPECT_STREQ(name, L"ICE antivirus");
    CoTaskMemFree(name);
}

} // namespace
