// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_scan.h"

#include "ice/contents.h"
#include "ice/learned_model.h"
#include "ice/program_reader.h"
#include "ice/score.h"
#include "ice/signs.h"

#include "ice/platform/background.h"
#include "ice/platform/file_hash.h"
#include "ice/platform/file_type.h"
#include "ice/platform/windows_error.h"

#include "small_program.h"
#include "temp_folder.h"
#include "test_program.h"
#include "test_shortcut.h"
#include "worker_settings.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using ice::Verdict;
using ice::platform::FileScanner;

// A program for .NET. The learned model doesn't know those, so this always gets the same points:
// 60, because it doesn't say where its debug information is, and 40 more if it looks random.
std::string dotnet_program(bool is_random)
{
    constexpr std::size_t size_of_header = 72;
    std::string code = to_bytes_of(size_of_header, 4);
    code.resize(100'000);
    if (is_random) {
        std::mt19937 random(1);
        std::generate(code.begin() + size_of_header, code.end(),
                      [&random] { return static_cast<char>(random()); });
    }
    TestProgram program;
    program.sections = {{".text", code, TestProgram::can_run}};
    std::string bytes = program.build();
    put(bytes, program.directory(14), 0x1000, 4);
    put(bytes, program.directory(14) + 4, size_of_header, 4);
    return bytes;
}

std::string text_of(const TestShortcut& shortcut)
{
    const std::vector<std::uint8_t> bytes = shortcut.build();
    return {bytes.begin(), bytes.end()};
}

class ScanFile : public TempFolder {
protected:
    ScanFile()
    {
        // Pretend that a file with the text "abc" is malware.
        knowledge_.malware.emplace_back(
            "test list",
            std::vector{ice::start_of(ice::platform::hash_file(write(L"abc.txt", "abc")))});
        use(worker_with_rules());
    }

    void use(ice::platform::WorkerSettings settings)
    {
        workers_.emplace(std::move(settings));
        keep_it_running_ = workers_->shared();
    }
    void use_rules(std::string rules) { use(worker_with_rules(std::move(rules))); }

    [[nodiscard]] ice::ScanResult scan(const std::filesystem::path& path)
    {
        return FileScanner(knowledge_, *workers_).scan(path);
    }

    ice::Knowledge knowledge_;
    std::optional<ice::platform::ScanWorkers> workers_;
    std::shared_ptr<ice::platform::ScanWorker> keep_it_running_;
};

TEST_F(ScanFile, RecognisesMalwareUnderAnotherName)
{
    const ice::ScanResult result = scan(write(L"holiday.jpg", "abc"));

    EXPECT_EQ(result.verdict(), Verdict::malicious);
    ASSERT_EQ(result.reasons().size(), 1U);
    EXPECT_EQ(result.reasons()[0].detail, "found on the list: test list");
}

// Attackers use files from Windows too, so those end up on lists of malware.
TEST_F(ScanFile, DismissesAGenuineWindowsFile)
{
    if (on_wine()) {
        GTEST_SKIP() << "only real Windows has signed system files";
    }
    std::array<wchar_t, MAX_PATH> system{};
    ASSERT_NE(GetSystemDirectoryW(system.data(), static_cast<UINT>(system.size())), 0U);
    const std::filesystem::path path = std::wstring(system.data()) + L"\\cryptext.dll";
    knowledge_.malware.emplace_back("a wrong list",
                                    std::vector{ice::start_of(ice::platform::hash_file(path))});

    const ice::ScanResult result = scan(path);

    EXPECT_EQ(result.verdict(), Verdict::clean);
    EXPECT_NE(result.dismissed_because().find("part of Windows"), std::string::npos);
    EXPECT_EQ(result.reasons().size(), 1U);
}

// The weakness of a hash scanner, and the reason for stage 2.
TEST_F(ScanFile, MissesMalwareWhenOneByteChanges)
{
    EXPECT_EQ(scan(write(L"abd.txt", "abd")).verdict(), Verdict::clean);
}

TEST_F(ScanFile, DoesNotCallAnUnreadableFileClean)
{
    const ice::ScanResult result = scan(in_folder(L"missing.txt"));

    EXPECT_EQ(result.verdict(), Verdict::error);
    ASSERT_EQ(result.reasons().size(), 1U);
}

// With Defender on the same PC, Windows refuses to open the files that Defender knows.
// That's the best reason of all to report them.
TEST(ResultWithoutContents, IsMaliciousIfAnotherAntivirusBlocksTheFile)
{
    for (const auto code : {static_cast<std::uint32_t>(ERROR_VIRUS_INFECTED),
                            static_cast<std::uint32_t>(ERROR_VIRUS_DELETED)}) {
        const ice::ScanResult result =
            ice::platform::result_without_contents({"can't open shell.php", code});

        EXPECT_EQ(result.verdict(), Verdict::malicious);
        EXPECT_FALSE(result.sha256().has_value());
        ASSERT_EQ(result.reasons().size(), 1U);
        EXPECT_EQ(result.reasons()[0].source, "another antivirus");
    }

    const ice::ScanResult in_use =
        ice::platform::result_without_contents({"can't open log.txt", ERROR_SHARING_VIOLATION});
    EXPECT_EQ(in_use.verdict(), Verdict::error);
    EXPECT_TRUE(in_use.reasons()[0].detail.starts_with("can't open log.txt: "));
}

TEST_F(ScanFile, GivesUpOnAFileThatIsTooLarge)
{
    const std::filesystem::path path = write(L"ten.txt", "0123456789");

    EXPECT_EQ(FileScanner(knowledge_, *workers_).scan(path, 10).value().verdict(), Verdict::clean);
    EXPECT_FALSE(FileScanner(knowledge_, *workers_).scan(path, 9).has_value());
}

// Both look at the same contents, because the file is only read once.
TEST_F(ScanFile, UsesListsAndRules)
{
    use_rules("rule starts_with_a { strings: $a = \"a\" condition: $a at 0 }");

    const ice::ScanResult both = scan(in_folder(L"abc.txt"));
    EXPECT_EQ(both.verdict(), Verdict::malicious);
    EXPECT_EQ(both.reasons().size(), 2U);

    const ice::ScanResult rule = scan(write(L"other.txt", "another file"));
    EXPECT_EQ(rule.verdict(), Verdict::suspicious);
    ASSERT_EQ(rule.reasons().size(), 1U);
    EXPECT_EQ(rule.reasons()[0].detail, "starts_with_a");
}

// ICE reads files in blocks of 1 MiB. A string can start in one block and end in
// the next one.
TEST_F(ScanFile, FindsAStringBetweenTwoBlocks)
{
    use_rules("rule marker { strings: $m = \"find me\" condition: #m == 1 }");

    for (std::size_t before = 1024 * 1024 - 8; before <= 1024 * 1024 + 1; ++before) {
        const std::string text = std::string(before, '.') + "find me" + std::string(100, '.');
        EXPECT_EQ(scan(write(L"large.bin", text)).verdict(), Verdict::suspicious) << before;
    }
    EXPECT_EQ(scan(write(L"large.bin", std::string(1024 * 1024 + 50, '.'))).verdict(),
              Verdict::clean);
}

// The simplest way to hide something from an antivirus: make the file huge, because many of
// them only look at the first megabytes. ICE has no such limit.
TEST_F(ScanFile, FindsSomethingInABlownUpFile)
{
    use_rules("rule marker { strings: $m = \"find me\" condition: $m }");
    constexpr std::uintmax_t huge = 200 * 1024 * 1024;

    const std::filesystem::path at_the_start = write(L"1.bin", "find me");
    resize(at_the_start, huge);
    EXPECT_EQ(scan(at_the_start).verdict(), Verdict::suspicious);

    const std::filesystem::path at_the_end = write(L"2.bin", "");
    resize(at_the_end, huge);
    EXPECT_EQ(scan(at_the_end).verdict(), Verdict::clean);
    std::ofstream(at_the_end, std::ios::binary | std::ios::app) << "find me";
    EXPECT_EQ(scan(at_the_end).verdict(), Verdict::suspicious);
}

// Some signs only mean something together. But the disk of a virtual machine has thousands of files
// in it, and there is always one with the first sign and another one with the second.
TEST_F(ScanFile, DoesNotPutPiecesOfALargeFileTogether)
{
    use_rules(R"(rule both { meta: ice_in_large_files = "clean"
                             strings: $a = "first" $b = "second" condition: all of them }
                 rule marker { strings: $m = "find me" condition: $m })");
    const std::filesystem::path file = write(L"disk.img", "first");
    const auto fill_up = [&file](std::size_t size, std::string_view end) {
        resize(file, size - end.size());
        std::ofstream(file, std::ios::binary | std::ios::app) << end;
    };
    constexpr std::size_t largest = 10 * 1024 * 1024;
    fill_up(largest, "second");
    EXPECT_EQ(scan(file).verdict(), Verdict::suspicious);
    fill_up(largest + 1, "second");
    EXPECT_EQ(scan(file).verdict(), Verdict::clean);
    fill_up(largest + 100, "find me"); // this one is clear
    EXPECT_EQ(scan(file).verdict(), Verdict::suspicious);
}

// No rule is needed for this, because ICE looks at what a file is and compares it with the name.
TEST_F(ScanFile, FindsAProgramWithAMisleadingName)
{
    EXPECT_EQ(scan(write(L"setup.exe", small_program())).verdict(), Verdict::clean);
    EXPECT_EQ(scan(write(L"holiday.png", "\x89PNG\r\n\x1A\n")).verdict(), Verdict::clean);

    for (const wchar_t* const name :
         {L"holiday.jpg", L"invoice.pdf.exe", L"photo_\u202Egpj.exe", L"r\u00E4kning.pdf.scr"}) {
        const std::filesystem::path path = write(name, small_program());
        const ice::ScanResult result = scan(path);
        EXPECT_EQ(result.verdict(), Verdict::suspicious) << path;
        ASSERT_EQ(result.reasons().size(), 1U) << path;
        EXPECT_TRUE(result.reasons()[0].detail.ends_with("(misleading_name)")) << path;
    }

    // Attackers also use copies of programs that come with Windows. Those are genuine, but the
    // name isn't.
    std::array<wchar_t, MAX_PATH> system{};
    ASSERT_NE(GetSystemDirectoryW(system.data(), static_cast<UINT>(system.size())), 0U);
    std::filesystem::copy_file(std::wstring(system.data()) + L"\\cmd.exe",
                               in_folder(L"report.docx.exe"));
    EXPECT_EQ(scan(in_folder(L"report.docx.exe")).verdict(), Verdict::suspicious);

    // As always, the user has the last word.
    knowledge_.trusted = ice::HashList(
        "trusted", {ice::start_of(ice::platform::hash_file(in_folder(L"holiday.jpg")))});
    EXPECT_EQ(scan(in_folder(L"holiday.jpg")).verdict(), Verdict::clean);
}

TEST_F(ScanFile, KnowsWhereCommandsAreOnlyWords)
{
    use_rules(R"(rule a { meta: ice_about = "scripts"
                          strings: $a = "start evil" condition: $a })");
    EXPECT_TRUE(scan(write(L"notes.txt", "start evil")).reasons().at(0).is_about_scripts);

    // A document like that can have macros in it.
    const std::string old_word("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8);
    const ice::ScanResult result = scan(write(L"invoice.doc", old_word + "start evil"));
    EXPECT_FALSE(result.reasons().at(0).is_about_scripts);
}

// Nobody may write to a file while ICE checks its signature. If somebody works on a write-up about
// hacking, their editor would get an error when it saves the file at that moment.
TEST_F(ScanFile, DoesNotGetInTheWayOfAnEditor)
{
    use_rules(R"(rule a { meta: ice_about = "scripts"
                          strings: $a = "start evil" condition: $a })");
    const std::filesystem::path file = write(L"notes.md", "start evil" + std::string(50'000, 'x'));
    std::atomic<bool> is_over = false;
    std::atomic<int> errors = 0;
    {
        const std::jthread editor([&] {
            while (!is_over) {
                const HANDLE handle = CreateFileW(file.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                                                  nullptr, OPEN_EXISTING, 0, nullptr);
                errors += handle == INVALID_HANDLE_VALUE ? 1 : 0;
                CloseHandle(handle);
                std::this_thread::sleep_for(std::chrono::microseconds(50));
            }
        });
        for (int i = 0; i < 50; ++i) {
            EXPECT_EQ(scan(file).verdict(), Verdict::suspicious);
        }
        is_over = true;
    }
    EXPECT_EQ(errors, 0);
}

// Malware can be nothing but a command in the registry. The same rules apply there.
TEST_F(ScanFile, ChecksATextWithoutAFile)
{
    use_rules(R"(rule a { strings: $a = "start evil" condition: $a }
                 rule b { strings: $b = "start evil" condition: $b at 0 })");
    FileScanner scanner(knowledge_, *workers_);
    EXPECT_EQ(scanner.check_text("cmd /c start evil").size(), 1U);
    EXPECT_EQ(scanner.check_text("start evil").size(), 2U);
    EXPECT_TRUE(scanner.check_text("cmd /c start good").empty());
    EXPECT_TRUE(scanner.check_text("").empty());

    // It doesn't matter what came before.
    EXPECT_EQ(scanner.scan(write(L"a.txt", "start evil")).reasons().size(), 2U);
    EXPECT_EQ(scanner.check_text("start evil").size(), 2U);
}

// A shortcut is a command in a file. Attackers send them in ZIP files, and call them a document.
TEST_F(ScanFile, KnowsWhatAShortcutStarts)
{
    const TestShortcut harmless{.folders = {u"C:\\", u"App", u"app.exe"}, .arguments = u"-one"};
    const ice::platform::FileDetails details =
        FileScanner(knowledge_, *workers_).inspect(write(L"app.lnk", text_of(harmless)));
    EXPECT_EQ(details.type, ice::FileType::shortcut);
    EXPECT_EQ(details.result.verdict(), Verdict::clean);
    ASSERT_TRUE(details.shortcut.has_value());
    EXPECT_EQ(details.shortcut->targets, std::vector<std::string>{"C:\\App\\app.exe"});
    EXPECT_EQ(details.shortcut->arguments, "-one");

    const TestShortcut with_script{.arguments = u"/i:C:\\a.txt scrobj.dll",
                                   .target_with_variables = u"%windir%\\System32\\regsvr32.exe"};
    const ice::ScanResult result = scan(write(L"b.lnk", text_of(with_script)));
    EXPECT_EQ(result.verdict(), Verdict::suspicious);
    ASSERT_EQ(result.reasons().size(), 1U);
    EXPECT_EQ(result.reasons()[0].detail,
              "it runs a script that looks like something else (disguised_script)");

    const TestShortcut console{.local_path = "C:\\Windows\\System32\\cmd.exe"};
    EXPECT_EQ(scan(write(L"console.lnk", text_of(console))).verdict(), Verdict::clean);
    EXPECT_EQ(scan(write(L"invoice.pdf.lnk", text_of(console))).verdict(), Verdict::suspicious);

    // Windows can't open this one, and that's no reason for a warning.
    EXPECT_EQ(scan(write(L"cut.lnk", text_of(harmless).substr(0, 60))).verdict(), Verdict::clean);
}

TEST_F(ScanFile, KnowsWhatAFileReallyIs)
{
    EXPECT_EQ(ice::platform::type_of_file(ice::platform::path_of_this_program()),
              ice::FileType::windows_program);
    EXPECT_EQ(ice::platform::type_of_file(write(L"program.txt", small_program())),
              ice::FileType::windows_program);
    EXPECT_EQ(ice::platform::type_of_file(write(L"text.exe", "a text")), ice::FileType::unknown);
    EXPECT_EQ(ice::platform::type_of_file(write(L"empty.pdf", "")), ice::FileType::unknown);
    EXPECT_THROW(static_cast<void>(ice::platform::type_of_file(in_folder(L"missing.txt"))),
                 ice::platform::WindowsError);
}

// The start of a disk that VirtualBox has made, with something on it that a rule finds.
std::string virtual_disk()
{
    std::string start = "<<< Oracle VM VirtualBox Disk Image >>>\n";
    start.resize(64);
    return start + "\x7F\x10\xDA\xBE" + "find me";
}

// What is on such a disk can only run inside the virtual machine.
TEST_F(ScanFile, LeavesOutTheRulesForALargeVirtualDisk)
{
    use_rules("rule marker { strings: $m = \"find me\" condition: $m }");
    const std::filesystem::path disk = write(L"kali.vdi", virtual_disk());
    EXPECT_EQ(scan(disk).verdict(), Verdict::suspicious); // it isn't large

    resize(disk, 65 * 1024 * 1024);
    const ice::ScanResult result = scan(disk);
    EXPECT_EQ(result.verdict(), Verdict::clean);
    EXPECT_TRUE(result.rules_left_out());
    EXPECT_TRUE(result.sha256().has_value());

    // The lists still count.
    knowledge_.malware.emplace_back("a list", std::vector{ice::start_of(*result.sha256())});
    EXPECT_EQ(scan(disk).verdict(), Verdict::malicious);

    // Both the name and the contents have to fit.
    const std::filesystem::path page = in_folder(L"kali.php");
    std::filesystem::rename(disk, page);
    EXPECT_EQ(scan(page).reasons().size(), 2U);
    EXPECT_FALSE(scan(page).rules_left_out());
}

class ScanInSteps : public ScanFile {
protected:
    // Calls `between` after every step that wasn't the last one.
    template <typename Between>
    [[nodiscard]] ice::ScanResult scan_in_steps(const std::filesystem::path& path, Between between)
    {
        FileScanner scanner(knowledge_, *workers_);
        scanner.start(path);
        while (true) {
            if (std::optional<ice::ScanResult> result = scanner.go_on()) {
                return *std::move(result);
            }
            between();
        }
    }
};

TEST_F(ScanInSteps, SaysTheSameAsAnyOtherScan)
{
    use_rules("rule marker { strings: $m = \"find me\" condition: $m }");
    constexpr std::size_t step = 8 * 1024 * 1024;

    for (const std::size_t size :
         {std::size_t{0}, std::size_t{1}, step - 1, step, step + 1, 2 * step, 9 * step + 12345}) {
        std::string text(size, '.');
        for (std::size_t place = step - 4; place + 7 <= size; place += step) {
            text.replace(place, 7, "find me"); // in two steps
        }
        const std::filesystem::path path = write(L"file.bin", text);

        int steps = 1;
        const ice::ScanResult result = scan_in_steps(path, [&steps] { ++steps; });
        EXPECT_EQ(result.sha256(), ice::platform::hash_file(path)) << size;
        EXPECT_EQ(result.verdict(), scan(path).verdict()) << size;
        EXPECT_EQ(result.verdict(), size > step + 1 ? Verdict::suspicious : Verdict::clean) << size;
        EXPECT_EQ(steps, size / step + 1) << size;
    }
}

TEST_F(ScanInSteps, LooksIntoProgramsToo)
{
    const std::filesystem::path path =
        write(L"large.exe", dotnet_program(true) + std::string(20 * 1024 * 1024, '.'));
    EXPECT_EQ(scan_in_steps(path, [] {}).verdict(), Verdict::suspicious);
}

TEST_F(ScanInSteps, NoticesAnotherFileInTheSamePlace)
{
    const std::filesystem::path path = write(L"file.bin", std::string(20 * 1024 * 1024, '.'));
    const std::filesystem::path other = write(L"other.bin", std::string(20 * 1024 * 1024, ':'));
    const ice::ScanResult result = scan_in_steps(path, [&path, &other] {
        std::filesystem::remove(path);
        MoveFileW(other.c_str(), path.c_str());
    });

    EXPECT_EQ(result.verdict(), Verdict::error);
    EXPECT_FALSE(result.sha256().has_value());
}

// Between two steps, other programs can do everything with the file.
TEST_F(ScanInSteps, DoesNotHoldOnToTheFile)
{
    const std::filesystem::path path = write(L"file.bin", std::string(20 * 1024 * 1024, '.'));
    const ice::ScanResult result = scan_in_steps(path, [&path] {
        const HANDLE alone = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE, 0,
                                         nullptr, OPEN_EXISTING, 0, nullptr);
        EXPECT_NE(alone, INVALID_HANDLE_VALUE);
        CloseHandle(alone);
    });
    EXPECT_EQ(result.verdict(), Verdict::clean);
}

TEST_F(ScanInSteps, SaysWhenTheFileCannotBeRead)
{
    EXPECT_EQ(scan_in_steps(in_folder(L"missing.txt"), [] {}).verdict(), Verdict::error);

    const std::filesystem::path path = write(L"file.bin", std::string(20 * 1024 * 1024, '.'));
    const ice::ScanResult result = scan_in_steps(path, [&path] { std::filesystem::remove(path); });
    EXPECT_EQ(result.verdict(), Verdict::error);
}

TEST_F(ScanFile, DoesNotCallAFileCleanWithoutTheRules)
{
    use(obedient_worker());

    const ice::ScanResult unknown = scan(write(L"unknown.txt", "problem"));
    EXPECT_EQ(unknown.verdict(), Verdict::error);
    ASSERT_EQ(unknown.reasons().size(), 1U);
    EXPECT_NE(unknown.reasons()[0].detail.find("unknown.txt: the rules didn't get through"),
              std::string::npos);

    // The list of malware still counts.
    knowledge_.malware.emplace_back("another list", std::vector{ice::start_of(*unknown.sha256())});
    EXPECT_EQ(scan(in_folder(L"unknown.txt")).verdict(), Verdict::malicious);
}

// Normal files never need that long. So this is a trick, and the user has to know about it.
TEST_F(ScanFile, ReportsAFileThatIsMadeToTakeForever)
{
    use(obedient_worker());

    const ice::ScanResult result = scan(write(L"unknown.txt", "too slow"));
    EXPECT_EQ(result.verdict(), Verdict::suspicious);
    ASSERT_EQ(result.reasons().size(), 1U);
    EXPECT_NE(result.reasons()[0].detail.find("the rules didn't get through"), std::string::npos);
    EXPECT_TRUE(result.sha256().has_value()); // so the user can trust the file
}

TEST_F(ScanFile, SaysWhatIsInsideAProgram)
{
    TestProgram program;
    program.imports = {{"KERNEL32.dll", {"ReadFile", "#17"}}};
    program.overlay = std::string(3 * 1024 * 1024, 'x'); // the worker reads this in blocks
    const std::string contents = program.build();
    const std::filesystem::path path = write(L"program.exe", contents);

    const ice::platform::FileDetails details = FileScanner(knowledge_, *workers_).inspect(path);
    // The learned model may find this strange, and the next one may not. Both are fine here.
    EXPECT_NE(details.result.verdict(), Verdict::error);
    EXPECT_EQ(details.result.sha256(), ice::platform::hash_file(path));
    EXPECT_EQ(details.type, ice::FileType::windows_program);
    EXPECT_EQ(details.size, contents.size());
    EXPECT_EQ(details.program_problem, "");
    ASSERT_TRUE(details.program.has_value());
    ASSERT_EQ(details.program->imports.size(), 1U);
    EXPECT_EQ(details.program->imports[0].functions.size(), 2U);
    EXPECT_EQ(details.program->overlay.size, 3U * 1024 * 1024);
}

TEST_F(ScanFile, OnlyWarnsIfThereAreEnoughSigns)
{
    EXPECT_EQ(scan(write(L"one.exe", dotnet_program(false))).verdict(), Verdict::clean);

    const std::filesystem::path path = write(L"two.exe", dotnet_program(true));
    const ice::ScanResult result = scan(path);
    EXPECT_EQ(result.verdict(), Verdict::suspicious);
    ASSERT_EQ(result.reasons().size(), 1U);
    EXPECT_EQ(result.reasons()[0].source, "score");
    EXPECT_FALSE(result.reasons()[0].more.empty());

    knowledge_.trusted = ice::HashList("trusted", {ice::start_of(ice::platform::hash_file(path))});
    EXPECT_EQ(scan(path).dismissed_because(), "you trust this file");
}

TEST_F(ScanFile, ShowsTheScoreOfEveryProgram)
{
    FileScanner scanner(knowledge_, *workers_);
    EXPECT_EQ(scanner.inspect(write(L"one.exe", dotnet_program(false))).score.points, 60);
    EXPECT_EQ(scanner.inspect(write(L"two.exe", dotnet_program(true))).score.points, 100);

    // Something else can be wrong with the file as well.
    const std::filesystem::path path = in_folder(L"one.exe");
    knowledge_.malware.emplace_back("another list",
                                    std::vector{ice::start_of(ice::platform::hash_file(path))});
    const ice::platform::FileDetails both = scanner.inspect(path);
    EXPECT_EQ(both.result.verdict(), Verdict::malicious);
    EXPECT_EQ(both.score.points, 60);
}

// The worker asks the model, and everything that it says has to get here.
TEST_F(ScanFile, AsksTheLearnedModel)
{
    TestProgram program;
    program.sections = {{"UPX0", std::string(100, 'x'), 0xE000'0000}};
    program.imports = {{"KERNEL32.dll", {"VirtualAllocEx", "WriteProcessMemory"}}};
    const std::string text = program.build();
    const std::vector<std::uint8_t> bytes(text.begin(), text.end());
    ice::MemoryContents contents(bytes);
    const ice::ProgramInfo info = read_program(contents);
    const ice::Score expected = score_of(find_signs(info), ask_model(info), {});

    const ice::Score score =
        FileScanner(knowledge_, *workers_).inspect(write(L"a.exe", text)).score;
    EXPECT_EQ(score.points, expected.points);
    ASSERT_EQ(score.parts.size(), expected.parts.size());
    for (std::size_t i = 0; i < score.parts.size(); ++i) {
        EXPECT_EQ(score.parts[i].points, expected.parts[i].points);
        EXPECT_EQ(score.parts[i].text, expected.parts[i].text);
    }
}

TEST_F(ScanFile, SaysWhyItCannotLookInside)
{
    const auto inspect = [this](const std::filesystem::path& path) {
        return FileScanner(knowledge_, *workers_).inspect(path);
    };
    const ice::platform::FileDetails damaged = inspect(write(L"a.exe", small_program()));
    EXPECT_EQ(damaged.type, ice::FileType::windows_program);
    EXPECT_FALSE(damaged.program.has_value());
    EXPECT_NE(damaged.program_problem, "");

    const ice::platform::FileDetails malware = inspect(write(L"b.exe", "abc"));
    EXPECT_EQ(malware.result.verdict(), Verdict::malicious);
    EXPECT_FALSE(malware.program.has_value());
    EXPECT_EQ(malware.program_problem, "") << "it isn't a program";

    const ice::platform::FileDetails missing = inspect(in_folder(L"missing.exe"));
    EXPECT_EQ(missing.result.verdict(), Verdict::error);
    EXPECT_FALSE(missing.program.has_value());
}

// The worker keeps what it knows about a file until the next one.
TEST_F(ScanFile, DoesNotMixUpTwoPrograms)
{
    FileScanner scanner(knowledge_, *workers_);
    const std::filesystem::path first = write(L"first.exe", dotnet_program(false));
    const std::filesystem::path second = write(L"second.txt", "no program");
    EXPECT_TRUE(scanner.inspect(first).program.has_value());
    EXPECT_FALSE(scanner.inspect(second).program.has_value());
    EXPECT_EQ(scanner.scan(first).verdict(), Verdict::clean);
    EXPECT_TRUE(scanner.inspect(first).program->is_dotnet);
}

TEST_F(ScanFile, StartsAgainForEveryFile)
{
    use_rules("rule both { strings: $a = \"one\" $b = \"two\" condition: $a and $b }");
    FileScanner scanner(knowledge_, *workers_);

    EXPECT_EQ(scanner.scan(write(L"1.txt", "one")).verdict(), Verdict::clean);
    EXPECT_EQ(scanner.scan(in_folder(L"missing.txt")).verdict(), Verdict::error);
    EXPECT_EQ(scanner.scan(write(L"2.txt", "two")).verdict(), Verdict::clean);
    EXPECT_EQ(scanner.scan(write(L"3.txt", "one two")).verdict(), Verdict::suspicious);
}

} // namespace
