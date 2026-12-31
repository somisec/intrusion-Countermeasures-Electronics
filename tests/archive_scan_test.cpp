// SPDX-License-Identifier: GPL-3.0-or-later
//
// The whole way of an archive: ICE opens it, the worker unpacks it, and ICE decides about every
// file in there.
#include "ice/platform/file_hash.h"
#include "ice/platform/file_scan.h"
#include "ice/platform/scan_worker.h"

#include "small_program.h"
#include "temp_folder.h"
#include "test_program.h"
#include "test_zip.h"
#include "worker_settings.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

using ice::ScanResult;
using ice::Verdict;
using ice::platform::FileDetails;
using ice::platform::FileScanner;
using State = ice::FileInside::State;

constexpr std::size_t megabyte = 1024 * 1024;

class ScanArchive : public TempFolder {
protected:
    ScanArchive()
    {
        // Pretend that a file with the text "abc" is malware.
        knowledge_.malware.emplace_back(
            "test list",
            std::vector{ice::start_of(ice::platform::hash_file(write(L"abc.txt", "abc")))});
        use(worker_with_rules("rule marker { strings: $m = \"find me\" condition: $m }"));
    }

    void use(ice::platform::WorkerSettings settings)
    {
        workers_.emplace(std::move(settings));
        keep_it_running_ = workers_->shared();
    }

    [[nodiscard]] ScanResult scan(const std::filesystem::path& path)
    {
        return FileScanner(knowledge_, *workers_).scan(path);
    }
    [[nodiscard]] ScanResult scan(const TestZip& archive)
    {
        return scan(write(L"test.zip", archive.build()));
    }

    static void expect_finding(const ScanResult& result, Verdict verdict, const std::string& name,
                               const std::string& detail)
    {
        EXPECT_EQ(result.verdict(), verdict);
        ASSERT_EQ(result.reasons().size(), 1U);
        EXPECT_EQ(result.reasons()[0].file_inside, name);
        EXPECT_EQ(result.reasons()[0].detail, detail);
    }

    ice::Knowledge knowledge_;
    std::optional<ice::platform::ScanWorkers> workers_;
    std::shared_ptr<ice::platform::ScanWorker> keep_it_running_;
};

TEST_F(ScanArchive, FindsMalwareFromAList)
{
    TestZip archive;
    archive.add("readme.txt", "nothing to see here");
    archive.add_deflated("tools/evil.exe", "abc");
    archive.add("last.txt", "bye");
    const ScanResult result = scan(archive);

    expect_finding(result, Verdict::malicious, "tools/evil.exe", "found on the list: test list");
    EXPECT_EQ(result.files_inside(), 3U);
    EXPECT_TRUE(result.gaps().empty());
    // The hash is the one of the archive, so nobody can swap it before it goes to quarantine.
    EXPECT_EQ(result.sha256(), ice::platform::hash_file(in_folder(L"test.zip")));
}

TEST_F(ScanArchive, UsesTheRules)
{
    TestZip inner;
    inner.add_deflated("notes.txt", "here you find me");
    TestZip archive;
    archive.add_deflated("inner.docx", inner.build());
    expect_finding(scan(archive), Verdict::suspicious, "inner.docx > notes.txt", "marker");

    // The worker unpacks a file in blocks, and a string can start in one and end in the next one.
    for (const std::size_t before : {megabyte - 3, 3 * megabyte - 4, 70 * megabyte - 5}) {
        const std::size_t copies = before / 258;
        TestDeflate data;
        data.block(TestDeflate::usual_codes).text(std::string(1 + before - copies * 258, '.'));
        for (std::size_t i = 0; i < copies; ++i) {
            data.repeat_last_byte();
        }
        TestZip large;
        large.add("large.txt", data.text("find me").end().bytes(), TestZip::deflate, before + 8);
        expect_finding(scan(large), Verdict::suspicious, "large.txt", "marker");
    }
}

// Everything that ICE says about a program doesn't depend on where it is.
TEST_F(ScanArchive, LooksIntoPrograms)
{
    // A program for .NET that looks random. The learned model has no say in this.
    TestProgram program;
    std::string code = to_bytes_of(72, 4);
    code.resize(3 * megabyte);
    std::uint32_t number = 1;
    std::generate(code.begin() + 72, code.end(), [&number] {
        number = number * 1'103'515'245 + 12'345;
        return static_cast<char>(number >> 16);
    });
    program.sections = {{".text", code, TestProgram::can_run}};
    std::string bytes = program.build();
    put(bytes, program.directory(14), 0x1000, 4);
    put(bytes, program.directory(14) + 4, 72, 4);

    const ScanResult on_disk = scan(write(L"tool.exe", bytes));
    EXPECT_EQ(on_disk.verdict(), Verdict::suspicious);
    ASSERT_EQ(on_disk.reasons().size(), 1U);
    EXPECT_EQ(on_disk.reasons()[0].source, "score");

    TestZip archive;
    archive.add("stored/tool.exe", bytes);
    archive.add_deflated("packed/tool.exe", bytes);
    const ScanResult result = scan(archive);
    EXPECT_EQ(result.verdict(), Verdict::suspicious);
    ASSERT_EQ(result.reasons().size(), 2U);
    for (const ice::Reason& reason : result.reasons()) {
        EXPECT_EQ(reason.detail, on_disk.reasons()[0].detail) << reason.file_inside;
        EXPECT_EQ(reason.more, on_disk.reasons()[0].more) << reason.file_inside;
    }
}

TEST_F(ScanArchive, KnowsNamesThatLie)
{
    TestZip archive;
    archive.add("holiday.jpg", small_program());
    archive.add("setup.exe", small_program());
    archive.add("a/invoice.pdf.exe", small_program()).own.name = "a/invoice.exe";
    archive.add("a/report.exe", small_program()).own.name = "a/report.docx.exe";
    const ScanResult result = scan(archive);

    EXPECT_EQ(result.verdict(), Verdict::suspicious);
    std::vector<std::string> names;
    for (const ice::Reason& reason : result.reasons()) {
        EXPECT_TRUE(reason.detail.ends_with("(misleading_name)")) << reason.detail;
        names.push_back(reason.file_inside);
    }
    EXPECT_EQ(names,
              (std::vector<std::string>{"holiday.jpg", "a/invoice.pdf.exe", "a/report.docx.exe"}));
}

// A program that unpacks itself is both. And everybody can put an archive behind a picture.
TEST_F(ScanArchive, FindsAnArchiveBehindSomethingElse)
{
    TestZip archive;
    archive.add_deflated("evil.txt", "abc");
    for (const std::string& start :
         {small_program(), std::string("\x89PNG\r\n\x1A\n"), std::string(2 * megabyte, 'x')}) {
        archive.before = start;
        expect_finding(scan(write(L"holiday.bin", archive.build())), Verdict::malicious, "evil.txt",
                       "found on the list: test list");
    }
}

// Some programs keep their files in a library that is called .zip.
TEST_F(ScanArchive, AcceptsAProgramThatIsAnArchiveToo)
{
    TestZip library;
    library.before = small_program();
    library.add("module.txt", "harmless");
    EXPECT_EQ(scan(write(L"library.zip", library.build())).verdict(), Verdict::clean);
    TestZip outer;
    outer.add("lib/library.zip", library.build());
    EXPECT_EQ(scan(outer).verdict(), Verdict::clean);

    outer.add("lib/other.zip", small_program());
    expect_finding(scan(outer), Verdict::suspicious, "lib/other.zip",
                   "it's a Windows program, but it has the name of an archive (misleading_name)");
}

// Explorer still unpacks what nobody has made since 1993.
TEST_F(ScanArchive, KnowsTheOldMethods)
{
    TestZip archive;
    archive.add("evil.txt", imploded("abc"), TestZip::implode, 3);
    expect_finding(scan(archive), Verdict::malicious, "evil.txt", "found on the list: test list");

    TestZip large;
    large.add("large.bin", imploded("abc"), TestZip::implode, 9 * megabyte);
    const ScanResult result = scan(large);
    EXPECT_EQ(result.verdict(), Verdict::suspicious);
    ASSERT_EQ(result.reasons().size(), 1U);
    EXPECT_NE(result.reasons()[0].detail.find("since 1993"), std::string::npos);
}

TEST_F(ScanArchive, SaysWhatItCouldNotCheck)
{
    TestZip archive;
    archive.add_with_password("secret.txt");
    const ScanResult result = scan(archive);
    EXPECT_EQ(result.verdict(), Verdict::clean);
    ASSERT_EQ(result.gaps().size(), 1U);
    EXPECT_NE(result.gaps()[0].find("needs a password"), std::string::npos);

    // Even without any file that it can read, ICE says so.
    const ScanResult damaged = scan(write(L"damaged.zip", "PK\x03\x04 and that's it"));
    EXPECT_EQ(damaged.verdict(), Verdict::clean);
    EXPECT_EQ(damaged.files_inside(), 0U);
    EXPECT_EQ(damaged.gaps().size(), 1U);
}

TEST_F(ScanArchive, WarnsAboutAnArchiveWithoutAnEnd)
{
    std::string archive = "text";
    for (int i = 0; i < 12; ++i) {
        TestZip zip;
        zip.add("next.zip", archive);
        archive = zip.build();
    }
    const ScanResult result = scan(write(L"deep.zip", archive));
    EXPECT_EQ(result.verdict(), Verdict::suspicious);
    ASSERT_EQ(result.reasons().size(), 1U);
    EXPECT_EQ(result.reasons()[0].source, "archive");
}

TEST_F(ScanArchive, LeavesTheLastWordToTheUser)
{
    TestZip archive;
    archive.add("evil.txt", "abc");
    archive.add("strange.txt", "find me");
    const std::filesystem::path path = write(L"test.zip", archive.build());
    EXPECT_EQ(scan(path).verdict(), Verdict::malicious);

    // The files aren't packed, so the rule has found the text in the archive as well. But nobody
    // wants to read that twice.
    EXPECT_EQ(scan(path).reasons().size(), 2U);

    // Either the user trusts all of it, or only one file in there.
    knowledge_.trusted = {"trusted", {ice::start_of(ice::platform::hash_file(path))}};
    EXPECT_EQ(scan(path).verdict(), Verdict::clean);
    EXPECT_EQ(scan(path).dismissed_because(), "you trust this file");
    EXPECT_EQ(scan(path).reasons().size(), 2U);
    knowledge_.trusted = {"trusted",
                          {ice::start_of(ice::platform::hash_file(in_folder(L"abc.txt")))}};
    expect_finding(scan(path), Verdict::suspicious, "strange.txt", "marker");
}

TEST_F(ScanArchive, ShowsWhatIsInThere)
{
    TestZip inner;
    inner.add("setup.exe", small_program());
    TestZip archive;
    archive.add("inner.zip", inner.build());
    archive.add("hidden.txt", "hidden").times_on_list = 0;
    archive.add_with_password("secret.txt");
    const std::filesystem::path path = write(L"test.zip", archive.build());

    const FileDetails details = FileScanner(knowledge_, *workers_).inspect(path);
    EXPECT_EQ(details.type, ice::FileType::zip);
    EXPECT_EQ(details.result.files_inside(), 4U);
    ASSERT_EQ(details.files_inside.size(), 4U);
    EXPECT_EQ(details.files_inside[0].name, "inner.zip");
    EXPECT_EQ(details.files_inside[0].type, ice::FileType::zip);
    EXPECT_EQ(details.files_inside[1].name, "inner.zip > setup.exe");
    EXPECT_EQ(details.files_inside[1].type, ice::FileType::windows_program);
    EXPECT_EQ(details.files_inside[1].size, small_program().size());
    EXPECT_EQ(details.files_inside[2].name, "hidden.txt");
    EXPECT_FALSE(details.files_inside[2].is_listed);
    EXPECT_EQ(details.files_inside[3].state, State::needs_password);
}

// What is on the disk of a virtual machine can only run in there, also after unpacking it.
TEST_F(ScanArchive, LeavesOutTheRulesForALargeVirtualDisk)
{
    std::string start(64, ' ');
    start += "\x7F\x10\xDA\xBE"
             "find me";
    TestDeflate data;
    data.block(TestDeflate::usual_codes).text(start);
    for (std::size_t i = 0; i < 70 * megabyte / 258; ++i) {
        data.repeat_last_byte();
    }
    TestZip archive;
    archive.add("kali.vdi", data.end().bytes(), TestZip::deflate, 70 * megabyte);
    const ScanResult result = scan(archive);
    EXPECT_EQ(result.verdict(), Verdict::clean);
    EXPECT_TRUE(result.rules_left_out());

    archive.files[0].own.name = archive.files[0].on_list.name = "kali.php";
    expect_finding(scan(archive), Verdict::suspicious, "kali.php", "marker");
}

// In the background, ICE only does a small step at once, and closes the file after that. A small
// archive can need many of them.
TEST_F(ScanArchive, SaysTheSameInSteps)
{
    TestZip archive;
    archive.add("1.txt", deflated_run('1', 30 * megabyte), TestZip::deflate, 30 * megabyte);
    archive.add_deflated("2.txt", "find me");
    archive.add("3.txt", deflated_run('3', 30 * megabyte), TestZip::deflate, 30 * megabyte);
    archive.add_deflated("4.txt", "abc");
    const std::filesystem::path path = write(L"test.zip", archive.build());

    FileScanner scanner(knowledge_, *workers_);
    scanner.start(path);
    int steps = 1;
    std::optional<ScanResult> result = scanner.go_on();
    for (; !result; ++steps) {
        const HANDLE alone = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE, 0,
                                         nullptr, OPEN_EXISTING, 0, nullptr);
        ASSERT_NE(alone, INVALID_HANDLE_VALUE);
        CloseHandle(alone);
        result = scanner.go_on();
    }
    EXPECT_GE(steps, 8);
    EXPECT_LE(steps, 12);

    const ScanResult at_once = scan(path);
    EXPECT_EQ(result->verdict(), Verdict::malicious);
    EXPECT_EQ(result->sha256(), at_once.sha256());
    EXPECT_EQ(result->files_inside(), 4U);
    ASSERT_EQ(result->reasons().size(), 2U);
    for (std::size_t i = 0; i < 2; ++i) {
        EXPECT_EQ(result->reasons()[i].file_inside, at_once.reasons()[i].file_inside);
        EXPECT_EQ(result->reasons()[i].detail, at_once.reasons()[i].detail);
    }
}

// What comes out of the archive counts as well.
TEST_F(ScanArchive, GivesUpIfThereIsTooMuchInIt)
{
    TestZip archive;
    archive.add("1.txt", deflated_run('1', 10 * megabyte), TestZip::deflate, 10 * megabyte);
    const std::filesystem::path path = write(L"test.zip", archive.build());
    FileScanner scanner(knowledge_, *workers_);
    EXPECT_FALSE(scanner.scan(path, 5 * megabyte).has_value());
    EXPECT_TRUE(scanner.scan(path, 20 * megabyte).has_value());
}

TEST_F(ScanArchive, ReportsAFileInThereThatBreaksTheWorker)
{
    use(obedient_worker());
    TestZip archive;
    archive.add("harmless.txt", "harmless");
    archive.add("attack.txt", "crash now");
    const ScanResult result = scan(archive);
    EXPECT_EQ(result.verdict(), Verdict::suspicious);
    ASSERT_EQ(result.reasons().size(), 1U);
    EXPECT_NE(result.reasons()[0].detail.find("(breaks_the_worker)"), std::string::npos);

    TestZip harmless;
    harmless.add("harmless.txt", "harmless");
    EXPECT_EQ(scan(harmless).verdict(), Verdict::clean);
}

// The rules can fail with a single file. That's no reason to forget the others.
TEST_F(ScanArchive, GoesOnAfterAFileThatTheRulesCanNotCheck)
{
    use(obedient_worker());
    TestZip archive;
    archive.add("problem.txt", "problem");
    archive.add("slow.txt", "too slow");
    archive.add("evil.txt", "abc");
    const ScanResult result = scan(archive);
    EXPECT_EQ(result.verdict(), Verdict::malicious);
    ASSERT_EQ(result.reasons().size(), 2U);
    EXPECT_EQ(result.reasons()[0].file_inside, "evil.txt");
    EXPECT_EQ(result.reasons()[1].file_inside, "slow.txt");
    ASSERT_EQ(result.gaps().size(), 1U);
    EXPECT_NE(result.gaps()[0].find("the rules didn't get through"), std::string::npos);
}

} // namespace
