// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/signature.h"

#include "ice/platform/file_hash.h"
#include "ice/platform/paths.h"
#include "temp_folder.h"
#include "test_program.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <ios>
#include <iterator>
#include <string>

namespace {

using ice::SignatureInfo;
using ice::platform::hash_file;
using ice::platform::is_part_of_windows;
using ice::platform::signature_of;
using State = SignatureInfo::State;

std::filesystem::path windows_folder()
{
    std::array<wchar_t, MAX_PATH> folder{};
    const UINT length = GetSystemWindowsDirectoryW(folder.data(), static_cast<UINT>(folder.size()));
    return std::wstring(folder.data(), length);
}

// A program with a signature that isn't from Microsoft. Empty if this PC has none of these.
std::filesystem::path signed_program()
{
    const std::filesystem::path programs = windows_folder().root_path() / "Program Files";
    for (const char* const name : {"Git/cmd/git.exe", "Mozilla Firefox/firefox.exe"}) {
        const std::filesystem::path path = (programs / name).make_preferred();
        if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) {
            return path;
        }
    }
    return {};
}

std::string read(const std::filesystem::path& path)
{
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

// Where a 64-bit program says where its signature is, and how large.
std::size_t place_of_signature(const std::string& program)
{
    return number_at(program, 60) + 24 + 144;
}

class Signature : public TempFolder {
protected:
    void SetUp() override
    {
        if (on_wine()) {
            GTEST_SKIP() << "only real Windows has signed system files";
        }
    }

    static bool check(const std::filesystem::path& path)
    {
        return is_part_of_windows(path, hash_file(path));
    }

    static SignatureInfo ask(const std::filesystem::path& path)
    {
        return signature_of(path, hash_file(path));
    }
};

// The second one was on a real malware list by mistake.
TEST_F(Signature, RecognisesFilesFromWindowsCatalogs)
{
    EXPECT_TRUE(check(windows_folder() / "System32" / "cmd.exe"));
    EXPECT_TRUE(check(windows_folder() / "System32" / "cryptext.dll"));
}

TEST_F(Signature, RecognisesFilesWithTheSignatureInside)
{
    EXPECT_TRUE(check(windows_folder() / "explorer.exe"));
    EXPECT_TRUE(check(windows_folder() / "System32" / "ntoskrnl.exe"));
}

TEST_F(Signature, SaysWhoHasSignedAFile)
{
    const SignatureInfo in_a_catalog = ask(windows_folder() / "System32" / "cmd.exe");
    EXPECT_EQ(in_a_catalog, (SignatureInfo{State::genuine, "Microsoft Windows", true}));
    const SignatureInfo inside = ask(windows_folder() / "explorer.exe");
    EXPECT_EQ(inside, (SignatureInfo{State::genuine, "Microsoft Windows", true}));

    const std::filesystem::path program = signed_program();
    if (program.empty()) {
        GTEST_SKIP() << "this PC doesn't have the programs for the rest of this test";
    }
    const SignatureInfo other = ask(program);
    EXPECT_EQ(other.state, State::genuine);
    EXPECT_TRUE(other.signer == "Johannes Schindelin" || other.signer == "Mozilla Corporation")
        << other.signer;
    EXPECT_FALSE(other.is_windows);
}

TEST_F(Signature, SaysThatThereIsNone)
{
    EXPECT_EQ(ask(write(L"text.txt", "just a text")), SignatureInfo());
    EXPECT_EQ(ask(write(L"empty.exe", "")), SignatureInfo());
    EXPECT_EQ(ask(write(L"program.exe", TestProgram().build())), SignatureInfo());
}

TEST_F(Signature, DoesNotCareAboutTheNameOrThePlace)
{
    const std::filesystem::path copy = in_folder(L"holiday.jpg");
    ASSERT_TRUE(CopyFileW((windows_folder() / "System32" / "cmd.exe").c_str(), copy.c_str(), TRUE));

    EXPECT_TRUE(check(copy));
}

// --- Attacks ---

TEST_F(Signature, NoticesAChangedByte)
{
    const std::filesystem::path copy = in_folder(L"cmd.exe");
    ASSERT_TRUE(CopyFileW((windows_folder() / "System32" / "cmd.exe").c_str(), copy.c_str(), TRUE));
    {
        std::fstream file(copy, std::ios::in | std::ios::out | std::ios::binary);
        file.seekg(5000);
        const int byte = file.get();
        file.seekp(5000);
        file.put(static_cast<char>(byte ^ 1));
        ASSERT_TRUE(file.good());
    }

    EXPECT_FALSE(check(copy));
}

TEST_F(Signature, NoticesAChangeInASignedProgram)
{
    const std::filesystem::path program = signed_program();
    if (program.empty()) {
        GTEST_SKIP() << "this PC doesn't have these programs";
    }
    std::string bytes = read(program);
    bytes[5000] ^= 1;

    const SignatureInfo info = ask(write(L"changed.exe", bytes));
    EXPECT_EQ(info.state, State::changed);
    EXPECT_FALSE(info.is_windows);
}

// Malware often has a signature that was cut out of another program.
TEST_F(Signature, NoticesASignatureFromAnotherProgram)
{
    const std::filesystem::path program = signed_program();
    if (program.empty()) {
        GTEST_SKIP() << "this PC doesn't have these programs";
    }
    const std::string bytes = read(program);
    const std::size_t place = place_of_signature(bytes);
    const std::string signature =
        bytes.substr(number_at(bytes, place), number_at(bytes, place + 4));
    ASSERT_GT(signature.size(), 1000U);

    std::string other = TestProgram().build();
    ASSERT_EQ(other.size() % 8, 0U);
    put(other, place_of_signature(other), other.size(), 4);
    put(other, place_of_signature(other) + 4, signature.size(), 4);
    EXPECT_EQ(ask(write(L"other.exe", other + signature)).state, State::changed);
}

// Anybody can make a certificate that says "Microsoft Windows", and that it's for Windows' own
// files. This test makes one, and Windows keeps it for a moment, so it only runs on GitHub or
// if somebody asks for it.
TEST_F(Signature, DoesNotBelieveAHomemadeCertificate)
{
    if (!is_set(L"GITHUB_ACTIONS") && !is_set(L"ICE_TEST_CERTIFICATES")) {
        GTEST_SKIP() << "set ICE_TEST_CERTIFICATES=1 to run this";
    }
    const std::filesystem::path program = write(L"program.exe", TestProgram().build());
    // PowerShell 7 sets this variable for the programs that it starts, and then the PowerShell
    // of Windows doesn't find its own commands.
    const std::string command =
        "set PSModulePath=& powershell -NoProfile -Command \""
        "$name = 'CN=Microsoft Windows' + [char]0x202E + ', O=Microsoft Corporation'; "
        "$c = New-SelfSignedCertificate -Type Custom -Subject $name -KeyUsage DigitalSignature "
        "-CertStoreLocation Cert:\\CurrentUser\\My -TextExtension "
        "'2.5.29.37={text}1.3.6.1.5.5.7.3.3,1.3.6.1.4.1.311.10.3.6'; "
        "Set-AuthenticodeSignature '" +
        ice::platform::to_display(program) + "' $c; Remove-Item $c.PSPath\"";
    ASSERT_EQ(std::system(command.c_str()), 0);

    const SignatureInfo info = ask(program);
    EXPECT_EQ(info.state, State::not_trusted);
    EXPECT_EQ(info.signer, "Microsoft Windows\uFFFD"); // this character could turn the text around
    EXPECT_FALSE(info.is_windows);
}

TEST_F(Signature, IsNotImpressedByAName)
{
    EXPECT_FALSE(check(write(L"Windows/System32/cmd.exe", "malware")));
}

// These programs have a valid signature, but they aren't part of Windows. Not
// even PowerShell 7, which comes from Microsoft. If a list reports one of them,
// the user has to hear about it.
TEST_F(Signature, DoesNotAcceptOtherSignedPrograms)
{
    const std::filesystem::path programs = windows_folder().root_path() / "Program Files";
    int checked = 0;
    for (const char* const program : {"PowerShell/7/pwsh.exe", "Git/cmd/git.exe"}) {
        const std::filesystem::path path = (programs / program).make_preferred();
        if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) {
            ++checked;
            EXPECT_FALSE(check(path)) << path;
        }
    }
    if (checked == 0) {
        GTEST_SKIP() << "this PC doesn't have these programs";
    }
}

// Somebody could swap the file between the scan and this check.
TEST_F(Signature, ChecksTheContentsFromTheScan)
{
    const ice::Sha256Digest scanned = hash_file(write(L"malware.exe", "malware"));

    EXPECT_FALSE(is_part_of_windows(windows_folder() / "System32" / "cmd.exe", scanned));
    EXPECT_FALSE(is_part_of_windows(in_folder(L"missing.exe"), scanned));
    EXPECT_EQ(signature_of(windows_folder() / "System32" / "cmd.exe", scanned), SignatureInfo());
    EXPECT_EQ(signature_of(in_folder(L"missing.exe"), scanned), SignatureInfo());
}

} // namespace
