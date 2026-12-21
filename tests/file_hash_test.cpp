// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_hash.h"

#include "ice/platform/windows_error.h"
#include "temp_folder.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace {

using ice::platform::hash_file;
using ice::platform::WindowsError;

constexpr std::string_view hash_of_abc =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

class HashFile : public TempFolder {
protected:
    [[nodiscard]] std::string hash_of(std::string_view content) const
    {
        return ice::to_hex(hash_file(write(L"test.bin", content)));
    }
};

// The examples NIST publishes with the SHA-256 standard, plus the empty file.
TEST_F(HashFile, MatchesTheNistExamples)
{
    EXPECT_EQ(hash_of(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_EQ(hash_of("abc"), hash_of_abc);
    EXPECT_EQ(hash_of("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    EXPECT_EQ(hash_of(std::string(1'000'000, 'a')),
              "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

// Bigger than the 1 MiB block size. Expected value from Python's hashlib.
TEST_F(HashFile, ReadsALargeFileInBlocks)
{
    EXPECT_EQ(hash_of(std::string(3'000'000, 'a')),
              "2a152c894398719c0570f83fac34ac03a0f6e8e474b995c2403aa5434f7b9dd4");
}

// The hasher keeps its memory, but nothing of the previous file may be left.
TEST_F(HashFile, HashesASmallFileAfterALargeOne)
{
    const std::filesystem::path large = write(L"large.bin", std::string(3'000'000, 'a'));
    const std::filesystem::path small_one = write(L"small.bin", "abc");

    ice::platform::FileHasher hasher;
    static_cast<void>(hasher.hash(large));

    EXPECT_EQ(ice::to_hex(hasher.hash(small_one)), hash_of_abc);
}

TEST_F(HashFile, OpensAFileWithSwedishLettersInItsName)
{
    EXPECT_EQ(ice::to_hex(hash_file(write(L"r\u00E4ksm\u00F6rg\u00E5s.txt", "abc"))), hash_of_abc);
}

TEST_F(HashFile, WorksWhileAnotherProgramHasTheFileOpen)
{
    const std::filesystem::path path = write(L"busy.txt", "abc");
    const HANDLE other_program = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                             OPEN_EXISTING, 0, nullptr);
    ASSERT_NE(other_program, INVALID_HANDLE_VALUE);

    EXPECT_EQ(ice::to_hex(hash_file(path)), hash_of_abc);
    CloseHandle(other_program);
}

TEST_F(HashFile, ExplainsWhyAFileCannotBeOpened)
{
    try {
        static_cast<void>(hash_file(in_folder(L"missing.txt")));
        FAIL() << "hash_file should have thrown a WindowsError";
    } catch (const WindowsError& error) {
        EXPECT_EQ(error.code(), static_cast<std::uint32_t>(ERROR_FILE_NOT_FOUND));
        EXPECT_NE(std::string_view(error.what()).find("missing.txt"), std::string_view::npos);
    }
}

} // namespace
