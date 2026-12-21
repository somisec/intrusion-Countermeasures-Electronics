// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_hash.h"

#include "ice/platform/paths.h"
#include "ice/platform/windows_error.h"
#include "unique_handle.h"

#include <windows.h>
// bcrypt.h only works after windows.h.
#include <bcrypt.h>

#include <cstddef>
#include <cstdint>
#include <format>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace ice::platform {
namespace {

// Files are read in blocks of this size, so a huge file doesn't fill the memory.
constexpr std::size_t block_size = 1024 * 1024;

void check(NTSTATUS status, std::string_view function)
{
    if (!BCRYPT_SUCCESS(status)) {
        throw std::runtime_error(std::format("{} failed with status {:#010x}", function,
                                             static_cast<std::uint32_t>(status)));
    }
}

// One SHA-256 calculation: call update() for every block, then finish() once.
class Sha256 {
public:
    Sha256()
    {
        check(BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &handle_, nullptr, 0, nullptr, 0, 0),
              "BCryptCreateHash");
    }

    ~Sha256() { BCryptDestroyHash(handle_); }

    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;

    void update(std::span<std::uint8_t> data)
    {
        check(BCryptHashData(handle_, data.data(), static_cast<ULONG>(data.size()), 0),
              "BCryptHashData");
    }

    [[nodiscard]] Sha256Digest finish()
    {
        Sha256Digest digest{};
        check(BCryptFinishHash(handle_, digest.data(), static_cast<ULONG>(digest.size()), 0),
              "BCryptFinishHash");
        return digest;
    }

private:
    BCRYPT_HASH_HANDLE handle_ = nullptr;
};

} // namespace

FileHasher::FileHasher() : block_(block_size) {}

Sha256Digest FileHasher::hash(const std::filesystem::path& path)
{
    // Sharing everything means the scanner never blocks another program.
    const UniqueHandle file(CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file.valid()) {
        // Save the error code first: the next Windows call may overwrite it.
        const DWORD code = GetLastError();
        throw WindowsError(std::format("can't open {}", to_display(path)), code);
    }

    Sha256 sha256;
    while (true) {
        DWORD bytes_read = 0;
        if (!ReadFile(file.get(), block_.data(), static_cast<DWORD>(block_.size()), &bytes_read,
                      nullptr)) {
            const DWORD code = GetLastError();
            throw WindowsError(std::format("can't read {}", to_display(path)), code);
        }
        if (bytes_read == 0) {
            return sha256.finish(); // end of the file
        }
        sha256.update(std::span(block_).first(bytes_read));
    }
}

Sha256Digest hash_file(const std::filesystem::path& path)
{
    return FileHasher().hash(path);
}

} // namespace ice::platform
