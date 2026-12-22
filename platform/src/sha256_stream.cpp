// SPDX-License-Identifier: GPL-3.0-or-later
#include "sha256_stream.h"

#include <format>
#include <stdexcept>

namespace ice::platform {

void check_cng(NTSTATUS status, std::string_view function)
{
    if (!BCRYPT_SUCCESS(status)) {
        throw std::runtime_error(std::format("{} failed with status {:#010x}", function,
                                             static_cast<std::uint32_t>(status)));
    }
}

Sha256Stream::Sha256Stream()
{
    check_cng(BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &handle_, nullptr, 0, nullptr, 0, 0),
              "BCryptCreateHash");
}

Sha256Stream::~Sha256Stream()
{
    BCryptDestroyHash(handle_);
}

void Sha256Stream::update(std::span<const std::uint8_t> data)
{
    // Windows only reads the data, but its function is older than const.
    auto* const bytes = const_cast<PUCHAR>(data.data());
    check_cng(BCryptHashData(handle_, bytes, static_cast<ULONG>(data.size()), 0), "BCryptHashData");
}

Sha256Digest Sha256Stream::finish()
{
    Sha256Digest digest{};
    check_cng(BCryptFinishHash(handle_, digest.data(), static_cast<ULONG>(digest.size()), 0),
              "BCryptFinishHash");
    return digest;
}

} // namespace ice::platform
