// SPDX-License-Identifier: GPL-3.0-or-later
#include "news_listener.h"

#include "accounts.h"
#include "ice/byte_io.h"
#include "ice/platform/windows_error.h"
#include "program_pipe.h"
#include "unique_handle.h"

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <utility>
#include <vector>

namespace ice::platform {

std::optional<NewsListener> NewsListener::open(const std::wstring& pipe, const std::wstring& owner,
                                               HANDLE stop)
{
    // Without the last flag, the other side could do things in the name of this user.
    UniqueHandle handle(
        CreateFileW(pipe.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr));
    if (!handle.valid()) {
        const DWORD code = GetLastError();
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PIPE_BUSY) {
            return std::nullopt;
        }
        throw WindowsError("ICE can't hear about programs", code);
    }
    if (!belongs_to(owner, handle.get())) {
        throw std::runtime_error("ICE doesn't hear about programs, because another program has "
                                 "taken the place of its service");
    }
    NewsListener listener(Pipe(std::move(handle), largest_news, std::make_shared<Patience>(stop)));
    const std::vector<std::uint8_t> first = listener.pipe_.receive();
    if (first.size() != sizeof(std::uint32_t) || ByteReader(first).number32() != version_of_news) {
        throw std::runtime_error("The part of ICE that hears about programs belongs to another "
                                 "version of ICE. To repair that, use: ice programs on");
    }
    return listener;
}

ProgramNews NewsListener::next()
{
    return read_program_news(pipe_.receive());
}

} // namespace ice::platform
