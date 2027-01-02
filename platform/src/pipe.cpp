// SPDX-License-Identifier: GPL-3.0-or-later
#include "pipe.h"

#include "ice/byte_io.h"
#include "ice/platform/windows_error.h"

#include <array>
#include <format>
#include <random>
#include <stdexcept>
#include <string>
#include <utility>

namespace ice::platform {
namespace {

constexpr std::size_t size_of_length = 4;
constexpr DWORD buffer_size = 64 * 1024;

} // namespace

bool Patience::wait_for(HANDLE event) const noexcept
{
    if (stop_ != nullptr) {
        const std::array events{stop_, event}; // if both are set, the first one counts
        return WaitForMultipleObjects(static_cast<DWORD>(events.size()), events.data(), FALSE,
                                      INFINITE) == WAIT_OBJECT_0 + 1;
    }
    while (true) {
        const std::uint64_t before = answers_;
        if (WaitForSingleObject(event, longest_silence_) == WAIT_OBJECT_0) {
            return true;
        }
        if (answers_ == before) {
            return false;
        }
    }
}

Pipe::Pipe(UniqueHandle handle, std::size_t largest_message, std::shared_ptr<Patience> patience)
    : handle_(std::move(handle)), something_happened_(CreateEventW(nullptr, TRUE, FALSE, nullptr)),
      largest_message_(largest_message),
      patience_(patience ? std::move(patience)
                         : std::make_shared<Patience>(std::chrono::milliseconds(INFINITE)))
{
    if (!something_happened_.valid()) {
        throw WindowsError("can't make a pipe", GetLastError());
    }
}

// Waits until a read or a write is done, and gives the number of bytes. `done` is what
// ReadFile or WriteFile said about it.
std::size_t Pipe::finish(BOOL done, OVERLAPPED& operation)
{
    DWORD count = 0;
    if (!done && GetLastError() == ERROR_IO_PENDING) {
        if (!patience_->wait_for(something_happened_.get())) {
            // Until the operation is really over, Windows still uses the memory for it.
            CancelIoEx(handle_.get(), &operation);
            GetOverlappedResult(handle_.get(), &operation, &count, TRUE);
            throw PipeSilent("it doesn't answer anymore");
        }
        done = TRUE;
    }
    if (!done || !GetOverlappedResult(handle_.get(), &operation, &count, FALSE)) {
        throw PipeClosed("it has ended");
    }
    return count;
}

void Pipe::send(std::span<const std::uint8_t> message)
{
    if (!std::in_range<std::uint32_t>(message.size())) {
        throw std::length_error("a message between two programs of ICE is too long");
    }
    ByteWriter writer;
    writer.number32(static_cast<std::uint32_t>(message.size()));
    writer.bytes(message);

    std::span<const std::uint8_t> left = writer.result();
    while (!left.empty()) {
        OVERLAPPED operation{};
        operation.hEvent = something_happened_.get();
        const BOOL done = WriteFile(handle_.get(), left.data(), static_cast<DWORD>(left.size()),
                                    nullptr, &operation);
        left = left.subspan(finish(done, operation));
    }
}

// Reads until there are at least this many bytes in unread_.
void Pipe::read_until(std::size_t size)
{
    while (unread_.size() < size) {
        const std::size_t before = unread_.size();
        unread_.resize(before + buffer_size);
        OVERLAPPED operation{};
        operation.hEvent = something_happened_.get();
        const BOOL done =
            ReadFile(handle_.get(), unread_.data() + before, buffer_size, nullptr, &operation);
        unread_.resize(before + finish(done, operation));
    }
}

std::vector<std::uint8_t> Pipe::receive()
{
    read_until(size_of_length);
    const std::size_t size = ByteReader(unread_).number32();
    if (size > largest_message_) {
        throw PipeClosed("it sends far too much");
    }
    read_until(size_of_length + size);

    const auto start = unread_.begin() + size_of_length;
    const auto end = start + static_cast<std::ptrdiff_t>(size);
    std::vector<std::uint8_t> message(start, end);
    unread_.erase(unread_.begin(), end);
    patience_->got_an_answer();
    return message;
}

bool wait_for_other_end(HANDLE pipe, HANDLE stop)
{
    const UniqueHandle connected(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!connected.valid()) {
        throw WindowsError("can't wait for another program", GetLastError());
    }
    OVERLAPPED operation{};
    operation.hEvent = connected.get();
    if (ConnectNamedPipe(pipe, &operation) || GetLastError() != ERROR_IO_PENDING) {
        // It was faster, or it has come and gone already.
        return WaitForSingleObject(stop, 0) != WAIT_OBJECT_0;
    }
    const std::array events{stop, connected.get()};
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

PipeEnds make_pipe(bool for_new_program)
{
    // Windows only knows pipes with a name. This one is new and has a single place, so nobody
    // else can get in once ICE has taken both ends.
    static std::atomic<unsigned> number = 0;
    const std::wstring name = std::format(L"\\\\.\\pipe\\ICE-{}-{}-{:08x}", GetCurrentProcessId(),
                                          ++number, std::random_device{}());
    UniqueHandle ours(CreateNamedPipeW(
        name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS, 1, buffer_size, buffer_size, 0, nullptr));
    if (!ours.valid()) {
        throw WindowsError("can't make a pipe", GetLastError());
    }

    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, for_new_program ? TRUE : FALSE};
    UniqueHandle theirs(CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, &attributes,
                                    OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr));
    if (!theirs.valid()) {
        throw WindowsError("can't open a pipe", GetLastError());
    }
    return {std::move(ours), std::move(theirs)};
}

} // namespace ice::platform
