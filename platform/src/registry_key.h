// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <windows.h>

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ice::platform {

// A key in the registry, only for reading. It closes itself.
class RegistryKey {
public:
    struct Value {
        std::wstring name; // empty for the one without a name
        DWORD type = REG_NONE;
        std::vector<std::uint8_t> data;

        // The text in it. If it's a list, or if there is none, this is empty.
        [[nodiscard]] std::wstring text() const;

        // All texts in it. A normal text is a list with one entry.
        [[nodiscard]] std::vector<std::wstring> texts() const;
    };

    // Gives nothing if there is no such key, or if Windows doesn't let this program read it. In the
    // second case, `is_denied` becomes true.
    [[nodiscard]] static std::optional<RegistryKey> open(HKEY parent, const std::wstring& path,
                                                         bool* is_denied = nullptr);

    ~RegistryKey()
    {
        if (key_ != nullptr) {
            RegCloseKey(key_);
        }
    }

    RegistryKey(RegistryKey&& other) noexcept : key_(std::exchange(other.key_, nullptr)) {}
    RegistryKey& operator=(RegistryKey&& other) noexcept
    {
        std::swap(key_, other.key_);
        return *this;
    }
    RegistryKey(const RegistryKey&) = delete;
    RegistryKey& operator=(const RegistryKey&) = delete;

    [[nodiscard]] HKEY get() const noexcept { return key_; }

    // The names of all keys in this one.
    [[nodiscard]] std::vector<std::wstring> keys() const;

    // All values. They come in one step with their names, because nobody can ask for a value with a
    // zero in its name.
    [[nodiscard]] std::vector<Value> values() const;

    // These are empty if there is no such value.
    [[nodiscard]] std::optional<Value> value(const std::wstring& name) const;
    [[nodiscard]] std::wstring text(const std::wstring& name) const;
    [[nodiscard]] std::optional<std::uint32_t> number(const std::wstring& name) const;

private:
    explicit RegistryKey(HKEY key) noexcept : key_(key) {}

    HKEY key_ = nullptr;
};

} // namespace ice::platform
