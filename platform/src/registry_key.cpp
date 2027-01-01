// SPDX-License-Identifier: GPL-3.0-or-later
#include "registry_key.h"

#include <algorithm>
#include <cstddef>
#include <cstring>

namespace ice::platform {
namespace {

// From the documentation of the registry. The names of values can be much longer than those of
// keys.
constexpr DWORD longest_key_name = 256;
constexpr DWORD longest_value_name = 16'384;

// Nobody needs more for a command. Somebody else could put a huge value there, to keep ICE busy.
constexpr DWORD largest_value = 1024 * 1024;

} // namespace

std::vector<std::wstring> RegistryKey::Value::texts() const
{
    if (type != REG_SZ && type != REG_EXPAND_SZ && type != REG_MULTI_SZ) {
        return {};
    }
    std::wstring all(data.size() / sizeof(wchar_t), L'\0');
    std::memcpy(all.data(), data.data(), all.size() * sizeof(wchar_t));
    std::vector<std::wstring> texts;
    for (std::size_t start = 0; start < all.size();) {
        // Every text ends with a zero. For the last one, it can be missing.
        const std::size_t end = std::min(all.find(L'\0', start), all.size());
        if (end > start) {
            texts.push_back(all.substr(start, end - start));
        }
        if (type != REG_MULTI_SZ) {
            break; // Windows ignores the rest as well
        }
        start = end + 1;
    }
    return texts;
}

std::wstring RegistryKey::Value::text() const
{
    std::vector<std::wstring> all = type != REG_MULTI_SZ ? texts() : std::vector<std::wstring>();
    return all.empty() ? std::wstring() : std::move(all.front());
}

std::optional<RegistryKey> RegistryKey::open(HKEY parent, const std::wstring& path, bool* is_denied)
{
    HKEY key = nullptr;
    const LSTATUS result = RegOpenKeyExW(parent, path.c_str(), 0, KEY_READ, &key);
    if (is_denied != nullptr && result == ERROR_ACCESS_DENIED) {
        *is_denied = true;
    }
    return result == ERROR_SUCCESS ? std::optional(RegistryKey(key)) : std::nullopt;
}

std::vector<std::wstring> RegistryKey::keys() const
{
    std::vector<std::wstring> names;
    std::wstring name(longest_key_name, L'\0');
    for (DWORD i = 0;; ++i) {
        DWORD length = longest_key_name;
        if (RegEnumKeyExW(key_, i, name.data(), &length, nullptr, nullptr, nullptr, nullptr) !=
            ERROR_SUCCESS) {
            return names;
        }
        names.push_back(name.substr(0, length));
    }
}

std::vector<RegistryKey::Value> RegistryKey::values() const
{
    std::vector<Value> values;
    std::wstring name(longest_value_name, L'\0');
    std::vector<std::uint8_t> data(4096);
    for (DWORD i = 0;; ++i) {
        Value value;
        LSTATUS result = ERROR_MORE_DATA;
        DWORD length = 0;
        DWORD size = 0;
        while (result == ERROR_MORE_DATA) {
            length = longest_value_name;
            size = static_cast<DWORD>(data.size());
            result = RegEnumValueW(key_, i, name.data(), &length, nullptr, &value.type, data.data(),
                                   &size);
            if (result == ERROR_MORE_DATA && size > largest_value) {
                break;
            }
            data.resize(std::max<std::size_t>(data.size(), size));
        }
        if (result != ERROR_SUCCESS && result != ERROR_MORE_DATA) {
            return values;
        }
        value.name = name.substr(0, length);
        if (result == ERROR_SUCCESS) {
            value.data.assign(data.begin(), data.begin() + size);
        }
        values.push_back(std::move(value));
    }
}

std::optional<RegistryKey::Value> RegistryKey::value(const std::wstring& name) const
{
    Value value{.name = name, .type = REG_NONE, .data = {}};
    DWORD size = 0;
    LSTATUS result = RegQueryValueExW(key_, name.c_str(), nullptr, &value.type, nullptr, &size);
    while (result == ERROR_SUCCESS || result == ERROR_MORE_DATA) {
        if (size > largest_value) {
            return std::nullopt;
        }
        value.data.resize(size);
        result =
            RegQueryValueExW(key_, name.c_str(), nullptr, &value.type, value.data.data(), &size);
        if (result == ERROR_SUCCESS) {
            value.data.resize(size);
            return value;
        }
    }
    return std::nullopt;
}

std::wstring RegistryKey::text(const std::wstring& name) const
{
    const std::optional<Value> found = value(name);
    return found ? found->text() : std::wstring();
}

std::optional<std::uint32_t> RegistryKey::number(const std::wstring& name) const
{
    const std::optional<Value> found = value(name);
    if (!found || found->type != REG_DWORD || found->data.size() != sizeof(std::uint32_t)) {
        return std::nullopt;
    }
    std::uint32_t number = 0;
    std::memcpy(&number, found->data.data(), sizeof(number));
    return number;
}

} // namespace ice::platform
