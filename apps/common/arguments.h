// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// The user typed something ICE doesn't understand. what() says what to change.
class WrongUsage : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// The words after a command, one at a time.
class Arguments {
public:
    explicit Arguments(std::vector<std::wstring> words) : words_(std::move(words)) {}

    [[nodiscard]] bool empty() const noexcept { return next_ == words_.size(); }
    [[nodiscard]] const std::wstring& next() { return words_.at(next_++); }

    // The word that belongs to an option, such as the file after --hashes. If there is
    // none, this throws WrongUsage with the given explanation.
    [[nodiscard]] const std::wstring& value(const char* explanation)
    {
        if (empty()) {
            throw WrongUsage(explanation);
        }
        return next();
    }

private:
    std::vector<std::wstring> words_;
    std::size_t next_ = 0;
};

// Reads a file or a folder.
[[nodiscard]] std::filesystem::path to_path(std::wstring_view word);

// Reads a whole number, or gives nothing if the text is anything else.
[[nodiscard]] std::optional<unsigned> to_number(std::wstring_view word);
