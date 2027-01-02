// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ice {

// Gives how many bytes the quote at the start of this text has, or 0 if there is none. PowerShell
// takes more characters for a quote than other programs, such as those from a document.
[[nodiscard]] std::size_t size_of_quote(std::string_view text);

// Attackers cut words into pieces, so that nobody finds them, and the script puts them together
// when it runs. There are many ways to do that in PowerShell. All of these give Hello:
//
//     'Hel' + 'lo'                "{1}{0}" -f 'lo', 'Hel'      [char]72 + 'ello'
//     -join ('Hel', 'lo')         'Hexxo'.Replace('x', 'l')    -join [char[]](72, 101, 108, 108,
//     111)
//
// This works out the answer without running anything. It only knows pieces that are right there in
// the script. Everything else, such as a variable, is the end of a puzzle.
class PuzzleSolver {
public:
    // The larger the script, the more work it may be. But at some point, it's over. Somebody could
    // make a puzzle that never ends, or one with a gigantic answer.
    explicit PuzzleSolver(std::size_t size_of_script);

    struct Answer {
        std::size_t size = 0; // of the puzzle, in bytes
        std::string text;
    };

    // Solves the puzzle at the start of this text. Gives nothing if there is none.
    [[nodiscard]] std::optional<Answer> solve(std::string_view script);

private:
    // A piece of a puzzle is a list of words, and mostly, there is only one of them. Without a
    // list, nobody can know what this piece is.
    using Words = std::optional<std::vector<std::string>>;

    // All of these take the part that they understand away from the start of `rest`. If they don't
    // understand it, they change nothing.
    Words list(std::string_view& rest, int depth);
    Words sum(std::string_view& rest, int depth);
    Words piece(std::string_view& rest, int depth);
    Words simple_piece(std::string_view& rest, int depth);
    Words in_quotes(std::string_view& rest);
    Words letter(std::string_view& rest);
    Words letters(std::string_view& rest);
    Words in_brackets(std::string_view& rest, int depth);
    Words joined(std::string_view& rest, int depth);

    // What comes after a piece can change it, such as .Replace('x', 'l')
    bool change(std::vector<std::string>& words, std::string_view& rest, int depth);

    Words join(const std::vector<std::string>& words, std::string_view between);
    Words fill_in(std::string_view pattern, const std::vector<std::string>& words);
    Words replace(std::string_view text, std::string_view from, std::string_view to);

    // Both give false if there has been enough work.
    bool work(std::size_t amount = 1);
    bool add(std::string& text, std::string_view more);

    std::size_t work_left_;
    std::size_t letters_left_; // for all answers together
    int steps_ = 0;            // of this puzzle. If there are none, it's only a text
};

} // namespace ice
