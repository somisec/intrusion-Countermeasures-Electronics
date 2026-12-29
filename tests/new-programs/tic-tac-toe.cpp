// SPDX-License-Identifier: GPL-3.0-or-later
// Tic-tac-toe in the terminal, with colours and a beep at the end.

#include <windows.h>

#include <array>
#include <iostream>

std::array<char, 9> board{'1', '2', '3', '4', '5', '6', '7', '8', '9'};

void draw()
{
    const HANDLE terminal = GetStdHandle(STD_OUTPUT_HANDLE);
    SetConsoleCursorPosition(terminal, {0, 0});
    for (std::size_t i = 0; i < board.size(); ++i) {
        const WORD colour = board[i] == 'X' ? 12 : board[i] == 'O' ? 10 : 7;
        SetConsoleTextAttribute(terminal, colour);
        std::cout << board[i] << (i % 3 == 2 ? '\n' : ' ');
    }
    SetConsoleTextAttribute(terminal, 7);
}

bool has_won(char player)
{
    constexpr std::size_t lines[][3] = {{0, 1, 2}, {3, 4, 5}, {6, 7, 8}, {0, 3, 6},
                                        {1, 4, 7}, {2, 5, 8}, {0, 4, 8}, {2, 4, 6}};
    for (const auto& line : lines) {
        if (board[line[0]] == player && board[line[1]] == player && board[line[2]] == player) {
            return true;
        }
    }
    return false;
}

int main()
{
    SetConsoleTitleA("Tic-tac-toe");
    char player = 'X';
    for (int turn = 0; turn < 9;) {
        draw();
        std::cout << player << ", where do you want to go? ";
        std::size_t place = 0;
        if (!(std::cin >> place)) {
            return 1;
        }
        if (place < 1 || place > 9 || board[place - 1] == 'X' || board[place - 1] == 'O') {
            continue;
        }
        board[place - 1] = player;
        if (has_won(player)) {
            draw();
            std::cout << player << " has won!\n";
            Beep(800, 300);
            return 0;
        }
        player = player == 'X' ? 'O' : 'X';
        ++turn;
    }
    std::cout << "Nobody has won.\n";
}
