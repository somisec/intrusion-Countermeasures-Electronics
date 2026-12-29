// SPDX-License-Identifier: GPL-3.0-or-later
// A game: which number is it?

#include <iostream>
#include <random>
#include <string>

int main()
{
    std::mt19937 dice(std::random_device{}());
    const int number = std::uniform_int_distribution(1, 100)(dice);
    for (int guess = 0; guess != number;) {
        std::cout << "Your guess: ";
        std::cin >> guess;
        std::cout << (guess < number ? "too low\n" : guess > number ? "too high\n" : "right\n");
    }
}
