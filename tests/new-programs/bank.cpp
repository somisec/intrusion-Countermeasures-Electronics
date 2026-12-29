// SPDX-License-Identifier: GPL-3.0-or-later
// Keeps some accounts in a text file.

#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>

struct Account {
    std::string name;
    double money = 0;
};

using Accounts = std::map<int, Account>;

Accounts load(const std::string& path)
{
    Accounts accounts;
    std::ifstream file(path);
    int number = 0;
    Account account;
    while (file >> number >> account.name >> account.money) {
        accounts[number] = account;
    }
    return accounts;
}

void save(const std::string& path, const Accounts& accounts)
{
    std::ofstream file(path);
    for (const auto& [number, account] : accounts) {
        file << number << ' ' << account.name << ' ' << account.money << '\n';
    }
}

int main()
{
    Accounts accounts = load("accounts.txt");
    std::string command;
    while (std::cout << "new, add, list or quit: ", std::cin >> command) {
        if (command == "new") {
            Account account;
            std::cin >> account.name;
            accounts[static_cast<int>(accounts.size()) + 1] = account;
        } else if (command == "add") {
            int number = 0;
            double money = 0;
            std::cin >> number >> money;
            accounts[number].money += money;
        } else if (command == "list") {
            for (const auto& [number, account] : accounts) {
                std::cout << std::setw(4) << number << ' ' << account.name << ' ' << std::fixed
                          << std::setprecision(2) << account.money << '\n';
            }
        } else {
            break;
        }
    }
    save("accounts.txt", accounts);
}
