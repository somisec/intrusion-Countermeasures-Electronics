// SPDX-License-Identifier: GPL-3.0-or-later
// Counts prime numbers with every core of the processor.

#include <atomic>
#include <chrono>
#include <cmath>
#include <iostream>
#include <thread>
#include <vector>

int main()
{
    std::atomic<long> primes = 0;
    std::atomic<int> next = 2;
    std::vector<std::thread> threads;
    for (unsigned i = 0; i < std::thread::hardware_concurrency(); ++i)
        threads.emplace_back([&] {
            for (int n; (n = next++) < 1000000;) {
                bool is_prime = true;
                for (int d = 2; d <= std::sqrt(n) && is_prime; ++d)
                    is_prime = n % d != 0;
                primes += is_prime;
            }
        });
    for (auto& t : threads)
        t.join();
    std::cout << primes << '\n';
}
