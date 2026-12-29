// SPDX-License-Identifier: GPL-3.0-or-later
// Adds up how much space every kind of file needs.

#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <string>

int main(int argc, char** argv)
{
    std::map<std::string, std::uintmax_t> sizes;
    for (const auto& file : std::filesystem::recursive_directory_iterator(argc > 1 ? argv[1] : "."))
        if (file.is_regular_file())
            sizes[file.path().extension().string()] += file.file_size();
    std::ofstream out("sizes.txt");
    for (const auto& [kind, size] : sizes)
        out << kind << ' ' << size << '\n';
    std::filesystem::copy_file("sizes.txt", "copy.txt",
                               std::filesystem::copy_options::overwrite_existing);
}
