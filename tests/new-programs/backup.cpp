// SPDX-License-Identifier: GPL-3.0-or-later
// Copies everything that is new or has changed into another folder.

#include <exception>
#include <filesystem>
#include <iostream>

namespace fs = std::filesystem;

int main(int argc, char** argv)
{
    if (argc != 3) {
        std::cerr << "usage: backup <from> <to>\n";
        return 2;
    }
    try {
        int count = 0;
        for (const fs::directory_entry& file : fs::recursive_directory_iterator(argv[1])) {
            if (!file.is_regular_file()) {
                continue;
            }
            const fs::path to = argv[2] / fs::relative(file.path(), argv[1]);
            if (fs::exists(to) && fs::last_write_time(to) >= file.last_write_time()) {
                continue;
            }
            fs::create_directories(to.parent_path());
            fs::copy_file(file.path(), to, fs::copy_options::overwrite_existing);
            ++count;
        }
        std::cout << "Copied " << count << " files\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
