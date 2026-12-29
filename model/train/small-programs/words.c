/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Counts the lines, words and letters in a file. */

#include <ctype.h>
#include <stdio.h>

int main(int argc, char** argv)
{
    long lines = 0;
    long words = 0;
    long letters = 0;
    int is_in_word = 0;
    int c;
    FILE* file = argc > 1 ? fopen(argv[1], "r") : stdin;
    if (file == NULL) {
        perror(argv[1]);
        return 1;
    }
    while ((c = fgetc(file)) != EOF) {
        ++letters;
        lines += c == '\n';
        if (isspace(c)) {
            is_in_word = 0;
        } else if (!is_in_word) {
            is_in_word = 1;
            ++words;
        }
    }
    fclose(file);
    printf("%ld lines, %ld words, %ld letters\n", lines, words, letters);
    return 0;
}
