/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The player has to find a word, letter by letter. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int main(void)
{
    const char* words[] = {"keyboard", "monitor", "program", "compiler", "pointer"};
    const char* word;
    char shown[32];
    int tries = 8;
    size_t i;
    srand((unsigned)time(NULL));
    word = words[rand() % 5];
    memset(shown, 0, sizeof shown);
    memset(shown, '_', strlen(word));
    while (tries > 0 && strcmp(shown, word) != 0) {
        char letter;
        int is_right = 0;
        printf("%s  (%d tries left) ", shown, tries);
        if (scanf(" %c", &letter) != 1)
            return 1;
        for (i = 0; i < strlen(word); ++i) {
            if (word[i] == letter) {
                shown[i] = letter;
                is_right = 1;
            }
        }
        if (!is_right)
            --tries;
    }
    printf(tries > 0 ? "Yes, it's %s\n" : "No, it was %s\n", word);
    system("pause");
    return 0;
}
