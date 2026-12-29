/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Prints a multiplication table. */

#include <stdio.h>

int main(void)
{
    int size = 10;
    int row;
    int column;
    printf("How large should it be? ");
    if (scanf("%d", &size) != 1 || size < 1 || size > 30) {
        size = 10;
    }
    for (row = 1; row <= size; ++row) {
        for (column = 1; column <= size; ++column) {
            printf("%5d", row * column);
        }
        printf("\n");
    }
    return 0;
}
