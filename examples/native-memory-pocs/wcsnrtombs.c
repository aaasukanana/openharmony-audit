#define _GNU_SOURCE
#include <errno.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

extern size_t ohos_wcsnrtombs(char *, const wchar_t **, size_t, size_t, mbstate_t *);

int main(void) {
    if (!setlocale(LC_CTYPE, "C.UTF-8")) return 2;
    const wchar_t input[] = { 0x20ac, 0 };
    const wchar_t *cursor = input;
    char *output = malloc(2);
    if (!output) return 3;
    size_t n = ohos_wcsnrtombs(output, &cursor, 1, 2, NULL);
    printf("converted=%zu consumed=%td errno=%d\n", n, cursor-input, errno);
    free(output);
    return 0;
}
