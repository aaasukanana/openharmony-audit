#include <stdio.h>
#include <wchar.h>

int main(void)
{
    fwide(stderr, 1);
    int result = fwprintf(stderr, L"%1$d %2$d %3$d %4$d %5$d %6$d %7$d %8$d %9$d\n", 1, 2, 3, 4, 5, 6, 7, 8, 9);
    return result < 0 ? 2 : 0;
}
