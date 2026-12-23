#include <iconv.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern iconv_t ohos_iconv_open(const char *, const char *);
extern size_t ohos_iconv(iconv_t, char **, size_t *, char **, size_t *);
int *___errno_location(void) { return __errno_location(); }
int main(void) {
    char input[] = {(char)0xc8, (char)0x41, (char)0x42};
    char *in = input;
    size_t in_left = sizeof(input);
    unsigned char *allocation = malloc(16);
    if (!allocation) return 2;
    memset(allocation, 0xa5, 16);
    char *out = (char *)allocation + 1;
    size_t out_left = 6;
    iconv_t cd = ohos_iconv_open("UTF-8", "EUC-KR");
    if (cd == (iconv_t)-1) return 3;
    size_t result = ohos_iconv(cd, &in, &in_left, &out, &out_left);
    printf("guard=%02x result=%zu errno=%d\n", allocation[0], result, errno);
    free(allocation);
    return 0;
}
