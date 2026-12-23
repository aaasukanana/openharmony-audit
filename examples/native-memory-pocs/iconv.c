#include <iconv.h>
extern iconv_t ohos_iconv_open(const char *, const char *);
extern size_t ohos_iconv(iconv_t, char **, size_t *, char **, size_t *);
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

int *___errno_location(void) { return __errno_location(); }

int main(void) {
    char input[] = { (char)0xc8, (char)0x41, (char)0x42 };
    char *in = input;
    size_t in_left = sizeof(input);
    char *outbuf = malloc(6);
    if (!outbuf) return 2;
    char *out = outbuf;
    size_t out_left = 6;
    iconv_t cd = ohos_iconv_open("UTF-8", "EUC-KR");
    if (cd == (iconv_t)-1) return 3;
    size_t result = ohos_iconv(cd, &in, &in_left, &out, &out_left);
    printf("result=%zu errno=%d remaining=%zu advanced=%td\n", result, errno, out_left, out-outbuf);
    free(outbuf);
    return 0;
}
