#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int __dns_parse(const unsigned char *, int,
    int (*)(void *, int, const void *, int, const void *), void *);

static int callback(void *ctx, int type, const void *data, int len, const void *packet)
{
    (void)ctx; (void)type; (void)data; (void)len; (void)packet;
    return 0;
}

int main(void)
{
    unsigned char *packet = malloc(12);
    if (!packet) return 2;
    memset(packet, 0, 12);
    packet[5] = 1; /* one question but no bytes after the DNS header */
    int result = __dns_parse(packet, 12, callback, NULL);
    printf("parse_result=%d\n", result);
    free(packet);
    return 0;
}
