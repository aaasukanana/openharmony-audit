#include <stdlib.h>
#include <string.h>

struct Buf { char *p; int n; };

static struct Buf *make_buf(int n) {
    struct Buf *b = (struct Buf *)malloc(sizeof(struct Buf));
    b->p = (char *)malloc(n);
    b->n = n;
    return b;
}

int handle(int n) {
    struct Buf *b = make_buf(n);
    free(b->p);
    b->p[0] = 'x';          /* use after free */
    return b->p[1];
}

int main(int argc, char **argv) { return handle(argc); }
