#include <stdlib.h>
#include <string.h>
static void release(char *p) { free(p); }
int main(void) {
    char *buf = malloc(64);
    strcpy(buf, "hello");
    release(buf);
    release(buf);
    return 0;
}
