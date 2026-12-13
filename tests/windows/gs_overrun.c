/* Windows only: overruns a stack buffer so the /GS security cookie check fails. */
#include <stdio.h>
#include <string.h>
__declspec(noinline) static void copy_name(const char *src) {
    char buf[8];
    strcpy(buf, src);
    printf("%s\n", buf);
}
int main(void) { copy_name("this string is much longer than eight bytes"); return 0; }
