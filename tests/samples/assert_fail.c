#include <assert.h>
static int checked_div(int a, int b) { assert(b != 0 && "divisor must be non-zero"); return a / b; }
int main(void) { return checked_div(10, 0); }
