#include <stdio.h>
struct account { int id; double balance; };
static double read_balance(struct account *acct) { return acct->balance; }
int main(void) {
    struct account *acct = NULL;
    printf("%f\n", read_balance(acct));
    return 0;
}
