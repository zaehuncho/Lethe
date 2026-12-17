/* Iterative Fibonacci: a loop with a 2-successor conditional edge and a
 * cross-block value (the loop induction variable) -- exercises control-flow
 * flattening's fixStack() PHI/cross-block demotion. */
#include <stdio.h>

static long long fib(int n) {
    long long a = 0, b = 1;
    for (int i = 0; i < n; i++) {
        long long t = a + b;
        a = b;
        b = t;
    }
    return a;
}

int main(void) {
    for (int i = 0; i <= 20; i++) {
        printf("%lld\n", fib(i));
    }
    return 0;
}
