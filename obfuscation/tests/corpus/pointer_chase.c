/* Pointer-chasing over a fixed, deterministic linked structure: exercises
 * loads/stores through pointers and a loop-carried pointer value across
 * flattened dispatcher iterations. Fully deterministic (no randomness, no
 * uninitialized reads), so stdout is reproducible byte-for-byte. */
#include <stdio.h>

typedef struct Node {
    struct Node *next;
    int value;
} Node;

int main(void) {
    enum { COUNT = 512, STEPS = 4096 };
    static Node nodes[COUNT];

    for (int i = 0; i < COUNT; i++) {
        nodes[i].value = i;
        nodes[i].next = &nodes[(i * 37 + 11) % COUNT];
    }

    Node *cur = &nodes[0];
    long long sum = 0;
    for (int step = 0; step < STEPS; step++) {
        sum += cur->value;
        cur = cur->next;
    }

    printf("%lld\n", sum);
    return 0;
}
