#include <stdint.h>
#include <stdio.h>
#include <string.h>

// Dead code, conditions with a fixed answer, a function pointer and a changing key.
static const uint8_t hidden[] = {
    0x67, 0xf8, 0xa4, 0x3d, 0x50, 0x60, 0x59, 0x40, 0xbe, 0xe7, 0xae, 0xb2,
    0xf1, 0xa9, 0x8f, 0x50, 0xd0, 0xa0, 0x66, 0x6c, 0x58, 0xf4, 0x3b, 0x1d,
    0xfd, 0x81
};

// x * (x + 1) is always even.
static int always_true(unsigned x) { return (x * (x + 1)) % 2 == 0; }

static int decoy_check(const char *input) {
    return strcmp(input, "FLAG{n0t_th3_r34l_0n3}") == 0;
}

static int real_check(const char *input) {
    uint8_t key = 0x21;
    size_t i;
    for (i = 0; i < sizeof(hidden); i++) {
        if ((uint8_t)(input[i] + key) != hidden[i]) return 0;
        key = (uint8_t)(key * 5 + 7);
    }
    return input[i] == 0;
}

typedef int (*check_fn)(const char *);

int main(void) {
    char input[128] = {0};
    printf("Enter flag: ");
    if (fgets(input, sizeof(input), stdin) == NULL) return 1;
    input[strcspn(input, "\n")] = 0;

    volatile unsigned seed = 7;
    check_fn fn = always_true(seed) ? real_check : decoy_check;
    printf(fn(input) ? "Correct!\n" : "Wrong!\n");
    return 0;
}
