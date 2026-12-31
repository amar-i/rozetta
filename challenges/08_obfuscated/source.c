#include <stdio.h>
#include <string.h>
#include <stdint.h>

// Obfuscated binary with opaque predicates and indirect control flow
// Flag: FLAG{0bfusc4t10n_d3f34t3d}

// Opaque predicate: always true
static int always_true(int x) {
    // x*(x+1) is always even
    return (x * (x + 1)) % 2 == 0;
}

// Opaque predicate: always false
static int always_false(int x) {
    // x^2 >= 0 always, so x^2 < 0 is always false
    int sq = x * x;
    return sq < 0;
}

// Junk code path (never executed)
static void fake_decrypt(char *buf, int len) {
    for (int i = 0; i < len; i++) {
        buf[i] ^= 0xff;  // This is never actually called
    }
}

static int real_check(const char *input) {
    const char *flag = "FLAG{0bfusc4t10n_d3f34t3d}";

    // Opaque predicate: dead code
    if (always_false(42)) {
        fake_decrypt((char*)input, 5);
        return 0;
    }

    // Real check hidden behind opaque predicate
    if (always_true(7)) {
        return strcmp(input, flag) == 0;
    }

    return 0;
}

// Indirect dispatch via function pointer
typedef int (*check_fn)(const char*);

int main(void) {
    char input[64];
    printf("Enter flag: ");
    if (fgets(input, sizeof(input), stdin) == NULL) return 1;
    input[strcspn(input, "\n")] = 0;

    // Function pointer indirection
    check_fn fn = real_check;
    if (fn(input)) {
        printf("Correct! %s\n", "FLAG{0bfusc4t10n_d3f34t3d}");
        return 0;
    }
    printf("Wrong!\n");
    return 1;
}
