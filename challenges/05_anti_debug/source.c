#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <stdlib.h>
#include <unistd.h>

// Each byte is stored with its position and 0x5a mixed in, so it is not a readable string.
static const unsigned char parts[] = {
    0x1c, 0x17, 0x19, 0x1e, 0x25, 0x3d, 0x25, 0x29, 0x61, 0x20, 0x0f, 0x39,
    0x67, 0x33, 0x67, 0x0a, 0x7b, 0x25, 0x17, 0x39, 0x22, 0x7b, 0x7d, 0x23,
    0x1d, 0x30, 0x71, 0x26, 0x2e, 0x33, 0x39
};

static void build_flag(char *out) {
    size_t i;
    for (i = 0; i < sizeof(parts); i++) out[i] = parts[i] ^ 0x5a ^ i;
    out[i] = 0;
}

static int is_debugged(void) {
#ifdef __linux__
    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1) {
        return 1;
    }
    ptrace(PTRACE_DETACH, 0, NULL, NULL);
#endif
    return 0;
}

int main(void) {
    if (is_debugged()) {
        printf("Nice try!\n");
        return 1;
    }

    char flag[64];
    build_flag(flag);

    char input[64];
    printf("Prove you're not a debugger - enter the flag: ");
    if (fgets(input, sizeof(input), stdin) == NULL) return 1;
    input[strcspn(input, "\n")] = 0;

    if (strcmp(input, flag) == 0) {
        printf("Correct! Flag: %s\n", flag);
        return 0;
    }
    printf("Wrong.\n");
    return 1;
}
