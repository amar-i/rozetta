#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <stdlib.h>
#include <unistd.h>

// Flag built at runtime to avoid string in binary
static void build_flag(char *out) {
    // FLAG{byt3s_h1d3_1n_pl41n_s1ght}
    const unsigned char parts[] = {
        'F','L','A','G','{',
        'b','y','t','3','s','_',
        'h','1','d','3','_',
        '1','n','_','p','l','4','1','n','_',
        's','1','g','h','t','}',
        0
    };
    memcpy(out, parts, sizeof(parts));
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
