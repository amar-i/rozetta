#include <stdio.h>
#include <string.h>

static int check_part1(const char *s) {
    // First 4 chars must be "GATE"
    return strncmp(s, "GATE", 4) == 0;
}

static int check_part2(const char *s) {
    // Chars 4-7 must be 'k33p'
    if (s[4] != 'k') return 0;
    if (s[5] != '3') return 0;
    if (s[6] != '3') return 0;
    if (s[7] != 'p') return 0;
    return 1;
}

static int check_part3(const char *s) {
    // Remaining chars must be "3r_th3_g4t3"
    return strcmp(s + 8, "3r_th3_g4t3") == 0;
}

int main(void) {
    char input[64] = {0};
    printf("Enter password: ");
    if (fgets(input, sizeof(input), stdin) == NULL) return 1;
    input[strcspn(input, "\n")] = 0;

    if (check_part1(input) && check_part2(input) && check_part3(input)) {
        printf("FLAG{%s}\n", input);
        return 0;
    }
    printf("Access denied.\n");
    return 1;
}
