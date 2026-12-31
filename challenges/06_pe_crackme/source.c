#include <stdio.h>
#include <string.h>
#include <windows.h>

// Windows PE crackme
// Password derived from ComputerName XOR'd with a constant
// For CTF purposes, we hardcode the check

static int check_serial(const char *serial) {
    // Serial: W1N-CR4CK-ME-N0W
    static const char expected[] = "W1N-CR4CK-ME-N0W";
    return strcmp(serial, expected) == 0;
}

int main(void) {
    char serial[64];
    printf("Enter serial key: ");
    if (fgets(serial, sizeof(serial), stdin) == NULL) return 1;
    serial[strcspn(serial, "\n")] = 0;

    if (check_serial(serial)) {
        MessageBoxA(NULL, "FLAG{p3_cr4ckm3_w1nn3r}", "Correct!", MB_OK);
        printf("FLAG{p3_cr4ckm3_w1nn3r}\n");
        return 0;
    }
    MessageBoxA(NULL, "Wrong serial!", "Error", MB_OK | MB_ICONERROR);
    printf("Wrong serial!\n");
    return 1;
}
