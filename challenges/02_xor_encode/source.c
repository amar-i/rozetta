#include <stdio.h>
#include <string.h>

// The flag, with every byte XORed with 0x37.
static const unsigned char encoded[] = {
    0x71, 0x7b, 0x76, 0x70, 0x4c, 0x4f, 0x58, 0x45, 0x68, 0x06, 0x44, 0x68,
    0x59, 0x07, 0x43, 0x68, 0x44, 0x04, 0x54, 0x42, 0x45, 0x04, 0x4a
};

int main(void) {
    char input[128];
    printf("Enter the flag: ");
    if (fgets(input, sizeof(input), stdin) == NULL) return 1;
    input[strcspn(input, "\n")] = 0;

    if (strlen(input) != sizeof(encoded)) {
        printf("Wrong!\n");
        return 1;
    }
    for (size_t i = 0; i < sizeof(encoded); i++) {
        if ((input[i] ^ 0x37) != encoded[i]) {
            printf("Wrong!\n");
            return 1;
        }
    }
    printf("Correct!\n");
    return 0;
}
