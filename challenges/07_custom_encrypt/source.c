#include <stdio.h>
#include <string.h>
#include <stdint.h>

// Custom substitution cipher. The table is shuffled from a seed.

static uint8_t sbox[256];

static void init_sbox(uint32_t seed) {
    // Initialize with identity
    for (int i = 0; i < 256; i++) sbox[i] = (uint8_t)i;
    // Fisher-Yates shuffle with LCG
    uint32_t state = seed;
    for (int i = 255; i > 0; i--) {
        state = state * 1664525 + 1013904223;  // LCG
        int j = state >> 24;  // Top 8 bits
        j = j % (i + 1);
        uint8_t tmp = sbox[i];
        sbox[i] = sbox[j];
        sbox[j] = tmp;
    }
}

static void encrypt(const char *plain, uint8_t *cipher, size_t len) {
    for (size_t i = 0; i < len; i++) {
        cipher[i] = sbox[(uint8_t)plain[i]];
    }
}

// The flag, encrypted with the table made from KEY_SEED.
static const uint8_t enc_flag[] = {
    0xbf, 0xc8, 0x6f, 0xfd, 0x6e, 0x3b, 0x2b, 0xc7, 0xbd, 0xdf, 0x06, 0x92,
    0x3b, 0x77, 0xf8, 0x78, 0x0f, 0xba, 0x92, 0x17, 0xba, 0xdf, 0xca, 0x0f,
    0xa2, 0xcc
};
static const uint32_t KEY_SEED = 0x41424344;

int main(void) {
    init_sbox(KEY_SEED);

    char input[128];
    printf("Enter the flag: ");
    if (fgets(input, sizeof(input), stdin) == NULL) return 1;
    input[strcspn(input, "\n")] = 0;

    uint8_t enc[sizeof(input)];
    size_t len = strlen(input);
    encrypt(input, enc, len);
    if (len == sizeof(enc_flag) && memcmp(enc, enc_flag, len) == 0) {
        printf("Correct!\n");
        return 0;
    }
    printf("Wrong!\n");
    return 1;
}
