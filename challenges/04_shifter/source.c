#include <stdio.h>
#include <string.h>
#include <stdlib.h>

// Flag: FLAG{sh1ft3d_and_enc0d3d}
// Encoding: ROT13 then base64
// ROT13("FLAG{sh1ft3d_and_enc0d3d}") = "SYNT{fu1sg3q_naq_rap0q3q}"
// base64("SYNT{fu1sg3q_naq_rap0q3q}") = "U1lOVHtmdTFzZzNxX25hcV9yYXAwcTNxfQ=="

static const char *encoded = "U1lOVHtmdTFzZzNxX25hcV9yYXAwcTNxfQ==";

static void rot13(char *s) {
    for (; *s; s++) {
        if (*s >= 'A' && *s <= 'Z') *s = 'A' + (*s - 'A' + 13) % 26;
        else if (*s >= 'a' && *s <= 'z') *s = 'a' + (*s - 'a' + 13) % 26;
    }
}

static int b64decode(const char *src, char *dst, size_t dstlen) {
    static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t len = strlen(src);
    size_t out = 0;
    for (size_t i = 0; i < len && out < dstlen - 1; i += 4) {
        int a = strchr(table, src[i]) ? (int)(strchr(table, src[i]) - table) : 0;
        int b = strchr(table, src[i+1]) ? (int)(strchr(table, src[i+1]) - table) : 0;
        int c = (i+2 < len && src[i+2] != '=') ? (strchr(table, src[i+2]) ? (int)(strchr(table, src[i+2]) - table) : 0) : 0;
        int d = (i+3 < len && src[i+3] != '=') ? (strchr(table, src[i+3]) ? (int)(strchr(table, src[i+3]) - table) : 0) : 0;
        if (out < dstlen-1) dst[out++] = (a << 2) | (b >> 4);
        if (out < dstlen-1 && i+2 < len && src[i+2] != '=') dst[out++] = ((b & 0xf) << 4) | (c >> 2);
        if (out < dstlen-1 && i+3 < len && src[i+3] != '=') dst[out++] = ((c & 0x3) << 6) | d;
    }
    dst[out] = 0;
    return (int)out;
}

int main(void) {
    char decoded[256] = {0};
    b64decode(encoded, decoded, sizeof(decoded));
    rot13(decoded);

    char input[256];
    printf("Enter the flag: ");
    if (fgets(input, sizeof(input), stdin) == NULL) return 1;
    input[strcspn(input, "\n")] = 0;

    if (strcmp(input, decoded) == 0) {
        printf("Correct!\n");
        return 0;
    }
    printf("Nope!\n");
    return 1;
}
