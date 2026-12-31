#include <stdio.h>
#include <string.h>

int main(int argc, char *argv[]) {
    const char *flag = "FLAG{r34d_th3_str1ngs_l0l}";
    const char *banner = "Enter the secret: ";
    const char *win = "Correct! You found it.";
    const char *lose = "Wrong! Try again.";
    char input[128];

    printf("%s", banner);
    if (fgets(input, sizeof(input), stdin) == NULL) return 1;
    // Remove newline
    input[strcspn(input, "\n")] = 0;

    if (strcmp(input, flag) == 0) {
        printf("%s\n", win);
        return 0;
    }
    printf("%s\n", lose);
    return 1;
}
