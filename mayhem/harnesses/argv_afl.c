// argv_afl — the command line through the project's own parse_config(): mini_argp_parse (long
// --k=v / --k v, bundled short -xzvf / -fVAL), margp_find, parse_opt. The input file holds one
// argument per line (up to 64); argv[0] is "wg-obfuscator". AFL file-input target: CLI errors and
// --help call exit() by design. Stops right after parse_config() and prints the result.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "config.h"
#include "parse_common.h"

#define MAX_ARGS 64
#define MAX_INPUT 65536

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <args file>\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("open"); return 2; }
    char *buf = malloc(MAX_INPUT + 1);
    if (!buf) return 2;
    size_t n = fread(buf, 1, MAX_INPUT, f);
    fclose(f);
    buf[n] = 0;

    // Each argument is its own heap allocation (mini_argp writes into argv strings, and ASan
    // then sees an overflow of any single argument).
    char *args[MAX_ARGS + 2];
    int nargs = 0;
    args[nargs++] = strdup("wg-obfuscator");
    char *p = buf, *end = buf + n;
    while (p < end && nargs <= MAX_ARGS) {
        char *nl = memchr(p, '\n', end - p);
        size_t len = nl ? (size_t)(nl - p) : (size_t)(end - p);
        char *a = malloc(len + 1);
        memcpy(a, p, len);
        a[len] = 0;
        args[nargs++] = a;
        if (!nl) break;
        p = nl + 1;
    }
    args[nargs] = NULL;

    obfuscator_config_t config = {0};
    int rc = parse_config(nargs, args, &config);
    if (rc == 0) dump_config(&config);
    free(config.static_bindings);
    for (int i = 0; i < nargs; ++i) free(args[i]);
    free(buf);
    return rc == 0 ? 0 : 1;
}
