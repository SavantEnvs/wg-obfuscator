// config_afl — the INI-style config file (wg-obfuscator -c FILE) through the project's own
// parse_config(): read_config_file (line trimming, comments, [section]s), margp_find on every key,
// parse_opt for every option. AFL file-input target: config errors call exit() by design, and a
// valid config would make the real daemon bind and loop forever, so this driver stops right after
// parse_config() and prints the result.
#include <stdio.h>
#include <stdlib.h>
#include "config.h"
#include "parse_common.h"

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <config file>\n", argv[0]);
        return 2;
    }
    char *args[] = { "wg-obfuscator", "-c", argv[1], NULL };
    obfuscator_config_t config = {0};
    if (parse_config(3, args, &config) != 0) return 1;
    dump_config(&config);
    free(config.static_bindings);
    return 0;
}
