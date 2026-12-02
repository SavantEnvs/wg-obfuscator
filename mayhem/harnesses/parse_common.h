// Shared by the config/argv AFL drivers: print the parsed configuration (stdout), so the
// drivers double as a known-answer oracle for mayhem/test.sh.
#include <stdio.h>
#include "wg-obfuscator.h"
#include "masking.h"

static void dump_config(const obfuscator_config_t *c) {
    printf("section=%s\n", section_name);
    printf("listen_port=%d set=%d\n", c->listen_port, c->listen_port_set);
    printf("target=%s set=%d\n", c->forward_host_port, c->forward_host_port_set);
    printf("key=%s set=%d\n", c->xor_key, c->xor_key_set);
    printf("source_if=%s set=%d\n", c->client_interface, c->client_interface_set);
    printf("static_bindings=%s set=%d\n", c->static_bindings ? c->static_bindings : "(null)", c->static_bindings_set);
    printf("max_clients=%d idle_timeout=%ld in_timeout=%ld max_dummy=%d\n",
           c->max_clients, c->idle_timeout, c->in_timeout, c->max_dummy_length_data);
    printf("fwmark=%u allow_clean=%d verbose=%d\n", c->fwmark, c->allow_clean, verbose);
    printf("masking=%s set=%d\n", c->masking_handler ? c->masking_handler->name : "(none)", c->masking_handler_set);
    printf("log_file=%s set=%d log_timestamps=%d resolve_interval=%ld\n",
           c->log_file, c->log_file_set, c->log_timestamps, c->resolve_interval);
}
