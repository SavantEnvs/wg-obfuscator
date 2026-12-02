// fuzz_packet — UDP datagrams through wg-obfuscator's packet pipeline.
//
// Replays a sequence of datagrams through the same calls, in the same order, as the per-packet
// code in main() (wg-obfuscator.c, "Handle incoming data from the clients" / "Handle data from the
// server"): is_obfuscated -> masking_unwrap_from_client/_from_server (STUN autodetect, Binding
// Request/Response, Data Indication unwrap) -> decode -> handshake state machine ->
// masking_on_handshake_req_* (STUN Binding Request build) -> encode (dummy padding) ->
// masking_data_wrap_to_* (STUN wrap into the prebuffer), then masking_on_timer.
//
// Input layout:
//   byte 0      mode: bits 0-1 masking (0 NONE, 1 STUN, 2/3 AUTO), bit 2 allow-clean,
//               bits 3-5 max-dummy (value * 32, i.e. 0..224)
//   then records [dir:1][len:2 LE][payload:len]; dir bit 0: 0 = from client, 1 = from server.
//
// State kept across inputs on purpose: the keystream cache in obfuscation.c, which is keyed by
// packet length only and assumes one key per process (as the daemon has) — so the key is fixed.
// Everything else (config, client entry, buffer, rand seed, clock) is reset per input.
// Sockets are -1: the masking send callbacks then fail with EBADF, which the code handles.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include "wg-obfuscator.h"
#include "obfuscation.h"
#include "masking.h"
#include "masking_stun.h"

#define FUZZ_KEY "wg-obfuscator-fuzz-key"
#define MAX_RECORDS 16

static uint8_t full_buffer[BUFFER_SIZE + PREBUFFER_SIZE] __attribute__((aligned(16)));

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    verbose = -1; // logging off (all log() calls are gated on verbose >= level)
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return -1;
    obfuscator_config_t config;
    memset(&config, 0, sizeof(config));
    uint8_t mode = data[0];
    switch (mode & 3) {
    case 0: config.masking_handler = NULL; config.masking_handler_set = 1; break;
    case 1: config.masking_handler = &stun_masking_handler; config.masking_handler_set = 1; break;
    default: config.masking_handler = NULL; config.masking_handler_set = 0; break;
    }
    config.allow_clean = (mode >> 2) & 1;
    config.max_dummy_length_data = ((mode >> 3) & 7) * 32;
    config.max_clients = MAX_CLIENTS_DEFAULT;
    config.idle_timeout = IDLE_TIMEOUT_DEFAULT;
    strcpy(config.xor_key, FUZZ_KEY);
    config.xor_key_set = 1;
    int key_length = (int)strlen(config.xor_key);
    int listen_sock = -1;

    struct sockaddr_in sender_addr = {0}, forward_addr = {0};
    sender_addr.sin_family = AF_INET;
    sender_addr.sin_port = htons(40000);
    sender_addr.sin_addr.s_addr = htonl(0x7f000002);
    forward_addr.sin_family = AF_INET;
    forward_addr.sin_port = htons(51820);
    forward_addr.sin_addr.s_addr = htonl(0x7f000001);

    srand(1);
    long now = 100000;
    client_entry_t *client_entry = NULL;

    size_t pos = 1;
    for (int rec = 0; rec < MAX_RECORDS && pos + 3 <= size; ++rec) {
        uint8_t dir = data[pos] & 1;
        size_t len = data[pos + 1] | (data[pos + 2] << 8);
        pos += 3;
        if (len > size - pos) len = size - pos;
        now += 1;

        memset(full_buffer, 0, sizeof(full_buffer));
        uint8_t *buffer = full_buffer + PREBUFFER_SIZE;
        memcpy(buffer, data + pos, len);
        pos += len;
        int length = (int)len;

        if (dir == 0) {
            /* *** from the client (main(): listen_sock branch) *** */
            uint8_t obfuscated = length >= 4 && is_obfuscated(buffer);
            masking_handler_t *masking_handler = config.masking_handler;
            if (obfuscated) {
                length = masking_unwrap_from_client(&buffer, length, &config, client_entry, listen_sock,
                                                    &sender_addr, &forward_addr, &masking_handler);
                if (length <= 0) continue;
            }
            if (length < 4) continue;
            uint8_t version = client_entry ? client_entry->version : OBFUSCATION_VERSION;
            if (obfuscated) {
                int original_length = length;
                length = decode(buffer, length, config.xor_key, key_length, &version);
                if (length < 4 || length > original_length) continue;
            }
            if (WG_TYPE(buffer) == WG_TYPE_HANDSHAKE) {
                if (!client_entry) {
                    client_entry = calloc(1, sizeof(*client_entry));
                    if (!client_entry) continue;
                    client_entry->version = OBFUSCATION_VERSION;
                    memcpy(&client_entry->client_addr, &sender_addr, sizeof(sender_addr));
                    client_entry->server_sock = -1;
                    client_entry->last_activity_time = now;
                    client_entry->last_incoming_time = 0;
                    client_entry->masking_handler = masking_handler;
                }
                if (config.allow_clean) {
                    client_entry->client_clean = !obfuscated;
                    if (client_entry->client_clean) client_entry->masking_handler = NULL;
                }
                if (!obfuscated && !client_entry->client_clean) {
                    masking_on_handshake_req_from_client(&config, client_entry, listen_sock, &sender_addr, &forward_addr);
                }
                client_entry->handshake_direction = DIR_CLIENT_TO_SERVER;
                client_entry->last_handshake_request_time = now;
            } else if (WG_TYPE(buffer) == WG_TYPE_HANDSHAKE_RESP) {
                if (!client_entry) continue;
                if (now - client_entry->last_handshake_request_time > HANDSHAKE_TIMEOUT) continue;
                if (client_entry->handshake_direction != DIR_SERVER_TO_CLIENT) continue;
                client_entry->handshaked = 1;
                client_entry->client_obfuscated = obfuscated;
                client_entry->server_obfuscated = !obfuscated;
                client_entry->last_handshake_time = now;
            } else if (!client_entry || !client_entry->handshaked) {
                continue;
            }
            if (version < client_entry->version) client_entry->version = version;
            if (!obfuscated && !client_entry->client_clean) {
                length = encode(buffer, length, config.xor_key, key_length, client_entry->version,
                                config.max_dummy_length_data);
                if (length < 4) continue;
                length = masking_data_wrap_to_server(&buffer, length, &config, client_entry, listen_sock, &forward_addr);
            }
            client_entry->last_activity_time = now;
        } else {
            /* *** from the server (main(): server_sock branch) *** */
            if (!client_entry) continue;
            uint8_t obfuscated = length >= 4 && is_obfuscated(buffer);
            if (obfuscated) {
                length = masking_unwrap_from_server(&buffer, length, &config, client_entry, listen_sock, &forward_addr);
                if (length <= 0) continue;
            }
            if (length < 4) continue;
            uint8_t version = client_entry->version;
            if (obfuscated) {
                int original_length = length;
                length = decode(buffer, length, config.xor_key, key_length, &version);
                if (length < 4 || length > original_length) continue;
            }
            if (WG_TYPE(buffer) == WG_TYPE_HANDSHAKE) {
                if (!obfuscated && !client_entry->client_clean) {
                    masking_on_handshake_req_from_server(&config, client_entry, listen_sock, &client_entry->client_addr, &forward_addr);
                }
                client_entry->handshake_direction = DIR_SERVER_TO_CLIENT;
                client_entry->last_handshake_request_time = now;
            } else if (WG_TYPE(buffer) == WG_TYPE_HANDSHAKE_RESP) {
                if (now - client_entry->last_handshake_request_time > HANDSHAKE_TIMEOUT) continue;
                if (client_entry->handshake_direction != DIR_CLIENT_TO_SERVER) continue;
                client_entry->handshaked = 1;
                client_entry->client_obfuscated = !obfuscated && !client_entry->client_clean;
                client_entry->server_obfuscated = obfuscated;
                client_entry->last_handshake_time = now;
            } else if (!client_entry->handshaked) {
                continue;
            }
            if (version < client_entry->version) client_entry->version = version;
            if (!obfuscated && !client_entry->client_clean) {
                length = encode(buffer, length, config.xor_key, key_length, client_entry->version,
                                config.max_dummy_length_data);
                if (length < 4) continue;
                length = masking_data_wrap_to_client(&buffer, length, &config, client_entry, listen_sock, &forward_addr);
            }
            client_entry->last_activity_time = now;
            client_entry->last_incoming_time = now;
        }
    }

    if (client_entry) {
        // The periodic masking timer (main() calls it every timer_interval_s per client).
        masking_on_timer(&config, client_entry, listen_sock, &forward_addr);
        free(client_entry);
    }
    return 0;
}
