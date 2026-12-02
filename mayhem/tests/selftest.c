// selftest — known-answer tests for wg-obfuscator's obfuscation and STUN masking code.
// Prints "PASS <name>" / "FAIL <name>: why" per test; mayhem/test.sh checks every expected name.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include "wg-obfuscator.h"
#include "obfuscation.h"
#include "masking.h"
#include "masking_stun.h"

static int failures = 0;
#define CHECK(name, cond, ...) do { if (cond) printf("PASS %s\n", name); \
    else { printf("FAIL %s: ", name); printf(__VA_ARGS__); printf("\n"); failures++; } } while (0)

// The original bit-by-bit keystream (the cached implementation must match it byte for byte).
static void ref_xor(uint8_t *buf, int length, const char *key, int key_length) {
    uint8_t crc = 0;
    for (int i = 0; i < length; i++) {
        uint8_t inbyte = (uint8_t)(key[i % key_length] + length + key_length);
        for (int j = 0; j < 8; j++) {
            uint8_t mix = (crc ^ inbyte) & 1;
            crc >>= 1;
            if (mix) crc ^= 0x8C;
            inbyte >>= 1;
        }
        buf[i] ^= crc;
    }
}

static uint32_t ref_crc32(const uint8_t *p, size_t n) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        crc ^= p[i];
        for (int k = 0; k < 8; k++) crc = (crc & 1) ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
    }
    return ~crc;
}

static uint8_t captured[2048];
static int captured_len = -1;
static ssize_t capture_cb(uint8_t *b, int len) {
    if (len > (int)sizeof(captured)) len = sizeof(captured);
    memcpy(captured, b, len);
    captured_len = len;
    return len;
}

static uint8_t full[BUFFER_SIZE + PREBUFFER_SIZE] __attribute__((aligned(16)));

int main(void) {
    char key[] = "test";
    int kl = 4;
    verbose = -1;

    // 1. xor_data matches the reference keystream, incl. lengths beyond the cache row limit.
    {
        int lens[] = {1, 4, 32, 148, 255, 256, 257, 1420, 2048, 2049, 3000, 65535};
        int ok = 1, bad = 0;
        static uint8_t a[65535], b[65535];
        for (size_t t = 0; t < sizeof(lens) / sizeof(lens[0]); t++) {
            int n = lens[t];
            for (int i = 0; i < n; i++) a[i] = b[i] = (uint8_t)(i * 7 + 3);
            xor_data(a, n, key, kl);
            ref_xor(b, n, key, kl);
            if (memcmp(a, b, n)) { ok = 0; bad = n; break; }
        }
        CHECK("xor_matches_reference", ok, "mismatch at length %d", bad);
        // known answer: first bytes of the keystream for 8 zero bytes
        uint8_t z[8] = {0}, r[8] = {0};
        xor_data(z, 8, key, kl);
        ref_xor(r, 8, key, kl);
        int nonzero = 0;
        for (int i = 0; i < 8; i++) nonzero |= z[i];
        CHECK("xor_known_answer", nonzero && !memcmp(z, r, 8), "keystream wrong");
        xor_data(z, 8, key, kl);
        int zero = 1;
        for (int i = 0; i < 8; i++) zero &= z[i] == 0;
        CHECK("xor_involution", zero, "xor twice did not restore the data");
    }

    // 2. encode/decode round trip for each WireGuard packet type.
    {
        int types[] = {WG_TYPE_HANDSHAKE, WG_TYPE_HANDSHAKE_RESP, WG_TYPE_COOKIE, WG_TYPE_DATA};
        int sizes[] = {148, 92, 64, 1400};
        int ok = 1, grew = 0, obf = 1;
        srand(7);
        for (int t = 0; t < 4; t++) {
            uint8_t *buf = full + PREBUFFER_SIZE;
            static uint8_t orig[2048];
            memset(full, 0, sizeof(full));
            orig[0] = types[t]; orig[1] = orig[2] = orig[3] = 0;
            for (int i = 4; i < sizes[t]; i++) orig[i] = (uint8_t)(i ^ 0x5a);
            memcpy(buf, orig, sizes[t]);
            int el = encode(buf, sizes[t], key, kl, 1, 4);
            if (el < sizes[t]) ok = 0;
            if (el > sizes[t]) grew = 1;
            if (!is_obfuscated(buf)) obf = 0;
            uint8_t ver = 1; // decode() only writes it for version-0 (unobfuscated-looking) packets
            int dl = decode(buf, el, key, kl, &ver);
            if (dl != sizes[t] || ver != 1 || memcmp(buf, orig, sizes[t])) ok = 0;
        }
        CHECK("encode_decode_roundtrip", ok, "decoded packet differs from original");
        CHECK("encode_adds_padding", grew, "no dummy padding added to handshakes");
        CHECK("encode_obfuscates_type", obf, "encoded packet still looks like WireGuard");
        // version 0 (old clients): plain xor, decode reports version 0
        uint8_t p[32] = {WG_TYPE_DATA, 0, 0, 0, 9, 9, 9};
        uint8_t q[32];
        memcpy(q, p, 32);
        int el = encode(q, 32, key, kl, 0, 4);
        uint8_t ver = 99;
        int dl = decode(q, el, key, kl, &ver);
        CHECK("decode_version0", el == 32 && dl == 32 && ver == 0 && !memcmp(p, q, 32), "v0 round trip wrong");
    }

    // 3. STUN Data Indication wrap/unwrap through the masking handler.
    {
        uint8_t *buf = full + PREBUFFER_SIZE;
        memset(full, 0, sizeof(full));
        for (int i = 0; i < 100; i++) buf[i] = (uint8_t)(0xA0 + i);
        uint8_t *ptr = buf;
        obfuscator_config_t cfg = {0};
        int wl = stun_masking_handler.on_data_wrap(&ptr, 100, &cfg, NULL, DIR_CLIENT_TO_SERVER, NULL, NULL, NULL, NULL);
        int hdr_ok = wl == 124 && ptr == buf - 24 && ptr[0] == 0x01 && ptr[1] == 0x15 &&
                     !memcmp(ptr + 4, COOKIE_BE, 4) && ptr[20] == 0x00 && ptr[21] == 0x13 &&
                     ptr[22] == 0 && ptr[23] == 100;
        CHECK("stun_wrap_header", hdr_ok, "wrap returned %d", wl);
        struct sockaddr_in src = {0};
        src.sin_family = AF_INET;
        int ul = stun_masking_handler.on_data_unwrap(&ptr, wl, &cfg, NULL, DIR_CLIENT_TO_SERVER, &src, &src, capture_cb, capture_cb);
        CHECK("stun_unwrap_roundtrip", ul == 100 && ptr == buf && buf[0] == 0xA0 && buf[99] == (uint8_t)(0xA0 + 99),
              "unwrap returned %d", ul);
        uint8_t junk[40] = {0x01, 0x15, 0, 20, 0x21, 0x12, 0xA4, 0x42};
        junk[20] = 0x00; junk[21] = 0x13; junk[22] = 0x01; junk[23] = 0x00; // data length 256 > packet
        ptr = junk;
        ul = stun_masking_handler.on_data_unwrap(&ptr, 40, &cfg, NULL, DIR_CLIENT_TO_SERVER, &src, &src, capture_cb, capture_cb);
        CHECK("stun_unwrap_rejects_overlong", ul < 0 && ptr == junk, "overlong data attr accepted (%d)", ul);
        uint8_t plain[32] = {0x04, 0, 0, 0};
        ptr = plain;
        ul = stun_masking_handler.on_data_unwrap(&ptr, 32, &cfg, NULL, DIR_CLIENT_TO_SERVER, &src, &src, capture_cb, capture_cb);
        CHECK("stun_unwrap_rejects_non_stun", ul < 0, "non-STUN packet accepted (%d)", ul);
    }

    // 4. Binding Request -> Binding Success Response with XOR-MAPPED-ADDRESS and FINGERPRINT.
    {
        uint8_t *buf = full + PREBUFFER_SIZE;
        memset(full, 0, sizeof(full));
        uint8_t req[20] = {0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42,
                           1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        memcpy(buf, req, 20);
        struct sockaddr_in src = {0};
        src.sin_family = AF_INET;
        src.sin_port = htons(12345);
        src.sin_addr.s_addr = htonl(0xC0A80102); // 192.168.1.2
        uint8_t *ptr = buf;
        obfuscator_config_t cfg = {0};
        captured_len = -1;
        int r = stun_masking_handler.on_data_unwrap(&ptr, 20, &cfg, NULL, DIR_CLIENT_TO_SERVER, &src, &src, capture_cb, capture_cb);
        int ok = r == 0 && captured_len == 40 && captured[0] == 0x01 && captured[1] == 0x01 &&
                 captured[2] == 0 && captured[3] == 20 && !memcmp(captured + 8, req + 8, 12);
        CHECK("stun_binding_response", ok, "r=%d len=%d", r, captured_len);
        uint16_t xport = (captured[26] << 8 | captured[27]) ^ 0x2112;
        uint32_t xaddr = ((uint32_t)captured[28] << 24 | captured[29] << 16 | captured[30] << 8 | captured[31]) ^ 0x2112A442u;
        CHECK("stun_xor_mapped_address", captured[20] == 0x00 && captured[21] == 0x20 && xport == 12345 && xaddr == 0xC0A80102u,
              "port=%u addr=%08x", xport, xaddr);
        uint32_t fp = (uint32_t)captured[36] << 24 | captured[37] << 16 | captured[38] << 8 | captured[39];
        // upstream computes FINGERPRINT before filling in the message length (bytes 2-3 are 0 then)
        uint8_t hdr[32];
        memcpy(hdr, captured, 32);
        hdr[2] = hdr[3] = 0;
        CHECK("stun_fingerprint", captured[32] == 0x80 && captured[33] == 0x28 && fp == (ref_crc32(hdr, 32) ^ 0x5354554eu),
              "fingerprint %08x", fp);
    }

    // 5. Handshake request -> STUN Binding Request sent forward (the 441bcbe code path).
    {
        obfuscator_config_t cfg = {0};
        cfg.masking_handler = &stun_masking_handler;
        cfg.masking_handler_set = 1;
        struct sockaddr_in a = {0};
        a.sin_family = AF_INET;
        captured_len = -1;
        client_entry_t ce;
        memset(&ce, 0, sizeof(ce));
        ce.masking_handler = &stun_masking_handler;
        stun_masking_handler.on_handshake_req(&cfg, &ce, DIR_CLIENT_TO_SERVER, &a, &a, capture_cb, capture_cb);
        uint32_t fp = (uint32_t)captured[24] << 24 | captured[25] << 16 | captured[26] << 8 | captured[27];
        uint8_t hdr[20];
        memcpy(hdr, captured, 20);
        hdr[2] = hdr[3] = 0; // FINGERPRINT is computed before the length is set (see above)
        int ok = captured_len == 28 && captured[0] == 0x00 && captured[1] == 0x01 && captured[2] == 0 &&
                 captured[3] == 8 && !memcmp(captured + 4, COOKIE_BE, 4) &&
                 fp == (ref_crc32(hdr, 20) ^ 0x5354554eu);
        CHECK("stun_handshake_binding_request", ok, "len=%d", captured_len);
        CHECK("masking_lookup", get_masking_handler_by_name("stun") == &stun_masking_handler &&
              get_masking_handler_by_name("bogus") == NULL, "handler lookup wrong");
    }

    printf("selftest done, %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
