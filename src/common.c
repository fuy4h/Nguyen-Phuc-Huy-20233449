#include "common.h"

void mem_copy(uint8_t *dst, const uint8_t *src, size_t len) {
    for (size_t i = 0; i < len; i++) {
        dst[i] = src[i];
    }
}

void mem_zero(uint8_t *dst, size_t len) {
    for (size_t i = 0; i < len; i++) {
        dst[i] = 0;
    }
}

int mem_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

size_t str_len(const char *s) {
    size_t len = 0;
    while (s[len] != '\0') {
        len++;
    }
    return len;
}

void xor_bytes(uint8_t *dst, const uint8_t *a, const uint8_t *b, size_t len) {
    for (size_t i = 0; i < len; i++) {
        dst[i] = (uint8_t)(a[i] ^ b[i]);
    }
}

void print_hex(const char *label, const uint8_t *data, size_t len) {
    if (label != NULL) {
        printf("%s", label);
    }
    for (size_t i = 0; i < len; i++) {
        printf("%02X", data[i]);
    }
    printf("\n");
}

size_t pkcs7_pad(const uint8_t *in, size_t in_len, uint8_t *out, size_t block_size) {
    size_t pad = block_size - (in_len % block_size);
    if (in_len > 0) {
        mem_copy(out, in, in_len);
    }
    for (size_t i = 0; i < pad; i++) {
        out[in_len + i] = (uint8_t)pad;
    }
    return in_len + pad;
}

int pkcs7_unpad(const uint8_t *in, size_t in_len, size_t block_size, size_t *out_len) {
    if (in_len == 0 || (in_len % block_size) != 0) {
        return 0;
    }
    uint8_t pad = in[in_len - 1];
    if (pad == 0 || pad > block_size) {
        return 0;
    }
    for (size_t i = 0; i < pad; i++) {
        if (in[in_len - 1 - i] != pad) {
            return 0;
        }
    }
    *out_len = in_len - pad;
    return 1;
}
