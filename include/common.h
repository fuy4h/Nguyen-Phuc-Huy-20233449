#ifndef COMMON_H
#define COMMON_H

#include <stdint.h>
#include <stdio.h>

/* Basic memory and string helpers implemented in pure C */
void mem_copy(uint8_t *dst, const uint8_t *src, size_t len);
void mem_zero(uint8_t *dst, size_t len);
int mem_eq(const uint8_t *a, const uint8_t *b, size_t len);
size_t str_len(const char *s);
void xor_bytes(uint8_t *dst, const uint8_t *a, const uint8_t *b, size_t len);

/* Print byte buffer in uppercase hexadecimal */
void print_hex(const char *label, const uint8_t *data, size_t len);

/*
 * PKCS#7 padding and unpadding.
 * pkcs7_pad returns total padded length (always a multiple of block_size).
 * pkcs7_unpad returns 1 if padding is valid, 0 otherwise.
 */
size_t pkcs7_pad(const uint8_t *in, size_t in_len, uint8_t *out, size_t block_size);
int pkcs7_unpad(const uint8_t *in, size_t in_len, size_t block_size, size_t *out_len);

#endif /* COMMON_H */
