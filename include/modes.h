#ifndef MODES_H
#define MODES_H

#include <stdint.h>
#include <stdio.h>

/*
 * DES-CBC independent encrypt and decrypt functions.
 * Returns 1 on success, 0 on error (e.g., invalid ciphertext length or padding).
 */
int des_cbc_encrypt(const uint8_t key[8],
                    const uint8_t iv[8],
                    const uint8_t *plaintext,
                    size_t pt_len,
                    uint8_t *ciphertext,
                    size_t *ct_len,
                    int trace);

int des_cbc_decrypt(const uint8_t key[8],
                    const uint8_t iv[8],
                    const uint8_t *ciphertext,
                    size_t ct_len,
                    uint8_t *plaintext,
                    size_t *pt_len,
                    int trace);

/*
 * DES-CTR independent encrypt and decrypt functions.
 * Supports arbitrary byte length without padding.
 */
void des_ctr_encrypt(const uint8_t key[8],
                     const uint8_t nonce_counter[8],
                     const uint8_t *plaintext,
                     size_t len,
                     uint8_t *ciphertext,
                     int trace);

void des_ctr_decrypt(const uint8_t key[8],
                     const uint8_t nonce_counter[8],
                     const uint8_t *ciphertext,
                     size_t len,
                     uint8_t *plaintext,
                     int trace);

/*
 * AES-128-CBC independent encrypt and decrypt functions.
 * Returns 1 on success, 0 on error (e.g., invalid ciphertext length or padding).
 */
int aes128_cbc_encrypt(const uint8_t key[16],
                       const uint8_t iv[16],
                       const uint8_t *plaintext,
                       size_t pt_len,
                       uint8_t *ciphertext,
                       size_t *ct_len,
                       int trace);

int aes128_cbc_decrypt(const uint8_t key[16],
                       const uint8_t iv[16],
                       const uint8_t *ciphertext,
                       size_t ct_len,
                       uint8_t *plaintext,
                       size_t *pt_len,
                       int trace);

/*
 * AES-128-CTR independent encrypt and decrypt functions.
 * Supports arbitrary byte length without padding.
 */
void aes128_ctr_encrypt(const uint8_t key[16],
                        const uint8_t nonce_counter[16],
                        const uint8_t *plaintext,
                        size_t len,
                        uint8_t *ciphertext,
                        int trace);

void aes128_ctr_decrypt(const uint8_t key[16],
                        const uint8_t nonce_counter[16],
                        const uint8_t *ciphertext,
                        size_t len,
                        uint8_t *plaintext,
                        int trace);

#endif /* MODES_H */
