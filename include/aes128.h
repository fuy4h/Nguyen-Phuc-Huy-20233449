#ifndef AES128_H
#define AES128_H

#include <stdint.h>

#define AES128_BLOCK_SIZE 16
#define AES128_KEY_SIZE   16
#define AES128_ROUNDS     10

/*
 * Expand a 16-byte AES-128 key into 11 round keys (16 bytes each).
 * If trace != 0, prints RoundKey[0..10].
 */
void aes128_key_expansion(const uint8_t key[AES128_KEY_SIZE],
                          uint8_t round_keys[AES128_ROUNDS + 1][AES128_BLOCK_SIZE],
                          int trace);

/*
 * Encrypt a single 16-byte block using precomputed AES-128 round keys.
 * If trace != 0, prints state after each step in rounds 0..10.
 */
void aes128_encrypt_block(const uint8_t in[AES128_BLOCK_SIZE],
                          uint8_t out[AES128_BLOCK_SIZE],
                          const uint8_t round_keys[AES128_ROUNDS + 1][AES128_BLOCK_SIZE],
                          int trace);

/*
 * Decrypt a single 16-byte block using precomputed AES-128 round keys.
 * If trace != 0, prints state after each inverse step in rounds 10..0.
 */
void aes128_decrypt_block(const uint8_t in[AES128_BLOCK_SIZE],
                          uint8_t out[AES128_BLOCK_SIZE],
                          const uint8_t round_keys[AES128_ROUNDS + 1][AES128_BLOCK_SIZE],
                          int trace);

#endif /* AES128_H */
