#ifndef DES_H
#define DES_H

#include <stdint.h>

#define DES_BLOCK_SIZE 8
#define DES_KEY_SIZE   8
#define DES_ROUNDS     16

/*
 * Generate 16 48-bit round subkeys from an 8-byte DES key.
 * If trace != 0, prints C[i], D[i], and K[i] for each round.
 */
void des_key_schedule(const uint8_t key[DES_KEY_SIZE],
                      uint64_t subkeys[DES_ROUNDS],
                      int trace);

/*
 * Encrypt a single 8-byte block using precomputed DES subkeys.
 * If trace != 0, prints IP, L[i], R[i], f(R,K) for all 16 rounds, and FP.
 */
void des_encrypt_block(const uint8_t in[DES_BLOCK_SIZE],
                       uint8_t out[DES_BLOCK_SIZE],
                       const uint64_t subkeys[DES_ROUNDS],
                       int trace);

/*
 * Decrypt a single 8-byte block using precomputed DES subkeys.
 * If trace != 0, prints IP, L[i], R[i], f(R,K) for all 16 rounds, and FP.
 */
void des_decrypt_block(const uint8_t in[DES_BLOCK_SIZE],
                       uint8_t out[DES_BLOCK_SIZE],
                       const uint64_t subkeys[DES_ROUNDS],
                       int trace);

#endif /* DES_H */
