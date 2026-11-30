#include "modes.h"
#include "common.h"
#include "des.h"
#include "aes128.h"

static void increment_counter(uint8_t *counter, size_t len) {
    for (size_t i = len; i > 0; i--) {
        counter[i - 1]++;
        if (counter[i - 1] != 0) {
            break;
        }
    }
}

/* ==================== DES-CBC ==================== */

int des_cbc_encrypt(const uint8_t key[8],
                    const uint8_t iv[8],
                    const uint8_t *plaintext,
                    size_t pt_len,
                    uint8_t *ciphertext,
                    size_t *ct_len,
                    int trace) {
    uint64_t subkeys[DES_ROUNDS];
    des_key_schedule(key, subkeys, trace);

    uint8_t prev[DES_BLOCK_SIZE];
    mem_copy(prev, iv, DES_BLOCK_SIZE);

    size_t full_blocks = pt_len / DES_BLOCK_SIZE;
    size_t rem = pt_len % DES_BLOCK_SIZE;

    for (size_t b = 0; b < full_blocks; b++) {
        uint8_t xored[DES_BLOCK_SIZE];
        xor_bytes(xored, plaintext + b * DES_BLOCK_SIZE, prev, DES_BLOCK_SIZE);
        des_encrypt_block(xored, ciphertext + b * DES_BLOCK_SIZE, subkeys, (trace && b == 0));
        mem_copy(prev, ciphertext + b * DES_BLOCK_SIZE, DES_BLOCK_SIZE);
    }

    uint8_t padded_last[DES_BLOCK_SIZE];
    pkcs7_pad(plaintext + full_blocks * DES_BLOCK_SIZE, rem, padded_last, DES_BLOCK_SIZE);

    uint8_t xored[DES_BLOCK_SIZE];
    xor_bytes(xored, padded_last, prev, DES_BLOCK_SIZE);
    des_encrypt_block(xored, ciphertext + full_blocks * DES_BLOCK_SIZE, subkeys, (trace && full_blocks == 0));

    *ct_len = (full_blocks + 1) * DES_BLOCK_SIZE;
    return 1;
}

int des_cbc_decrypt(const uint8_t key[8],
                    const uint8_t iv[8],
                    const uint8_t *ciphertext,
                    size_t ct_len,
                    uint8_t *plaintext,
                    size_t *pt_len,
                    int trace) {
    if (ct_len == 0 || (ct_len % DES_BLOCK_SIZE) != 0) {
        return 0;
    }

    uint64_t subkeys[DES_ROUNDS];
    des_key_schedule(key, subkeys, trace);

    uint8_t prev[DES_BLOCK_SIZE];
    mem_copy(prev, iv, DES_BLOCK_SIZE);

    size_t blocks = ct_len / DES_BLOCK_SIZE;
    for (size_t b = 0; b < blocks; b++) {
        const uint8_t *ct_block = ciphertext + b * DES_BLOCK_SIZE;
        uint8_t dec[DES_BLOCK_SIZE];
        des_decrypt_block(ct_block, dec, subkeys, (trace && b == 0));
        xor_bytes(plaintext + b * DES_BLOCK_SIZE, dec, prev, DES_BLOCK_SIZE);
        mem_copy(prev, ct_block, DES_BLOCK_SIZE);
    }

    return pkcs7_unpad(plaintext, ct_len, DES_BLOCK_SIZE, pt_len);
}

/* ==================== DES-CTR ==================== */

void des_ctr_encrypt(const uint8_t key[8],
                     const uint8_t nonce_counter[8],
                     const uint8_t *plaintext,
                     size_t len,
                     uint8_t *ciphertext,
                     int trace) {
    uint64_t subkeys[DES_ROUNDS];
    des_key_schedule(key, subkeys, trace);

    uint8_t counter[DES_BLOCK_SIZE];
    mem_copy(counter, nonce_counter, DES_BLOCK_SIZE);

    size_t offset = 0;
    size_t block_idx = 0;
    while (offset < len) {
        uint8_t keystream[DES_BLOCK_SIZE];
        des_encrypt_block(counter, keystream, subkeys, (trace && block_idx == 0));

        size_t chunk = len - offset;
        if (chunk > DES_BLOCK_SIZE) {
            chunk = DES_BLOCK_SIZE;
        }
        xor_bytes(ciphertext + offset, plaintext + offset, keystream, chunk);

        increment_counter(counter, DES_BLOCK_SIZE);
        offset += chunk;
        block_idx++;
    }
}

void des_ctr_decrypt(const uint8_t key[8],
                     const uint8_t nonce_counter[8],
                     const uint8_t *ciphertext,
                     size_t len,
                     uint8_t *plaintext,
                     int trace) {
    uint64_t subkeys[DES_ROUNDS];
    des_key_schedule(key, subkeys, trace);

    uint8_t counter[DES_BLOCK_SIZE];
    mem_copy(counter, nonce_counter, DES_BLOCK_SIZE);

    size_t offset = 0;
    size_t block_idx = 0;
    while (offset < len) {
        uint8_t keystream[DES_BLOCK_SIZE];
        des_encrypt_block(counter, keystream, subkeys, (trace && block_idx == 0));

        size_t chunk = len - offset;
        if (chunk > DES_BLOCK_SIZE) {
            chunk = DES_BLOCK_SIZE;
        }
        xor_bytes(plaintext + offset, ciphertext + offset, keystream, chunk);

        increment_counter(counter, DES_BLOCK_SIZE);
        offset += chunk;
        block_idx++;
    }
}

/* ==================== AES-128-CBC ==================== */

int aes128_cbc_encrypt(const uint8_t key[16],
                       const uint8_t iv[16],
                       const uint8_t *plaintext,
                       size_t pt_len,
                       uint8_t *ciphertext,
                       size_t *ct_len,
                       int trace) {
    uint8_t round_keys[AES128_ROUNDS + 1][AES128_BLOCK_SIZE];
    aes128_key_expansion(key, round_keys, trace);

    uint8_t prev[AES128_BLOCK_SIZE];
    mem_copy(prev, iv, AES128_BLOCK_SIZE);

    size_t full_blocks = pt_len / AES128_BLOCK_SIZE;
    size_t rem = pt_len % AES128_BLOCK_SIZE;

    for (size_t b = 0; b < full_blocks; b++) {
        uint8_t xored[AES128_BLOCK_SIZE];
        xor_bytes(xored, plaintext + b * AES128_BLOCK_SIZE, prev, AES128_BLOCK_SIZE);
        aes128_encrypt_block(xored, ciphertext + b * AES128_BLOCK_SIZE, round_keys, (trace && b == 0));
        mem_copy(prev, ciphertext + b * AES128_BLOCK_SIZE, AES128_BLOCK_SIZE);
    }

    uint8_t padded_last[AES128_BLOCK_SIZE];
    pkcs7_pad(plaintext + full_blocks * AES128_BLOCK_SIZE, rem, padded_last, AES128_BLOCK_SIZE);

    uint8_t xored[AES128_BLOCK_SIZE];
    xor_bytes(xored, padded_last, prev, AES128_BLOCK_SIZE);
    aes128_encrypt_block(xored, ciphertext + full_blocks * AES128_BLOCK_SIZE, round_keys, (trace && full_blocks == 0));

    *ct_len = (full_blocks + 1) * AES128_BLOCK_SIZE;
    return 1;
}

int aes128_cbc_decrypt(const uint8_t key[16],
                       const uint8_t iv[16],
                       const uint8_t *ciphertext,
                       size_t ct_len,
                       uint8_t *plaintext,
                       size_t *pt_len,
                       int trace) {
    if (ct_len == 0 || (ct_len % AES128_BLOCK_SIZE) != 0) {
        return 0;
    }

    uint8_t round_keys[AES128_ROUNDS + 1][AES128_BLOCK_SIZE];
    aes128_key_expansion(key, round_keys, trace);

    uint8_t prev[AES128_BLOCK_SIZE];
    mem_copy(prev, iv, AES128_BLOCK_SIZE);

    size_t blocks = ct_len / AES128_BLOCK_SIZE;
    for (size_t b = 0; b < blocks; b++) {
        const uint8_t *ct_block = ciphertext + b * AES128_BLOCK_SIZE;
        uint8_t dec[AES128_BLOCK_SIZE];
        aes128_decrypt_block(ct_block, dec, round_keys, (trace && b == 0));
        xor_bytes(plaintext + b * AES128_BLOCK_SIZE, dec, prev, AES128_BLOCK_SIZE);
        mem_copy(prev, ct_block, AES128_BLOCK_SIZE);
    }

    return pkcs7_unpad(plaintext, ct_len, AES128_BLOCK_SIZE, pt_len);
}

/* ==================== AES-128-CTR ==================== */

void aes128_ctr_encrypt(const uint8_t key[16],
                        const uint8_t nonce_counter[16],
                        const uint8_t *plaintext,
                        size_t len,
                        uint8_t *ciphertext,
                        int trace) {
    uint8_t round_keys[AES128_ROUNDS + 1][AES128_BLOCK_SIZE];
    aes128_key_expansion(key, round_keys, trace);

    uint8_t counter[AES128_BLOCK_SIZE];
    mem_copy(counter, nonce_counter, AES128_BLOCK_SIZE);

    size_t offset = 0;
    size_t block_idx = 0;
    while (offset < len) {
        uint8_t keystream[AES128_BLOCK_SIZE];
        aes128_encrypt_block(counter, keystream, round_keys, (trace && block_idx == 0));

        size_t chunk = len - offset;
        if (chunk > AES128_BLOCK_SIZE) {
            chunk = AES128_BLOCK_SIZE;
        }
        xor_bytes(ciphertext + offset, plaintext + offset, keystream, chunk);

        increment_counter(counter, AES128_BLOCK_SIZE);
        offset += chunk;
        block_idx++;
    }
}

void aes128_ctr_decrypt(const uint8_t key[16],
                        const uint8_t nonce_counter[16],
                        const uint8_t *ciphertext,
                        size_t len,
                        uint8_t *plaintext,
                        int trace) {
    uint8_t round_keys[AES128_ROUNDS + 1][AES128_BLOCK_SIZE];
    aes128_key_expansion(key, round_keys, trace);

    uint8_t counter[AES128_BLOCK_SIZE];
    mem_copy(counter, nonce_counter, AES128_BLOCK_SIZE);

    size_t offset = 0;
    size_t block_idx = 0;
    while (offset < len) {
        uint8_t keystream[AES128_BLOCK_SIZE];
        aes128_encrypt_block(counter, keystream, round_keys, (trace && block_idx == 0));

        size_t chunk = len - offset;
        if (chunk > AES128_BLOCK_SIZE) {
            chunk = AES128_BLOCK_SIZE;
        }
        xor_bytes(plaintext + offset, ciphertext + offset, keystream, chunk);

        increment_counter(counter, AES128_BLOCK_SIZE);
        offset += chunk;
        block_idx++;
    }
}
