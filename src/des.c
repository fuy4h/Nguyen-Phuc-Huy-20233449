#include "des.h"
#include "common.h"

/* Initial Permutation (IP) */
static const uint8_t DES_IP[64] = {
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17,  9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7
};

/* Final Permutation (IP^-1) */
static const uint8_t DES_FP[64] = {
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41,  9, 49, 17, 57, 25
};

/* Expansion table E (32 bits -> 48 bits) */
static const uint8_t DES_E[48] = {
    32,  1,  2,  3,  4,  5,
     4,  5,  6,  7,  8,  9,
     8,  9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32,  1
};

/* Permutation P (32 bits -> 32 bits) */
static const uint8_t DES_P[32] = {
    16,  7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9,
    19, 13, 30,  6, 22, 11,  4, 25
};

/* Permuted Choice 1 (64 bits -> 56 bits) */
static const uint8_t DES_PC1[56] = {
    57, 49, 41, 33, 25, 17,  9,
     1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27,
    19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
     7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29,
    21, 13,  5, 28, 20, 12,  4
};

/* Permuted Choice 2 (56 bits -> 48 bits) */
static const uint8_t DES_PC2[48] = {
    14, 17, 11, 24,  1,  5,  3, 28,
    15,  6, 21, 10, 23, 19, 12,  4,
    26,  8, 16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55, 30, 40,
    51, 45, 33, 48, 44, 49, 39, 56,
    34, 53, 46, 42, 50, 36, 29, 32
};

/* Left-shift schedule per round */
static const uint8_t DES_SHIFTS[DES_ROUNDS] = {
    1, 1, 2, 2, 2, 2, 2, 2,
    1, 2, 2, 2, 2, 2, 2, 1
};

/* 8 DES S-Boxes (FIPS 46-3) */
static const uint8_t DES_SBOX[8][4][16] = {
    /* S1 */
    {
        {14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7},
        { 0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8},
        { 4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0},
        {15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13}
    },
    /* S2 */
    {
        {15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10},
        { 3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5},
        { 0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15},
        {13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9}
    },
    /* S3 */
    {
        {10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8},
        {13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1},
        {13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7},
        { 1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12}
    },
    /* S4 */
    {
        { 7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15},
        {13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9},
        {10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4},
        { 3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14}
    },
    /* S5 */
    {
        { 2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9},
        {14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6},
        { 4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14},
        {11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3}
    },
    /* S6 */
    {
        {12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11},
        {10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8},
        { 9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6},
        { 4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13}
    },
    /* S7 */
    {
        { 4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1},
        {13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6},
        { 1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2},
        { 6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12}
    },
    /* S8 */
    {
        {13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7},
        { 1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2},
        { 7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8},
        { 2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11}
    }
};

static uint64_t bytes_to_u64(const uint8_t b[8]) {
    uint64_t val = 0;
    for (int i = 0; i < 8; i++) {
        val = (val << 8) | (uint64_t)b[i];
    }
    return val;
}

static void u64_to_bytes(uint64_t val, uint8_t b[8]) {
    for (int i = 7; i >= 0; i--) {
        b[i] = (uint8_t)(val & 0xFFU);
        val >>= 8;
    }
}

/* Permute `in` (MSB-first, 1-indexed bit positions) into `out_len` bits */
static uint64_t permute(uint64_t in, int in_len, const uint8_t *table, int out_len) {
    uint64_t out = 0;
    for (int i = 0; i < out_len; i++) {
        int bit_pos = in_len - table[i];
        uint64_t bit = (in >> bit_pos) & 1ULL;
        out = (out << 1) | bit;
    }
    return out;
}

static uint32_t rotl28(uint32_t val, uint8_t shift) {
    return ((val << shift) | (val >> (28 - shift))) & 0x0FFFFFFFU;
}

void des_key_schedule(const uint8_t key[DES_KEY_SIZE],
                      uint64_t subkeys[DES_ROUNDS],
                      int trace) {
    uint64_t key64 = bytes_to_u64(key);
    uint64_t key56 = permute(key64, 64, DES_PC1, 56);

    uint32_t c = (uint32_t)((key56 >> 28) & 0x0FFFFFFFU);
    uint32_t d = (uint32_t)(key56 & 0x0FFFFFFFU);

    if (trace) {
        printf("=== DES Key Schedule ===\n");
        printf("Key (64-bit) : %016llX\n", (unsigned long long)key64);
        printf("PC-1 -> C0   : %07X, D0: %07X\n", c, d);
    }

    for (int i = 0; i < DES_ROUNDS; i++) {
        c = rotl28(c, DES_SHIFTS[i]);
        d = rotl28(d, DES_SHIFTS[i]);
        uint64_t cd = (((uint64_t)c) << 28) | (uint64_t)d;
        subkeys[i] = permute(cd, 56, DES_PC2, 48);

        if (trace) {
            printf("Round %2d     : C=%07X D=%07X -> K%02d=%012llX\n",
                   i + 1, c, d, i + 1, (unsigned long long)subkeys[i]);
        }
    }
}

static uint32_t des_feistel(uint32_t r, uint64_t subkey) {
    uint64_t expanded = permute((uint64_t)r, 32, DES_E, 48);
    uint64_t xored = expanded ^ subkey;
    uint32_t sbox_out = 0;

    for (int box = 0; box < 8; box++) {
        int shift = (7 - box) * 6;
        uint8_t chunk = (uint8_t)((xored >> shift) & 0x3FU);
        uint8_t row = (uint8_t)(((chunk & 0x20U) >> 4) | (chunk & 0x01U));
        uint8_t col = (uint8_t)((chunk >> 1) & 0x0FU);
        sbox_out = (sbox_out << 4) | (uint32_t)DES_SBOX[box][row][col];
    }

    return (uint32_t)permute((uint64_t)sbox_out, 32, DES_P, 32);
}

static void des_crypt_block(const uint8_t in[DES_BLOCK_SIZE],
                            uint8_t out[DES_BLOCK_SIZE],
                            const uint64_t subkeys[DES_ROUNDS],
                            int decrypt,
                            int trace) {
    uint64_t block = bytes_to_u64(in);
    uint64_t ip = permute(block, 64, DES_IP, 64);

    uint32_t l = (uint32_t)(ip >> 32);
    uint32_t r = (uint32_t)(ip & 0xFFFFFFFFU);

    if (trace) {
        printf("=== DES %s Block Trace ===\n", decrypt ? "Decrypt" : "Encrypt");
        printf("Input        : %016llX\n", (unsigned long long)block);
        printf("After IP     : L0=%08X R0=%08X\n", l, r);
    }

    for (int i = 0; i < DES_ROUNDS; i++) {
        int k_idx = decrypt ? (DES_ROUNDS - 1 - i) : i;
        uint32_t f_val = des_feistel(r, subkeys[k_idx]);
        uint32_t next_l = r;
        uint32_t next_r = l ^ f_val;
        l = next_l;
        r = next_r;

        if (trace) {
            printf("Round %2d (K%02d): L=%08X R=%08X f(R,K)=%08X\n",
                   i + 1, k_idx + 1, l, r, f_val);
        }
    }

    uint64_t pre_fp = (((uint64_t)r) << 32) | (uint64_t)l;
    uint64_t fp = permute(pre_fp, 64, DES_FP, 64);
    u64_to_bytes(fp, out);

    if (trace) {
        printf("Before FP    : %016llX\n", (unsigned long long)pre_fp);
        printf("After FP     : %016llX\n", (unsigned long long)fp);
    }
}

void des_encrypt_block(const uint8_t in[DES_BLOCK_SIZE],
                       uint8_t out[DES_BLOCK_SIZE],
                       const uint64_t subkeys[DES_ROUNDS],
                       int trace) {
    des_crypt_block(in, out, subkeys, 0, trace);
}

void des_decrypt_block(const uint8_t in[DES_BLOCK_SIZE],
                       uint8_t out[DES_BLOCK_SIZE],
                       const uint64_t subkeys[DES_ROUNDS],
                       int trace) {
    des_crypt_block(in, out, subkeys, 1, trace);
}
