#include "aes128.h"
#include "common.h"

/* AES S-Box (FIPS 197) */
static const uint8_t AES_SBOX[256] = {
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16
};

/* Inverse AES S-Box (FIPS 197) */
static const uint8_t AES_INV_SBOX[256] = {
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D
};

/* Round constants Rcon[1..10] */
static const uint8_t AES_RCON[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36
};

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t res = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1U) {
            res ^= a;
        }
        uint8_t hi = (uint8_t)(a & 0x80U);
        a <<= 1;
        if (hi) {
            a ^= 0x1BU;
        }
        b >>= 1;
    }
    return res;
}

static void state_from_bytes(uint8_t state[4][4], const uint8_t in[16]) {
    for (int col = 0; col < 4; col++) {
        for (int row = 0; row < 4; row++) {
            state[row][col] = in[col * 4 + row];
        }
    }
}

static void bytes_from_state(uint8_t out[16], const uint8_t state[4][4]) {
    for (int col = 0; col < 4; col++) {
        for (int row = 0; row < 4; row++) {
            out[col * 4 + row] = state[row][col];
        }
    }
}

static void print_state(const char *label, const uint8_t state[4][4]) {
    uint8_t flat[16];
    bytes_from_state(flat, state);
    print_hex(label, flat, 16);
}

void aes128_key_expansion(const uint8_t key[AES128_KEY_SIZE],
                          uint8_t round_keys[AES128_ROUNDS + 1][AES128_BLOCK_SIZE],
                          int trace) {
    uint8_t w[44][4];

    for (int i = 0; i < 4; i++) {
        w[i][0] = key[4 * i + 0];
        w[i][1] = key[4 * i + 1];
        w[i][2] = key[4 * i + 2];
        w[i][3] = key[4 * i + 3];
    }

    for (int i = 4; i < 44; i++) {
        uint8_t temp[4];
        for (int j = 0; j < 4; j++) {
            temp[j] = w[i - 1][j];
        }
        if ((i % 4) == 0) {
            uint8_t t0 = temp[0];
            temp[0] = AES_SBOX[temp[1]] ^ AES_RCON[i / 4];
            temp[1] = AES_SBOX[temp[2]];
            temp[2] = AES_SBOX[temp[3]];
            temp[3] = AES_SBOX[t0];
        }
        for (int j = 0; j < 4; j++) {
            w[i][j] = (uint8_t)(w[i - 4][j] ^ temp[j]);
        }
    }

    for (int r = 0; r <= AES128_ROUNDS; r++) {
        for (int col = 0; col < 4; col++) {
            for (int row = 0; row < 4; row++) {
                round_keys[r][col * 4 + row] = w[r * 4 + col][row];
            }
        }
    }

    if (trace) {
        printf("=== AES-128 Key Expansion ===\n");
        for (int r = 0; r <= AES128_ROUNDS; r++) {
            printf("RoundKey[%2d] : ", r);
            print_hex(NULL, round_keys[r], 16);
        }
    }
}

static void add_round_key(uint8_t state[4][4], const uint8_t rk[16]) {
    for (int col = 0; col < 4; col++) {
        for (int row = 0; row < 4; row++) {
            state[row][col] ^= rk[col * 4 + row];
        }
    }
}

static void sub_bytes(uint8_t state[4][4]) {
    for (int row = 0; row < 4; row++) {
        for (int col = 0; col < 4; col++) {
            state[row][col] = AES_SBOX[state[row][col]];
        }
    }
}

static void inv_sub_bytes(uint8_t state[4][4]) {
    for (int row = 0; row < 4; row++) {
        for (int col = 0; col < 4; col++) {
            state[row][col] = AES_INV_SBOX[state[row][col]];
        }
    }
}

static void shift_rows(uint8_t state[4][4]) {
    uint8_t t;
    /* Row 1: left shift 1 */
    t = state[1][0];
    state[1][0] = state[1][1];
    state[1][1] = state[1][2];
    state[1][2] = state[1][3];
    state[1][3] = t;

    /* Row 2: left shift 2 */
    t = state[2][0];
    state[2][0] = state[2][2];
    state[2][2] = t;
    t = state[2][1];
    state[2][1] = state[2][3];
    state[2][3] = t;

    /* Row 3: left shift 3 (right shift 1) */
    t = state[3][3];
    state[3][3] = state[3][2];
    state[3][2] = state[3][1];
    state[3][1] = state[3][0];
    state[3][0] = t;
}

static void inv_shift_rows(uint8_t state[4][4]) {
    uint8_t t;
    /* Row 1: right shift 1 */
    t = state[1][3];
    state[1][3] = state[1][2];
    state[1][2] = state[1][1];
    state[1][1] = state[1][0];
    state[1][0] = t;

    /* Row 2: right shift 2 */
    t = state[2][0];
    state[2][0] = state[2][2];
    state[2][2] = t;
    t = state[2][1];
    state[2][1] = state[2][3];
    state[2][3] = t;

    /* Row 3: right shift 3 (left shift 1) */
    t = state[3][0];
    state[3][0] = state[3][1];
    state[3][1] = state[3][2];
    state[3][2] = state[3][3];
    state[3][3] = t;
}

static void mix_columns(uint8_t state[4][4]) {
    for (int col = 0; col < 4; col++) {
        uint8_t s0 = state[0][col];
        uint8_t s1 = state[1][col];
        uint8_t s2 = state[2][col];
        uint8_t s3 = state[3][col];

        state[0][col] = (uint8_t)(gf_mul(0x02, s0) ^ gf_mul(0x03, s1) ^ s2 ^ s3);
        state[1][col] = (uint8_t)(s0 ^ gf_mul(0x02, s1) ^ gf_mul(0x03, s2) ^ s3);
        state[2][col] = (uint8_t)(s0 ^ s1 ^ gf_mul(0x02, s2) ^ gf_mul(0x03, s3));
        state[3][col] = (uint8_t)(gf_mul(0x03, s0) ^ s1 ^ s2 ^ gf_mul(0x02, s3));
    }
}

static void inv_mix_columns(uint8_t state[4][4]) {
    for (int col = 0; col < 4; col++) {
        uint8_t s0 = state[0][col];
        uint8_t s1 = state[1][col];
        uint8_t s2 = state[2][col];
        uint8_t s3 = state[3][col];

        state[0][col] = (uint8_t)(gf_mul(0x0E, s0) ^ gf_mul(0x0B, s1) ^ gf_mul(0x0D, s2) ^ gf_mul(0x09, s3));
        state[1][col] = (uint8_t)(gf_mul(0x09, s0) ^ gf_mul(0x0E, s1) ^ gf_mul(0x0B, s2) ^ gf_mul(0x0D, s3));
        state[2][col] = (uint8_t)(gf_mul(0x0D, s0) ^ gf_mul(0x09, s1) ^ gf_mul(0x0E, s2) ^ gf_mul(0x0B, s3));
        state[3][col] = (uint8_t)(gf_mul(0x0B, s0) ^ gf_mul(0x0D, s1) ^ gf_mul(0x09, s2) ^ gf_mul(0x0E, s3));
    }
}

void aes128_encrypt_block(const uint8_t in[AES128_BLOCK_SIZE],
                          uint8_t out[AES128_BLOCK_SIZE],
                          const uint8_t round_keys[AES128_ROUNDS + 1][AES128_BLOCK_SIZE],
                          int trace) {
    uint8_t state[4][4];
    state_from_bytes(state, in);

    if (trace) {
        printf("=== AES-128 Encrypt Block Trace ===\n");
        print_state("R00.input    : ", state);
    }

    add_round_key(state, round_keys[0]);
    if (trace) {
        print_state("R00.k_add    : ", state);
    }

    for (int r = 1; r < AES128_ROUNDS; r++) {
        sub_bytes(state);
        if (trace) {
            printf("R%02d.s_box    : ", r);
            print_state(NULL, state);
        }
        shift_rows(state);
        if (trace) {
            printf("R%02d.s_row    : ", r);
            print_state(NULL, state);
        }
        mix_columns(state);
        if (trace) {
            printf("R%02d.m_col    : ", r);
            print_state(NULL, state);
        }
        add_round_key(state, round_keys[r]);
        if (trace) {
            printf("R%02d.k_add    : ", r);
            print_state(NULL, state);
        }
    }

    sub_bytes(state);
    if (trace) {
        print_state("R10.s_box    : ", state);
    }
    shift_rows(state);
    if (trace) {
        print_state("R10.s_row    : ", state);
    }
    add_round_key(state, round_keys[AES128_ROUNDS]);
    if (trace) {
        print_state("R10.output   : ", state);
    }

    bytes_from_state(out, state);
}

void aes128_decrypt_block(const uint8_t in[AES128_BLOCK_SIZE],
                          uint8_t out[AES128_BLOCK_SIZE],
                          const uint8_t round_keys[AES128_ROUNDS + 1][AES128_BLOCK_SIZE],
                          int trace) {
    uint8_t state[4][4];
    state_from_bytes(state, in);

    if (trace) {
        printf("=== AES-128 Decrypt Block Trace ===\n");
        print_state("R10.iinput   : ", state);
    }

    add_round_key(state, round_keys[AES128_ROUNDS]);
    if (trace) {
        print_state("R10.ik_add   : ", state);
    }

    for (int r = AES128_ROUNDS - 1; r >= 1; r--) {
        inv_shift_rows(state);
        if (trace) {
            printf("R%02d.is_row   : ", r + 1);
            print_state(NULL, state);
        }
        inv_sub_bytes(state);
        if (trace) {
            printf("R%02d.is_box   : ", r + 1);
            print_state(NULL, state);
        }
        add_round_key(state, round_keys[r]);
        if (trace) {
            printf("R%02d.ik_add   : ", r);
            print_state(NULL, state);
        }
        inv_mix_columns(state);
        if (trace) {
            printf("R%02d.im_col   : ", r);
            print_state(NULL, state);
        }
    }

    inv_shift_rows(state);
    if (trace) {
        print_state("R01.is_row   : ", state);
    }
    inv_sub_bytes(state);
    if (trace) {
        print_state("R01.is_box   : ", state);
    }
    add_round_key(state, round_keys[0]);
    if (trace) {
        print_state("R00.output   : ", state);
    }

    bytes_from_state(out, state);
}
