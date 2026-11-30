#include "common.h"
#include "des.h"
#include "aes128.h"
#include "modes.h"

static int test_des_fips(void) {
    const uint8_t key[8] = {0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1};
    const uint8_t pt[8]  = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    const uint8_t expected_ct[8] = {0x85, 0xE8, 0x13, 0x54, 0x0F, 0x0A, 0xB4, 0x05};

    uint64_t subkeys[DES_ROUNDS];
    uint8_t ct[8];
    uint8_t dec[8];

    des_key_schedule(key, subkeys, 0);
    des_encrypt_block(pt, ct, subkeys, 0);
    des_decrypt_block(ct, dec, subkeys, 0);

    if (!mem_eq(ct, expected_ct, 8)) {
        printf("[FAIL] DES FIPS encrypt mismatch\n");
        return 0;
    }
    if (!mem_eq(dec, pt, 8)) {
        printf("[FAIL] DES FIPS decrypt mismatch\n");
        return 0;
    }
    printf("[PASS] DES FIPS 46-3 vector\n");
    return 1;
}

static int test_aes128_fips(void) {
    const uint8_t key[16] = {
        0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
        0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
    };
    const uint8_t pt[16] = {
        0x32, 0x43, 0xF6, 0xA8, 0x88, 0x5A, 0x30, 0x8D,
        0x31, 0x31, 0x98, 0xA2, 0xE0, 0x37, 0x07, 0x34
    };
    const uint8_t expected_ct[16] = {
        0x39, 0x25, 0x84, 0x1D, 0x02, 0xDC, 0x09, 0xFB,
        0xDC, 0x11, 0x85, 0x97, 0x19, 0x6A, 0x0B, 0x32
    };

    uint8_t round_keys[AES128_ROUNDS + 1][AES128_BLOCK_SIZE];
    uint8_t ct[16];
    uint8_t dec[16];

    aes128_key_expansion(key, round_keys, 0);
    aes128_encrypt_block(pt, ct, round_keys, 0);
    aes128_decrypt_block(ct, dec, round_keys, 0);

    if (!mem_eq(ct, expected_ct, 16)) {
        printf("[FAIL] AES-128 FIPS 197 encrypt mismatch\n");
        return 0;
    }
    if (!mem_eq(dec, pt, 16)) {
        printf("[FAIL] AES-128 FIPS 197 decrypt mismatch\n");
        return 0;
    }
    printf("[PASS] AES-128 FIPS 197 vector\n");
    return 1;
}

static int test_modes_arbitrary_lengths(void) {
    const uint8_t des_key[8] = {0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1};
    const uint8_t des_iv[8]  = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};

    const uint8_t aes_key[16] = {
        0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
        0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
    };
    const uint8_t aes_iv[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };

    const size_t lengths[] = {0, 1, 7, 8, 9, 15, 16, 17, 100};
    const size_t num_lengths = sizeof(lengths) / sizeof(lengths[0]);

    uint8_t pt[128];
    uint8_t ct[128];
    uint8_t dec[128];

    for (size_t i = 0; i < sizeof(pt); i++) {
        pt[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
    }

    for (size_t idx = 0; idx < num_lengths; idx++) {
        size_t len = lengths[idx];
        size_t ct_len = 0;
        size_t dec_len = 0;

        /* DES-CBC */
        if (!des_cbc_encrypt(des_key, des_iv, pt, len, ct, &ct_len, 0) ||
            !des_cbc_decrypt(des_key, des_iv, ct, ct_len, dec, &dec_len, 0) ||
            dec_len != len || (len > 0 && !mem_eq(dec, pt, len))) {
            printf("[FAIL] DES-CBC length %zu\n", len);
            return 0;
        }

        /* DES-CTR */
        des_ctr_encrypt(des_key, des_iv, pt, len, ct, 0);
        des_ctr_decrypt(des_key, des_iv, ct, len, dec, 0);
        if (len > 0 && !mem_eq(dec, pt, len)) {
            printf("[FAIL] DES-CTR length %zu\n", len);
            return 0;
        }

        /* AES-128-CBC */
        if (!aes128_cbc_encrypt(aes_key, aes_iv, pt, len, ct, &ct_len, 0) ||
            !aes128_cbc_decrypt(aes_key, aes_iv, ct, ct_len, dec, &dec_len, 0) ||
            dec_len != len || (len > 0 && !mem_eq(dec, pt, len))) {
            printf("[FAIL] AES-128-CBC length %zu\n", len);
            return 0;
        }

        /* AES-128-CTR */
        aes128_ctr_encrypt(aes_key, aes_iv, pt, len, ct, 0);
        aes128_ctr_decrypt(aes_key, aes_iv, ct, len, dec, 0);
        if (len > 0 && !mem_eq(dec, pt, len)) {
            printf("[FAIL] AES-128-CTR length %zu\n", len);
            return 0;
        }
    }

    printf("[PASS] CBC and CTR modes across all test lengths (0..100 bytes)\n");
    return 1;
}

int main(void) {
    int ok = 1;
    ok &= test_des_fips();
    ok &= test_aes128_fips();
    ok &= test_modes_arbitrary_lengths();
    return ok ? 0 : 1;
}
