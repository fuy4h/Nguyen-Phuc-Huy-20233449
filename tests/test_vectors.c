#include "common.h"
#include "des.h"
#include "aes128.h"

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

int main(void) {
    int ok = 1;
    ok &= test_des_fips();
    ok &= test_aes128_fips();
    return ok ? 0 : 1;
}
