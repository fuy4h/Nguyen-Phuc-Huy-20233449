#include "common.h"
#include "des.h"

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

int main(void) {
    int ok = 1;
    ok &= test_des_fips();
    return ok ? 0 : 1;
}
