#include "common.h"
#include "des.h"
#include "aes128.h"
#include "modes.h"

static void run_des_fips_trace(void) {
    const uint8_t key[8] = {0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1};
    const uint8_t pt[8]  = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    uint64_t subkeys[DES_ROUNDS];
    uint8_t ct[8];
    uint8_t dec[8];

    printf("============================================================\n");
    printf("1. KIEM DINH TRANG THAI DES (FIPS 46-3)\n");
    printf("============================================================\n");
    des_key_schedule(key, subkeys, 1);
    des_encrypt_block(pt, ct, subkeys, 1);
    des_decrypt_block(ct, dec, subkeys, 1);
    print_hex("DES Plaintext  : ", pt, 8);
    print_hex("DES Ciphertext : ", ct, 8);
    print_hex("DES Decrypted  : ", dec, 8);
    printf("\n");
}

static void run_aes128_fips_trace(void) {
    const uint8_t key[16] = {
        0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
        0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
    };
    const uint8_t pt[16] = {
        0x32, 0x43, 0xF6, 0xA8, 0x88, 0x5A, 0x30, 0x8D,
        0x31, 0x31, 0x98, 0xA2, 0xE0, 0x37, 0x07, 0x34
    };
    uint8_t round_keys[AES128_ROUNDS + 1][AES128_BLOCK_SIZE];
    uint8_t ct[16];
    uint8_t dec[16];

    printf("============================================================\n");
    printf("2. KIEM DINH TRANG THAI AES-128 (FIPS 197 Appendix B)\n");
    printf("============================================================\n");
    aes128_key_expansion(key, round_keys, 1);
    aes128_encrypt_block(pt, ct, round_keys, 1);
    aes128_decrypt_block(ct, dec, round_keys, 1);
    print_hex("AES Plaintext  : ", pt, 16);
    print_hex("AES Ciphertext : ", ct, 16);
    print_hex("AES Decrypted  : ", dec, 16);
    printf("\n");
}

static void run_aes128_week11_trace(void) {
    const uint8_t key[16] = {0};
    const uint8_t pt[16] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11
    };
    uint8_t round_keys[AES128_ROUNDS + 1][AES128_BLOCK_SIZE];
    uint8_t ct[16];

    printf("============================================================\n");
    printf("3. KIEM DINH AES-128 (p = 0x...11, k = 0x00...00)\n");
    printf("============================================================\n");
    aes128_key_expansion(key, round_keys, 1);
    aes128_encrypt_block(pt, ct, round_keys, 1);
    print_hex("AES Ciphertext : ", ct, 16);
    printf("\n");
}

static void run_text_modes_demo(const char *text) {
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

    size_t pt_len = str_len(text);
    if (pt_len > 256) {
        pt_len = 256;
    }

    const uint8_t *pt = (const uint8_t *)text;
    uint8_t ct[288];
    uint8_t dec[288];
    size_t ct_len = 0;
    size_t dec_len = 0;

    printf("============================================================\n");
    printf("4. MA HOA & GIAI MA CHUOI CHIEU DAI BAT KY (CBC & CTR)\n");
    printf("============================================================\n");
    printf("Plaintext (%zu bytes): \"%.*s\"\n\n", pt_len, (int)pt_len, text);

    /* DES-CBC */
    des_cbc_encrypt(des_key, des_iv, pt, pt_len, ct, &ct_len, 0);
    des_cbc_decrypt(des_key, des_iv, ct, ct_len, dec, &dec_len, 0);
    dec[dec_len] = '\0';
    print_hex("DES-CBC Ciphertext : ", ct, ct_len);
    printf("DES-CBC Decrypted  : \"%s\" (%s)\n\n",
           (const char *)dec,
           (dec_len == pt_len && mem_eq(dec, pt, pt_len)) ? "MATCH" : "MISMATCH");

    /* DES-CTR */
    des_ctr_encrypt(des_key, des_iv, pt, pt_len, ct, 0);
    des_ctr_decrypt(des_key, des_iv, ct, pt_len, dec, 0);
    dec[pt_len] = '\0';
    print_hex("DES-CTR Ciphertext : ", ct, pt_len);
    printf("DES-CTR Decrypted  : \"%s\" (%s)\n\n",
           (const char *)dec,
           mem_eq(dec, pt, pt_len) ? "MATCH" : "MISMATCH");

    /* AES-128-CBC */
    aes128_cbc_encrypt(aes_key, aes_iv, pt, pt_len, ct, &ct_len, 0);
    aes128_cbc_decrypt(aes_key, aes_iv, ct, ct_len, dec, &dec_len, 0);
    dec[dec_len] = '\0';
    print_hex("AES-CBC Ciphertext : ", ct, ct_len);
    printf("AES-CBC Decrypted  : \"%s\" (%s)\n\n",
           (const char *)dec,
           (dec_len == pt_len && mem_eq(dec, pt, pt_len)) ? "MATCH" : "MISMATCH");

    /* AES-128-CTR */
    aes128_ctr_encrypt(aes_key, aes_iv, pt, pt_len, ct, 0);
    aes128_ctr_decrypt(aes_key, aes_iv, ct, pt_len, dec, 0);
    dec[pt_len] = '\0';
    print_hex("AES-CTR Ciphertext : ", ct, pt_len);
    printf("AES-CTR Decrypted  : \"%s\" (%s)\n",
           (const char *)dec,
           mem_eq(dec, pt, pt_len) ? "MATCH" : "MISMATCH");
}

int main(int argc, char **argv) {
    const char *sample_text =
        "Kiem thu ma hoa DES va AES-128 voi chuoi co chieu dai bat ky (CBC & CTR)!";
    const char *input_text = (argc > 1) ? argv[1] : sample_text;

    run_des_fips_trace();
    run_aes128_fips_trace();
    run_aes128_week11_trace();
    run_text_modes_demo(input_text);

    return 0;
}
