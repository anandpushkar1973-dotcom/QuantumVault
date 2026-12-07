#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "vault_sign.h"

static int passed = 0, failed = 0;

static void check(const char *name, int condition) {
    if (condition) { printf("[PASS] %s\n", name); passed++; }
    else           { printf("[FAIL] %s\n", name); failed++; }
}

int main(void) {
    size_t pk_len = vault_sig_pk_len();
    size_t sk_len = vault_sig_sk_len();
    size_t max_len = vault_sig_max_len();
    if (pk_len == 0) {
        printf("Signature algorithm nahi mila (liboqs mein enabled nahi hai)\n");
        return 1;
    }

    uint8_t *pk = malloc(pk_len), *sk = malloc(sk_len);
    uint8_t *pk2 = malloc(pk_len), *sk2 = malloc(sk_len);
    uint8_t *sig = malloc(max_len), *bad = malloc(max_len);
    size_t sig_len = 0;

    check("do keypair bane",
          vault_sig_keypair(pk, sk) == 0 && vault_sig_keypair(pk2, sk2) == 0);

    const char *text = "Ye file asli hai: QuantumVault Day 12";
    const uint8_t *msg = (const uint8_t *)text;
    size_t len = strlen(text);

    check("sign: signature bana",
          vault_sign(sk, msg, len, sig, &sig_len) == 0 && sig_len > 0 && sig_len <= max_len);

    check("verify: asli message accept hua",
          vault_verify(pk, msg, len, sig, sig_len) == 0);

    uint8_t *tampered = malloc(len);
    memcpy(tampered, msg, len);
    tampered[0] ^= 0x01;
    check("badla hua message reject hua",
          vault_verify(pk, tampered, len, sig, sig_len) == -1);

    memcpy(bad, sig, sig_len);
    bad[10] ^= 0xFF;
    check("badla hua signature reject hua",
          vault_verify(pk, msg, len, bad, sig_len) == -1);

    check("galat public key se verify fail",
          vault_verify(pk2, msg, len, sig, sig_len) == -1);

    check("adhura signature reject hua",
          vault_verify(pk, msg, len, sig, sig_len / 2) == -1);

    size_t empty_sig_len = 0;
    check("khaali message bhi sign aur verify hota hai",
          vault_sign(sk, (const uint8_t *)"", 0, bad, &empty_sig_len) == 0 &&
          vault_verify(pk, (const uint8_t *)"", 0, bad, empty_sig_len) == 0);

    printf("\nResult: %d pass, %d fail\n", passed, failed);

    free(pk); free(sk); free(pk2); free(sk2);
    free(sig); free(bad); free(tampered);
    return failed ? 1 : 0;
}