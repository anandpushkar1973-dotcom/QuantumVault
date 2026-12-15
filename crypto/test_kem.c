#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "vault_kem.h"

static int passed = 0, failed = 0;

static void check(const char *name, int condition) {
    if (condition) { printf("[PASS] %s\n", name); passed++; }
    else           { printf("[FAIL] %s\n", name); failed++; }
}

int main(void) {
    size_t pk_len = vault_kem_pk_len(), sk_len = vault_kem_sk_len();
    size_t ct_len = vault_kem_ct_len(), ss_len = vault_kem_ss_len();
    if (pk_len == 0) {
        printf("KEM algorithm nahi mila (liboqs mein enabled nahi hai)\n");
        return 1;
    }
    check("lengths sahi aayin", sk_len > 0 && ct_len > 0 && ss_len == 32);

    uint8_t *pk = malloc(pk_len), *sk = malloc(sk_len);
    uint8_t *pk2 = malloc(pk_len), *sk2 = malloc(sk_len);
    uint8_t *ct = malloc(ct_len), *ct2 = malloc(ct_len), *bad = malloc(ct_len);
    uint8_t *ss1 = calloc(ss_len, 1), *ss2 = calloc(ss_len, 1), *ss3 = calloc(ss_len, 1);

    check("do keypair bane",
          vault_kem_keypair(pk, sk) == 0 && vault_kem_keypair(pk2, sk2) == 0);

    check("encaps ho gaya", vault_kem_encaps(pk, ct, ss1) == 0);

    check("decaps: dono shared secret same",
          vault_kem_decaps(sk, ct, ss2) == 0 && memcmp(ss1, ss2, ss_len) == 0);

    /* Kyber mein galat input par error nahi aata, bas alag (bekaar) secret aata hai */
    memcpy(bad, ct, ct_len);
    bad[5] ^= 0xFF;
    vault_kem_decaps(sk, bad, ss3);
    check("badla hua ciphertext: secret alag aaya", memcmp(ss1, ss3, ss_len) != 0);

    memset(ss3, 0, ss_len);
    vault_kem_decaps(sk2, ct, ss3);
    check("galat secret key: secret alag aaya", memcmp(ss1, ss3, ss_len) != 0);

    memset(ss3, 0, ss_len);
    check("dobara encaps: alag ciphertext aur alag secret",
          vault_kem_encaps(pk, ct2, ss3) == 0 &&
          memcmp(ct, ct2, ct_len) != 0 && memcmp(ss1, ss3, ss_len) != 0);

    check("NULL input reject hua", vault_kem_encaps(NULL, ct, ss1) == -1);

    printf("\nResult: %d pass, %d fail\n", passed, failed);

    free(pk); free(sk); free(pk2); free(sk2);
    free(ct); free(ct2); free(bad);
    free(ss1); free(ss2); free(ss3);
    return failed ? 1 : 0;
}