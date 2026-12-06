#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <oqs/oqs.h>

static int passed = 0, failed = 0;

static void check(const char *name, int condition) {
    if (condition) { printf("[PASS] %s\n", name); passed++; }
    else           { printf("[FAIL] %s\n", name); failed++; }
}

int main(void) {
    /* Naye liboqs mein Dilithium ka naam ML-DSA hai (standard version) */
    OQS_SIG *sig = OQS_SIG_new("ML-DSA-65");
    if (sig == NULL) sig = OQS_SIG_new("Dilithium3");
    if (sig == NULL) {
        printf("SIG (Signature) algorithm nahi mila. liboqs mein ye enabled nahi hai.\n");
        return 1;
    }
    printf("Algorithm: %s\n", sig->method_name);
    printf("Public key: %zu bytes, Secret key: %zu bytes, Signature: up to %zu bytes\n\n",
           sig->length_public_key, sig->length_secret_key, sig->length_signature);

    uint8_t *pk = malloc(sig->length_public_key);
    uint8_t *sk = malloc(sig->length_secret_key);
    uint8_t *pk_other = malloc(sig->length_public_key);   /* kisi aur ki public key */
    uint8_t *sk_other = malloc(sig->length_secret_key);
    uint8_t *signature = malloc(sig->length_signature);
    uint8_t *sig_copy = malloc(sig->length_signature);
    size_t sig_len = 0;

    /* 1. Do keypair banao: ek hamari, ek kisi aur ki */
    OQS_SIG_keypair(sig, pk, sk);
    OQS_SIG_keypair(sig, pk_other, sk_other);

    /* 2. Message par signature lagao (private key se) */
    const char *text = "Ye file asli hai: QuantumVault Day 11";
    const uint8_t *msg = (const uint8_t *)text;
    size_t msg_len = strlen(text);
    OQS_STATUS rc = OQS_SIG_sign(sig, signature, &sig_len, msg, msg_len, sk);
    check("sign: signature ban gaya", rc == OQS_SUCCESS && sig_len > 0);

    /* Test 1: sahi message + sahi signature + sahi public key */
    rc = OQS_SIG_verify(sig, msg, msg_len, signature, sig_len, pk);
    check("verify: asli message accept hua", rc == OQS_SUCCESS);

    /* Test 2: message mein ek byte badla */
    uint8_t *tampered = malloc(msg_len);
    memcpy(tampered, msg, msg_len);
    tampered[0] ^= 0x01;
    rc = OQS_SIG_verify(sig, tampered, msg_len, signature, sig_len, pk);
    check("badla hua message reject hua", rc != OQS_SUCCESS);

    /* Test 3: signature mein ek byte badla */
    memcpy(sig_copy, signature, sig_len);
    sig_copy[10] ^= 0xFF;
    rc = OQS_SIG_verify(sig, msg, msg_len, sig_copy, sig_len, pk);
    check("badla hua signature reject hua", rc != OQS_SUCCESS);

    /* Test 4: kisi aur ki public key se check */
    rc = OQS_SIG_verify(sig, msg, msg_len, signature, sig_len, pk_other);
    check("galat public key se verify fail", rc != OQS_SUCCESS);

    /* Test 5: adhura (kata hua) signature */
    rc = OQS_SIG_verify(sig, msg, msg_len, signature, sig_len / 2, pk);
    check("adhura signature reject hua", rc != OQS_SUCCESS);

    printf("\nResult: %d pass, %d fail\n", passed, failed);

    /* Private keys ki memory saaf karo */
    OQS_MEM_cleanse(sk, sig->length_secret_key);
    OQS_MEM_cleanse(sk_other, sig->length_secret_key);
    free(pk); free(sk); free(pk_other); free(sk_other);
    free(signature); free(sig_copy); free(tampered);
    OQS_SIG_free(sig);
    return failed ? 1 : 0;
}