#include "vault_kem.h"
#include <oqs/oqs.h>

/* Naye liboqs mein Kyber ka naam ML-KEM hai */
static OQS_KEM *new_kem(void) {
    OQS_KEM *k = OQS_KEM_new("ML-KEM-768");
    if (k == NULL) k = OQS_KEM_new("Kyber768");
    return k;
}

size_t vault_kem_pk_len(void) {
    OQS_KEM *k = new_kem();
    if (!k) return 0;
    size_t n = k->length_public_key;
    OQS_KEM_free(k);
    return n;
}

size_t vault_kem_sk_len(void) {
    OQS_KEM *k = new_kem();
    if (!k) return 0;
    size_t n = k->length_secret_key;
    OQS_KEM_free(k);
    return n;
}

size_t vault_kem_ct_len(void) {
    OQS_KEM *k = new_kem();
    if (!k) return 0;
    size_t n = k->length_ciphertext;
    OQS_KEM_free(k);
    return n;
}

size_t vault_kem_ss_len(void) {
    OQS_KEM *k = new_kem();
    if (!k) return 0;
    size_t n = k->length_shared_secret;
    OQS_KEM_free(k);
    return n;
}

int vault_kem_keypair(uint8_t *pk, uint8_t *sk) {
    if (!pk || !sk) return -1;
    OQS_KEM *k = new_kem();
    if (!k) return -1;
    int ok = (OQS_KEM_keypair(k, pk, sk) == OQS_SUCCESS) ? 0 : -1;
    OQS_KEM_free(k);
    return ok;
}

int vault_kem_encaps(const uint8_t *pk, uint8_t *ct, uint8_t *ss) {
    if (!pk || !ct || !ss) return -1;
    OQS_KEM *k = new_kem();
    if (!k) return -1;
    int ok = (OQS_KEM_encaps(k, ct, ss, pk) == OQS_SUCCESS) ? 0 : -1;
    OQS_KEM_free(k);
    return ok;
}

int vault_kem_decaps(const uint8_t *sk, const uint8_t *ct, uint8_t *ss) {
    if (!sk || !ct || !ss) return -1;
    OQS_KEM *k = new_kem();
    if (!k) return -1;
    int ok = (OQS_KEM_decaps(k, ss, ct, sk) == OQS_SUCCESS) ? 0 : -1;
    OQS_KEM_free(k);
    return ok;
}