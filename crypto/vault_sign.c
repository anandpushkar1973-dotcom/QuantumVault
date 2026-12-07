#include "vault_sign.h"
#include <oqs/oqs.h>

/* Naye liboqs mein Dilithium ka naam ML-DSA hai */
static OQS_SIG *new_sig(void) {
    OQS_SIG *s = OQS_SIG_new("ML-DSA-65");
    if (s == NULL) s = OQS_SIG_new("Dilithium3");
    return s;
}

size_t vault_sig_pk_len(void) {
    OQS_SIG *s = new_sig();
    if (!s) return 0;
    size_t n = s->length_public_key;
    OQS_SIG_free(s);
    return n;
}

size_t vault_sig_sk_len(void) {
    OQS_SIG *s = new_sig();
    if (!s) return 0;
    size_t n = s->length_secret_key;
    OQS_SIG_free(s);
    return n;
}

size_t vault_sig_max_len(void) {
    OQS_SIG *s = new_sig();
    if (!s) return 0;
    size_t n = s->length_signature;
    OQS_SIG_free(s);
    return n;
}

int vault_sig_keypair(uint8_t *pk, uint8_t *sk) {
    OQS_SIG *s = new_sig();
    if (!s) return -1;
    int ok = (OQS_SIG_keypair(s, pk, sk) == OQS_SUCCESS) ? 0 : -1;
    OQS_SIG_free(s);
    return ok;
}

int vault_sign(const uint8_t *sk, const uint8_t *msg, size_t msg_len,
               uint8_t *sig, size_t *sig_len) {
    OQS_SIG *s = new_sig();
    if (!s) return -1;
    int ok = (OQS_SIG_sign(s, sig, sig_len, msg, msg_len, sk) == OQS_SUCCESS) ? 0 : -1;
    OQS_SIG_free(s);
    return ok;
}

int vault_verify(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                 const uint8_t *sig, size_t sig_len) {
    OQS_SIG *s = new_sig();
    if (!s) return -1;
    int ok = (OQS_SIG_verify(s, msg, msg_len, sig, sig_len, pk) == OQS_SUCCESS) ? 0 : -1;
    OQS_SIG_free(s);
    return ok;
}