#ifndef VAULT_KEM_H
#define VAULT_KEM_H

#include <stddef.h>
#include <stdint.h>

/* Lengths algorithm se aati hain. Fail hone par 0 return hota hai. */
size_t vault_kem_pk_len(void);   /* public key */
size_t vault_kem_sk_len(void);   /* secret key */
size_t vault_kem_ct_len(void);   /* ciphertext */
size_t vault_kem_ss_len(void);   /* shared secret */

/* Naya keypair. Success par 0, fail par -1. */
int vault_kem_keypair(uint8_t *pk, uint8_t *sk);

/* Public key se ciphertext aur shared secret banata hai. Success par 0. */
int vault_kem_encaps(const uint8_t *pk, uint8_t *ct, uint8_t *ss);

/* Secret key aur ciphertext se shared secret wapas nikalta hai. Success par 0. */
int vault_kem_decaps(const uint8_t *sk, const uint8_t *ct, uint8_t *ss);

#endif