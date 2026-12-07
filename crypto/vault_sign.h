#ifndef VAULT_SIGN_H
#define VAULT_SIGN_H

#include <stddef.h>
#include <stdint.h>

/* Lengths algorithm se aati hain. Fail hone par 0 return hota hai. */
size_t vault_sig_pk_len(void);   /* public key ki length */
size_t vault_sig_sk_len(void);   /* secret key ki length */
size_t vault_sig_max_len(void);  /* signature ki sabse badi length */

/* Naya keypair banata hai. pk aur sk ke buffer upar wali lengths ke hone chahiye.
   Success par 0, fail par -1. */
int vault_sig_keypair(uint8_t *pk, uint8_t *sk);

/* Message par signature lagata hai. sig ka size vault_sig_max_len() ke barabar ho.
   Asli length *sig_len mein aati hai. Success par 0, fail par -1. */
int vault_sign(const uint8_t *sk, const uint8_t *msg, size_t msg_len,
               uint8_t *sig, size_t *sig_len);

/* Signature check karta hai. Sahi ho to 0, galat ya chhed-chhad hui ho to -1. */
int vault_verify(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                 const uint8_t *sig, size_t sig_len);

#endif