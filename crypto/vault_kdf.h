#ifndef VAULT_KDF_H
#define VAULT_KDF_H

#include <stddef.h>
#include <stdint.h>

/* Password aur salt se ek key banata hai (PBKDF2-HMAC-SHA256).
   Success par 0, galat input ya fail par -1. */
int vault_derive_key(const uint8_t *password, size_t pw_len,
                     const uint8_t *salt, size_t salt_len,
                     uint32_t iterations, uint8_t *out, size_t out_len);

#endif