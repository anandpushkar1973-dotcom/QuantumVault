#include "vault_kdf.h"
#include <openssl/evp.h>

int vault_derive_key(const uint8_t *password, size_t pw_len,
                     const uint8_t *salt, size_t salt_len,
                     uint32_t iterations, uint8_t *out, size_t out_len) {
    if (!password || !salt || !out) return -1;
    if (pw_len == 0 || salt_len == 0 || iterations == 0 || out_len == 0) return -1;

    int ok = PKCS5_PBKDF2_HMAC((const char *)password, (int)pw_len,
                               salt, (int)salt_len, (int)iterations,
                               EVP_sha256(), (int)out_len, out);
    return ok == 1 ? 0 : -1;
}