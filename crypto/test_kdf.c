#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "vault_kdf.h"

static int passed = 0, failed = 0;

static void check(const char *name, int condition) {
    if (condition) { printf("[PASS] %s\n", name); passed++; }
    else           { printf("[FAIL] %s\n", name); failed++; }
}

static void to_hex(const uint8_t *in, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", in[i]);
}

int main(void) {
    uint8_t a[32], b[32];
    char hex[65];
    const uint8_t *pw = (const uint8_t *)"password";
    const uint8_t *salt = (const uint8_t *)"salt";

    /* Standard test vectors (PBKDF2-HMAC-SHA256, password="password", salt="salt") */
    int rc = vault_derive_key(pw, 8, salt, 4, 1, a, 32);
    to_hex(a, 32, hex);
    check("known answer: 1 iteration",
          rc == 0 && strcmp(hex, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b") == 0);

    rc = vault_derive_key(pw, 8, salt, 4, 4096, a, 32);
    to_hex(a, 32, hex);
    check("known answer: 4096 iterations",
          rc == 0 && strcmp(hex, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a") == 0);

    /* Wahi input do baar, wahi output */
    vault_derive_key(pw, 8, salt, 4, 1000, a, 32);
    vault_derive_key(pw, 8, salt, 4, 1000, b, 32);
    check("same input = same key", memcmp(a, b, 32) == 0);

    /* Alag password */
    vault_derive_key((const uint8_t *)"passwore", 8, salt, 4, 1000, b, 32);
    check("different password = different key", memcmp(a, b, 32) != 0);

    /* Alag salt */
    vault_derive_key(pw, 8, (const uint8_t *)"salu", 4, 1000, b, 32);
    check("different salt = different key", memcmp(a, b, 32) != 0);

    /* Alag iterations */
    vault_derive_key(pw, 8, salt, 4, 1001, b, 32);
    check("different iterations = different key", memcmp(a, b, 32) != 0);

    /* Galat input reject ho */
    check("empty password rejected", vault_derive_key(pw, 0, salt, 4, 1000, b, 32) == -1);
    check("NULL salt rejected", vault_derive_key(pw, 8, NULL, 4, 1000, b, 32) == -1);
    check("zero iterations rejected", vault_derive_key(pw, 8, salt, 4, 0, b, 32) == -1);

    printf("\nResult: %d pass, %d fail\n", passed, failed);
    return failed ? 1 : 0;
}