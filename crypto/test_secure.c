#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "vault_secure.h"

static int passed = 0, failed = 0;

static void check(const char *name, int condition) {
    if (condition) { printf("[PASS] %s\n", name); passed++; }
    else           { printf("[FAIL] %s\n", name); failed++; }
}

static int all_zero(const uint8_t *p, size_t n) {
    const volatile uint8_t *v = p;
    for (size_t i = 0; i < n; i++) {
        if (v[i] != 0) return 0;
    }
    return 1;
}

int main(void) {
    uint8_t secret[64];
    memset(secret, 0xAA, sizeof secret);

    check("buffer mein pehle data hai", !all_zero(secret, sizeof secret));
    check("lock: memory lock ho gayi", vault_lock(secret, sizeof secret) == 0);

    vault_wipe(secret, sizeof secret);
    check("wipe: poori memory zero ho gayi", all_zero(secret, sizeof secret));

    check("unlock: lock hat gaya", vault_unlock(secret, sizeof secret) == 0);

    /* Badi buffer (signature secret key jitni, lagbhag 4 KB) */
    size_t big_len = 4032;
    uint8_t *big = malloc(big_len);
    memset(big, 0x55, big_len);
    check("badi buffer lock hui", vault_lock(big, big_len) == 0);
    vault_wipe(big, big_len);
    check("badi buffer wipe hui", all_zero(big, big_len));
    vault_unlock(big, big_len);
    free(big);

    /* Galat input par crash nahi hona chahiye */
    vault_wipe(NULL, 0);
    check("wipe(NULL) par crash nahi hua", 1);
    check("lock(NULL) fail hota hai", vault_lock(NULL, 10) == -1);

    printf("\nResult: %d pass, %d fail\n", passed, failed);
    return failed ? 1 : 0;
}