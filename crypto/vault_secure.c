#define _GNU_SOURCE
#include "vault_secure.h"
#include <string.h>
#include <sys/mman.h>

void vault_wipe(void *p, size_t n) {
    if (p == NULL || n == 0) return;
    explicit_bzero(p, n);
}

int vault_lock(void *p, size_t n) {
    if (p == NULL || n == 0) return -1;
    return mlock(p, n) == 0 ? 0 : -1;
}

int vault_unlock(void *p, size_t n) {
    if (p == NULL || n == 0) return -1;
    return munlock(p, n) == 0 ? 0 : -1;
}