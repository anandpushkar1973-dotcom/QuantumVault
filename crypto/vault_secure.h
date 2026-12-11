#ifndef VAULT_SECURE_H
#define VAULT_SECURE_H

#include <stddef.h>

/* Memory ko zero se bhar deta hai. Compiler ise hata nahi sakta. */
void vault_wipe(void *p, size_t n);

/* Memory ko RAM mein lock karta hai, taaki wo hard drive par swap na ho.
   Success par 0, fail par -1. */
int vault_lock(void *p, size_t n);

/* Lock hatata hai. Success par 0, fail par -1. */
int vault_unlock(void *p, size_t n);

#endif