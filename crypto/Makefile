CC = gcc
CFLAGS = -Wall -Wextra -O2
LIBS = -loqs -lcrypto -lpthread -lm

all: test_crypto test_sign test_secure test_kdf

vault_crypto.o: vault_crypto.c vault_crypto.h
	$(CC) $(CFLAGS) -c vault_crypto.c -o vault_crypto.o

vault_sign.o: vault_sign.c vault_sign.h
	$(CC) $(CFLAGS) -c vault_sign.c -o vault_sign.o

vault_secure.o: vault_secure.c vault_secure.h
	$(CC) $(CFLAGS) -c vault_secure.c -o vault_secure.o

vault_kdf.o: vault_kdf.c vault_kdf.h
	$(CC) $(CFLAGS) -c vault_kdf.c -o vault_kdf.o

test_crypto: test_crypto.c vault_crypto.o
	$(CC) $(CFLAGS) test_crypto.c vault_crypto.o -o test_crypto $(LIBS)

test_sign: test_sign.c vault_sign.o
	$(CC) $(CFLAGS) test_sign.c vault_sign.o -o test_sign $(LIBS)

test_secure: test_secure.c vault_secure.o
	$(CC) $(CFLAGS) test_secure.c vault_secure.o -o test_secure $(LIBS)

test_kdf: test_kdf.c vault_kdf.o
	$(CC) $(CFLAGS) test_kdf.c vault_kdf.o -o test_kdf $(LIBS)

test: test_crypto test_sign test_secure test_kdf
	./test_crypto
	./test_sign
	./test_secure
	./test_kdf

clean:
	rm -f *.o test_crypto test_sign test_secure test_kdf