# QuantumVault

A post-quantum encrypted virtual drive for Linux, built in C and Rust.

Files saved inside the mounted drive are encrypted automatically before they reach the disk. When a file is opened, it is decrypted in memory.

## How it works

- **Crypto library (C):** `crypto/vault_crypto.c` encrypts and decrypts data with AES-256-GCM (Advanced Encryption Standard, Galois/Counter Mode). Each file gets a random IV (Initialization Vector) and an authentication tag, so any change to the stored file is detected.
- **Kyber demo (C):** `crypto/kyber_demo.c` uses liboqs (Open Quantum Safe) to create a Kyber (ML-KEM-768) keypair and a shared secret, which is then used as an AES key.
- **Filesystem (Rust):** `fuse-vault` uses FUSE (Filesystem in Userspace) to create a virtual drive. Writing a file encrypts it and saves it to `~/vault_store`. At startup the vault reads those files back and decrypts them.
- **Bridge:** `build.rs` compiles the C library together with the Rust project, and `src/crypto.rs` is a safe Rust wrapper using FFI (Foreign Function Interface).

## Project structure

```
quantumvault/
  crypto/          C crypto library, Kyber demo, tests, Makefile
  fuse-vault/      Rust FUSE filesystem
  demo.sh          Demo script for the review
```

## Requirements

Ubuntu with these packages:

```
sudo apt install -y build-essential cmake ninja-build libssl-dev git fuse3 libfuse3-dev pkg-config
```

Also needed: Rust (from rustup.rs) and liboqs installed on the system.

## Build and test

Run everything from the project root:

```
make test
make build
```

Or run each part separately:

C library:

```
cd crypto
make test
```

Rust filesystem:

```
cd fuse-vault
cargo test
cargo build
```
## Command-line tool

```
cd fuse-vault
cargo run -- init                    # create keys and the vault_store folder
cargo run -- mount /tmp/vault_mount  # mount the vault (keeps running)
cargo run -- status                  # keys, stored files, mount status
cargo run -- list                    # show stored files
cargo run -- unmount /tmp/vault_mount
```

cargo run -- upgrade                 # move an old keystore to Kyber key management

## Run

Terminal 1 (keep it running):

```
cd fuse-vault
mkdir -p /tmp/vault_mount
cargo run -- /tmp/vault_mount
```

Terminal 2:

```
echo "top secret" > /tmp/vault_mount/secret.txt
cat /tmp/vault_mount/secret.txt
```

To unmount:

```
cd ~
fusermount3 -u /tmp/vault_mount
```

## Check that data is encrypted on disk

```
ls -l ~/vault_store
xxd ~/vault_store/secret.txt.enc
grep -c "top secret" ~/vault_store/secret.txt.enc
```

The stored file looks like random bytes and `grep` prints `0`. The file is 28 bytes larger than the original (12 bytes IV + 16 bytes tag).

## Current status

Done:
- Kyber (ML-KEM-768) keypair, encapsulation and decapsulation in C
- AES-256-GCM encrypt and decrypt library with tests
- Rust FFI wrapper with tests
- Writable FUSE drive (create, write, read, delete)
- Transparent encryption on write
- Decryption of stored files at startup, and tampered files are rejected
- ML-DSA digital signatures: every stored file is signed, and the vault rejects files with a missing or wrong signature
- Encryption key and signing secret key are locked in RAM (mlock) and wiped when the vault stops
- Command-line tool with init, mount, unmount, list and status commands
- Master password: encryption and signing secret keys are stored in a keystore protected with PBKDF2-HMAC-SHA256 and AES-256-GCM
- Kyber (ML-KEM-768) key management: the data key is wrapped with a Kyber shared secret, and the Kyber secret key lives in the password-protected keystore

Planned:



## Known limitations

- The key is currently a random file at `~/.quantumvault_key`. If it is deleted, old files cannot be decrypted.
- The whole file is re-encrypted on every write, so it suits small files.
- File names are not encrypted, only the contents.
- Only one flat folder is supported (no subfolders yet).
- Decrypted file contents in RAM are not locked or wiped, only the keys are
- PBKDF2 is not memory-hard, so a strong password is important (Argon2 would be better)
- If the master password is forgotten, stored files cannot be recovered