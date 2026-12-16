# QuantumVault

A post-quantum encrypted virtual drive for Linux, written in C and Rust.

Files saved inside the mounted drive are encrypted and signed before they reach the disk. When the vault starts, every stored file is checked first (signature) and then decrypted in memory. The keys are protected with a master password and with Kyber (ML-KEM).

## What it does

- **Encryption:** AES-256-GCM (Advanced Encryption Standard, Galois/Counter Mode). Each file gets a random IV (Initialization Vector) and an authentication tag, so any change to the stored file is detected.
- **Digital signatures:** ML-DSA-65 (Dilithium) signs every encrypted file. A file with a missing or wrong signature is rejected when the vault starts.
- **Key management with Kyber:** the data key is wrapped with a shared secret from ML-KEM-768 (Kyber). The Kyber secret key is stored in a keystore that is locked with the master password.
- **Master password:** PBKDF2-HMAC-SHA256 (Password-Based Key Derivation Function 2) with 600,000 iterations derives the key that protects the keystore.
- **Memory security:** the keys are kept in memory that is locked with `mlock` (so it is not swapped to disk) and wiped with `explicit_bzero` when the vault stops.
- **Command-line tool:** `init`, `upgrade`, `mount`, `unmount`, `list`, `status`.

## Project structure

```
quantumvault/
  crypto/                  C library, tests and demos
    vault_crypto.c/.h      AES-256-GCM encrypt and decrypt
    vault_sign.c/.h        ML-DSA sign and verify
    vault_kem.c/.h         ML-KEM (Kyber) keypair, encaps, decaps
    vault_kdf.c/.h         PBKDF2 key derivation
    vault_secure.c/.h      mlock and explicit_bzero helpers
    test_*.c, Makefile     tests for each part
    kyber_demo.c           Kyber + AES demo
    dilithium_demo.c       Dilithium sign and verify demo
  fuse-vault/              Rust filesystem and command-line tool
    build.rs               compiles the C library together with Rust
    src/main.rs            FUSE (Filesystem in Userspace) drive and commands
    src/crypto.rs          FFI (Foreign Function Interface) wrapper for AES
    src/signature.rs       FFI wrapper for ML-DSA
    src/kem.rs             FFI wrapper for ML-KEM and key wrapping
    src/keystore.rs        password-protected keystore
    src/secure.rs          SecretBytes (locked memory, wiped on drop)
  demo.sh                  demo script
  Makefile                 make test, make build
```

## How it works

1. `init` creates a random data key, a signing keypair and a Kyber keypair. The data key is wrapped with Kyber and saved in `~/.quantumvault_wrapped`. The Kyber secret key and the signing secret key are saved in `~/.quantumvault_keystore`, locked with the master password.
2. `mount` asks for the password, opens the keystore, recovers the data key through Kyber and mounts the drive.
3. Writing a file: the data is encrypted with AES-256-GCM, the encrypted data is signed with ML-DSA, and both are saved in `~/vault_store` as `name.enc` and `name.sig`.
4. Starting the vault: for every `name.enc` the signature is verified first, and only then the file is decrypted.

## Requirements

Ubuntu with these packages:

```
sudo apt install -y build-essential cmake ninja-build libssl-dev git fuse3 libfuse3-dev pkg-config
```

Also needed:
- Rust (from rustup.rs)
- liboqs (Open Quantum Safe) installed on the system

On an older Cargo (1.75) the `rpassword` dependency is pinned to 7.3.1 in `Cargo.toml`.

## Build and test

From the project root:

```
make test
make build
```

Or each part separately:

```
cd crypto && make test
cd fuse-vault && cargo test && cargo build
```

## Command-line tool

```
cd fuse-vault
cargo run -- init                    # create all keys and set the master password
cargo run -- mount /tmp/vault_mount  # mount the vault (asks for the password, keeps running)
cargo run -- status                  # keys, stored files, mount status
cargo run -- list                    # show stored files
cargo run -- unmount /tmp/vault_mount
cargo run -- upgrade                 # move an old keystore to Kyber key management
```

Always unmount with `unmount` (or `fusermount3 -u`) from a folder outside the mount point.

## Demo

Terminal 1:

```
cd fuse-vault
cargo run -- mount /tmp/vault_mount
```

Terminal 2:

```
./demo.sh
```

The demo writes a file, reads it back, shows the encrypted file and the signature on disk, shows that the stored bytes are random, and shows that "top secret" does not appear anywhere on disk.

Tamper check (manual): unmount, change one byte of a file in `~/vault_store`, mount again. The vault prints `SKIP ...: signature galat` and the file is not shown.

## Known limitations

- The contents of open files are kept in normal memory (not locked or wiped). Only the keys are locked and wiped.
- If the vault process is killed with SIGKILL, the keys are not wiped by our code.
- The whole file is re-encrypted and re-signed on every write, so the drive suits small files.
- Only file contents are encrypted, not the file names.
- Only one flat folder is supported (no subfolders).
- All keys and the data live on the same machine, so the signatures protect against changes made without the keys. An attacker who has the keys and the password could sign new files.
- PBKDF2 is not memory-hard (Argon2 would be better), so a strong master password is important.
- If the master password is forgotten, the stored files cannot be recovered.
- This is a learning prototype and has not been through a security audit.