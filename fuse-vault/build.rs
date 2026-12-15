fn main() {
    // C files ko compile karke ek library (libvault_crypto.a) banata hai
    cc::Build::new()
        .file("../crypto/vault_crypto.c")
        .file("../crypto/vault_sign.c")
        .file("../crypto/vault_secure.c")
        .file("../crypto/vault_kdf.c")
        .file("../crypto/vault_kem.c")
        .include("../crypto")
        .compile("vault_crypto");

    // Libraries ka order zaroori hai: oqs pehle, crypto uske baad
    println!("cargo:rustc-link-search=native=/usr/local/lib");
    println!("cargo:rustc-link-lib=oqs");
    println!("cargo:rustc-link-lib=crypto");
    println!("cargo:rustc-link-lib=pthread");
    println!("cargo:rustc-link-lib=m");

    // Agar C file badle, to dobara compile karo
    println!("cargo:rerun-if-changed=../crypto/vault_crypto.c");
    println!("cargo:rerun-if-changed=../crypto/vault_crypto.h");
    println!("cargo:rerun-if-changed=../crypto/vault_sign.c");
    println!("cargo:rerun-if-changed=../crypto/vault_sign.h");
    println!("cargo:rerun-if-changed=../crypto/vault_secure.c");
    println!("cargo:rerun-if-changed=../crypto/vault_secure.h");
    println!("cargo:rerun-if-changed=../crypto/vault_kdf.c");
    println!("cargo:rerun-if-changed=../crypto/vault_kdf.h");
    println!("cargo:rerun-if-changed=../crypto/vault_kem.c");
    println!("cargo:rerun-if-changed=../crypto/vault_kem.h");
}