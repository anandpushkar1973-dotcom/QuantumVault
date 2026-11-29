fn main() {
    // C file ko compile karke ek library (libvault_crypto.a) banata hai
    cc::Build::new()
        .file("../crypto/vault_crypto.c")
        .include("../crypto")
        .compile("vault_crypto");

    // OpenSSL ki crypto library bhi jodo (AES-256-GCM ke liye)
    println!("cargo:rustc-link-lib=crypto");

    // Agar C file badle, to dobara compile karo
    println!("cargo:rerun-if-changed=../crypto/vault_crypto.c");
    println!("cargo:rerun-if-changed=../crypto/vault_crypto.h");
}