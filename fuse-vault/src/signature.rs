use std::os::raw::c_int;

// C library ke functions ka "parichay". Body C mein likhi hui hai.
extern "C" {
    fn vault_sig_pk_len() -> usize;
    fn vault_sig_sk_len() -> usize;
    fn vault_sig_max_len() -> usize;
    fn vault_sig_keypair(pk: *mut u8, sk: *mut u8) -> c_int;
    fn vault_sign(
        sk: *const u8,
        msg: *const u8,
        msg_len: usize,
        sig: *mut u8,
        sig_len: *mut usize,
    ) -> c_int;
    fn vault_verify(
        pk: *const u8,
        msg: *const u8,
        msg_len: usize,
        sig: *const u8,
        sig_len: usize,
    ) -> c_int;
}

/// Naya keypair banata hai. Return: (public key, secret key).
pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), String> {
    let (pk_len, sk_len) = unsafe { (vault_sig_pk_len(), vault_sig_sk_len()) };
    if pk_len == 0 || sk_len == 0 {
        return Err("signature algorithm nahi mila (liboqs mein enabled nahi)".to_string());
    }
    let mut pk = vec![0u8; pk_len];
    let mut sk = vec![0u8; sk_len];
    let rc = unsafe { vault_sig_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()) };
    if rc != 0 {
        return Err("keypair ban nahi paya".to_string());
    }
    Ok((pk, sk))
}

/// Message par signature lagata hai (secret key se).
pub fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    let sk_len = unsafe { vault_sig_sk_len() };
    // C code sk_len bytes padhta hai, isliye length pehle hi check karna zaroori hai
    if sk.len() != sk_len {
        return Err("secret key ki length galat hai".to_string());
    }
    let max_len = unsafe { vault_sig_max_len() };
    let mut sig = vec![0u8; max_len];
    let mut sig_len: usize = 0;
    let rc = unsafe {
        vault_sign(sk.as_ptr(), msg.as_ptr(), msg.len(), sig.as_mut_ptr(), &mut sig_len)
    };
    if rc != 0 {
        return Err("sign fail ho gaya".to_string());
    }
    sig.truncate(sig_len);
    Ok(sig)
}

/// Signature check karta hai (public key se). Sahi ho to true, warna false.
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let pk_len = unsafe { vault_sig_pk_len() };
    if pk_len == 0 || pk.len() != pk_len {
        return false;
    }
    let rc = unsafe {
        vault_verify(pk.as_ptr(), msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len())
    };
    rc == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_works() {
        let (pk, sk) = keypair().unwrap();
        let msg = b"Ye file asli hai: QuantumVault Day 13";
        let sig = sign(&sk, msg).unwrap();
        assert!(verify(&pk, msg, &sig));
    }

    #[test]
    fn changed_message_rejected() {
        let (pk, sk) = keypair().unwrap();
        let sig = sign(&sk, b"original message").unwrap();
        assert!(!verify(&pk, b"original messagE", &sig));
    }

    #[test]
    fn changed_signature_rejected() {
        let (pk, sk) = keypair().unwrap();
        let msg = b"some data";
        let mut sig = sign(&sk, msg).unwrap();
        sig[10] ^= 0xFF;
        assert!(!verify(&pk, msg, &sig));
    }

    #[test]
    fn wrong_public_key_rejected() {
        let (_pk1, sk1) = keypair().unwrap();
        let (pk2, _sk2) = keypair().unwrap();
        let msg = b"some data";
        let sig = sign(&sk1, msg).unwrap();
        assert!(!verify(&pk2, msg, &sig));
    }

    #[test]
    fn truncated_signature_rejected() {
        let (pk, sk) = keypair().unwrap();
        let msg = b"some data";
        let sig = sign(&sk, msg).unwrap();
        assert!(!verify(&pk, msg, &sig[..sig.len() / 2]));
    }

    #[test]
    fn wrong_length_keys_rejected() {
        let (pk, sk) = keypair().unwrap();
        let msg = b"some data";
        // Chhoti secret key se sign nahi hona chahiye
        assert!(sign(&sk[..10], msg).is_err());
        // Chhoti public key se verify nahi hona chahiye
        let sig = sign(&sk, msg).unwrap();
        assert!(!verify(&pk[..10], msg, &sig));
    }

    #[test]
    fn empty_message_works() {
        let (pk, sk) = keypair().unwrap();
        let sig = sign(&sk, b"").unwrap();
        assert!(verify(&pk, b"", &sig));
    }
}