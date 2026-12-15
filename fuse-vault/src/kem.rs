use crate::crypto;
use crate::secure::SecretBytes;
use std::os::raw::c_int;

extern "C" {
    fn vault_kem_pk_len() -> usize;
    fn vault_kem_sk_len() -> usize;
    fn vault_kem_ct_len() -> usize;
    fn vault_kem_ss_len() -> usize;
    fn vault_kem_keypair(pk: *mut u8, sk: *mut u8) -> c_int;
    fn vault_kem_encaps(pk: *const u8, ct: *mut u8, ss: *mut u8) -> c_int;
    fn vault_kem_decaps(sk: *const u8, ct: *const u8, ss: *mut u8) -> c_int;
}

// Wrapped key file ka format: "QVW1" + kem public key + kem ciphertext + wrapped data key
const MAGIC: &[u8; 4] = b"QVW1";

/// Naya Kyber keypair. Return: (public key, secret key).
pub fn keypair() -> Result<(Vec<u8>, SecretBytes), String> {
    let (pk_len, sk_len) = unsafe { (vault_kem_pk_len(), vault_kem_sk_len()) };
    if pk_len == 0 || sk_len == 0 {
        return Err("KEM algorithm nahi mila (liboqs mein enabled nahi)".to_string());
    }
    let mut pk = vec![0u8; pk_len];
    let mut sk = vec![0u8; sk_len];
    let rc = unsafe { vault_kem_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()) };
    if rc != 0 {
        return Err("Kyber keypair ban nahi paya".to_string());
    }
    Ok((pk, SecretBytes::from_vec(sk)))
}

/// Public key se (ciphertext, shared secret) banata hai.
pub fn encaps(pk: &[u8]) -> Result<(Vec<u8>, SecretBytes), String> {
    let (pk_len, ct_len, ss_len) =
        unsafe { (vault_kem_pk_len(), vault_kem_ct_len(), vault_kem_ss_len()) };
    // C code in lengths tak padhta hai, isliye length pehle hi check karna zaroori hai
    if pk_len == 0 || pk.len() != pk_len {
        return Err("KEM public key ki length galat hai".to_string());
    }
    let mut ct = vec![0u8; ct_len];
    let mut ss = vec![0u8; ss_len];
    let rc = unsafe { vault_kem_encaps(pk.as_ptr(), ct.as_mut_ptr(), ss.as_mut_ptr()) };
    if rc != 0 {
        return Err("Kyber encaps fail ho gaya".to_string());
    }
    Ok((ct, SecretBytes::from_vec(ss)))
}

/// Secret key aur ciphertext se shared secret wapas nikalta hai.
pub fn decaps(sk: &[u8], ct: &[u8]) -> Result<SecretBytes, String> {
    let (sk_len, ct_len, ss_len) =
        unsafe { (vault_kem_sk_len(), vault_kem_ct_len(), vault_kem_ss_len()) };
    if sk_len == 0 || sk.len() != sk_len {
        return Err("KEM secret key ki length galat hai".to_string());
    }
    if ct.len() != ct_len {
        return Err("KEM ciphertext ki length galat hai".to_string());
    }
    let mut ss = vec![0u8; ss_len];
    let rc = unsafe { vault_kem_decaps(sk.as_ptr(), ct.as_ptr(), ss.as_mut_ptr()) };
    if rc != 0 {
        return Err("Kyber decaps fail ho gaya".to_string());
    }
    Ok(SecretBytes::from_vec(ss))
}

/// Data key ko Kyber ke shared secret se lock karke file ke bytes banata hai.
pub fn wrap_data_key(kem_pk: &[u8], data_key: &[u8]) -> Result<Vec<u8>, String> {
    if data_key.len() != crypto::KEY_LEN {
        return Err("data key ki length galat hai".to_string());
    }
    let (ct, ss) = encaps(kem_pk)?;
    let wrapped = crypto::encrypt(ss.as_slice(), data_key)?;
    let mut out = Vec::with_capacity(4 + kem_pk.len() + ct.len() + wrapped.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(kem_pk);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&wrapped);
    Ok(out)
}

/// Kyber secret key se wrapped key file kholkar data key wapas deta hai.
pub fn unwrap_data_key(kem_sk: &[u8], file: &[u8]) -> Result<SecretBytes, String> {
    let (pk_len, ct_len) = unsafe { (vault_kem_pk_len(), vault_kem_ct_len()) };
    let wrapped_len = crypto::KEY_LEN + crypto::OVERHEAD;
    if pk_len == 0 || file.len() != 4 + pk_len + ct_len + wrapped_len || &file[..4] != &MAGIC[..] {
        return Err("wrapped key file kharab hai ya galat format ki hai".to_string());
    }
    let ct = &file[4 + pk_len..4 + pk_len + ct_len];
    let wrapped = &file[4 + pk_len + ct_len..];
    let ss = decaps(kem_sk, ct)?;
    let key = crypto::decrypt(ss.as_slice(), wrapped)
        .map_err(|_| "data key khul nahi payi (galat key ya wrapped file badli hui hai)".to_string())?;
    if key.len() != crypto::KEY_LEN {
        return Err("data key ki length galat nikli".to_string());
    }
    Ok(SecretBytes::from_vec(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_has_right_lengths() {
        let (pk, sk) = keypair().unwrap();
        assert_eq!(pk.len(), unsafe { vault_kem_pk_len() });
        assert_eq!(sk.len(), unsafe { vault_kem_sk_len() });
    }

    #[test]
    fn encaps_decaps_agree() {
        let (pk, sk) = keypair().unwrap();
        let (ct, ss1) = encaps(&pk).unwrap();
        let ss2 = decaps(sk.as_slice(), &ct).unwrap();
        assert_eq!(ss1.as_slice(), ss2.as_slice());
    }

    #[test]
    fn tampered_ciphertext_changes_secret() {
        let (pk, sk) = keypair().unwrap();
        let (mut ct, ss1) = encaps(&pk).unwrap();
        ct[5] ^= 0xFF;
        // Kyber mein galat input par error nahi aata, bas alag secret aata hai
        if let Ok(ss2) = decaps(sk.as_slice(), &ct) {
            assert_ne!(ss1.as_slice(), ss2.as_slice());
        }
    }

    #[test]
    fn wrong_secret_key_changes_secret() {
        let (pk, _sk) = keypair().unwrap();
        let (_pk2, sk2) = keypair().unwrap();
        let (ct, ss1) = encaps(&pk).unwrap();
        if let Ok(ss2) = decaps(sk2.as_slice(), &ct) {
            assert_ne!(ss1.as_slice(), ss2.as_slice());
        }
    }

    #[test]
    fn wrap_and_unwrap_roundtrip() {
        let (pk, sk) = keypair().unwrap();
        let data_key = vec![7u8; crypto::KEY_LEN];
        let file = wrap_data_key(&pk, &data_key).unwrap();
        let back = unwrap_data_key(sk.as_slice(), &file).unwrap();
        assert_eq!(back.as_slice(), &data_key[..]);
    }

    #[test]
    fn unwrap_with_wrong_key_fails() {
        let (pk, _sk) = keypair().unwrap();
        let (_pk2, sk2) = keypair().unwrap();
        let file = wrap_data_key(&pk, &vec![7u8; crypto::KEY_LEN]).unwrap();
        assert!(unwrap_data_key(sk2.as_slice(), &file).is_err());
    }

    #[test]
    fn tampered_wrapped_file_fails() {
        let (pk, sk) = keypair().unwrap();
        let mut file = wrap_data_key(&pk, &vec![7u8; crypto::KEY_LEN]).unwrap();
        let last = file.len() - 1;
        file[last] ^= 0xFF;
        assert!(unwrap_data_key(sk.as_slice(), &file).is_err());
    }

    #[test]
    fn wrong_length_inputs_rejected() {
        let (pk, sk) = keypair().unwrap();
        assert!(encaps(&pk[..10]).is_err());
        let (ct, _ss) = encaps(&pk).unwrap();
        assert!(decaps(&sk.as_slice()[..10], &ct).is_err());
        assert!(decaps(sk.as_slice(), &ct[..10]).is_err());
        assert!(wrap_data_key(&pk, &[1u8; 5]).is_err());
    }
}