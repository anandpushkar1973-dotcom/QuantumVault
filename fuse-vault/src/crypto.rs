use std::os::raw::c_int;

pub const KEY_LEN: usize = 32;
// IV (Initialization Vector) 12 bytes + tag 16 bytes = 28 bytes extra
pub const OVERHEAD: usize = 12 + 16;

// Ye C library ke functions ka "parichay" hai. Body C mein likhi hui hai.
extern "C" {
    fn vault_encrypt(key: *const u8, input: *const u8, in_len: usize, out: *mut u8) -> c_int;
    fn vault_decrypt(key: *const u8, input: *const u8, in_len: usize, out: *mut u8) -> c_int;
}

/// Data ko encrypt karta hai. Output = IV + ciphertext + tag.
pub fn encrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != KEY_LEN {
        return Err("key ki length galat hai".to_string());
    }

    let mut out = vec![0u8; data.len() + OVERHEAD];
    let n = unsafe { vault_encrypt(key.as_ptr(), data.as_ptr(), data.len(), out.as_mut_ptr()) };
    if n < 0 {
        return Err("encrypt fail ho gaya".to_string());
    }
    out.truncate(n as usize);
    Ok(out)
}

/// Encrypted data ko wapas asli data banata hai.
/// Galat key ya chhed-chhad hui ho to Err deta hai.
pub fn decrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != KEY_LEN {
        return Err("key ki length galat hai".to_string());
    }
    
    if data.len() < OVERHEAD {
        return Err("data bahut chhota hai".to_string());
    }
    // Thoda extra jagah (16 bytes) safety ke liye
    let mut out = vec![0u8; data.len() - OVERHEAD + 16];
    let n = unsafe { vault_decrypt(key.as_ptr(), data.as_ptr(), data.len(), out.as_mut_ptr()) };
    if n < 0 {
        return Err("decrypt fail: galat key ya data se chhed-chhad".to_string());
    }
    out.truncate(n as usize);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> [u8; KEY_LEN] {
        let mut k = [0u8; KEY_LEN];
        for i in 0..KEY_LEN {
            k[i] = i as u8;
        }
        k
    }

    #[test]
    fn roundtrip_works() {
        let msg = b"Hello QuantumVault from Rust!";
        let enc = encrypt(&test_key(), msg).unwrap();
        assert_eq!(enc.len(), msg.len() + OVERHEAD);
        let dec = decrypt(&test_key(), &enc).unwrap();
        assert_eq!(dec, msg);
    }

    #[test]
    fn encrypted_differs_from_plain() {
        let msg = b"secret secret secret";
        let enc = encrypt(&test_key(), msg).unwrap();
        assert_ne!(&enc[12..12 + msg.len()], &msg[..]);
    }

    #[test]
    fn wrong_key_fails() {
        let enc = encrypt(&test_key(), b"data").unwrap();
        let mut bad = test_key();
        bad[0] ^= 0xFF;
        assert!(decrypt(&bad, &enc).is_err());
    }

    #[test]
    fn tampered_data_fails() {
        let mut enc = encrypt(&test_key(), b"data data data").unwrap();
        enc[14] ^= 0xFF;
        assert!(decrypt(&test_key(), &enc).is_err());
    }

    #[test]
    fn empty_data_works() {
        let enc = encrypt(&test_key(), b"").unwrap();
        assert_eq!(enc.len(), OVERHEAD);
        assert_eq!(decrypt(&test_key(), &enc).unwrap(), b"");
    }

    #[test]
    fn short_data_rejected() {
        assert!(decrypt(&test_key(), &[1, 2, 3]).is_err());
    }
}