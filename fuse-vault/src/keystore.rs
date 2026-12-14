use crate::crypto;
use crate::secure::SecretBytes;
use std::io::Read;
use std::os::raw::c_int;

extern "C" {
    fn vault_derive_key(
        password: *const u8,
        pw_len: usize,
        salt: *const u8,
        salt_len: usize,
        iterations: u32,
        out: *mut u8,
        out_len: usize,
    ) -> c_int;
}

// File ka format: "QVK1" (4 bytes) + iterations (4 bytes) + salt (16 bytes) + encrypted blob
const MAGIC: &[u8; 4] = b"QVK1";
const SALT_LEN: usize = 16;
const HEADER_LEN: usize = 4 + 4 + SALT_LEN;
pub const DEFAULT_ITERATIONS: u32 = 600_000;
const MIN_ITERATIONS: u32 = 1_000;
const MAX_ITERATIONS: u32 = 10_000_000;

fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut b = vec![0u8; n];
    std::fs::File::open("/dev/urandom")
        .map_err(|e| e.to_string())?
        .read_exact(&mut b)
        .map_err(|e| e.to_string())?;
    Ok(b)
}

// Password + salt se 32 byte ki wrapping key banata hai
fn derive(password: &[u8], salt: &[u8], iterations: u32) -> Result<SecretBytes, String> {
    let mut out = vec![0u8; crypto::KEY_LEN];
    let rc = unsafe {
        vault_derive_key(
            password.as_ptr(),
            password.len(),
            salt.as_ptr(),
            salt.len(),
            iterations,
            out.as_mut_ptr(),
            out.len(),
        )
    };
    if rc != 0 {
        return Err("key derive nahi ho payi".to_string());
    }
    Ok(SecretBytes::from_vec(out))
}

/// Dono secret keys ko password se lock karke keystore file ke bytes banata hai.
pub fn create(
    password: &[u8],
    enc_key: &[u8],
    sig_sk: &[u8],
    iterations: u32,
) -> Result<Vec<u8>, String> {
    if password.is_empty() {
        return Err("password khaali hai".to_string());
    }
    if enc_key.len() != crypto::KEY_LEN {
        return Err("encryption key ki length galat hai".to_string());
    }
    let salt = random_bytes(SALT_LEN)?;
    let wrap_key = derive(password, &salt, iterations)?;

    let mut joined = Vec::with_capacity(enc_key.len() + sig_sk.len());
    joined.extend_from_slice(enc_key);
    joined.extend_from_slice(sig_sk);
    let joined = SecretBytes::from_vec(joined);

    let blob = crypto::encrypt(wrap_key.as_slice(), joined.as_slice())?;

    let mut out = Vec::with_capacity(HEADER_LEN + blob.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&iterations.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&blob);
    Ok(out)
}

/// Password se keystore kholta hai. Return: (encryption key, signing secret key).
pub fn open(password: &[u8], file: &[u8]) -> Result<(SecretBytes, SecretBytes), String> {
    if file.len() < HEADER_LEN + crypto::OVERHEAD || &file[..4] != &MAGIC[..] {
        return Err("keystore file kharab hai ya galat format ka hai".to_string());
    }
    let iterations = u32::from_be_bytes([file[4], file[5], file[6], file[7]]);
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err("keystore ki iterations galat hain".to_string());
    }
    let salt = &file[8..8 + SALT_LEN];
    let blob = &file[HEADER_LEN..];

    let wrap_key = derive(password, salt, iterations)?;
    let plain = crypto::decrypt(wrap_key.as_slice(), blob)
        .map_err(|_| "galat password ya keystore file badli hui hai".to_string())?;
    let plain = SecretBytes::from_vec(plain);
    if plain.len() <= crypto::KEY_LEN {
        return Err("keystore ke andar ka data adhura hai".to_string());
    }
    let enc_key = SecretBytes::from_vec(plain.as_slice()[..crypto::KEY_LEN].to_vec());
    let sig_sk = SecretBytes::from_vec(plain.as_slice()[crypto::KEY_LEN..].to_vec());
    Ok((enc_key, sig_sk))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: u32 = 1_000; // tests ko tez rakhne ke liye

    #[test]
    fn roundtrip_works() {
        let enc_key = vec![1u8; crypto::KEY_LEN];
        let sig_sk = vec![9u8; 100];
        let file = create(b"correct horse", &enc_key, &sig_sk, FAST).unwrap();
        let (k, s) = open(b"correct horse", &file).unwrap();
        assert_eq!(k.as_slice(), &enc_key[..]);
        assert_eq!(s.as_slice(), &sig_sk[..]);
    }

    #[test]
    fn wrong_password_fails() {
        let file = create(b"correct horse", &vec![1u8; 32], &vec![9u8; 100], FAST).unwrap();
        assert!(open(b"wrong horse", &file).is_err());
    }

    #[test]
    fn tampered_file_fails() {
        let mut file = create(b"correct horse", &vec![1u8; 32], &vec![9u8; 100], FAST).unwrap();
        let last = file.len() - 1;
        file[last] ^= 0xFF;
        assert!(open(b"correct horse", &file).is_err());
    }

    #[test]
    fn bad_header_fails() {
        let mut file = create(b"correct horse", &vec![1u8; 32], &vec![9u8; 100], FAST).unwrap();
        file[0] = b'X';
        assert!(open(b"correct horse", &file).is_err());
    }

    #[test]
    fn empty_password_rejected() {
        assert!(create(b"", &vec![1u8; 32], &vec![9u8; 100], FAST).is_err());
    }

    #[test]
    fn two_keystores_use_different_salts() {
        let a = create(b"same password", &vec![1u8; 32], &vec![9u8; 100], FAST).unwrap();
        let b = create(b"same password", &vec![1u8; 32], &vec![9u8; 100], FAST).unwrap();
        assert_ne!(&a[8..24], &b[8..24]);
    }
}