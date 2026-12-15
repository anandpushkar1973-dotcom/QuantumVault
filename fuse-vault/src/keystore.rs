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

// File ka format: magic (4 bytes) + iterations (4 bytes) + salt (16 bytes) + encrypted blob
// QVK1 = purana format (data key + signing secret key)
// QVK2 = naya format (Kyber secret key + signing secret key)
const MAGIC_V1: &[u8; 4] = b"QVK1";
const MAGIC_V2: &[u8; 4] = b"QVK2";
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

/// File ka format batata hai: Some(1) purana, Some(2) naya, None agar samajh nahi aaya.
pub fn format_of(file: &[u8]) -> Option<u8> {
    if file.len() < 4 {
        return None;
    }
    if &file[..4] == &MAGIC_V1[..] {
        Some(1)
    } else if &file[..4] == &MAGIC_V2[..] {
        Some(2)
    } else {
        None
    }
}

// Plain bytes ko password se lock karke file ke bytes banata hai
fn seal(magic: &[u8; 4], password: &[u8], plain: &[u8], iterations: u32) -> Result<Vec<u8>, String> {
    if password.is_empty() {
        return Err("password khaali hai".to_string());
    }
    let salt = random_bytes(SALT_LEN)?;
    let wrap_key = derive(password, &salt, iterations)?;
    let blob = crypto::encrypt(wrap_key.as_slice(), plain)?;

    let mut out = Vec::with_capacity(HEADER_LEN + blob.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(&iterations.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&blob);
    Ok(out)
}

// Password se file kholkar andar ke plain bytes deta hai
fn unseal(magic: &[u8; 4], password: &[u8], file: &[u8]) -> Result<SecretBytes, String> {
    if file.len() < HEADER_LEN + crypto::OVERHEAD || &file[..4] != &magic[..] {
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
    Ok(SecretBytes::from_vec(plain))
}

// ---------- Purana format (v1): data key + signing secret key ----------

pub fn create(
    password: &[u8],
    enc_key: &[u8],
    sig_sk: &[u8],
    iterations: u32,
) -> Result<Vec<u8>, String> {
    if enc_key.len() != crypto::KEY_LEN {
        return Err("encryption key ki length galat hai".to_string());
    }
    let mut joined = Vec::with_capacity(enc_key.len() + sig_sk.len());
    joined.extend_from_slice(enc_key);
    joined.extend_from_slice(sig_sk);
    let joined = SecretBytes::from_vec(joined);
    seal(MAGIC_V1, password, joined.as_slice(), iterations)
}

/// Return: (encryption key, signing secret key).
pub fn open(password: &[u8], file: &[u8]) -> Result<(SecretBytes, SecretBytes), String> {
    let plain = unseal(MAGIC_V1, password, file)?;
    if plain.len() <= crypto::KEY_LEN {
        return Err("keystore ke andar ka data adhura hai".to_string());
    }
    let enc_key = SecretBytes::from_vec(plain.as_slice()[..crypto::KEY_LEN].to_vec());
    let sig_sk = SecretBytes::from_vec(plain.as_slice()[crypto::KEY_LEN..].to_vec());
    Ok((enc_key, sig_sk))
}

// ---------- Naya format (v2): Kyber secret key + signing secret key ----------

pub fn create_v2(
    password: &[u8],
    kem_sk: &[u8],
    sig_sk: &[u8],
    iterations: u32,
) -> Result<Vec<u8>, String> {
    if kem_sk.is_empty() || sig_sk.is_empty() {
        return Err("secret key khaali hai".to_string());
    }
    // Pehle 4 bytes mein Kyber secret key ki length, taaki dono keys alag ho sakein
    let mut joined = Vec::with_capacity(4 + kem_sk.len() + sig_sk.len());
    joined.extend_from_slice(&(kem_sk.len() as u32).to_be_bytes());
    joined.extend_from_slice(kem_sk);
    joined.extend_from_slice(sig_sk);
    let joined = SecretBytes::from_vec(joined);
    seal(MAGIC_V2, password, joined.as_slice(), iterations)
}

/// Return: (Kyber secret key, signing secret key).
pub fn open_v2(password: &[u8], file: &[u8]) -> Result<(SecretBytes, SecretBytes), String> {
    let plain = unseal(MAGIC_V2, password, file)?;
    let p = plain.as_slice();
    if p.len() < 4 {
        return Err("keystore ke andar ka data adhura hai".to_string());
    }
    let n = u32::from_be_bytes([p[0], p[1], p[2], p[3]]) as usize;
    if n == 0 || 4 + n >= p.len() {
        return Err("keystore ke andar ka data adhura hai".to_string());
    }
    let kem_sk = SecretBytes::from_vec(p[4..4 + n].to_vec());
    let sig_sk = SecretBytes::from_vec(p[4 + n..].to_vec());
    Ok((kem_sk, sig_sk))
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

    #[test]
    fn v2_roundtrip_works() {
        let kem_sk = vec![3u8; 2400];
        let sig_sk = vec![5u8; 4032];
        let file = create_v2(b"correct horse", &kem_sk, &sig_sk, FAST).unwrap();
        let (k, s) = open_v2(b"correct horse", &file).unwrap();
        assert_eq!(k.as_slice(), &kem_sk[..]);
        assert_eq!(s.as_slice(), &sig_sk[..]);
    }

    #[test]
    fn v2_wrong_password_fails() {
        let file = create_v2(b"correct horse", &vec![3u8; 50], &vec![5u8; 60], FAST).unwrap();
        assert!(open_v2(b"wrong horse", &file).is_err());
    }

    #[test]
    fn v2_tampered_file_fails() {
        let mut file = create_v2(b"correct horse", &vec![3u8; 50], &vec![5u8; 60], FAST).unwrap();
        let last = file.len() - 1;
        file[last] ^= 0xFF;
        assert!(open_v2(b"correct horse", &file).is_err());
    }

    #[test]
    fn formats_are_not_mixed_up() {
        let v1 = create(b"pw pw pw pw", &vec![1u8; 32], &vec![9u8; 100], FAST).unwrap();
        let v2 = create_v2(b"pw pw pw pw", &vec![3u8; 50], &vec![5u8; 60], FAST).unwrap();
        assert_eq!(format_of(&v1), Some(1));
        assert_eq!(format_of(&v2), Some(2));
        assert!(open_v2(b"pw pw pw pw", &v1).is_err());
        assert!(open(b"pw pw pw pw", &v2).is_err());
        assert_eq!(format_of(b"abc"), None);
    }
}