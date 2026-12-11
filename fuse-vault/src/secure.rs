use std::os::raw::{c_int, c_void};

// C library ke functions ka "parichay"
extern "C" {
    fn vault_wipe(p: *mut c_void, n: usize);
    fn vault_lock(p: *mut c_void, n: usize) -> c_int;
    fn vault_unlock(p: *mut c_void, n: usize) -> c_int;
}

/// Secret bytes (keys) ka dabba.
/// - Banate hi memory RAM mein lock hoti hai (hard drive par swap nahi hogi).
/// - Khatam hote hi (drop) memory zero se bhar di jaati hai aur lock hat jaata hai.
/// Is type ko clone nahi kar sakte, taaki secret ki extra copies na banein.
pub struct SecretBytes {
    buf: Vec<u8>,
    locked: bool,
}

impl SecretBytes {
    pub fn from_vec(v: Vec<u8>) -> Self {
        let mut s = SecretBytes { buf: v, locked: false };
        if !s.buf.is_empty() {
            let rc = unsafe { vault_lock(s.buf.as_mut_ptr() as *mut c_void, s.buf.len()) };
            s.locked = rc == 0;
        }
        s
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Kya memory sach mein lock hui? (limit ki wajah se fail ho sakta hai)
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Abhi turant memory zero kar deta hai.
    pub fn wipe(&mut self) {
        if !self.buf.is_empty() {
            unsafe { vault_wipe(self.buf.as_mut_ptr() as *mut c_void, self.buf.len()) };
        }
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            unsafe {
                vault_wipe(self.buf.as_mut_ptr() as *mut c_void, self.buf.len());
                if self.locked {
                    vault_unlock(self.buf.as_mut_ptr() as *mut c_void, self.buf.len());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holds_the_data() {
        let s = SecretBytes::from_vec(vec![1, 2, 3, 4]);
        assert_eq!(s.as_slice(), &[1, 2, 3, 4]);
        assert_eq!(s.len(), 4);
    }

    #[test]
    fn memory_gets_locked() {
        let s = SecretBytes::from_vec(vec![7u8; 4032]);
        assert!(s.is_locked());
    }

    #[test]
    fn wipe_zeroes_everything() {
        let mut s = SecretBytes::from_vec(vec![0xAAu8; 64]);
        assert!(s.as_slice().iter().any(|&b| b != 0));
        s.wipe();
        assert!(s.as_slice().iter().all(|&b| b == 0));
    }

    #[test]
    fn empty_secret_is_safe() {
        let mut s = SecretBytes::from_vec(Vec::new());
        assert_eq!(s.len(), 0);
        assert!(!s.is_locked());
        s.wipe();
    }
}