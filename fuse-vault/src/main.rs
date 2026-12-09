#[allow(dead_code)]
mod crypto;

#[allow(dead_code)]
mod signature;

use fuser::{
    FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyWrite, Request, TimeOrNow,
};
use libc::{EEXIST, EIO, ENOENT};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

const TTL: Duration = Duration::from_secs(1);
const ROOT: u64 = 1;

struct VFile {
    name: String,
    data: Vec<u8>, // RAM (Random Access Memory) mein asli (plain) data
}

struct VaultFS {
    files: HashMap<u64, VFile>,
    next_ino: u64,
    key: [u8; crypto::KEY_LEN],
    store_dir: PathBuf, // yahan encrypted files disk par jayengi
}

impl VaultFS {
    fn new(key: [u8; crypto::KEY_LEN], store_dir: PathBuf) -> Self {
        VaultFS { files: HashMap::new(), next_ino: 2, key, store_dir }
    }
            // Disk se encrypted files uthakar decrypt karta hai
    fn load_existing(&mut self) {
        let entries = match fs::read_dir(&self.store_dir) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("vault_store nahi padh paya: {}", e);
                return;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let fname = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n.to_string(),
                None => continue,
            };
            // Sirf .enc wali files lo, aur naam se .enc hata do
            let name = match fname.strip_suffix(".enc") {
                Some(n) => n.to_string(),
                None => continue,
            };
            let enc = match fs::read(&path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("SKIP {}: padh nahi paya ({})", fname, e);
                    continue;
                }
            };
            match crypto::decrypt(&self.key, &enc) {
                Ok(plain) => {
                    println!("decrypted: {}", name);
                    let ino = self.next_ino;
                    self.next_ino += 1;
                    self.files.insert(ino, VFile { name, data: plain });
                }
                Err(e) => eprintln!("SKIP {}: {}", fname, e),
            }
        }
    }
    

    fn attr(ino: u64, kind: FileType, size: u64) -> FileAttr {
        let now = SystemTime::now();
        FileAttr {
            ino,
            size,
            blocks: (size + 511) / 512,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            kind,
            perm: if kind == FileType::Directory { 0o755 } else { 0o644 },
            nlink: if kind == FileType::Directory { 2 } else { 1 },
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            rdev: 0,
            flags: 0,
            blksize: 512,
        }
    }

    fn file_attr(&self, ino: u64) -> Option<FileAttr> {
        self.files
            .get(&ino)
            .map(|f| Self::attr(ino, FileType::RegularFile, f.data.len() as u64))
    }

    fn find_by_name(&self, name: &str) -> Option<u64> {
        self.files.iter().find(|(_, f)| f.name == name).map(|(i, _)| *i)
    }

    // Poori file ko encrypt karke disk par likhta hai
    fn persist(&self, ino: u64) -> Result<(), String> {
        let f = self.files.get(&ino).ok_or("file nahi mili")?;
        let enc = crypto::encrypt(&self.key, &f.data)?;
        let path = self.store_dir.join(format!("{}.enc", f.name));
        fs::write(path, &enc).map_err(|e| e.to_string())
    }
}

impl Filesystem for VaultFS {
    // Naam se file dhoondhna
    fn lookup(&mut self, _req: &Request, parent: u64, name: &OsStr, reply: ReplyEntry) {
        if parent != ROOT {
            reply.error(ENOENT);
            return;
        }
        let name = name.to_string_lossy();
        match self.find_by_name(&name) {
            Some(ino) => reply.entry(&TTL, &self.file_attr(ino).unwrap(), 0),
            None => reply.error(ENOENT),
        }
    }

    // File ya folder ki jaankari
    fn getattr(&mut self, _req: &Request, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        if ino == ROOT {
            reply.attr(&TTL, &Self::attr(ROOT, FileType::Directory, 0));
        } else if let Some(a) = self.file_attr(ino) {
            reply.attr(&TTL, &a);
        } else {
            reply.error(ENOENT);
        }
    }

    // File ka size badalna (jaise purani file ko khaali karke dobara likhna)
    fn setattr(
        &mut self, _req: &Request, ino: u64, _mode: Option<u32>, _uid: Option<u32>,
        _gid: Option<u32>, size: Option<u64>, _atime: Option<TimeOrNow>,
        _mtime: Option<TimeOrNow>, _ctime: Option<SystemTime>, _fh: Option<u64>,
        _crtime: Option<SystemTime>, _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>, _flags: Option<u32>, reply: ReplyAttr,
    ) {
        if ino == ROOT {
            reply.attr(&TTL, &Self::attr(ROOT, FileType::Directory, 0));
            return;
        }
        if !self.files.contains_key(&ino) {
            reply.error(ENOENT);
            return;
        }
        if let Some(s) = size {
            if let Some(f) = self.files.get_mut(&ino) {
                f.data.resize(s as usize, 0);
            }
            if let Err(e) = self.persist(ino) {
                eprintln!("encrypt/save error: {}", e);
                reply.error(EIO);
                return;
            }
        }
        reply.attr(&TTL, &self.file_attr(ino).unwrap());
    }

    // Nayi file banana
    fn create(
        &mut self, _req: &Request, parent: u64, name: &OsStr, _mode: u32, _umask: u32,
        _flags: i32, reply: ReplyCreate,
    ) {
        if parent != ROOT {
            reply.error(ENOENT);
            return;
        }
        let name = name.to_string_lossy().to_string();
        if self.find_by_name(&name).is_some() {
            reply.error(EEXIST);
            return;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.files.insert(ino, VFile { name, data: Vec::new() });
        if let Err(e) = self.persist(ino) {
            eprintln!("encrypt/save error: {}", e);
            self.files.remove(&ino);
            reply.error(EIO);
            return;
        }
        reply.created(&TTL, &self.file_attr(ino).unwrap(), 0, 0, 0);
    }

    // File mein likhna: pehle RAM mein, phir encrypt karke disk par
    fn write(
        &mut self, _req: &Request, ino: u64, _fh: u64, offset: i64, data: &[u8],
        _write_flags: u32, _flags: i32, _lock_owner: Option<u64>, reply: ReplyWrite,
    ) {
        match self.files.get_mut(&ino) {
            Some(f) => {
                let start = offset as usize;
                let end = start + data.len();
                if f.data.len() < end {
                    f.data.resize(end, 0);
                }
                f.data[start..end].copy_from_slice(data);
            }
            None => {
                reply.error(ENOENT);
                return;
            }
        }
        match self.persist(ino) {
            Ok(()) => reply.written(data.len() as u32),
            Err(e) => {
                eprintln!("encrypt/save error: {}", e);
                reply.error(EIO);
            }
        }
    }

    // File padhna (abhi RAM se; disk se decrypt karke padhna kal hoga)
    fn read(
        &mut self, _req: &Request, ino: u64, _fh: u64, offset: i64, size: u32,
        _flags: i32, _lock_owner: Option<u64>, reply: ReplyData,
    ) {
        match self.files.get(&ino) {
            Some(f) => {
                let start = (offset as usize).min(f.data.len());
                let end = (start + size as usize).min(f.data.len());
                reply.data(&f.data[start..end]);
            }
            None => reply.error(ENOENT),
        }
    }

    // File hatana (disk wali encrypted file bhi hat jati hai)
    fn unlink(&mut self, _req: &Request, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        if parent != ROOT {
            reply.error(ENOENT);
            return;
        }
        let name = name.to_string_lossy();
        match self.find_by_name(&name) {
            Some(ino) => {
                if let Some(f) = self.files.remove(&ino) {
                    let _ = fs::remove_file(self.store_dir.join(format!("{}.enc", f.name)));
                }
                reply.ok();
            }
            None => reply.error(ENOENT),
        }
    }

    // Folder ke andar ki list (ls ke liye)
    fn readdir(
        &mut self, _req: &Request, ino: u64, _fh: u64, offset: i64, mut reply: ReplyDirectory,
    ) {
        if ino != ROOT {
            reply.error(ENOENT);
            return;
        }
        let mut entries: Vec<(u64, FileType, String)> = vec![
            (ROOT, FileType::Directory, ".".to_string()),
            (ROOT, FileType::Directory, "..".to_string()),
        ];
        let mut inos: Vec<&u64> = self.files.keys().collect();
        inos.sort();
        for i in inos {
            entries.push((*i, FileType::RegularFile, self.files[i].name.clone()));
        }
        for (idx, e) in entries.iter().enumerate().skip(offset as usize) {
            if reply.add(e.0, (idx + 1) as i64, e.1, &e.2) {
                break;
            }
        }
        reply.ok();
    }
}

// Temporary key: ~/.quantumvault_key file se leta hai, nahi hai to random bana deta hai
fn load_or_create_key() -> [u8; crypto::KEY_LEN] {
    let home = std::env::var("HOME").expect("HOME folder nahi mila");
    let path = PathBuf::from(home).join(".quantumvault_key");
    let mut key = [0u8; crypto::KEY_LEN];
    if path.exists() {
        let bytes = fs::read(&path).expect("key file padh nahi paya");
        if bytes.len() != crypto::KEY_LEN {
            panic!("key file ki length galat hai");
        }
        key.copy_from_slice(&bytes);
    } else {
        fs::File::open("/dev/urandom")
            .expect("/dev/urandom nahi khula")
            .read_exact(&mut key)
            .expect("random bytes nahi mile");
        fs::write(&path, key).expect("key file likh nahi paya");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .expect("key file ki permission set nahi hui");
    }
    key
}

fn main() {
    let mountpoint = std::env::args().nth(1).expect("Usage: fuse-vault <mountpoint>");
    let home = std::env::var("HOME").expect("HOME folder nahi mila");
    let store_dir = PathBuf::from(home).join("vault_store");
    fs::create_dir_all(&store_dir).expect("vault_store folder nahi bana");

    let key = load_or_create_key();
    let options = vec![MountOption::FSName("quantumvault".to_string())];
        let mut vault = VaultFS::new(key, store_dir);
    vault.load_existing();
    fuser::mount2(vault, mountpoint, &options).unwrap();
}