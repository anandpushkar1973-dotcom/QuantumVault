#[allow(dead_code)]
mod crypto;
#[allow(dead_code)]
mod secure;
#[allow(dead_code)]
mod signature;

use fuser::{
    FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyWrite, Request, TimeOrNow,
};
use libc::{EEXIST, EIO, ENOENT};
use secure::SecretBytes;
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
    data: Vec<u8>, // RAM mein asli (plain) data
}

struct VaultFS {
    files: HashMap<u64, VFile>,
    next_ino: u64,
    key: SecretBytes,    // encryption key (RAM mein locked, band hote hi zero)
    sig_pk: Vec<u8>,     // signature check karne ki public key (secret nahi hai)
    sig_sk: SecretBytes, // signature lagane ki secret key (locked)
    store_dir: PathBuf,  // yahan encrypted files aur signatures jayenge
}

impl VaultFS {
    fn new(key: SecretBytes, sig_pk: Vec<u8>, sig_sk: SecretBytes, store_dir: PathBuf) -> Self {
        VaultFS { files: HashMap::new(), next_ino: 2, key, sig_pk, sig_sk, store_dir }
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

    // File ko encrypt karta hai, uske upar signature lagata hai, dono disk par likhta hai
    fn persist(&self, ino: u64) -> Result<(), String> {
        let f = self.files.get(&ino).ok_or("file nahi mili")?;
        let enc = crypto::encrypt(self.key.as_slice(), &f.data)?;
        let sig = signature::sign(self.sig_sk.as_slice(), &enc)?;
        let enc_path = self.store_dir.join(format!("{}.enc", f.name));
        let sig_path = self.store_dir.join(format!("{}.sig", f.name));
        fs::write(&enc_path, &enc).map_err(|e| e.to_string())?;
        fs::write(&sig_path, &sig).map_err(|e| e.to_string())
    }

    // Disk se files uthata hai: pehle signature check, phir decrypt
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
            // Is file ki signature file dhoondo
            let sig_path = self.store_dir.join(format!("{}.sig", name));
            let sig = match fs::read(&sig_path) {
                Ok(s) => s,
                Err(_) => {
                    eprintln!("SKIP {}: signature file nahi mili", fname);
                    continue;
                }
            };
            // Pehle mohar check karo
            if !signature::verify(&self.sig_pk, &enc, &sig) {
                eprintln!("SKIP {}: signature galat (file badli hui hai)", fname);
                continue;
            }
            // Mohar sahi hai, ab decrypt karo
            match crypto::decrypt(self.key.as_slice(), &enc) {
                Ok(plain) => {
                    println!("verified + decrypted: {}", name);
                    let ino = self.next_ino;
                    self.next_ino += 1;
                    self.files.insert(ino, VFile { name, data: plain });
                }
                Err(e) => eprintln!("SKIP {}: {}", fname, e),
            }
        }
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
                eprintln!("encrypt/sign/save error: {}", e);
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
            eprintln!("encrypt/sign/save error: {}", e);
            self.files.remove(&ino);
            reply.error(EIO);
            return;
        }
        reply.created(&TTL, &self.file_attr(ino).unwrap(), 0, 0, 0);
    }

    // File mein likhna: pehle RAM mein, phir encrypt + sign karke disk par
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
                eprintln!("encrypt/sign/save error: {}", e);
                reply.error(EIO);
            }
        }
    }

    // File padhna (RAM se; disk se load hona vault shuru hote waqt ho chuka hai)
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

    // File hatana (disk wali encrypted file aur uski signature dono hat jaati hain)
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
                    let _ = fs::remove_file(self.store_dir.join(format!("{}.sig", f.name)));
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

// Encryption key: ~/.quantumvault_key se leta hai, nahi hai to random bana deta hai.
// Key seedha SecretBytes mein jaati hai, taaki extra copy na bache.
fn load_or_create_key() -> SecretBytes {
    let home = std::env::var("HOME").expect("HOME folder nahi mila");
    let path = PathBuf::from(home).join(".quantumvault_key");
    if path.exists() {
        let bytes = fs::read(&path).expect("key file padh nahi paya");
        if bytes.len() != crypto::KEY_LEN {
            panic!("key file ki length galat hai");
        }
        SecretBytes::from_vec(bytes)
    } else {
        let mut key = vec![0u8; crypto::KEY_LEN];
        fs::File::open("/dev/urandom")
            .expect("/dev/urandom nahi khula")
            .read_exact(&mut key)
            .expect("random bytes nahi mile");
        fs::write(&path, &key).expect("key file likh nahi paya");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .expect("key file ki permission set nahi hui");
        SecretBytes::from_vec(key)
    }
}

// Signing keys: ~/.quantumvault_sig_pk aur ~/.quantumvault_sig_sk se leta hai,
// nahi hain to naya keypair bana deta hai. Secret key SecretBytes mein jaati hai.
fn load_or_create_sig_keys() -> (Vec<u8>, SecretBytes) {
    let home = std::env::var("HOME").expect("HOME folder nahi mila");
    let pk_path = PathBuf::from(&home).join(".quantumvault_sig_pk");
    let sk_path = PathBuf::from(&home).join(".quantumvault_sig_sk");
    if pk_path.exists() && sk_path.exists() {
        let pk = fs::read(&pk_path).expect("sig public key padh nahi paya");
        let sk = fs::read(&sk_path).expect("sig secret key padh nahi paya");
        return (pk, SecretBytes::from_vec(sk));
    }
    let (pk, sk) = signature::keypair().expect("signature keypair nahi bana");
    fs::write(&pk_path, &pk).expect("sig public key likh nahi paya");
    fs::write(&sk_path, &sk).expect("sig secret key likh nahi paya");
    fs::set_permissions(&sk_path, fs::Permissions::from_mode(0o600))
        .expect("sig secret key ki permission set nahi hui");
    fs::set_permissions(&pk_path, fs::Permissions::from_mode(0o644))
        .expect("sig public key ki permission set nahi hui");
    (pk, SecretBytes::from_vec(sk))
}

fn home_dir() -> PathBuf {
    PathBuf::from(std::env::var("HOME").expect("HOME folder nahi mila"))
}

fn store_path() -> PathBuf {
    home_dir().join("vault_store")
}

fn print_help() {
    println!("QuantumVault: post-quantum encrypted virtual drive");
    println!();
    println!("Usage:");
    println!("  fuse-vault init                create keys and the vault_store folder");
    println!("  fuse-vault mount <folder>      mount the vault on a folder");
    println!("  fuse-vault unmount <folder>    unmount the vault");
    println!("  fuse-vault list                show the files stored in the vault");
    println!("  fuse-vault status              show keys, files and mount status");
    println!("  fuse-vault help                show this message");
}

// init: keys aur vault_store folder banata hai (jo pehle se hain unhe chhedta nahi)
fn cmd_init() {
    let home = home_dir();
    let store_dir = store_path();
    fs::create_dir_all(&store_dir).expect("vault_store folder nahi bana");

    let key_existed = home.join(".quantumvault_key").exists();
    let sig_existed = home.join(".quantumvault_sig_pk").exists()
        && home.join(".quantumvault_sig_sk").exists();

    let _key = load_or_create_key();
    let (_pk, _sk) = load_or_create_sig_keys();

    println!("Vault ready.");
    println!(
        "  encryption key : {}",
        if key_existed { "already existed" } else { "created" }
    );
    println!(
        "  signing keys   : {}",
        if sig_existed { "already existed" } else { "created" }
    );
    println!("  stored files   : {}", store_dir.display());
    println!();
    println!("Never delete the key files in your home folder (.quantumvault_*).");
    println!("Without them the stored files cannot be opened or verified.");
}

// vault ko ek folder par chalu karta hai (jab tak chalta hai, terminal busy rehta hai)
fn cmd_mount(mountpoint: &str) {
    let store_dir = store_path();
    fs::create_dir_all(&store_dir).expect("vault_store folder nahi bana");
    fs::create_dir_all(mountpoint).expect("mount folder nahi bana");

    let key = load_or_create_key();
    let (sig_pk, sig_sk) = load_or_create_sig_keys();

    println!(
        "keys locked in RAM: encryption key = {}, signing key = {}",
        key.is_locked(),
        sig_sk.is_locked()
    );
    if !key.is_locked() || !sig_sk.is_locked() {
        eprintln!("WARNING: key memory lock nahi hui (ulimit -l check karo)");
    }

    let options = vec![MountOption::FSName("quantumvault".to_string())];
    let mut vault = VaultFS::new(key, sig_pk, sig_sk, store_dir);
    vault.load_existing();
    println!("Vault mounted on {} (press Ctrl+C or run unmount to stop)", mountpoint);
    // Unmount hone par vault drop hota hai, aur dono secret keys zero ho jaati hain
    fuser::mount2(vault, mountpoint, &options).unwrap();
}

// vault band karta hai (fusermount3 ko bulata hai)
fn cmd_unmount(mountpoint: &str) {
    match std::process::Command::new("fusermount3").arg("-u").arg(mountpoint).status() {
        Ok(s) if s.success() => println!("Unmounted {}", mountpoint),
        Ok(_) => eprintln!(
            "Unmount nahi hua. Ya to {} mount nahi hai, ya aap uske andar khade ho (cd ~ karo).",
            mountpoint
        ),
        Err(e) => eprintln!("fusermount3 chal nahi paya: {}", e),
    }
}

// vault_store ki files ki list (bina keys ke, kyunki decrypt nahi karta)
fn cmd_list() {
    let store = store_path();
    let entries = match fs::read_dir(&store) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("vault_store nahi padh paya: {} (pehle init chalao)", e);
            return;
        }
    };
    let mut rows: Vec<(String, u64, bool)> = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name().to_string_lossy().to_string();
        if let Some(name) = fname.strip_suffix(".enc") {
            let stored = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let size = stored.saturating_sub(crypto::OVERHEAD as u64);
            let signed = store.join(format!("{}.sig", name)).exists();
            rows.push((name.to_string(), size, signed));
        }
    }
    rows.sort();
    if rows.is_empty() {
        println!("vault_store is empty.");
        return;
    }
    println!("{:<30} {:>12}  {}", "NAME", "SIZE (bytes)", "SIGNED");
    for (name, size, signed) in rows {
        println!("{:<30} {:>12}  {}", name, size, if signed { "yes" } else { "NO" });
    }
}

fn found(p: &PathBuf) -> &'static str {
    if p.exists() { "found" } else { "MISSING" }
}

// status: keys, files aur mount ki halat
fn cmd_status() {
    let home = home_dir();
    let store = store_path();
    println!("QuantumVault status");
    println!("  encryption key : {}", found(&home.join(".quantumvault_key")));
    println!("  signing public : {}", found(&home.join(".quantumvault_sig_pk")));
    println!("  signing secret : {}", found(&home.join(".quantumvault_sig_sk")));

    let mut enc_count = 0;
    let mut sig_count = 0;
    if let Ok(entries) = fs::read_dir(&store) {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname.ends_with(".enc") {
                enc_count += 1;
            } else if fname.ends_with(".sig") {
                sig_count += 1;
            }
        }
        println!("  stored files   : {} encrypted, {} signatures", enc_count, sig_count);
    } else {
        println!("  stored files   : vault_store not found (run init)");
    }

    let mut mounted: Vec<String> = Vec::new();
    if let Ok(text) = fs::read_to_string("/proc/mounts") {
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() == Some("quantumvault") {
                if let Some(path) = parts.next() {
                    mounted.push(path.to_string());
                }
            }
        }
    }
    if mounted.is_empty() {
        println!("  mounted        : no");
    } else {
        println!("  mounted        : yes, on {}", mounted.join(", "));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("init") => cmd_init(),
        Some("mount") => match args.get(1) {
            Some(path) => cmd_mount(path),
            None => {
                eprintln!("mount ko folder chahiye, jaise: fuse-vault mount /tmp/vault_mount");
                std::process::exit(1);
            }
        },
        Some("unmount") => match args.get(1) {
            Some(path) => cmd_unmount(path),
            None => {
                eprintln!("unmount ko folder chahiye, jaise: fuse-vault unmount /tmp/vault_mount");
                std::process::exit(1);
            }
        },
        Some("list") => cmd_list(),
        Some("status") => cmd_status(),
        Some("help") | Some("--help") | Some("-h") | None => print_help(),
        // Purana tareeka: seedha folder ka path dena (jaise /tmp/vault_mount)
        Some(path) if path.contains('/') => cmd_mount(path),
        Some(other) => {
            eprintln!("Ye command nahi pehchani: {}", other);
            print_help();
            std::process::exit(1);
        }
    }
}
