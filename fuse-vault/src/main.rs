#[allow(dead_code)]
mod crypto;
#[allow(dead_code)]
mod secure;
#[allow(dead_code)]
mod signature;
#[allow(dead_code)]
mod keystore;
#[allow(dead_code)]
mod kem;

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

fn fail(msg: &str) -> ! {
    eprintln!("{}", msg);
    std::process::exit(1)
}

fn home_dir() -> PathBuf {
    PathBuf::from(std::env::var("HOME").expect("HOME folder nahi mila"))
}

fn store_path() -> PathBuf {
    home_dir().join("vault_store")
}

fn keystore_path() -> PathBuf {
    home_dir().join(".quantumvault_keystore")
}

fn sig_pk_path() -> PathBuf {
    home_dir().join(".quantumvault_sig_pk")
}

fn wrapped_path() -> PathBuf {
    home_dir().join(".quantumvault_wrapped")
}

// File likhta hai aur uski permission set karta hai
fn write_file(path: &PathBuf, data: &[u8], mode: u32) {
    fs::write(path, data)
        .unwrap_or_else(|e| fail(&format!("{} likh nahi paya: {}", path.display(), e)));
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .unwrap_or_else(|e| fail(&e.to_string()));
}

// Password type karwata hai (screen par dikhta nahi) aur seedha SecretBytes mein rakhta hai
fn read_password(prompt: &str) -> SecretBytes {
    let pw = rpassword::prompt_password(prompt).expect("password padh nahi paya");
    SecretBytes::from_vec(pw.into_bytes())
}

// Keystore ka format: Some(1) purana, Some(2) Kyber wala
fn keystore_format() -> Option<u8> {
    let f = fs::read(keystore_path()).ok()?;
    keystore::format_of(&f)
}

// Check karta hai ki naya keystore aur wrapped file milkar wahi data key wapas dete hain
fn verify_keys(password: &[u8], keystore_bytes: &[u8], wrapped: &[u8], expected_key: &[u8]) -> bool {
    match keystore::open_v2(password, keystore_bytes) {
        Ok((kem_sk, _sig_sk)) => match kem::unwrap_data_key(kem_sk.as_slice(), wrapped) {
            Ok(k) => k.as_slice() == expected_key,
            Err(_) => false,
        },
        Err(_) => false,
    }
}

// Keys kholta hai: password se Kyber secret key, phir Kyber se data key.
// Return: (data key, signing public key, signing secret key)
fn load_keys() -> Result<(SecretBytes, Vec<u8>, SecretBytes), String> {
    let file = fs::read(keystore_path())
        .map_err(|_| "keystore nahi mila. Pehle 'fuse-vault init' chalao.".to_string())?;
    match keystore::format_of(&file) {
        Some(2) => {}
        Some(1) => {
            return Err(
                "Ye purane format ka keystore hai. Pehle 'fuse-vault upgrade' chalao.".to_string(),
            )
        }
        _ => return Err("keystore file kharab hai ya galat format ka hai".to_string()),
    }
    let pk = fs::read(sig_pk_path())
        .map_err(|_| "signing public key nahi mili. Pehle 'fuse-vault init' chalao.".to_string())?;
    let wrapped = fs::read(wrapped_path())
        .map_err(|_| "wrapped key file nahi mili (.quantumvault_wrapped).".to_string())?;
    let pw = read_password("Master password: ");
    let (kem_sk, sig_sk) = keystore::open_v2(pw.as_slice(), &file)?;
    let data_key = kem::unwrap_data_key(kem_sk.as_slice(), &wrapped)?;
    Ok((data_key, pk, sig_sk))
}

fn print_help() {
    println!("QuantumVault: post-quantum encrypted virtual drive");
    println!();
    println!("Usage:");
    println!("  fuse-vault init                set a master password and create all keys");
    println!("  fuse-vault upgrade             move an old keystore to Kyber key management");
    println!("  fuse-vault mount <folder>      mount the vault (asks for the password)");
    println!("  fuse-vault unmount <folder>    unmount the vault");
    println!("  fuse-vault list                show the files stored in the vault");
    println!("  fuse-vault status              show keys, files and mount status");
    println!("  fuse-vault help                show this message");
}

// init: bilkul naya vault banata hai (data key, signing keys, Kyber keys, password)
fn cmd_init() {
    let store_dir = store_path();
    fs::create_dir_all(&store_dir).expect("vault_store folder nahi bana");

    if keystore_path().exists() {
        match keystore_format() {
            Some(2) => println!("Vault is already set up (Kyber-protected keystore). Nothing to do."),
            Some(1) => println!("Vault has an old-format keystore. Run 'fuse-vault upgrade'."),
            _ => println!("A keystore file exists but looks damaged."),
        }
        return;
    }

    let home = home_dir();
    if home.join(".quantumvault_key").exists() || home.join(".quantumvault_sig_sk").exists() {
        fail("Purani plain key files mili hain. Unhe pehle kisi safe jagah move karo, phir init chalao.");
    }

    let p1 = read_password("Choose a master password (at least 8 characters): ");
    if p1.len() < 8 {
        fail("Password bahut chhota hai (kam se kam 8 characters).");
    }
    let p2 = read_password("Repeat the password: ");
    if p1.as_slice() != p2.as_slice() {
        fail("Dono passwords match nahi hue. Dobara 'init' chalao.");
    }

    // Data key (random), signing keys aur Kyber keys
    let mut dk = vec![0u8; crypto::KEY_LEN];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut dk))
        .unwrap_or_else(|e| fail(&format!("random bytes nahi mile: {}", e)));
    let data_key = SecretBytes::from_vec(dk);
    let (sig_pk, sig_sk_raw) = signature::keypair().unwrap_or_else(|e| fail(&e));
    let sig_sk = SecretBytes::from_vec(sig_sk_raw);
    let (kem_pk, kem_sk) = kem::keypair().unwrap_or_else(|e| fail(&e));

    let wrapped = kem::wrap_data_key(&kem_pk, data_key.as_slice()).unwrap_or_else(|e| fail(&e));

    println!("Locking the keys (this takes a moment)...");
    let ks = keystore::create_v2(
        p1.as_slice(),
        kem_sk.as_slice(),
        sig_sk.as_slice(),
        keystore::DEFAULT_ITERATIONS,
    )
    .unwrap_or_else(|e| fail(&e));

    if !verify_keys(p1.as_slice(), &ks, &wrapped, data_key.as_slice()) {
        fail("Keys verify nahi hui. Kuch save nahi kiya gaya. Dobara try karo.");
    }

    write_file(&sig_pk_path(), &sig_pk, 0o644);
    write_file(&wrapped_path(), &wrapped, 0o600);
    write_file(&keystore_path(), &ks, 0o600);

    println!("Vault ready.");
    println!("  keystore     : {}", keystore_path().display());
    println!("  wrapped key  : {}", wrapped_path().display());
    println!("  stored files : {}", store_dir.display());
    println!();
    println!("If you forget the password, the stored files can NEVER be opened again.");
}

// upgrade: purane keystore ko Kyber wale naye format mein badalta hai.
// Data key wahi rehti hai, isliye purani files khulti rehti hain.
fn cmd_upgrade() {
    let ks_path = keystore_path();
    let file = fs::read(&ks_path)
        .unwrap_or_else(|_| fail("keystore nahi mila. Pehle 'fuse-vault init' chalao."));
    match keystore::format_of(&file) {
        Some(2) => {
            println!("Keystore is already in the new Kyber format. Nothing to do.");
            return;
        }
        Some(1) => {}
        _ => fail("keystore file kharab hai ya galat format ka hai."),
    }

    let pw = read_password("Master password: ");
    let (data_key, sig_sk) = keystore::open(pw.as_slice(), &file).unwrap_or_else(|e| fail(&e));

    let (kem_pk, kem_sk) = kem::keypair().unwrap_or_else(|e| fail(&e));
    let wrapped = kem::wrap_data_key(&kem_pk, data_key.as_slice()).unwrap_or_else(|e| fail(&e));

    println!("Locking the keys with Kyber (this takes a moment)...");
    let new_ks = keystore::create_v2(
        pw.as_slice(),
        kem_sk.as_slice(),
        sig_sk.as_slice(),
        keystore::DEFAULT_ITERATIONS,
    )
    .unwrap_or_else(|e| fail(&e));

    if !verify_keys(pw.as_slice(), &new_ks, &wrapped, data_key.as_slice()) {
        fail("Naya keystore verify nahi hua. Kuch badla nahi gaya.");
    }

    // Pehle purane keystore ka backup, phir naye files likho
    let bak = home_dir().join(".quantumvault_keystore.v1.bak");
    write_file(&bak, &file, 0o600);
    write_file(&wrapped_path(), &wrapped, 0o600);
    let tmp = home_dir().join(".quantumvault_keystore.new");
    write_file(&tmp, &new_ks, 0o600);
    fs::rename(&tmp, &ks_path).unwrap_or_else(|e| fail(&format!("keystore badal nahi paya: {}", e)));

    println!("Upgrade done. The data key is now protected through Kyber.");
    println!("Old keystore backup: {}", bak.display());
    println!("Delete the backup after you have tested 'mount' once.");
}

// vault ko ek folder par chalu karta hai (jab tak chalta hai, terminal busy rehta hai)
fn cmd_mount(mountpoint: &str) {
    let store_dir = store_path();
    fs::create_dir_all(&store_dir).expect("vault_store folder nahi bana");

    let (key, sig_pk, sig_sk) = load_keys().unwrap_or_else(|e| fail(&e));
    fs::create_dir_all(mountpoint).expect("mount folder nahi bana");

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

// vault_store ki files ki list (bina password ke, kyunki decrypt nahi karta)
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
    println!("  keystore (password-protected) : {}", found(&keystore_path()));
    match keystore_format() {
        Some(2) => println!("  key management                : Kyber (ML-KEM-768)"),
        Some(1) => println!("  key management                : old format, run 'upgrade'"),
        _ => println!("  key management                : unknown"),
    }
    println!("  wrapped data key              : {}", found(&wrapped_path()));
    println!("  signing public key            : {}", found(&sig_pk_path()));
    if home.join(".quantumvault_key").exists() || home.join(".quantumvault_sig_sk").exists() {
        println!("  WARNING: old plain key files still exist.");
    }

    if let Ok(entries) = fs::read_dir(&store) {
        let mut enc_count = 0;
        let mut sig_count = 0;
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname.ends_with(".enc") {
                enc_count += 1;
            } else if fname.ends_with(".sig") {
                sig_count += 1;
            }
        }
        println!("  stored files                  : {} encrypted, {} signatures", enc_count, sig_count);
    } else {
        println!("  stored files                  : vault_store not found (run init)");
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
        println!("  mounted                       : no");
    } else {
        println!("  mounted                       : yes, on {}", mounted.join(", "));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("init") => cmd_init(),
        Some("upgrade") => cmd_upgrade(),
        Some("mount") => match args.get(1) {
            Some(path) => cmd_mount(path),
            None => fail("mount ko folder chahiye, jaise: fuse-vault mount /tmp/vault_mount"),
        },
        Some("unmount") => match args.get(1) {
            Some(path) => cmd_unmount(path),
            None => fail("unmount ko folder chahiye, jaise: fuse-vault unmount /tmp/vault_mount"),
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