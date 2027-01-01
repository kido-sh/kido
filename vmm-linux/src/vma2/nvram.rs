//! Bounded 64 KiB persistent NVRAM backing and MMIO window for Apple `vma2` guests.
//!
//! Stores a CHRP-v2 NVRAM bank on the host inside a 32-byte magic + CRC-32 envelope
//! (`KIDONVR1`), persisted atomically via temp-file + `fsync` + `rename`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use super::adt::build_chrp_v2_nvram;

/// Guest physical MMIO base placed cleanly after GICv2m (`0x0902_0000..0x0903_0000`)
/// and below `GICR_HIGH_BASE` (`0x0a00_0000`).
pub const VMA2_NVRAM_MMIO_BASE: u64 = 0x0904_0000;
/// Total MMIO span: 64 KiB control page (`0x0000..0x10000`) + 64 KiB data window (`0x10000..0x20000`).
pub const VMA2_NVRAM_MMIO_SIZE: u64 = 0x0002_0000;
pub const VMA2_NVRAM_DATA_OFF: u64 = 0x0001_0000;

pub const VMA2_NVRAM_MIN_BANK_SIZE: usize = 0x4000;
pub const VMA2_NVRAM_MAX_BANK_SIZE: usize = 0x1_0000;
pub const VMA2_NVRAM_DEFAULT_BANK_SIZE: usize = VMA2_NVRAM_MAX_BANK_SIZE;

pub const VMA2_NVRAM_MMIO_MAGIC: u32 = 0x4b4e_5652; // "KNVR"
pub const VMA2_NVRAM_MMIO_VERSION: u32 = 1;

pub const VMA2_NVRAM_REG_MAGIC: u64 = 0x00;
pub const VMA2_NVRAM_REG_VERSION: u64 = 0x04;
pub const VMA2_NVRAM_REG_BANK_SIZE: u64 = 0x08;
pub const VMA2_NVRAM_REG_STATUS: u64 = 0x0c;
pub const VMA2_NVRAM_REG_CMD: u64 = 0x10;

pub const VMA2_NVRAM_STATUS_DIRTY: u32 = 1 << 0;
pub const VMA2_NVRAM_STATUS_FLUSH_ERR: u32 = 1 << 1;
pub const VMA2_NVRAM_CMD_FLUSH: u32 = 1;

const FILE_MAGIC: &[u8; 8] = b"KIDONVR1";
const FILE_VERSION: u32 = 1;
const FILE_HEADER_LEN: usize = 32;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Standard IEEE 802.3 CRC-32 (polynomial `0xedb88320`) used for on-disk integrity.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Thread-safe persistent NVRAM store exposed to the guest via MMIO and ADT proxy data.
struct NvramInner {
    bank: Vec<u8>,
    generation: u32,
    write_seq: u64,
    dirty: bool,
    last_flush_err: bool,
    flush_seq: u16,
}

/// Thread-safe persistent NVRAM store exposed to the guest via MMIO and ADT proxy data.
pub struct Vma2Nvram {
    path: PathBuf,
    inner: Mutex<NvramInner>,
    flush_lock: Mutex<()>,
}

impl Vma2Nvram {
    /// Opens an existing `KIDONVR1` file (verifying magic, version, size, and CRC-32) or
    /// initializes a fresh 64 KiB CHRP-v2 NVRAM bank and persists it atomically.
    pub fn open(path: &Path) -> Result<Arc<Self>, String> {
        let (bank, generation, needs_init_write) = match File::open(path) {
            Ok(mut f) => {
                let meta = f
                    .metadata()
                    .map_err(|e| format!("stat vma2 nvram '{}': {e}", path.display()))?;
                if !meta.is_file() {
                    return Err(format!(
                        "vma2 nvram path '{}' is not a regular file",
                        path.display()
                    ));
                }
                if meta.len() == 0 {
                    let fresh = build_chrp_v2_nvram(VMA2_NVRAM_DEFAULT_BANK_SIZE)?;
                    (fresh, 1u32, true)
                } else {
                    let max_file_len = (FILE_HEADER_LEN + VMA2_NVRAM_MAX_BANK_SIZE) as u64;
                    if meta.len() < FILE_HEADER_LEN as u64 || meta.len() > max_file_len {
                        return Err(format!(
                            "vma2 nvram '{}' has invalid size {} bytes (expected {}..={})",
                            path.display(),
                            meta.len(),
                            FILE_HEADER_LEN + VMA2_NVRAM_MIN_BANK_SIZE,
                            max_file_len
                        ));
                    }
                    let mut raw = Vec::with_capacity(meta.len() as usize);
                    f.read_to_end(&mut raw)
                        .map_err(|e| format!("read vma2 nvram '{}': {e}", path.display()))?;
                    let (loaded_bank, gen) = decode_file_bytes(&raw)
                        .map_err(|e| format!("invalid vma2 nvram '{}': {e}", path.display()))?;
                    (loaded_bank, gen, false)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let fresh = build_chrp_v2_nvram(VMA2_NVRAM_DEFAULT_BANK_SIZE)?;
                (fresh, 1u32, true)
            }
            Err(e) => return Err(format!("open vma2 nvram '{}': {e}", path.display())),
        };

        let store = Arc::new(Self {
            path: path.to_path_buf(),
            inner: Mutex::new(NvramInner {
                bank,
                generation,
                write_seq: 0,
                dirty: needs_init_write,
                last_flush_err: false,
                flush_seq: 0,
            }),
            flush_lock: Mutex::new(()),
        });
        if needs_init_write {
            store.flush()?;
        }
        Ok(store)
    }

    pub fn snapshot_bank(&self) -> Vec<u8> {
        self.inner.lock().unwrap().bank.clone()
    }

    #[cfg(test)]
    pub fn bank_size(&self) -> usize {
        self.inner.lock().unwrap().bank.len()
    }

    #[cfg(test)]
    pub fn is_dirty(&self) -> bool {
        self.inner.lock().unwrap().dirty
    }

    /// Persists the current NVRAM bank to disk atomically (temp file + `fsync` + `rename`).
    pub fn flush(&self) -> Result<(), String> {
        let _flush_guard = self.flush_lock.lock().unwrap();
        let (encoded, next_gen, snap_seq) = {
            let st = self.inner.lock().unwrap();
            let next_gen = st.generation.wrapping_add(1).max(1);
            let encoded = encode_file_bytes(&st.bank, next_gen);
            (encoded, next_gen, st.write_seq)
        };

        let write_res = atomic_write_file(&self.path, &encoded);
        let mut st = self.inner.lock().unwrap();
        match write_res {
            Ok(()) => {
                st.generation = next_gen;
                if st.write_seq == snap_seq {
                    st.dirty = false;
                }
                st.last_flush_err = false;
                st.flush_seq = st.flush_seq.wrapping_add(1);
                Ok(())
            }
            Err(e) => {
                st.last_flush_err = true;
                Err(e)
            }
        }
    }

    pub fn flush_if_dirty(&self) -> Result<(), String> {
        if self.inner.lock().unwrap().dirty {
            self.flush()?;
        }
        Ok(())
    }

    #[inline]
    fn read_ctrl_word(st: &NvramInner, aligned: u64) -> u32 {
        match aligned {
            VMA2_NVRAM_REG_MAGIC => VMA2_NVRAM_MMIO_MAGIC,
            VMA2_NVRAM_REG_VERSION => VMA2_NVRAM_MMIO_VERSION,
            VMA2_NVRAM_REG_BANK_SIZE => st.bank.len() as u32,
            VMA2_NVRAM_REG_STATUS => {
                let mut bits = (u32::from(st.flush_seq)) << 16;
                if st.dirty {
                    bits |= VMA2_NVRAM_STATUS_DIRTY;
                }
                if st.last_flush_err {
                    bits |= VMA2_NVRAM_STATUS_FLUSH_ERR;
                }
                bits
            }
            _ => 0,
        }
    }

    pub fn mmio_read(&self, offset: u64, data: &mut [u8]) {
        let st = self.inner.lock().unwrap();
        if offset >= VMA2_NVRAM_DATA_OFF {
            let rel = (offset - VMA2_NVRAM_DATA_OFF) as usize;
            if rel
                .checked_add(data.len())
                .is_some_and(|end| end <= st.bank.len())
            {
                data.copy_from_slice(&st.bank[rel..rel + data.len()]);
            } else {
                for (i, out) in data.iter_mut().enumerate() {
                    *out = st.bank.get(rel + i).copied().unwrap_or(0);
                }
            }
            return;
        }
        for (i, out) in data.iter_mut().enumerate() {
            let addr = offset.wrapping_add(i as u64);
            let word = Self::read_ctrl_word(&st, addr & !3);
            *out = (word >> ((addr & 3) * 8)) as u8;
        }
    }

    pub fn mmio_write(&self, offset: u64, data: &[u8]) {
        if offset >= VMA2_NVRAM_DATA_OFF {
            let rel = (offset - VMA2_NVRAM_DATA_OFF) as usize;
            let mut st = self.inner.lock().unwrap();
            if rel
                .checked_add(data.len())
                .is_some_and(|end| end <= st.bank.len())
            {
                let dst = &mut st.bank[rel..rel + data.len()];
                if dst != data {
                    dst.copy_from_slice(data);
                    st.write_seq = st.write_seq.wrapping_add(1);
                    st.dirty = true;
                }
            } else {
                let mut changed = false;
                for (i, &b) in data.iter().enumerate() {
                    if let Some(slot) = st.bank.get_mut(rel + i) {
                        if *slot != b {
                            *slot = b;
                            changed = true;
                        }
                    }
                }
                if changed {
                    st.write_seq = st.write_seq.wrapping_add(1);
                    st.dirty = true;
                }
            }
            return;
        }
        if offset == VMA2_NVRAM_REG_CMD && (data.len() == 4 || data.len() == 8) {
            let cmd = u32::from_le_bytes(data[..4].try_into().unwrap());
            if cmd == VMA2_NVRAM_CMD_FLUSH {
                if let Err(e) = self.flush() {
                    eprintln!("kido-vmm: vma2 nvram flush failed: {e}");
                }
            }
        }
    }
}

fn encode_file_bytes(bank: &[u8], generation: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(FILE_HEADER_LEN + bank.len());
    out.extend_from_slice(FILE_MAGIC);
    out.extend_from_slice(&FILE_VERSION.to_le_bytes());
    out.extend_from_slice(&(bank.len() as u32).to_le_bytes());
    out.extend_from_slice(&generation.to_le_bytes());
    out.extend_from_slice(&crc32_ieee(bank).to_le_bytes());
    out.extend_from_slice(&[0u8; 8]);
    debug_assert_eq!(out.len(), FILE_HEADER_LEN);
    out.extend_from_slice(bank);
    out
}

pub fn validate_bank_len(bank_size: usize) -> Result<(), String> {
    if !(VMA2_NVRAM_MIN_BANK_SIZE..=VMA2_NVRAM_MAX_BANK_SIZE).contains(&bank_size)
        || (bank_size & 0x1f) != 0
    {
        return Err(format!("invalid bank_size {bank_size:#x}"));
    }
    Ok(())
}

fn decode_file_bytes(raw: &[u8]) -> Result<(Vec<u8>, u32), String> {
    if raw.len() < FILE_HEADER_LEN {
        return Err("truncated header".to_string());
    }
    if &raw[0..8] != FILE_MAGIC {
        return Err("bad magic (expected KIDONVR1)".to_string());
    }
    let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    if version != FILE_VERSION {
        return Err(format!("unsupported version {version}"));
    }
    let bank_size = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
    validate_bank_len(bank_size)?;
    if raw.len() != FILE_HEADER_LEN + bank_size {
        return Err(format!(
            "file length {} does not match header bank_size {}",
            raw.len(),
            bank_size
        ));
    }
    let generation = u32::from_le_bytes(raw[16..20].try_into().unwrap());
    let stored_crc = u32::from_le_bytes(raw[20..24].try_into().unwrap());
    let payload = &raw[FILE_HEADER_LEN..];
    let actual_crc = crc32_ieee(payload);
    if stored_crc != actual_crc {
        return Err(format!(
            "CRC-32 mismatch (stored {stored_crc:#010x}, actual {actual_crc:#010x})"
        ));
    }
    Ok((payload.to_vec(), generation))
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid nvram filename '{}'", path.display()))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("create temp nvram '{}': {e}", tmp_path.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("write temp nvram '{}': {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp nvram '{}': {e}", tmp_path.display()))?;
        drop(f);
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("rename temp nvram to '{}': {e}", path.display()))?;
        if let Ok(dir_fd) = File::open(parent) {
            let _ = dir_fd.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "kido-vma2-nvram-{tag}-{}-{nanos}.bin",
            std::process::id()
        ))
    }

    #[test]
    fn nvram_create_mmio_write_atomic_flush_and_reopen_roundtrip() {
        let path = unique_tmp_path("roundtrip");
        let _ = fs::remove_file(&path);

        let nvram = Vma2Nvram::open(&path).unwrap();
        assert_eq!(nvram.bank_size(), VMA2_NVRAM_DEFAULT_BANK_SIZE);
        assert!(!nvram.is_dirty());

        let mut reg = [0u8; 4];
        nvram.mmio_read(VMA2_NVRAM_REG_MAGIC, &mut reg);
        assert_eq!(u32::from_le_bytes(reg), VMA2_NVRAM_MMIO_MAGIC);
        nvram.mmio_read(VMA2_NVRAM_REG_VERSION, &mut reg);
        assert_eq!(u32::from_le_bytes(reg), VMA2_NVRAM_MMIO_VERSION);
        nvram.mmio_read(VMA2_NVRAM_REG_BANK_SIZE, &mut reg);
        assert_eq!(
            u32::from_le_bytes(reg),
            VMA2_NVRAM_DEFAULT_BANK_SIZE as u32
        );

        // Write a marker into the 2common payload area via MMIO data window.
        let marker = b"kido-test=ok\0";
        nvram.mmio_write(VMA2_NVRAM_DATA_OFF + 0x40, marker);
        assert!(nvram.is_dirty());

        let mut readback = [0u8; 13];
        nvram.mmio_read(VMA2_NVRAM_DATA_OFF + 0x40, &mut readback);
        assert_eq!(&readback, marker);

        // Trigger host flush via MMIO CMD register.
        nvram.mmio_write(VMA2_NVRAM_REG_CMD, &VMA2_NVRAM_CMD_FLUSH.to_le_bytes());
        assert!(!nvram.is_dirty());
        nvram.mmio_read(VMA2_NVRAM_REG_STATUS, &mut reg);
        assert_eq!(u32::from_le_bytes(reg) & VMA2_NVRAM_STATUS_DIRTY, 0);
        assert_eq!(u32::from_le_bytes(reg) & VMA2_NVRAM_STATUS_FLUSH_ERR, 0);
        assert!((u32::from_le_bytes(reg) >> 16) >= 2);
        drop(nvram);

        // Reopen from disk and verify persisted marker survived.
        let reopened = Vma2Nvram::open(&path).unwrap();
        let bank = reopened.snapshot_bank();
        assert_eq!(&bank[0x40..0x40 + marker.len()], marker);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn nvram_open_fails_closed_on_corrupt_magic_crc_or_size() {
        let path = unique_tmp_path("corrupt");
        let _ = fs::remove_file(&path);

        let nvram = Vma2Nvram::open(&path).unwrap();
        drop(nvram);

        // Corrupt one payload byte -> CRC mismatch must fail closed.
        let mut raw = fs::read(&path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x55;
        fs::write(&path, &raw).unwrap();
        assert!(Vma2Nvram::open(&path).is_err());

        // Restore byte, corrupt magic -> must fail closed.
        raw[last] ^= 0x55;
        raw[0] = b'X';
        fs::write(&path, &raw).unwrap();
        assert!(Vma2Nvram::open(&path).is_err());

        // Truncated file -> must fail closed.
        fs::write(&path, &raw[..16]).unwrap();
        assert!(Vma2Nvram::open(&path).is_err());

        // Oversized file -> must fail closed.
        fs::write(&path, vec![0u8; FILE_HEADER_LEN + VMA2_NVRAM_MAX_BANK_SIZE + 16]).unwrap();
        assert!(Vma2Nvram::open(&path).is_err());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn nvram_supports_1_2_4_8_byte_mmio_reads_and_writes() {
        let path = unique_tmp_path("widths");
        let _ = fs::remove_file(&path);
        let nvram = Vma2Nvram::open(&path).unwrap();

        // 8-byte control register read spans MAGIC (0x00) + VERSION (0x04).
        let mut q = [0u8; 8];
        nvram.mmio_read(VMA2_NVRAM_REG_MAGIC, &mut q);
        assert_eq!(
            u32::from_le_bytes(q[0..4].try_into().unwrap()),
            VMA2_NVRAM_MMIO_MAGIC
        );
        assert_eq!(
            u32::from_le_bytes(q[4..8].try_into().unwrap()),
            VMA2_NVRAM_MMIO_VERSION
        );

        // 8-byte data window write and 4/8-byte readbacks.
        let pattern = 0x1122_3344_5566_7788u64.to_le_bytes();
        nvram.mmio_write(VMA2_NVRAM_DATA_OFF + 0x100, &pattern);
        assert!(nvram.is_dirty());
        let mut got8 = [0u8; 8];
        nvram.mmio_read(VMA2_NVRAM_DATA_OFF + 0x100, &mut got8);
        assert_eq!(got8, pattern);
        let mut got4 = [0u8; 4];
        nvram.mmio_read(VMA2_NVRAM_DATA_OFF + 0x104, &mut got4);
        assert_eq!(got4, pattern[4..8]);

        // 8-byte CMD flush write clears dirty bit cleanly.
        nvram.mmio_write(VMA2_NVRAM_REG_CMD, &u64::from(VMA2_NVRAM_CMD_FLUSH).to_le_bytes());
        assert!(!nvram.is_dirty());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn nvram_concurrent_writes_and_flushes_never_lose_final_update() {
        let path = unique_tmp_path("concurrent");
        let _ = fs::remove_file(&path);
        let nvram = Vma2Nvram::open(&path).unwrap();

        let writer_nv = Arc::clone(&nvram);
        let flusher_nv = Arc::clone(&nvram);
        let writer = std::thread::spawn(move || {
            for i in 1u32..=64 {
                writer_nv.mmio_write(VMA2_NVRAM_DATA_OFF + 0x200, &i.to_le_bytes());
                std::thread::yield_now();
            }
        });
        let flusher = std::thread::spawn(move || {
            for _ in 0..32 {
                flusher_nv.flush_if_dirty().unwrap();
                std::thread::yield_now();
            }
        });
        writer.join().unwrap();
        flusher.join().unwrap();

        // Final shutdown flush must persist the final write (64) if still dirty.
        nvram.flush_if_dirty().unwrap();
        assert!(!nvram.is_dirty());

        let reopened = Vma2Nvram::open(&path).unwrap();
        let mut got = [0u8; 4];
        reopened.mmio_read(VMA2_NVRAM_DATA_OFF + 0x200, &mut got);
        assert_eq!(u32::from_le_bytes(got), 64);

        let _ = fs::remove_file(&path);
    }
}
