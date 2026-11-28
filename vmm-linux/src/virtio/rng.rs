use std::sync::Mutex;

use crate::boot::{read_urandom_seed, zeroize_bytes};
use crate::memory::GuestMemory;
use crate::pci::PCI_DEVICE_VIRTIO_RNG;
use crate::virtio::queue::{QueueError, VirtQueue};
use crate::virtio::{QueueOutcome, VirtioDevice, VIRTIO_F_VERSION_1};

const QUEUE_MAX_SIZES: [u16; 1] = [64];
const MAX_RNG_REQUEST_BYTES: usize = 4096;

/// Reads `dst.len()` fresh bytes from the host OS CSPRNG (`getrandom(2)` on Linux,
/// `/dev/urandom` on other Unix platforms).
pub fn fill_host_csprng(dst: &mut [u8]) -> Result<(), String> {
    let mut off = 0usize;
    while off < dst.len() {
        let mut seed = read_urandom_seed()?;
        let take = (dst.len() - off).min(seed.len());
        dst[off..off + take].copy_from_slice(&seed[..take]);
        zeroize_bytes(&mut seed);
        off += take;
    }
    Ok(())
}

/// Modern VirtIO 1.0 Entropy Device (`virtio-rng`).
/// On cold boot and on every fork restore, reseeds its initial 64-byte entropy buffer
/// from host CSPRNG and draws fresh CSPRNG bytes on every guest request (never sharing
/// or replaying cached entropy across forks).
pub struct VirtioRng {
    /// Fresh 64-byte per-VM host CSPRNG seed delivered on the first guest RNG request
    /// after boot or fork restore, zeroized immediately after consumption or drop.
    pending_seed: Mutex<Option<[u8; 64]>>,
}

impl VirtioRng {
    pub fn new() -> Result<Self, String> {
        let mut seed = [0u8; 64];
        fill_host_csprng(&mut seed)?;
        Ok(Self {
            pending_seed: Mutex::new(Some(seed)),
        })
    }

    /// Replaces any cached seed with 64 fresh bytes from host CSPRNG (mandatory on fork restore).
    pub fn reseed_for_fork(&self) -> Result<(), String> {
        let mut fresh = [0u8; 64];
        fill_host_csprng(&mut fresh)?;
        let mut guard = self.pending_seed.lock().unwrap();
        if let Some(ref mut old) = *guard {
            zeroize_bytes(old);
        }
        *guard = Some(fresh);
        Ok(())
    }

    fn fill_guest_entropy(&self, dst: &mut [u8]) -> Result<(), String> {
        let mut pos = 0usize;
        {
            let mut guard = self.pending_seed.lock().unwrap();
            if let Some(mut seed) = guard.take() {
                let take = dst.len().min(seed.len());
                dst[..take].copy_from_slice(&seed[..take]);
                zeroize_bytes(&mut seed);
                pos = take;
            }
        }
        if pos < dst.len() {
            fill_host_csprng(&mut dst[pos..])?;
        }
        Ok(())
    }
}

impl Drop for VirtioRng {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.pending_seed.lock() {
            if let Some(ref mut seed) = *guard {
                zeroize_bytes(seed);
            }
            *guard = None;
        }
    }
}

impl VirtioDevice for VirtioRng {
    fn pci_device_id(&self) -> u16 {
        PCI_DEVICE_VIRTIO_RNG
    }

    fn pci_subsystem_id(&self) -> u16 {
        0x0004
    }

    fn pci_class_code(&self) -> u32 {
        0x00ff00
    }

    fn features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &QUEUE_MAX_SIZES
    }

    fn read_config(&self, _offset: u64, data: &mut [u8]) {
        data.fill(0);
    }

    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome {
        let mut outcome = QueueOutcome::default();
        if queue_index != 0 {
            return outcome;
        }
        let mut buf = [0u8; MAX_RNG_REQUEST_BYTES];
        let budget = queue.size() as usize;
        for _ in 0..budget {
            let chain = match queue.pop_avail(mem) {
                Ok(Some(c)) => c,
                Ok(None) | Err(QueueError::NotReady) => break,
                Err(_) => {
                    outcome.needs_reset = true;
                    break;
                }
            };
            let mut written = 0u32;
            for d in &chain.descriptors {
                if !d.is_write() || d.len == 0 {
                    continue;
                }
                let want = (d.len as usize).min(MAX_RNG_REQUEST_BYTES);
                if self.fill_guest_entropy(&mut buf[..want]).is_err() {
                    break;
                }
                if mem.write_slice(d.addr, &buf[..want]).is_err() {
                    break;
                }
                written = written.saturating_add(want as u32);
            }
            zeroize_bytes(&mut buf);
            if queue.push_used(mem, chain.head_index, written) {
                outcome.raise_irq = true;
            }
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::RAM_BASE;
    use crate::virtio::queue::VRING_DESC_F_WRITE;
    use std::collections::HashSet;
    use std::sync::atomic::Ordering;

    #[test]
    fn ten_concurrent_fork_rng_devices_produce_unique_64_byte_streams() {
        let mut streams: HashSet<[u8; 64]> = HashSet::new();
        for i in 0..10 {
            let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
            let rng = VirtioRng::new().unwrap();
            rng.reseed_for_fork().unwrap();

            let mut q = VirtQueue::new(64);
            q.set_size(16);
            q.set_desc_table(RAM_BASE + 0x1000);
            q.set_avail_ring(RAM_BASE + 0x2000);
            q.set_used_ring(RAM_BASE + 0x3000);
            assert!(q.enable(&mem));

            let out_gpa = RAM_BASE + 0x4000;
            let mut desc = [0u8; 16];
            desc[0..8].copy_from_slice(&out_gpa.to_le_bytes());
            desc[8..12].copy_from_slice(&64u32.to_le_bytes());
            desc[12..14].copy_from_slice(&VRING_DESC_F_WRITE.to_le_bytes());
            mem.write_slice(RAM_BASE + 0x1000, &desc).unwrap();
            mem.store_u16_le(RAM_BASE + 0x2000 + 4, 0, Ordering::Release)
                .unwrap();
            mem.store_u16_le(RAM_BASE + 0x2000 + 2, 1, Ordering::Release)
                .unwrap();

            let outcome = rng.process_queue(0, &mut q, &mem);
            assert!(outcome.raise_irq && !outcome.needs_reset);

            let mut sample = [0u8; 64];
            mem.read_slice(out_gpa, &mut sample).unwrap();
            assert_ne!(sample, [0u8; 64], "fork {i} produced all-zero entropy");
            assert!(
                streams.insert(sample),
                "fork {i} produced duplicate 64-byte entropy stream"
            );
        }
        assert_eq!(streams.len(), 10);
    }
}
