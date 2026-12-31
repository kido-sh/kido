use std::sync::Mutex;

use crate::boot::{read_urandom_seed, zeroize_bytes};
use crate::memory::GuestMemory;
use crate::pci::PCI_DEVICE_VIRTIO_RNG;
use crate::virtio::queue::{QueueError, VirtQueue};
use crate::virtio::{QueueOutcome, VirtioDevice, VIRTIO_F_VERSION_1};

const QUEUE_MAX_SIZES: [u16; 1] = [256];
const MAX_RNG_REQUEST_BYTES: usize = 4096;
const MAX_RNG_CHAIN_BYTES: usize = 64 * 1024;
const MAX_RNG_KICK_BYTES: usize = 256 * 1024;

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
        let mut kick_written: usize = 0;
        for _ in 0..budget {
            if kick_written >= MAX_RNG_KICK_BYTES {
                outcome.more_pending = queue.has_pending_avail(mem);
                break;
            }
            let chain = match queue.pop_avail_with_max_bytes(mem, MAX_RNG_CHAIN_BYTES as u64) {
                Ok(Some(c)) => c,
                Ok(None) | Err(QueueError::NotReady) => break,
                Err(_) => {
                    outcome.needs_reset = true;
                    break;
                }
            };
            let mut written: usize = 0;
            let chain_budget = MAX_RNG_CHAIN_BYTES.min(MAX_RNG_KICK_BYTES - kick_written);
            for d in &chain.descriptors {
                if written >= chain_budget {
                    break;
                }
                if !d.is_write() || d.len == 0 {
                    continue;
                }
                let want = (d.len as usize)
                    .min(MAX_RNG_REQUEST_BYTES)
                    .min(chain_budget - written);
                if self.fill_guest_entropy(&mut buf[..want]).is_err() {
                    break;
                }
                if mem.write_slice(d.addr, &buf[..want]).is_err() {
                    break;
                }
                written += want;
            }
            zeroize_bytes(&mut buf);
            kick_written += written;
            if queue.push_used(mem, chain.head_index, written as u32) {
                outcome.raise_irq = true;
            }
        }
        if !outcome.needs_reset && !outcome.more_pending && queue.has_pending_avail(mem) {
            outcome.more_pending = true;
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

    #[test]
    fn rng_chain_and_kick_byte_caps_enforced() {
        use crate::virtio::queue::VRING_DESC_F_NEXT;

        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]);
        let rng = VirtioRng::new().unwrap();
        let desc_gpa = RAM_BASE + 0x1000;
        let avail_gpa = RAM_BASE + 0x2000;
        let used_gpa = RAM_BASE + 0x3000;

        let put_desc = |idx: u16, addr: u64, len: u32, flags: u16, next: u16| {
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&addr.to_le_bytes());
            raw[8..12].copy_from_slice(&len.to_le_bytes());
            raw[12..14].copy_from_slice(&flags.to_le_bytes());
            raw[14..16].copy_from_slice(&next.to_le_bytes());
            mem.write_slice(desc_gpa + (idx as u64) * 16, &raw).unwrap();
        };

        // 1. Chain totaling > MAX_RNG_CHAIN_BYTES (64 KiB) triggers needs_reset.
        let mut q = VirtQueue::new(64);
        q.set_size(32);
        q.set_desc_table(desc_gpa);
        q.set_avail_ring(avail_gpa);
        q.set_used_ring(used_gpa);
        assert!(q.enable(&mem));

        put_desc(0, RAM_BASE + 0x10_000, 65 * 1024, VRING_DESC_F_WRITE, 0);
        mem.store_u16_le(avail_gpa + 4, 0, Ordering::Release).unwrap();
        mem.store_u16_le(avail_gpa + 2, 1, Ordering::Release).unwrap();
        let out = rng.process_queue(0, &mut q, &mem);
        assert!(out.needs_reset);
        assert_eq!(mem.load_u16_le(used_gpa + 2, Ordering::Acquire).unwrap(), 0);

        // 2. Five valid 64 KiB chains (320 KiB requested) stop at MAX_RNG_KICK_BYTES (256 KiB).
        let mem2 = GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]);
        let mut q2 = VirtQueue::new(64);
        q2.set_size(64);
        q2.set_desc_table(desc_gpa);
        q2.set_avail_ring(avail_gpa);
        q2.set_used_ring(used_gpa);
        assert!(q2.enable(&mem2));

        for seg in 0..16u16 {
            let flags = if seg + 1 < 16 {
                VRING_DESC_F_WRITE | VRING_DESC_F_NEXT
            } else {
                VRING_DESC_F_WRITE
            };
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&(RAM_BASE + 0x10_000 + (seg as u64) * 4096).to_le_bytes());
            raw[8..12].copy_from_slice(&4096u32.to_le_bytes());
            raw[12..14].copy_from_slice(&flags.to_le_bytes());
            raw[14..16].copy_from_slice(&(seg + 1).to_le_bytes());
            mem2.write_slice(desc_gpa + (seg as u64) * 16, &raw).unwrap();
        }
        // Queue 5 references to the 16x4 KiB (64 KiB) chain head (320 KiB total requested).
        for slot in 0..5u16 {
            mem2.store_u16_le(avail_gpa + 4 + (slot as u64) * 2, 0, Ordering::Release)
                .unwrap();
        }
        mem2.store_u16_le(avail_gpa + 2, 5, Ordering::Release).unwrap();
        let out2 = rng.process_queue(0, &mut q2, &mem2);
        assert!(!out2.needs_reset);
        assert!(out2.raise_irq);
        assert!(out2.more_pending, "5th queued RNG chain must set more_pending");
        // 4 chains * 64 KiB == 256 KiB (MAX_RNG_KICK_BYTES); 5th chain drains on follow-up slice.
        assert_eq!(mem2.load_u16_le(used_gpa + 2, Ordering::Acquire).unwrap(), 4);
        let out3 = rng.process_queue(0, &mut q2, &mem2);
        assert!(!out3.needs_reset && out3.raise_irq && !out3.more_pending);
        assert_eq!(mem2.load_u16_le(used_gpa + 2, Ordering::Acquire).unwrap(), 5);

        // 3. VirtioPciDevice notify drains all 5 chains across yielded slices without stranding.
        use crate::irq::{test_util::MockSpiBackend, SpiMux};
        use crate::virtio::pci::VirtioPciDevice;
        use std::sync::Arc;
        let mem3 = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]));
        for seg in 0..16u16 {
            let flags = if seg + 1 < 16 {
                VRING_DESC_F_WRITE | VRING_DESC_F_NEXT
            } else {
                VRING_DESC_F_WRITE
            };
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&(RAM_BASE + 0x10_000 + (seg as u64) * 4096).to_le_bytes());
            raw[8..12].copy_from_slice(&4096u32.to_le_bytes());
            raw[12..14].copy_from_slice(&flags.to_le_bytes());
            raw[14..16].copy_from_slice(&(seg + 1).to_le_bytes());
            mem3.write_slice(desc_gpa + (seg as u64) * 16, &raw).unwrap();
        }
        for slot in 0..5u16 {
            mem3.store_u16_le(avail_gpa + 4 + (slot as u64) * 2, 0, Ordering::Release)
                .unwrap();
        }
        mem3.store_u16_le(avail_gpa + 2, 5, Ordering::Release).unwrap();
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend.clone());
        let vpci = VirtioPciDevice::new(
            Box::new(VirtioRng::new().unwrap()),
            Arc::clone(&mem3),
            mux.line(6, 3),
        );
        vpci.bar_write(0x08, &1u32.to_le_bytes());
        vpci.bar_write(0x0c, &1u32.to_le_bytes());
        vpci.bar_write(0x14, &[1 | 2 | 8]);
        vpci.bar_write(0x16, &0u16.to_le_bytes());
        vpci.bar_write(0x18, &64u16.to_le_bytes());
        vpci.bar_write(0x20, &desc_gpa.to_le_bytes());
        vpci.bar_write(0x28, &avail_gpa.to_le_bytes());
        vpci.bar_write(0x30, &used_gpa.to_le_bytes());
        vpci.bar_write(0x1c, &1u16.to_le_bytes());
        vpci.bar_write(0x14, &[1 | 2 | 8 | 4]);
        vpci.bar_write(0x3000, &0u16.to_le_bytes());
        assert_eq!(mem3.load_u16_le(used_gpa + 2, Ordering::Acquire).unwrap(), 5);
        assert!(backend.level(6));
    }
}
