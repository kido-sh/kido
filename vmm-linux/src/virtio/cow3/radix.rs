use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use crate::cow_io::{CowError, COW_BLOCK_SIZE, MAX_COW_DISK_BYTES, SECTOR_SIZE};
use crate::cow3::config::{MAX_BLK_BYTES, MIN_BLK_BYTES};
use crate::cow3::format::{
    PhysAddr, L1_FANOUT, LEAF16_FANOUT, LEAF8_FANOUT, NODE_BYTES, NODE_HDR_BYTES, NODE_MAGIC,
    PHYS_UNALLOC,
};
use crate::crypto::{crc32c, crc32c_update};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NodeKind {
    L1 = 1,
    Leaf8 = 2,
    Leaf16 = 3,
}

impl NodeKind {
    pub fn from_u8(v: u8) -> Result<Self, CowError> {
        match v {
            1 => Ok(Self::L1),
            2 => Ok(Self::Leaf8),
            3 => Ok(Self::Leaf16),
            _ => Err(CowError::InvalidFormat),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Leaf16Entry {
    pub phys: u64,
    pub alloc_mask: u16,
    pub tomb_mask: u16,
}

impl Leaf16Entry {
    #[inline]
    pub fn sub_rank(alloc_mask: u16, sub: usize) -> u32 {
        debug_assert!(sub < 16);
        let below = ((1u32 << sub) - 1) as u16;
        (alloc_mask & below).count_ones()
    }

    #[inline]
    pub fn sub_count(&self) -> u32 {
        self.alloc_mask.count_ones()
    }

    pub fn is_empty(&self) -> bool {
        self.phys == PHYS_UNALLOC && self.alloc_mask == 0 && self.tomb_mask == 0
    }

    pub fn validate(&self) -> Result<(), CowError> {
        if (self.alloc_mask & self.tomb_mask) != 0 {
            return Err(CowError::InvalidFormat);
        }
        if self.alloc_mask == 0 {
            if self.phys != PHYS_UNALLOC {
                return Err(CowError::InvalidFormat);
            }
        } else {
            match PhysAddr::decode(self.phys)? {
                PhysAddr::Alloc { .. } => {}
                PhysAddr::Unalloc | PhysAddr::Tombstone => return Err(CowError::InvalidFormat),
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub enum RadixNode {
    L1(Box<[u64; L1_FANOUT]>),
    Leaf8(Box<[u64; LEAF8_FANOUT]>),
    Leaf16(Box<[Leaf16Entry; LEAF16_FANOUT]>),
}

impl RadixNode {
    pub fn new_l1() -> Self {
        Self::L1(Box::new([PHYS_UNALLOC; L1_FANOUT]))
    }

    pub fn new_leaf8() -> Self {
        Self::Leaf8(Box::new([PHYS_UNALLOC; LEAF8_FANOUT]))
    }

    pub fn new_leaf16() -> Self {
        Self::Leaf16(Box::new([Leaf16Entry::default(); LEAF16_FANOUT]))
    }

    pub fn kind(&self) -> NodeKind {
        match self {
            Self::L1(_) => NodeKind::L1,
            Self::Leaf8(_) => NodeKind::Leaf8,
            Self::Leaf16(_) => NodeKind::Leaf16,
        }
    }

    pub fn encode(&self) -> [u8; NODE_BYTES] {
        let mut raw = [0u8; NODE_BYTES];
        raw[0..4].copy_from_slice(&NODE_MAGIC);
        raw[4] = self.kind() as u8;
        raw[5] = 0;
        let count: u16 = match self {
            Self::L1(_) => L1_FANOUT as u16,
            Self::Leaf8(_) => LEAF8_FANOUT as u16,
            Self::Leaf16(_) => LEAF16_FANOUT as u16,
        };
        raw[6..8].copy_from_slice(&count.to_le_bytes());
        // Bytes 8..12 reserved zero.
        match self {
            Self::L1(arr) | Self::Leaf8(arr) => {
                for (i, &ptr) in arr.iter().enumerate() {
                    let off = NODE_HDR_BYTES + i * 8;
                    raw[off..off + 8].copy_from_slice(&ptr.to_le_bytes());
                }
            }
            Self::Leaf16(arr) => {
                for (i, entry) in arr.iter().enumerate() {
                    let off = NODE_HDR_BYTES + i * 16;
                    raw[off..off + 8].copy_from_slice(&entry.phys.to_le_bytes());
                    raw[off + 8..off + 10].copy_from_slice(&entry.alloc_mask.to_le_bytes());
                    raw[off + 10..off + 12].copy_from_slice(&entry.tomb_mask.to_le_bytes());
                    // Bytes off+12..off+16 reserved zero.
                }
            }
        }
        let crc = crc32c_update(crc32c(&raw[0..12]), &raw[NODE_HDR_BYTES..NODE_BYTES]);
        raw[12..16].copy_from_slice(&crc.to_le_bytes());
        raw
    }

    pub fn decode(raw: &[u8; NODE_BYTES], expected: NodeKind) -> Result<Self, CowError> {
        if raw[0..4] != NODE_MAGIC {
            return Err(CowError::InvalidFormat);
        }
        let kind = NodeKind::from_u8(raw[4])?;
        if kind != expected {
            return Err(CowError::InvalidFormat);
        }
        if raw[5] != 0 || raw[8..12] != [0u8; 4] {
            return Err(CowError::InvalidFormat);
        }
        let count = u16::from_le_bytes(raw[6..8].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        let actual_crc = crc32c_update(crc32c(&raw[0..12]), &raw[NODE_HDR_BYTES..NODE_BYTES]);
        if actual_crc != expected_crc {
            return Err(CowError::InvalidFormat);
        }
        match kind {
            NodeKind::L1 => {
                if count != L1_FANOUT {
                    return Err(CowError::InvalidFormat);
                }
                let mut arr = Box::new([PHYS_UNALLOC; L1_FANOUT]);
                for (i, slot) in arr.iter_mut().enumerate() {
                    let off = NODE_HDR_BYTES + i * 8;
                    let ptr = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
                    match PhysAddr::decode(ptr)? {
                        PhysAddr::Unalloc | PhysAddr::Alloc { .. } => *slot = ptr,
                        PhysAddr::Tombstone => return Err(CowError::InvalidFormat),
                    }
                }
                Ok(Self::L1(arr))
            }
            NodeKind::Leaf8 => {
                if count != LEAF8_FANOUT {
                    return Err(CowError::InvalidFormat);
                }
                let mut arr = Box::new([PHYS_UNALLOC; LEAF8_FANOUT]);
                for (i, slot) in arr.iter_mut().enumerate() {
                    let off = NODE_HDR_BYTES + i * 8;
                    let ptr = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
                    let _ = PhysAddr::decode(ptr)?;
                    *slot = ptr;
                }
                Ok(Self::Leaf8(arr))
            }
            NodeKind::Leaf16 => {
                if count != LEAF16_FANOUT {
                    return Err(CowError::InvalidFormat);
                }
                let mut arr = Box::new([Leaf16Entry::default(); LEAF16_FANOUT]);
                for (i, slot) in arr.iter_mut().enumerate() {
                    let off = NODE_HDR_BYTES + i * 16;
                    if raw[off + 12..off + 16] != [0u8; 4] {
                        return Err(CowError::InvalidFormat);
                    }
                    let entry = Leaf16Entry {
                        phys: u64::from_le_bytes(raw[off..off + 8].try_into().unwrap()),
                        alloc_mask: u16::from_le_bytes(raw[off + 8..off + 10].try_into().unwrap()),
                        tomb_mask: u16::from_le_bytes(raw[off + 10..off + 12].try_into().unwrap()),
                    };
                    entry.validate()?;
                    *slot = entry;
                }
                Ok(Self::Leaf16(arr))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RadixGeometry {
    pub disk_bytes: u64,
    pub block_bytes: u32,
    pub subcluster_bits: u8,
    pub blocks_per_unit: u64,
    pub num_4k_blocks: u64,
    pub num_units: u64,
    pub leaf_fanout: u64,
    pub units_per_l1: u64,
    pub l0_slots: usize,
}

impl RadixGeometry {
    pub fn new(disk_bytes: u64, block_bytes: u32, subcluster_bits: u8) -> Result<Self, String> {
        if disk_bytes < SECTOR_SIZE
            || !disk_bytes.is_multiple_of(SECTOR_SIZE)
            || disk_bytes > MAX_COW_DISK_BYTES
        {
            return Err(format!("invalid disk_bytes {disk_bytes}"));
        }
        if !(MIN_BLK_BYTES..=MAX_BLK_BYTES).contains(&block_bytes)
            || !block_bytes.is_power_of_two()
        {
            return Err(format!("invalid block_bytes {block_bytes}"));
        }
        match subcluster_bits {
            0 => {}
            16 if block_bytes == 65_536 => {}
            _ => {
                return Err(format!(
                    "invalid subcluster_bits {subcluster_bits} for block_bytes {block_bytes}"
                ));
            }
        }
        let blocks_per_unit = (block_bytes as u64) / COW_BLOCK_SIZE;
        let num_4k_blocks = disk_bytes.div_ceil(COW_BLOCK_SIZE);
        let num_units = disk_bytes.div_ceil(block_bytes as u64);
        let leaf_fanout = if subcluster_bits > 0 {
            LEAF16_FANOUT as u64
        } else {
            LEAF8_FANOUT as u64
        };
        let units_per_l1 = (L1_FANOUT as u64) * leaf_fanout;
        let l0_slots = usize::try_from(num_units.div_ceil(units_per_l1).max(1))
            .map_err(|_| "KIDOCOW3 l0_slots overflow".to_string())?;
        Ok(Self {
            disk_bytes,
            block_bytes,
            subcluster_bits,
            blocks_per_unit,
            num_4k_blocks,
            num_units,
            leaf_fanout,
            units_per_l1,
            l0_slots,
        })
    }

    #[inline]
    pub fn is_subcluster(&self) -> bool {
        self.subcluster_bits > 0
    }

    #[inline]
    pub fn leaf_kind(&self) -> NodeKind {
        if self.is_subcluster() {
            NodeKind::Leaf16
        } else {
            NodeKind::Leaf8
        }
    }

    #[inline]
    pub fn locate_unit(&self, unit_idx: u64) -> (usize, usize, usize) {
        let l0_idx = (unit_idx / self.units_per_l1) as usize;
        let rem = unit_idx % self.units_per_l1;
        let l1_idx = (rem / self.leaf_fanout) as usize;
        let leaf_idx = (rem % self.leaf_fanout) as usize;
        (l0_idx, l1_idx, leaf_idx)
    }
}

pub struct RadixCache {
    cap: usize,
    entries: HashMap<u64, (Arc<RadixNode>, u64)>,
    lru: VecDeque<(u64, u64)>,
    tick: u64,
    hits: u64,
    misses: u64,
}

impl RadixCache {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            entries: HashMap::new(),
            lru: VecDeque::new(),
            tick: 0,
            hits: 0,
            misses: 0,
        }
    }

    pub fn get(&mut self, phys: u64) -> Option<Arc<RadixNode>> {
        if let Some((node, gen)) = self.entries.get_mut(&phys) {
            self.tick = self.tick.wrapping_add(1);
            *gen = self.tick;
            let cloned = Arc::clone(node);
            self.lru.push_back((phys, self.tick));
            self.hits += 1;
            self.compact_lru_if_needed();
            return Some(cloned);
        }
        self.misses += 1;
        None
    }

    pub fn insert(&mut self, phys: u64, node: Arc<RadixNode>) {
        self.tick = self.tick.wrapping_add(1);
        let gen = self.tick;
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.entries.entry(phys) {
            e.insert((node, gen));
            self.lru.push_back((phys, gen));
            self.compact_lru_if_needed();
            return;
        }
        while self.entries.len() >= self.cap {
            if let Some((evict_key, evict_gen)) = self.lru.pop_front() {
                let live = matches!(self.entries.get(&evict_key), Some((_, g)) if *g == evict_gen);
                if live {
                    self.entries.remove(&evict_key);
                }
            } else {
                break;
            }
        }
        self.entries.insert(phys, (node, gen));
        self.lru.push_back((phys, gen));
        self.compact_lru_if_needed();
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.lru.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn hits(&self) -> u64 {
        self.hits
    }

    pub fn misses(&self) -> u64 {
        self.misses
    }

    pub fn approx_ram_bytes(&self) -> usize {
        self.entries.len() * (NODE_BYTES + 64) + self.lru.len() * 16
    }

    fn compact_lru_if_needed(&mut self) {
        if self.lru.len() > self.cap.saturating_mul(4).max(64) {
            let mut active: Vec<(u64, u64)> = self
                .entries
                .iter()
                .map(|(&k, &(_, g))| (k, g))
                .collect();
            active.sort_unstable_by_key(|&(_, g)| g);
            self.lru.clear();
            self.lru.extend(active);
        }
    }
}
