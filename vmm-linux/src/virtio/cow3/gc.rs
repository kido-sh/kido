use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::cow_io::{CowError, IsolationProfile, COW_BLOCK_SIZE, COW_BLOCK_SIZE_USIZE};
use crate::cow3::config::Cow3Config;
use crate::cow3::format::{PhysAddr, NODE_BYTES, PHYS_ALLOC_BIT, PHYS_UNALLOC, SEG_HDR_BYTES};
use crate::cow3::manifest::ManifestLog;
use crate::cow3::radix::{Leaf16Entry, NodeKind, RadixCache, RadixGeometry, RadixNode};
use crate::cow3::segment::SegmentStore;
use crate::crypto::{Sha256, ZeroizingBytes};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcStats {
    pub live_snaps: usize,
    pub visited_radix_nodes: usize,
    pub live_data_bytes: u64,
    pub live_meta_bytes: u64,
    pub dead_segments_quarantined: usize,
    pub segments_compacted: usize,
    pub segments_unlinked: usize,
    pub bytes_reclaimed: u64,
    pub dedup_extents_saved: usize,
    pub dedup_bytes_saved: u64,
}

pub fn compute_snap_merkle(
    disk_bytes: u64,
    block_bytes: u32,
    subcluster_bits: u8,
    l0_ptrs: &[u64],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"KIDOCOW3-SNAP1\0\0");
    h.update(&disk_bytes.to_le_bytes());
    h.update(&block_bytes.to_le_bytes());
    h.update(&[subcluster_bits]);
    h.update(&(l0_ptrs.len() as u32).to_le_bytes());
    for &ptr in l0_ptrs {
        h.update(&ptr.to_le_bytes());
    }
    h.finalize()
}

pub fn load_radix_node(
    segments: &mut SegmentStore,
    cache: &mut RadixCache,
    phys: u64,
    expected: NodeKind,
) -> Result<Arc<RadixNode>, CowError> {
    if let Some(hit) = cache.get(phys) {
        if hit.kind() != expected {
            return Err(CowError::InvalidFormat);
        }
        return Ok(hit);
    }
    let mut raw = [0u8; NODE_BYTES];
    segments.read_pages(phys, &mut raw)?;
    let node = Arc::new(RadixNode::decode(&raw, expected)?);
    cache.insert(phys, Arc::clone(&node));
    Ok(node)
}

#[allow(clippy::too_many_arguments)]
pub fn run_gc_pass(
    cfg: &Cow3Config,
    geom: &RadixGeometry,
    segments: &mut SegmentStore,
    manifest: &mut ManifestLog,
    cache: &mut RadixCache,
    pinned_l0_roots: &[Vec<u64>],
    min_active_lease_epoch: Option<u64>,
) -> Result<GcStats, CowError> {
    let mut stats = GcStats {
        live_snaps: manifest.state.snapshots.len(),
        ..GcStats::default()
    };

    // Mark pass across all live snapshots plus any pinned reader roots,
    // using a visited-node set so shared subtrees across thousands of branches
    // are traversed exactly once.
    let mut visited_nodes: HashSet<u64> = HashSet::new();
    let mut visited_extents: HashSet<(u64, u64)> = HashSet::new();
    let mut seg_live_bytes: HashMap<u32, u64> = HashMap::new();
    let mut pinned_segs: HashSet<u32> = HashSet::new();

    let live_l0s: Vec<Vec<u64>> = manifest
        .state
        .snapshots
        .values()
        .map(|s| s.l0_ptrs.clone())
        .collect();

    for l0 in &live_l0s {
        mark_l0_root(
            l0,
            geom,
            segments,
            cache,
            &mut visited_nodes,
            &mut visited_extents,
            &mut seg_live_bytes,
            &mut stats,
            None,
        )?;
    }

    let mut pinned_visited: HashSet<u64> = HashSet::new();
    let mut pinned_extents: HashSet<(u64, u64)> = HashSet::new();
    let mut dummy_live: HashMap<u32, u64> = HashMap::new();
    let mut dummy_stats = GcStats::default();
    for l0 in pinned_l0_roots {
        mark_l0_root(
            l0,
            geom,
            segments,
            cache,
            &mut pinned_visited,
            &mut pinned_extents,
            &mut dummy_live,
            &mut dummy_stats,
            Some(&mut pinned_segs),
        )?;
    }

    stats.visited_radix_nodes = visited_nodes.len();

    let existing_segs = segments.scan_existing_segments()?;
    let active_seg_id = segments.active_seg_id();

    if active_seg_id > 0 && seg_live_bytes.get(&active_seg_id).copied().unwrap_or(0) == 0 {
        let active_len = existing_segs
            .iter()
            .find(|&&(sid, _)| sid == active_seg_id)
            .map(|&(_, l)| l)
            .unwrap_or(0);
        if active_len > SEG_HDR_BYTES as u64 {
            segments.seal_active()?;
        }
    }
    let active_seg_id = segments.active_seg_id();

    let mut newly_quarantined: Vec<(u32, u64)> = Vec::new();
    let mut compact_candidates: HashSet<u32> = HashSet::new();
    let mut geometric_pool: Vec<(u32, u64)> = Vec::new();
    let next_epoch = manifest.state.epoch.checked_add(1).ok_or(CowError::NoSpace)?;

    for &(seg_id, file_len) in &existing_segs {
        if seg_id == active_seg_id {
            continue;
        }
        let live = seg_live_bytes.get(&seg_id).copied().unwrap_or(0);
        if live == 0 {
            if !manifest.state.quarantined.contains_key(&seg_id) {
                newly_quarantined.push((seg_id, next_epoch));
            }
            continue;
        }
        if manifest.state.quarantined.contains_key(&seg_id) {
            continue;
        }
        let payload_len = file_len.saturating_sub(SEG_HDR_BYTES as u64);
        if payload_len > 0
            && live.saturating_mul(100) < payload_len.saturating_mul(cfg.gc_live_ratio_pct as u64)
        {
            compact_candidates.insert(seg_id);
        } else if payload_len > 0 {
            geometric_pool.push((seg_id, payload_len));
        }
    }

    if geometric_pool.len() >= 2 {
        geometric_pool.sort_unstable_by_key(|&(_, sz)| sz);
        let ratio = cfg.gc_geometric_ratio.max(2) as u64;
        let mut split = 0usize;
        let mut accum = geometric_pool[0].1;
        for (i, &(_, seg_sz)) in geometric_pool.iter().enumerate().skip(1) {
            if accum.saturating_mul(ratio) > seg_sz
                && accum.saturating_add(seg_sz) <= segments_max_payload(cfg.segment_max_bytes)
            {
                split = i + 1;
                accum = accum.saturating_add(seg_sz);
            } else {
                break;
            }
        }
        if split >= 2 {
            for &(seg_id, _) in &geometric_pool[..split] {
                compact_candidates.insert(seg_id);
            }
        }
    }

    let mut remapped_snaps: Vec<(u64, Vec<u64>, [u8; 32])> = Vec::new();
    if !compact_candidates.is_empty() {
        let enable_dedup = cfg.isolation == IsolationProfile::Standard && cfg.dedup_offline;
        let mut dedup_map: Option<HashMap<([u8; 32], usize), u64>> =
            enable_dedup.then(HashMap::new);
        let mut extent_remap: HashMap<(u64, usize), u64> = HashMap::new();
        let mut node_remap: HashMap<u64, u64> = HashMap::new();
        let mut scratch = ZeroizingBytes::with_len(geom.block_bytes as usize);

        let snap_list: Vec<(u64, Vec<u64>)> = manifest
            .state
            .snapshots
            .iter()
            .map(|(&sid, rec)| (sid, rec.l0_ptrs.clone()))
            .collect();

        for (snap_id, mut l0_ptrs) in snap_list {
            let mut snap_changed = false;
            for l1_slot in &mut l0_ptrs {
                let old_l1 = *l1_slot;
                if old_l1 == PHYS_UNALLOC {
                    continue;
                }
                let new_l1 = rewrite_l1(
                    old_l1,
                    geom,
                    cfg.isolation == IsolationProfile::Strict,
                    &compact_candidates,
                    segments,
                    cache,
                    &mut extent_remap,
                    &mut node_remap,
                    &mut dedup_map,
                    &mut scratch,
                    &mut stats,
                )?;
                if new_l1 != old_l1 {
                    *l1_slot = new_l1;
                    snap_changed = true;
                }
            }
            if snap_changed {
                let merkle = compute_snap_merkle(
                    geom.disk_bytes,
                    geom.block_bytes,
                    geom.subcluster_bits,
                    &l0_ptrs,
                );
                remapped_snaps.push((snap_id, l0_ptrs, merkle));
            }
        }

        segments.sync_active()?;
        stats.segments_compacted = compact_candidates.len();
        for &seg_id in &compact_candidates {
            if !manifest.state.quarantined.contains_key(&seg_id) {
                newly_quarantined.push((seg_id, next_epoch));
            }
        }
    }

    stats.dead_segments_quarantined = newly_quarantined.len();

    let mut all_quarantined = manifest.state.quarantined.clone();
    for &(seg_id, dead_ep) in &newly_quarantined {
        all_quarantined.entry(seg_id).or_insert(dead_ep);
    }

    let reclaim_floor = min_active_lease_epoch.unwrap_or(next_epoch);
    let mut to_reclaim: Vec<u32> = Vec::new();
    for (&seg_id, &dead_ep) in &all_quarantined {
        if seg_id == segments.active_seg_id() || pinned_segs.contains(&seg_id) {
            continue;
        }
        // Never unlink a segment that still holds live references unless it was
        // fully compacted out in this pass.
        let still_live =
            seg_live_bytes.get(&seg_id).copied().unwrap_or(0) > 0 && !compact_candidates.contains(&seg_id);
        if still_live {
            return Err(CowError::InvalidFormat);
        }
        if dead_ep.saturating_add(cfg.gc_grace_epochs) <= reclaim_floor {
            to_reclaim.push(seg_id);
        }
    }

    if !remapped_snaps.is_empty() || !newly_quarantined.is_empty() || !to_reclaim.is_empty() {
        // Always fsync GcCommit before unlinking segments, even when sync_on_commit is false,
        // so power loss can never leave live snapshots pointing at deleted segments.
        let must_sync = cfg.sync_on_commit || !to_reclaim.is_empty();
        manifest.append_gc_commit(
            segments.next_seg_id(),
            segments.active_seg_id(),
            segments.active_tail(),
            &remapped_snaps,
            &newly_quarantined,
            &to_reclaim,
            must_sync,
        )?;
    }

    for seg_id in to_reclaim {
        let bytes = segments.unlink_segment(seg_id)?;
        stats.segments_unlinked += 1;
        stats.bytes_reclaimed = stats.bytes_reclaimed.saturating_add(bytes);
    }

    Ok(stats)
}

fn segments_max_payload(seg_max: u64) -> u64 {
    seg_max.saturating_sub(SEG_HDR_BYTES as u64)
}

#[allow(clippy::too_many_arguments)]
fn mark_l0_root(
    l0_ptrs: &[u64],
    geom: &RadixGeometry,
    segments: &mut SegmentStore,
    cache: &mut RadixCache,
    visited_nodes: &mut HashSet<u64>,
    visited_extents: &mut HashSet<(u64, u64)>,
    seg_live_bytes: &mut HashMap<u32, u64>,
    stats: &mut GcStats,
    mut pinned_segs: Option<&mut HashSet<u32>>,
) -> Result<(), CowError> {
    let leaf_kind = geom.leaf_kind();
    let unit_bytes = geom.block_bytes as u64;
    for &l1_ptr in l0_ptrs {
        if l1_ptr == PHYS_UNALLOC {
            continue;
        }
        if !visited_nodes.insert(l1_ptr) {
            continue;
        }
        let PhysAddr::Alloc { seg_id: l1_seg, .. } = PhysAddr::decode(l1_ptr)? else {
            return Err(CowError::InvalidFormat);
        };
        *seg_live_bytes.entry(l1_seg).or_insert(0) += NODE_BYTES as u64;
        stats.live_meta_bytes += NODE_BYTES as u64;
        if let Some(ref mut ps) = pinned_segs {
            ps.insert(l1_seg);
        }

        let l1_node = load_radix_node(segments, cache, l1_ptr, NodeKind::L1)?;
        let RadixNode::L1(ref l1_arr) = *l1_node else {
            return Err(CowError::InvalidFormat);
        };
        for &leaf_ptr in l1_arr.iter() {
            if leaf_ptr == PHYS_UNALLOC {
                continue;
            }
            if !visited_nodes.insert(leaf_ptr) {
                continue;
            }
            let PhysAddr::Alloc {
                seg_id: leaf_seg, ..
            } = PhysAddr::decode(leaf_ptr)?
            else {
                return Err(CowError::InvalidFormat);
            };
            *seg_live_bytes.entry(leaf_seg).or_insert(0) += NODE_BYTES as u64;
            stats.live_meta_bytes += NODE_BYTES as u64;
            if let Some(ref mut ps) = pinned_segs {
                ps.insert(leaf_seg);
            }

            let leaf_node = load_radix_node(segments, cache, leaf_ptr, leaf_kind)?;
            match *leaf_node {
                RadixNode::Leaf8(ref entries) => {
                    for &ptr in entries.iter() {
                        if (ptr & PHYS_ALLOC_BIT) == 0 {
                            continue;
                        }
                        if visited_extents.insert((ptr, unit_bytes)) {
                            let PhysAddr::Alloc { seg_id, .. } = PhysAddr::decode(ptr)? else {
                                return Err(CowError::InvalidFormat);
                            };
                            *seg_live_bytes.entry(seg_id).or_insert(0) += unit_bytes;
                            stats.live_data_bytes += unit_bytes;
                            if let Some(ref mut ps) = pinned_segs {
                                ps.insert(seg_id);
                            }
                        }
                    }
                }
                RadixNode::Leaf16(ref entries) => {
                    for entry in entries.iter() {
                        if entry.alloc_mask == 0 {
                            continue;
                        }
                        let ext_bytes = (entry.sub_count() as u64) * COW_BLOCK_SIZE;
                        if visited_extents.insert((entry.phys, ext_bytes)) {
                            let PhysAddr::Alloc { seg_id, .. } = PhysAddr::decode(entry.phys)?
                            else {
                                return Err(CowError::InvalidFormat);
                            };
                            *seg_live_bytes.entry(seg_id).or_insert(0) += ext_bytes;
                            stats.live_data_bytes += ext_bytes;
                            if let Some(ref mut ps) = pinned_segs {
                                ps.insert(seg_id);
                            }
                        }
                    }
                }
                RadixNode::L1(_) => return Err(CowError::InvalidFormat),
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn copy_extent_if_needed(
    old_phys: u64,
    byte_len: usize,
    strict: bool,
    compact_set: &HashSet<u32>,
    segments: &mut SegmentStore,
    extent_remap: &mut HashMap<(u64, usize), u64>,
    dedup_map: &mut Option<HashMap<([u8; 32], usize), u64>>,
    scratch: &mut ZeroizingBytes,
    stats: &mut GcStats,
) -> Result<u64, CowError> {
    let PhysAddr::Alloc { seg_id, .. } = PhysAddr::decode(old_phys)? else {
        return Ok(old_phys);
    };
    if !compact_set.contains(&seg_id) {
        return Ok(old_phys);
    }
    if let Some(&mapped) = extent_remap.get(&(old_phys, byte_len)) {
        return Ok(mapped);
    }
    scratch.resize_zeroized(byte_len);
    segments.read_pages(old_phys, &mut scratch.0)?;

    if !strict {
        if let Some(ref mut dmap) = dedup_map {
            let digest = Sha256::digest(&scratch.0);
            if let Some(&dup_phys) = dmap.get(&(digest, byte_len)) {
                stats.dedup_extents_saved += 1;
                stats.dedup_bytes_saved += byte_len as u64;
                extent_remap.insert((old_phys, byte_len), dup_phys);
                return Ok(dup_phys);
            }
            let new_phys = segments.append_pages(&scratch.0)?;
            dmap.insert((digest, byte_len), new_phys);
            extent_remap.insert((old_phys, byte_len), new_phys);
            return Ok(new_phys);
        }
    }

    let new_phys = segments.append_pages(&scratch.0)?;
    extent_remap.insert((old_phys, byte_len), new_phys);
    Ok(new_phys)
}

#[allow(clippy::too_many_arguments)]
fn rewrite_leaf(
    leaf_ptr: u64,
    geom: &RadixGeometry,
    strict: bool,
    compact_set: &HashSet<u32>,
    segments: &mut SegmentStore,
    cache: &mut RadixCache,
    extent_remap: &mut HashMap<(u64, usize), u64>,
    node_remap: &mut HashMap<u64, u64>,
    dedup_map: &mut Option<HashMap<([u8; 32], usize), u64>>,
    scratch: &mut ZeroizingBytes,
    stats: &mut GcStats,
) -> Result<u64, CowError> {
    if let Some(&mapped) = node_remap.get(&leaf_ptr) {
        return Ok(mapped);
    }
    let PhysAddr::Alloc {
        seg_id: leaf_seg, ..
    } = PhysAddr::decode(leaf_ptr)?
    else {
        return Err(CowError::InvalidFormat);
    };
    let node_arc = load_radix_node(segments, cache, leaf_ptr, geom.leaf_kind())?;
    let mut node_changed = compact_set.contains(&leaf_seg);
    let mut cloned = (*node_arc).clone();

    match &mut cloned {
        RadixNode::Leaf8(entries) => {
            let unit_len = geom.block_bytes as usize;
            for ptr in entries.iter_mut() {
                if (*ptr & PHYS_ALLOC_BIT) == 0 {
                    continue;
                }
                let next = copy_extent_if_needed(
                    *ptr,
                    unit_len,
                    strict,
                    compact_set,
                    segments,
                    extent_remap,
                    dedup_map,
                    scratch,
                    stats,
                )?;
                if next != *ptr {
                    *ptr = next;
                    node_changed = true;
                }
            }
        }
        RadixNode::Leaf16(entries) => {
            for entry in entries.iter_mut() {
                if entry.alloc_mask == 0 {
                    continue;
                }
                let ext_len = (entry.sub_count() as usize) * COW_BLOCK_SIZE_USIZE;
                let next = copy_extent_if_needed(
                    entry.phys,
                    ext_len,
                    strict,
                    compact_set,
                    segments,
                    extent_remap,
                    dedup_map,
                    scratch,
                    stats,
                )?;
                if next != entry.phys {
                    *entry = Leaf16Entry {
                        phys: next,
                        alloc_mask: entry.alloc_mask,
                        tomb_mask: entry.tomb_mask,
                    };
                    node_changed = true;
                }
            }
        }
        RadixNode::L1(_) => return Err(CowError::InvalidFormat),
    }

    let out_ptr = if node_changed {
        let encoded = cloned.encode();
        let new_ptr = segments.append_pages(&encoded)?;
        cache.insert(new_ptr, Arc::new(cloned));
        new_ptr
    } else {
        leaf_ptr
    };
    node_remap.insert(leaf_ptr, out_ptr);
    Ok(out_ptr)
}

#[allow(clippy::too_many_arguments)]
fn rewrite_l1(
    l1_ptr: u64,
    geom: &RadixGeometry,
    strict: bool,
    compact_set: &HashSet<u32>,
    segments: &mut SegmentStore,
    cache: &mut RadixCache,
    extent_remap: &mut HashMap<(u64, usize), u64>,
    node_remap: &mut HashMap<u64, u64>,
    dedup_map: &mut Option<HashMap<([u8; 32], usize), u64>>,
    scratch: &mut ZeroizingBytes,
    stats: &mut GcStats,
) -> Result<u64, CowError> {
    if let Some(&mapped) = node_remap.get(&l1_ptr) {
        return Ok(mapped);
    }
    let PhysAddr::Alloc {
        seg_id: l1_seg, ..
    } = PhysAddr::decode(l1_ptr)?
    else {
        return Err(CowError::InvalidFormat);
    };
    let node_arc = load_radix_node(segments, cache, l1_ptr, NodeKind::L1)?;
    let mut node_changed = compact_set.contains(&l1_seg);
    let mut cloned = (*node_arc).clone();

    let RadixNode::L1(ref mut entries) = cloned else {
        return Err(CowError::InvalidFormat);
    };
    for leaf_slot in entries.iter_mut() {
        let old_leaf = *leaf_slot;
        if old_leaf == PHYS_UNALLOC {
            continue;
        }
        let next_leaf = rewrite_leaf(
            old_leaf,
            geom,
            strict,
            compact_set,
            segments,
            cache,
            extent_remap,
            node_remap,
            dedup_map,
            scratch,
            stats,
        )?;
        if next_leaf != old_leaf {
            *leaf_slot = next_leaf;
            node_changed = true;
        }
    }

    let out_ptr = if node_changed {
        let encoded = cloned.encode();
        let new_ptr = segments.append_pages(&encoded)?;
        cache.insert(new_ptr, Arc::new(cloned));
        new_ptr
    } else {
        l1_ptr
    };
    node_remap.insert(l1_ptr, out_ptr);
    Ok(out_ptr)
}
