//! Bounded binary snapshot representation for outbound `smoltcp` TCP flows.
//!
//! By default, restored or migrated VMs do not attach to an external split-egress
//! TCP anchor proxy and emit fast RFC 9293 RST segments when guests transmit packets
//! for pre-migration outbound sockets (`TcpAnchorRestoreMode::FastRst`).
//!
//! When an external egress anchor proxy is configured (`TcpAnchorRestoreMode::AnchoredMux`),
//! each `AnchoredTcpFlowSnapshot` carries the validated 4-tuple, sequence/window numbers,
//! bounded unread RX / unacked TX payloads, and an opaque `anchor_token_id` that lets the
//! target `NetEngine` rebind the restored `smoltcp` `TcpSocket` onto the upstream mux stream
//! without breaking long-lived outbound TCP connections.

#![allow(dead_code)]

use std::collections::HashSet;
use std::net::Ipv4Addr;

use kido_vmm::crypto::{crc32c, crc32c_update};

use crate::net::egress::{is_private_or_reserved_v4, EgressMode, EgressPolicy};

/// Binary container magic for `AnchoredTcpSnapshotBundle`.
pub const TCP_MIGRATE_MAGIC: [u8; 8] = *b"KIDOTCP1";
/// Binary container format version.
pub const TCP_MIGRATE_VERSION: u32 = 1;
/// Header size in bytes: magic(8) + version(4) + count(4) + payload_len(4) + crc32c(4).
pub const TCP_MIGRATE_HEADER_BYTES: usize = 24;
/// Maximum number of migrated outbound TCP flows permitted in a single snapshot.
pub const MAX_MIGRATED_TCP_FLOWS: usize = 512;
/// Maximum per-direction (`rx_buffered` or `tx_buffered`) buffer size per flow (64 KiB).
pub const MAX_FLOW_BUF_BYTES: usize = 64 * 1024;
/// Maximum cumulative buffered payload bytes (`rx_buffered + tx_buffered`) across all flows.
pub const MAX_TOTAL_FLOW_BYTES: usize = 16 * 1024 * 1024;
/// Maximum length of an `anchor_token_id` string.
pub const MAX_ANCHOR_TOKEN_ID_LEN: usize = 128;

/// Restore strategy for outbound guest TCP flows after snapshot/live migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TcpAnchorRestoreMode {
    /// Default mode: drop pre-migration sockets so `smoltcp` immediately emits RFC 9293 RST.
    #[default]
    FastRst,
    /// Rebind validated TCP flows onto an external split-egress anchor mux stream.
    AnchoredMux,
}

/// Subset of RFC 9293 TCP states eligible for anchored outbound migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AnchoredTcpState {
    Established = 1,
    CloseWait = 2,
    FinWait1 = 3,
}

impl AnchoredTcpState {
    pub fn from_u8(raw: u8) -> Result<Self, String> {
        match raw {
            1 => Ok(Self::Established),
            2 => Ok(Self::CloseWait),
            3 => Ok(Self::FinWait1),
            other => Err(format!("invalid anchored TCP state code {other}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Established => "established",
            Self::CloseWait => "close_wait",
            Self::FinWait1 => "fin_wait_1",
        }
    }
}

/// Serialized state of a single anchored outbound guest IPv4 TCP connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchoredTcpFlowSnapshot {
    pub flow_id: [u8; 16],
    pub guest_ip: Ipv4Addr,
    pub guest_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub state: AnchoredTcpState,
    pub local_seq: u32,
    pub remote_seq: u32,
    pub recv_wnd: u16,
    pub send_wnd: u16,
    pub rx_buffered: Vec<u8>,
    pub tx_buffered: Vec<u8>,
    pub anchor_token_id: String,
}

fn validate_anchor_token_id(token: &str) -> Result<(), String> {
    if token.is_empty() || token.len() > MAX_ANCHOR_TOKEN_ID_LEN {
        return Err(format!(
            "anchor_token_id length {} out of range (1..={MAX_ANCHOR_TOKEN_ID_LEN})",
            token.len()
        ));
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err("anchor_token_id contains disallowed characters".to_string());
    }
    Ok(())
}

impl AnchoredTcpFlowSnapshot {
    /// Validates ports, endpoints, buffer sizes, token syntax, and optional egress policy.
    pub fn validate(&self, policy: Option<&EgressPolicy>) -> Result<(), String> {
        let go = self.guest_ip.octets();
        // Reject 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, multicast (224/4), and reserved/broadcast (240/4).
        if go[0] == 0
            || go[0] == 127
            || (go[0] == 169 && go[1] == 254)
            || go[0] >= 224
        {
            return Err(format!("invalid guest_ip {}", self.guest_ip));
        }
        if self.guest_port == 0 {
            return Err("guest_port must be non-zero".to_string());
        }
        if self.remote_port == 0 {
            return Err("remote_port must be non-zero".to_string());
        }
        if is_private_or_reserved_v4(self.remote_ip) {
            return Err(format!(
                "remote_ip {} is private, loopback, or reserved",
                self.remote_ip
            ));
        }
        if let Some(pol) = policy {
            if pol.mode == EgressMode::None {
                return Err("outbound TCP flows are forbidden under EgressMode::None".to_string());
            }
            if pol.is_blocked_ipv4(self.remote_ip) {
                return Err(format!(
                    "remote_ip {} is blocked by egress policy",
                    self.remote_ip
                ));
            }
            if pol.mode == EgressMode::Allowlist && !pol.allows_direct_ipv4(self.remote_ip) {
                let allowed_by_domain_mode =
                    pol.has_domain_allowlist() && pol.allows_domain_resolved_ipv4(self.remote_ip);
                if !allowed_by_domain_mode {
                    return Err(format!(
                        "remote_ip {} is not permitted by allowlist egress policy",
                        self.remote_ip
                    ));
                }
            }
            if pol.is_port_denied(self.remote_port) {
                return Err(format!(
                    "remote_port {} is denied by egress policy",
                    self.remote_port
                ));
            }
        }
        if self.rx_buffered.len() > MAX_FLOW_BUF_BYTES {
            return Err(format!(
                "rx_buffered {} exceeds per-flow cap {MAX_FLOW_BUF_BYTES}",
                self.rx_buffered.len()
            ));
        }
        if self.tx_buffered.len() > MAX_FLOW_BUF_BYTES {
            return Err(format!(
                "tx_buffered {} exceeds per-flow cap {MAX_FLOW_BUF_BYTES}",
                self.tx_buffered.len()
            ));
        }
        validate_anchor_token_id(&self.anchor_token_id)?;
        Ok(())
    }

    pub fn buffered_bytes(&self) -> usize {
        self.rx_buffered.len().saturating_add(self.tx_buffered.len())
    }
}

/// Bounded collection of anchored outbound TCP flow snapshots (`KIDOTCP1`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnchoredTcpSnapshotBundle {
    pub flows: Vec<AnchoredTcpFlowSnapshot>,
}

impl AnchoredTcpSnapshotBundle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Validates flow count, uniqueness of `flow_id`, per-flow bounds, cumulative byte ceiling,
    /// and egress IP/port rules.
    pub fn validate(&self, policy: Option<&EgressPolicy>) -> Result<(), String> {
        if self.flows.len() > MAX_MIGRATED_TCP_FLOWS {
            return Err(format!(
                "migrated TCP flow count {} exceeds limit {MAX_MIGRATED_TCP_FLOWS}",
                self.flows.len()
            ));
        }
        let mut seen_ids = HashSet::with_capacity(self.flows.len());
        let mut total_buf_bytes: usize = 0;
        for (idx, flow) in self.flows.iter().enumerate() {
            flow.validate(policy)
                .map_err(|e| format!("flow[{idx}]: {e}"))?;
            if !seen_ids.insert(flow.flow_id) {
                return Err(format!("flow[{idx}]: duplicate flow_id"));
            }
            total_buf_bytes = total_buf_bytes
                .checked_add(flow.buffered_bytes())
                .ok_or_else(|| "total TCP flow buffer size overflow".to_string())?;
            if total_buf_bytes > MAX_TOTAL_FLOW_BYTES {
                return Err(format!(
                    "total TCP flow buffers {total_buf_bytes} exceed limit {MAX_TOTAL_FLOW_BYTES}"
                ));
            }
        }
        Ok(())
    }

    /// Encodes a validated bundle into canonical little-endian `KIDOTCP1` binary format
    /// protected by a CRC32C checksum over the payload.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        self.validate(None)?;
        let mut payload = Vec::new();
        for flow in &self.flows {
            payload.extend_from_slice(&flow.flow_id);
            payload.extend_from_slice(&flow.guest_ip.octets());
            payload.extend_from_slice(&flow.guest_port.to_le_bytes());
            payload.extend_from_slice(&flow.remote_ip.octets());
            payload.extend_from_slice(&flow.remote_port.to_le_bytes());
            payload.push(flow.state as u8);
            payload.extend_from_slice(&[0u8; 3]); // reserved zero
            payload.extend_from_slice(&flow.local_seq.to_le_bytes());
            payload.extend_from_slice(&flow.remote_seq.to_le_bytes());
            payload.extend_from_slice(&flow.recv_wnd.to_le_bytes());
            payload.extend_from_slice(&flow.send_wnd.to_le_bytes());
            payload.extend_from_slice(&(flow.rx_buffered.len() as u32).to_le_bytes());
            payload.extend_from_slice(&(flow.tx_buffered.len() as u32).to_le_bytes());
            payload.extend_from_slice(&(flow.anchor_token_id.len() as u16).to_le_bytes());
            payload.extend_from_slice(&[0u8; 2]); // reserved zero
            payload.extend_from_slice(&flow.rx_buffered);
            payload.extend_from_slice(&flow.tx_buffered);
            payload.extend_from_slice(flow.anchor_token_id.as_bytes());
        }
        let payload_len = u32::try_from(payload.len())
            .map_err(|_| "KIDOTCP1 payload length overflows u32".to_string())?;
        let mut out = Vec::with_capacity(TCP_MIGRATE_HEADER_BYTES + payload.len());
        out.extend_from_slice(&TCP_MIGRATE_MAGIC);
        out.extend_from_slice(&TCP_MIGRATE_VERSION.to_le_bytes());
        out.extend_from_slice(&(self.flows.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload_len.to_le_bytes());
        let crc = crc32c_update(crc32c(&out[0..20]), &payload);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Decodes and strictly validates a `KIDOTCP1` binary bundle against optional `policy`.
    pub fn decode(raw: &[u8], policy: Option<&EgressPolicy>) -> Result<Self, String> {
        if raw.len() < TCP_MIGRATE_HEADER_BYTES {
            return Err(format!(
                "KIDOTCP1 payload too small ({} bytes, need >= {TCP_MIGRATE_HEADER_BYTES})",
                raw.len()
            ));
        }
        if raw[0..8] != TCP_MIGRATE_MAGIC {
            return Err("invalid KIDOTCP1 magic".to_string());
        }
        let ver = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if ver != TCP_MIGRATE_VERSION {
            return Err(format!("unsupported KIDOTCP1 version {ver}"));
        }
        let count = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        if count > MAX_MIGRATED_TCP_FLOWS {
            return Err(format!(
                "KIDOTCP1 flow count {count} exceeds limit {MAX_MIGRATED_TCP_FLOWS}"
            ));
        }
        let payload_len = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as usize;
        // Fixed per-flow header is 56 bytes.
        let max_payload = MAX_TOTAL_FLOW_BYTES
            + MAX_MIGRATED_TCP_FLOWS * (56 + MAX_ANCHOR_TOKEN_ID_LEN);
        if payload_len > max_payload {
            return Err(format!(
                "KIDOTCP1 payload length {payload_len} exceeds limit {max_payload}"
            ));
        }
        let expected_crc = u32::from_le_bytes(raw[20..24].try_into().unwrap());
        if raw.len() != TCP_MIGRATE_HEADER_BYTES + payload_len {
            return Err(format!(
                "KIDOTCP1 length mismatch: got {}, expected {}",
                raw.len(),
                TCP_MIGRATE_HEADER_BYTES + payload_len
            ));
        }
        let payload = &raw[TCP_MIGRATE_HEADER_BYTES..];
        let actual_crc = crc32c_update(crc32c(&raw[0..20]), payload);
        if actual_crc != expected_crc {
            return Err(format!(
                "KIDOTCP1 CRC32C mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            ));
        }

        let mut pos = 0usize;
        let read_slice = |p: &mut usize, n: usize| -> Result<&[u8], String> {
            let end = p
                .checked_add(n)
                .ok_or_else(|| "KIDOTCP1 cursor overflow".to_string())?;
            if end > payload.len() {
                return Err("KIDOTCP1 unexpected EOF".to_string());
            }
            let s = &payload[*p..end];
            *p = end;
            Ok(s)
        };

        let mut flows = Vec::with_capacity(count.min(payload.len() / 56));
        let mut total_buf_bytes: usize = 0;
        let mut seen_ids = HashSet::with_capacity(count.min(MAX_MIGRATED_TCP_FLOWS));

        for idx in 0..count {
            let mut flow_id = [0u8; 16];
            flow_id.copy_from_slice(read_slice(&mut pos, 16)?);
            let gip = read_slice(&mut pos, 4)?;
            let guest_ip = Ipv4Addr::new(gip[0], gip[1], gip[2], gip[3]);
            let guest_port = u16::from_le_bytes(read_slice(&mut pos, 2)?.try_into().unwrap());
            let rip = read_slice(&mut pos, 4)?;
            let remote_ip = Ipv4Addr::new(rip[0], rip[1], rip[2], rip[3]);
            let remote_port = u16::from_le_bytes(read_slice(&mut pos, 2)?.try_into().unwrap());
            let state = AnchoredTcpState::from_u8(read_slice(&mut pos, 1)?[0])?;
            let res1 = read_slice(&mut pos, 3)?;
            if res1 != [0u8; 3] {
                return Err(format!("KIDOTCP1 flow[{idx}] non-zero reserved bytes"));
            }
            let local_seq = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into().unwrap());
            let remote_seq = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into().unwrap());
            let recv_wnd = u16::from_le_bytes(read_slice(&mut pos, 2)?.try_into().unwrap());
            let send_wnd = u16::from_le_bytes(read_slice(&mut pos, 2)?.try_into().unwrap());
            let rx_len = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into().unwrap()) as usize;
            let tx_len = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into().unwrap()) as usize;
            let tok_len = u16::from_le_bytes(read_slice(&mut pos, 2)?.try_into().unwrap()) as usize;
            let res2 = read_slice(&mut pos, 2)?;
            if res2 != [0u8; 2] {
                return Err(format!("KIDOTCP1 flow[{idx}] non-zero header padding"));
            }
            if rx_len > MAX_FLOW_BUF_BYTES || tx_len > MAX_FLOW_BUF_BYTES {
                return Err(format!(
                    "KIDOTCP1 flow[{idx}] buffer size ({rx_len}/{tx_len}) exceeds cap {MAX_FLOW_BUF_BYTES}"
                ));
            }
            total_buf_bytes = total_buf_bytes
                .checked_add(rx_len + tx_len)
                .ok_or_else(|| "KIDOTCP1 total buffer size overflow".to_string())?;
            if total_buf_bytes > MAX_TOTAL_FLOW_BYTES {
                return Err(format!(
                    "KIDOTCP1 total buffers {total_buf_bytes} exceed cap {MAX_TOTAL_FLOW_BYTES}"
                ));
            }
            if tok_len == 0 || tok_len > MAX_ANCHOR_TOKEN_ID_LEN {
                return Err(format!(
                    "KIDOTCP1 flow[{idx}] invalid anchor_token_id len {tok_len}"
                ));
            }
            let rx_buffered = read_slice(&mut pos, rx_len)?.to_vec();
            let tx_buffered = read_slice(&mut pos, tx_len)?.to_vec();
            let tok_bytes = read_slice(&mut pos, tok_len)?;
            let anchor_token_id = std::str::from_utf8(tok_bytes)
                .map_err(|_| format!("KIDOTCP1 flow[{idx}] non-UTF-8 anchor_token_id"))?
                .to_string();

            let flow = AnchoredTcpFlowSnapshot {
                flow_id,
                guest_ip,
                guest_port,
                remote_ip,
                remote_port,
                state,
                local_seq,
                remote_seq,
                recv_wnd,
                send_wnd,
                rx_buffered,
                tx_buffered,
                anchor_token_id,
            };
            flow.validate(policy)
                .map_err(|e| format!("KIDOTCP1 flow[{idx}]: {e}"))?;
            if !seen_ids.insert(flow.flow_id) {
                return Err(format!("KIDOTCP1 flow[{idx}]: duplicate flow_id"));
            }
            flows.push(flow);
        }
        if pos != payload.len() {
            return Err(format!(
                "KIDOTCP1 has {} trailing unparsed bytes",
                payload.len() - pos
            ));
        }
        Ok(Self { flows })
    }

    /// Formats a deterministic JSON summary of validated flow descriptors (no payload bytes).
    #[allow(dead_code)]
    pub fn summary_json(&self) -> String {
        let mut s = String::from("[");
        for (i, f) in self.flows.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let mut fid = String::with_capacity(32);
            for b in f.flow_id {
                use std::fmt::Write as _;
                let _ = write!(fid, "{b:02x}");
            }
            use std::fmt::Write as _;
            let _ = write!(
                s,
                "{{\"flow_id\":\"{fid}\",\"guest\":\"{}:{}\",\"remote\":\"{}:{}\",\"state\":\"{}\",\"local_seq\":{},\"remote_seq\":{},\"recv_wnd\":{},\"send_wnd\":{},\"rx_bytes\":{},\"tx_bytes\":{},\"anchor_token_id\":\"{}\"}}",
                f.guest_ip,
                f.guest_port,
                f.remote_ip,
                f.remote_port,
                f.state.as_str(),
                f.local_seq,
                f.remote_seq,
                f.recv_wnd,
                f.send_wnd,
                f.rx_buffered.len(),
                f.tx_buffered.len(),
                f.anchor_token_id,
            );
        }
        s.push(']');
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_flow(id_byte: u8) -> AnchoredTcpFlowSnapshot {
        AnchoredTcpFlowSnapshot {
            flow_id: [id_byte; 16],
            guest_ip: Ipv4Addr::new(10, 0, 2, 15),
            guest_port: 49152 + u16::from(id_byte),
            remote_ip: Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
            state: AnchoredTcpState::Established,
            local_seq: 0x1122_3344,
            remote_seq: 0x5566_7788,
            recv_wnd: 65535,
            send_wnd: 32768,
            rx_buffered: b"HTTP/1.1 200 OK\r\n".to_vec(),
            tx_buffered: b"GET / HTTP/1.1\r\n".to_vec(),
            anchor_token_id: format!("anc-tok:{id_byte:02x}"),
        }
    }

    #[test]
    fn tcp_snapshot_bundle_roundtrip_and_summary() {
        let mut f2 = sample_flow(2);
        f2.state = AnchoredTcpState::CloseWait;
        let mut f3 = sample_flow(3);
        f3.state = AnchoredTcpState::FinWait1;
        let bundle = AnchoredTcpSnapshotBundle {
            flows: vec![sample_flow(1), f2, f3],
        };
        let encoded = bundle.encode().unwrap();
        let policy = EgressPolicy::public_only();
        let decoded = AnchoredTcpSnapshotBundle::decode(&encoded, Some(&policy)).unwrap();
        assert_eq!(decoded, bundle);
        let js = decoded.summary_json();
        assert!(js.contains("\"state\":\"established\""));
        assert!(js.contains("\"state\":\"close_wait\""));
        assert!(js.contains("\"state\":\"fin_wait_1\""));
    }

    #[test]
    fn tcp_snapshot_rejects_blocked_ips_zero_ports_bad_state_and_oversize() {
        // Private / IMDS / loopback remote IP rejected.
        for bad_ip in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(168, 63, 129, 16),
            Ipv4Addr::new(172, 16, 0, 10),
            Ipv4Addr::new(0, 0, 0, 0),
        ] {
            let mut f = sample_flow(1);
            f.remote_ip = bad_ip;
            let b = AnchoredTcpSnapshotBundle { flows: vec![f] };
            assert!(b.validate(None).is_err(), "expected block for {bad_ip}");
        }

        // Disallowed guest_ip ranges rejected (0/8, 127/8, 169.254/16, 224+/4).
        for bad_guest in [
            Ipv4Addr::new(0, 0, 0, 1),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(240, 0, 0, 1),
        ] {
            let mut f = sample_flow(1);
            f.guest_ip = bad_guest;
            assert!(f.validate(None).is_err(), "expected guest_ip reject for {bad_guest}");
        }

        // EgressMode::None and strict EgressMode::Allowlist CIDRs enforced.
        let good = AnchoredTcpSnapshotBundle {
            flows: vec![sample_flow(1)],
        };
        let raw = good.encode().unwrap();
        let deny = EgressPolicy::deny_all();
        assert!(AnchoredTcpSnapshotBundle::decode(&raw, Some(&deny)).is_err());
        let allow_other = EgressPolicy::from_spec("allowlist,allow=1.1.1.0/24").unwrap();
        assert!(AnchoredTcpSnapshotBundle::decode(&raw, Some(&allow_other)).is_err());
        let allow_match = EgressPolicy::from_spec("allowlist,allow=93.184.216.0/24").unwrap();
        assert!(AnchoredTcpSnapshotBundle::decode(&raw, Some(&allow_match)).is_ok());

        // Host-local blocked public IP rejected via policy on decode.
        let mut pol = EgressPolicy::public_only();
        pol.add_blocked_host_ipv4(Ipv4Addr::new(93, 184, 216, 34));
        assert!(AnchoredTcpSnapshotBundle::decode(&raw, Some(&pol)).is_err());

        // Zero ports rejected.
        let mut zp = sample_flow(1);
        zp.guest_port = 0;
        assert!(zp.validate(None).is_err());
        let mut zrp = sample_flow(1);
        zrp.remote_port = 0;
        assert!(zrp.validate(None).is_err());

        // Oversize per-flow buffer rejected.
        let mut big = sample_flow(1);
        big.rx_buffered = vec![0xAA; MAX_FLOW_BUF_BYTES + 1];
        assert!(big.validate(None).is_err());

        // Invalid anchor_token_id rejected.
        let mut bad_tok = sample_flow(1);
        bad_tok.anchor_token_id = "bad token/..".to_string();
        assert!(bad_tok.validate(None).is_err());

        // Duplicate flow_id rejected.
        let dup = AnchoredTcpSnapshotBundle {
            flows: vec![sample_flow(7), sample_flow(7)],
        };
        assert!(dup.validate(None).is_err());

        // Too many flows (> MAX_MIGRATED_TCP_FLOWS) rejected.
        let mut many = Vec::with_capacity(MAX_MIGRATED_TCP_FLOWS + 1);
        for i in 0..=MAX_MIGRATED_TCP_FLOWS {
            let mut f = sample_flow(0);
            f.flow_id[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            many.push(f);
        }
        assert!(AnchoredTcpSnapshotBundle { flows: many }.validate(None).is_err());

        // Invalid TCP state byte in binary wire payload rejected (with recomputed header+payload CRC).
        let mut forged = raw.clone();
        // state sits at header(24) + flow_id(16) + guest_ip(4) + guest_port(2) + remote_ip(4) + remote_port(2) = 52.
        forged[52] = 99;
        let new_crc = crc32c_update(crc32c(&forged[0..20]), &forged[TCP_MIGRATE_HEADER_BYTES..]);
        forged[20..24].copy_from_slice(&new_crc.to_le_bytes());
        assert!(AnchoredTcpSnapshotBundle::decode(&forged, None)
            .unwrap_err()
            .contains("invalid anchored TCP state"));

        // Corrupt header count byte detected by header-inclusive CRC32C.
        let mut bad_hdr = raw.clone();
        bad_hdr[12] ^= 0x02;
        assert!(AnchoredTcpSnapshotBundle::decode(&bad_hdr, None)
            .unwrap_err()
            .contains("CRC32C mismatch"));

        // Corrupt CRC rejected.
        let mut bad_crc = raw;
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0x01;
        assert!(AnchoredTcpSnapshotBundle::decode(&bad_crc, None)
            .unwrap_err()
            .contains("CRC32C mismatch"));
    }
}
