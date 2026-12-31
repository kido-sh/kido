//! Fixed-size binary wire protocol for `kido-vmm` <-> `kido-audio-worker` control IPC.

use std::fmt;

/// Packet magic: ASCII `"KAUD"` in little-endian (`0x4B415544`).
pub const AUDIO_IPC_MAGIC: u32 = 0x4B41_5544;
pub const AUDIO_IPC_VERSION: u16 = 1;

pub const MAX_VM_ID_LEN: usize = 64;
pub const MAX_MIC_TARGET_LEN: usize = 128;

/// Wire packet size in bytes (header + fixed body).
pub const IPC_PACKET_SIZE: usize = 256;

// Message type identifiers.
pub const MSG_HELLO_REQ: u16 = 1;
pub const MSG_HELLO_RESP: u16 = 2;
pub const MSG_OPEN_STREAM_REQ: u16 = 3;
pub const MSG_OPEN_STREAM_RESP: u16 = 4;
pub const MSG_STREAM_CTRL: u16 = 5;
pub const MSG_STREAM_CTRL_RESP: u16 = 6;
pub const MSG_REBIND_REQ: u16 = 7;
pub const MSG_REBIND_RESP: u16 = 8;
pub const MSG_PING: u16 = 9;
pub const MSG_PONG: u16 = 10;
pub const MSG_BYE: u16 = 11;

// Response status codes.
pub const STATUS_OK: i32 = 0;
pub const STATUS_BAD_MSG: i32 = -1;
pub const STATUS_STALE_GENERATION: i32 = -2;
pub const STATUS_MIC_BUSY: i32 = -3;
pub const STATUS_BAD_FD: i32 = -4;
pub const STATUS_UNSUPPORTED: i32 = -5;
pub const STATUS_LIMIT_EXCEEDED: i32 = -6;
pub const STATUS_INTERNAL: i32 = -7;
pub const STATUS_NO_STREAM: i32 = -8;

// Handshake / stream flags.
pub const HELLO_FLAG_ALLOC_GEN: u32 = 1 << 0;
pub const STREAM_FLAG_HAS_EVENTFD: u32 = 1 << 0;
pub const STREAM_FLAG_PREROLL_SILENCE: u32 = 1 << 1;

/// Audio stream direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StreamDirection {
    Playback = 0,
    Capture = 1,
}

impl StreamDirection {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Playback),
            1 => Some(Self::Capture),
            _ => None,
        }
    }
}

/// Wire PCM sample format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SampleFormat {
    S16Le = 1,
    S32Le = 2,
    F32Le = 3,
}

impl SampleFormat {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::S16Le),
            2 => Some(Self::S32Le),
            3 => Some(Self::F32Le),
            _ => None,
        }
    }

    pub const fn sample_bytes(self) -> usize {
        match self {
            Self::S16Le => 2,
            Self::S32Le | Self::F32Le => 4,
        }
    }
}

/// Stream lifecycle control operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamCtrlOp {
    Start = 1,
    Stop = 2,
    Close = 3,
}

impl StreamCtrlOp {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Start),
            2 => Some(Self::Stop),
            3 => Some(Self::Close),
            _ => None,
        }
    }
}

/// Per-VM microphone routing policy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum MicPolicy {
    /// Fan-out shared capture source (physical mic or broadcast injection).
    #[default]
    Share,
    /// Exclusively pinned physical capture target (with `node.dont-fallback=true`).
    Exclusive(String),
    /// Silenced capture (always zero-filled frames).
    Mute,
}

impl MicPolicy {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("share") {
            return Ok(Self::Share);
        }
        if trimmed.eq_ignore_ascii_case("mute") || trimmed.eq_ignore_ascii_case("none") {
            return Ok(Self::Mute);
        }
        if let Some(target) = trimmed
            .strip_prefix("exclusive:")
            .or_else(|| trimmed.strip_prefix("EXCLUSIVE:"))
        {
            let target = target.trim();
            validate_mic_target(target)?;
            return Ok(Self::Exclusive(target.to_string()));
        }
        Err(format!(
            "invalid mic policy '{raw}' (expected share, mute, or exclusive:TARGET)"
        ))
    }

    pub fn mode_code(&self) -> u8 {
        match self {
            Self::Share => 0,
            Self::Exclusive(_) => 1,
            Self::Mute => 2,
        }
    }

    pub fn target_str(&self) -> &str {
        match self {
            Self::Exclusive(t) => t.as_str(),
            Self::Share | Self::Mute => "",
        }
    }

    pub fn from_wire(mode: u8, target: &str) -> Result<Self, String> {
        match mode {
            0 => Ok(Self::Share),
            1 => {
                validate_mic_target(target)?;
                Ok(Self::Exclusive(target.to_string()))
            }
            2 => Ok(Self::Mute),
            other => Err(format!("unknown wire mic policy mode {other}")),
        }
    }
}

impl fmt::Display for MicPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Share => write!(f, "share"),
            Self::Exclusive(target) => write!(f, "exclusive:{target}"),
            Self::Mute => write!(f, "mute"),
        }
    }
}

/// Validates a VM identifier for wire transport and control commands.
pub fn validate_vm_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_VM_ID_LEN {
        return Err(format!(
            "vm_id length must be 1..={MAX_VM_ID_LEN} bytes (got {})",
            id.len()
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(format!(
            "vm_id '{id}' contains disallowed characters (allowed: [A-Za-z0-9-_.:])"
        ));
    }
    Ok(())
}

/// Validates a hardware microphone target identifier against control-char or property injection.
pub fn validate_mic_target(target: &str) -> Result<(), String> {
    if target.is_empty() || target.len() > MAX_MIC_TARGET_LEN {
        return Err(format!(
            "mic target length must be 1..={MAX_MIC_TARGET_LEN} bytes (got {})",
            target.len()
        ));
    }
    if !target.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/' | b'@')
    }) {
        return Err(format!(
            "mic target '{target}' contains disallowed characters"
        ));
    }
    Ok(())
}

/// Fixed-layout control message exchanged over the audio IPC `AF_UNIX` socket.
///
/// Serialized explicitly in little-endian to a fixed [`IPC_PACKET_SIZE`]-byte frame.
/// Layout:
/// - `0..4`:   `magic: u32`
/// - `4..6`:   `version: u16`
/// - `6..8`:   `msg_type: u16`
/// - `8..12`:  `status: i32`
/// - `12..16`: `flags: u32`
/// - `16..24`: `generation: u64`
/// - `24..32`: `old_generation: u64`
/// - `32..36`: `sample_rate: u32`
/// - `36..40`: `ring_bytes: u32`
/// - `40..44`: `period_bytes: u32`
/// - `44`:     `direction: u8`
/// - `45`:     `channels: u8`
/// - `46`:     `format: u8`
/// - `47`:     `ctrl_op: u8`
/// - `48`:     `mic_mode: u8`
/// - `49`:     `vm_id_len: u8`
/// - `50`:     `mic_target_len: u8`
/// - `51`:     `reserved: u8`
/// - `52..56`: reserved zeros
/// - `56..64`: `stream_id: u64` (per-open stream incarnation identifier)
/// - `64..128`: `vm_id: [u8; 64]`
/// - `128..256`: `mic_target: [u8; 128]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioIpcMsg {
    pub msg_type: u16,
    pub status: i32,
    pub flags: u32,
    pub generation: u64,
    pub old_generation: u64,
    pub stream_id: u64,
    pub sample_rate: u32,
    pub ring_bytes: u32,
    pub period_bytes: u32,
    pub direction: u8,
    pub channels: u8,
    pub format: u8,
    pub ctrl_op: u8,
    pub mic_mode: u8,
    pub vm_id: String,
    pub mic_target: String,
}

impl Default for AudioIpcMsg {
    fn default() -> Self {
        Self {
            msg_type: 0,
            status: STATUS_OK,
            flags: 0,
            generation: 0,
            old_generation: 0,
            stream_id: 0,
            sample_rate: 0,
            ring_bytes: 0,
            period_bytes: 0,
            direction: 0,
            channels: 0,
            format: 0,
            ctrl_op: 0,
            mic_mode: 0,
            vm_id: String::new(),
            mic_target: String::new(),
        }
    }
}

impl AudioIpcMsg {
    pub fn hello_req(vm_id: &str, generation: u64, policy: &MicPolicy) -> Result<Self, String> {
        validate_vm_id(vm_id)?;
        let flags = if generation == 0 {
            HELLO_FLAG_ALLOC_GEN
        } else {
            0
        };
        Ok(Self {
            msg_type: MSG_HELLO_REQ,
            flags,
            generation,
            mic_mode: policy.mode_code(),
            vm_id: vm_id.to_string(),
            mic_target: policy.target_str().to_string(),
            ..Self::default()
        })
    }

    pub fn rebind_req(
        vm_id: &str,
        old_generation: u64,
        new_generation: u64,
        policy: &MicPolicy,
    ) -> Result<Self, String> {
        validate_vm_id(vm_id)?;
        let flags = if new_generation == 0 {
            HELLO_FLAG_ALLOC_GEN
        } else {
            0
        };
        Ok(Self {
            msg_type: MSG_REBIND_REQ,
            flags,
            generation: new_generation,
            old_generation,
            mic_mode: policy.mode_code(),
            vm_id: vm_id.to_string(),
            mic_target: policy.target_str().to_string(),
            ..Self::default()
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_stream_req(
        vm_id: &str,
        generation: u64,
        direction: StreamDirection,
        sample_rate: u32,
        channels: u8,
        format: SampleFormat,
        ring_bytes: u32,
        period_bytes: u32,
        flags: u32,
    ) -> Result<Self, String> {
        validate_vm_id(vm_id)?;
        Ok(Self {
            msg_type: MSG_OPEN_STREAM_REQ,
            flags,
            generation,
            sample_rate,
            ring_bytes,
            period_bytes,
            direction: direction as u8,
            channels,
            format: format as u8,
            vm_id: vm_id.to_string(),
            ..Self::default()
        })
    }

    pub fn stream_ctrl(
        vm_id: &str,
        generation: u64,
        stream_id: u64,
        direction: StreamDirection,
        op: StreamCtrlOp,
    ) -> Result<Self, String> {
        validate_vm_id(vm_id)?;
        Ok(Self {
            msg_type: MSG_STREAM_CTRL,
            generation,
            stream_id,
            direction: direction as u8,
            ctrl_op: op as u8,
            vm_id: vm_id.to_string(),
            ..Self::default()
        })
    }

    pub fn mic_policy(&self) -> Result<MicPolicy, String> {
        MicPolicy::from_wire(self.mic_mode, &self.mic_target)
    }

    pub fn encode(&self) -> Result<[u8; IPC_PACKET_SIZE], String> {
        if self.vm_id.len() > MAX_VM_ID_LEN {
            return Err("vm_id exceeds wire limit".to_string());
        }
        if self.mic_target.len() > MAX_MIC_TARGET_LEN {
            return Err("mic_target exceeds wire limit".to_string());
        }
        let mut buf = [0u8; IPC_PACKET_SIZE];
        buf[0..4].copy_from_slice(&AUDIO_IPC_MAGIC.to_le_bytes());
        buf[4..6].copy_from_slice(&AUDIO_IPC_VERSION.to_le_bytes());
        buf[6..8].copy_from_slice(&self.msg_type.to_le_bytes());
        buf[8..12].copy_from_slice(&self.status.to_le_bytes());
        buf[12..16].copy_from_slice(&self.flags.to_le_bytes());
        buf[16..24].copy_from_slice(&self.generation.to_le_bytes());
        buf[24..32].copy_from_slice(&self.old_generation.to_le_bytes());
        buf[32..36].copy_from_slice(&self.sample_rate.to_le_bytes());
        buf[36..40].copy_from_slice(&self.ring_bytes.to_le_bytes());
        buf[40..44].copy_from_slice(&self.period_bytes.to_le_bytes());
        buf[44] = self.direction;
        buf[45] = self.channels;
        buf[46] = self.format;
        buf[47] = self.ctrl_op;
        buf[48] = self.mic_mode;
        buf[49] = self.vm_id.len() as u8;
        buf[50] = self.mic_target.len() as u8;
        buf[56..64].copy_from_slice(&self.stream_id.to_le_bytes());
        buf[64..64 + self.vm_id.len()].copy_from_slice(self.vm_id.as_bytes());
        buf[128..128 + self.mic_target.len()].copy_from_slice(self.mic_target.as_bytes());
        Ok(buf)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() != IPC_PACKET_SIZE {
            return Err(format!(
                "invalid audio IPC packet size {} (expected {IPC_PACKET_SIZE})",
                raw.len()
            ));
        }
        let magic = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        if magic != AUDIO_IPC_MAGIC {
            return Err(format!("invalid audio IPC magic {magic:#010x}"));
        }
        let version = u16::from_le_bytes(raw[4..6].try_into().unwrap());
        if version != AUDIO_IPC_VERSION {
            return Err(format!(
                "unsupported audio IPC version {version} (expected {AUDIO_IPC_VERSION})"
            ));
        }
        let vm_id_len = raw[49] as usize;
        let mic_target_len = raw[50] as usize;
        if vm_id_len > MAX_VM_ID_LEN {
            return Err(format!("wire vm_id_len {vm_id_len} exceeds {MAX_VM_ID_LEN}"));
        }
        if mic_target_len > MAX_MIC_TARGET_LEN {
            return Err(format!(
                "wire mic_target_len {mic_target_len} exceeds {MAX_MIC_TARGET_LEN}"
            ));
        }
        let vm_id = std::str::from_utf8(&raw[64..64 + vm_id_len])
            .map_err(|_| "wire vm_id is not valid UTF-8".to_string())?
            .to_string();
        if !vm_id.is_empty() {
            validate_vm_id(&vm_id)?;
        }
        let mic_target = std::str::from_utf8(&raw[128..128 + mic_target_len])
            .map_err(|_| "wire mic_target is not valid UTF-8".to_string())?
            .to_string();
        let mic_mode = raw[48];
        if mic_mode == 1 {
            validate_mic_target(&mic_target)?;
        }

        Ok(Self {
            msg_type: u16::from_le_bytes(raw[6..8].try_into().unwrap()),
            status: i32::from_le_bytes(raw[8..12].try_into().unwrap()),
            flags: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
            generation: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
            old_generation: u64::from_le_bytes(raw[24..32].try_into().unwrap()),
            stream_id: u64::from_le_bytes(raw[56..64].try_into().unwrap()),
            sample_rate: u32::from_le_bytes(raw[32..36].try_into().unwrap()),
            ring_bytes: u32::from_le_bytes(raw[36..40].try_into().unwrap()),
            period_bytes: u32::from_le_bytes(raw[40..44].try_into().unwrap()),
            direction: raw[44],
            channels: raw[45],
            format: raw[46],
            ctrl_op: raw[47],
            mic_mode,
            vm_id,
            mic_target,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_round_trip_stream_id_and_wire_validation() {
        let pol = MicPolicy::Exclusive("alsa_input.usb-mic-01".to_string());
        let mut msg = AudioIpcMsg::rebind_req("vm-mac-01", 3, 4, &pol).unwrap();
        msg.stream_id = 0x1234_5678_9ABC_DEF0;
        let bytes = msg.encode().unwrap();
        assert_eq!(bytes.len(), IPC_PACKET_SIZE);
        let dec = AudioIpcMsg::decode(&bytes).unwrap();
        assert_eq!(dec, msg);
        assert_eq!(dec.stream_id, 0x1234_5678_9ABC_DEF0);
        assert_eq!(dec.mic_policy().unwrap(), pol);

        // Corrupt magic rejected.
        let mut bad = bytes;
        bad[0] ^= 0xff;
        assert!(AudioIpcMsg::decode(&bad).is_err());

        // Wire vm_id with control chars / newline rejected on decode.
        let mut bad_id = bytes;
        bad_id[49] = 4;
        bad_id[64..68].copy_from_slice(b"vm\n1");
        assert!(AudioIpcMsg::decode(&bad_id).is_err());

        // Truncated packet rejected.
        assert!(AudioIpcMsg::decode(&bytes[..64]).is_err());
    }

    #[test]
    fn mic_policy_parsing_and_sanitization() {
        assert_eq!(MicPolicy::parse("share").unwrap(), MicPolicy::Share);
        assert_eq!(MicPolicy::parse("MUTE").unwrap(), MicPolicy::Mute);
        assert_eq!(
            MicPolicy::parse("exclusive:usb_mic:0").unwrap(),
            MicPolicy::Exclusive("usb_mic:0".to_string())
        );
        assert!(MicPolicy::parse("exclusive:").is_err());
        assert!(MicPolicy::parse("exclusive:bad\"quote").is_err());
        assert!(MicPolicy::parse("exclusive:bad{brace}").is_err());
        assert!(MicPolicy::parse("unknown").is_err());
    }
}
