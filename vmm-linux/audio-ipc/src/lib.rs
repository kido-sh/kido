//! Shared wire protocol, size-sealed shared-memory SPSC rings, and Unix socket
//! transport for multi-VM audio routing between `kido-vmm` and `kido-audio-worker`.
//!
//! Zero external dependencies beyond `libc` so `kido-vmm` never links desktop or
//! audio shared libraries.

pub mod protocol;
pub mod ring;
pub mod transport;

pub use protocol::{
    AudioIpcMsg, MicPolicy, SampleFormat, StreamCtrlOp, StreamDirection, AUDIO_IPC_MAGIC,
    AUDIO_IPC_VERSION, HELLO_FLAG_ALLOC_GEN, IPC_PACKET_SIZE, MAX_MIC_TARGET_LEN, MAX_VM_ID_LEN,
    MSG_BYE, MSG_HELLO_REQ, MSG_HELLO_RESP, MSG_OPEN_STREAM_REQ, MSG_OPEN_STREAM_RESP, MSG_PING,
    MSG_PONG, MSG_REBIND_REQ, MSG_REBIND_RESP, MSG_STREAM_CTRL, MSG_STREAM_CTRL_RESP,
    STATUS_BAD_FD, STATUS_BAD_MSG, STATUS_INTERNAL, STATUS_LIMIT_EXCEEDED, STATUS_MIC_BUSY,
    STATUS_NO_STREAM, STATUS_OK, STATUS_STALE_GENERATION, STATUS_UNSUPPORTED,
    STREAM_FLAG_HAS_EVENTFD, STREAM_FLAG_PREROLL_SILENCE,
};
pub use ring::{
    create_sealed_capture_ring, create_sealed_playback_ring, validate_ring_capacity,
    validate_sealed_memfd, ExpectedRingMeta, RingConfig, RingConsumer, RingMeta, RingProducer,
    WakeupFd, AUDIO_RING_MAGIC, DEFAULT_RING_BYTES, MAX_RING_BYTES, MIN_RING_BYTES,
    RING_FLAG_ACTIVE, RING_FLAG_MUTED, RING_FLAG_PEER_CLOSED, RING_FLAG_REBINDING,
    RING_HEADER_SIZE,
};
pub use transport::{
    default_ctl_socket_path, default_ipc_socket_path, default_runtime_dir,
    ensure_private_socket_dir, prepare_secure_socket_path, record_socket_inode,
    unlink_if_same_inode, verify_same_uid, AudioIpcConn, AudioIpcListener, BoundSocketIdentity,
    SocketLockGuard, MAX_IPC_FDS, MAX_IPC_PACKET_BYTES,
};
