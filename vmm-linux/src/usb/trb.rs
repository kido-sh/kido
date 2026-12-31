//! xHCI 1.1 Transfer Request Blocks (TRBs), Slot/Endpoint Contexts (32-byte, `CSZ=0`),
//! and Event Completion Codes.

/// Size in bytes of every xHCI TRB (Command, Transfer, and Event).
pub const TRB_SIZE: u64 = 16;

/// Size in bytes of each Slot/Endpoint/Input-Control Context when `HCCPARAMS1.CSZ == 0`.
pub const CTX_SIZE: u64 = 32;

/// Hard upper bound on TRBs traversed per doorbell kick to prevent infinite guest
/// Link-TRB cycle loops from hanging the host VMM.
pub const MAX_RING_TRBS_PER_STEP: usize = 1024;

// Transfer Ring TRB types (xHCI 1.1 Table 6-91)
pub const TRB_NORMAL: u8 = 1;
pub const TRB_SETUP_STAGE: u8 = 2;
pub const TRB_DATA_STAGE: u8 = 3;
pub const TRB_STATUS_STAGE: u8 = 4;
#[allow(dead_code)]
pub const TRB_ISOCH: u8 = 5;
pub const TRB_LINK: u8 = 6;
pub const TRB_EVENT_DATA: u8 = 7;
pub const TRB_NOOP_TRANSFER: u8 = 8;

// Command Ring TRB types
pub const TRB_CMD_ENABLE_SLOT: u8 = 9;
pub const TRB_CMD_DISABLE_SLOT: u8 = 10;
pub const TRB_CMD_ADDRESS_DEVICE: u8 = 11;
pub const TRB_CMD_CONFIGURE_ENDPOINT: u8 = 12;
pub const TRB_CMD_EVALUATE_CONTEXT: u8 = 13;
pub const TRB_CMD_RESET_ENDPOINT: u8 = 14;
pub const TRB_CMD_STOP_ENDPOINT: u8 = 15;
pub const TRB_CMD_SET_TR_DEQUEUE: u8 = 16;
pub const TRB_CMD_RESET_DEVICE: u8 = 17;
pub const TRB_CMD_FORCE_EVENT: u8 = 18;
#[allow(dead_code)]
pub const TRB_CMD_NEGOTIATE_BW: u8 = 19;
#[allow(dead_code)]
pub const TRB_CMD_SET_LATENCY_TOL: u8 = 20;
#[allow(dead_code)]
pub const TRB_CMD_GET_PORT_BW: u8 = 21;
#[allow(dead_code)]
pub const TRB_CMD_FORCE_HEADER: u8 = 22;
pub const TRB_CMD_NOOP: u8 = 23;

// Event Ring TRB types
pub const TRB_EVT_TRANSFER: u8 = 32;
pub const TRB_EVT_COMMAND_COMPLETION: u8 = 33;
pub const TRB_EVT_PORT_STATUS_CHANGE: u8 = 34;
pub const TRB_EVT_HOST_CONTROLLER: u8 = 37;

// Completion Codes (xHCI 1.1 Table 6-90)
pub const CC_SUCCESS: u8 = 1;
pub const CC_DATA_BUFFER_ERROR: u8 = 2;
pub const CC_BABBLE_DETECTED: u8 = 3;
pub const CC_USB_TRANSACTION_ERROR: u8 = 4;
pub const CC_TRB_ERROR: u8 = 5;
pub const CC_STALL_ERROR: u8 = 6;
pub const CC_NO_SLOTS_AVAILABLE: u8 = 9;
pub const CC_SLOT_NOT_ENABLED: u8 = 11;
pub const CC_ENDPOINT_NOT_ENABLED: u8 = 12;
pub const CC_SHORT_PACKET: u8 = 13;
pub const CC_PARAMETER_ERROR: u8 = 17;
pub const CC_CONTEXT_STATE_ERROR: u8 = 19;
pub const CC_EVENT_RING_FULL_ERROR: u8 = 21;
pub const CC_COMMAND_RING_STOPPED: u8 = 24;
pub const CC_COMMAND_ABORTED: u8 = 25;
#[allow(dead_code)]
pub const CC_STOPPED: u8 = 26;
pub const CC_STOPPED_LENGTH_INVALID: u8 = 27;

// Slot States (xHCI 1.1 Table 6-7)
pub const SLOT_STATE_DISABLED: u32 = 0;
pub const SLOT_STATE_DEFAULT: u32 = 1;
pub const SLOT_STATE_ADDRESSED: u32 = 2;
pub const SLOT_STATE_CONFIGURED: u32 = 3;

// Endpoint States (xHCI 1.1 Table 6-9)
pub const EP_STATE_DISABLED: u32 = 0;
pub const EP_STATE_RUNNING: u32 = 1;
pub const EP_STATE_HALTED: u32 = 2;
pub const EP_STATE_STOPPED: u32 = 3;

// Endpoint Types (xHCI 1.1 Table 6-9)
pub const EP_TYPE_ISOCH_OUT: u8 = 1;
pub const EP_TYPE_BULK_OUT: u8 = 2;
pub const EP_TYPE_INTR_OUT: u8 = 3;
pub const EP_TYPE_CONTROL: u8 = 4;
pub const EP_TYPE_ISOCH_IN: u8 = 5;
pub const EP_TYPE_BULK_IN: u8 = 6;
pub const EP_TYPE_INTR_IN: u8 = 7;

// Control word flags
pub const TRB_CTRL_CYCLE: u32 = 1 << 0;
pub const TRB_CTRL_TOGGLE_CYCLE: u32 = 1 << 1;
pub const TRB_CTRL_ISP: u32 = 1 << 2;
pub const TRB_CTRL_ED: u32 = 1 << 2;
pub const TRB_CTRL_CHAIN: u32 = 1 << 4;
pub const TRB_CTRL_IOC: u32 = 1 << 5;
pub const TRB_CTRL_IDT: u32 = 1 << 6;
pub const TRB_CTRL_BSR: u32 = 1 << 9;
pub const TRB_CTRL_DECONFIGURE: u32 = 1 << 9;
pub const TRB_CTRL_TSP: u32 = 1 << 9;
#[allow(dead_code)]
pub const TRB_CTRL_DIR_IN: u32 = 1 << 16;

/// Decoded 16-byte xHCI TRB.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Trb {
    pub param: u64,
    pub status: u32,
    pub control: u32,
}

impl Trb {
    #[allow(dead_code)]
    #[inline]
    pub fn from_bytes(raw: &[u8; 16]) -> Self {
        Self {
            param: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            status: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            control: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
        }
    }

    #[inline]
    pub fn to_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.param.to_le_bytes());
        out[8..12].copy_from_slice(&self.status.to_le_bytes());
        out[12..16].copy_from_slice(&self.control.to_le_bytes());
        out
    }

    #[allow(dead_code)]
    #[inline]
    pub fn cycle(&self) -> bool {
        (self.control & TRB_CTRL_CYCLE) != 0
    }

    #[inline]
    pub fn trb_type(&self) -> u8 {
        ((self.control >> 10) & 0x3f) as u8
    }

    #[inline]
    pub fn slot_id(&self) -> u8 {
        ((self.control >> 24) & 0xff) as u8
    }

    #[inline]
    pub fn ep_id(&self) -> u8 {
        ((self.control >> 16) & 0x1f) as u8
    }

    #[inline]
    pub fn toggle_cycle(&self) -> bool {
        (self.control & TRB_CTRL_TOGGLE_CYCLE) != 0
    }

    #[inline]
    pub fn isp(&self) -> bool {
        (self.control & TRB_CTRL_ISP) != 0
    }

    #[inline]
    pub fn chain(&self) -> bool {
        (self.control & TRB_CTRL_CHAIN) != 0
    }

    #[inline]
    pub fn ioc(&self) -> bool {
        (self.control & TRB_CTRL_IOC) != 0
    }

    #[inline]
    pub fn idt(&self) -> bool {
        (self.control & TRB_CTRL_IDT) != 0
    }

    #[inline]
    pub fn bsr(&self) -> bool {
        (self.control & TRB_CTRL_BSR) != 0
    }

    #[inline]
    pub fn deconfigure(&self) -> bool {
        (self.control & TRB_CTRL_DECONFIGURE) != 0
    }

    #[inline]
    pub fn tsp(&self) -> bool {
        (self.control & TRB_CTRL_TSP) != 0
    }

    #[allow(dead_code)]
    #[inline]
    pub fn dir_in(&self) -> bool {
        (self.control & TRB_CTRL_DIR_IN) != 0
    }

    #[inline]
    pub fn transfer_len(&self) -> u32 {
        self.status & 0x1_ffff
    }

    #[inline]
    pub fn interrupter_target(&self) -> usize {
        ((self.status >> 22) & 0x3ff) as usize
    }

    /// Constructs a Command Completion Event TRB (cycle bit filled by event ring poster).
    #[inline]
    pub fn command_completion(cmd_trb_ptr: u64, cc: u8, slot_id: u8) -> Self {
        Self {
            param: cmd_trb_ptr & !0x0f,
            status: (cc as u32) << 24,
            control: ((TRB_EVT_COMMAND_COMPLETION as u32) << 10) | ((slot_id as u32) << 24),
        }
    }

    /// Constructs a Port Status Change Event TRB for a 1-based `port_id`.
    #[inline]
    pub fn port_status_change(port_id: u8) -> Self {
        Self {
            param: (port_id as u64) << 24,
            status: (CC_SUCCESS as u32) << 24,
            control: (TRB_EVT_PORT_STATUS_CHANGE as u32) << 10,
        }
    }

    /// Constructs a Host Controller Event TRB (e.g. `CC_EVENT_RING_FULL_ERROR`).
    #[inline]
    pub fn host_controller_event(cc: u8) -> Self {
        Self {
            param: 0,
            status: (cc as u32) << 24,
            control: (TRB_EVT_HOST_CONTROLLER as u32) << 10,
        }
    }

    /// Constructs a Transfer Event TRB.
    #[inline]
    pub fn transfer_event(
        ptr_or_data: u64,
        transfer_len: u32,
        cc: u8,
        slot_id: u8,
        ep_id: u8,
        event_data: bool,
    ) -> Self {
        let mut control = ((TRB_EVT_TRANSFER as u32) << 10)
            | (((ep_id & 0x1f) as u32) << 16)
            | ((slot_id as u32) << 24);
        if event_data {
            control |= TRB_CTRL_ED;
        }
        Self {
            param: ptr_or_data,
            status: ((cc as u32) << 24) | (transfer_len & 0x00ff_ffff),
            control,
        }
    }
}

/// 32-byte xHCI Input Control Context (`[u32; 8]`).
#[derive(Debug, Clone, Copy, Default)]
pub struct InputControlContext {
    pub drop_flags: u32,
    pub add_flags: u32,
}

impl InputControlContext {
    pub fn from_bytes(raw: &[u8; 32]) -> Self {
        Self {
            drop_flags: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            add_flags: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
        }
    }
}

/// 32-byte xHCI Slot Context (`CSZ = 0`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SlotContext {
    pub dw: [u32; 8],
}

impl SlotContext {
    pub fn from_bytes(raw: &[u8; 32]) -> Self {
        let mut dw = [0u32; 8];
        for (i, word) in dw.iter_mut().enumerate() {
            *word = u32::from_le_bytes(raw[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        Self { dw }
    }

    pub fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, word) in self.dw.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    #[inline]
    pub fn root_hub_port_num(&self) -> u8 {
        ((self.dw[1] >> 16) & 0xff) as u8
    }

    #[inline]
    pub fn context_entries(&self) -> u8 {
        ((self.dw[0] >> 27) & 0x1f) as u8
    }

    #[inline]
    pub fn set_context_entries(&mut self, entries: u8) {
        self.dw[0] = (self.dw[0] & !(0x1f << 27)) | (((entries & 0x1f) as u32) << 27);
    }

    #[inline]
    pub fn interrupter_target(&self) -> usize {
        ((self.dw[2] >> 22) & 0x3ff) as usize
    }

    #[inline]
    pub fn set_interrupter_target(&mut self, target: u16) {
        self.dw[2] = (self.dw[2] & !(0x3ff << 22)) | (((target & 0x3ff) as u32) << 22);
    }

    #[inline]
    pub fn set_max_exit_latency(&mut self, latency: u16) {
        self.dw[1] = (self.dw[1] & !0xffff) | (latency as u32);
    }

    #[inline]
    pub fn max_exit_latency(&self) -> u16 {
        (self.dw[1] & 0xffff) as u16
    }

    #[inline]
    pub fn set_usb_address(&mut self, addr: u8) {
        self.dw[3] = (self.dw[3] & !0xff) | (addr as u32);
    }

    #[allow(dead_code)]
    #[inline]
    pub fn slot_state(&self) -> u32 {
        (self.dw[3] >> 27) & 0x1f
    }

    #[inline]
    pub fn set_slot_state(&mut self, state: u32) {
        self.dw[3] = (self.dw[3] & !(0x1f << 27)) | ((state & 0x1f) << 27);
    }
}

/// 32-byte xHCI Endpoint Context (`CSZ = 0`).
#[derive(Debug, Clone, Copy, Default)]
pub struct EndpointContext {
    pub dw: [u32; 8],
}

impl EndpointContext {
    pub fn from_bytes(raw: &[u8; 32]) -> Self {
        let mut dw = [0u32; 8];
        for (i, word) in dw.iter_mut().enumerate() {
            *word = u32::from_le_bytes(raw[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        Self { dw }
    }

    pub fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, word) in self.dw.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    #[allow(dead_code)]
    #[inline]
    pub fn ep_state(&self) -> u32 {
        self.dw[0] & 0x7
    }

    #[inline]
    pub fn set_ep_state(&mut self, state: u32) {
        self.dw[0] = (self.dw[0] & !0x7) | (state & 0x7);
    }

    #[inline]
    pub fn ep_type(&self) -> u8 {
        ((self.dw[1] >> 3) & 0x7) as u8
    }

    #[inline]
    pub fn max_packet_size(&self) -> u16 {
        ((self.dw[1] >> 16) & 0xffff) as u16
    }

    #[inline]
    pub fn set_max_packet_size(&mut self, mps: u16) {
        self.dw[1] = (self.dw[1] & 0x0000_ffff) | ((mps as u32) << 16);
    }

    #[inline]
    pub fn tr_dequeue_ptr(&self) -> u64 {
        let lo = (self.dw[2] & !0x0f) as u64;
        let hi = (self.dw[3] as u64) << 32;
        hi | lo
    }

    #[inline]
    pub fn dcs(&self) -> bool {
        (self.dw[2] & 1) != 0
    }

    #[inline]
    pub fn set_tr_dequeue(&mut self, ptr: u64, dcs: bool) {
        self.dw[2] = ((ptr as u32) & !0x0f) | u32::from(dcs);
        self.dw[3] = (ptr >> 32) as u32;
    }

    #[inline]
    pub fn avg_trb_len(&self) -> u16 {
        (self.dw[4] & 0xffff) as u16
    }

    #[inline]
    pub fn set_avg_trb_len(&mut self, len: u16) {
        self.dw[4] = (self.dw[4] & 0xffff_0000) | (len as u32);
    }
}

/// Maps an xHCI Device Context Index (`ep_id` in `1..=31`) to `(usb_ep_addr, is_in)`.
#[inline]
pub fn dci_to_usb_ep(dci: u8) -> (u8, bool) {
    if dci <= 1 {
        return (0, false);
    }
    let ep_num = dci >> 1;
    let is_in = (dci & 1) != 0;
    let addr = if is_in { 0x80 | ep_num } else { ep_num };
    (addr, is_in)
}
