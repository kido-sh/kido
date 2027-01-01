//! Clean-room Standard xHCI 1.1 PCIe USB Host Controller (`0x0c0330`).
//!
//! Layout satisfies Apple `AppleUSBXHCIPCI` / `AppleUSBXHCI` and Linux `xhci_hcd`:
//! - 64 KiB BAR0 (16 KiB page aligned), 32 KiB MSI-X BAR1 (via `PciBus` + `MsixState`)
//! - `HCIVERSION = 0x0110`, `MaxSlots = 16`, `MaxIntrs = 4` (`>= 3`), `MaxPorts = 8` (4 USB2 + 4 USB3)
//! - `PAGESIZE = 0x1` (4 KiB, single power-of-two bit), `AC64 = 1`, `CSZ = 0` (32-byte contexts)
//! - xHCI Extended Capabilities (`XECP @ 0x0800`): USB 2.0 (ports 1..4) and USB 3.0 (ports 5..8)

use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::JoinHandle;
use std::time::Instant;

use crate::irq::IrqLine;
use crate::memory::GuestMemory;
use crate::pci::PciMmioDevice;
use crate::pci_msi::MsixState;

use super::device::{SetupPacket, UsbDevice, UsbEndpointKind, UsbTransferResult};
use super::trb::{
    dci_to_usb_ep, EndpointContext, InputControlContext, SlotContext, Trb, CC_BABBLE_DETECTED,
    CC_COMMAND_ABORTED, CC_COMMAND_RING_STOPPED, CC_CONTEXT_STATE_ERROR, CC_DATA_BUFFER_ERROR,
    CC_ENDPOINT_NOT_ENABLED, CC_EVENT_RING_FULL_ERROR, CC_NO_SLOTS_AVAILABLE, CC_PARAMETER_ERROR,
    CC_SHORT_PACKET, CC_SLOT_NOT_ENABLED, CC_STALL_ERROR, CC_STOPPED_LENGTH_INVALID, CC_SUCCESS,
    CC_TRB_ERROR, CC_USB_TRANSACTION_ERROR, CTX_SIZE, EP_STATE_DISABLED, EP_STATE_HALTED,
    EP_STATE_RUNNING, EP_STATE_STOPPED, EP_TYPE_BULK_IN, EP_TYPE_BULK_OUT, EP_TYPE_CONTROL,
    EP_TYPE_INTR_IN, EP_TYPE_INTR_OUT, EP_TYPE_ISOCH_IN, EP_TYPE_ISOCH_OUT,
    MAX_RING_TRBS_PER_STEP, SLOT_STATE_ADDRESSED, SLOT_STATE_CONFIGURED, SLOT_STATE_DEFAULT,
    SLOT_STATE_DISABLED, TRB_CMD_ADDRESS_DEVICE, TRB_CMD_CONFIGURE_ENDPOINT, TRB_CMD_DISABLE_SLOT,
    TRB_CMD_ENABLE_SLOT, TRB_CMD_EVALUATE_CONTEXT, TRB_CMD_FORCE_EVENT, TRB_CMD_NOOP,
    TRB_CMD_RESET_DEVICE, TRB_CMD_RESET_ENDPOINT, TRB_CMD_SET_TR_DEQUEUE, TRB_CMD_STOP_ENDPOINT,
    TRB_CTRL_CYCLE, TRB_DATA_STAGE, TRB_EVENT_DATA, TRB_LINK, TRB_NOOP_TRANSFER, TRB_NORMAL,
    TRB_SETUP_STAGE, TRB_SIZE, TRB_STATUS_STAGE,
};

// Standard non-quirk PCIe xHCI identity (QEMU/RedHat clean PCIe xHCI, zero vendor firmware quirks)
pub const PCI_VENDOR_XHCI: u16 = 0x1b36;
pub const PCI_DEVICE_XHCI: u16 = 0x000d;
pub const PCI_CLASS_XHCI: u32 = 0x0c0330;
pub const PCI_REV_XHCI: u8 = 0x01;

// xHCI PCI config space registers (xHCI 1.1 Section 5.2)
pub const XHCI_PCI_REG_SBRN: usize = 0x60;
pub const XHCI_PCI_REG_FLADJ: usize = 0x61;
pub const XHCI_SBRN_USB31: u8 = 0x31;
pub const XHCI_FLADJ_DEFAULT: u8 = 0x20;

// BAR0 register map (64 KiB total, 16 KiB page aligned)
pub const XHCI_BAR0_SIZE: u64 = 0x1_0000;
pub const XHCI_CAPLENGTH: u32 = 0x40;
pub const XHCI_HCIVERSION: u32 = 0x0110;
pub const XHCI_MAX_SLOTS: usize = 16;
pub const XHCI_MAX_INTRS: usize = 4;
pub const XHCI_USB2_PORTS: usize = 4;
pub const XHCI_USB3_PORTS: usize = 4;
pub const XHCI_MAX_PORTS: usize = XHCI_USB2_PORTS + XHCI_USB3_PORTS;

pub const XHCI_OP_BASE: u64 = XHCI_CAPLENGTH as u64;
pub const XHCI_PORT_BASE: u64 = XHCI_OP_BASE + 0x400;
pub const XHCI_XECP_BASE: u64 = 0x0800;
pub const XHCI_RTS_BASE: u64 = 0x1000;
pub const XHCI_DB_BASE: u64 = 0x2000;

pub const XHCI_PAGESIZE_4K: u32 = 0x0000_0001;

// Operational register offsets relative to XHCI_OP_BASE
pub const OP_USBCMD: u64 = 0x00;
pub const OP_USBSTS: u64 = 0x04;
pub const OP_PAGESIZE: u64 = 0x08;
pub const OP_DNCTRL: u64 = 0x14;
pub const OP_CRCR_LO: u64 = 0x18;
pub const OP_CRCR_HI: u64 = 0x1c;
pub const OP_DCBAAP_LO: u64 = 0x30;
pub const OP_DCBAAP_HI: u64 = 0x34;
pub const OP_CONFIG: u64 = 0x38;

// USBCMD bits
pub const USBCMD_RS: u32 = 1 << 0;
pub const USBCMD_HCRST: u32 = 1 << 1;
pub const USBCMD_INTE: u32 = 1 << 2;
const USBCMD_RW_MASK: u32 = (1 << 0) | (1 << 2) | (1 << 3) | (1 << 10) | (1 << 11);

// USBSTS bits
pub const USBSTS_HCH: u32 = 1 << 0;
pub const USBSTS_HSE: u32 = 1 << 2;
pub const USBSTS_EINT: u32 = 1 << 3;
pub const USBSTS_PCD: u32 = 1 << 4;
const USBSTS_W1C_MASK: u32 = USBSTS_HSE | USBSTS_EINT | USBSTS_PCD;

// CRCR bits
pub const CRCR_RCS: u64 = 1 << 0;
pub const CRCR_CS: u64 = 1 << 1;
pub const CRCR_CA: u64 = 1 << 2;
pub const CRCR_CRR: u64 = 1 << 3;

// PORTSC bits
pub const PORTSC_CCS: u32 = 1 << 0;
pub const PORTSC_PED: u32 = 1 << 1;
pub const PORTSC_PR: u32 = 1 << 4;
pub const PORTSC_PLS_SHIFT: u32 = 5;
pub const PORTSC_PLS_MASK: u32 = 0xf << PORTSC_PLS_SHIFT;
pub const PORTSC_PP: u32 = 1 << 9;
pub const PORTSC_SPEED_SHIFT: u32 = 10;
pub const PORTSC_SPEED_MASK: u32 = 0xf << PORTSC_SPEED_SHIFT;
pub const PORTSC_PIC_MASK: u32 = 0x3 << 14;
pub const PORTSC_LWS: u32 = 1 << 16;
pub const PORTSC_CSC: u32 = 1 << 17;
pub const PORTSC_PEC: u32 = 1 << 18;
pub const PORTSC_WRC: u32 = 1 << 19;
pub const PORTSC_OCC: u32 = 1 << 20;
pub const PORTSC_PRC: u32 = 1 << 21;
pub const PORTSC_PLC: u32 = 1 << 22;
pub const PORTSC_CEC: u32 = 1 << 23;
pub const PORTSC_WAKE_MASK: u32 = 0x7 << 25;
pub const PORTSC_WPR: u32 = 1 << 31;
const PORTSC_W1C_MASK: u32 = PORTSC_CSC
    | PORTSC_PEC
    | PORTSC_WRC
    | PORTSC_OCC
    | PORTSC_PRC
    | PORTSC_PLC
    | PORTSC_CEC;

const PLS_U0: u32 = 0;
const PLS_RXDETECT: u32 = 5;
const PLS_POLLING: u32 = 7;

// Interrupter register bits
pub const IMAN_IP: u32 = 1 << 0;
pub const IMAN_IE: u32 = 1 << 1;
pub const ERDP_EHB: u64 = 1 << 3;
const IMOD_DEFAULT: u32 = 4000;

const MAX_TD_TRANSFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_ERST_ENTRIES: usize = 16;

#[derive(Default)]
struct IrqActions {
    msix_vectors: Vec<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchTrb {
    Trb(u64, Trb),
    Empty,
    BudgetExhausted,
    BadAddress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotLifecycleState {
    Disabled,
    Default,
    Addressed,
    Configured,
}

struct InterrupterState {
    iman: u32,
    imod: u32,
    erstsz: u32,
    erstba: u64,
    erdp: u64,
    ehb: bool,
    /// Latched on a 32-bit `ERDP_LO` write with `EHB=1`; executed when `ERDP_HI` completes.
    erdp_ehb_clear_pending: bool,
    /// True once the reserved final Event Ring slot holds `CC_EVENT_RING_FULL_ERROR`.
    ring_full: bool,
    seg_idx: u32,
    enqueue_idx: u32,
    seg_base: u64,
    seg_size: u32,
    pcs: bool,
}

impl Default for InterrupterState {
    fn default() -> Self {
        Self {
            iman: 0,
            imod: IMOD_DEFAULT,
            erstsz: 0,
            erstba: 0,
            erdp: 0,
            ehb: false,
            erdp_ehb_clear_pending: false,
            ring_full: false,
            seg_idx: 0,
            enqueue_idx: 0,
            seg_base: 0,
            seg_size: 0,
            pcs: true,
        }
    }
}

impl InterrupterState {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn read_segment_entry(&self, mem: &GuestMemory, seg_idx: u32) -> Option<(u64, u32)> {
        if self.erstsz == 0 || self.erstba == 0 {
            return None;
        }
        let max_segs = (self.erstsz as usize).min(MAX_ERST_ENTRIES) as u32;
        if seg_idx >= max_segs {
            return None;
        }
        let entry_gpa = self.erstba.checked_add((seg_idx as u64) * 16)?;
        let mut raw = [0u8; 16];
        mem.read_slice(entry_gpa, &mut raw).ok()?;
        let base = u64::from_le_bytes(raw[0..8].try_into().unwrap()) & !0x3f;
        let size = u32::from_le_bytes(raw[8..12].try_into().unwrap()) & 0xffff;
        if base == 0 || size == 0 {
            return None;
        }
        Some((base, size))
    }

    fn load_segment(&mut self, mem: &GuestMemory, seg_idx: u32) -> bool {
        let Some((base, size)) = self.read_segment_entry(mem, seg_idx) else {
            return false;
        };
        self.seg_idx = seg_idx;
        self.seg_base = base;
        self.seg_size = size;
        true
    }

    fn current_enqueue_gpa(&self) -> Option<u64> {
        self.seg_base
            .checked_add((self.enqueue_idx as u64).checked_mul(TRB_SIZE)?)
    }

    fn next_enqueue_gpa(&self, mem: &GuestMemory) -> Option<u64> {
        if self.seg_size == 0 {
            return None;
        }
        let next_idx = self.enqueue_idx + 1;
        if next_idx < self.seg_size {
            self.seg_base
                .checked_add((next_idx as u64).checked_mul(TRB_SIZE)?)
        } else {
            let max_segs = (self.erstsz as usize).min(MAX_ERST_ENTRIES) as u32;
            let next_seg = if max_segs > 0 {
                (self.seg_idx + 1) % max_segs
            } else {
                0
            };
            if next_seg == self.seg_idx {
                Some(self.seg_base)
            } else {
                self.read_segment_entry(mem, next_seg).map(|(b, _)| b)
            }
        }
    }

    fn has_unread_events(&self) -> bool {
        if self.seg_size == 0 {
            return false;
        }
        if self.ring_full {
            return true;
        }
        let Some(enq) = self.current_enqueue_gpa() else {
            return false;
        };
        (self.erdp & !0x0f) != enq
    }
}

struct PortState {
    is_usb3: bool,
    portsc: u32,
    portpmsc: u32,
    portli: u32,
    porthlpmc: u32,
    /// Monotonic generation bumped on every device attach/detach on this port.
    attach_gen: u64,
    /// Monotonic generation bumped on attach, detach, port reset (`PORTSC.PR`/`WPR`), and HCRST.
    port_gen: u64,
    device: Option<Box<dyn UsbDevice>>,
}

impl PortState {
    fn new(is_usb3: bool) -> Self {
        let mut p = Self {
            is_usb3,
            portsc: 0,
            portpmsc: 0,
            portli: 0,
            porthlpmc: 0,
            attach_gen: 1,
            port_gen: 1,
            device: None,
        };
        p.reset_registers();
        p
    }

    fn bump_port_gen(&mut self) {
        self.port_gen = self.port_gen.wrapping_add(1).max(1);
    }

    fn bump_attach_gen(&mut self) {
        self.attach_gen = self.attach_gen.wrapping_add(1).max(1);
        self.bump_port_gen();
    }

    fn reset_registers(&mut self) {
        self.portpmsc = 0;
        self.portli = 0;
        self.porthlpmc = 0;
        self.bump_port_gen();
        if let Some(ref mut dev) = self.device {
            dev.reset();
            let speed = dev.speed().psi() << PORTSC_SPEED_SHIFT;
            if self.is_usb3 {
                self.portsc =
                    PORTSC_CCS | PORTSC_PED | (PLS_U0 << PORTSC_PLS_SHIFT) | PORTSC_PP | speed | PORTSC_CSC;
            } else {
                self.portsc =
                    PORTSC_CCS | (PLS_POLLING << PORTSC_PLS_SHIFT) | PORTSC_PP | speed | PORTSC_CSC;
            }
        } else {
            self.portsc = (PLS_RXDETECT << PORTSC_PLS_SHIFT) | PORTSC_PP;
        }
    }
}

#[derive(Clone, Default)]
struct EndpointState {
    enabled: bool,
    ep_state: u32,
    ep_type: u8,
    max_packet_size: u16,
    tr_dequeue_ptr: u64,
    dcs: bool,
    /// True while a guest TD is parked on this transfer ring awaiting completion or Stop Endpoint.
    has_parked_td: bool,
    /// Monotonic token for the currently parked async backend URB (if any).
    pending_td_token: Option<u64>,
}

impl EndpointState {
    #[inline]
    fn clear_parked(&mut self) {
        self.has_parked_td = false;
        self.pending_td_token = None;
    }
}

struct SlotState {
    enabled: bool,
    lifecycle: SlotLifecycleState,
    port_num: u8, // 1-based root hub port
    port_attach_gen: u64,
    port_gen: u64,
    usb_address: u8,
    dev_ctx_ptr: u64,
    interrupter_target: usize,
    endpoints: [EndpointState; 32], // indexed by DCI 1..=31
}

impl Default for SlotState {
    fn default() -> Self {
        Self {
            enabled: false,
            lifecycle: SlotLifecycleState::Disabled,
            port_num: 0,
            port_attach_gen: 0,
            port_gen: 0,
            usb_address: 0,
            dev_ctx_ptr: 0,
            interrupter_target: 0,
            endpoints: std::array::from_fn(|_| EndpointState::default()),
        }
    }
}

impl SlotState {
    fn reset(&mut self) {
        *self = Self::default();
    }
}

struct XhciState {
    usbcmd: u32,
    usbsts: u32,
    dnctrl: u32,
    crcr_raw: u64,
    cmd_ring_ptr: u64,
    cmd_ring_pcs: bool,
    cmd_ring_running: bool,
    dcbaap: u64,
    config: u32,
    next_td_token: u64,
    intrs: [InterrupterState; XHCI_MAX_INTRS],
    ports: [PortState; XHCI_MAX_PORTS],
    slots: [SlotState; XHCI_MAX_SLOTS + 1], // 1-based slot IDs 1..=XHCI_MAX_SLOTS
}

impl XhciState {
    fn new() -> Self {
        Self {
            usbcmd: 0,
            usbsts: USBSTS_HCH,
            dnctrl: 0,
            crcr_raw: 0,
            cmd_ring_ptr: 0,
            cmd_ring_pcs: false,
            cmd_ring_running: false,
            dcbaap: 0,
            config: 0,
            next_td_token: 1,
            intrs: std::array::from_fn(|_| InterrupterState::default()),
            ports: std::array::from_fn(|i| PortState::new(i >= XHCI_USB2_PORTS)),
            slots: std::array::from_fn(|_| SlotState::default()),
        }
    }

    fn alloc_td_token(&mut self) -> u64 {
        let tok = self.next_td_token;
        self.next_td_token = self.next_td_token.wrapping_add(1).max(1);
        tok
    }

    fn reset(&mut self) {
        self.usbcmd = 0;
        self.usbsts = USBSTS_HCH;
        self.dnctrl = 0;
        self.crcr_raw = 0;
        self.cmd_ring_ptr = 0;
        self.cmd_ring_pcs = false;
        self.cmd_ring_running = false;
        self.dcbaap = 0;
        self.config = 0;
        for intr in &mut self.intrs {
            intr.reset();
        }
        for slot in &mut self.slots {
            slot.reset();
        }
        for port in &mut self.ports {
            if let Some(ref mut dev) = port.device {
                dev.cancel_all();
            }
            port.reset_registers();
        }
    }

    fn slot_port_is_live(&self, sid: usize) -> bool {
        let slot = &self.slots[sid];
        let port_num = slot.port_num;
        if port_num == 0 || (port_num as usize) > XHCI_MAX_PORTS {
            return false;
        }
        let port = &self.ports[(port_num - 1) as usize];
        port.device.is_some()
            && port.attach_gen == slot.port_attach_gen
            && port.port_gen == slot.port_gen
    }

    fn cancel_slot_endpoint(&mut self, sid: usize, dci: usize) {
        self.slots[sid].endpoints[dci].clear_parked();
        if self.slot_port_is_live(sid) {
            let port_num = self.slots[sid].port_num;
            let (ep_addr, _) = dci_to_usb_ep(dci as u8);
            if let Some(ref mut dev) = self.ports[(port_num - 1) as usize].device {
                dev.cancel_endpoint(ep_addr);
            }
        }
    }

    fn cancel_slot_all(&mut self, sid: usize) {
        for ep in &mut self.slots[sid].endpoints[1..32] {
            ep.clear_parked();
        }
        if self.slot_port_is_live(sid) {
            let port_num = self.slots[sid].port_num;
            if let Some(ref mut dev) = self.ports[(port_num - 1) as usize].device {
                dev.cancel_all();
            }
        }
    }

    fn running(&self) -> bool {
        (self.usbcmd & USBCMD_RS) != 0
    }

    fn max_slots_en(&self) -> usize {
        ((self.config & 0xff) as usize).min(XHCI_MAX_SLOTS)
    }

    fn any_irq_pending(&self) -> bool {
        if (self.usbcmd & USBCMD_INTE) == 0 {
            return false;
        }
        self.intrs
            .iter()
            .any(|i| (i.iman & (IMAN_IP | IMAN_IE)) == (IMAN_IP | IMAN_IE))
    }

    fn sync_intx_locked(&self, irq_line: &IrqLine, msix_enabled: bool, intx_disabled: bool) {
        let level = !msix_enabled && !intx_disabled && self.any_irq_pending();
        irq_line.set_level(level);
    }

    #[allow(clippy::too_many_arguments)]
    fn post_event(
        &mut self,
        mem: &GuestMemory,
        irq_line: &IrqLine,
        bme: bool,
        intr_idx: usize,
        mut trb: Trb,
        msix_enabled: bool,
        intx_disabled: bool,
        actions: &mut IrqActions,
    ) {
        if !bme {
            return;
        }
        let idx = if intr_idx < XHCI_MAX_INTRS {
            intr_idx
        } else {
            0
        };
        let intr = &mut self.intrs[idx];
        if intr.seg_size == 0 && !intr.load_segment(mem, 0) {
            return;
        }
        if intr.ring_full {
            return;
        }
        let Some(dst_gpa) = intr.current_enqueue_gpa() else {
            return;
        };
        let Some(ctrl_gpa) = dst_gpa.checked_add(12) else {
            return;
        };

        // Per xHCI 1.1 Sec 4.9.4: reserve the final slot before wrapping into ERDP for an
        // Event Ring Full Error (CC = 21) so unread events are never overwritten.
        let erdp_ptr = intr.erdp & !0x0f;
        let becomes_full = erdp_ptr != 0
            && intr
                .next_enqueue_gpa(mem)
                .is_some_and(|next| next == erdp_ptr);
        if becomes_full {
            trb = Trb::host_controller_event(CC_EVENT_RING_FULL_ERROR);
            intr.ring_full = true;
        }

        if intr.pcs {
            trb.control |= TRB_CTRL_CYCLE;
        } else {
            trb.control &= !TRB_CTRL_CYCLE;
        }
        let bytes = trb.to_bytes();
        // Write param+status first, then release-store control word with cycle bit.
        if mem.write_slice(dst_gpa, &bytes[0..12]).is_err() {
            return;
        }
        if mem
            .store_u32_le(ctrl_gpa, trb.control, Ordering::Release)
            .is_err()
        {
            return;
        }

        intr.enqueue_idx += 1;
        if intr.enqueue_idx >= intr.seg_size {
            intr.enqueue_idx = 0;
            let max_segs = (intr.erstsz as usize).min(MAX_ERST_ENTRIES) as u32;
            let next_seg = if max_segs > 0 {
                (intr.seg_idx + 1) % max_segs
            } else {
                0
            };
            if next_seg == 0 {
                intr.pcs = !intr.pcs;
            }
            let _ = intr.load_segment(mem, next_seg);
        }

        self.usbsts |= USBSTS_EINT;
        intr.iman |= IMAN_IP;
        self.maybe_fire_interrupter(idx, irq_line, msix_enabled, intx_disabled, actions);
    }

    fn maybe_fire_interrupter(
        &mut self,
        idx: usize,
        irq_line: &IrqLine,
        msix_enabled: bool,
        intx_disabled: bool,
        actions: &mut IrqActions,
    ) {
        if (self.usbcmd & USBCMD_INTE) == 0 {
            self.sync_intx_locked(irq_line, msix_enabled, intx_disabled);
            return;
        }
        let intr = &mut self.intrs[idx];
        if (intr.iman & IMAN_IE) == 0 || (intr.iman & IMAN_IP) == 0 {
            self.sync_intx_locked(irq_line, msix_enabled, intx_disabled);
            return;
        }
        if intr.ehb {
            return;
        }
        intr.ehb = true;
        if msix_enabled {
            // xHCI 1.1 Section 4.17.5: MSI-X delivery auto-clears IP while setting EHB.
            intr.iman &= !IMAN_IP;
            actions.msix_vectors.push(idx as u16);
            irq_line.set_level(false);
        } else {
            self.sync_intx_locked(irq_line, false, intx_disabled);
        }
    }

    /// Reads the TRB control word at `gpa + 12` with `Ordering::Acquire` FIRST, verifies
    /// the cycle bit matches `expected_cycle`, and only THEN reads payload bytes `0..12`.
    /// Prevents torn TRB reads on weakly-ordered architectures (ARM64).
    fn read_trb_if_cycle(
        mem: &GuestMemory,
        gpa: u64,
        expected_cycle: bool,
    ) -> Result<Option<Trb>, ()> {
        let ctrl_gpa = gpa.checked_add(12).ok_or(())?;
        let control = mem.load_u32_le(ctrl_gpa, Ordering::Acquire).map_err(|_| ())?;
        if ((control & TRB_CTRL_CYCLE) != 0) != expected_cycle {
            return Ok(None);
        }
        let mut head = [0u8; 12];
        mem.read_slice(gpa, &mut head).map_err(|_| ())?;
        Ok(Some(Trb {
            param: u64::from_le_bytes(head[0..8].try_into().unwrap()),
            status: u32::from_le_bytes(head[8..12].try_into().unwrap()),
            control,
        }))
    }

    fn read_trb(mem: &GuestMemory, gpa: u64) -> Option<Trb> {
        let ctrl_gpa = gpa.checked_add(12)?;
        let control = mem.load_u32_le(ctrl_gpa, Ordering::Acquire).ok()?;
        let mut head = [0u8; 12];
        mem.read_slice(gpa, &mut head).ok()?;
        Some(Trb {
            param: u64::from_le_bytes(head[0..8].try_into().unwrap()),
            status: u32::from_le_bytes(head[8..12].try_into().unwrap()),
            control,
        })
    }

    fn read_u64_le(mem: &GuestMemory, gpa: u64) -> Option<u64> {
        let mut raw = [0u8; 8];
        mem.read_slice(gpa, &mut raw).ok()?;
        Some(u64::from_le_bytes(raw))
    }

    fn read_slot_ctx(mem: &GuestMemory, gpa: u64) -> Option<SlotContext> {
        let mut raw = [0u8; 32];
        mem.read_slice(gpa, &mut raw).ok()?;
        Some(SlotContext::from_bytes(&raw))
    }

    fn write_slot_ctx(mem: &GuestMemory, gpa: u64, ctx: &SlotContext) -> bool {
        mem.write_slice(gpa, &ctx.to_bytes()).is_ok()
    }

    fn read_ep_ctx(mem: &GuestMemory, gpa: u64) -> Option<EndpointContext> {
        let mut raw = [0u8; 32];
        mem.read_slice(gpa, &mut raw).ok()?;
        Some(EndpointContext::from_bytes(&raw))
    }

    fn write_ep_ctx(mem: &GuestMemory, gpa: u64, ctx: &EndpointContext) -> bool {
        mem.write_slice(gpa, &ctx.to_bytes()).is_ok()
    }

    fn sync_output_ep_ctx(&self, mem: &GuestMemory, slot_id: usize, dci: usize) {
        let slot = &self.slots[slot_id];
        if !slot.enabled || slot.dev_ctx_ptr == 0 || dci == 0 || dci >= 32 {
            return;
        }
        let Some(ep_gpa) = slot.dev_ctx_ptr.checked_add((dci as u64) * CTX_SIZE) else {
            return;
        };
        if let Some(mut ctx) = Self::read_ep_ctx(mem, ep_gpa) {
            let ep = &slot.endpoints[dci];
            ctx.set_ep_state(ep.ep_state);
            ctx.set_tr_dequeue(ep.tr_dequeue_ptr, ep.dcs);
            ctx.set_max_packet_size(ep.max_packet_size);
            let _ = Self::write_ep_ctx(mem, ep_gpa, &ctx);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_command_ring(
        &mut self,
        mem: &GuestMemory,
        irq_line: &IrqLine,
        bme: bool,
        msix_enabled: bool,
        intx_disabled: bool,
        actions: &mut IrqActions,
    ) {
        if !bme || !self.running() || self.cmd_ring_ptr == 0 {
            return;
        }
        self.cmd_ring_running = true;

        let mut steps = 0usize;
        while steps < MAX_RING_TRBS_PER_STEP {
            steps += 1;
            let trb_gpa = self.cmd_ring_ptr;
            let trb = match Self::read_trb_if_cycle(mem, trb_gpa, self.cmd_ring_pcs) {
                Ok(Some(t)) => t,
                Ok(None) => return, // Ring empty: CRR stays 1 while command ring is running.
                Err(()) => {
                    self.cmd_ring_running = false;
                    return;
                }
            };
            if trb.trb_type() == TRB_LINK {
                let next_ptr = trb.param & !0x0f;
                if next_ptr == 0 {
                    self.cmd_ring_running = false;
                    return;
                }
                self.cmd_ring_ptr = next_ptr;
                if trb.toggle_cycle() {
                    self.cmd_ring_pcs = !self.cmd_ring_pcs;
                }
                continue;
            }

            let Some(next_cmd_ptr) = self.cmd_ring_ptr.checked_add(TRB_SIZE) else {
                self.cmd_ring_running = false;
                return;
            };
            self.cmd_ring_ptr = next_cmd_ptr;
            self.execute_command(
                mem,
                irq_line,
                bme,
                trb_gpa,
                trb,
                msix_enabled,
                intx_disabled,
                actions,
            );
            if !self.cmd_ring_running {
                return;
            }
        }
        // Budget exhausted (e.g. malicious self-referencing Link TRB cycle): stop ring cleanly.
        self.cmd_ring_running = false;
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_command(
        &mut self,
        mem: &GuestMemory,
        irq_line: &IrqLine,
        bme: bool,
        trb_gpa: u64,
        trb: Trb,
        msix_enabled: bool,
        intx_disabled: bool,
        actions: &mut IrqActions,
    ) {
        match trb.trb_type() {
            TRB_CMD_NOOP => {
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    0,
                    Trb::command_completion(trb_gpa, CC_SUCCESS, 0),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
            }
            TRB_CMD_ENABLE_SLOT => {
                let limit = self.max_slots_en();
                let mut chosen = 0u8;
                for (offset, slot) in self.slots[1..=limit].iter_mut().enumerate() {
                    if !slot.enabled {
                        slot.reset();
                        slot.enabled = true;
                        slot.lifecycle = SlotLifecycleState::Disabled;
                        chosen = (offset + 1) as u8;
                        break;
                    }
                }
                let cc = if chosen != 0 {
                    CC_SUCCESS
                } else {
                    CC_NO_SLOTS_AVAILABLE
                };
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    0,
                    Trb::command_completion(trb_gpa, cc, chosen),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
            }
            TRB_CMD_DISABLE_SLOT => {
                let sid = trb.slot_id() as usize;
                let cc = if sid == 0 || sid > XHCI_MAX_SLOTS || !self.slots[sid].enabled {
                    CC_SLOT_NOT_ENABLED
                } else {
                    self.cancel_slot_all(sid);
                    let dev_ctx = self.slots[sid].dev_ctx_ptr;
                    if dev_ctx != 0 {
                        if let Some(mut sctx) = Self::read_slot_ctx(mem, dev_ctx) {
                            sctx.set_slot_state(SLOT_STATE_DISABLED);
                            let _ = Self::write_slot_ctx(mem, dev_ctx, &sctx);
                        }
                    }
                    self.slots[sid].reset();
                    CC_SUCCESS
                };
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    0,
                    Trb::command_completion(trb_gpa, cc, trb.slot_id()),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
            }
            TRB_CMD_ADDRESS_DEVICE => {
                let cc = self.cmd_address_device(mem, trb);
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    0,
                    Trb::command_completion(trb_gpa, cc, trb.slot_id()),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
            }
            TRB_CMD_CONFIGURE_ENDPOINT => {
                let cc = self.cmd_configure_endpoint(mem, trb);
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    0,
                    Trb::command_completion(trb_gpa, cc, trb.slot_id()),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
            }
            TRB_CMD_EVALUATE_CONTEXT => {
                let cc = self.cmd_evaluate_context(mem, trb);
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    0,
                    Trb::command_completion(trb_gpa, cc, trb.slot_id()),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
            }
            TRB_CMD_RESET_ENDPOINT => {
                let cc = self.cmd_reset_endpoint(mem, trb);
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    0,
                    Trb::command_completion(trb_gpa, cc, trb.slot_id()),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
            }
            TRB_CMD_STOP_ENDPOINT => {
                let (cc, stopped_evt) = self.cmd_stop_endpoint(mem, trb);
                if let Some((target, evt)) = stopped_evt {
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        target,
                        evt,
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                }
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    0,
                    Trb::command_completion(trb_gpa, cc, trb.slot_id()),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
            }
            TRB_CMD_SET_TR_DEQUEUE => {
                let cc = self.cmd_set_tr_dequeue(mem, trb);
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    0,
                    Trb::command_completion(trb_gpa, cc, trb.slot_id()),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
            }
            TRB_CMD_RESET_DEVICE => {
                let cc = self.cmd_reset_device(mem, trb);
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    0,
                    Trb::command_completion(trb_gpa, cc, trb.slot_id()),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
            }
            TRB_CMD_FORCE_EVENT => {
                let evt_gpa = trb.param & !0x0f;
                if let Some(evt) = Self::read_trb(mem, evt_gpa) {
                    let target = trb.interrupter_target();
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        target,
                        evt,
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        0,
                        Trb::command_completion(trb_gpa, CC_SUCCESS, 0),
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                } else {
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        0,
                        Trb::command_completion(trb_gpa, CC_TRB_ERROR, 0),
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                }
            }
            _ => {
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    0,
                    Trb::command_completion(trb_gpa, CC_TRB_ERROR, trb.slot_id()),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
            }
        }
    }

    fn cmd_address_device(&mut self, mem: &GuestMemory, trb: Trb) -> u8 {
        let sid = trb.slot_id() as usize;
        if sid == 0 || sid > XHCI_MAX_SLOTS || !self.slots[sid].enabled {
            return CC_SLOT_NOT_ENABLED;
        }
        let bsr = trb.bsr();
        let prev_lifecycle = self.slots[sid].lifecycle;
        // Per xHCI 1.1 Sec 4.6.5: BSR=1 requires Disabled slot; BSR=0 requires Disabled or Default.
        match (prev_lifecycle, bsr) {
            (SlotLifecycleState::Disabled, _) | (SlotLifecycleState::Default, false) => {}
            _ => return CC_CONTEXT_STATE_ERROR,
        }

        let input_ptr = trb.param & !0x0f;
        let mut icc_raw = [0u8; 32];
        if mem.read_slice(input_ptr, &mut icc_raw).is_err() {
            return CC_TRB_ERROR;
        }
        let icc = InputControlContext::from_bytes(&icc_raw);
        if (icc.add_flags & 0x3) != 0x3 {
            return CC_TRB_ERROR;
        }
        let Some(in_slot_gpa) = input_ptr.checked_add(CTX_SIZE) else {
            return CC_TRB_ERROR;
        };
        let Some(in_ep0_gpa) = input_ptr.checked_add(2 * CTX_SIZE) else {
            return CC_TRB_ERROR;
        };
        let Some(mut in_slot) = Self::read_slot_ctx(mem, in_slot_gpa) else {
            return CC_TRB_ERROR;
        };
        let Some(mut in_ep0) = Self::read_ep_ctx(mem, in_ep0_gpa) else {
            return CC_TRB_ERROR;
        };

        let port_num = in_slot.root_hub_port_num();
        if port_num == 0 || (port_num as usize) > XHCI_MAX_PORTS {
            return CC_PARAMETER_ERROR;
        }
        let (port_attach_gen, port_gen) = {
            let port = &self.ports[(port_num - 1) as usize];
            if port.device.is_none() {
                return CC_USB_TRANSACTION_ERROR;
            }
            if prev_lifecycle == SlotLifecycleState::Default
                && self.slots[sid].port_attach_gen != 0
                && port.attach_gen != self.slots[sid].port_attach_gen
            {
                return CC_USB_TRANSACTION_ERROR;
            }
            (port.attach_gen, port.port_gen)
        };
        let port = &mut self.ports[(port_num - 1) as usize];
        let Some(ref mut dev) = port.device else {
            return CC_USB_TRANSACTION_ERROR;
        };

        if self.dcbaap == 0 {
            return CC_PARAMETER_ERROR;
        }
        let Some(dcbaa_entry_gpa) = self.dcbaap.checked_add((sid as u64) * 8) else {
            return CC_PARAMETER_ERROR;
        };
        let Some(dev_ctx_ptr) = Self::read_u64_le(mem, dcbaa_entry_gpa) else {
            return CC_PARAMETER_ERROR;
        };
        let dev_ctx_ptr = dev_ctx_ptr & !0x3f;
        if dev_ctx_ptr == 0 {
            return CC_PARAMETER_ERROR;
        }
        let Some(out_ep0_gpa) = dev_ctx_ptr.checked_add(CTX_SIZE) else {
            return CC_PARAMETER_ERROR;
        };

        // Per xHCI 1.1 Sec 4.6.5: transitioning Default -> Addressed (BSR=1 -> BSR=0) MUST
        // preserve the live EP0 TR Dequeue Pointer and DCS instead of rewinding from Input EP0.
        let (ep0_ptr, ep0_dcs) = if prev_lifecycle == SlotLifecycleState::Default {
            let live = &self.slots[sid].endpoints[1];
            (live.tr_dequeue_ptr, live.dcs)
        } else {
            (in_ep0.tr_dequeue_ptr(), in_ep0.dcs())
        };

        let (usb_addr, new_lifecycle) = if bsr {
            in_slot.set_usb_address(0);
            in_slot.set_slot_state(SLOT_STATE_DEFAULT);
            (0, SlotLifecycleState::Default)
        } else {
            let addr = sid as u8;
            dev.set_address(addr);
            in_slot.set_usb_address(addr);
            in_slot.set_slot_state(SLOT_STATE_ADDRESSED);
            (addr, SlotLifecycleState::Addressed)
        };
        in_ep0.set_ep_state(EP_STATE_RUNNING);
        in_ep0.set_tr_dequeue(ep0_ptr, ep0_dcs);

        if !Self::write_slot_ctx(mem, dev_ctx_ptr, &in_slot)
            || !Self::write_ep_ctx(mem, out_ep0_gpa, &in_ep0)
        {
            return CC_DATA_BUFFER_ERROR;
        }

        let slot = &mut self.slots[sid];
        slot.lifecycle = new_lifecycle;
        slot.port_num = port_num;
        slot.port_attach_gen = port_attach_gen;
        slot.port_gen = port_gen;
        slot.usb_address = usb_addr;
        slot.dev_ctx_ptr = dev_ctx_ptr;
        slot.interrupter_target = in_slot.interrupter_target();
        let (prev_has_parked, prev_pending) = if prev_lifecycle == SlotLifecycleState::Default {
            (
                slot.endpoints[1].has_parked_td,
                slot.endpoints[1].pending_td_token,
            )
        } else {
            (false, None)
        };
        slot.endpoints[1] = EndpointState {
            enabled: true,
            ep_state: EP_STATE_RUNNING,
            ep_type: EP_TYPE_CONTROL,
            max_packet_size: in_ep0.max_packet_size().max(8),
            tr_dequeue_ptr: ep0_ptr,
            dcs: ep0_dcs,
            has_parked_td: prev_has_parked,
            pending_td_token: prev_pending,
        };
        CC_SUCCESS
    }

    fn cmd_configure_endpoint(&mut self, mem: &GuestMemory, trb: Trb) -> u8 {
        let sid = trb.slot_id() as usize;
        if sid == 0 || sid > XHCI_MAX_SLOTS || !self.slots[sid].enabled {
            return CC_SLOT_NOT_ENABLED;
        }
        let dev_ctx_ptr = self.slots[sid].dev_ctx_ptr;
        if dev_ctx_ptr == 0
            || !matches!(
                self.slots[sid].lifecycle,
                SlotLifecycleState::Addressed | SlotLifecycleState::Configured
            )
        {
            return CC_CONTEXT_STATE_ERROR;
        }

        if trb.deconfigure() {
            for dci in 2..32 {
                if self.slots[sid].endpoints[dci].enabled {
                    self.cancel_slot_endpoint(sid, dci);
                }
                self.slots[sid].endpoints[dci] = EndpointState::default();
                let Some(ep_gpa) = dev_ctx_ptr.checked_add((dci as u64) * CTX_SIZE) else {
                    return CC_DATA_BUFFER_ERROR;
                };
                if let Some(mut ctx) = Self::read_ep_ctx(mem, ep_gpa) {
                    ctx.set_ep_state(EP_STATE_DISABLED);
                    let _ = Self::write_ep_ctx(mem, ep_gpa, &ctx);
                }
            }
            self.slots[sid].lifecycle = SlotLifecycleState::Addressed;
            if let Some(mut sctx) = Self::read_slot_ctx(mem, dev_ctx_ptr) {
                sctx.set_context_entries(1);
                sctx.set_slot_state(SLOT_STATE_ADDRESSED);
                let _ = Self::write_slot_ctx(mem, dev_ctx_ptr, &sctx);
            }
            return CC_SUCCESS;
        }

        let input_ptr = trb.param & !0x0f;
        let mut icc_raw = [0u8; 32];
        if mem.read_slice(input_ptr, &mut icc_raw).is_err() {
            return CC_TRB_ERROR;
        }
        let icc = InputControlContext::from_bytes(&icc_raw);
        if (icc.add_flags & 1) == 0 {
            return CC_TRB_ERROR;
        }
        let Some(in_slot_gpa) = input_ptr.checked_add(CTX_SIZE) else {
            return CC_TRB_ERROR;
        };
        let Some(in_slot) = Self::read_slot_ctx(mem, in_slot_gpa) else {
            return CC_TRB_ERROR;
        };
        let Some(mut out_slot) = Self::read_slot_ctx(mem, dev_ctx_ptr) else {
            return CC_DATA_BUFFER_ERROR;
        };

        // Pre-validate all added endpoints before mutating state (reject unsupported Isoch EPs).
        let mut parsed_adds: Vec<(usize, EndpointContext)> = Vec::new();
        for dci in 2..32usize {
            if (icc.add_flags & (1u32 << dci)) != 0 {
                let Some(ep_in_gpa) = input_ptr.checked_add(((dci as u64) + 1) * CTX_SIZE) else {
                    return CC_TRB_ERROR;
                };
                let Some(ep_ctx) = Self::read_ep_ctx(mem, ep_in_gpa) else {
                    return CC_TRB_ERROR;
                };
                if matches!(ep_ctx.ep_type(), EP_TYPE_ISOCH_OUT | EP_TYPE_ISOCH_IN | 0) {
                    return CC_PARAMETER_ERROR;
                }
                parsed_adds.push((dci, ep_ctx));
            }
        }

        out_slot.set_context_entries(in_slot.context_entries());
        out_slot.set_interrupter_target(in_slot.interrupter_target() as u16);
        out_slot.set_max_exit_latency(in_slot.max_exit_latency());
        out_slot.set_slot_state(SLOT_STATE_CONFIGURED);
        self.slots[sid].interrupter_target = in_slot.interrupter_target();
        self.slots[sid].lifecycle = SlotLifecycleState::Configured;

        for dci in 2..32usize {
            let bit = 1u32 << dci;
            let drop = (icc.drop_flags & bit) != 0;
            let add = (icc.add_flags & bit) != 0;
            let Some(ep_out_gpa) = dev_ctx_ptr.checked_add((dci as u64) * CTX_SIZE) else {
                return CC_DATA_BUFFER_ERROR;
            };
            if drop {
                self.cancel_slot_endpoint(sid, dci);
            }
            if drop && !add {
                self.slots[sid].endpoints[dci] = EndpointState::default();
                if let Some(mut ctx) = Self::read_ep_ctx(mem, ep_out_gpa) {
                    ctx.set_ep_state(EP_STATE_DISABLED);
                    let _ = Self::write_ep_ctx(mem, ep_out_gpa, &ctx);
                }
            }
        }
        for (dci, mut ep_ctx) in parsed_adds {
            self.cancel_slot_endpoint(sid, dci);
            let Some(ep_out_gpa) = dev_ctx_ptr.checked_add((dci as u64) * CTX_SIZE) else {
                return CC_DATA_BUFFER_ERROR;
            };
            ep_ctx.set_ep_state(EP_STATE_RUNNING);
            if !Self::write_ep_ctx(mem, ep_out_gpa, &ep_ctx) {
                return CC_DATA_BUFFER_ERROR;
            }
            self.slots[sid].endpoints[dci] = EndpointState {
                enabled: true,
                ep_state: EP_STATE_RUNNING,
                ep_type: ep_ctx.ep_type(),
                max_packet_size: ep_ctx.max_packet_size().max(1),
                tr_dequeue_ptr: ep_ctx.tr_dequeue_ptr(),
                dcs: ep_ctx.dcs(),
                has_parked_td: false,
                pending_td_token: None,
            };
        }

        if !Self::write_slot_ctx(mem, dev_ctx_ptr, &out_slot) {
            return CC_DATA_BUFFER_ERROR;
        }
        CC_SUCCESS
    }

    fn cmd_evaluate_context(&mut self, mem: &GuestMemory, trb: Trb) -> u8 {
        let sid = trb.slot_id() as usize;
        if sid == 0 || sid > XHCI_MAX_SLOTS || !self.slots[sid].enabled {
            return CC_SLOT_NOT_ENABLED;
        }
        let dev_ctx_ptr = self.slots[sid].dev_ctx_ptr;
        if dev_ctx_ptr == 0 {
            return CC_CONTEXT_STATE_ERROR;
        }
        let input_ptr = trb.param & !0x0f;
        let mut icc_raw = [0u8; 32];
        if mem.read_slice(input_ptr, &mut icc_raw).is_err() {
            return CC_TRB_ERROR;
        }
        let icc = InputControlContext::from_bytes(&icc_raw);

        if (icc.add_flags & 1) != 0 {
            let Some(in_slot_gpa) = input_ptr.checked_add(CTX_SIZE) else {
                return CC_TRB_ERROR;
            };
            if let (Some(in_slot), Some(mut out_slot)) = (
                Self::read_slot_ctx(mem, in_slot_gpa),
                Self::read_slot_ctx(mem, dev_ctx_ptr),
            ) {
                out_slot.set_max_exit_latency(in_slot.max_exit_latency());
                out_slot.set_interrupter_target(in_slot.interrupter_target() as u16);
                self.slots[sid].interrupter_target = in_slot.interrupter_target();
                let _ = Self::write_slot_ctx(mem, dev_ctx_ptr, &out_slot);
            }
        }
        for (offset, ep) in self.slots[sid].endpoints[1..32].iter_mut().enumerate() {
            let dci = offset + 1;
            if (icc.add_flags & (1u32 << dci)) != 0 && ep.enabled {
                let Some(in_gpa) = input_ptr.checked_add(((dci as u64) + 1) * CTX_SIZE) else {
                    return CC_TRB_ERROR;
                };
                let Some(out_gpa) = dev_ctx_ptr.checked_add((dci as u64) * CTX_SIZE) else {
                    return CC_DATA_BUFFER_ERROR;
                };
                if let (Some(in_ep), Some(mut out_ep)) =
                    (Self::read_ep_ctx(mem, in_gpa), Self::read_ep_ctx(mem, out_gpa))
                {
                    let mps = in_ep.max_packet_size().max(1);
                    out_ep.set_max_packet_size(mps);
                    out_ep.set_avg_trb_len(in_ep.avg_trb_len());
                    ep.max_packet_size = mps;
                    let _ = Self::write_ep_ctx(mem, out_gpa, &out_ep);
                }
            }
        }
        CC_SUCCESS
    }

    fn cmd_reset_endpoint(&mut self, mem: &GuestMemory, trb: Trb) -> u8 {
        let sid = trb.slot_id() as usize;
        let dci = trb.ep_id() as usize;
        if sid == 0 || sid > XHCI_MAX_SLOTS || !self.slots[sid].enabled {
            return CC_SLOT_NOT_ENABLED;
        }
        if dci == 0 || dci >= 32 || !self.slots[sid].endpoints[dci].enabled {
            return CC_ENDPOINT_NOT_ENABLED;
        }
        // Per xHCI 1.1 Sec 4.6.8: Reset Endpoint is only valid when endpoint is Halted.
        if self.slots[sid].endpoints[dci].ep_state != EP_STATE_HALTED {
            return CC_CONTEXT_STATE_ERROR;
        }
        self.cancel_slot_endpoint(sid, dci);
        if !trb.tsp() && self.slot_port_is_live(sid) {
            let port_num = self.slots[sid].port_num;
            let (ep_addr, _) = dci_to_usb_ep(dci as u8);
            if let Some(ref mut dev) = self.ports[(port_num - 1) as usize].device {
                dev.clear_halt(ep_addr);
            }
        }
        self.slots[sid].endpoints[dci].ep_state = EP_STATE_STOPPED;
        self.sync_output_ep_ctx(mem, sid, dci);
        CC_SUCCESS
    }

    fn cmd_stop_endpoint(&mut self, mem: &GuestMemory, trb: Trb) -> (u8, Option<(usize, Trb)>) {
        let sid = trb.slot_id() as usize;
        let dci = trb.ep_id() as usize;
        if sid == 0 || sid > XHCI_MAX_SLOTS || !self.slots[sid].enabled {
            return (CC_SLOT_NOT_ENABLED, None);
        }
        if dci == 0 || dci >= 32 || !self.slots[sid].endpoints[dci].enabled {
            return (CC_ENDPOINT_NOT_ENABLED, None);
        }
        // Per xHCI 1.1 Sec 4.6.9: Stop Endpoint is only valid when endpoint is Running.
        if self.slots[sid].endpoints[dci].ep_state != EP_STATE_RUNNING {
            return (CC_CONTEXT_STATE_ERROR, None);
        }
        let had_parked = self.slots[sid].endpoints[dci].has_parked_td;
        let stopped_ptr = self.slots[sid].endpoints[dci].tr_dequeue_ptr;
        let intr_target = self.slots[sid].interrupter_target;
        self.cancel_slot_endpoint(sid, dci);
        self.slots[sid].endpoints[dci].ep_state = EP_STATE_STOPPED;
        self.sync_output_ep_ctx(mem, sid, dci);
        let stopped_evt = if had_parked {
            Some((
                intr_target,
                Trb::transfer_event(
                    stopped_ptr,
                    0,
                    CC_STOPPED_LENGTH_INVALID,
                    sid as u8,
                    dci as u8,
                    false,
                ),
            ))
        } else {
            None
        };
        (CC_SUCCESS, stopped_evt)
    }

    fn cmd_set_tr_dequeue(&mut self, mem: &GuestMemory, trb: Trb) -> u8 {
        let sid = trb.slot_id() as usize;
        let dci = trb.ep_id() as usize;
        if sid == 0 || sid > XHCI_MAX_SLOTS || !self.slots[sid].enabled {
            return CC_SLOT_NOT_ENABLED;
        }
        if dci == 0 || dci >= 32 || !self.slots[sid].endpoints[dci].enabled {
            return CC_ENDPOINT_NOT_ENABLED;
        }
        // Per xHCI 1.1 Sec 4.6.10: Set TR Dequeue Pointer requires Stopped endpoint state.
        if self.slots[sid].endpoints[dci].ep_state != EP_STATE_STOPPED {
            return CC_CONTEXT_STATE_ERROR;
        }
        self.cancel_slot_endpoint(sid, dci);
        let new_ptr = trb.param & !0x0f;
        let new_dcs = (trb.param & 1) != 0;
        self.slots[sid].endpoints[dci].tr_dequeue_ptr = new_ptr;
        self.slots[sid].endpoints[dci].dcs = new_dcs;
        self.sync_output_ep_ctx(mem, sid, dci);
        CC_SUCCESS
    }

    fn cmd_reset_device(&mut self, mem: &GuestMemory, trb: Trb) -> u8 {
        let sid = trb.slot_id() as usize;
        if sid == 0 || sid > XHCI_MAX_SLOTS || !self.slots[sid].enabled {
            return CC_SLOT_NOT_ENABLED;
        }
        if !matches!(
            self.slots[sid].lifecycle,
            SlotLifecycleState::Addressed | SlotLifecycleState::Configured
        ) {
            return CC_CONTEXT_STATE_ERROR;
        }
        self.cancel_slot_all(sid);
        let port_num = self.slots[sid].port_num;
        let slot_attach_gen = self.slots[sid].port_attach_gen;
        if port_num >= 1 && (port_num as usize) <= XHCI_MAX_PORTS {
            let port = &mut self.ports[(port_num - 1) as usize];
            if port.attach_gen == slot_attach_gen {
                if let Some(ref mut dev) = port.device {
                    dev.reset();
                    self.slots[sid].port_gen = port.port_gen;
                }
            }
        }
        let dev_ctx_ptr = self.slots[sid].dev_ctx_ptr;
        for (offset, ep) in self.slots[sid].endpoints[2..32].iter_mut().enumerate() {
            let dci = offset + 2;
            *ep = EndpointState::default();
            if dev_ctx_ptr != 0 {
                if let Some(ep_gpa) = dev_ctx_ptr.checked_add((dci as u64) * CTX_SIZE) {
                    if let Some(mut ctx) = Self::read_ep_ctx(mem, ep_gpa) {
                        ctx.set_ep_state(EP_STATE_DISABLED);
                        let _ = Self::write_ep_ctx(mem, ep_gpa, &ctx);
                    }
                }
            }
        }
        self.slots[sid].usb_address = 0;
        self.slots[sid].lifecycle = SlotLifecycleState::Default;
        if dev_ctx_ptr != 0 {
            if let Some(mut sctx) = Self::read_slot_ctx(mem, dev_ctx_ptr) {
                sctx.set_usb_address(0);
                sctx.set_context_entries(1);
                sctx.set_slot_state(SLOT_STATE_DEFAULT);
                let _ = Self::write_slot_ctx(mem, dev_ctx_ptr, &sctx);
            }
        }
        CC_SUCCESS
    }

    /// Reads the next non-Link TRB on an endpoint transfer ring, following Link TRBs
    /// up to `budget` steps to prevent infinite guest cycle loops.
    fn fetch_next_trb(
        mem: &GuestMemory,
        ptr: &mut u64,
        dcs: &mut bool,
        budget: &mut usize,
    ) -> FetchTrb {
        while *budget > 0 {
            *budget -= 1;
            let cur = *ptr;
            let trb = match Self::read_trb_if_cycle(mem, cur, *dcs) {
                Ok(Some(t)) => t,
                Ok(None) => return FetchTrb::Empty,
                Err(()) => return FetchTrb::BadAddress,
            };
            if trb.trb_type() == TRB_LINK {
                let next = trb.param & !0x0f;
                if next == 0 {
                    return FetchTrb::BadAddress;
                }
                *ptr = next;
                if trb.toggle_cycle() {
                    *dcs = !*dcs;
                }
                continue;
            }
            let Some(next_ptr) = cur.checked_add(TRB_SIZE) else {
                return FetchTrb::BadAddress;
            };
            *ptr = next_ptr;
            return FetchTrb::Trb(cur, trb);
        }
        FetchTrb::BudgetExhausted
    }

    #[allow(clippy::too_many_arguments)]
    fn process_transfer_ring(
        &mut self,
        mem: &GuestMemory,
        irq_line: &IrqLine,
        bme: bool,
        slot_id: usize,
        dci: usize,
        msix_enabled: bool,
        intx_disabled: bool,
        actions: &mut IrqActions,
    ) {
        if !bme
            || !self.running()
            || slot_id == 0
            || slot_id > XHCI_MAX_SLOTS
            || dci == 0
            || dci >= 32
        {
            return;
        }
        if !self.slots[slot_id].enabled || !self.slots[slot_id].endpoints[dci].enabled {
            return;
        }
        if self.slots[slot_id].endpoints[dci].ep_state == EP_STATE_HALTED {
            return;
        }
        if self.slots[slot_id].endpoints[dci].ep_state == EP_STATE_STOPPED {
            self.slots[slot_id].endpoints[dci].ep_state = EP_STATE_RUNNING;
            self.sync_output_ep_ctx(mem, slot_id, dci);
        }

        let ep_type = self.slots[slot_id].endpoints[dci].ep_type;
        if dci == 1 || ep_type == EP_TYPE_CONTROL {
            self.process_control_ring(
                mem,
                irq_line,
                bme,
                slot_id,
                dci,
                msix_enabled,
                intx_disabled,
                actions,
            );
        } else {
            self.process_data_ring(
                mem,
                irq_line,
                bme,
                slot_id,
                dci,
                ep_type,
                msix_enabled,
                intx_disabled,
                actions,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_control_ring(
        &mut self,
        mem: &GuestMemory,
        irq_line: &IrqLine,
        bme: bool,
        slot_id: usize,
        dci: usize,
        msix_enabled: bool,
        intx_disabled: bool,
        actions: &mut IrqActions,
    ) {
        let mut budget = MAX_RING_TRBS_PER_STEP;
        while budget > 0 {
            let start_ptr = self.slots[slot_id].endpoints[dci].tr_dequeue_ptr;
            let start_dcs = self.slots[slot_id].endpoints[dci].dcs;
            let mut ptr = start_ptr;
            let mut dcs = start_dcs;
            let budget_at_td_start = budget;

            let (first_gpa, first_trb) =
                match Self::fetch_next_trb(mem, &mut ptr, &mut dcs, &mut budget) {
                    FetchTrb::Trb(g, t) => (g, t),
                    FetchTrb::Empty => {
                        // Persist Link TRB advancement if we followed links before hitting empty.
                        self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                        self.slots[slot_id].endpoints[dci].dcs = dcs;
                        break;
                    }
                    FetchTrb::BudgetExhausted => break,
                    FetchTrb::BadAddress => {
                        self.slots[slot_id].endpoints[dci].ep_state = EP_STATE_HALTED;
                        self.sync_output_ep_ctx(mem, slot_id, dci);
                        let target = self.slots[slot_id].interrupter_target;
                        self.post_event(
                            mem,
                            irq_line,
                            bme,
                            target,
                            Trb::transfer_event(
                                start_ptr,
                                0,
                                CC_TRB_ERROR,
                                slot_id as u8,
                                dci as u8,
                                false,
                            ),
                            msix_enabled,
                            intx_disabled,
                            actions,
                        );
                        break;
                    }
                };

            if first_trb.trb_type() == TRB_NOOP_TRANSFER {
                self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                self.slots[slot_id].endpoints[dci].dcs = dcs;
                self.slots[slot_id].endpoints[dci].clear_parked();
                if first_trb.ioc() {
                    let target = first_trb.interrupter_target();
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        target,
                        Trb::transfer_event(
                            first_gpa,
                            0,
                            CC_SUCCESS,
                            slot_id as u8,
                            dci as u8,
                            false,
                        ),
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                }
                continue;
            }

            if first_trb.trb_type() != TRB_SETUP_STAGE {
                self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                self.slots[slot_id].endpoints[dci].dcs = dcs;
                self.slots[slot_id].endpoints[dci].clear_parked();
                let target = first_trb.interrupter_target();
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    target,
                    Trb::transfer_event(
                        first_gpa,
                        0,
                        CC_TRB_ERROR,
                        slot_id as u8,
                        dci as u8,
                        false,
                    ),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
                continue;
            }

            let setup = SetupPacket::from_u64(first_trb.param);
            let mut data_segs: Vec<(u64, usize, Option<[u8; 8]>)> = Vec::new();
            let mut data_requested: usize = 0;
            let mut data_last_gpa: Option<u64> = None;
            let mut data_ioc = false;
            let mut data_isp = false;
            let mut data_intr_target = first_trb.interrupter_target();
            let mut data_event_data: Option<Trb> = None;
            let mut status_stage: Option<(u64, Trb)> = None;
            let mut status_event_data: Option<Trb> = None;
            let mut malformed = false;

            // Collect optional Data Stage + chained Normal/EventData TRBs, then Status Stage.
            loop {
                let (gpa, trb) = match Self::fetch_next_trb(mem, &mut ptr, &mut dcs, &mut budget) {
                    FetchTrb::Trb(g, t) => (g, t),
                    FetchTrb::Empty => {
                        // Split enqueue: wait until Status Stage is posted by guest.
                        self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = start_ptr;
                        self.slots[slot_id].endpoints[dci].dcs = start_dcs;
                        return;
                    }
                    FetchTrb::BudgetExhausted => {
                        if budget_at_td_start == MAX_RING_TRBS_PER_STEP {
                            // A single malformed TD exceeded the entire TRB step budget.
                            malformed = true;
                            break;
                        }
                        self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = start_ptr;
                        self.slots[slot_id].endpoints[dci].dcs = start_dcs;
                        return;
                    }
                    FetchTrb::BadAddress => {
                        malformed = true;
                        break;
                    }
                };
                match trb.trb_type() {
                    TRB_DATA_STAGE | TRB_NORMAL => {
                        let len = trb.transfer_len() as usize;
                        if data_requested.saturating_add(len) > MAX_TD_TRANSFER_BYTES {
                            malformed = true;
                            break;
                        }
                        if trb.idt() && (len > 8 || setup.is_in()) {
                            malformed = true;
                            break;
                        }
                        let imm = if trb.idt() {
                            Some(trb.param.to_le_bytes())
                        } else {
                            None
                        };
                        data_segs.push((trb.param, len, imm));
                        data_requested += len;
                        data_last_gpa = Some(gpa);
                        data_ioc |= trb.ioc();
                        data_isp |= trb.isp();
                        data_intr_target = trb.interrupter_target();
                    }
                    TRB_STATUS_STAGE => {
                        status_stage = Some((gpa, trb));
                        break;
                    }
                    TRB_EVENT_DATA => {
                        data_event_data = Some(trb);
                    }
                    _ => {
                        malformed = true;
                        break;
                    }
                }
            }

            // Optional trailing Event Data TRB chained to Status Stage (CH=1): MUST await it!
            if !malformed {
                if let Some((_, st_trb)) = status_stage {
                    if st_trb.chain() {
                        match Self::fetch_next_trb(mem, &mut ptr, &mut dcs, &mut budget) {
                            FetchTrb::Trb(_, ed) if ed.trb_type() == TRB_EVENT_DATA => {
                                status_event_data = Some(ed);
                            }
                            FetchTrb::Trb(_, _) | FetchTrb::BadAddress => {
                                malformed = true;
                            }
                            FetchTrb::Empty => {
                                // Guest has not finished posting chained Event Data TRB yet.
                                self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = start_ptr;
                                self.slots[slot_id].endpoints[dci].dcs = start_dcs;
                                return;
                            }
                            FetchTrb::BudgetExhausted => {
                                if budget_at_td_start == MAX_RING_TRBS_PER_STEP {
                                    malformed = true;
                                } else {
                                    self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = start_ptr;
                                    self.slots[slot_id].endpoints[dci].dcs = start_dcs;
                                    return;
                                }
                            }
                        }
                    }
                }
            }

            let Some((status_gpa, status_trb)) = status_stage else {
                self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                self.slots[slot_id].endpoints[dci].dcs = dcs;
                self.slots[slot_id].endpoints[dci].clear_parked();
                let target = self.slots[slot_id].interrupter_target;
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    target,
                    Trb::transfer_event(
                        first_gpa,
                        0,
                        CC_TRB_ERROR,
                        slot_id as u8,
                        dci as u8,
                        false,
                    ),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
                break;
            };
            if malformed {
                self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                self.slots[slot_id].endpoints[dci].dcs = dcs;
                self.slots[slot_id].endpoints[dci].clear_parked();
                let target = status_trb.interrupter_target();
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    target,
                    Trb::transfer_event(
                        status_gpa,
                        0,
                        CC_TRB_ERROR,
                        slot_id as u8,
                        dci as u8,
                        false,
                    ),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
                continue;
            }

            let mut data_buf = vec![0u8; data_requested];
            if !setup.is_in() && data_requested > 0 {
                let mut off = 0usize;
                let mut read_ok = true;
                for &(gpa, len, imm) in &data_segs {
                    if len == 0 {
                        continue;
                    }
                    if let Some(bytes) = imm {
                        data_buf[off..off + len].copy_from_slice(&bytes[..len]);
                    } else if mem.read_slice(gpa, &mut data_buf[off..off + len]).is_err() {
                        read_ok = false;
                        break;
                    }
                    off += len;
                }
                if !read_ok {
                    self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                    self.slots[slot_id].endpoints[dci].dcs = dcs;
                    self.slots[slot_id].endpoints[dci].clear_parked();
                    let target = status_trb.interrupter_target();
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        target,
                        Trb::transfer_event(
                            status_gpa,
                            data_requested as u32,
                            CC_DATA_BUFFER_ERROR,
                            slot_id as u8,
                            dci as u8,
                            false,
                        ),
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                    continue;
                }
            }

            let td_token = match self.slots[slot_id].endpoints[dci].pending_td_token {
                Some(tok) => tok,
                None => {
                    let tok = self.alloc_td_token();
                    self.slots[slot_id].endpoints[dci].pending_td_token = Some(tok);
                    tok
                }
            };

            let port_num = self.slots[slot_id].port_num;
            let mut port_live = self.slot_port_is_live(slot_id);
            // Per xHCI 1.1 Sec 4.6.11 (e.g. Linux hub_port_init): a Default-state slot cannot
            // issue ResetDevice after PORTSC.PR, so a fresh (non-parked) EP0 retry on the same
            // attached device resyncs `port_gen` while keeping parked TDs strictly fenced.
            if !port_live
                && dci == 1
                && self.slots[slot_id].lifecycle == SlotLifecycleState::Default
                && !self.slots[slot_id].endpoints[1].has_parked_td
                && port_num >= 1
                && (port_num as usize) <= XHCI_MAX_PORTS
            {
                let port = &self.ports[(port_num - 1) as usize];
                if port.device.is_some() && port.attach_gen == self.slots[slot_id].port_attach_gen {
                    self.slots[slot_id].port_gen = port.port_gen;
                    port_live = true;
                }
            }
            let xfer_res = if port_live {
                if let Some(ref mut dev) = self.ports[(port_num - 1) as usize].device {
                    dev.control_transfer_with_token(td_token, &setup, &mut data_buf)
                } else {
                    UsbTransferResult::Error
                }
            } else {
                UsbTransferResult::Error
            };

            match xfer_res {
                UsbTransferResult::Completed(actual) => {
                    self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                    self.slots[slot_id].endpoints[dci].dcs = dcs;
                    self.slots[slot_id].endpoints[dci].clear_parked();
                    let actual = actual.min(data_requested);
                    if setup.is_in() && actual > 0 {
                        let mut off = 0usize;
                        let mut write_ok = true;
                        for &(gpa, len, _) in &data_segs {
                            if off >= actual {
                                break;
                            }
                            let chunk = len.min(actual - off);
                            if chunk > 0 {
                                if mem.write_slice(gpa, &data_buf[off..off + chunk]).is_err() {
                                    write_ok = false;
                                    break;
                                }
                                off += chunk;
                            }
                        }
                        if !write_ok {
                            self.post_event(
                                mem,
                                irq_line,
                                bme,
                                status_trb.interrupter_target(),
                                Trb::transfer_event(
                                    data_last_gpa.unwrap_or(status_gpa),
                                    (data_requested - off) as u32,
                                    CC_DATA_BUFFER_ERROR,
                                    slot_id as u8,
                                    dci as u8,
                                    false,
                                ),
                                msix_enabled,
                                intx_disabled,
                                actions,
                            );
                            continue;
                        }
                    }
                    let residual = (data_requested - actual) as u32;
                    let is_short = setup.is_in() && actual < data_requested;
                    let data_cc = if is_short {
                        CC_SHORT_PACKET
                    } else {
                        CC_SUCCESS
                    };

                    if let Some(ed) = data_event_data {
                        if ed.ioc() || (is_short && data_isp) {
                            self.post_event(
                                mem,
                                irq_line,
                                bme,
                                ed.interrupter_target(),
                                Trb::transfer_event(
                                    ed.param,
                                    actual as u32,
                                    data_cc,
                                    slot_id as u8,
                                    dci as u8,
                                    true,
                                ),
                                msix_enabled,
                                intx_disabled,
                                actions,
                            );
                        }
                    } else if let Some(dgpa) = data_last_gpa {
                        if data_ioc || (is_short && data_isp) {
                            self.post_event(
                                mem,
                                irq_line,
                                bme,
                                data_intr_target,
                                Trb::transfer_event(
                                    dgpa,
                                    residual,
                                    data_cc,
                                    slot_id as u8,
                                    dci as u8,
                                    false,
                                ),
                                msix_enabled,
                                intx_disabled,
                                actions,
                            );
                        }
                    }

                    if let Some(ed) = status_event_data {
                        if ed.ioc() {
                            self.post_event(
                                mem,
                                irq_line,
                                bme,
                                ed.interrupter_target(),
                                Trb::transfer_event(
                                    ed.param,
                                    actual as u32,
                                    CC_SUCCESS,
                                    slot_id as u8,
                                    dci as u8,
                                    true,
                                ),
                                msix_enabled,
                                intx_disabled,
                                actions,
                            );
                        }
                    } else if status_trb.ioc() {
                        self.post_event(
                            mem,
                            irq_line,
                            bme,
                            status_trb.interrupter_target(),
                            Trb::transfer_event(
                                status_gpa,
                                0,
                                CC_SUCCESS,
                                slot_id as u8,
                                dci as u8,
                                false,
                            ),
                            msix_enabled,
                            intx_disabled,
                            actions,
                        );
                    }
                }
                UsbTransferResult::Stall => {
                    self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                    self.slots[slot_id].endpoints[dci].dcs = dcs;
                    self.slots[slot_id].endpoints[dci].clear_parked();
                    self.slots[slot_id].endpoints[dci].ep_state = EP_STATE_HALTED;
                    self.sync_output_ep_ctx(mem, slot_id, dci);
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        status_trb.interrupter_target(),
                        Trb::transfer_event(
                            data_last_gpa.unwrap_or(status_gpa),
                            data_requested as u32,
                            CC_STALL_ERROR,
                            slot_id as u8,
                            dci as u8,
                            false,
                        ),
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                    break;
                }
                UsbTransferResult::Babble => {
                    self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                    self.slots[slot_id].endpoints[dci].dcs = dcs;
                    self.slots[slot_id].endpoints[dci].clear_parked();
                    self.slots[slot_id].endpoints[dci].ep_state = EP_STATE_HALTED;
                    self.sync_output_ep_ctx(mem, slot_id, dci);
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        status_trb.interrupter_target(),
                        Trb::transfer_event(
                            data_last_gpa.unwrap_or(status_gpa),
                            data_requested as u32,
                            CC_BABBLE_DETECTED,
                            slot_id as u8,
                            dci as u8,
                            false,
                        ),
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                    break;
                }
                UsbTransferResult::Nak => {
                    // Async control transfer in flight: keep TD parked at start_ptr with token.
                    self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = start_ptr;
                    self.slots[slot_id].endpoints[dci].dcs = start_dcs;
                    self.slots[slot_id].endpoints[dci].has_parked_td = true;
                    break;
                }
                UsbTransferResult::Error => {
                    self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                    self.slots[slot_id].endpoints[dci].dcs = dcs;
                    self.slots[slot_id].endpoints[dci].clear_parked();
                    self.slots[slot_id].endpoints[dci].ep_state = EP_STATE_HALTED;
                    self.sync_output_ep_ctx(mem, slot_id, dci);
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        status_trb.interrupter_target(),
                        Trb::transfer_event(
                            data_last_gpa.unwrap_or(status_gpa),
                            data_requested as u32,
                            CC_USB_TRANSACTION_ERROR,
                            slot_id as u8,
                            dci as u8,
                            false,
                        ),
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                    break;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_data_ring(
        &mut self,
        mem: &GuestMemory,
        irq_line: &IrqLine,
        bme: bool,
        slot_id: usize,
        dci: usize,
        ep_type: u8,
        msix_enabled: bool,
        intx_disabled: bool,
        actions: &mut IrqActions,
    ) {
        let ep_kind = match ep_type {
            EP_TYPE_BULK_IN | EP_TYPE_BULK_OUT => UsbEndpointKind::Bulk,
            EP_TYPE_INTR_IN | EP_TYPE_INTR_OUT => UsbEndpointKind::Interrupt,
            _ => return,
        };
        let (usb_ep_addr, is_in) = dci_to_usb_ep(dci as u8);
        let mut budget = MAX_RING_TRBS_PER_STEP;

        while budget > 0 {
            let start_ptr = self.slots[slot_id].endpoints[dci].tr_dequeue_ptr;
            let start_dcs = self.slots[slot_id].endpoints[dci].dcs;
            let mut ptr = start_ptr;
            let mut dcs = start_dcs;
            let budget_at_td_start = budget;

            let (first_gpa, first_trb) =
                match Self::fetch_next_trb(mem, &mut ptr, &mut dcs, &mut budget) {
                    FetchTrb::Trb(g, t) => (g, t),
                    FetchTrb::Empty => {
                        self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                        self.slots[slot_id].endpoints[dci].dcs = dcs;
                        break;
                    }
                    FetchTrb::BudgetExhausted => break,
                    FetchTrb::BadAddress => {
                        self.slots[slot_id].endpoints[dci].ep_state = EP_STATE_HALTED;
                        self.sync_output_ep_ctx(mem, slot_id, dci);
                        let target = self.slots[slot_id].interrupter_target;
                        self.post_event(
                            mem,
                            irq_line,
                            bme,
                            target,
                            Trb::transfer_event(
                                start_ptr,
                                0,
                                CC_TRB_ERROR,
                                slot_id as u8,
                                dci as u8,
                                false,
                            ),
                            msix_enabled,
                            intx_disabled,
                            actions,
                        );
                        break;
                    }
                };

            if first_trb.trb_type() == TRB_NOOP_TRANSFER {
                self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                self.slots[slot_id].endpoints[dci].dcs = dcs;
                self.slots[slot_id].endpoints[dci].clear_parked();
                if first_trb.ioc() {
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        first_trb.interrupter_target(),
                        Trb::transfer_event(
                            first_gpa,
                            0,
                            CC_SUCCESS,
                            slot_id as u8,
                            dci as u8,
                            false,
                        ),
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                }
                continue;
            }

            if first_trb.trb_type() != TRB_NORMAL {
                self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                self.slots[slot_id].endpoints[dci].dcs = dcs;
                self.slots[slot_id].endpoints[dci].clear_parked();
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    first_trb.interrupter_target(),
                    Trb::transfer_event(
                        first_gpa,
                        0,
                        CC_TRB_ERROR,
                        slot_id as u8,
                        dci as u8,
                        false,
                    ),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
                continue;
            }

            let mut segs: Vec<(u64, usize, Option<[u8; 8]>)> = Vec::new();
            let mut total_len = 0usize;
            let mut last_gpa = first_gpa;
            let mut last_trb = first_trb;
            let mut any_isp = first_trb.isp();
            let mut event_data_trbs: Vec<Trb> = Vec::new();
            let mut cur_trb = first_trb;
            let mut malformed = false;

            loop {
                if cur_trb.trb_type() == TRB_NORMAL {
                    let len = cur_trb.transfer_len() as usize;
                    if total_len.saturating_add(len) > MAX_TD_TRANSFER_BYTES {
                        malformed = true;
                        break;
                    }
                    if cur_trb.idt() && (len > 8 || is_in) {
                        malformed = true;
                        break;
                    }
                    let imm = if cur_trb.idt() {
                        Some(cur_trb.param.to_le_bytes())
                    } else {
                        None
                    };
                    segs.push((cur_trb.param, len, imm));
                    total_len += len;
                } else if cur_trb.trb_type() == TRB_EVENT_DATA {
                    event_data_trbs.push(cur_trb);
                } else {
                    malformed = true;
                    break;
                }

                if !cur_trb.chain() {
                    break;
                }
                let (next_gpa, next_trb) =
                    match Self::fetch_next_trb(mem, &mut ptr, &mut dcs, &mut budget) {
                        FetchTrb::Trb(g, t) => (g, t),
                        FetchTrb::Empty => {
                            // Chained TD incomplete: park at start_ptr until guest finishes writing chain.
                            self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = start_ptr;
                            self.slots[slot_id].endpoints[dci].dcs = start_dcs;
                            return;
                        }
                        FetchTrb::BudgetExhausted => {
                            if budget_at_td_start == MAX_RING_TRBS_PER_STEP {
                                malformed = true;
                                break;
                            }
                            self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = start_ptr;
                            self.slots[slot_id].endpoints[dci].dcs = start_dcs;
                            return;
                        }
                        FetchTrb::BadAddress => {
                            malformed = true;
                            break;
                        }
                    };
                if next_trb.trb_type() == TRB_NORMAL {
                    last_gpa = next_gpa;
                    last_trb = next_trb;
                    any_isp |= next_trb.isp();
                } else if next_trb.trb_type() != TRB_EVENT_DATA {
                    malformed = true;
                    break;
                }
                cur_trb = next_trb;
            }

            if malformed {
                self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                self.slots[slot_id].endpoints[dci].dcs = dcs;
                self.slots[slot_id].endpoints[dci].clear_parked();
                self.post_event(
                    mem,
                    irq_line,
                    bme,
                    last_trb.interrupter_target(),
                    Trb::transfer_event(
                        last_gpa,
                        total_len as u32,
                        CC_TRB_ERROR,
                        slot_id as u8,
                        dci as u8,
                        false,
                    ),
                    msix_enabled,
                    intx_disabled,
                    actions,
                );
                continue;
            }

            let mut buf = vec![0u8; total_len];
            if !is_in && total_len > 0 {
                let mut off = 0usize;
                let mut read_ok = true;
                for &(gpa, len, imm) in &segs {
                    if len == 0 {
                        continue;
                    }
                    if let Some(bytes) = imm {
                        buf[off..off + len].copy_from_slice(&bytes[..len]);
                    } else if mem.read_slice(gpa, &mut buf[off..off + len]).is_err() {
                        read_ok = false;
                        break;
                    }
                    off += len;
                }
                if !read_ok {
                    self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                    self.slots[slot_id].endpoints[dci].dcs = dcs;
                    self.slots[slot_id].endpoints[dci].clear_parked();
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        last_trb.interrupter_target(),
                        Trb::transfer_event(
                            last_gpa,
                            total_len as u32,
                            CC_DATA_BUFFER_ERROR,
                            slot_id as u8,
                            dci as u8,
                            false,
                        ),
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                    continue;
                }
            }

            let td_token = match self.slots[slot_id].endpoints[dci].pending_td_token {
                Some(tok) => tok,
                None => {
                    let tok = self.alloc_td_token();
                    self.slots[slot_id].endpoints[dci].pending_td_token = Some(tok);
                    tok
                }
            };

            let port_num = self.slots[slot_id].port_num;
            let res = if self.slot_port_is_live(slot_id) {
                if let Some(ref mut dev) = self.ports[(port_num - 1) as usize].device {
                    dev.data_transfer_with_token(td_token, usb_ep_addr, ep_kind, &mut buf)
                } else {
                    UsbTransferResult::Error
                }
            } else {
                UsbTransferResult::Error
            };

            match res {
                UsbTransferResult::Nak => {
                    // Leave TD parked on the transfer ring with its token for async completion.
                    self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = start_ptr;
                    self.slots[slot_id].endpoints[dci].dcs = start_dcs;
                    self.slots[slot_id].endpoints[dci].has_parked_td = true;
                    break;
                }
                UsbTransferResult::Completed(actual) => {
                    self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                    self.slots[slot_id].endpoints[dci].dcs = dcs;
                    self.slots[slot_id].endpoints[dci].clear_parked();
                    let actual = actual.min(total_len);
                    if is_in && actual > 0 {
                        let mut off = 0usize;
                        let mut write_ok = true;
                        for &(gpa, len, _) in &segs {
                            if off >= actual {
                                break;
                            }
                            let chunk = len.min(actual - off);
                            if chunk > 0 {
                                if mem.write_slice(gpa, &buf[off..off + chunk]).is_err() {
                                    write_ok = false;
                                    break;
                                }
                                off += chunk;
                            }
                        }
                        if !write_ok {
                            self.post_event(
                                mem,
                                irq_line,
                                bme,
                                last_trb.interrupter_target(),
                                Trb::transfer_event(
                                    last_gpa,
                                    (total_len - off) as u32,
                                    CC_DATA_BUFFER_ERROR,
                                    slot_id as u8,
                                    dci as u8,
                                    false,
                                ),
                                msix_enabled,
                                intx_disabled,
                                actions,
                            );
                            continue;
                        }
                    }
                    let residual = (total_len - actual) as u32;
                    let is_short = is_in && actual < total_len;
                    let cc = if is_short {
                        CC_SHORT_PACKET
                    } else {
                        CC_SUCCESS
                    };
                    if !event_data_trbs.is_empty() {
                        for ed in event_data_trbs {
                            if ed.ioc() || (is_short && any_isp) {
                                self.post_event(
                                    mem,
                                    irq_line,
                                    bme,
                                    ed.interrupter_target(),
                                    Trb::transfer_event(
                                        ed.param,
                                        actual as u32,
                                        cc,
                                        slot_id as u8,
                                        dci as u8,
                                        true,
                                    ),
                                    msix_enabled,
                                    intx_disabled,
                                    actions,
                                );
                            }
                        }
                    } else if last_trb.ioc() || (is_short && any_isp) {
                        self.post_event(
                            mem,
                            irq_line,
                            bme,
                            last_trb.interrupter_target(),
                            Trb::transfer_event(
                                last_gpa,
                                residual,
                                cc,
                                slot_id as u8,
                                dci as u8,
                                false,
                            ),
                            msix_enabled,
                            intx_disabled,
                            actions,
                        );
                    }
                }
                UsbTransferResult::Stall => {
                    self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                    self.slots[slot_id].endpoints[dci].dcs = dcs;
                    self.slots[slot_id].endpoints[dci].clear_parked();
                    self.slots[slot_id].endpoints[dci].ep_state = EP_STATE_HALTED;
                    self.sync_output_ep_ctx(mem, slot_id, dci);
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        last_trb.interrupter_target(),
                        Trb::transfer_event(
                            last_gpa,
                            total_len as u32,
                            CC_STALL_ERROR,
                            slot_id as u8,
                            dci as u8,
                            false,
                        ),
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                    break;
                }
                UsbTransferResult::Babble => {
                    self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                    self.slots[slot_id].endpoints[dci].dcs = dcs;
                    self.slots[slot_id].endpoints[dci].clear_parked();
                    self.slots[slot_id].endpoints[dci].ep_state = EP_STATE_HALTED;
                    self.sync_output_ep_ctx(mem, slot_id, dci);
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        last_trb.interrupter_target(),
                        Trb::transfer_event(
                            last_gpa,
                            total_len as u32,
                            CC_BABBLE_DETECTED,
                            slot_id as u8,
                            dci as u8,
                            false,
                        ),
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                    break;
                }
                UsbTransferResult::Error => {
                    self.slots[slot_id].endpoints[dci].tr_dequeue_ptr = ptr;
                    self.slots[slot_id].endpoints[dci].dcs = dcs;
                    self.slots[slot_id].endpoints[dci].clear_parked();
                    self.slots[slot_id].endpoints[dci].ep_state = EP_STATE_HALTED;
                    self.sync_output_ep_ctx(mem, slot_id, dci);
                    self.post_event(
                        mem,
                        irq_line,
                        bme,
                        last_trb.interrupter_target(),
                        Trb::transfer_event(
                            last_gpa,
                            total_len as u32,
                            CC_USB_TRANSACTION_ERROR,
                            slot_id as u8,
                            dci as u8,
                            false,
                        ),
                        msix_enabled,
                        intx_disabled,
                        actions,
                    );
                    break;
                }
            }
        }
    }
}

fn create_nonblocking_wake_pipe() -> Option<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return None;
    }
    for &fd in &fds {
        unsafe {
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let flags = libc::fcntl(fd, libc::F_GETFL, 0);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }
    Some(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Handle to the background post-confinement xHCI asynchronous URB/HID poller thread.
#[allow(dead_code)]
pub struct XhciPollerHandle {
    shutdown: Arc<AtomicBool>,
    xhci: Weak<XhciController>,
    thread: Option<JoinHandle<()>>,
}

#[allow(dead_code)]
impl XhciPollerHandle {
    pub fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(ctrl) = self.xhci.upgrade() {
            ctrl.wake_poller();
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for XhciPollerHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(ctrl) = self.xhci.upgrade() {
            ctrl.wake_poller();
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

/// Thread-safe xHCI 1.1 PCIe USB Host Controller.
pub struct XhciController {
    mem: Arc<GuestMemory>,
    irq_line: IrqLine,
    msix: Mutex<Option<Arc<MsixState>>>,
    bus_master: AtomicBool,
    intx_disabled: AtomicBool,
    start_time: Instant,
    wake_pipe: Option<(OwnedFd, OwnedFd)>,
    state: Mutex<XhciState>,
}

impl XhciController {
    pub fn new(mem: Arc<GuestMemory>, irq_line: IrqLine) -> Self {
        Self {
            mem,
            irq_line,
            msix: Mutex::new(None),
            bus_master: AtomicBool::new(true),
            intx_disabled: AtomicBool::new(false),
            start_time: Instant::now(),
            wake_pipe: create_nonblocking_wake_pipe(),
            state: Mutex::new(XhciState::new()),
        }
    }

    /// Wakes the async poller thread immediately (safe to call from any thread).
    pub fn wake_poller(&self) {
        if let Some((_, ref tx)) = self.wake_pipe {
            let byte = [1u8; 1];
            let _ = unsafe {
                libc::write(
                    tx.as_raw_fd(),
                    byte.as_ptr().cast::<libc::c_void>(),
                    byte.len(),
                )
            };
        }
    }

    fn drain_wake_pipe(&self) {
        if let Some((ref rx, _)) = self.wake_pipe {
            let mut buf = [0u8; 64];
            loop {
                let n = unsafe {
                    libc::read(
                        rx.as_raw_fd(),
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n <= 0 {
                    break;
                }
            }
        }
    }

    /// Returns a `Weak`-backed wake callback suitable for `VirtualHidHandle::set_on_push`.
    #[allow(dead_code)]
    pub fn wake_callback(self: &Arc<Self>) -> Arc<dyn Fn() + Send + Sync> {
        let weak = Arc::downgrade(self);
        Arc::new(move || {
            if let Some(ctrl) = weak.upgrade() {
                ctrl.wake_poller();
            }
        })
    }

    fn collect_poll_fds(&self) -> Vec<RawFd> {
        let st = self.state.lock().unwrap();
        let mut fds = Vec::new();
        for port in &st.ports {
            if let Some(ref dev) = port.device {
                if let Some(fd) = dev.poll_fd() {
                    fds.push(fd);
                }
            }
        }
        fds
    }

    /// Spawns a post-confinement background poller/reaper thread that waits on host
    /// `usbdevfs` FDs (`POLLOUT`) and `VirtualHidHandle` wakeups and completes parked
    /// Control, Bulk, and Interrupt TDs via `poll_async_transfers()`.
    #[allow(dead_code)]
    pub fn spawn_async_poller(self: &Arc<Self>) -> Result<XhciPollerHandle, String> {
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&shutdown);
        let weak = Arc::downgrade(self);
        let weak_handle = Arc::downgrade(self);
        let thread = std::thread::Builder::new()
            .name("kido-xhci-poll".to_string())
            .spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    let Some(ctrl) = weak.upgrade() else {
                        break;
                    };
                    let mut pfds = Vec::with_capacity(XHCI_MAX_PORTS + 1);
                    if let Some((ref rx, _)) = ctrl.wake_pipe {
                        pfds.push(libc::pollfd {
                            fd: rx.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        });
                    }
                    for fd in ctrl.collect_poll_fds() {
                        pfds.push(libc::pollfd {
                            fd,
                            events: libc::POLLOUT | libc::POLLERR | libc::POLLHUP,
                            revents: 0,
                        });
                    }
                    if pfds.is_empty() {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    } else {
                        let _ = unsafe {
                            libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 50)
                        };
                        ctrl.drain_wake_pipe();
                    }
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    ctrl.poll_async_transfers();
                }
            })
            .map_err(|e| format!("spawn kido-xhci-poll thread: {e}"))?;
        Ok(XhciPollerHandle {
            shutdown,
            xhci: weak_handle,
            thread: Some(thread),
        })
    }

    fn msix_enabled(&self) -> bool {
        self.msix
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|m| m.enabled())
    }

    fn flush_msix_actions(&self, actions: IrqActions) {
        if !actions.msix_vectors.is_empty() {
            if let Some(ref msix) = *self.msix.lock().unwrap() {
                for vec in actions.msix_vectors {
                    let _ = msix.fire(vec);
                }
            }
        }
    }

    /// Attaches a `UsbDevice` to the first free root-hub port matching its speed
    /// (ports 1..=4 for USB 2.0, ports 5..=8 for USB 3.0). Returns the 1-based port number.
    pub fn attach_device(&self, device: Box<dyn UsbDevice>) -> Result<u8, String> {
        let is_usb3 = device.speed().is_usb3();
        let range = if is_usb3 {
            XHCI_USB2_PORTS..XHCI_MAX_PORTS
        } else {
            0..XHCI_USB2_PORTS
        };
        let bme = self.bus_master.load(Ordering::Acquire);
        let msix_en = self.msix_enabled();
        let intx_dis = self.intx_disabled.load(Ordering::Acquire);
        let mut actions = IrqActions::default();

        let port_id = {
            let mut st = self.state.lock().unwrap();
            let chosen = range
                .into_iter()
                .find(|&idx| st.ports[idx].device.is_none())
                .ok_or_else(|| {
                    format!(
                        "no free {} xHCI root-hub ports available",
                        if is_usb3 { "USB 3.0" } else { "USB 2.0" }
                    )
                })?;
            let speed_bits = device.speed().psi() << PORTSC_SPEED_SHIFT;
            let port = &mut st.ports[chosen];
            port.device = Some(device);
            port.bump_attach_gen();
            if port.is_usb3 {
                port.portsc = (port.portsc & (PORTSC_PP | PORTSC_PIC_MASK | PORTSC_WAKE_MASK))
                    | PORTSC_CCS
                    | PORTSC_PED
                    | (PLS_U0 << PORTSC_PLS_SHIFT)
                    | speed_bits
                    | PORTSC_CSC;
            } else {
                port.portsc = (port.portsc & (PORTSC_PP | PORTSC_PIC_MASK | PORTSC_WAKE_MASK))
                    | PORTSC_CCS
                    | (PLS_POLLING << PORTSC_PLS_SHIFT)
                    | speed_bits
                    | PORTSC_CSC;
            }
            let pid = (chosen + 1) as u8;
            st.usbsts |= USBSTS_PCD;
            if st.running() {
                st.post_event(
                    &self.mem,
                    &self.irq_line,
                    bme,
                    0,
                    Trb::port_status_change(pid),
                    msix_en,
                    intx_dis,
                    &mut actions,
                );
            }
            pid
        };
        self.flush_msix_actions(actions);
        self.wake_poller();
        Ok(port_id)
    }

    /// Detaches the device from 1-based root-hub `port_id` and emits a Port Status Change Event.
    #[allow(dead_code)]
    pub fn detach_device(&self, port_id: u8) -> Result<(), String> {
        if port_id == 0 || (port_id as usize) > XHCI_MAX_PORTS {
            return Err(format!("invalid xHCI port {port_id} (must be 1..={XHCI_MAX_PORTS})"));
        }
        let bme = self.bus_master.load(Ordering::Acquire);
        let msix_en = self.msix_enabled();
        let intx_dis = self.intx_disabled.load(Ordering::Acquire);
        let mut actions = IrqActions::default();

        let mut detached_dev = {
            let mut st = self.state.lock().unwrap();
            let old_dev = {
                let port = &mut st.ports[(port_id - 1) as usize];
                let Some(old_dev) = port.device.take() else {
                    return Err(format!("xHCI port {port_id} has no attached device"));
                };
                port.bump_attach_gen();
                port.portsc = (port.portsc & (PORTSC_PP | PORTSC_PIC_MASK | PORTSC_WAKE_MASK))
                    | (PLS_RXDETECT << PORTSC_PLS_SHIFT)
                    | PORTSC_CSC;
                old_dev
            };
            // Invalidate backend URB tokens on bound slots while preserving `has_parked_td`
            // so a guest Stop Endpoint still emits `CC_STOPPED_LENGTH_INVALID` once.
            for slot in &mut st.slots[1..=XHCI_MAX_SLOTS] {
                if slot.enabled && slot.port_num == port_id {
                    for ep in &mut slot.endpoints[1..32] {
                        ep.pending_td_token = None;
                    }
                }
            }
            st.usbsts |= USBSTS_PCD;
            if st.running() {
                st.post_event(
                    &self.mem,
                    &self.irq_line,
                    bme,
                    0,
                    Trb::port_status_change(port_id),
                    msix_en,
                    intx_dis,
                    &mut actions,
                );
            }
            old_dev
        };
        detached_dev.cancel_all();
        drop(detached_dev);
        self.flush_msix_actions(actions);
        self.wake_poller();
        Ok(())
    }

    /// Drains ready host URB completions, detaches permanently disconnected host
    /// devices (preventing `POLLHUP` spin), and completes any parked Control, Bulk,
    /// or Interrupt transfer descriptors across all enabled slots and running endpoints.
    pub fn poll_async_transfers(&self) {
        let bme = self.bus_master.load(Ordering::Acquire);
        let msix_en = self.msix_enabled();
        let intx_dis = self.intx_disabled.load(Ordering::Acquire);
        let mut disconnected_ports = Vec::new();
        let mut actions = IrqActions::default();
        {
            let mut st = self.state.lock().unwrap();
            for (idx, port) in st.ports.iter_mut().enumerate() {
                if let Some(ref mut dev) = port.device {
                    dev.poll_completions();
                    if dev.is_disconnected() {
                        disconnected_ports.push((idx + 1) as u8);
                    }
                }
            }
            if bme && st.running() {
                for sid in 1..=XHCI_MAX_SLOTS {
                    if !st.slots[sid].enabled || !st.slot_port_is_live(sid) {
                        continue;
                    }
                    let port_num = st.slots[sid].port_num;
                    if disconnected_ports.contains(&port_num) {
                        continue;
                    }
                    for dci in 1..32usize {
                        let ep = &st.slots[sid].endpoints[dci];
                        if !ep.enabled || ep.ep_state != EP_STATE_RUNNING {
                            continue;
                        }
                        let (usb_ep_addr, _) = dci_to_usb_ep(dci as u8);
                        let has_parked = ep.has_parked_td;
                        let ready = st.ports[(port_num - 1) as usize]
                            .device
                            .as_ref()
                            .is_some_and(|d| {
                                d.has_ready_transfer(usb_ep_addr)
                                    || (ep.ep_type == EP_TYPE_INTR_IN
                                        && d.has_pending_interrupt(usb_ep_addr))
                            });
                        if ready && (has_parked || ep.ep_type == EP_TYPE_INTR_IN) {
                            st.process_transfer_ring(
                                &self.mem,
                                &self.irq_line,
                                bme,
                                sid,
                                dci,
                                msix_en,
                                intx_dis,
                                &mut actions,
                            );
                        }
                    }
                    if st.ports[(port_num - 1) as usize]
                        .device
                        .as_ref()
                        .is_some_and(|d| d.is_disconnected())
                        && !disconnected_ports.contains(&port_num)
                    {
                        disconnected_ports.push(port_num);
                    }
                }
            }
        }
        self.flush_msix_actions(actions);
        for port_id in disconnected_ports {
            let _ = self.detach_device(port_id);
        }
    }

    /// Backwards-compatible wrapper that polls all asynchronous USB endpoints.
    #[allow(dead_code)]
    pub fn poll_interrupt_endpoints(&self) {
        self.poll_async_transfers();
    }

    fn read_cap_dword(&self, offset: u64) -> u32 {
        match offset {
            0x00 => (XHCI_HCIVERSION << 16) | XHCI_CAPLENGTH,
            // HCSPARAMS1: MaxPorts[31:24]=8, MaxIntrs[18:8]=4 (>= 3!), MaxSlots[7:0]=16
            0x04 => {
                ((XHCI_MAX_PORTS as u32) << 24)
                    | ((XHCI_MAX_INTRS as u32) << 8)
                    | (XHCI_MAX_SLOTS as u32)
            }
            // HCSPARAMS2: ERSTMax[7:4]=4 (16 entries), MaxScratchpad=0
            0x08 => 4 << 4,
            // HCSPARAMS3: U2 Exit Latency = 0x100 us, U1 Exit Latency = 0x0A us
            0x0c => (0x0100 << 16) | 0x0a,
            // HCCPARAMS1: xECP[31:16]=0x200 (0x0800>>2), NSS=1, PPC=1, CSZ=0 (32B), AC64=1
            0x10 => (((XHCI_XECP_BASE >> 2) as u32) << 16) | (1 << 7) | (1 << 3) | 1,
            // DBOFF
            0x14 => XHCI_DB_BASE as u32,
            // RTSOFF
            0x18 => XHCI_RTS_BASE as u32,
            // HCCPARAMS2
            0x1c => 0,
            _ => 0,
        }
    }

    fn read_xecp_dword(&self, rel: u64) -> u32 {
        match rel {
            // Supported Protocol Capability 0: USB 2.00 (ports 1..4), next = +4 dwords (0x0810), HLC=0
            0x00 => (0x02 << 24) | (0x04 << 8) | 0x02,
            0x04 => u32::from_le_bytes(*b"USB "),
            0x08 => ((XHCI_USB2_PORTS as u32) << 8) | 1,
            0x0c => 0,
            // Supported Protocol Capability 1: USB 3.10 (aligned with SBRN=0x31), ports 5..8, next = 0
            0x10 => (0x03 << 24) | (0x10 << 16) | 0x02,
            0x14 => u32::from_le_bytes(*b"USB "),
            0x18 => ((XHCI_USB3_PORTS as u32) << 8) | ((XHCI_USB2_PORTS + 1) as u32),
            0x1c => 0,
            _ => 0,
        }
    }

    fn read_dword_locked(&self, st: &XhciState, offset: u64) -> u32 {
        if offset < XHCI_OP_BASE {
            return self.read_cap_dword(offset);
        }
        if (XHCI_OP_BASE..XHCI_PORT_BASE).contains(&offset) {
            let rel = offset - XHCI_OP_BASE;
            return match rel {
                OP_USBCMD => st.usbcmd,
                OP_USBSTS => st.usbsts,
                OP_PAGESIZE => XHCI_PAGESIZE_4K,
                OP_DNCTRL => st.dnctrl,
                // Per xHCI 1.1 Table 5-24, CRCR reads return only CRR (bit 3).
                OP_CRCR_LO => if st.cmd_ring_running { CRCR_CRR as u32 } else { 0 },
                OP_CRCR_HI => 0,
                OP_DCBAAP_LO => (st.dcbaap as u32) & !0x3f,
                OP_DCBAAP_HI => (st.dcbaap >> 32) as u32,
                OP_CONFIG => st.config,
                _ => 0,
            };
        }
        let port_end = XHCI_PORT_BASE + (XHCI_MAX_PORTS as u64) * 0x10;
        if (XHCI_PORT_BASE..port_end).contains(&offset) {
            let rel = offset - XHCI_PORT_BASE;
            let idx = (rel / 0x10) as usize;
            let reg = rel % 0x10;
            let port = &st.ports[idx];
            return match reg {
                0x00 => port.portsc,
                0x04 => port.portpmsc,
                0x08 => port.portli,
                0x0c => port.porthlpmc,
                _ => 0,
            };
        }
        if (XHCI_XECP_BASE..XHCI_XECP_BASE + 0x40).contains(&offset) {
            return self.read_xecp_dword(offset - XHCI_XECP_BASE);
        }
        if (XHCI_RTS_BASE..XHCI_RTS_BASE + 0x20 + (XHCI_MAX_INTRS as u64) * 0x20).contains(&offset) {
            let rel = offset - XHCI_RTS_BASE;
            if rel == 0x00 {
                // MFINDEX: 125 us microframes, 14-bit counter
                let ticks = (self.start_time.elapsed().as_micros() / 125) as u32;
                return ticks & 0x3fff;
            }
            if rel >= 0x20 {
                let irel = rel - 0x20;
                let idx = (irel / 0x20) as usize;
                let reg = irel % 0x20;
                let intr = &st.intrs[idx];
                return match reg {
                    0x00 => intr.iman,
                    0x04 => intr.imod,
                    0x08 => intr.erstsz,
                    0x10 => (intr.erstba as u32) & !0x3f,
                    0x14 => (intr.erstba >> 32) as u32,
                    0x18 => {
                        ((intr.erdp as u32) & !(ERDP_EHB as u32))
                            | if intr.ehb { ERDP_EHB as u32 } else { 0 }
                    }
                    0x1c => (intr.erdp >> 32) as u32,
                    _ => 0,
                };
            }
        }
        0
    }

    /// Strips W1C/RW1CS/command-trigger bits from the untouched bytes of a partial sub-dword
    /// read-modify-write so untouched bytes never replay clears or side-effect triggers.
    fn sanitize_untouched_rmw_bits(offset: u64, untouched: u32) -> u32 {
        if (XHCI_OP_BASE..XHCI_PORT_BASE).contains(&offset) {
            return match offset - XHCI_OP_BASE {
                OP_USBCMD => untouched & !USBCMD_HCRST,
                OP_USBSTS => untouched & !USBSTS_W1C_MASK,
                OP_CRCR_LO => untouched & !((CRCR_CS | CRCR_CA) as u32),
                _ => untouched,
            };
        }
        let port_end = XHCI_PORT_BASE + (XHCI_MAX_PORTS as u64) * 0x10;
        if (XHCI_PORT_BASE..port_end).contains(&offset)
            && (offset - XHCI_PORT_BASE).is_multiple_of(0x10)
        {
            return untouched
                & !(PORTSC_W1C_MASK | PORTSC_PED | PORTSC_PR | PORTSC_WPR | PORTSC_LWS);
        }
        let rts_end = XHCI_RTS_BASE + 0x20 + (XHCI_MAX_INTRS as u64) * 0x20;
        if (XHCI_RTS_BASE + 0x20..rts_end).contains(&offset) {
            let reg = (offset - (XHCI_RTS_BASE + 0x20)) % 0x20;
            if reg == 0x00 {
                return untouched & !IMAN_IP;
            }
            if reg == 0x18 {
                return untouched & !(ERDP_EHB as u32);
            }
        }
        untouched
    }

    #[allow(clippy::too_many_arguments)]
    fn write_op_port_locked(
        &self,
        st: &mut XhciState,
        idx: usize,
        reg: u64,
        val: u32,
        bme: bool,
        msix_en: bool,
        intx_dis: bool,
        actions: &mut IrqActions,
    ) {
        match reg {
            0x00 => {
                // PORTSC write: preserve RO bits, clear RW1C change bits, handle PED/PR/WPR/LWS.
                let port = &mut st.ports[idx];
                let old = port.portsc;
                let cleared_w1c = old & !(val & PORTSC_W1C_MASK);
                let mut next = (cleared_w1c & !(PORTSC_PP | PORTSC_PIC_MASK | PORTSC_WAKE_MASK))
                    | (val & (PORTSC_PP | PORTSC_PIC_MASK | PORTSC_WAKE_MASK));

                // Per xHCI 1.1 Table 5-27: software writing 1 to PED disables the port without
                // setting PEC (PEC is reserved for hardware port errors).
                if (val & PORTSC_PED) != 0 && (old & PORTSC_PED) != 0 {
                    next &= !PORTSC_PED;
                }

                // LWS=1 writes PLS directly.
                if (val & PORTSC_LWS) != 0 {
                    next = (next & !PORTSC_PLS_MASK) | (val & PORTSC_PLS_MASK);
                }

                let warm_reset = port.is_usb3 && (val & PORTSC_WPR) != 0;
                let port_reset = (val & PORTSC_PR) != 0 || warm_reset;
                let mut emit_psc = false;

                if port_reset {
                    if let Some(ref mut dev) = port.device {
                        dev.reset();
                        let speed_bits = dev.speed().psi() << PORTSC_SPEED_SHIFT;
                        next = (next & !(PORTSC_PR | PORTSC_WPR | PORTSC_PLS_MASK | PORTSC_SPEED_MASK))
                            | PORTSC_CCS
                            | PORTSC_PED
                            | (PLS_U0 << PORTSC_PLS_SHIFT)
                            | speed_bits
                            | PORTSC_PRC;
                        if warm_reset {
                            next |= PORTSC_WRC;
                        }
                        emit_psc = true;
                    } else {
                        next = (next & !(PORTSC_PR | PORTSC_WPR | PORTSC_PED | PORTSC_PLS_MASK))
                            | (PLS_RXDETECT << PORTSC_PLS_SHIFT);
                    }
                }
                port.portsc = next;
                if port_reset {
                    port.bump_port_gen();
                    let port_num = (idx + 1) as u8;
                    // Invalidate backend URB tokens on bound slots while preserving `has_parked_td`
                    // so a guest Stop Endpoint still emits `CC_STOPPED_LENGTH_INVALID` once.
                    for slot in &mut st.slots[1..=XHCI_MAX_SLOTS] {
                        if slot.enabled && slot.port_num == port_num {
                            for ep in &mut slot.endpoints[1..32] {
                                ep.pending_td_token = None;
                            }
                        }
                    }
                }
                if emit_psc {
                    st.usbsts |= USBSTS_PCD;
                    if st.running() {
                        st.post_event(
                            &self.mem,
                            &self.irq_line,
                            bme,
                            0,
                            Trb::port_status_change((idx + 1) as u8),
                            msix_en,
                            intx_dis,
                            actions,
                        );
                    }
                }
            }
            0x04 => st.ports[idx].portpmsc = val,
            0x0c => st.ports[idx].porthlpmc = val,
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_qword_locked(
        &self,
        st: &mut XhciState,
        offset: u64,
        val: u64,
        bme: bool,
        msix_en: bool,
        intx_dis: bool,
        actions: &mut IrqActions,
    ) {
        if offset == XHCI_OP_BASE + OP_CRCR_LO {
            self.handle_crcr_write(st, val, true, bme, msix_en, intx_dis, actions);
            return;
        }
        if offset == XHCI_OP_BASE + OP_DCBAAP_LO {
            st.dcbaap = val & !0x3f;
            return;
        }
        let rts_end = XHCI_RTS_BASE + 0x20 + (XHCI_MAX_INTRS as u64) * 0x20;
        if (XHCI_RTS_BASE + 0x20..rts_end).contains(&offset) {
            let irel = offset - (XHCI_RTS_BASE + 0x20);
            let idx = (irel / 0x20) as usize;
            let reg = irel % 0x20;
            if reg == 0x10 {
                let intr = &mut st.intrs[idx];
                intr.erstba = val & !0x3f;
                intr.enqueue_idx = 0;
                intr.pcs = true;
                intr.ring_full = false;
                if bme {
                    let _ = intr.load_segment(&self.mem, 0);
                }
                return;
            }
            if reg == 0x18 {
                let clear_ehb = (val & ERDP_EHB) != 0;
                st.intrs[idx].erdp_ehb_clear_pending = false;
                self.finish_erdp_write(
                    st,
                    idx,
                    val & !ERDP_EHB,
                    clear_ehb,
                    msix_en,
                    intx_dis,
                    actions,
                );
                return;
            }
        }
        // Fallback: split into two aligned dword writes.
        self.write_dword_locked(st, offset, val as u32, bme, msix_en, intx_dis, actions);
        self.write_dword_locked(
            st,
            offset + 4,
            (val >> 32) as u32,
            bme,
            msix_en,
            intx_dis,
            actions,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_crcr_write(
        &self,
        st: &mut XhciState,
        new_raw: u64,
        check_stop_abort: bool,
        bme: bool,
        msix_en: bool,
        intx_dis: bool,
        actions: &mut IrqActions,
    ) {
        if check_stop_abort && ((new_raw & CRCR_CA) != 0 || (new_raw & CRCR_CS) != 0) {
            // Per xHCI 1.1 Sec 5.4.5: CS/CA only take effect while CRR == 1.
            if !st.cmd_ring_running {
                return;
            }
            let aborted = (new_raw & CRCR_CA) != 0;
            st.cmd_ring_running = false;
            let ptr = st.cmd_ring_ptr;
            if aborted {
                st.post_event(
                    &self.mem,
                    &self.irq_line,
                    bme,
                    0,
                    Trb::command_completion(ptr, CC_COMMAND_ABORTED, 0),
                    msix_en,
                    intx_dis,
                    actions,
                );
            }
            st.post_event(
                &self.mem,
                &self.irq_line,
                bme,
                0,
                Trb::command_completion(ptr, CC_COMMAND_RING_STOPPED, 0),
                msix_en,
                intx_dis,
                actions,
            );
            return;
        }
        if !st.cmd_ring_running {
            st.crcr_raw = new_raw & !(CRCR_CS | CRCR_CA | CRCR_CRR);
            st.cmd_ring_ptr = st.crcr_raw & !0x3f;
            st.cmd_ring_pcs = (st.crcr_raw & CRCR_RCS) != 0;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_erdp_write(
        &self,
        st: &mut XhciState,
        idx: usize,
        new_erdp: u64,
        clear_ehb: bool,
        msix_en: bool,
        intx_dis: bool,
        actions: &mut IrqActions,
    ) {
        let intr = &mut st.intrs[idx];
        let old_ptr = intr.erdp & !0x0f;
        intr.erdp = new_erdp & !ERDP_EHB;
        let ptr_moved = (intr.erdp & !0x0f) != old_ptr;
        if clear_ehb {
            intr.ehb = false;
            intr.ring_full = false;
        } else if ptr_moved {
            intr.ring_full = false;
        }
        // Per xHCI 1.1 Section 4.17.2: if EHB is clear and ring still has unread events, re-trigger.
        if !intr.ehb && intr.has_unread_events() {
            intr.iman |= IMAN_IP;
            st.usbsts |= USBSTS_EINT;
            st.maybe_fire_interrupter(idx, &self.irq_line, msix_en, intx_dis, actions);
        } else {
            st.sync_intx_locked(&self.irq_line, msix_en, intx_dis);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_dword_locked(
        &self,
        st: &mut XhciState,
        offset: u64,
        val: u32,
        bme: bool,
        msix_en: bool,
        intx_dis: bool,
        actions: &mut IrqActions,
    ) {
        if (XHCI_OP_BASE..XHCI_PORT_BASE).contains(&offset) {
            let rel = offset - XHCI_OP_BASE;
            match rel {
                OP_USBCMD => {
                    if (val & USBCMD_HCRST) != 0 {
                        st.reset();
                        self.irq_line.set_level(false);
                        return;
                    }
                    let was_running = st.running();
                    let was_inte = (st.usbcmd & USBCMD_INTE) != 0;
                    st.usbcmd = val & USBCMD_RW_MASK;
                    if st.running() {
                        st.usbsts &= !USBSTS_HCH;
                        if !was_running {
                            // Notify guest of any pre-attached devices once controller enters Run.
                            for idx in 0..XHCI_MAX_PORTS {
                                if (st.ports[idx].portsc & PORTSC_CSC) != 0 {
                                    st.usbsts |= USBSTS_PCD;
                                    st.post_event(
                                        &self.mem,
                                        &self.irq_line,
                                        bme,
                                        0,
                                        Trb::port_status_change((idx + 1) as u8),
                                        msix_en,
                                        intx_dis,
                                        actions,
                                    );
                                }
                            }
                        }
                    } else {
                        st.usbsts |= USBSTS_HCH;
                        st.cmd_ring_running = false;
                    }
                    // When USBCMD.INTE transitions 0 -> 1, re-evaluate all interrupters so
                    // already-pending MSI-X or INTx events are delivered immediately.
                    if !was_inte && (st.usbcmd & USBCMD_INTE) != 0 {
                        for idx in 0..XHCI_MAX_INTRS {
                            st.maybe_fire_interrupter(
                                idx,
                                &self.irq_line,
                                msix_en,
                                intx_dis,
                                actions,
                            );
                        }
                    }
                    st.sync_intx_locked(&self.irq_line, msix_en, intx_dis);
                }
                OP_USBSTS => {
                    st.usbsts &= !(val & USBSTS_W1C_MASK);
                    st.sync_intx_locked(&self.irq_line, msix_en, intx_dis);
                }
                OP_DNCTRL => st.dnctrl = val & 0xffff,
                OP_CRCR_LO => {
                    let combined = (st.crcr_raw & 0xffff_ffff_0000_0000) | (val as u64);
                    self.handle_crcr_write(st, combined, true, bme, msix_en, intx_dis, actions);
                }
                OP_CRCR_HI => {
                    let combined = (st.crcr_raw & 0x0000_0000_ffff_ffff) | ((val as u64) << 32);
                    self.handle_crcr_write(st, combined, false, bme, msix_en, intx_dis, actions);
                }
                OP_DCBAAP_LO => {
                    st.dcbaap = (st.dcbaap & 0xffff_ffff_0000_0000) | ((val as u64) & !0x3f);
                }
                OP_DCBAAP_HI => {
                    st.dcbaap = (st.dcbaap & 0x0000_0000_ffff_ffff) | ((val as u64) << 32);
                }
                OP_CONFIG => {
                    let max_slots = (val & 0xff).min(XHCI_MAX_SLOTS as u32);
                    st.config = (val & 0x300) | max_slots;
                }
                _ => {}
            }
            return;
        }

        let port_end = XHCI_PORT_BASE + (XHCI_MAX_PORTS as u64) * 0x10;
        if (XHCI_PORT_BASE..port_end).contains(&offset) {
            let rel = offset - XHCI_PORT_BASE;
            let idx = (rel / 0x10) as usize;
            let reg = rel % 0x10;
            self.write_op_port_locked(st, idx, reg, val, bme, msix_en, intx_dis, actions);
            return;
        }

        let rts_end = XHCI_RTS_BASE + 0x20 + (XHCI_MAX_INTRS as u64) * 0x20;
        if (XHCI_RTS_BASE + 0x20..rts_end).contains(&offset) {
            let irel = offset - (XHCI_RTS_BASE + 0x20);
            let idx = (irel / 0x20) as usize;
            let reg = irel % 0x20;
            match reg {
                0x00 => {
                    let intr = &mut st.intrs[idx];
                    if (val & IMAN_IP) != 0 {
                        intr.iman &= !IMAN_IP;
                    }
                    intr.iman = (intr.iman & !IMAN_IE) | (val & IMAN_IE);
                    if (intr.iman & (IMAN_IP | IMAN_IE)) == (IMAN_IP | IMAN_IE) {
                        st.maybe_fire_interrupter(
                            idx,
                            &self.irq_line,
                            msix_en,
                            intx_dis,
                            actions,
                        );
                    } else {
                        st.sync_intx_locked(&self.irq_line, msix_en, intx_dis);
                    }
                }
                0x04 => st.intrs[idx].imod = val,
                0x08 => st.intrs[idx].erstsz = val & 0xffff,
                0x10 => {
                    let intr = &mut st.intrs[idx];
                    intr.erstba = (intr.erstba & 0xffff_ffff_0000_0000) | ((val as u64) & !0x3f);
                    intr.enqueue_idx = 0;
                    intr.pcs = true;
                    intr.ring_full = false;
                    if bme {
                        let _ = intr.load_segment(&self.mem, 0);
                    }
                }
                0x14 => {
                    let intr = &mut st.intrs[idx];
                    intr.erstba = (intr.erstba & 0x0000_0000_ffff_ffff) | ((val as u64) << 32);
                    intr.enqueue_idx = 0;
                    intr.pcs = true;
                    intr.ring_full = false;
                    if bme {
                        let _ = intr.load_segment(&self.mem, 0);
                    }
                }
                0x18 => {
                    // Split 32-bit ERDP_LO write (e.g. Linux lo_hi_writeq): update low 32 bits
                    // and latch EHB clear until ERDP_HI completes so >=4 GiB GPAs are never
                    // compared in truncated form.
                    let intr = &mut st.intrs[idx];
                    intr.erdp = (intr.erdp & 0xffff_ffff_0000_0000) | ((val as u64) & !ERDP_EHB);
                    if ((val as u64) & ERDP_EHB) != 0 {
                        intr.erdp_ehb_clear_pending = true;
                    }
                }
                0x1c => {
                    let combined =
                        (st.intrs[idx].erdp & 0x0000_0000_ffff_ffff) | ((val as u64) << 32);
                    let clear_ehb = std::mem::take(&mut st.intrs[idx].erdp_ehb_clear_pending);
                    self.finish_erdp_write(
                        st,
                        idx,
                        combined,
                        clear_ehb,
                        msix_en,
                        intx_dis,
                        actions,
                    );
                }
                _ => {}
            }
            return;
        }

        let db_end = XHCI_DB_BASE + ((XHCI_MAX_SLOTS + 1) as u64) * 4;
        if (XHCI_DB_BASE..db_end).contains(&offset) {
            if !bme {
                return;
            }
            let slot_idx = ((offset - XHCI_DB_BASE) / 4) as usize;
            let target = (val & 0xff) as usize;
            if slot_idx == 0 {
                if target == 0 {
                    st.process_command_ring(
                        &self.mem,
                        &self.irq_line,
                        bme,
                        msix_en,
                        intx_dis,
                        actions,
                    );
                }
            } else if slot_idx <= XHCI_MAX_SLOTS && (1..=31).contains(&target) {
                st.process_transfer_ring(
                    &self.mem,
                    &self.irq_line,
                    bme,
                    slot_idx,
                    target,
                    msix_en,
                    intx_dis,
                    actions,
                );
                if st.slots[slot_idx].endpoints[target]
                    .pending_td_token
                    .is_some()
                {
                    self.wake_poller();
                }
            }
        }
    }
}

impl PciMmioDevice for XhciController {
    fn pci_vendor_id(&self) -> u16 {
        PCI_VENDOR_XHCI
    }

    fn pci_device_id(&self) -> u16 {
        PCI_DEVICE_XHCI
    }

    fn pci_subsystem_vendor_id(&self) -> u16 {
        PCI_VENDOR_XHCI
    }

    fn pci_subsystem_id(&self) -> u16 {
        PCI_DEVICE_XHCI
    }

    fn pci_class_code(&self) -> u32 {
        PCI_CLASS_XHCI
    }

    fn pci_revision_id(&self) -> u8 {
        PCI_REV_XHCI
    }

    fn bar0_size(&self) -> u64 {
        XHCI_BAR0_SIZE
    }

    fn init_extra_config(&self, cfg: &mut [u8; 256]) {
        cfg[XHCI_PCI_REG_SBRN] = XHCI_SBRN_USB31;
        cfg[XHCI_PCI_REG_FLADJ] = XHCI_FLADJ_DEFAULT;
    }

    fn write_extra_config(&self, cfg: &mut [u8; 256], idx: usize, byte: u8) -> bool {
        if idx == XHCI_PCI_REG_FLADJ {
            cfg[idx] = byte;
            return true;
        }
        false
    }

    fn bar0_read(&self, offset: u64, data: &mut [u8]) {
        let st = self.state.lock().unwrap();
        if data.len() == 8 && (offset & 7) == 0 {
            let lo = self.read_dword_locked(&st, offset);
            let hi = self.read_dword_locked(&st, offset + 4);
            let val = ((hi as u64) << 32) | (lo as u64);
            data.copy_from_slice(&val.to_le_bytes());
            return;
        }
        if data.len() == 4 && (offset & 3) == 0 {
            let val = self.read_dword_locked(&st, offset);
            data.copy_from_slice(&val.to_le_bytes());
            return;
        }
        let mut pos = 0usize;
        while pos < data.len() {
            let cur_off = offset + pos as u64;
            let aligned = cur_off & !3;
            let shift = (cur_off & 3) as usize;
            let chunk = (4 - shift).min(data.len() - pos);
            let word = self.read_dword_locked(&st, aligned).to_le_bytes();
            data[pos..pos + chunk].copy_from_slice(&word[shift..shift + chunk]);
            pos += chunk;
        }
    }

    fn bar0_write(&self, offset: u64, data: &[u8]) {
        let bme = self.bus_master.load(Ordering::Acquire);
        let msix_en = self.msix_enabled();
        let intx_dis = self.intx_disabled.load(Ordering::Acquire);
        let mut actions = IrqActions::default();
        {
            let mut st = self.state.lock().unwrap();
            if data.len() == 8 && (offset & 7) == 0 {
                let val = u64::from_le_bytes(data.try_into().unwrap());
                self.write_qword_locked(&mut st, offset, val, bme, msix_en, intx_dis, &mut actions);
            } else if data.len() == 4 && (offset & 3) == 0 {
                let val = u32::from_le_bytes(data.try_into().unwrap());
                self.write_dword_locked(&mut st, offset, val, bme, msix_en, intx_dis, &mut actions);
            } else if !data.is_empty() {
                let mut pos = 0usize;
                while pos < data.len() {
                    let cur_off = offset + pos as u64;
                    let aligned = cur_off & !3;
                    let shift = (cur_off & 3) as usize;
                    let chunk = (4 - shift).min(data.len() - pos);
                    let mut mask = 0u32;
                    let mut new_val = 0u32;
                    for i in 0..chunk {
                        let byte_shift = (shift + i) * 8;
                        mask |= 0xffu32 << byte_shift;
                        new_val |= (data[pos + i] as u32) << byte_shift;
                    }
                    let old_untouched = self.read_dword_locked(&st, aligned) & !mask;
                    let safe_old = Self::sanitize_untouched_rmw_bits(aligned, old_untouched);
                    let merged = safe_old | (new_val & mask);
                    self.write_dword_locked(
                        &mut st,
                        aligned,
                        merged,
                        bme,
                        msix_en,
                        intx_dis,
                        &mut actions,
                    );
                    pos += chunk;
                }
            }
        }
        self.flush_msix_actions(actions);
    }

    fn attach_msix(&self, msix: Arc<MsixState>) {
        *self.msix.lock().unwrap() = Some(msix);
    }

    fn set_bus_master(&self, enabled: bool) {
        self.bus_master.store(enabled, Ordering::Release);
    }

    fn set_intx_disabled(&self, disabled: bool) {
        self.intx_disabled.store(disabled, Ordering::Release);
        let msix_en = self.msix_enabled();
        let st = self.state.lock().unwrap();
        st.sync_intx_locked(&self.irq_line, msix_en, disabled);
    }

    fn isr_pending(&self) -> bool {
        let st = self.state.lock().unwrap();
        st.any_irq_pending()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irq::{test_util::MockSpiBackend, SpiMux};
    use crate::memory::{GuestMemory, RAM_BASE};
    use crate::pci::{PciBus, PCI_COMMAND_INTX_DISABLE};
    use crate::pci_msi::{
        Gicv2mFrame, MsiBackend, BAR1_MSIX_SIZE_MASK, GICV2M_BASE, GICV2M_REG_SETSPI_NS,
        PCI_CAP_ID_MSIX, PCI_MSIX_ENABLE,
    };
    use crate::usb::device::{USB_DESC_DEVICE, USB_DESC_HID_REPORT, USB_REQ_GET_DESCRIPTOR};
    use crate::usb::hid::{
        TouchContact, VirtualHidDevice, MAX_TOUCH_CONTACTS, TOUCH_INPUT_REPORT_BYTES,
        TOUCH_REPORT_ID_INPUT, VIRTUAL_HID_PRODUCT_MULTITOUCH, VIRTUAL_HID_VENDOR_ID,
    };
    use crate::usb::trb::{
        TRB_CTRL_CHAIN, TRB_CTRL_DIR_IN, TRB_CTRL_IDT, TRB_CTRL_IOC, TRB_CTRL_ISP,
        TRB_CTRL_TOGGLE_CYCLE, TRB_EVT_COMMAND_COMPLETION, TRB_EVT_PORT_STATUS_CHANGE,
        TRB_EVT_TRANSFER,
    };

    const DCBAA_GPA: u64 = RAM_BASE + 0x1000;
    const CMD_RING_GPA: u64 = RAM_BASE + 0x2000;
    const ERST_GPA: u64 = RAM_BASE + 0x3000;
    const EVT_RING_GPA: u64 = RAM_BASE + 0x4000;
    const INPUT_CTX_GPA: u64 = RAM_BASE + 0x5000;
    const DEV_CTX_GPA: u64 = RAM_BASE + 0x6000;
    const EP0_RING_GPA: u64 = RAM_BASE + 0x7000;
    const EP1_RING_GPA: u64 = RAM_BASE + 0x8000;
    const DATA_BUF_GPA: u64 = RAM_BASE + 0x9000;

    fn read32(xhci: &XhciController, off: u64) -> u32 {
        let mut b = [0u8; 4];
        xhci.bar0_read(off, &mut b);
        u32::from_le_bytes(b)
    }

    fn write32(xhci: &XhciController, off: u64, val: u32) {
        xhci.bar0_write(off, &val.to_le_bytes());
    }

    fn write64(xhci: &XhciController, off: u64, val: u64) {
        xhci.bar0_write(off, &val.to_le_bytes());
    }

    fn write_trb(mem: &GuestMemory, gpa: u64, trb: Trb) {
        mem.write_slice(gpa, &trb.to_bytes()).unwrap();
    }

    fn read_trb(mem: &GuestMemory, gpa: u64) -> Trb {
        let mut b = [0u8; 16];
        mem.read_slice(gpa, &mut b).unwrap();
        Trb::from_bytes(&b)
    }

    fn setup_controller(mem: &Arc<GuestMemory>) -> (XhciController, Arc<MockSpiBackend>) {
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend.clone());
        let xhci = XhciController::new(Arc::clone(mem), mux.line(5, 24));

        // Reset controller
        write32(&xhci, XHCI_OP_BASE + OP_USBCMD, USBCMD_HCRST);
        assert_eq!(read32(&xhci, XHCI_OP_BASE + OP_USBCMD) & USBCMD_HCRST, 0);
        assert_ne!(read32(&xhci, XHCI_OP_BASE + OP_USBSTS) & USBSTS_HCH, 0);

        // Configure MaxSlotsEn = 16, DCBAAP, CRCR (RCS=1), ERST0 (64 entries), ERDP, IMAN.IE
        write32(&xhci, XHCI_OP_BASE + OP_CONFIG, XHCI_MAX_SLOTS as u32);
        write64(&xhci, XHCI_OP_BASE + OP_DCBAAP_LO, DCBAA_GPA);
        write64(&xhci, XHCI_OP_BASE + OP_CRCR_LO, CMD_RING_GPA | CRCR_RCS);

        // ERST entry 0: base = EVT_RING_GPA, size = 64 TRBs
        mem.write_slice(ERST_GPA, &EVT_RING_GPA.to_le_bytes())
            .unwrap();
        mem.write_slice(ERST_GPA + 8, &64u32.to_le_bytes()).unwrap();
        write32(&xhci, XHCI_RTS_BASE + 0x20 + 0x08, 1); // ERSTSZ = 1
        write64(&xhci, XHCI_RTS_BASE + 0x20 + 0x18, EVT_RING_GPA); // ERDP
        write64(&xhci, XHCI_RTS_BASE + 0x20 + 0x10, ERST_GPA); // ERSTBA
        write32(&xhci, XHCI_RTS_BASE + 0x20, IMAN_IE); // IMAN.IE = 1

        // Start controller (RS=1, INTE=1)
        write32(&xhci, XHCI_OP_BASE + OP_USBCMD, USBCMD_RS | USBCMD_INTE);
        assert_eq!(read32(&xhci, XHCI_OP_BASE + OP_USBSTS) & USBSTS_HCH, 0);

        (xhci, backend)
    }

    #[test]
    fn capability_extended_caps_and_reset_start_stop_invariants() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend);
        let xhci = XhciController::new(mem, mux.line(5, 24));

        // Sub-dword reads of CAPLENGTH (1B) and HCIVERSION (2B)
        let mut caplen = [0u8; 1];
        xhci.bar0_read(0x00, &mut caplen);
        assert_eq!(caplen[0], 0x40);
        let mut hciv = [0u8; 2];
        xhci.bar0_read(0x02, &mut hciv);
        assert_eq!(u16::from_le_bytes(hciv), 0x0110);

        // HCSPARAMS1: MaxSlots=16, MaxIntrs=4 (>= 3 AppleUSBXHCI requirement), MaxPorts=8
        let hcs1 = read32(&xhci, 0x04);
        assert_eq!(hcs1 & 0xff, 16);
        assert_eq!((hcs1 >> 8) & 0x7ff, 4);
        assert_eq!((hcs1 >> 24) & 0xff, 8);

        // HCSPARAMS2: Scratchpad Bufs == 0
        let hcs2 = read32(&xhci, 0x08);
        assert_eq!((hcs2 >> 21) & 0x1f, 0);
        assert_eq!((hcs2 >> 27) & 0x1f, 0);

        // HCCPARAMS1: AC64=1, CSZ=0 (32B contexts), xECP = 0x200 (0x0800)
        let hcc1 = read32(&xhci, 0x10);
        assert_eq!(hcc1 & 1, 1);
        assert_eq!((hcc1 >> 2) & 1, 0);
        assert_eq!((hcc1 >> 16) * 4, XHCI_XECP_BASE as u32);

        // DBOFF & RTSOFF
        assert_eq!(read32(&xhci, 0x14), XHCI_DB_BASE as u32);
        assert_eq!(read32(&xhci, 0x18), XHCI_RTS_BASE as u32);

        // PAGESIZE must be a single power-of-two bit (0x1 = 4 KiB)
        let pagesize = read32(&xhci, XHCI_OP_BASE + OP_PAGESIZE);
        assert_eq!(pagesize, 1);
        assert_eq!(pagesize & (pagesize - 1), 0);

        // Extended Capabilities: USB 2.0 (ports 1..4) -> USB 3.0 (ports 5..8)
        let cap0_hdr = read32(&xhci, XHCI_XECP_BASE);
        assert_eq!(cap0_hdr & 0xff, 0x02);
        assert_eq!((cap0_hdr >> 8) & 0xff, 4);
        assert_eq!((cap0_hdr >> 24) & 0xff, 2);
        assert_eq!(read32(&xhci, XHCI_XECP_BASE + 4), u32::from_le_bytes(*b"USB "));
        let cap0_ports = read32(&xhci, XHCI_XECP_BASE + 8);
        assert_eq!(cap0_ports & 0xff, 1);
        assert_eq!((cap0_ports >> 8) & 0xff, 4);

        let cap1_off = XHCI_XECP_BASE + 16;
        let cap1_hdr = read32(&xhci, cap1_off);
        assert_eq!(cap1_hdr & 0xff, 0x02);
        assert_eq!((cap1_hdr >> 8) & 0xff, 0); // end of list
        assert_eq!((cap1_hdr >> 24) & 0xff, 3);
        assert_eq!(read32(&xhci, cap1_off + 4), u32::from_le_bytes(*b"USB "));
        let cap1_ports = read32(&xhci, cap1_off + 8);
        assert_eq!(cap1_ports & 0xff, 5);
        assert_eq!((cap1_ports >> 8) & 0xff, 4);

        // Start -> Stop -> Reset transitions
        assert_ne!(read32(&xhci, XHCI_OP_BASE + OP_USBSTS) & USBSTS_HCH, 0);
        write32(&xhci, XHCI_OP_BASE + OP_USBCMD, USBCMD_RS);
        assert_eq!(read32(&xhci, XHCI_OP_BASE + OP_USBSTS) & USBSTS_HCH, 0);
        write32(&xhci, XHCI_OP_BASE + OP_USBCMD, 0);
        assert_ne!(read32(&xhci, XHCI_OP_BASE + OP_USBSTS) & USBSTS_HCH, 0);
    }

    #[test]
    fn full_command_ring_control_get_descriptor_and_multitouch_interrupt_in() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let (xhci, spi_backend) = setup_controller(&mem);

        let (hid_dev, hid_handle) = VirtualHidDevice::new_multitouch();
        let port_id = xhci.attach_device(Box::new(hid_dev)).unwrap();
        assert_eq!(port_id, 1);

        // Event 0: Port Status Change Event for port 1 + INTx asserted
        let evt0 = read_trb(&mem, EVT_RING_GPA);
        assert_eq!(evt0.trb_type(), TRB_EVT_PORT_STATUS_CHANGE);
        assert_eq!((evt0.param >> 24) as u8, 1);
        assert!(evt0.cycle());
        assert!(spi_backend.level(5));

        // Ack IMAN.IP & ERDP EHB
        write32(&xhci, XHCI_RTS_BASE + 0x20, IMAN_IP | IMAN_IE);
        write64(
            &xhci,
            XHCI_RTS_BASE + 0x20 + 0x18,
            (EVT_RING_GPA + TRB_SIZE) | ERDP_EHB,
        );
        assert!(!spi_backend.level(5));

        // Port Reset on port 1 -> PED=1, PLS=U0, PRC=1, emits Event 1 (Port Status Change)
        let port1_sc_off = XHCI_PORT_BASE;
        let sc_before = read32(&xhci, port1_sc_off);
        assert_ne!(sc_before & PORTSC_CCS, 0);
        assert_ne!(sc_before & PORTSC_CSC, 0);
        // Clear CSC and issue PR
        write32(&xhci, port1_sc_off, PORTSC_PP | PORTSC_CSC | PORTSC_PR);
        let sc_after = read32(&xhci, port1_sc_off);
        assert_ne!(sc_after & PORTSC_CCS, 0);
        assert_ne!(sc_after & PORTSC_PED, 0);
        assert_ne!(sc_after & PORTSC_PRC, 0);
        assert_eq!(sc_after & PORTSC_PR, 0);
        assert_eq!(sc_after & PORTSC_CSC, 0);
        assert_eq!((sc_after & PORTSC_PLS_MASK) >> PORTSC_PLS_SHIFT, PLS_U0);
        let evt1 = read_trb(&mem, EVT_RING_GPA + TRB_SIZE);
        assert_eq!(evt1.trb_type(), TRB_EVT_PORT_STATUS_CHANGE);
        assert_eq!((evt1.param >> 24) as u8, 1);

        // Command 0: Enable Slot
        write_trb(
            &mem,
            CMD_RING_GPA,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_ENABLE_SLOT as u32) << 10) | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);
        let evt2 = read_trb(&mem, EVT_RING_GPA + 2 * TRB_SIZE);
        assert_eq!(evt2.trb_type(), TRB_EVT_COMMAND_COMPLETION);
        assert_eq!((evt2.status >> 24) as u8, CC_SUCCESS);
        let slot_id = evt2.slot_id();
        assert_eq!(slot_id, 1);

        // Command 1: Address Device (BSR=0) for slot 1 -> port 1, EP0 ring @ EP0_RING_GPA
        mem.write_slice(DCBAA_GPA + 8, &DEV_CTX_GPA.to_le_bytes())
            .unwrap();
        // Input Control Context: add_flags = bit0 (slot) | bit1 (EP0)
        mem.write_slice(INPUT_CTX_GPA + 4, &0x3u32.to_le_bytes())
            .unwrap();
        // Input Slot Context: context_entries=1, root_hub_port_num=1
        let mut in_slot = SlotContext::default();
        in_slot.set_context_entries(1);
        in_slot.dw[1] = 1 << 16;
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        // Input EP0 Context: ep_type=CONTROL(4), mps=64, dequeue=EP0_RING_GPA, dcs=1
        let mut in_ep0 = EndpointContext::default();
        in_ep0.dw[1] = ((EP_TYPE_CONTROL as u32) << 3) | (64u32 << 16);
        in_ep0.set_tr_dequeue(EP0_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 2 * CTX_SIZE, &in_ep0.to_bytes())
            .unwrap();

        write_trb(
            &mem,
            CMD_RING_GPA + TRB_SIZE,
            Trb {
                param: INPUT_CTX_GPA,
                status: 0,
                control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10)
                    | ((slot_id as u32) << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);
        let evt3 = read_trb(&mem, EVT_RING_GPA + 3 * TRB_SIZE);
        assert_eq!(evt3.trb_type(), TRB_EVT_COMMAND_COMPLETION);
        assert_eq!((evt3.status >> 24) as u8, CC_SUCCESS);
        // Verify Output Slot Context is ADDRESSED with address 1
        let mut out_slot_raw = [0u8; 32];
        mem.read_slice(DEV_CTX_GPA, &mut out_slot_raw).unwrap();
        let out_slot = SlotContext::from_bytes(&out_slot_raw);
        assert_eq!(out_slot.slot_state(), SLOT_STATE_ADDRESSED);
        assert_eq!(out_slot.dw[3] & 0xff, 1);

        // Control Transfer on EP0: GET_DESCRIPTOR (Device, 18 bytes)
        let setup_dev = SetupPacket {
            bm_request_type: 0x80,
            b_request: USB_REQ_GET_DESCRIPTOR,
            w_value: (USB_DESC_DEVICE as u16) << 8,
            w_index: 0,
            w_length: 18,
        };
        write_trb(
            &mem,
            EP0_RING_GPA,
            Trb {
                param: setup_dev.to_u64(),
                status: 8,
                control: ((TRB_SETUP_STAGE as u32) << 10) | TRB_CTRL_IDT | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            EP0_RING_GPA + TRB_SIZE,
            Trb {
                param: DATA_BUF_GPA,
                status: 18,
                control: ((TRB_DATA_STAGE as u32) << 10) | TRB_CTRL_DIR_IN | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            EP0_RING_GPA + 2 * TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_STATUS_STAGE as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 1); // Doorbell slot 1, DCI 1 (EP0)

        let evt4 = read_trb(&mem, EVT_RING_GPA + 4 * TRB_SIZE);
        assert_eq!(evt4.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((evt4.status >> 24) as u8, CC_SUCCESS);
        let mut dev_desc = [0u8; 18];
        mem.read_slice(DATA_BUF_GPA, &mut dev_desc).unwrap();
        assert_eq!(dev_desc[0], 18);
        assert_eq!(dev_desc[1], USB_DESC_DEVICE);
        assert_eq!(
            u16::from_le_bytes([dev_desc[8], dev_desc[9]]),
            VIRTUAL_HID_VENDOR_ID
        );
        assert_eq!(
            u16::from_le_bytes([dev_desc[10], dev_desc[11]]),
            VIRTUAL_HID_PRODUCT_MULTITOUCH
        );

        // Control Transfer on EP0: GET_DESCRIPTOR (HID Report Descriptor)
        let setup_hid = SetupPacket {
            bm_request_type: 0x81,
            b_request: USB_REQ_GET_DESCRIPTOR,
            w_value: (USB_DESC_HID_REPORT as u16) << 8,
            w_index: 0,
            w_length: 1024,
        };
        write_trb(
            &mem,
            EP0_RING_GPA + 3 * TRB_SIZE,
            Trb {
                param: setup_hid.to_u64(),
                status: 8,
                control: ((TRB_SETUP_STAGE as u32) << 10) | TRB_CTRL_IDT | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            EP0_RING_GPA + 4 * TRB_SIZE,
            Trb {
                param: DATA_BUF_GPA + 0x100,
                status: 1024,
                control: ((TRB_DATA_STAGE as u32) << 10)
                    | TRB_CTRL_DIR_IN
                    | TRB_CTRL_ISP
                    | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            EP0_RING_GPA + 5 * TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_STATUS_STAGE as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 1);

        // Short packet event on Data Stage + Success on Status Stage
        let evt5 = read_trb(&mem, EVT_RING_GPA + 5 * TRB_SIZE);
        assert_eq!(evt5.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((evt5.status >> 24) as u8, CC_SHORT_PACKET);
        let evt6 = read_trb(&mem, EVT_RING_GPA + 6 * TRB_SIZE);
        assert_eq!(evt6.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((evt6.status >> 24) as u8, CC_SUCCESS);
        let mut rdesc_hdr = [0u8; 6];
        mem.read_slice(DATA_BUF_GPA + 0x100, &mut rdesc_hdr)
            .unwrap();
        assert_eq!(rdesc_hdr, [0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01]);

        // Command 2: Configure Endpoint (enable DCI 3 = EP1 IN Interrupt)
        mem.write_slice(INPUT_CTX_GPA + 4, &((1u32 << 0) | (1u32 << 3)).to_le_bytes())
            .unwrap();
        in_slot.set_context_entries(3);
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        let mut in_ep1 = EndpointContext::default();
        in_ep1.dw[1] = ((EP_TYPE_INTR_IN as u32) << 3) | (64u32 << 16);
        in_ep1.set_tr_dequeue(EP1_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 4 * CTX_SIZE, &in_ep1.to_bytes())
            .unwrap();

        write_trb(
            &mem,
            CMD_RING_GPA + 2 * TRB_SIZE,
            Trb {
                param: INPUT_CTX_GPA,
                status: 0,
                control: ((TRB_CMD_CONFIGURE_ENDPOINT as u32) << 10)
                    | ((slot_id as u32) << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);
        let evt7 = read_trb(&mem, EVT_RING_GPA + 7 * TRB_SIZE);
        assert_eq!(evt7.trb_type(), TRB_EVT_COMMAND_COMPLETION);
        assert_eq!((evt7.status >> 24) as u8, CC_SUCCESS);

        // Enqueue Interrupt IN TRB + Link TRB (wrapping back with TC=1!) on EP1 IN (DCI 3)
        let intr_buf_gpa = DATA_BUF_GPA + 0x800;
        write_trb(
            &mem,
            EP1_RING_GPA,
            Trb {
                param: intr_buf_gpa,
                status: TOUCH_INPUT_REPORT_BYTES as u32,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            EP1_RING_GPA + TRB_SIZE,
            Trb {
                param: EP1_RING_GPA,
                status: 0,
                control: ((TRB_LINK as u32) << 10) | TRB_CTRL_TOGGLE_CYCLE | TRB_CTRL_CYCLE,
            },
        );
        // Ring doorbell with no pending touch report -> NAK parks TD cleanly (no event yet)
        write32(&xhci, XHCI_DB_BASE + 4, 3);
        let evt8_empty = read_trb(&mem, EVT_RING_GPA + 8 * TRB_SIZE);
        assert_eq!(evt8_empty.trb_type(), 0);

        // Push a multi-touch frame and poll interrupt endpoints -> completes parked TD!
        hid_handle.push_touch_frame(
            &[TouchContact {
                id: 0,
                tip_down: true,
                in_range: true,
                x: 4096,
                y: 8192,
            }],
            0x0042,
        );
        xhci.poll_interrupt_endpoints();
        let evt8 = read_trb(&mem, EVT_RING_GPA + 8 * TRB_SIZE);
        assert_eq!(evt8.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((evt8.status >> 24) as u8, CC_SUCCESS);
        assert_eq!(evt8.ep_id(), 3);
        let mut touch_out = [0u8; TOUCH_INPUT_REPORT_BYTES];
        mem.read_slice(intr_buf_gpa, &mut touch_out).unwrap();
        assert_eq!(touch_out[0], TOUCH_REPORT_ID_INPUT);
        assert_eq!(touch_out[61], 1);
        assert_eq!(u16::from_le_bytes([touch_out[3], touch_out[4]]), 4096);
        assert_eq!(u16::from_le_bytes([touch_out[5], touch_out[6]]), 8192);

        // Now wrap through the Link TRB (cycle bit toggled to 0!) and complete a 2nd frame!
        write_trb(
            &mem,
            EP1_RING_GPA,
            Trb {
                param: intr_buf_gpa + 0x100,
                status: TOUCH_INPUT_REPORT_BYTES as u32,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC, // cycle = 0!
            },
        );
        hid_handle.push_touch_frame(
            &[
                TouchContact {
                    id: 0,
                    tip_down: true,
                    in_range: true,
                    x: 111,
                    y: 222,
                },
                TouchContact {
                    id: 3,
                    tip_down: true,
                    in_range: true,
                    x: 333,
                    y: 444,
                },
            ],
            0x0099,
        );
        write32(&xhci, XHCI_DB_BASE + 4, 3);
        let evt9 = read_trb(&mem, EVT_RING_GPA + 9 * TRB_SIZE);
        assert_eq!(evt9.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((evt9.status >> 24) as u8, CC_SUCCESS);
        mem.read_slice(intr_buf_gpa + 0x100, &mut touch_out).unwrap();
        assert_eq!(touch_out[61], 2);
        assert!(touch_out[61] <= MAX_TOUCH_CONTACTS);

        // Command 3: Disable Slot
        write_trb(
            &mem,
            CMD_RING_GPA + 3 * TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_DISABLE_SLOT as u32) << 10)
                    | ((slot_id as u32) << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);
        let evt10 = read_trb(&mem, EVT_RING_GPA + 10 * TRB_SIZE);
        assert_eq!(evt10.trb_type(), TRB_EVT_COMMAND_COMPLETION);
        assert_eq!((evt10.status >> 24) as u8, CC_SUCCESS);
    }

    #[test]
    fn malicious_link_trb_self_cycle_terminates_cleanly_without_hang() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let (xhci, _) = setup_controller(&mem);

        // Self-referencing Link TRB on Command Ring with TC=0 and cycle=1 (infinite loop!)
        write_trb(
            &mem,
            CMD_RING_GPA,
            Trb {
                param: CMD_RING_GPA,
                status: 0,
                control: ((TRB_LINK as u32) << 10) | TRB_CTRL_CYCLE,
            },
        );
        // Must terminate bounded by MAX_RING_TRBS_PER_STEP without hanging or panicking.
        write32(&xhci, XHCI_DB_BASE, 0);
        assert_eq!(read32(&xhci, XHCI_OP_BASE + OP_CRCR_LO) & (CRCR_CRR as u32), 0);
    }

    #[test]
    fn pci_bus_msix_and_erst_delivery_on_msix_bus() {
        struct RecordingMsi(Mutex<Vec<u32>>);
        impl MsiBackend for RecordingMsi {
            fn inject_msi_spi(&self, spi: u32) {
                self.0.lock().unwrap().push(spi);
            }
        }

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let intx_backend = MockSpiBackend::new();
        let mux = SpiMux::new(intx_backend.clone());
        let msi_backend = Arc::new(RecordingMsi(Mutex::new(Vec::new())));
        let gicv2m = Arc::new(Gicv2mFrame::new(msi_backend.clone()));

        let xhci = Arc::new(XhciController::new(Arc::clone(&mem), mux.line(6, 24)));
        let mut bus = PciBus::new_with_msix(
            0x1000_0000,
            0x2eff_0000,
            Arc::clone(&gicv2m) as Arc<dyn crate::pci_msi::MsiMessageSink>,
        );
        bus.add_pci_device(24, Arc::clone(&xhci) as Arc<dyn PciMmioDevice>)
            .unwrap();

        let ecam = |reg: u64| -> u64 { (24u64 << 15) | reg };

        // Verify PCI class 0x0c0330, Vendor/Device 1b36:000d, SBRN=0x31, FLADJ=0x20, MSI-X cap @ 0x40
        let mut id = [0u8; 4];
        bus.ecam_read(ecam(0x00), &mut id);
        assert_eq!(u32::from_le_bytes(id), 0x000d_1b36);
        let mut class_rev = [0u8; 4];
        bus.ecam_read(ecam(0x08), &mut class_rev);
        assert_eq!(class_rev, [PCI_REV_XHCI, 0x30, 0x03, 0x0c]);
        let mut sbrn_fladj = [0u8; 2];
        bus.ecam_read(ecam(XHCI_PCI_REG_SBRN as u64), &mut sbrn_fladj);
        assert_eq!(sbrn_fladj, [XHCI_SBRN_USB31, XHCI_FLADJ_DEFAULT]);
        let mut cap = [0u8; 2];
        bus.ecam_read(ecam(0x40), &mut cap);
        assert_eq!(cap[0], PCI_CAP_ID_MSIX);

        // Probe BAR0 (64 KiB) and BAR1 (32 KiB MSI-X)
        bus.ecam_write(ecam(0x10), &0xffff_ffffu32.to_le_bytes());
        bus.ecam_write(ecam(0x14), &0xffff_ffffu32.to_le_bytes());
        let mut mask = [0u8; 4];
        bus.ecam_read(ecam(0x10), &mut mask);
        assert_eq!(u32::from_le_bytes(mask), !(XHCI_BAR0_SIZE as u32 - 1));
        bus.ecam_read(ecam(0x14), &mut mask);
        assert_eq!(u32::from_le_bytes(mask), BAR1_MSIX_SIZE_MASK);

        // Map BAR0 @ 0x1000_0000 and BAR1 @ 0x1001_0000, enable MEM + BUS_MASTER + INTX_DISABLE
        let bar0 = 0x1000_0000u64;
        let bar1 = 0x1001_0000u64;
        bus.ecam_write(ecam(0x10), &(bar0 as u32).to_le_bytes());
        bus.ecam_write(ecam(0x14), &(bar1 as u32).to_le_bytes());
        bus.ecam_write(
            ecam(0x04),
            &(0x0006u16 | PCI_COMMAND_INTX_DISABLE).to_le_bytes(),
        );

        // Program MSI-X vector 0 -> GICv2m INTID 74 (SPI 42), unmasked, and enable MSI-X
        let msi_addr = GICV2M_BASE + GICV2M_REG_SETSPI_NS;
        bus.bar_write(bar1, &(msi_addr as u32).to_le_bytes());
        bus.bar_write(bar1 + 4, &((msi_addr >> 32) as u32).to_le_bytes());
        bus.bar_write(bar1 + 8, &74u32.to_le_bytes());
        bus.bar_write(bar1 + 12, &0u32.to_le_bytes());
        bus.ecam_write(ecam(0x42), &PCI_MSIX_ENABLE.to_le_bytes());

        // Set up ERST + Command Ring via BAR0 and issue Command No-Op -> must fire MSI-X SPI 42!
        mem.write_slice(ERST_GPA, &EVT_RING_GPA.to_le_bytes())
            .unwrap();
        mem.write_slice(ERST_GPA + 8, &64u32.to_le_bytes()).unwrap();
        bus.bar_write(bar0 + XHCI_OP_BASE + OP_CONFIG, &16u32.to_le_bytes());
        bus.bar_write(bar0 + XHCI_OP_BASE + OP_DCBAAP_LO, &DCBAA_GPA.to_le_bytes());
        bus.bar_write(
            bar0 + XHCI_OP_BASE + OP_CRCR_LO,
            &(CMD_RING_GPA | CRCR_RCS).to_le_bytes(),
        );
        bus.bar_write(bar0 + XHCI_RTS_BASE + 0x20 + 0x08, &1u32.to_le_bytes());
        bus.bar_write(bar0 + XHCI_RTS_BASE + 0x20 + 0x18, &EVT_RING_GPA.to_le_bytes());
        bus.bar_write(bar0 + XHCI_RTS_BASE + 0x20 + 0x10, &ERST_GPA.to_le_bytes());
        bus.bar_write(bar0 + XHCI_RTS_BASE + 0x20, &IMAN_IE.to_le_bytes());
        bus.bar_write(
            bar0 + XHCI_OP_BASE + OP_USBCMD,
            &(USBCMD_RS | USBCMD_INTE).to_le_bytes(),
        );

        write_trb(
            &mem,
            CMD_RING_GPA,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_NOOP as u32) << 10) | TRB_CTRL_CYCLE,
            },
        );
        bus.bar_write(bar0 + XHCI_DB_BASE, &0u32.to_le_bytes());

        assert_eq!(*msi_backend.0.lock().unwrap(), vec![42]);
        assert!(!intx_backend.level(6));
        assert_eq!(gicv2m.msi_count(), 1);

        // Second No-Op while EHB=1 queues event without re-firing until guest clears EHB via ERDP
        write_trb(
            &mem,
            CMD_RING_GPA + TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_NOOP as u32) << 10) | TRB_CTRL_CYCLE,
            },
        );
        bus.bar_write(bar0 + XHCI_DB_BASE, &0u32.to_le_bytes());
        assert_eq!(gicv2m.msi_count(), 1);

        // Guest acks only Event 0 (ERDP = EVT_RING_GPA + 16, EHB = 1) -> Event 1 still unread -> re-fires MSI-X!
        bus.bar_write(
            bar0 + XHCI_RTS_BASE + 0x20 + 0x18,
            &((EVT_RING_GPA + TRB_SIZE) | ERDP_EHB).to_le_bytes(),
        );
        assert_eq!(gicv2m.msi_count(), 2);

        // Verify snapshot fails closed when xHCI is present
        assert!(bus.snapshot().is_err());
    }

    #[test]
    fn bsr_evaluate_context_bulk_scatter_gather_event_data_and_endpoint_lifecycle() {
        use crate::usb::device::{UsbDeviceInfo, UsbSpeed};
        use crate::usb::trb::{TRB_CTRL_BSR, TRB_CTRL_ED};

        struct LoopbackBulkUsb3 {
            buf: Vec<u8>,
            halted: bool,
        }
        impl UsbDevice for LoopbackBulkUsb3 {
            fn info(&self) -> UsbDeviceInfo {
                UsbDeviceInfo {
                    vendor_id: 0x1234,
                    product_id: 0x5678,
                    speed: UsbSpeed::Super,
                    name: "Loopback USB3".to_string(),
                }
            }
            fn reset(&mut self) {
                self.buf.clear();
                self.halted = false;
            }
            fn control_transfer(&mut self, _setup: &SetupPacket, _data: &mut [u8]) -> UsbTransferResult {
                UsbTransferResult::Completed(0)
            }
            fn data_transfer(
                &mut self,
                ep_addr: u8,
                kind: UsbEndpointKind,
                data: &mut [u8],
            ) -> UsbTransferResult {
                assert_eq!(kind, UsbEndpointKind::Bulk);
                if self.halted {
                    return UsbTransferResult::Stall;
                }
                if ep_addr == 0x01 {
                    self.buf = data.to_vec();
                    UsbTransferResult::Completed(data.len())
                } else if ep_addr == 0x81 {
                    let n = self.buf.len().min(data.len());
                    data[..n].copy_from_slice(&self.buf[..n]);
                    UsbTransferResult::Completed(n)
                } else {
                    UsbTransferResult::Stall
                }
            }
            fn clear_halt(&mut self, _ep_addr: u8) {
                self.halted = false;
            }
        }

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let (xhci, _) = setup_controller(&mem);

        // USB 3.0 device attaches to port 5 (first USB 3.0 port) directly in U0 + PED=1
        let port = xhci
            .attach_device(Box::new(LoopbackBulkUsb3 {
                buf: Vec::new(),
                halted: false,
            }))
            .unwrap();
        assert_eq!(port, 5);
        let p5_off = XHCI_PORT_BASE + 4 * 0x10;
        let sc5 = read32(&xhci, p5_off);
        assert_ne!(sc5 & PORTSC_CCS, 0);
        assert_ne!(sc5 & PORTSC_PED, 0);
        assert_eq!((sc5 & PORTSC_SPEED_MASK) >> PORTSC_SPEED_SHIFT, UsbSpeed::Super.psi());

        // Warm Port Reset sets WRC + PRC
        write32(&xhci, p5_off, PORTSC_PP | PORTSC_CSC | PORTSC_WPR);
        let sc5_after = read32(&xhci, p5_off);
        assert_ne!(sc5_after & PORTSC_WRC, 0);
        assert_ne!(sc5_after & PORTSC_PRC, 0);

        // Enable Slot -> Address Device (BSR=1 => DEFAULT state, addr=0) -> Evaluate Context (MPS=512)
        // -> Configure Bulk OUT (DCI 2) + Bulk IN (DCI 3)
        mem.write_slice(DCBAA_GPA + 8, &DEV_CTX_GPA.to_le_bytes())
            .unwrap();
        write_trb(
            &mem,
            CMD_RING_GPA,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_ENABLE_SLOT as u32) << 10) | TRB_CTRL_CYCLE,
            },
        );
        mem.write_slice(INPUT_CTX_GPA + 4, &0x3u32.to_le_bytes())
            .unwrap();
        let mut in_slot = SlotContext::default();
        in_slot.set_context_entries(1);
        in_slot.dw[1] = (port as u32) << 16;
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        let mut in_ep0 = EndpointContext::default();
        in_ep0.dw[1] = ((EP_TYPE_CONTROL as u32) << 3) | (8u32 << 16);
        in_ep0.set_tr_dequeue(EP0_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 2 * CTX_SIZE, &in_ep0.to_bytes())
            .unwrap();

        write_trb(
            &mem,
            CMD_RING_GPA + TRB_SIZE,
            Trb {
                param: INPUT_CTX_GPA,
                status: 0,
                control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10)
                    | TRB_CTRL_BSR
                    | (1u32 << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);

        let mut out_slot_raw = [0u8; 32];
        mem.read_slice(DEV_CTX_GPA, &mut out_slot_raw).unwrap();
        assert_eq!(SlotContext::from_bytes(&out_slot_raw).slot_state(), SLOT_STATE_DEFAULT);

        // Evaluate Context updates EP0 MPS to 512
        in_ep0.set_max_packet_size(512);
        mem.write_slice(INPUT_CTX_GPA + 2 * CTX_SIZE, &in_ep0.to_bytes())
            .unwrap();
        write_trb(
            &mem,
            CMD_RING_GPA + 2 * TRB_SIZE,
            Trb {
                param: INPUT_CTX_GPA,
                status: 0,
                control: ((TRB_CMD_EVALUATE_CONTEXT as u32) << 10)
                    | (1u32 << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        // Transition DEFAULT -> ADDRESSED via Address Device (BSR=0) before Configure Endpoint
        write_trb(
            &mem,
            CMD_RING_GPA + 3 * TRB_SIZE,
            Trb {
                param: INPUT_CTX_GPA,
                status: 0,
                control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10)
                    | (1u32 << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);
        let mut out_ep0_raw = [0u8; 32];
        mem.read_slice(DEV_CTX_GPA + CTX_SIZE, &mut out_ep0_raw)
            .unwrap();
        assert_eq!(EndpointContext::from_bytes(&out_ep0_raw).max_packet_size(), 512);
        mem.read_slice(DEV_CTX_GPA, &mut out_slot_raw).unwrap();
        assert_eq!(SlotContext::from_bytes(&out_slot_raw).slot_state(), SLOT_STATE_ADDRESSED);

        // Configure Bulk OUT (DCI 2) @ EP0_RING_GPA+0x400 and Bulk IN (DCI 3) @ EP1_RING_GPA
        let bulk_out_ring = EP0_RING_GPA + 0x400;
        mem.write_slice(
            INPUT_CTX_GPA + 4,
            &((1u32 << 0) | (1u32 << 2) | (1u32 << 3)).to_le_bytes(),
        )
        .unwrap();
        in_slot.set_context_entries(3);
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        let mut ep_out = EndpointContext::default();
        ep_out.dw[1] = ((EP_TYPE_BULK_OUT as u32) << 3) | (1024u32 << 16);
        ep_out.set_tr_dequeue(bulk_out_ring, true);
        mem.write_slice(INPUT_CTX_GPA + 3 * CTX_SIZE, &ep_out.to_bytes())
            .unwrap();
        let mut ep_in = EndpointContext::default();
        ep_in.dw[1] = ((EP_TYPE_BULK_IN as u32) << 3) | (1024u32 << 16);
        ep_in.set_tr_dequeue(EP1_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 4 * CTX_SIZE, &ep_in.to_bytes())
            .unwrap();

        write_trb(
            &mem,
            CMD_RING_GPA + 4 * TRB_SIZE,
            Trb {
                param: INPUT_CTX_GPA,
                status: 0,
                control: ((TRB_CMD_CONFIGURE_ENDPOINT as u32) << 10)
                    | (1u32 << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);

        // Scatter-gather 2-TRB Bulk OUT (4B + 4B = "KidoUSB3") + Event Data TRB
        mem.write_slice(DATA_BUF_GPA, b"Kido").unwrap();
        mem.write_slice(DATA_BUF_GPA + 0x20, b"USB3").unwrap();
        write_trb(
            &mem,
            bulk_out_ring,
            Trb {
                param: DATA_BUF_GPA,
                status: 4,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_CHAIN | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            bulk_out_ring + TRB_SIZE,
            Trb {
                param: DATA_BUF_GPA + 0x20,
                status: 4,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_CHAIN | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            bulk_out_ring + 2 * TRB_SIZE,
            Trb {
                param: 0xdead_beef_cafe_1234,
                status: 0,
                control: ((TRB_EVENT_DATA as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 2); // Doorbell slot 1, DCI 2 (Bulk OUT)

        // Verify Event Data TRB completion (event index 7: PSC attach, PSC WPR, Enable, Addr(BSR=1), Eval, Addr(BSR=0), Cfg -> idx 7)
        let evt_ed = read_trb(&mem, EVT_RING_GPA + 7 * TRB_SIZE);
        assert_eq!(evt_ed.trb_type(), TRB_EVT_TRANSFER);
        assert_ne!(evt_ed.control & TRB_CTRL_ED, 0);
        assert_eq!(evt_ed.param, 0xdead_beef_cafe_1234);
        assert_eq!(evt_ed.status & 0x00ff_ffff, 8);

        // Bulk IN reads back the 8 bytes into DATA_BUF_GPA + 0x40 (requesting 16B => SHORT_PACKET residual 8)
        write_trb(
            &mem,
            EP1_RING_GPA,
            Trb {
                param: DATA_BUF_GPA + 0x40,
                status: 16,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_ISP | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 3); // Doorbell slot 1, DCI 3 (Bulk IN)
        let evt_in = read_trb(&mem, EVT_RING_GPA + 8 * TRB_SIZE);
        assert_eq!(evt_in.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((evt_in.status >> 24) as u8, CC_SHORT_PACKET);
        assert_eq!(evt_in.status & 0x00ff_ffff, 8);
        let mut echoed = [0u8; 8];
        mem.read_slice(DATA_BUF_GPA + 0x40, &mut echoed).unwrap();
        assert_eq!(&echoed, b"KidoUSB3");

        // Stop Endpoint -> Set TR Dequeue Pointer -> Reset Endpoint (non-Halted => CONTEXT_STATE_ERROR) -> Reset Device -> Detach
        write_trb(
            &mem,
            CMD_RING_GPA + 5 * TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_STOP_ENDPOINT as u32) << 10)
                    | (3u32 << 16)
                    | (1u32 << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            CMD_RING_GPA + 6 * TRB_SIZE,
            Trb {
                param: (EP1_RING_GPA + 0x100) | 1,
                status: 0,
                control: ((TRB_CMD_SET_TR_DEQUEUE as u32) << 10)
                    | (3u32 << 16)
                    | (1u32 << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            CMD_RING_GPA + 7 * TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_RESET_ENDPOINT as u32) << 10)
                    | (3u32 << 16)
                    | (1u32 << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            CMD_RING_GPA + 8 * TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_RESET_DEVICE as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);
        let e_stop = read_trb(&mem, EVT_RING_GPA + 9 * TRB_SIZE);
        assert_eq!((e_stop.status >> 24) as u8, CC_SUCCESS);
        let e_deq = read_trb(&mem, EVT_RING_GPA + 10 * TRB_SIZE);
        assert_eq!((e_deq.status >> 24) as u8, CC_SUCCESS);
        let e_rst_ep = read_trb(&mem, EVT_RING_GPA + 11 * TRB_SIZE);
        assert_eq!((e_rst_ep.status >> 24) as u8, CC_CONTEXT_STATE_ERROR);
        let e_rst_dev = read_trb(&mem, EVT_RING_GPA + 12 * TRB_SIZE);
        assert_eq!((e_rst_dev.status >> 24) as u8, CC_SUCCESS);

        // Detach port 5 emits Port Status Change Event and clears CCS/PED
        xhci.detach_device(5).unwrap();
        let sc5_det = read32(&xhci, p5_off);
        assert_eq!(sc5_det & PORTSC_CCS, 0);
        assert_eq!(sc5_det & PORTSC_PED, 0);
        assert_ne!(sc5_det & PORTSC_CSC, 0);
    }

    #[test]
    fn address_device_bsr1_to_bsr0_preserves_live_ep0_dequeue_pointer() {
        use crate::usb::trb::TRB_CTRL_BSR;

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let (xhci, _) = setup_controller(&mem);
        let (hid_dev, _hid_handle) = VirtualHidDevice::new_multitouch();
        let port = xhci.attach_device(Box::new(hid_dev)).unwrap();
        write32(&xhci, XHCI_PORT_BASE, PORTSC_PP | PORTSC_CSC | PORTSC_PR);

        // Enable Slot + Address Device (BSR=1)
        mem.write_slice(DCBAA_GPA + 8, &DEV_CTX_GPA.to_le_bytes())
            .unwrap();
        write_trb(
            &mem,
            CMD_RING_GPA,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_ENABLE_SLOT as u32) << 10) | TRB_CTRL_CYCLE,
            },
        );
        mem.write_slice(INPUT_CTX_GPA + 4, &0x3u32.to_le_bytes())
            .unwrap();
        let mut in_slot = SlotContext::default();
        in_slot.set_context_entries(1);
        in_slot.dw[1] = (port as u32) << 16;
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        let mut in_ep0 = EndpointContext::default();
        in_ep0.dw[1] = ((EP_TYPE_CONTROL as u32) << 3) | (64u32 << 16);
        in_ep0.set_tr_dequeue(EP0_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 2 * CTX_SIZE, &in_ep0.to_bytes())
            .unwrap();
        write_trb(
            &mem,
            CMD_RING_GPA + TRB_SIZE,
            Trb {
                param: INPUT_CTX_GPA,
                status: 0,
                control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10)
                    | TRB_CTRL_BSR
                    | (1u32 << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);

        // Issue GET_DESCRIPTOR (8 bytes) on EP0 while in Default state (consumes TRBs 0..3).
        let setup8 = SetupPacket {
            bm_request_type: 0x80,
            b_request: USB_REQ_GET_DESCRIPTOR,
            w_value: (USB_DESC_DEVICE as u16) << 8,
            w_index: 0,
            w_length: 8,
        };
        write_trb(
            &mem,
            EP0_RING_GPA,
            Trb {
                param: setup8.to_u64(),
                status: 8,
                control: ((TRB_SETUP_STAGE as u32) << 10) | TRB_CTRL_IDT | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            EP0_RING_GPA + TRB_SIZE,
            Trb {
                param: DATA_BUF_GPA,
                status: 8,
                control: ((TRB_DATA_STAGE as u32) << 10) | TRB_CTRL_DIR_IN | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            EP0_RING_GPA + 2 * TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_STATUS_STAGE as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 1);

        // Now issue Address Device (BSR=0) with original Input Context still pointing to EP0_RING_GPA!
        // Per xHCI 1.1 Sec 4.6.5, live EP0 dequeue pointer (EP0_RING_GPA + 3 * TRB_SIZE) MUST be preserved.
        write_trb(
            &mem,
            CMD_RING_GPA + 2 * TRB_SIZE,
            Trb {
                param: INPUT_CTX_GPA,
                status: 0,
                control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);

        let mut out_ep0_raw = [0u8; 32];
        mem.read_slice(DEV_CTX_GPA + CTX_SIZE, &mut out_ep0_raw)
            .unwrap();
        let out_ep0 = EndpointContext::from_bytes(&out_ep0_raw);
        assert_eq!(out_ep0.tr_dequeue_ptr(), EP0_RING_GPA + 3 * TRB_SIZE);
        assert!(out_ep0.dcs());

        // Overwrite TRB 0 with an invalid TRB type; if BSR=0 rewound EP0, doorbell 1 would hit CC_TRB_ERROR!
        write_trb(
            &mem,
            EP0_RING_GPA,
            Trb {
                param: 0,
                status: 0,
                control: (63u32 << 10) | TRB_CTRL_CYCLE,
            },
        );
        // Enqueue a second GET_DESCRIPTOR (18 bytes) at TRB 3..6 and execute cleanly.
        let setup18 = SetupPacket {
            bm_request_type: 0x80,
            b_request: USB_REQ_GET_DESCRIPTOR,
            w_value: (USB_DESC_DEVICE as u16) << 8,
            w_index: 0,
            w_length: 18,
        };
        write_trb(
            &mem,
            EP0_RING_GPA + 3 * TRB_SIZE,
            Trb {
                param: setup18.to_u64(),
                status: 8,
                control: ((TRB_SETUP_STAGE as u32) << 10) | TRB_CTRL_IDT | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            EP0_RING_GPA + 4 * TRB_SIZE,
            Trb {
                param: DATA_BUF_GPA + 0x40,
                status: 18,
                control: ((TRB_DATA_STAGE as u32) << 10) | TRB_CTRL_DIR_IN | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            EP0_RING_GPA + 5 * TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_STATUS_STAGE as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 1);

        // Events: 0=PSC attach, 1=PSC reset, 2=Enable, 3=Addr(BSR=1), 4=Transfer(8B), 5=Addr(BSR=0), 6=Transfer(18B)
        let evt6 = read_trb(&mem, EVT_RING_GPA + 6 * TRB_SIZE);
        assert_eq!(evt6.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((evt6.status >> 24) as u8, CC_SUCCESS);
        let mut desc18 = [0u8; 18];
        mem.read_slice(DATA_BUF_GPA + 0x40, &mut desc18).unwrap();
        assert_eq!(desc18[0], 18);
        assert_eq!(desc18[1], USB_DESC_DEVICE);
    }

    #[test]
    fn split_32bit_erdp_lo_hi_on_high_64bit_ram_does_not_deadlock_ehb() {
        const HIGH_BASE: u64 = 0x1_0000_0000;
        let cmd_gpa = HIGH_BASE + 0x2000;
        let erst_gpa = HIGH_BASE + 0x3000;
        let evt_gpa = HIGH_BASE + 0x4000;

        let mem = Arc::new(GuestMemory::from_vec(HIGH_BASE, vec![0u8; 64 * 1024]));
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend.clone());
        let xhci = XhciController::new(Arc::clone(&mem), mux.line(5, 24));

        mem.write_slice(erst_gpa, &evt_gpa.to_le_bytes()).unwrap();
        mem.write_slice(erst_gpa + 8, &16u32.to_le_bytes()).unwrap();
        write32(&xhci, XHCI_OP_BASE + OP_CONFIG, 16);
        write64(&xhci, XHCI_OP_BASE + OP_CRCR_LO, cmd_gpa | CRCR_RCS);
        write32(&xhci, XHCI_RTS_BASE + 0x20 + 0x08, 1);
        // Program ERDP and ERSTBA via split 32-bit writes (Linux lo_hi_writeq style)
        write32(&xhci, XHCI_RTS_BASE + 0x20 + 0x18, evt_gpa as u32);
        write32(&xhci, XHCI_RTS_BASE + 0x20 + 0x1c, (evt_gpa >> 32) as u32);
        write32(&xhci, XHCI_RTS_BASE + 0x20 + 0x10, erst_gpa as u32);
        write32(&xhci, XHCI_RTS_BASE + 0x20 + 0x14, (erst_gpa >> 32) as u32);
        write32(&xhci, XHCI_RTS_BASE + 0x20, IMAN_IE);
        write32(&xhci, XHCI_OP_BASE + OP_USBCMD, USBCMD_RS | USBCMD_INTE);

        // Emit 1 Command No-Op event -> EHB becomes 1, INTx asserted.
        write_trb(
            &mem,
            cmd_gpa,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_NOOP as u32) << 10) | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);
        assert_ne!(read32(&xhci, XHCI_RTS_BASE + 0x20 + 0x18) & (ERDP_EHB as u32), 0);
        assert!(backend.level(5));

        // Clear IMAN.IP, then ack Event 0 with split 32-bit ERDP_LO (EHB=1) + ERDP_HI!
        write32(&xhci, XHCI_RTS_BASE + 0x20, IMAN_IP | IMAN_IE);
        let new_erdp = evt_gpa + TRB_SIZE;
        write32(
            &xhci,
            XHCI_RTS_BASE + 0x20 + 0x18,
            (new_erdp as u32) | (ERDP_EHB as u32),
        );
        // Before ERDP_HI completes, EHB must NOT have spuriously re-fired due to truncated low 32b!
        write32(&xhci, XHCI_RTS_BASE + 0x20 + 0x1c, (new_erdp >> 32) as u32);

        assert_eq!(read32(&xhci, XHCI_RTS_BASE + 0x20 + 0x18) & (ERDP_EHB as u32), 0);
        assert!(!backend.level(5));

        // Subsequent No-Op must fire normally (no deadlock!).
        write_trb(
            &mem,
            cmd_gpa + TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_NOOP as u32) << 10) | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);
        assert!(backend.level(5));
    }

    #[test]
    fn event_ring_full_emits_cc_21_without_overwriting_unread_events() {
        use crate::usb::trb::TRB_EVT_HOST_CONTROLLER;

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend);
        let xhci = XhciController::new(Arc::clone(&mem), mux.line(5, 24));

        // Configure a 4-TRB Event Ring.
        mem.write_slice(ERST_GPA, &EVT_RING_GPA.to_le_bytes())
            .unwrap();
        mem.write_slice(ERST_GPA + 8, &4u32.to_le_bytes()).unwrap();
        write32(&xhci, XHCI_OP_BASE + OP_CONFIG, 16);
        write64(&xhci, XHCI_OP_BASE + OP_CRCR_LO, CMD_RING_GPA | CRCR_RCS);
        write32(&xhci, XHCI_RTS_BASE + 0x20 + 0x08, 1);
        write64(&xhci, XHCI_RTS_BASE + 0x20 + 0x18, EVT_RING_GPA);
        write64(&xhci, XHCI_RTS_BASE + 0x20 + 0x10, ERST_GPA);
        write32(&xhci, XHCI_RTS_BASE + 0x20, IMAN_IE);
        write32(&xhci, XHCI_OP_BASE + OP_USBCMD, USBCMD_RS | USBCMD_INTE);

        // Enqueue 5 Command No-Op TRBs without advancing ERDP.
        for i in 0..5u64 {
            write_trb(
                &mem,
                CMD_RING_GPA + i * TRB_SIZE,
                Trb {
                    param: 0,
                    status: 0,
                    control: ((TRB_CMD_NOOP as u32) << 10) | TRB_CTRL_CYCLE,
                },
            );
        }
        write32(&xhci, XHCI_DB_BASE, 0);

        // Slots 0..2 hold the first 3 Command Completions UNTOUCHED (slot 0 NOT overwritten!).
        for i in 0..3u64 {
            let e = read_trb(&mem, EVT_RING_GPA + i * TRB_SIZE);
            assert_eq!(e.trb_type(), TRB_EVT_COMMAND_COMPLETION);
            assert_eq!(e.param, CMD_RING_GPA + i * TRB_SIZE);
            assert_eq!((e.status >> 24) as u8, CC_SUCCESS);
        }
        // Reserved slot 3 holds Host Controller Event with CC_EVENT_RING_FULL_ERROR (21).
        let full_evt = read_trb(&mem, EVT_RING_GPA + 3 * TRB_SIZE);
        assert_eq!(full_evt.trb_type(), TRB_EVT_HOST_CONTROLLER);
        assert_eq!((full_evt.status >> 24) as u8, CC_EVENT_RING_FULL_ERROR);

        // Guest drains all 4 entries back to EVT_RING_GPA with EHB=1 -> clears full state.
        write64(&xhci, XHCI_RTS_BASE + 0x20 + 0x18, EVT_RING_GPA | ERDP_EHB);
        write_trb(
            &mem,
            CMD_RING_GPA + 5 * TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_NOOP as u32) << 10) | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);
        let recovered = read_trb(&mem, EVT_RING_GPA);
        assert_eq!(recovered.trb_type(), TRB_EVT_COMMAND_COMPLETION);
        assert_eq!(recovered.param, CMD_RING_GPA + 5 * TRB_SIZE);
        assert!(!recovered.cycle()); // Wrapped pcs toggled to 0
    }

    #[test]
    fn read_trb_if_cycle_observes_acquire_control_before_payload() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 16 * 1024]));
        let trb_gpa = RAM_BASE + 0x100;
        let payload = Trb {
            param: 0x1122_3344_5566_7788,
            status: 0x0000_0040,
            control: ((TRB_CMD_NOOP as u32) << 10) | TRB_CTRL_CYCLE,
        };
        let bytes = payload.to_bytes();
        // Write payload with cycle bit still 0 -> must return Ok(None).
        mem.write_slice(trb_gpa, &bytes[0..12]).unwrap();
        mem.store_u32_le(trb_gpa + 12, (TRB_CMD_NOOP as u32) << 10, Ordering::Release)
            .unwrap();
        assert_eq!(XhciState::read_trb_if_cycle(&mem, trb_gpa, true), Ok(None));

        // Flip cycle bit with Release -> Acquire load must observe full payload.
        mem.store_u32_le(trb_gpa + 12, payload.control, Ordering::Release)
            .unwrap();
        assert_eq!(
            XhciState::read_trb_if_cycle(&mem, trb_gpa, true),
            Ok(Some(payload))
        );
    }

    #[test]
    fn usbcmd_inte_zero_to_one_fires_pending_msix() {
        struct RecordingMsi(Mutex<Vec<u32>>);
        impl MsiBackend for RecordingMsi {
            fn inject_msi_spi(&self, spi: u32) {
                self.0.lock().unwrap().push(spi);
            }
        }

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
        let intx_backend = MockSpiBackend::new();
        let mux = SpiMux::new(intx_backend);
        let msi_backend = Arc::new(RecordingMsi(Mutex::new(Vec::new())));
        let gicv2m = Arc::new(Gicv2mFrame::new(msi_backend.clone()));
        let xhci = Arc::new(XhciController::new(Arc::clone(&mem), mux.line(6, 24)));
        let mut bus = PciBus::new_with_msix(
            0x1000_0000,
            0x2eff_0000,
            Arc::clone(&gicv2m) as Arc<dyn crate::pci_msi::MsiMessageSink>,
        );
        bus.add_pci_device(24, Arc::clone(&xhci) as Arc<dyn PciMmioDevice>)
            .unwrap();

        let ecam = |reg: u64| -> u64 { (24u64 << 15) | reg };
        let bar0 = 0x1000_0000u64;
        let bar1 = 0x1001_0000u64;
        bus.ecam_write(ecam(0x10), &(bar0 as u32).to_le_bytes());
        bus.ecam_write(ecam(0x14), &(bar1 as u32).to_le_bytes());
        bus.ecam_write(ecam(0x04), &(0x0006u16 | PCI_COMMAND_INTX_DISABLE).to_le_bytes());

        let msi_addr = GICV2M_BASE + GICV2M_REG_SETSPI_NS;
        bus.bar_write(bar1, &(msi_addr as u32).to_le_bytes());
        bus.bar_write(bar1 + 4, &((msi_addr >> 32) as u32).to_le_bytes());
        bus.bar_write(bar1 + 8, &74u32.to_le_bytes());
        bus.bar_write(bar1 + 12, &0u32.to_le_bytes());
        bus.ecam_write(ecam(0x42), &PCI_MSIX_ENABLE.to_le_bytes());

        mem.write_slice(ERST_GPA, &EVT_RING_GPA.to_le_bytes())
            .unwrap();
        mem.write_slice(ERST_GPA + 8, &16u32.to_le_bytes()).unwrap();
        bus.bar_write(bar0 + XHCI_OP_BASE + OP_CONFIG, &16u32.to_le_bytes());
        bus.bar_write(bar0 + XHCI_OP_BASE + OP_CRCR_LO, &(CMD_RING_GPA | CRCR_RCS).to_le_bytes());
        bus.bar_write(bar0 + XHCI_RTS_BASE + 0x20 + 0x08, &1u32.to_le_bytes());
        bus.bar_write(bar0 + XHCI_RTS_BASE + 0x20 + 0x18, &EVT_RING_GPA.to_le_bytes());
        bus.bar_write(bar0 + XHCI_RTS_BASE + 0x20 + 0x10, &ERST_GPA.to_le_bytes());
        bus.bar_write(bar0 + XHCI_RTS_BASE + 0x20, &IMAN_IE.to_le_bytes());
        // Start controller with INTE = 0!
        bus.bar_write(bar0 + XHCI_OP_BASE + OP_USBCMD, &USBCMD_RS.to_le_bytes());

        write_trb(
            &mem,
            CMD_RING_GPA,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_NOOP as u32) << 10) | TRB_CTRL_CYCLE,
            },
        );
        bus.bar_write(bar0 + XHCI_DB_BASE, &0u32.to_le_bytes());
        assert_eq!(gicv2m.msi_count(), 0);

        // Transition USBCMD.INTE 0 -> 1: pending MSI-X must fire immediately!
        bus.bar_write(
            bar0 + XHCI_OP_BASE + OP_USBCMD,
            &(USBCMD_RS | USBCMD_INTE).to_le_bytes(),
        );
        assert_eq!(gicv2m.msi_count(), 1);
        assert_eq!(*msi_backend.0.lock().unwrap(), vec![42]);
    }

    #[test]
    fn gpa_overflow_and_partial_mmio_and_isoch_and_idt_guards() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let (xhci, _) = setup_controller(&mem);
        let (hid_dev, _hid_handle) = VirtualHidDevice::new_multitouch();
        let port = xhci.attach_device(Box::new(hid_dev)).unwrap();
        assert_eq!(port, 1);

        // Partial byte write to PORTSC low byte must NOT replay CSC/PRC W1C bits in byte 2!
        let sc_before = read32(&xhci, XHCI_PORT_BASE);
        assert_ne!(sc_before & PORTSC_CSC, 0);
        xhci.bar0_write(XHCI_PORT_BASE, &[0x00u8]);
        let sc_after = read32(&xhci, XHCI_PORT_BASE);
        assert_ne!(sc_after & PORTSC_CSC, 0);

        // Enable Slot 1
        write_trb(
            &mem,
            CMD_RING_GPA,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_ENABLE_SLOT as u32) << 10) | TRB_CTRL_CYCLE,
            },
        );
        // Address Device with overflowing input_ptr near u64::MAX must return CC_TRB_ERROR (no panic).
        write_trb(
            &mem,
            CMD_RING_GPA + TRB_SIZE,
            Trb {
                param: !0x0f,
                status: 0,
                control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);
        let evt_overflow = read_trb(&mem, EVT_RING_GPA + 2 * TRB_SIZE);
        assert_eq!(evt_overflow.trb_type(), TRB_EVT_COMMAND_COMPLETION);
        assert_eq!((evt_overflow.status >> 24) as u8, CC_TRB_ERROR);

        // Properly Address Slot 1, then attempt to configure an Isoch endpoint -> CC_PARAMETER_ERROR.
        mem.write_slice(DCBAA_GPA + 8, &DEV_CTX_GPA.to_le_bytes())
            .unwrap();
        mem.write_slice(INPUT_CTX_GPA + 4, &0x3u32.to_le_bytes())
            .unwrap();
        let mut in_slot = SlotContext::default();
        in_slot.set_context_entries(1);
        in_slot.dw[1] = 1 << 16;
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        let mut in_ep0 = EndpointContext::default();
        in_ep0.dw[1] = ((EP_TYPE_CONTROL as u32) << 3) | (64u32 << 16);
        in_ep0.set_tr_dequeue(EP0_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 2 * CTX_SIZE, &in_ep0.to_bytes())
            .unwrap();
        write_trb(
            &mem,
            CMD_RING_GPA + 2 * TRB_SIZE,
            Trb {
                param: INPUT_CTX_GPA,
                status: 0,
                control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);

        mem.write_slice(
            INPUT_CTX_GPA + 4,
            &((1u32 << 0) | (1u32 << 3)).to_le_bytes(),
        )
        .unwrap();
        let mut isoch_ep = EndpointContext::default();
        isoch_ep.dw[1] = ((EP_TYPE_ISOCH_IN as u32) << 3) | (64u32 << 16);
        isoch_ep.set_tr_dequeue(EP1_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 4 * CTX_SIZE, &isoch_ep.to_bytes())
            .unwrap();
        write_trb(
            &mem,
            CMD_RING_GPA + 3 * TRB_SIZE,
            Trb {
                param: INPUT_CTX_GPA,
                status: 0,
                control: ((TRB_CMD_CONFIGURE_ENDPOINT as u32) << 10)
                    | (1u32 << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);
        let evt_isoch = read_trb(&mem, EVT_RING_GPA + 4 * TRB_SIZE);
        assert_eq!((evt_isoch.status >> 24) as u8, CC_PARAMETER_ERROR);

        // Control OUT Data Stage with IDT=1 and len > 8 must return CC_TRB_ERROR.
        let setup_out = SetupPacket {
            bm_request_type: 0x21,
            b_request: 0x09,
            w_value: 0,
            w_index: 0,
            w_length: 16,
        };
        write_trb(
            &mem,
            EP0_RING_GPA,
            Trb {
                param: setup_out.to_u64(),
                status: 8,
                control: ((TRB_SETUP_STAGE as u32) << 10) | TRB_CTRL_IDT | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            EP0_RING_GPA + TRB_SIZE,
            Trb {
                param: DATA_BUF_GPA,
                status: 16, // len > 8 with IDT=1!
                control: ((TRB_DATA_STAGE as u32) << 10) | TRB_CTRL_IDT | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            EP0_RING_GPA + 2 * TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_STATUS_STAGE as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 1);
        let evt_idt = read_trb(&mem, EVT_RING_GPA + 5 * TRB_SIZE);
        assert_eq!(evt_idt.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((evt_idt.status >> 24) as u8, CC_TRB_ERROR);
    }

    #[test]
    fn async_poller_wakes_on_hid_push_and_stop_endpoint_cancels_parked_td() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend);
        let xhci = Arc::new(XhciController::new(Arc::clone(&mem), mux.line(5, 24)));

        write32(&xhci, XHCI_OP_BASE + OP_CONFIG, XHCI_MAX_SLOTS as u32);
        write64(&xhci, XHCI_OP_BASE + OP_DCBAAP_LO, DCBAA_GPA);
        write64(&xhci, XHCI_OP_BASE + OP_CRCR_LO, CMD_RING_GPA | CRCR_RCS);
        mem.write_slice(ERST_GPA, &EVT_RING_GPA.to_le_bytes())
            .unwrap();
        mem.write_slice(ERST_GPA + 8, &64u32.to_le_bytes()).unwrap();
        write32(&xhci, XHCI_RTS_BASE + 0x20 + 0x08, 1);
        write64(&xhci, XHCI_RTS_BASE + 0x20 + 0x18, EVT_RING_GPA);
        write64(&xhci, XHCI_RTS_BASE + 0x20 + 0x10, ERST_GPA);
        write32(&xhci, XHCI_RTS_BASE + 0x20, IMAN_IE);
        write32(&xhci, XHCI_OP_BASE + OP_USBCMD, USBCMD_RS | USBCMD_INTE);

        let (hid_dev, hid_handle) = VirtualHidDevice::new_multitouch();
        hid_handle.set_on_push(xhci.wake_callback());
        let port = xhci.attach_device(Box::new(hid_dev)).unwrap();
        write32(&xhci, XHCI_PORT_BASE, PORTSC_PP | PORTSC_CSC | PORTSC_PR);

        // Enable Slot -> Address Device -> Configure EP1 IN (DCI 3)
        mem.write_slice(DCBAA_GPA + 8, &DEV_CTX_GPA.to_le_bytes())
            .unwrap();
        write_trb(
            &mem,
            CMD_RING_GPA,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_ENABLE_SLOT as u32) << 10) | TRB_CTRL_CYCLE,
            },
        );
        mem.write_slice(INPUT_CTX_GPA + 4, &0x3u32.to_le_bytes())
            .unwrap();
        let mut in_slot = SlotContext::default();
        in_slot.set_context_entries(1);
        in_slot.dw[1] = (port as u32) << 16;
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        let mut in_ep0 = EndpointContext::default();
        in_ep0.dw[1] = ((EP_TYPE_CONTROL as u32) << 3) | (64u32 << 16);
        in_ep0.set_tr_dequeue(EP0_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 2 * CTX_SIZE, &in_ep0.to_bytes())
            .unwrap();
        write_trb(
            &mem,
            CMD_RING_GPA + TRB_SIZE,
            Trb {
                param: INPUT_CTX_GPA,
                status: 0,
                control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);

        mem.write_slice(
            INPUT_CTX_GPA + 4,
            &((1u32 << 0) | (1u32 << 3)).to_le_bytes(),
        )
        .unwrap();
        in_slot.set_context_entries(3);
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        let mut in_ep1 = EndpointContext::default();
        in_ep1.dw[1] = ((EP_TYPE_INTR_IN as u32) << 3) | (64u32 << 16);
        in_ep1.set_tr_dequeue(EP1_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 4 * CTX_SIZE, &in_ep1.to_bytes())
            .unwrap();
        write_trb(
            &mem,
            CMD_RING_GPA + 2 * TRB_SIZE,
            Trb {
                param: INPUT_CTX_GPA,
                status: 0,
                control: ((TRB_CMD_CONFIGURE_ENDPOINT as u32) << 10)
                    | (1u32 << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);

        // Spawn async poller thread and park an Interrupt IN TD on EP1 IN.
        let poller = xhci.spawn_async_poller().unwrap();
        write_trb(
            &mem,
            EP1_RING_GPA,
            Trb {
                param: DATA_BUF_GPA,
                status: TOUCH_INPUT_REPORT_BYTES as u32,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 3);

        // Pushing a touch frame wakes the poller thread and completes Event 5 asynchronously.
        hid_handle.push_touch_frame(
            &[TouchContact {
                id: 0,
                tip_down: true,
                in_range: true,
                x: 7777,
                y: 8888,
            }],
            0x0010,
        );
        let mut completed = false;
        for _ in 0..100 {
            let e = read_trb(&mem, EVT_RING_GPA + 5 * TRB_SIZE);
            if e.trb_type() == TRB_EVT_TRANSFER {
                assert_eq!((e.status >> 24) as u8, CC_SUCCESS);
                completed = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(completed, "async poller failed to complete parked HID Interrupt IN TD");
        poller.shutdown();

        // Park a second Interrupt IN TD, then issue Stop Endpoint -> must emit CC_STOPPED_LENGTH_INVALID (27)
        // followed by Command Completion CC_SUCCESS.
        write_trb(
            &mem,
            EP1_RING_GPA + TRB_SIZE,
            Trb {
                param: DATA_BUF_GPA + 0x100,
                status: TOUCH_INPUT_REPORT_BYTES as u32,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 3);
        write_trb(
            &mem,
            CMD_RING_GPA + 3 * TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: ((TRB_CMD_STOP_ENDPOINT as u32) << 10)
                    | (3u32 << 16)
                    | (1u32 << 24)
                    | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE, 0);
        let evt_stopped = read_trb(&mem, EVT_RING_GPA + 6 * TRB_SIZE);
        assert_eq!(evt_stopped.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((evt_stopped.status >> 24) as u8, CC_STOPPED_LENGTH_INVALID);
        assert_eq!(evt_stopped.param, EP1_RING_GPA + TRB_SIZE);
        let evt_cmd = read_trb(&mem, EVT_RING_GPA + 7 * TRB_SIZE);
        assert_eq!(evt_cmd.trb_type(), TRB_EVT_COMMAND_COMPLETION);
        assert_eq!((evt_cmd.status >> 24) as u8, CC_SUCCESS);
    }

    #[test]
    fn xhci_gamepad_coexistence_interrupt_in_out_rumble_coalescing_and_lifecycle() {
        use crate::usb::device::{
            HID_REQ_GET_REPORT, HID_REQ_SET_IDLE, HID_REQ_SET_REPORT, USB_DESC_CONFIGURATION,
            USB_DESC_HID, USB_REQ_SET_CONFIGURATION,
        };
        use crate::usb::gamepad::{
            build_gamepad_report_descriptor, GamepadHat, GamepadRumble, GamepadState,
            VirtualUsbGamepad, GAMEPAD_BTN_NORTH, GAMEPAD_BTN_SOUTH, GAMEPAD_INPUT_REPORT_BYTES,
            GAMEPAD_OUTPUT_REPORT_BYTES, VIRTUAL_GAMEPAD_PRODUCT_ID, VIRTUAL_GAMEPAD_VENDOR_ID,
        };

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend);
        let xhci = Arc::new(XhciController::new(Arc::clone(&mem), mux.line(5, 24)));

        // Configure controller with 128-entry Event Ring so all lifecycle events fit cleanly.
        write32(&xhci, XHCI_OP_BASE + OP_CONFIG, XHCI_MAX_SLOTS as u32);
        write64(&xhci, XHCI_OP_BASE + OP_DCBAAP_LO, DCBAA_GPA);
        write64(&xhci, XHCI_OP_BASE + OP_CRCR_LO, CMD_RING_GPA | CRCR_RCS);
        mem.write_slice(ERST_GPA, &EVT_RING_GPA.to_le_bytes())
            .unwrap();
        mem.write_slice(ERST_GPA + 8, &128u32.to_le_bytes())
            .unwrap();
        write32(&xhci, XHCI_RTS_BASE + 0x20 + 0x08, 1);
        write64(&xhci, XHCI_RTS_BASE + 0x20 + 0x18, EVT_RING_GPA);
        write64(&xhci, XHCI_RTS_BASE + 0x20 + 0x10, ERST_GPA);
        write32(&xhci, XHCI_RTS_BASE + 0x20, IMAN_IE);
        write32(&xhci, XHCI_OP_BASE + OP_USBCMD, USBCMD_RS | USBCMD_INTE);

        let mut next_evt_idx: u64 = 0;
        let pop_evt = |idx: &mut u64| -> Trb {
            let trb = read_trb(&mem, EVT_RING_GPA + *idx * TRB_SIZE);
            assert!(trb.cycle(), "expected populated event at index {}", *idx);
            *idx += 1;
            trb
        };
        let mut next_cmd_idx: u64 = 0;
        let mut push_cmd = |trb: Trb| {
            write_trb(&mem, CMD_RING_GPA + next_cmd_idx * TRB_SIZE, trb);
            next_cmd_idx += 1;
            write32(&xhci, XHCI_DB_BASE, 0);
        };

        // Attach existing Multi-Touch digitizer on port 1 AND Virtual USB HID Gamepad on port 2.
        let (mt_dev, _mt_handle) = VirtualHidDevice::new_multitouch();
        let mt_port = xhci.attach_device(Box::new(mt_dev)).unwrap();
        assert_eq!(mt_port, 1);
        let e_mt = pop_evt(&mut next_evt_idx);
        assert_eq!(e_mt.trb_type(), TRB_EVT_PORT_STATUS_CHANGE);
        assert_eq!((e_mt.param >> 24) as u8, 1);

        let (gp_dev, gp_handle) = VirtualUsbGamepad::new();
        gp_handle.set_on_push(xhci.wake_callback());
        let rumble_events = Arc::new(Mutex::new(Vec::<GamepadRumble>::new()));
        let rumble_events_c = Arc::clone(&rumble_events);
        gp_handle.set_on_rumble(Arc::new(move |r| {
            rumble_events_c.lock().unwrap().push(r);
        }));
        let gp_port = xhci.attach_device(Box::new(gp_dev)).unwrap();
        assert_eq!(gp_port, 2);
        let e_gp = pop_evt(&mut next_evt_idx);
        assert_eq!(e_gp.trb_type(), TRB_EVT_PORT_STATUS_CHANGE);
        assert_eq!((e_gp.param >> 24) as u8, 2);

        // Reset port 2 (PORTSC @ XHCI_PORT_BASE + 0x10)
        let port2_sc_off = XHCI_PORT_BASE + 0x10;
        write32(&xhci, port2_sc_off, PORTSC_PP | PORTSC_CSC | PORTSC_PR);
        let sc2 = read32(&xhci, port2_sc_off);
        assert_ne!(sc2 & PORTSC_PED, 0);
        assert_ne!(sc2 & PORTSC_PRC, 0);
        let e_pr = pop_evt(&mut next_evt_idx);
        assert_eq!(e_pr.trb_type(), TRB_EVT_PORT_STATUS_CHANGE);
        assert_eq!((e_pr.param >> 24) as u8, 2);

        // Enable Slot -> Slot 1
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_ENABLE_SLOT as u32) << 10) | TRB_CTRL_CYCLE,
        });
        let e_slot = pop_evt(&mut next_evt_idx);
        assert_eq!((e_slot.status >> 24) as u8, CC_SUCCESS);
        let slot_id = e_slot.slot_id();
        assert_eq!(slot_id, 1);

        // Address Device for Slot 1 -> Port 2
        let ep1_out_ring_gpa = RAM_BASE + 0x1_0000;
        let gp_buf_gpa = RAM_BASE + 0x1_2000;
        mem.write_slice(DCBAA_GPA + 8, &DEV_CTX_GPA.to_le_bytes())
            .unwrap();
        mem.write_slice(INPUT_CTX_GPA + 4, &0x3u32.to_le_bytes())
            .unwrap();
        let mut in_slot = SlotContext::default();
        in_slot.set_context_entries(1);
        in_slot.dw[1] = (gp_port as u32) << 16;
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        let mut in_ep0 = EndpointContext::default();
        in_ep0.dw[1] = ((EP_TYPE_CONTROL as u32) << 3) | (64u32 << 16);
        in_ep0.set_tr_dequeue(EP0_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 2 * CTX_SIZE, &in_ep0.to_bytes())
            .unwrap();
        push_cmd(Trb {
            param: INPUT_CTX_GPA,
            status: 0,
            control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10)
                | ((slot_id as u32) << 24)
                | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        // Helper for Control Transfers on Slot 1 EP0
        let mut ep0_idx: u64 = 0;
        let mut submit_ctrl = |setup: SetupPacket, buf_gpa: u64, data_len: u32, is_in: bool| {
            write_trb(
                &mem,
                EP0_RING_GPA + ep0_idx * TRB_SIZE,
                Trb {
                    param: setup.to_u64(),
                    status: 8,
                    control: ((TRB_SETUP_STAGE as u32) << 10) | TRB_CTRL_IDT | TRB_CTRL_CYCLE,
                },
            );
            ep0_idx += 1;
            if data_len > 0 {
                let dir = if is_in { TRB_CTRL_DIR_IN } else { 0 };
                write_trb(
                    &mem,
                    EP0_RING_GPA + ep0_idx * TRB_SIZE,
                    Trb {
                        param: buf_gpa,
                        status: data_len,
                        control: ((TRB_DATA_STAGE as u32) << 10) | dir | TRB_CTRL_CYCLE,
                    },
                );
                ep0_idx += 1;
            }
            write_trb(
                &mem,
                EP0_RING_GPA + ep0_idx * TRB_SIZE,
                Trb {
                    param: 0,
                    status: 0,
                    control: ((TRB_STATUS_STAGE as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
                },
            );
            ep0_idx += 1;
            write32(&xhci, XHCI_DB_BASE + 4, 1);
        };

        // 1. GET_DESCRIPTOR (Device, Config, HID, Report)
        submit_ctrl(
            SetupPacket {
                bm_request_type: 0x80,
                b_request: USB_REQ_GET_DESCRIPTOR,
                w_value: (USB_DESC_DEVICE as u16) << 8,
                w_index: 0,
                w_length: 18,
            },
            gp_buf_gpa,
            18,
            true,
        );
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        let mut dev_desc = [0u8; 18];
        mem.read_slice(gp_buf_gpa, &mut dev_desc).unwrap();
        assert_eq!(
            u16::from_le_bytes([dev_desc[8], dev_desc[9]]),
            VIRTUAL_GAMEPAD_VENDOR_ID
        );
        assert_eq!(
            u16::from_le_bytes([dev_desc[10], dev_desc[11]]),
            VIRTUAL_GAMEPAD_PRODUCT_ID
        );

        submit_ctrl(
            SetupPacket {
                bm_request_type: 0x80,
                b_request: USB_REQ_GET_DESCRIPTOR,
                w_value: (USB_DESC_CONFIGURATION as u16) << 8,
                w_index: 0,
                w_length: 41,
            },
            gp_buf_gpa + 0x100,
            41,
            true,
        );
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        let mut cfg_desc = [0u8; 41];
        mem.read_slice(gp_buf_gpa + 0x100, &mut cfg_desc).unwrap();
        assert_eq!(u16::from_le_bytes([cfg_desc[2], cfg_desc[3]]), 41);

        submit_ctrl(
            SetupPacket {
                bm_request_type: 0x81,
                b_request: USB_REQ_GET_DESCRIPTOR,
                w_value: (USB_DESC_HID as u16) << 8,
                w_index: 0,
                w_length: 9,
            },
            gp_buf_gpa + 0x200,
            9,
            true,
        );
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        let expected_rdesc = build_gamepad_report_descriptor();
        submit_ctrl(
            SetupPacket {
                bm_request_type: 0x81,
                b_request: USB_REQ_GET_DESCRIPTOR,
                w_value: (USB_DESC_HID_REPORT as u16) << 8,
                w_index: 0,
                w_length: expected_rdesc.len() as u16,
            },
            gp_buf_gpa + 0x300,
            expected_rdesc.len() as u32,
            true,
        );
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        let mut got_rdesc = vec![0u8; expected_rdesc.len()];
        mem.read_slice(gp_buf_gpa + 0x300, &mut got_rdesc).unwrap();
        assert_eq!(got_rdesc, expected_rdesc);

        // 2. SET_CONFIGURATION(1), SET_IDLE(0), GET_REPORT (neutral), SET_REPORT (rumble via EP0)
        submit_ctrl(
            SetupPacket {
                bm_request_type: 0x00,
                b_request: USB_REQ_SET_CONFIGURATION,
                w_value: 1,
                w_index: 0,
                w_length: 0,
            },
            0,
            0,
            false,
        );
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        submit_ctrl(
            SetupPacket {
                bm_request_type: 0x21,
                b_request: HID_REQ_SET_IDLE,
                w_value: 0,
                w_index: 0,
                w_length: 0,
            },
            0,
            0,
            false,
        );
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        submit_ctrl(
            SetupPacket {
                bm_request_type: 0xa1,
                b_request: HID_REQ_GET_REPORT,
                w_value: 1 << 8,
                w_index: 0,
                w_length: GAMEPAD_INPUT_REPORT_BYTES as u16,
            },
            gp_buf_gpa + 0x400,
            GAMEPAD_INPUT_REPORT_BYTES as u32,
            true,
        );
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        let mut initial_rep = [0u8; GAMEPAD_INPUT_REPORT_BYTES];
        mem.read_slice(gp_buf_gpa + 0x400, &mut initial_rep)
            .unwrap();
        assert_eq!(
            GamepadState::decode(&initial_rep),
            Some(GamepadState::default())
        );

        mem.write_slice(gp_buf_gpa + 0x480, &[0x55u8, 0xaau8])
            .unwrap();
        submit_ctrl(
            SetupPacket {
                bm_request_type: 0x21,
                b_request: HID_REQ_SET_REPORT,
                w_value: 2 << 8,
                w_index: 0,
                w_length: GAMEPAD_OUTPUT_REPORT_BYTES as u16,
            },
            gp_buf_gpa + 0x480,
            GAMEPAD_OUTPUT_REPORT_BYTES as u32,
            false,
        );
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        assert_eq!(
            gp_handle.last_rumble(),
            GamepadRumble {
                strong_motor: 0x55,
                weak_motor: 0xaa,
            }
        );

        // 3. Configure Endpoint: DCI 2 (EP1 OUT Interrupt) + DCI 3 (EP1 IN Interrupt)
        mem.write_slice(
            INPUT_CTX_GPA + 4,
            &((1u32 << 0) | (1u32 << 2) | (1u32 << 3)).to_le_bytes(),
        )
        .unwrap();
        in_slot.set_context_entries(3);
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        let mut in_ep1_out = EndpointContext::default();
        in_ep1_out.dw[1] = ((EP_TYPE_INTR_OUT as u32) << 3) | (64u32 << 16);
        in_ep1_out.set_tr_dequeue(ep1_out_ring_gpa, true);
        mem.write_slice(INPUT_CTX_GPA + 3 * CTX_SIZE, &in_ep1_out.to_bytes())
            .unwrap();
        let mut in_ep1_in = EndpointContext::default();
        in_ep1_in.dw[1] = ((EP_TYPE_INTR_IN as u32) << 3) | (64u32 << 16);
        in_ep1_in.set_tr_dequeue(EP1_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 4 * CTX_SIZE, &in_ep1_in.to_bytes())
            .unwrap();
        push_cmd(Trb {
            param: INPUT_CTX_GPA,
            status: 0,
            control: ((TRB_CMD_CONFIGURE_ENDPOINT as u32) << 10)
                | ((slot_id as u32) << 24)
                | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        // 4. Interrupt IN ring (2 Normal TRBs + Link wrap with TC=1), analog coalescing + discrete edges
        let intr_buf0 = gp_buf_gpa + 0x500;
        let intr_buf1 = gp_buf_gpa + 0x540;
        write_trb(
            &mem,
            EP1_RING_GPA,
            Trb {
                param: intr_buf0,
                status: GAMEPAD_INPUT_REPORT_BYTES as u32,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            EP1_RING_GPA + TRB_SIZE,
            Trb {
                param: intr_buf1,
                status: GAMEPAD_INPUT_REPORT_BYTES as u32,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write_trb(
            &mem,
            EP1_RING_GPA + 2 * TRB_SIZE,
            Trb {
                param: EP1_RING_GPA,
                status: 0,
                control: ((TRB_LINK as u32) << 10) | TRB_CTRL_TOGGLE_CYCLE | TRB_CTRL_CYCLE,
            },
        );
        // Park Interrupt IN TD (empty queue -> NAK)
        write32(&xhci, XHCI_DB_BASE + 4, 3);

        // Deterministic backpressure test: burst 50 analog-only updates while SOUTH is held,
        // followed by a discrete NORTH press -> coalesces to exactly 2 queued reports!
        for i in 0..50i16 {
            gp_handle.push_state(GamepadState {
                lx: i * 500,
                ly: -1000,
                l2: 30000,
                hat: GamepadHat::East,
                buttons: GAMEPAD_BTN_SOUTH,
                ..GamepadState::default()
            });
        }
        gp_handle.push_state(GamepadState {
            lx: 24500,
            ly: -1000,
            l2: 30000,
            hat: GamepadHat::East,
            buttons: GAMEPAD_BTN_SOUTH | GAMEPAD_BTN_NORTH,
            ..GamepadState::default()
        });
        let stats = gp_handle.stats();
        assert_eq!(stats.pending, 2);
        assert_eq!(stats.coalesced, 49);
        assert_eq!(stats.dropped, 0);

        xhci.poll_async_transfers();
        let e_in0 = pop_evt(&mut next_evt_idx);
        assert_eq!(e_in0.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((e_in0.status >> 24) as u8, CC_SUCCESS);
        let e_in1 = pop_evt(&mut next_evt_idx);
        assert_eq!(e_in1.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((e_in1.status >> 24) as u8, CC_SUCCESS);

        let mut got0 = [0u8; GAMEPAD_INPUT_REPORT_BYTES];
        let mut got1 = [0u8; GAMEPAD_INPUT_REPORT_BYTES];
        mem.read_slice(intr_buf0, &mut got0).unwrap();
        mem.read_slice(intr_buf1, &mut got1).unwrap();
        let st0 = GamepadState::decode(&got0).unwrap();
        let st1 = GamepadState::decode(&got1).unwrap();
        assert_eq!(st0.lx, 49 * 500);
        assert_eq!(st0.buttons, GAMEPAD_BTN_SOUTH);
        assert_eq!(st0.hat, GamepadHat::East);
        assert_eq!(st1.lx, 24500);
        assert_eq!(st1.buttons, GAMEPAD_BTN_SOUTH | GAMEPAD_BTN_NORTH);

        // Ring wrapped across Link TRB (TC=1 -> cycle bit flipped to 0!):
        // park a wrapped TRB and verify live async poller wakeup delivers it cleanly.
        let intr_buf2 = gp_buf_gpa + 0x580;
        write_trb(
            &mem,
            EP1_RING_GPA,
            Trb {
                param: intr_buf2,
                status: GAMEPAD_INPUT_REPORT_BYTES as u32,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC, // cycle = 0!
            },
        );
        // Mark TRB 1 with old cycle = 1 so the ring stops cleanly after TRB 0.
        write_trb(
            &mem,
            EP1_RING_GPA + TRB_SIZE,
            Trb {
                param: 0,
                status: 0,
                control: TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 3);
        let poller = xhci.spawn_async_poller().unwrap();
        gp_handle.push_state(GamepadState {
            lx: -12345,
            ry: 22222,
            r2: 65535,
            hat: GamepadHat::NorthWest,
            buttons: GAMEPAD_BTN_NORTH,
            ..GamepadState::default()
        });
        let wait_evt_at = |idx: u64| -> Trb {
            for _ in 0..200 {
                let e = read_trb(&mem, EVT_RING_GPA + idx * TRB_SIZE);
                if e.cycle() {
                    return e;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            panic!("timed out waiting for xHCI event at index {idx}");
        };
        let e_in2 = wait_evt_at(next_evt_idx);
        next_evt_idx += 1;
        assert_eq!(e_in2.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((e_in2.status >> 24) as u8, CC_SUCCESS);
        poller.shutdown();
        let mut got2 = [0u8; GAMEPAD_INPUT_REPORT_BYTES];
        mem.read_slice(intr_buf2, &mut got2).unwrap();
        let st2 = GamepadState::decode(&got2).unwrap();
        assert_eq!(st2.lx, -12345);
        assert_eq!(st2.ry, 22222);
        assert_eq!(st2.r2, 65535);
        assert_eq!(st2.hat, GamepadHat::NorthWest);
        assert_eq!(st2.buttons, GAMEPAD_BTN_NORTH);

        // 5. Interrupt OUT (DCI 2, EP1 OUT) delivers 2-byte rumble + malformed 1-byte OUT Stalls & recovers
        let rumble_out_gpa = gp_buf_gpa + 0x600;
        mem.write_slice(rumble_out_gpa, &[0xeeu8, 0x33u8]).unwrap();
        write_trb(
            &mem,
            ep1_out_ring_gpa,
            Trb {
                param: rumble_out_gpa,
                status: 2,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 2);
        let e_out = pop_evt(&mut next_evt_idx);
        assert_eq!(e_out.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((e_out.status >> 24) as u8, CC_SUCCESS);
        assert_eq!(
            gp_handle.last_rumble(),
            GamepadRumble {
                strong_motor: 0xee,
                weak_motor: 0x33,
            }
        );

        // Malformed 1-byte Interrupt OUT transfer -> CC_STALL_ERROR and endpoint Halted
        write_trb(
            &mem,
            ep1_out_ring_gpa + TRB_SIZE,
            Trb {
                param: rumble_out_gpa,
                status: 1,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 2);
        let e_stall = pop_evt(&mut next_evt_idx);
        assert_eq!(e_stall.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((e_stall.status >> 24) as u8, CC_STALL_ERROR);

        // Recover via ResetEndpoint + SetTrDequeuePointer
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_RESET_ENDPOINT as u32) << 10)
                | (2u32 << 16)
                | ((slot_id as u32) << 24)
                | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        push_cmd(Trb {
            param: (ep1_out_ring_gpa + 2 * TRB_SIZE) | 1,
            status: 0,
            control: ((TRB_CMD_SET_TR_DEQUEUE as u32) << 10)
                | (2u32 << 16)
                | ((slot_id as u32) << 24)
                | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        // 6. ResetDevice resets USB state & automatically stops active rumble motors!
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_RESET_DEVICE as u32) << 10)
                | ((slot_id as u32) << 24)
                | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        assert_eq!(gp_handle.last_rumble(), GamepadRumble::ZERO);
        assert_eq!(gp_handle.last_state(), GamepadState::default());

        // 7. DisableSlot + detach_device + re-attach clean lifecycle on port 2
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_DISABLE_SLOT as u32) << 10)
                | ((slot_id as u32) << 24)
                | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        xhci.detach_device(gp_port).unwrap();
        let e_det = pop_evt(&mut next_evt_idx);
        assert_eq!(e_det.trb_type(), TRB_EVT_PORT_STATUS_CHANGE);
        assert_eq!((e_det.param >> 24) as u8, gp_port);
        assert_eq!(read32(&xhci, port2_sc_off) & PORTSC_CCS, 0);

        let (gp_dev2, _gp_handle2) = VirtualUsbGamepad::new();
        let reattached_port = xhci.attach_device(Box::new(gp_dev2)).unwrap();
        assert_eq!(reattached_port, 2);
        let e_re = pop_evt(&mut next_evt_idx);
        assert_eq!(e_re.trb_type(), TRB_EVT_PORT_STATUS_CHANGE);
        assert_eq!((e_re.param >> 24) as u8, 2);
        assert_ne!(read32(&xhci, port2_sc_off) & PORTSC_CCS, 0);

        // Verify rumble callback log captured EP0 SET_REPORT, EP1 OUT, and auto-stop on ResetDevice.
        assert_eq!(
            *rumble_events.lock().unwrap(),
            vec![
                GamepadRumble {
                    strong_motor: 0x55,
                    weak_motor: 0xaa,
                },
                GamepadRumble {
                    strong_motor: 0xee,
                    weak_motor: 0x33,
                },
                GamepadRumble::ZERO,
            ]
        );
    }

    #[test]
    fn xhci_gamepad_port_reset_and_detach_stop_rumble_preserve_stop_ep_and_isolate_stale_rings() {
        use crate::usb::device::{HID_REQ_SET_REPORT, USB_REQ_SET_CONFIGURATION};
        use crate::usb::gamepad::{
            GamepadRumble, GamepadState, VirtualUsbGamepad, GAMEPAD_BTN_NORTH, GAMEPAD_BTN_SOUTH,
            GAMEPAD_INPUT_REPORT_BYTES, GAMEPAD_OUTPUT_REPORT_BYTES,
        };

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let (xhci, _) = setup_controller(&mem);

        let mut next_evt_idx: u64 = 0;
        let pop_evt = |idx: &mut u64| -> Trb {
            let trb = read_trb(&mem, EVT_RING_GPA + *idx * TRB_SIZE);
            assert!(trb.cycle(), "expected populated event at index {}", *idx);
            *idx += 1;
            trb
        };
        let mut next_cmd_idx: u64 = 0;
        let mut push_cmd = |trb: Trb| {
            write_trb(&mem, CMD_RING_GPA + next_cmd_idx * TRB_SIZE, trb);
            next_cmd_idx += 1;
            write32(&xhci, XHCI_DB_BASE, 0);
        };

        let (gp_dev, gp_handle) = VirtualUsbGamepad::new();
        let rumble_log = Arc::new(Mutex::new(Vec::<GamepadRumble>::new()));
        let rumble_log_c = Arc::clone(&rumble_log);
        gp_handle.set_on_rumble(Arc::new(move |r| {
            rumble_log_c.lock().unwrap().push(r);
        }));
        let port = xhci.attach_device(Box::new(gp_dev)).unwrap();
        assert_eq!(port, 1);
        assert_eq!(
            pop_evt(&mut next_evt_idx).trb_type(),
            TRB_EVT_PORT_STATUS_CHANGE
        );

        // Enable Slot 1 & Address Device on Port 1
        mem.write_slice(DCBAA_GPA + 8, &DEV_CTX_GPA.to_le_bytes())
            .unwrap();
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_ENABLE_SLOT as u32) << 10) | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        mem.write_slice(INPUT_CTX_GPA + 4, &0x3u32.to_le_bytes())
            .unwrap();
        let mut in_slot = SlotContext::default();
        in_slot.set_context_entries(1);
        in_slot.dw[1] = (port as u32) << 16;
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        let mut in_ep0 = EndpointContext::default();
        in_ep0.dw[1] = ((EP_TYPE_CONTROL as u32) << 3) | (64u32 << 16);
        in_ep0.set_tr_dequeue(EP0_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 2 * CTX_SIZE, &in_ep0.to_bytes())
            .unwrap();
        push_cmd(Trb {
            param: INPUT_CTX_GPA,
            status: 0,
            control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        let mut ep0_idx: u64 = 0;
        let submit_ep0 = |slot_id: u8, ring_base: u64, idx: &mut u64, setup: SetupPacket, data_gpa: u64, data_len: u32| {
            write_trb(
                &mem,
                ring_base + *idx * TRB_SIZE,
                Trb {
                    param: setup.to_u64(),
                    status: 8,
                    control: ((TRB_SETUP_STAGE as u32) << 10) | TRB_CTRL_IDT | TRB_CTRL_CYCLE,
                },
            );
            *idx += 1;
            if data_len > 0 {
                write_trb(
                    &mem,
                    ring_base + *idx * TRB_SIZE,
                    Trb {
                        param: data_gpa,
                        status: data_len,
                        control: ((TRB_DATA_STAGE as u32) << 10) | TRB_CTRL_CYCLE,
                    },
                );
                *idx += 1;
            }
            write_trb(
                &mem,
                ring_base + *idx * TRB_SIZE,
                Trb {
                    param: 0,
                    status: 0,
                    control: ((TRB_STATUS_STAGE as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
                },
            );
            *idx += 1;
            write32(&xhci, XHCI_DB_BASE + u64::from(slot_id) * 4, 1);
        };

        let set_cfg = SetupPacket {
            bm_request_type: 0x00,
            b_request: USB_REQ_SET_CONFIGURATION,
            w_value: 1,
            w_index: 0,
            w_length: 0,
        };
        let set_rep = SetupPacket {
            bm_request_type: 0x21,
            b_request: HID_REQ_SET_REPORT,
            w_value: 2 << 8,
            w_index: 0,
            w_length: GAMEPAD_OUTPUT_REPORT_BYTES as u16,
        };

        // Configure USB device (SET_CONFIGURATION=1) + Configure EP1 IN (DCI 3)
        submit_ep0(1, EP0_RING_GPA, &mut ep0_idx, set_cfg, 0, 0);
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        mem.write_slice(INPUT_CTX_GPA + 4, &((1u32 << 0) | (1u32 << 3)).to_le_bytes())
            .unwrap();
        in_slot.set_context_entries(3);
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        let mut in_ep1 = EndpointContext::default();
        in_ep1.dw[1] = ((EP_TYPE_INTR_IN as u32) << 3) | (64u32 << 16);
        in_ep1.set_tr_dequeue(EP1_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 4 * CTX_SIZE, &in_ep1.to_bytes())
            .unwrap();
        push_cmd(Trb {
            param: INPUT_CTX_GPA,
            status: 0,
            control: ((TRB_CMD_CONFIGURE_ENDPOINT as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        // Start rumble via EP0 SET_REPORT, park Interrupt IN TD on EP1 IN (queue empty -> NAK),
        // then enqueue one pending state before port reset.
        let rumble_gpa = DATA_BUF_GPA;
        let intr_buf0 = DATA_BUF_GPA + 0x100;
        mem.write_slice(rumble_gpa, &[0x99u8, 0x44u8]).unwrap();
        submit_ep0(1, EP0_RING_GPA, &mut ep0_idx, set_rep, rumble_gpa, 2);
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        write_trb(
            &mem,
            EP1_RING_GPA,
            Trb {
                param: intr_buf0,
                status: GAMEPAD_INPUT_REPORT_BYTES as u32,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 3); // parks TD at EP1_RING_GPA
        gp_handle.push_state(GamepadState {
            lx: 5000,
            buttons: GAMEPAD_BTN_SOUTH,
            ..GamepadState::default()
        });
        assert_eq!(gp_handle.pending_len(), 1);

        // 1. PORTSC.PR port reset clears queue, stops rumble, and isolates stale EP1 IN ring.
        write32(&xhci, XHCI_PORT_BASE, PORTSC_PP | PORTSC_CSC | PORTSC_PR);
        assert_eq!(
            pop_evt(&mut next_evt_idx).trb_type(),
            TRB_EVT_PORT_STATUS_CHANGE
        );
        assert_eq!(gp_handle.pending_len(), 0);
        assert_eq!(gp_handle.last_state(), GamepadState::default());
        assert_eq!(gp_handle.last_rumble(), GamepadRumble::ZERO);

        // Pushing input while slot/device is reset & unconfigured must NOT be consumed by stale ring.
        gp_handle.push_state(GamepadState {
            lx: 7777,
            buttons: GAMEPAD_BTN_SOUTH,
            ..GamepadState::default()
        });
        xhci.poll_async_transfers();
        assert_eq!(gp_handle.pending_len(), 1);
        assert!(!read_trb(&mem, EVT_RING_GPA + next_evt_idx * TRB_SIZE).cycle());

        // StopEndpoint on the previously parked DCI 3 MUST still emit CC_STOPPED_LENGTH_INVALID once!
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_STOP_ENDPOINT as u32) << 10)
                | (3u32 << 16)
                | (1u32 << 24)
                | TRB_CTRL_CYCLE,
        });
        let e_stop_pr = pop_evt(&mut next_evt_idx);
        assert_eq!(e_stop_pr.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((e_stop_pr.status >> 24) as u8, CC_STOPPED_LENGTH_INVALID);
        assert_eq!(e_stop_pr.param, EP1_RING_GPA);
        let e_stop_pr_cmd = pop_evt(&mut next_evt_idx);
        assert_eq!(e_stop_pr_cmd.trb_type(), TRB_EVT_COMMAND_COMPLETION);
        assert_eq!((e_stop_pr_cmd.status >> 24) as u8, CC_SUCCESS);

        // 2. Recover via standard USB ResetDevice -> AddressDevice -> SET_CONFIGURATION -> ConfigureEndpoint
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_RESET_DEVICE as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        mem.write_slice(INPUT_CTX_GPA + 4, &0x3u32.to_le_bytes())
            .unwrap();
        in_slot.set_context_entries(1);
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        push_cmd(Trb {
            param: INPUT_CTX_GPA,
            status: 0,
            control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        submit_ep0(1, EP0_RING_GPA, &mut ep0_idx, set_cfg, 0, 0);
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        mem.write_slice(INPUT_CTX_GPA + 4, &((1u32 << 0) | (1u32 << 3)).to_le_bytes())
            .unwrap();
        in_slot.set_context_entries(3);
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        in_ep1.set_tr_dequeue(EP1_RING_GPA + TRB_SIZE, true);
        mem.write_slice(INPUT_CTX_GPA + 4 * CTX_SIZE, &in_ep1.to_bytes())
            .unwrap();
        push_cmd(Trb {
            param: INPUT_CTX_GPA,
            status: 0,
            control: ((TRB_CMD_CONFIGURE_ENDPOINT as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        // Re-activate rumble and park a new Interrupt IN TD on EP1 IN, then detach + immediate reattach!
        mem.write_slice(rumble_gpa, &[0x77u8, 0x22u8]).unwrap();
        submit_ep0(1, EP0_RING_GPA, &mut ep0_idx, set_rep, rumble_gpa, 2);
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        write_trb(
            &mem,
            EP1_RING_GPA + TRB_SIZE,
            Trb {
                param: intr_buf0,
                status: GAMEPAD_INPUT_REPORT_BYTES as u32,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 3); // parks TD at EP1_RING_GPA + TRB_SIZE

        // 3. detach_device stops rumble outside lock; immediate attach_device attaches a fresh gamepad on port 1.
        xhci.detach_device(port).unwrap();
        assert_eq!(
            pop_evt(&mut next_evt_idx).trb_type(),
            TRB_EVT_PORT_STATUS_CHANGE
        );
        assert_eq!(gp_handle.last_rumble(), GamepadRumble::ZERO);

        let (gp_dev2, gp_handle2) = VirtualUsbGamepad::new();
        let port2 = xhci.attach_device(Box::new(gp_dev2)).unwrap();
        assert_eq!(port2, 1);
        assert_eq!(
            pop_evt(&mut next_evt_idx).trb_type(),
            TRB_EVT_PORT_STATUS_CHANGE
        );

        // Enqueue input on new gamepad BEFORE stale Slot 1 is stopped/disabled ->
        // stale Slot 1's running ring MUST NOT steal gp_dev2's input!
        let fresh_state = GamepadState {
            lx: -9876,
            buttons: GAMEPAD_BTN_NORTH,
            ..GamepadState::default()
        };
        gp_handle2.push_state(fresh_state);
        xhci.poll_async_transfers();
        assert_eq!(gp_handle2.pending_len(), 1);
        assert!(!read_trb(&mem, EVT_RING_GPA + next_evt_idx * TRB_SIZE).cycle());

        // StopEndpoint on stale Slot 1 DCI 3 MUST still emit CC_STOPPED_LENGTH_INVALID once!
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_STOP_ENDPOINT as u32) << 10)
                | (3u32 << 16)
                | (1u32 << 24)
                | TRB_CTRL_CYCLE,
        });
        let e_stop_det = pop_evt(&mut next_evt_idx);
        assert_eq!(e_stop_det.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((e_stop_det.status >> 24) as u8, CC_STOPPED_LENGTH_INVALID);
        assert_eq!(e_stop_det.param, EP1_RING_GPA + TRB_SIZE);
        let e_stop_det_cmd = pop_evt(&mut next_evt_idx);
        assert_eq!(e_stop_det_cmd.trb_type(), TRB_EVT_COMMAND_COMPLETION);
        assert_eq!((e_stop_det_cmd.status >> 24) as u8, CC_SUCCESS);

        // Disable stale Slot 1 -> must NOT disturb gp_dev2's pending report.
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_DISABLE_SLOT as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        assert_eq!(gp_handle2.pending_len(), 1);

        // Enumerate gp_dev2 cleanly on a fresh slot and read its preserved report.
        let dev_ctx2_gpa = RAM_BASE + 0x1_4000;
        let ep0_ring2_gpa = RAM_BASE + 0x1_5000;
        let ep1_ring2_gpa = RAM_BASE + 0x1_6000;
        let intr_buf2 = DATA_BUF_GPA + 0x200;
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_ENABLE_SLOT as u32) << 10) | TRB_CTRL_CYCLE,
        });
        let e_new_slot = pop_evt(&mut next_evt_idx);
        assert_eq!((e_new_slot.status >> 24) as u8, CC_SUCCESS);
        let new_sid = e_new_slot.slot_id();
        mem.write_slice(
            DCBAA_GPA + u64::from(new_sid) * 8,
            &dev_ctx2_gpa.to_le_bytes(),
        )
        .unwrap();
        mem.write_slice(INPUT_CTX_GPA + 4, &0x3u32.to_le_bytes())
            .unwrap();
        in_slot.set_context_entries(1);
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        in_ep0.set_tr_dequeue(ep0_ring2_gpa, true);
        mem.write_slice(INPUT_CTX_GPA + 2 * CTX_SIZE, &in_ep0.to_bytes())
            .unwrap();
        push_cmd(Trb {
            param: INPUT_CTX_GPA,
            status: 0,
            control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10)
                | (u32::from(new_sid) << 24)
                | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        let mut ep0_idx2: u64 = 0;
        submit_ep0(new_sid, ep0_ring2_gpa, &mut ep0_idx2, set_cfg, 0, 0);
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        mem.write_slice(INPUT_CTX_GPA + 4, &((1u32 << 0) | (1u32 << 3)).to_le_bytes())
            .unwrap();
        in_slot.set_context_entries(3);
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        in_ep1.set_tr_dequeue(ep1_ring2_gpa, true);
        mem.write_slice(INPUT_CTX_GPA + 4 * CTX_SIZE, &in_ep1.to_bytes())
            .unwrap();
        push_cmd(Trb {
            param: INPUT_CTX_GPA,
            status: 0,
            control: ((TRB_CMD_CONFIGURE_ENDPOINT as u32) << 10)
                | (u32::from(new_sid) << 24)
                | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        write_trb(
            &mem,
            ep1_ring2_gpa,
            Trb {
                param: intr_buf2,
                status: GAMEPAD_INPUT_REPORT_BYTES as u32,
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + u64::from(new_sid) * 4, 3);
        let e_gp2 = pop_evt(&mut next_evt_idx);
        assert_eq!(e_gp2.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((e_gp2.status >> 24) as u8, CC_SUCCESS);
        let mut raw2 = [0u8; GAMEPAD_INPUT_REPORT_BYTES];
        mem.read_slice(intr_buf2, &mut raw2).unwrap();
        assert_eq!(GamepadState::decode(&raw2), Some(fresh_state));

        assert_eq!(
            *rumble_log.lock().unwrap(),
            vec![
                GamepadRumble {
                    strong_motor: 0x99,
                    weak_motor: 0x44,
                },
                GamepadRumble::ZERO,
                GamepadRumble {
                    strong_motor: 0x77,
                    weak_motor: 0x22,
                },
                GamepadRumble::ZERO,
            ]
        );
    }

    #[test]
    fn xhci_stale_slot_reset_ep_and_disable_fence_and_default_slot_ep0_port_reset_retry() {
        use crate::usb::device::{
            HID_REQ_SET_REPORT, USB_REQ_GET_STATUS, USB_REQ_SET_CONFIGURATION, USB_REQ_SET_FEATURE,
        };
        use crate::usb::gamepad::{
            GamepadRumble, VirtualUsbGamepad, GAMEPAD_OUTPUT_REPORT_BYTES,
            VIRTUAL_GAMEPAD_EP_OUT, VIRTUAL_GAMEPAD_PRODUCT_ID, VIRTUAL_GAMEPAD_VENDOR_ID,
        };
        use crate::usb::trb::TRB_CTRL_BSR;

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let (xhci, _) = setup_controller(&mem);

        let mut next_evt_idx: u64 = 0;
        let pop_evt = |idx: &mut u64| -> Trb {
            let trb = read_trb(&mem, EVT_RING_GPA + *idx * TRB_SIZE);
            assert!(trb.cycle(), "expected populated event at index {}", *idx);
            *idx += 1;
            trb
        };
        let mut next_cmd_idx: u64 = 0;
        let mut push_cmd = |trb: Trb| {
            write_trb(&mem, CMD_RING_GPA + next_cmd_idx * TRB_SIZE, trb);
            next_cmd_idx += 1;
            write32(&xhci, XHCI_DB_BASE, 0);
        };
        let submit_ctrl = |slot_id: u8,
                           ring_base: u64,
                           idx: &mut u64,
                           setup: SetupPacket,
                           data_gpa: u64,
                           data_len: u32,
                           is_in: bool| {
            write_trb(
                &mem,
                ring_base + *idx * TRB_SIZE,
                Trb {
                    param: setup.to_u64(),
                    status: 8,
                    control: ((TRB_SETUP_STAGE as u32) << 10) | TRB_CTRL_IDT | TRB_CTRL_CYCLE,
                },
            );
            *idx += 1;
            if data_len > 0 {
                let dir = if is_in { TRB_CTRL_DIR_IN } else { 0 };
                write_trb(
                    &mem,
                    ring_base + *idx * TRB_SIZE,
                    Trb {
                        param: data_gpa,
                        status: data_len,
                        control: ((TRB_DATA_STAGE as u32) << 10) | dir | TRB_CTRL_CYCLE,
                    },
                );
                *idx += 1;
            }
            write_trb(
                &mem,
                ring_base + *idx * TRB_SIZE,
                Trb {
                    param: 0,
                    status: 0,
                    control: ((TRB_STATUS_STAGE as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
                },
            );
            *idx += 1;
            write32(&xhci, XHCI_DB_BASE + u64::from(slot_id) * 4, 1);
        };

        // --- Part 1: Default-state slot EP0 retry after StopEndpoint + SetTrDequeue + PORTSC.PR ---
        let (gp_dev1, _gp_handle1) = VirtualUsbGamepad::new();
        let port = xhci.attach_device(Box::new(gp_dev1)).unwrap();
        assert_eq!(port, 1);
        assert_eq!(
            pop_evt(&mut next_evt_idx).trb_type(),
            TRB_EVT_PORT_STATUS_CHANGE
        );

        // Enable Slot 1 -> Address Device (BSR=1 => Default state)
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_ENABLE_SLOT as u32) << 10) | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        mem.write_slice(DCBAA_GPA + 8, &DEV_CTX_GPA.to_le_bytes())
            .unwrap();
        mem.write_slice(INPUT_CTX_GPA + 4, &0x3u32.to_le_bytes())
            .unwrap();
        let mut in_slot = SlotContext::default();
        in_slot.set_context_entries(1);
        in_slot.dw[1] = (port as u32) << 16;
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        let mut in_ep0 = EndpointContext::default();
        in_ep0.dw[1] = ((EP_TYPE_CONTROL as u32) << 3) | (64u32 << 16);
        in_ep0.set_tr_dequeue(EP0_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 2 * CTX_SIZE, &in_ep0.to_bytes())
            .unwrap();
        push_cmd(Trb {
            param: INPUT_CTX_GPA,
            status: 0,
            control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10)
                | TRB_CTRL_BSR
                | (1u32 << 24)
                | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        // Emulate Linux hub_port_init recovery: StopEndpoint(EP0) + SetTrDequeue + PORTSC.PR
        // (skipping ResetDevice because slot is in Default state), then retry GET_DESCRIPTOR.
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_STOP_ENDPOINT as u32) << 10)
                | (1u32 << 16)
                | (1u32 << 24)
                | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        push_cmd(Trb {
            param: (EP0_RING_GPA + 3 * TRB_SIZE) | 1,
            status: 0,
            control: ((TRB_CMD_SET_TR_DEQUEUE as u32) << 10)
                | (1u32 << 16)
                | (1u32 << 24)
                | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        write32(&xhci, XHCI_PORT_BASE, PORTSC_PP | PORTSC_CSC | PORTSC_PR);
        assert_eq!(
            pop_evt(&mut next_evt_idx).trb_type(),
            TRB_EVT_PORT_STATUS_CHANGE
        );

        let mut ep0_idx1: u64 = 3;
        submit_ctrl(
            1,
            EP0_RING_GPA,
            &mut ep0_idx1,
            SetupPacket {
                bm_request_type: 0x80,
                b_request: USB_REQ_GET_DESCRIPTOR,
                w_value: (USB_DESC_DEVICE as u16) << 8,
                w_index: 0,
                w_length: 18,
            },
            DATA_BUF_GPA,
            18,
            true,
        );
        let e_retry = pop_evt(&mut next_evt_idx);
        assert_eq!(e_retry.trb_type(), TRB_EVT_TRANSFER);
        assert_eq!((e_retry.status >> 24) as u8, CC_SUCCESS);
        let mut dev_desc = [0u8; 18];
        mem.read_slice(DATA_BUF_GPA, &mut dev_desc).unwrap();
        assert_eq!(
            u16::from_le_bytes([dev_desc[8], dev_desc[9]]),
            VIRTUAL_GAMEPAD_VENDOR_ID
        );
        assert_eq!(
            u16::from_le_bytes([dev_desc[10], dev_desc[11]]),
            VIRTUAL_GAMEPAD_PRODUCT_ID
        );

        // --- Part 2: Stale Slot 1 ResetEndpoint & DisableSlot must not touch replacement Slot 2 ---
        // Address Slot 1 (BSR=0), configure EP1 OUT (DCI 2), halt DCI 2 via malformed 1-byte OUT,
        // then detach + attach replacement gamepad gp_dev2 on port 1!
        push_cmd(Trb {
            param: INPUT_CTX_GPA,
            status: 0,
            control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        submit_ctrl(
            1,
            EP0_RING_GPA,
            &mut ep0_idx1,
            SetupPacket {
                bm_request_type: 0x00,
                b_request: USB_REQ_SET_CONFIGURATION,
                w_value: 1,
                w_index: 0,
                w_length: 0,
            },
            0,
            0,
            false,
        );
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        mem.write_slice(INPUT_CTX_GPA + 4, &((1u32 << 0) | (1u32 << 2)).to_le_bytes())
            .unwrap();
        in_slot.set_context_entries(2);
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        let mut in_ep1_out = EndpointContext::default();
        in_ep1_out.dw[1] = ((EP_TYPE_INTR_OUT as u32) << 3) | (64u32 << 16);
        in_ep1_out.set_tr_dequeue(EP1_RING_GPA, true);
        mem.write_slice(INPUT_CTX_GPA + 3 * CTX_SIZE, &in_ep1_out.to_bytes())
            .unwrap();
        push_cmd(Trb {
            param: INPUT_CTX_GPA,
            status: 0,
            control: ((TRB_CMD_CONFIGURE_ENDPOINT as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        // Trigger STALL on Slot 1 DCI 2 so Slot 1 EP1 OUT enters EP_STATE_HALTED
        write_trb(
            &mem,
            EP1_RING_GPA,
            Trb {
                param: DATA_BUF_GPA,
                status: 1, // malformed 1-byte OUT -> Stall
                control: ((TRB_NORMAL as u32) << 10) | TRB_CTRL_IOC | TRB_CTRL_CYCLE,
            },
        );
        write32(&xhci, XHCI_DB_BASE + 4, 2);
        assert_eq!(
            (pop_evt(&mut next_evt_idx).status >> 24) as u8,
            CC_STALL_ERROR
        );

        // Detach gp_dev1 and attach replacement gp_dev2 on port 1, then configure Slot 2 on gp_dev2
        xhci.detach_device(port).unwrap();
        assert_eq!(
            pop_evt(&mut next_evt_idx).trb_type(),
            TRB_EVT_PORT_STATUS_CHANGE
        );
        let (gp_dev2, gp_handle2) = VirtualUsbGamepad::new();
        assert_eq!(xhci.attach_device(Box::new(gp_dev2)).unwrap(), 1);
        assert_eq!(
            pop_evt(&mut next_evt_idx).trb_type(),
            TRB_EVT_PORT_STATUS_CHANGE
        );

        let dev_ctx2_gpa = RAM_BASE + 0x1_8000;
        let ep0_ring2_gpa = RAM_BASE + 0x1_9000;
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_ENABLE_SLOT as u32) << 10) | TRB_CTRL_CYCLE,
        });
        let e_s2 = pop_evt(&mut next_evt_idx);
        assert_eq!((e_s2.status >> 24) as u8, CC_SUCCESS);
        let sid2 = e_s2.slot_id();
        assert_eq!(sid2, 2);
        mem.write_slice(DCBAA_GPA + 16, &dev_ctx2_gpa.to_le_bytes())
            .unwrap();
        mem.write_slice(INPUT_CTX_GPA + 4, &0x3u32.to_le_bytes())
            .unwrap();
        in_slot.set_context_entries(1);
        mem.write_slice(INPUT_CTX_GPA + CTX_SIZE, &in_slot.to_bytes())
            .unwrap();
        in_ep0.set_tr_dequeue(ep0_ring2_gpa, true);
        mem.write_slice(INPUT_CTX_GPA + 2 * CTX_SIZE, &in_ep0.to_bytes())
            .unwrap();
        push_cmd(Trb {
            param: INPUT_CTX_GPA,
            status: 0,
            control: ((TRB_CMD_ADDRESS_DEVICE as u32) << 10)
                | (u32::from(sid2) << 24)
                | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        let mut ep0_idx2: u64 = 0;
        submit_ctrl(
            sid2,
            ep0_ring2_gpa,
            &mut ep0_idx2,
            SetupPacket {
                bm_request_type: 0x00,
                b_request: USB_REQ_SET_CONFIGURATION,
                w_value: 1,
                w_index: 0,
                w_length: 0,
            },
            0,
            0,
            false,
        );
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        // On gp_dev2 (Slot 2): activate rumble AND set EP1 OUT halt flag.
        mem.write_slice(DATA_BUF_GPA + 0x100, &[0xaau8, 0xbbu8])
            .unwrap();
        submit_ctrl(
            sid2,
            ep0_ring2_gpa,
            &mut ep0_idx2,
            SetupPacket {
                bm_request_type: 0x21,
                b_request: HID_REQ_SET_REPORT,
                w_value: 2 << 8,
                w_index: 0,
                w_length: GAMEPAD_OUTPUT_REPORT_BYTES as u16,
            },
            DATA_BUF_GPA + 0x100,
            2,
            false,
        );
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        submit_ctrl(
            sid2,
            ep0_ring2_gpa,
            &mut ep0_idx2,
            SetupPacket {
                bm_request_type: 0x02,
                b_request: USB_REQ_SET_FEATURE,
                w_value: 0, // ENDPOINT_HALT
                w_index: u16::from(VIRTUAL_GAMEPAD_EP_OUT),
                w_length: 0,
            },
            0,
            0,
            false,
        );
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        // Now issue ResetEndpoint(DCI 2) and DisableSlot on STALE Slot 1 ->
        // both succeed on Slot 1's state, but MUST NOT clear gp_dev2's halt or stop gp_dev2's rumble!
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_RESET_ENDPOINT as u32) << 10)
                | (2u32 << 16)
                | (1u32 << 24)
                | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        push_cmd(Trb {
            param: 0,
            status: 0,
            control: ((TRB_CMD_DISABLE_SLOT as u32) << 10) | (1u32 << 24) | TRB_CTRL_CYCLE,
        });
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);

        // Verify gp_dev2 rumble is STILL active and EP1 OUT halt status is STILL 1!
        assert_eq!(
            gp_handle2.last_rumble(),
            GamepadRumble {
                strong_motor: 0xaa,
                weak_motor: 0xbb,
            }
        );
        submit_ctrl(
            sid2,
            ep0_ring2_gpa,
            &mut ep0_idx2,
            SetupPacket {
                bm_request_type: 0x82,
                b_request: USB_REQ_GET_STATUS,
                w_value: 0,
                w_index: u16::from(VIRTUAL_GAMEPAD_EP_OUT),
                w_length: 2,
            },
            DATA_BUF_GPA + 0x200,
            2,
            true,
        );
        assert_eq!((pop_evt(&mut next_evt_idx).status >> 24) as u8, CC_SUCCESS);
        let mut ep_st = [0u8; 2];
        mem.read_slice(DATA_BUF_GPA + 0x200, &mut ep_st).unwrap();
        assert_eq!(ep_st, [1, 0]);
    }

    #[test]
    fn poll_async_transfers_detaches_disconnected_host_usb_device() {
        use crate::usb::device::{UsbDeviceInfo, UsbSpeed};
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

        struct DisconnectingHostDevice {
            unplugged: Arc<AtomicBool>,
        }

        impl UsbDevice for DisconnectingHostDevice {
            fn info(&self) -> UsbDeviceInfo {
                UsbDeviceInfo {
                    vendor_id: 0x0403,
                    product_id: 0x6001,
                    speed: UsbSpeed::High,
                    name: "MockHostUSB".to_string(),
                }
            }

            fn reset(&mut self) {}

            fn control_transfer(
                &mut self,
                _setup: &SetupPacket,
                _data: &mut [u8],
            ) -> UsbTransferResult {
                UsbTransferResult::Error
            }

            fn data_transfer(
                &mut self,
                _ep_addr: u8,
                _kind: UsbEndpointKind,
                _data: &mut [u8],
            ) -> UsbTransferResult {
                UsbTransferResult::Error
            }

            fn is_disconnected(&self) -> bool {
                self.unplugged.load(AtomicOrdering::Acquire)
            }
        }

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let mux = SpiMux::new(MockSpiBackend::new());
        let xhci = XhciController::new(mem, mux.line(5, 24));
        let unplugged = Arc::new(AtomicBool::new(false));
        let port = xhci
            .attach_device(Box::new(DisconnectingHostDevice {
                unplugged: Arc::clone(&unplugged),
            }))
            .unwrap();
        let port_reg = XHCI_PORT_BASE + u64::from(port - 1) * 0x10;
        assert_ne!(read32(&xhci, port_reg) & PORTSC_CCS, 0);

        // Even before USBCMD.RS / BME is enabled, unplugging detaches the port cleanly.
        unplugged.store(true, AtomicOrdering::Release);
        xhci.poll_async_transfers();
        let portsc = read32(&xhci, port_reg);
        assert_eq!(portsc & PORTSC_CCS, 0);
        assert_ne!(portsc & PORTSC_CSC, 0);
    }
}
