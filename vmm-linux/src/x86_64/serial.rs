use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use crate::pl011::ConsoleSink;

pub const COM1_BASE: u16 = 0x03f8;
pub const COM1_END: u16 = 0x03ff;

const RX_FIFO_CAP: usize = 256;

const IER_RDI: u8 = 1 << 0;
const IER_THRI: u8 = 1 << 1;

const IIR_NO_INT: u8 = 0x01;
const IIR_THRI: u8 = 0x02;
const IIR_RDI: u8 = 0x04;
const IIR_FIFO_EN: u8 = 0xc0;

const LCR_DLAB: u8 = 0x80;
const MCR_LOOP: u8 = 0x10;
const LSR_DR: u8 = 0x01;
const LSR_THRE: u8 = 0x20;
const LSR_TEMT: u8 = 0x40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Serial16550Snapshot {
    pub rx_fifo: Vec<u8>,
    pub ier: u8,
    pub fcr: u8,
    pub lcr: u8,
    pub mcr: u8,
    pub scr: u8,
    pub dll: u8,
    pub dlm: u8,
    pub thre_pending: bool,
}

struct SerialState {
    rx_fifo: VecDeque<u8>,
    ier: u8,
    fcr: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    thre_pending: bool,
    sink: ConsoleSink,
}

pub struct Serial16550 {
    state: Mutex<SerialState>,
    irq_pulse: Arc<dyn Fn() + Send + Sync>,
}

impl Serial16550 {
    pub fn new(sink: ConsoleSink, irq_pulse: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            state: Mutex::new(SerialState {
                rx_fifo: VecDeque::with_capacity(RX_FIFO_CAP),
                ier: 0,
                fcr: 0,
                lcr: 0x03, // 8N1
                mcr: 0x08, // OUT2
                scr: 0,
                dll: 0x0c, // 9600 baud default
                dlm: 0,
                thre_pending: false,
                sink,
            }),
            irq_pulse,
        }
    }

    pub fn snapshot(&self) -> Serial16550Snapshot {
        let s = self.state.lock().unwrap();
        Serial16550Snapshot {
            rx_fifo: s.rx_fifo.iter().copied().collect(),
            ier: s.ier,
            fcr: s.fcr,
            lcr: s.lcr,
            mcr: s.mcr,
            scr: s.scr,
            dll: s.dll,
            dlm: s.dlm,
            thre_pending: s.thre_pending,
        }
    }

    pub fn restore(&self, snap: &Serial16550Snapshot) -> Result<(), String> {
        if snap.rx_fifo.len() > RX_FIFO_CAP {
            return Err(format!(
                "serial rx_fifo length {} exceeds cap {RX_FIFO_CAP}",
                snap.rx_fifo.len()
            ));
        }
        let mut s = self.state.lock().unwrap();
        s.rx_fifo.clear();
        s.rx_fifo.extend(snap.rx_fifo.iter().copied());
        s.ier = snap.ier & 0x0f;
        s.fcr = snap.fcr & 0xc1;
        s.lcr = snap.lcr;
        s.mcr = snap.mcr & 0x1f;
        s.scr = snap.scr;
        s.dll = snap.dll;
        s.dlm = snap.dlm;
        s.thre_pending = snap.thre_pending;
        Ok(())
    }

    pub fn flush(&self) {
        self.state.lock().unwrap().sink.flush();
    }

    #[cfg(test)]
    pub fn take_buffer(&self) -> Vec<u8> {
        let mut s = self.state.lock().unwrap();
        match &mut s.sink {
            ConsoleSink::Buffer(b) => std::mem::take(b),
            _ => Vec::new(),
        }
    }

    #[allow(dead_code)]
    pub fn push_rx(&self, bytes: &[u8]) {
        let raise = {
            let mut s = self.state.lock().unwrap();
            for &b in bytes {
                if s.rx_fifo.len() < RX_FIFO_CAP {
                    s.rx_fifo.push_back(b);
                }
            }
            !s.rx_fifo.is_empty() && (s.ier & IER_RDI) != 0
        };
        if raise {
            (self.irq_pulse)();
        }
    }

    pub fn pio_read(&self, offset: u16, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        let val = self.read_reg(offset);
        data[0] = val;
        for b in &mut data[1..] {
            *b = 0;
        }
    }

    pub fn pio_write(&self, offset: u16, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.write_reg(offset, data[0]);
    }

    fn read_reg(&self, offset: u16) -> u8 {
        let mut s = self.state.lock().unwrap();
        match offset {
            0 => {
                if (s.lcr & LCR_DLAB) != 0 {
                    s.dll
                } else {
                    s.rx_fifo.pop_front().unwrap_or(0)
                }
            }
            1 => {
                if (s.lcr & LCR_DLAB) != 0 {
                    s.dlm
                } else {
                    s.ier
                }
            }
            2 => {
                let fifo_bits = if (s.fcr & 1) != 0 { IIR_FIFO_EN } else { 0 };
                if !s.rx_fifo.is_empty() && (s.ier & IER_RDI) != 0 {
                    fifo_bits | IIR_RDI
                } else if s.thre_pending && (s.ier & IER_THRI) != 0 {
                    s.thre_pending = false;
                    fifo_bits | IIR_THRI
                } else {
                    fifo_bits | IIR_NO_INT
                }
            }
            3 => s.lcr,
            4 => s.mcr,
            5 => {
                let mut lsr = LSR_THRE | LSR_TEMT;
                if !s.rx_fifo.is_empty() {
                    lsr |= LSR_DR;
                }
                lsr
            }
            6 => {
                if (s.mcr & MCR_LOOP) != 0 {
                    // Standard 16550A loopback mapping: MCR[1:0] -> CTS/DSR, MCR[2] -> RI, MCR[3] -> DCD
                    let mut msr = 0u8;
                    if (s.mcr & 0x02) != 0 {
                        msr |= 0x10; // RTS -> CTS
                    }
                    if (s.mcr & 0x01) != 0 {
                        msr |= 0x20; // DTR -> DSR
                    }
                    if (s.mcr & 0x04) != 0 {
                        msr |= 0x40; // OUT1 -> RI
                    }
                    if (s.mcr & 0x08) != 0 {
                        msr |= 0x80; // OUT2 -> DCD
                    }
                    msr
                } else {
                    0xb0 // DCD | DSR | CTS
                }
            }
            7 => s.scr,
            _ => 0,
        }
    }

    fn write_reg(&self, offset: u16, val: u8) {
        let raise_irq = {
            let mut s = self.state.lock().unwrap();
            let mut irq = false;
            match offset {
                0 => {
                    if (s.lcr & LCR_DLAB) != 0 {
                        s.dll = val;
                    } else if (s.mcr & MCR_LOOP) != 0 {
                        if s.rx_fifo.len() < RX_FIFO_CAP {
                            s.rx_fifo.push_back(val);
                        }
                        if (s.ier & IER_RDI) != 0 {
                            irq = true;
                        }
                    } else {
                        s.sink.write_byte(val);
                        s.thre_pending = true;
                        if (s.ier & IER_THRI) != 0 {
                            irq = true;
                        }
                    }
                }
                1 => {
                    if (s.lcr & LCR_DLAB) != 0 {
                        s.dlm = val;
                    } else {
                        let prev_thri = (s.ier & IER_THRI) != 0;
                        s.ier = val & 0x0f;
                        if (s.ier & IER_THRI) != 0 && !prev_thri {
                            s.thre_pending = true;
                            irq = true;
                        }
                        if (s.ier & IER_RDI) != 0 && !s.rx_fifo.is_empty() {
                            irq = true;
                        }
                    }
                }
                2 => {
                    s.fcr = val & 0xc1;
                    if (val & 0x02) != 0 {
                        s.rx_fifo.clear();
                    }
                }
                3 => s.lcr = val,
                4 => s.mcr = val & 0x1f,
                7 => s.scr = val,
                _ => {}
            }
            irq
        };
        if raise_irq {
            (self.irq_pulse)();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn serial_16550a_probe_tx_loopback_and_snapshot() {
        let irqs = Arc::new(AtomicUsize::new(0));
        let irqs_cb = Arc::clone(&irqs);
        let uart = Serial16550::new(
            ConsoleSink::Buffer(Vec::new()),
            Arc::new(move || {
                irqs_cb.fetch_add(1, Ordering::Relaxed);
            }),
        );

        // 16550A FIFO autoconfig check
        uart.pio_write(2, &[0x01]);
        let mut iir = [0u8; 1];
        uart.pio_read(2, &mut iir);
        assert_eq!(iir[0] & IIR_FIFO_EN, IIR_FIFO_EN);

        // Loopback probe (Linux serial8250_probe)
        uart.pio_write(4, &[MCR_LOOP | 0x0a]); // RTS | OUT2
        let mut msr = [0u8; 1];
        uart.pio_read(6, &mut msr);
        assert_eq!(msr[0], 0x90); // CTS | DCD
        uart.pio_write(0, &[0x5a]);
        let mut rbr = [0u8; 1];
        uart.pio_read(0, &mut rbr);
        assert_eq!(rbr[0], 0x5a);
        uart.pio_write(4, &[0x08]); // Exit loopback

        // TX streaming + THRI IRQ
        uart.pio_write(1, &[IER_THRI]);
        assert!(irqs.load(Ordering::Relaxed) >= 1);
        for &b in b"hello\n" {
            uart.pio_write(0, &[b]);
        }
        assert_eq!(uart.take_buffer(), b"hello\n");

        // Snapshot round-trip
        uart.pio_write(7, &[0x42]);
        let snap = uart.snapshot();
        let uart2 = Serial16550::new(ConsoleSink::Buffer(Vec::new()), Arc::new(|| {}));
        uart2.restore(&snap).unwrap();
        assert_eq!(uart2.snapshot(), snap);
    }
}
