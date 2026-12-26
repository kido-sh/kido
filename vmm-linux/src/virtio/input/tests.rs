use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::irq::{test_util::MockSpiBackend, SpiMux};
use crate::memory::{GuestMemory, RAM_BASE};
use crate::pci::{PCI_DEVICE_VIRTIO_INPUT, VIRTIO_DEVICE_OFF, VIRTIO_NOTIFY_OFF};
use crate::virtio::pci::{
    VirtioPciDevice, COMMON_DEVICE_STATUS, COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT,
    COMMON_QUEUE_DESC, COMMON_QUEUE_DEVICE, COMMON_QUEUE_DRIVER, COMMON_QUEUE_ENABLE,
    COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE,
};
use crate::virtio::queue::{VirtQueue, VRING_DESC_F_WRITE};
use crate::virtio::{
    VirtioDevice, VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FEATURES_OK,
};
use crate::web_display::{
    f64_to_q16, KmtlInputEvent, WebInputQueue, KMTL_IN_EV_BTN_DOWN, KMTL_IN_EV_BTN_UP,
    KMTL_IN_EV_FOCUS, KMTL_IN_EV_KEY_DOWN, KMTL_IN_EV_KEY_UP, KMTL_IN_EV_PTR_MOVE,
    KMTL_IN_EV_SCROLL,
};

use super::evdev::{
    decode_linux_input_event, discover_by_id_paths, EvdevFrameAccumulator, EvdevKind, EvdevSpec,
    GrabReleaseChord, LINUX_INPUT_EVENT_64_SIZE,
};
use super::keymap::{
    hid_usage_to_linux_key, kvk_to_linux_key, web_button_to_linux_btn, BTN_LEFT, BTN_MIDDLE,
    BTN_RIGHT, KEY_A, KEY_BACKSPACE, KEY_ENTER, KEY_ESC, KEY_LEFTCTRL, KEY_LEFTMETA, KEY_LEFTSHIFT,
    KEY_RIGHTALT, KEY_RIGHTCTRL, KEY_SPACE, KEY_TAB,
};
use super::{
    q16_to_abs, VirtioInput, VirtioInputAdapter, VirtioInputEvent, WebToVirtioBridge, ABS_AXIS_MAX,
    ABS_AXIS_MIN, ABS_X, ABS_Y, EV_ABS, EV_KEY, EV_LED, EV_REL, LED_CAPSL, REL_WHEEL, REL_X,
    REL_Y, VIRTIO_ID_INPUT, VIRTIO_INPUT_ABSINFO_SIZE, VIRTIO_INPUT_CFG_ABS_INFO,
    VIRTIO_INPUT_CFG_EV_BITS, VIRTIO_INPUT_CFG_ID_DEVIDS, VIRTIO_INPUT_CFG_ID_NAME,
    VIRTIO_INPUT_CFG_ID_SERIAL, VIRTIO_INPUT_CFG_PROP_BITS, VIRTIO_INPUT_CFG_UNSET,
    VIRTIO_INPUT_EVENT_SIZE,
};

fn query_cfg(dev: &VirtioInputAdapter, select: u8, subsel: u8) -> Vec<u8> {
    dev.write_config(0, &[select, subsel]);
    let mut hdr = [0u8; 8];
    dev.read_config(0, &mut hdr);
    assert_eq!(hdr[0], select);
    assert_eq!(hdr[1], subsel);
    let size = hdr[2] as usize;
    let mut payload = vec![0u8; size];
    if size > 0 {
        dev.read_config(8, &mut payload);
    }
    payload
}

fn bit_is_set(bits: &[u8], code: u16) -> bool {
    let idx = (code as usize) / 8;
    idx < bits.len() && (bits[idx] & (1u8 << (code & 7))) != 0
}

#[test]
fn config_space_queries_match_keyboard_tablet_and_mouse_profiles() {
    let kbd = VirtioInputAdapter(VirtioInput::keyboard());
    assert_eq!(kbd.pci_device_id(), PCI_DEVICE_VIRTIO_INPUT);
    assert_eq!(kbd.pci_subsystem_id(), VIRTIO_ID_INPUT);
    assert!(query_cfg(&kbd, VIRTIO_INPUT_CFG_UNSET, 0).is_empty());

    let name = query_cfg(&kbd, VIRTIO_INPUT_CFG_ID_NAME, 0);
    assert_eq!(name, b"Kido VirtIO Keyboard");
    let serial = query_cfg(&kbd, VIRTIO_INPUT_CFG_ID_SERIAL, 0);
    assert_eq!(serial, b"kido-virtio-kbd-0");
    let devids = query_cfg(&kbd, VIRTIO_INPUT_CFG_ID_DEVIDS, 0);
    assert_eq!(devids.len(), 8);
    assert_eq!(u16::from_le_bytes([devids[2], devids[3]]), 0x1af4);

    let kbd_keys = query_cfg(&kbd, VIRTIO_INPUT_CFG_EV_BITS, EV_KEY as u8);
    assert!(bit_is_set(&kbd_keys, KEY_ESC));
    assert!(bit_is_set(&kbd_keys, KEY_A));
    assert!(bit_is_set(&kbd_keys, KEY_ENTER));
    // Keyboard must NOT advertise BTN_LEFT so AppleVirtIOInput classifies it as Keyboard.
    assert!(!bit_is_set(&kbd_keys, BTN_LEFT));
    assert!(query_cfg(&kbd, VIRTIO_INPUT_CFG_EV_BITS, EV_REL as u8).is_empty());
    assert!(query_cfg(&kbd, VIRTIO_INPUT_CFG_EV_BITS, EV_ABS as u8).is_empty());

    // Tablet profile: ABS_X/ABS_Y + ABS_INFO (20B) + buttons + REL_WHEEL, but NO REL_X/REL_Y.
    let tablet = VirtioInputAdapter(VirtioInput::tablet());
    let tab_rel = query_cfg(&tablet, VIRTIO_INPUT_CFG_EV_BITS, EV_REL as u8);
    assert!(!bit_is_set(&tab_rel, REL_X));
    assert!(!bit_is_set(&tab_rel, REL_Y));
    assert!(bit_is_set(&tab_rel, REL_WHEEL));
    let tab_abs = query_cfg(&tablet, VIRTIO_INPUT_CFG_EV_BITS, EV_ABS as u8);
    assert!(bit_is_set(&tab_abs, ABS_X));
    assert!(bit_is_set(&tab_abs, ABS_Y));
    let tab_keys = query_cfg(&tablet, VIRTIO_INPUT_CFG_EV_BITS, EV_KEY as u8);
    assert!(bit_is_set(&tab_keys, BTN_LEFT));
    assert!(bit_is_set(&tab_keys, BTN_RIGHT));
    assert!(bit_is_set(&tab_keys, BTN_MIDDLE));
    assert!(!query_cfg(&tablet, VIRTIO_INPUT_CFG_PROP_BITS, 0).is_empty());

    for axis in [ABS_X as u8, ABS_Y as u8] {
        let info = query_cfg(&tablet, VIRTIO_INPUT_CFG_ABS_INFO, axis);
        assert_eq!(info.len(), VIRTIO_INPUT_ABSINFO_SIZE);
        assert_eq!(
            u32::from_le_bytes(info[0..4].try_into().unwrap()),
            ABS_AXIS_MIN
        );
        assert_eq!(
            u32::from_le_bytes(info[4..8].try_into().unwrap()),
            ABS_AXIS_MAX
        );
    }

    // Relative mouse profile advertises REL_X/REL_Y/REL_WHEEL and buttons.
    let mouse = VirtioInputAdapter(VirtioInput::mouse());
    let mouse_rel = query_cfg(&mouse, VIRTIO_INPUT_CFG_EV_BITS, EV_REL as u8);
    assert!(bit_is_set(&mouse_rel, REL_X));
    assert!(bit_is_set(&mouse_rel, REL_Y));
    assert!(bit_is_set(&mouse_rel, REL_WHEEL));
}

#[test]
fn keymap_conversions_cover_hid_kvk_and_web_buttons() {
    assert_eq!(hid_usage_to_linux_key(0x04), Some(KEY_A));
    assert_eq!(hid_usage_to_linux_key(0x28), Some(KEY_ENTER));
    assert_eq!(hid_usage_to_linux_key(0x29), Some(KEY_ESC));
    assert_eq!(hid_usage_to_linux_key(0x2A), Some(KEY_BACKSPACE));
    assert_eq!(hid_usage_to_linux_key(0x2B), Some(KEY_TAB));
    assert_eq!(hid_usage_to_linux_key(0x2C), Some(KEY_SPACE));
    assert_eq!(hid_usage_to_linux_key(0xE0), Some(KEY_LEFTCTRL));
    assert_eq!(hid_usage_to_linux_key(0xE1), Some(KEY_LEFTSHIFT));
    assert_eq!(hid_usage_to_linux_key(0xE3), Some(KEY_LEFTMETA));
    assert_eq!(hid_usage_to_linux_key(0xFFFF), None);

    assert_eq!(kvk_to_linux_key(0), Some(KEY_A));
    assert_eq!(kvk_to_linux_key(36), Some(KEY_ENTER));
    assert_eq!(kvk_to_linux_key(48), Some(KEY_TAB));
    assert_eq!(kvk_to_linux_key(49), Some(KEY_SPACE));
    assert_eq!(kvk_to_linux_key(51), Some(KEY_BACKSPACE));
    assert_eq!(kvk_to_linux_key(53), Some(KEY_ESC));
    assert_eq!(kvk_to_linux_key(55), Some(KEY_LEFTMETA));
    assert_eq!(kvk_to_linux_key(56), Some(KEY_LEFTSHIFT));
    assert_eq!(kvk_to_linux_key(59), Some(KEY_LEFTCTRL));
    assert_eq!(kvk_to_linux_key(511), None);

    assert_eq!(web_button_to_linux_btn(0), Some(BTN_LEFT));
    assert_eq!(web_button_to_linux_btn(1), Some(BTN_MIDDLE));
    assert_eq!(web_button_to_linux_btn(2), Some(BTN_RIGHT));
    assert_eq!(web_button_to_linux_btn(99), None);

    assert_eq!(q16_to_abs(0, 0, 1920, 1080), (0, 0));
    assert_eq!(
        q16_to_abs(1919 << 16, 1079 << 16, 1920, 1080),
        (ABS_AXIS_MAX, ABS_AXIS_MAX)
    );
}

#[test]
fn web_input_queue_bridges_into_virtio_eventq_with_syn_report_and_irq() {
    let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
    let backend = MockSpiBackend::new();
    let mux = SpiMux::new(backend.clone());

    let kbd = VirtioInput::keyboard();
    let tablet = VirtioInput::tablet();
    let kbd_vpci = Arc::new(VirtioPciDevice::new(
        Box::new(VirtioInputAdapter(Arc::clone(&kbd))),
        Arc::clone(&mem),
        mux.line(10, 1),
    ));
    let tab_vpci = Arc::new(VirtioPciDevice::new(
        Box::new(VirtioInputAdapter(Arc::clone(&tablet))),
        Arc::clone(&mem),
        mux.line(11, 2),
    ));
    kbd.set_vpci(&kbd_vpci);
    tablet.set_vpci(&tab_vpci);

    // Helper: bring a VirtioPciDevice to DRIVER_OK and post N writable 8-byte eventq buffers.
    let setup_eventq = |vpci: &VirtioPciDevice, base_off: u64, count: u16| -> (u64, u64) {
        let desc_gpa = RAM_BASE + base_off;
        let avail_gpa = RAM_BASE + base_off + 0x1000;
        let used_gpa = RAM_BASE + base_off + 0x2000;
        let buf_gpa = RAM_BASE + base_off + 0x3000;

        // Verify BAR0 device-config write + read roundtrip through VirtioPciDevice.
        vpci.bar_write(VIRTIO_DEVICE_OFF as u64, &[VIRTIO_INPUT_CFG_ID_NAME, 0]);
        let mut sz = [0u8; 1];
        vpci.bar_read(VIRTIO_DEVICE_OFF as u64 + 2, &mut sz);
        assert!(sz[0] > 0);

        vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE, &1u32.to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );
        vpci.bar_write(COMMON_QUEUE_SELECT, &0u16.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_SIZE, &32u16.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DESC, &desc_gpa.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DRIVER, &avail_gpa.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DEVICE, &used_gpa.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_ENABLE, &1u16.to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );

        for i in 0..count {
            let mut d = [0u8; 16];
            d[0..8].copy_from_slice(&(buf_gpa + u64::from(i) * 8).to_le_bytes());
            d[8..12].copy_from_slice(&(VIRTIO_INPUT_EVENT_SIZE as u32).to_le_bytes());
            d[12..14].copy_from_slice(&VRING_DESC_F_WRITE.to_le_bytes());
            mem.write_slice(desc_gpa + u64::from(i) * 16, &d).unwrap();
            mem.store_u16_le(avail_gpa + 4 + u64::from(i) * 2, i, Ordering::Release)
                .unwrap();
        }
        mem.store_u16_le(avail_gpa + 2, count, Ordering::Release)
            .unwrap();
        vpci.bar_write(VIRTIO_NOTIFY_OFF as u64, &0u16.to_le_bytes());
        (used_gpa, buf_gpa)
    };

    let (kbd_used, kbd_bufs) = setup_eventq(&kbd_vpci, 0x1000, 16);
    let (tab_used, tab_bufs) = setup_eventq(&tab_vpci, 0x10000, 16);

    let queue = WebInputQueue::new(64);
    let bridge = WebToVirtioBridge::new(Arc::clone(&kbd), Arc::clone(&tablet));
    let bridge_cb = Arc::clone(&bridge);
    queue.set_on_event(Arc::new(move |ev, w, h| {
        bridge_cb.handle_web_event(ev, w, h);
    }));

    // Send pointer move, left button down, wheel scroll, key down, then focus loss.
    assert!(queue.push_with_size(
        KmtlInputEvent {
            timestamp_ns: 1,
            ev_type: KMTL_IN_EV_PTR_MOVE,
            code: 0,
            flags: 0,
            x_q16: f64_to_q16(960.0).unwrap(),
            y_q16: f64_to_q16(540.0).unwrap(),
            dx_q16: 0,
            dy_q16: 0,
        },
        1920,
        1080,
    ));
    assert!(queue.push_with_size(
        KmtlInputEvent {
            timestamp_ns: 2,
            ev_type: KMTL_IN_EV_BTN_DOWN,
            code: 0,
            flags: 0,
            x_q16: f64_to_q16(960.0).unwrap(),
            y_q16: f64_to_q16(540.0).unwrap(),
            dx_q16: 0,
            dy_q16: 0,
        },
        1920,
        1080,
    ));
    assert!(queue.push_with_size(
        KmtlInputEvent {
            timestamp_ns: 3,
            ev_type: KMTL_IN_EV_SCROLL,
            code: 0,
            flags: 0,
            x_q16: 0,
            y_q16: 0,
            dx_q16: 0,
            dy_q16: f64_to_q16(-120.0).unwrap(),
        },
        1920,
        1080,
    ));
    assert!(queue.push_with_size(
        KmtlInputEvent {
            timestamp_ns: 4,
            ev_type: KMTL_IN_EV_KEY_DOWN,
            code: 0, // kVK_ANSI_A -> KEY_A
            flags: 0,
            x_q16: 0,
            y_q16: 0,
            dx_q16: 0,
            dy_q16: 0,
        },
        1920,
        1080,
    ));
    // Focus loss must automatically release both held KEY_A and held BTN_LEFT.
    assert!(queue.push_with_size(
        KmtlInputEvent {
            timestamp_ns: 5,
            ev_type: KMTL_IN_EV_FOCUS,
            code: 0,
            flags: 0,
            x_q16: 0,
            y_q16: 0,
            dx_q16: 0,
            dy_q16: 0,
        },
        1920,
        1080,
    ));

    assert!(backend.level(10), "keyboard IRQ should assert");
    assert!(backend.level(11), "tablet IRQ should assert");
    assert_eq!(kbd.pending_len(), 0);
    assert_eq!(tablet.pending_len(), 0);

    let read_events = |used_gpa: u64, buf_gpa: u64| -> Vec<VirtioInputEvent> {
        let count = mem.load_u16_le(used_gpa + 2, Ordering::Acquire).unwrap();
        let mut out = Vec::with_capacity(usize::from(count));
        for i in 0..count {
            let mut raw = [0u8; 8];
            mem.read_slice(buf_gpa + u64::from(i) * 8, &mut raw)
                .unwrap();
            out.push(VirtioInputEvent::decode_le(&raw));
        }
        out
    };

    let kbd_evs = read_events(kbd_used, kbd_bufs);
    assert_eq!(
        kbd_evs,
        vec![
            VirtioInputEvent::key(KEY_A, 1),
            VirtioInputEvent::syn_report(),
            VirtioInputEvent::key(KEY_A, 0),
            VirtioInputEvent::syn_report(),
        ]
    );

    let tab_evs = read_events(tab_used, tab_bufs);
    // Move (3) + BtnDown (4) + Wheel (2) + FocusRelease BtnUp (2) = 11 events.
    assert_eq!(tab_evs.len(), 11);
    assert_eq!(tab_evs[0].ev_type, EV_ABS);
    assert_eq!(tab_evs[0].code, ABS_X);
    assert_eq!(tab_evs[1].ev_type, EV_ABS);
    assert_eq!(tab_evs[1].code, ABS_Y);
    assert_eq!(tab_evs[2], VirtioInputEvent::syn_report());
    assert_eq!(tab_evs[5], VirtioInputEvent::key(BTN_LEFT, 1));
    assert_eq!(tab_evs[6], VirtioInputEvent::syn_report());
    assert_eq!(tab_evs[7], VirtioInputEvent::rel(REL_WHEEL, 2));
    assert_eq!(tab_evs[8], VirtioInputEvent::syn_report());
    assert_eq!(tab_evs[9], VirtioInputEvent::key(BTN_LEFT, 0));
    assert_eq!(tab_evs[10], VirtioInputEvent::syn_report());

    // Explicit button up & key up remain well-formed when not held.
    bridge.handle_web_event(
        KmtlInputEvent {
            timestamp_ns: 6,
            ev_type: KMTL_IN_EV_BTN_UP,
            code: 2,
            flags: 0,
            x_q16: 0,
            y_q16: 0,
            dx_q16: 0,
            dy_q16: 0,
        },
        1920,
        1080,
    );
    bridge.handle_web_event(
        KmtlInputEvent {
            timestamp_ns: 7,
            ev_type: KMTL_IN_EV_KEY_UP,
            code: 36,
            flags: 0,
            x_q16: 0,
            y_q16: 0,
            dx_q16: 0,
            dy_q16: 0,
        },
        1920,
        1080,
    );
}

#[test]
fn statusq_consumes_led_events_from_driver() {
    let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
    let kbd = VirtioInput::keyboard();
    let adapter = VirtioInputAdapter(Arc::clone(&kbd));

    let desc_gpa = RAM_BASE + 0x1000;
    let avail_gpa = RAM_BASE + 0x2000;
    let used_gpa = RAM_BASE + 0x3000;
    let ev_gpa = RAM_BASE + 0x4000;

    let mut q = VirtQueue::new(64);
    q.set_size(16);
    q.set_desc_table(desc_gpa);
    q.set_avail_ring(avail_gpa);
    q.set_used_ring(used_gpa);
    assert!(q.enable(&mem));

    let led_on = VirtioInputEvent::new(EV_LED, LED_CAPSL, 1).encode_le();
    mem.write_slice(ev_gpa, &led_on).unwrap();
    let mut d = [0u8; 16];
    d[0..8].copy_from_slice(&ev_gpa.to_le_bytes());
    d[8..12].copy_from_slice(&8u32.to_le_bytes());
    mem.write_slice(desc_gpa, &d).unwrap();
    mem.store_u16_le(avail_gpa + 4, 0, Ordering::Release)
        .unwrap();
    mem.store_u16_le(avail_gpa + 2, 1, Ordering::Release)
        .unwrap();

    let out = adapter.process_queue(1, &mut q, &mem);
    assert!(out.raise_irq && !out.needs_reset);
    assert_eq!(kbd.led_state(), 1 << LED_CAPSL);
    assert_eq!(mem.load_u16_le(used_gpa + 2, Ordering::Acquire).unwrap(), 1);
}

#[test]
fn evdev_parser_syn_framing_and_grab_release_chord() {
    assert_eq!(EvdevSpec::parse("auto").unwrap(), EvdevSpec::Auto);
    assert_eq!(
        EvdevSpec::parse("/dev/input/event0").unwrap(),
        EvdevSpec::Path("/dev/input/event0".into())
    );
    assert!(EvdevSpec::parse("relative/path").is_err());
    assert!(EvdevSpec::parse("").is_err());

    let mut raw = [0u8; LINUX_INPUT_EVENT_64_SIZE];
    raw[16..18].copy_from_slice(&EV_REL.to_le_bytes());
    raw[18..20].copy_from_slice(&REL_X.to_le_bytes());
    raw[20..24].copy_from_slice(&(-5i32).to_le_bytes());
    let ev = decode_linux_input_event(&raw).unwrap();
    assert_eq!(ev, VirtioInputEvent::rel(REL_X, -5));
    assert!(decode_linux_input_event(&raw[..8]).is_none());

    // SYN_REPORT framing batches REL_X + REL_Y together and drops empty SYN_REPORT.
    let mut acc = EvdevFrameAccumulator::new();
    assert!(acc.push(VirtioInputEvent::syn_report()).is_none());
    assert!(acc.push(VirtioInputEvent::rel(REL_X, 4)).is_none());
    assert!(acc.push(VirtioInputEvent::rel(REL_Y, -2)).is_none());
    let frame = acc.push(VirtioInputEvent::syn_report()).unwrap();
    assert_eq!(
        frame,
        vec![
            VirtioInputEvent::rel(REL_X, 4),
            VirtioInputEvent::rel(REL_Y, -2),
            VirtioInputEvent::syn_report(),
        ]
    );

    // GrabReleaseChord fires only when both RightCtrl and RightAlt are down simultaneously.
    let mut chord = GrabReleaseChord::new(true);
    assert!(chord.is_grabbed());
    assert!(!chord.observe(VirtioInputEvent::key(KEY_RIGHTCTRL, 1)));
    assert!(chord.is_grabbed());
    assert!(chord.observe(VirtioInputEvent::key(KEY_RIGHTALT, 1)));
    assert!(!chord.is_grabbed());
    // Subsequent presses do not re-trigger.
    assert!(!chord.observe(VirtioInputEvent::key(KEY_RIGHTCTRL, 1)));

    // Auto-discovery helper classifies -event-kbd and -event-mouse cleanly.
    let tmp = std::env::temp_dir().join(format!("kido-evdev-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(tmp.join("usb-046d-event-mouse"), b"").unwrap();
    std::fs::write(tmp.join("usb-046d-event-kbd"), b"").unwrap();
    std::fs::write(tmp.join("usb-046d-mouse"), b"").unwrap();
    let found = discover_by_id_paths(&tmp);
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].1, EvdevKind::Keyboard);
    assert_eq!(found[1].1, EvdevKind::Mouse);
    let _ = std::fs::remove_dir_all(&tmp);
}
