//! Unit and regression tests for `IpcDisplaySink`, triple-buffered staging,
//! snapshot quiesce fencing, input translation, and fork-safe restore rebind.

use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use kido_display_ipc::{
    create_sealed_staging_fd, validate_memfd_seals_mask, verify_fd_memfd_seals,
    REQUIRED_MEMFD_SEALS,
};

use super::*;
use crate::virtio::input::keymap::{linux_key_to_kvk, BTN_LEFT, BTN_RIGHT, KEY_A, KEY_LEFTMETA};
use crate::virtio::input::VirtioInput;
use crate::virtio::metal::display::{DisplayMode, DisplaySink, ShmFrame};
use crate::web_display::{
    KMTL_INPUT_POLL_RESP_LEN, KMTL_IN_EV_BTN_DOWN, KMTL_IN_EV_KEY_DOWN, KMTL_IN_EV_KEY_UP,
    MTL_PF_BGRA8_UNORM, MTL_PF_RGBA8_UNORM,
};

fn read_packet_with_timeout(
    fd: RawFd,
    timeout: Duration,
) -> Option<(DisplayIpcHeader, Vec<u8>, Vec<OwnedFd>)> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout.as_millis() as libc::c_int) };
    if rc <= 0 || (pfd.revents & libc::POLLIN) == 0 {
        return None;
    }
    recv_kdsp_packet(fd).ok().flatten()
}

fn send_hello_ack(peer_fd: RawFd, vm_id: u64, generation: u64, cap_flags: u32, w: u32, h: u32) {
    let ack = HelloAckPayload {
        abi_version: KDSP_ABI_VERSION,
        cap_flags,
        width: w,
        height: h,
        scale_120: 120,
        refresh_hz: 60,
        dmabuf_formats_mask: if (cap_flags & KDSP_CAP_DMABUF_ARGB8888) != 0 {
            0b11
        } else if (cap_flags & KDSP_CAP_DMABUF_XRGB8888) != 0 {
            0b01
        } else {
            0
        },
    };
    let b = ack.encode();
    let hdr = DisplayIpcHeader::new(KDSP_MSG_HELLO_ACK, b.len() as u32, vm_id, generation);
    send_kdsp_packet(peer_fd, &hdr, &b, &[]).unwrap();
}

fn create_sink_with_mock_handshake(
    vm_id: u64,
    generation: u64,
    mode: DisplayMode,
    hello_flags: u32,
    cap_flags: u32,
    debounce: Duration,
) -> (Arc<IpcDisplaySink>, OwnedFd) {
    let (vmm_fd, peer_fd) = create_ipc_socketpair().expect("socketpair");
    let peer_raw = peer_fd.as_raw_fd();
    let t = thread::spawn(move || {
        let (h0, p0, fds0) =
            read_packet_with_timeout(peer_raw, Duration::from_secs(2)).expect("hello");
        assert_eq!(h0.msg_type, KDSP_MSG_HELLO);
        assert_eq!((h0.vm_id, h0.generation), (vm_id, generation));
        assert!(fds0.is_empty());
        let hello = HelloPayload::decode(&p0).unwrap();
        send_hello_ack(peer_raw, vm_id, generation, cap_flags, hello.width, hello.height);
    });
    let sink = IpcDisplaySink::from_connected_fd_with_timeout(
        vmm_fd,
        None,
        vm_id,
        generation,
        mode,
        hello_flags,
        debounce,
        Some(Duration::from_secs(2)),
    )
    .expect("create sink with HELLO_ACK");
    t.join().unwrap();
    (sink, peer_fd)
}

#[test]
fn kdsp_wire_framing_and_seals_validation() {
    let hdr = DisplayIpcHeader::new(KDSP_MSG_PRESENT, PresentPayload::LEN as u32, 0x1234, 7);
    let enc = hdr.encode();
    let dec = DisplayIpcHeader::decode(&enc).expect("decode hdr");
    assert_eq!(dec, hdr);

    let mut bad_magic = enc;
    bad_magic[0] ^= 0xFF;
    assert!(DisplayIpcHeader::decode(&bad_magic).is_err());

    assert!(validate_memfd_seals_mask(REQUIRED_MEMFD_SEALS).is_ok());
    assert!(validate_memfd_seals_mask(0).is_err());
    assert!(validate_memfd_seals_mask(REQUIRED_MEMFD_SEALS & !1).is_err());
}

#[test]
fn dirty_rect_tracker_computes_exact_tile_bounds_and_skips_identical_frames() {
    let mut tracker = DirtyRectTracker::default();
    let w = 256u32;
    let h = 128u32;
    let stride = (w * 4) as usize;
    let mut frame = vec![0x20u8; stride * h as usize];

    let d0 = tracker.diff_and_update(w, h, stride, &frame);
    assert_eq!(d0, Some(DamageRect::full(w, h)));
    assert_eq!(tracker.diff_and_update(w, h, stride, &frame), None);

    frame[50 * stride + 130 * 4] = 0xFF;
    let d1 = tracker.diff_and_update(w, h, stride, &frame);
    assert_eq!(
        d1,
        Some(DamageRect {
            x: 128,
            y: 48,
            w: 64,
            h: 16,
        })
    );
}

#[test]
fn startup_handshake_fails_fast_on_disconnect_or_timeout() {
    // Peer closes immediately without HELLO_ACK -> error.
    let (vmm_fd, peer_fd) = create_ipc_socketpair().expect("socketpair");
    drop(peer_fd);
    let err = IpcDisplaySink::from_connected_fd_with_timeout(
        vmm_fd,
        None,
        10,
        1,
        DisplayMode::standard(128, 64),
        KDSP_HELLO_FLAG_SHM_CAP,
        Duration::from_millis(10),
        Some(Duration::from_millis(200)),
    );
    assert!(err.is_err());

    // Peer never replies -> bounded timeout error.
    let (vmm_fd2, _peer_fd2) = create_ipc_socketpair().expect("socketpair");
    let err2 = IpcDisplaySink::from_connected_fd_with_timeout(
        vmm_fd2,
        None,
        11,
        1,
        DisplayMode::standard(128, 64),
        KDSP_HELLO_FLAG_SHM_CAP,
        Duration::from_millis(10),
        Some(Duration::from_millis(60)),
    );
    assert!(err2.is_err());
}

#[test]
fn ipc_display_sink_triple_buffer_coalesce_dmabuf_fallback_and_quiesce_barrier() {
    let (sink, peer_fd) = create_sink_with_mock_handshake(
        1001,
        1,
        DisplayMode::standard(128, 64),
        KDSP_HELLO_FLAG_SHM_CAP | KDSP_HELLO_FLAG_DMABUF_CAP,
        KDSP_CAP_SHM | KDSP_CAP_DMABUF_XRGB8888 | KDSP_CAP_DMABUF_ARGB8888,
        Duration::from_millis(10),
    );
    assert!(sink.capabilities().supports_dmabuf);

    let mut pixels = [0x10u8, 0x20, 0x30, 0xFF].repeat(128 * 64);

    // Present 3 distinct frames while none are released -> fills slots 0, 1, 2 cleanly.
    for expected_slot in 0..3u32 {
        pixels[0] = (expected_slot as u8).wrapping_add(1);
        let seq = sink
            .present_shm(ShmFrame {
                seq: u64::from(expected_slot) + 1,
                width: 128,
                height: 64,
                mtl_pixel_format: MTL_PF_BGRA8_UNORM,
                bytes_per_row: 128 * 4,
                pixels: &pixels,
            })
            .expect("present shm");
        assert_eq!(seq, u64::from(expected_slot) + 1);

        let (h_reg, p_reg, fds_reg) =
            read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(1)).expect("reg");
        assert_eq!(h_reg.msg_type, KDSP_MSG_REGISTER_SHM_SLOT);
        assert_eq!(fds_reg.len(), 1);
        verify_fd_memfd_seals(fds_reg[0].as_raw_fd()).expect("sealed memfd");
        assert_eq!(
            RegisterShmSlotPayload::decode(&p_reg).unwrap().slot_id,
            expected_slot
        );

        let (h_p, p_p, _) =
            read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(1)).expect("pres");
        assert_eq!(h_p.msg_type, KDSP_MSG_PRESENT);
        let pres = PresentPayload::decode(&p_p).unwrap();
        assert_eq!(pres.slot_id, expected_slot);
        if expected_slot == 0 {
            assert_eq!(pres.damage, DamageRect::full(128, 64));
        } else {
            assert_eq!(pres.damage, DamageRect { x: 0, y: 0, w: 64, h: 16 });
        }
    }

    // 4th frame while all 3 slots remain compositor-owned MUST coalesce/drop without overwriting
    // any in-flight buffer or emitting a PRESENT packet!
    pixels[0] = 0xEE;
    let seq_coalesced = sink
        .present_shm(ShmFrame {
            seq: 4,
            width: 128,
            height: 64,
            mtl_pixel_format: MTL_PF_BGRA8_UNORM,
            bytes_per_row: 128 * 4,
            pixels: &pixels,
        })
        .expect("coalesced present");
    assert_eq!(seq_coalesced, 3);
    assert_eq!(sink.coalesced_frames(), 1);
    assert!(read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_millis(20)).is_none());

    // Stale frame_seq release for slot 0 must NOT release slot 0; exact seq 1 releases it.
    let stale_rel = FrameReleasePayload {
        slot_id: 0,
        release_flags: 0,
        frame_seq: 99,
    }
    .encode();
    send_kdsp_packet(
        peer_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_FRAME_RELEASE, stale_rel.len() as u32, 1001, 1),
        &stale_rel,
        &[],
    )
    .unwrap();
    let exact_rel = FrameReleasePayload {
        slot_id: 0,
        release_flags: 0,
        frame_seq: 1,
    }
    .encode();
    send_kdsp_packet(
        peer_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_FRAME_RELEASE, exact_rel.len() as u32, 1001, 1),
        &exact_rel,
        &[],
    )
    .unwrap();
    let dl = Instant::now() + Duration::from_secs(1);
    while sink.released_frames() < 2 && Instant::now() < dl {
        thread::sleep(Duration::from_millis(5));
    }

    // Now slot 0 is free and presents frame 4 with pixel 0xEE cleanly!
    let seq4 = sink
        .present_shm(ShmFrame {
            seq: 4,
            width: 128,
            height: 64,
            mtl_pixel_format: MTL_PF_BGRA8_UNORM,
            bytes_per_row: 128 * 4,
            pixels: &pixels,
        })
        .expect("present after release");
    assert_eq!(seq4, 4);
    let (hp4, pp4, _) =
        read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(1)).expect("p4");
    assert_eq!(hp4.msg_type, KDSP_MSG_PRESENT);
    assert_eq!(PresentPayload::decode(&pp4).unwrap().slot_id, 0);

    // Register & present a host-owned AR24 DMA-BUF slot; verify in-flight overwrite protection
    // and KDSP_RELEASE_FLAG_FALLBACK capability downgrade.
    let dmabuf_fd = create_sealed_staging_fd(4096).expect("mock dmabuf fd");
    sink.register_host_dmabuf_slot(
        DMABUF_SLOT_BASE,
        dmabuf_fd.as_raw_fd(),
        64,
        64,
        256,
        0,
        DRM_FORMAT_ARGB8888,
        DRM_FORMAT_MOD_LINEAR,
        0,
    )
    .expect("register AR24 dmabuf");
    let seq5 = sink
        .present_dmabuf_slot(DMABUF_SLOT_BASE, DamageRect::full(64, 64), None)
        .expect("present AR24 dmabuf");
    assert_eq!(seq5, 5);
    let _ = read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(1)).unwrap();
    let _ = read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(1)).unwrap();

    // Presenting same in-flight DMA-BUF slot MUST fail with EBUSY!
    assert!(sink
        .present_dmabuf_slot(DMABUF_SLOT_BASE, DamageRect::full(64, 64), None)
        .unwrap_err()
        .contains("EBUSY"));

    // Sink reports fallback on ARGB8888 -> clears KDSP_CAP_DMABUF_ARGB8888 bit.
    let fb_rel = FrameReleasePayload {
        slot_id: DMABUF_SLOT_BASE,
        release_flags: KDSP_RELEASE_FLAG_FALLBACK,
        frame_seq: seq5,
    }
    .encode();
    send_kdsp_packet(
        peer_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_FRAME_RELEASE, fb_rel.len() as u32, 1001, 1),
        &fb_rel,
        &[],
    )
    .unwrap();
    let dl2 = Instant::now() + Duration::from_secs(1);
    while sink.dmabuf_fallbacks() == 0 && Instant::now() < dl2 {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(sink.sink_caps() & KDSP_CAP_DMABUF_ARGB8888, 0);
    assert_ne!(sink.sink_caps() & KDSP_CAP_DMABUF_XRGB8888, 0);

    // Quiesce timeout MUST invalidate slots so post-resume PRESENT re-registers cleanly!
    let err = sink
        .quiesce_for_snapshot(Duration::from_millis(40))
        .expect_err("must timeout without QUIESCE_ACK");
    assert!(err.contains("EBUSY"));
    assert!(sink.is_quiesced());
    let (h_q1, _, _) =
        read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(1)).expect("q1");
    assert_eq!(h_q1.msg_type, KDSP_MSG_QUIESCE_REQ);

    // Resume after failed quiesce -> next PRESENT MUST send REGISTER_SHM_SLOT again!
    sink.resume_after_snapshot();
    pixels[0] = 0x77;
    let _ = sink
        .present_shm(ShmFrame {
            seq: 6,
            width: 128,
            height: 64,
            mtl_pixel_format: MTL_PF_BGRA8_UNORM,
            bytes_per_row: 128 * 4,
            pixels: &pixels,
        })
        .expect("re-register after failed quiesce");
    let (h_rereg, _, _) =
        read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(1)).expect("rereg");
    assert_eq!(h_rereg.msg_type, KDSP_MSG_REGISTER_SHM_SLOT);
    let _ = read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(1)).expect("p6");

    // Successful Quiesce() barrier.
    let peer_raw = peer_fd.as_raw_fd();
    let ack_thread = thread::spawn(move || {
        let (hq, pq, _) = read_packet_with_timeout(peer_raw, Duration::from_secs(1)).expect("q2");
        assert_eq!(hq.msg_type, KDSP_MSG_QUIESCE_REQ);
        let qreq = QuiesceReqPayload::decode(&pq).unwrap();
        let b = QuiesceAckPayload {
            quiesce_seq: qreq.quiesce_seq,
            status: 0,
            released_slots: 1,
        }
        .encode();
        send_kdsp_packet(
            peer_raw,
            &DisplayIpcHeader::new(KDSP_MSG_QUIESCE_ACK, b.len() as u32, 1001, 1),
            &b,
            &[],
        )
        .unwrap();
    });
    sink.quiesce_for_snapshot(Duration::from_secs(1))
        .expect("quiesce acked");
    ack_thread.join().unwrap();
    sink.resume_after_snapshot();
    sink.shutdown();
}

#[test]
fn ipc_display_sink_input_fencing_translation_rel_mouse_and_fork_rebind() {
    let (sink, peer_fd) = create_sink_with_mock_handshake(
        2002,
        3,
        DisplayMode::standard(1280, 720),
        KDSP_HELLO_FLAG_SHM_CAP,
        KDSP_CAP_SHM,
        Duration::from_millis(20),
    );

    let kbd = VirtioInput::keyboard();
    let tab = VirtioInput::tablet();
    let mouse = VirtioInput::mouse();
    sink.bind_virtio_inputs(
        Some(Arc::clone(&kbd)),
        Some(Arc::clone(&tab)),
        Some(Arc::clone(&mouse)),
    );

    let resize_hits = Arc::new(AtomicUsize::new(0));
    let resize_hits_c = Arc::clone(&resize_hits);
    sink.set_resize_callback(Arc::new(move |_| {
        resize_hits_c.fetch_add(1, Ordering::AcqRel);
    }));

    // 1. Stale generation input event MUST be dropped and counted.
    let stale_in = DisplayInputPayload {
        timestamp_ns: 100,
        kind: KDSP_INPUT_KEY,
        code: KEY_A,
        value: 1,
        flags: 0,
        modifiers: 0,
        x_q16: 0,
        y_q16: 0,
        dx_q16: 0,
        dy_q16: 0,
        aux0_q16: 0,
        aux1_q16: 0,
    }
    .encode();
    send_kdsp_packet(
        peer_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_INPUT_EVENT, stale_in.len() as u32, 2002, 2),
        &stale_in,
        &[],
    )
    .unwrap();

    // 2. Valid key, abs pointer, tablet button, relative sub-pixel mouse (-0.5 twice = -1, zero drift),
    //    and relative locked button (routes to mouse, not tablet!).
    let events = [
        DisplayInputPayload {
            timestamp_ns: 200,
            kind: KDSP_INPUT_KEY,
            code: KEY_LEFTMETA,
            value: 1,
            flags: 0,
            modifiers: 0,
            x_q16: 0,
            y_q16: 0,
            dx_q16: 0,
            dy_q16: 0,
            aux0_q16: 0,
            aux1_q16: 0,
        },
        DisplayInputPayload {
            timestamp_ns: 210,
            kind: KDSP_INPUT_POINTER_ABS,
            code: 0,
            value: 0,
            flags: 0,
            modifiers: 0,
            x_q16: 640 << 16,
            y_q16: 360 << 16,
            dx_q16: 0,
            dy_q16: 0,
            aux0_q16: 0,
            aux1_q16: 0,
        },
        DisplayInputPayload {
            timestamp_ns: 220,
            kind: KDSP_INPUT_POINTER_BTN,
            code: BTN_LEFT,
            value: 1,
            flags: 0,
            modifiers: 0,
            x_q16: 640 << 16,
            y_q16: 360 << 16,
            dx_q16: 0,
            dy_q16: 0,
            aux0_q16: 0,
            aux1_q16: 0,
        },
        // Two -0.5px motions must accumulate to exactly -1px (not -2px as arithmetic >> 16 did).
        DisplayInputPayload {
            timestamp_ns: 230,
            kind: KDSP_INPUT_POINTER_REL,
            code: 0,
            value: 0,
            flags: 0,
            modifiers: 0,
            x_q16: 0,
            y_q16: 0,
            dx_q16: -32768,
            dy_q16: -32768,
            aux0_q16: 0,
            aux1_q16: 0,
        },
        DisplayInputPayload {
            timestamp_ns: 231,
            kind: KDSP_INPUT_POINTER_REL,
            code: 0,
            value: 0,
            flags: 0,
            modifiers: 0,
            x_q16: 0,
            y_q16: 0,
            dx_q16: -32768,
            dy_q16: -32768,
            aux0_q16: 0,
            aux1_q16: 0,
        },
        DisplayInputPayload {
            timestamp_ns: 232,
            kind: KDSP_INPUT_POINTER_BTN,
            code: BTN_RIGHT,
            value: 1,
            flags: KDSP_INPUT_FLAG_RELATIVE,
            modifiers: 0,
            x_q16: 0,
            y_q16: 0,
            dx_q16: 0,
            dy_q16: 0,
            aux0_q16: 0,
            aux1_q16: 0,
        },
    ];
    for ev in events {
        let b = ev.encode();
        send_kdsp_packet(
            peer_fd.as_raw_fd(),
            &DisplayIpcHeader::new(KDSP_MSG_INPUT_EVENT, b.len() as u32, 2002, 3),
            &b,
            &[],
        )
        .unwrap();
    }

    // 3. Burst of rapid resize requests -> debounced into requested_mode without corrupting
    //    committed_fb_size!
    for (w, h) in [(1400, 800), (1600, 900), (2560, 1440)] {
        let b = ModePayload {
            width: w,
            height: h,
            scale_120: 240,
            refresh_hz: 60,
            flags: 0,
        }
        .encode();
        send_kdsp_packet(
            peer_fd.as_raw_fd(),
            &DisplayIpcHeader::new(KDSP_MSG_RESIZE_REQUEST, b.len() as u32, 2002, 3),
            &b,
            &[],
        )
        .unwrap();
    }

    let deadline = Instant::now() + Duration::from_secs(1);
    while (resize_hits.load(Ordering::Acquire) == 0 || mouse.pending_len() < 5)
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(sink.stale_epoch_drops(), 1);
    assert_eq!(sink.committed_fb_size(), (1280, 720));
    let req = sink.requested_mode().expect("debounced resize");
    assert_eq!((req.width, req.height, req.scale_factor), (2560, 1440, 2.0));
    assert_eq!(resize_hits.load(Ordering::Acquire), 1);

    // Check KMTL_OP_POLL_INPUT wire carries translated macOS kVK_* and DOM button codes!
    let (kmtl_count, _, wire) = sink.poll_input_wire(32, 4096).expect("kmtl poll");
    assert_eq!(kmtl_count, 6);
    let first_ev = &wire[KMTL_INPUT_POLL_RESP_LEN..KMTL_INPUT_POLL_RESP_LEN + 32];
    let first_type = u16::from_le_bytes(first_ev[8..10].try_into().unwrap());
    let first_code = u16::from_le_bytes(first_ev[10..12].try_into().unwrap());
    assert_eq!(first_type, KMTL_IN_EV_KEY_DOWN);
    assert_eq!(first_code, linux_key_to_kvk(KEY_LEFTMETA).unwrap());
    // 3rd event (index 2) is BTN_LEFT -> DOM button 0!
    let btn_ev = &wire[KMTL_INPUT_POLL_RESP_LEN + 64..KMTL_INPUT_POLL_RESP_LEN + 96];
    assert_eq!(
        u16::from_le_bytes(btn_ev[8..10].try_into().unwrap()),
        KMTL_IN_EV_BTN_DOWN
    );
    assert_eq!(u16::from_le_bytes(btn_ev[10..12].try_into().unwrap()), 0);

    // 4. Snapshot quiesce MUST release held inputs BEFORE fencing, and then drop ALL
    //    subsequent input events while quiesced so VirtioInput is untouched!
    let peer_raw = peer_fd.as_raw_fd();
    let ack_t = thread::spawn(move || {
        let (hq, pq, _) = read_packet_with_timeout(peer_raw, Duration::from_secs(1)).unwrap();
        let qreq = QuiesceReqPayload::decode(&pq).unwrap();
        let b = QuiesceAckPayload {
            quiesce_seq: qreq.quiesce_seq,
            status: 0,
            released_slots: 0,
        }
        .encode();
        send_kdsp_packet(
            peer_raw,
            &DisplayIpcHeader::new(KDSP_MSG_QUIESCE_ACK, b.len() as u32, hq.vm_id, hq.generation),
            &b,
            &[],
        )
        .unwrap();
    });
    sink.quiesce_for_snapshot(Duration::from_secs(1))
        .expect("quiesce");
    ack_t.join().unwrap();

    // Verify kmtl_queue received synthetic KEY_UP for held KEY_LEFTMETA before fence!
    let (rel_cnt, _, rel_wire) = sink.poll_input_wire(32, 4096).expect("release poll");
    assert!(rel_cnt >= 3);
    let rel_first_type =
        u16::from_le_bytes(rel_wire[KMTL_INPUT_POLL_RESP_LEN + 8..KMTL_INPUT_POLL_RESP_LEN + 10].try_into().unwrap());
    assert_eq!(rel_first_type, KMTL_IN_EV_KEY_UP);

    let kbd_before = kbd.pending_len();
    let mid_snap_key = DisplayInputPayload {
        timestamp_ns: 999,
        kind: KDSP_INPUT_KEY,
        code: KEY_A,
        value: 1,
        flags: 0,
        modifiers: 0,
        x_q16: 0,
        y_q16: 0,
        dx_q16: 0,
        dy_q16: 0,
        aux0_q16: 0,
        aux1_q16: 0,
    }
    .encode();
    send_kdsp_packet(
        peer_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_INPUT_EVENT, mid_snap_key.len() as u32, 2002, 3),
        &mid_snap_key,
        &[],
    )
    .unwrap();
    thread::sleep(Duration::from_millis(40));
    assert_eq!(
        kbd.pending_len(),
        kbd_before,
        "quiesced sink MUST NOT inject input into VirtioInput during snapshot capture"
    );
    let (during_cnt, _, _) = sink.poll_input_wire(16, 4096).unwrap();
    assert_eq!(during_cnt, 0);

    // 5. Fork-safe rebind_after_restore disconnects locally WITHOUT writing to parent peer_fd!
    sink.rebind_after_restore(4004, 5).expect("fork rebind");
    assert!(!sink.is_connected());
    assert_eq!(sink.epoch(), (4004, 5));
    assert!(
        read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_millis(40)).is_none(),
        "rebind_after_restore MUST NOT touch parent VM socket"
    );

    // 6. Drop test: dropping the last Arc<IpcDisplaySink> MUST trigger Drop cleanly
    //    (proving rx_thread does not hold an Arc<Self> reference cycle).
    let weak = Arc::downgrade(&sink);
    drop(sink);
    assert!(weak.upgrade().is_none());
}

#[test]
fn virtio_metal_quiesce_enforces_ipc_display_sink_barrier_and_rgba_conversion() {
    use super::super::{HotplugPolicy, VirtioMetal};
    use crate::virtio::metal::display::spawn_display_sink_watcher;
    use crate::web_display::create_notify_pipe;

    let (sink, peer_fd) = create_sink_with_mock_handshake(
        5005,
        1,
        DisplayMode::standard(64, 64),
        KDSP_HELLO_FLAG_SHM_CAP | KDSP_HELLO_FLAG_DMABUF_CAP,
        KDSP_CAP_SHM,
        Duration::from_millis(10),
    );

    let mb = Arc::new(DisplayMailbox::create(1024 * 1024, 64, 64).expect("mailbox"));
    let (nr, nw) = create_notify_pipe().expect("notify pipe");
    let stop_watch = Arc::new(AtomicBool::new(false));
    let watcher = spawn_display_sink_watcher(
        Arc::clone(&mb),
        nr,
        Arc::clone(&sink) as Arc<dyn DisplaySink>,
        Arc::clone(&stop_watch),
    )
    .expect("watcher");
    assert_eq!(mb.video_viewers(), 1);

    let rgba_pixels = [0x11u8, 0x22, 0x33, 0xFF].repeat(64 * 64);
    mb.write_frame_seqlock(64, 64, MTL_PF_RGBA8_UNORM, 64 * 4, &rgba_pixels)
        .expect("write frame");
    unsafe {
        let wake = [1u8];
        let _ = libc::write(nw, wake.as_ptr().cast(), 1);
    }

    let (h_reg, _, fds_reg) =
        read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(2))
            .expect("watcher REGISTER_SHM_SLOT");
    assert_eq!(h_reg.msg_type, KDSP_MSG_REGISTER_SHM_SLOT);
    assert_eq!(fds_reg.len(), 1);
    let mapped = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ,
            libc::MAP_SHARED,
            fds_reg[0].as_raw_fd(),
            0,
        )
    };
    assert_ne!(mapped, libc::MAP_FAILED);
    let mut first_px = [0u8; 4];
    unsafe {
        std::ptr::copy_nonoverlapping(mapped.cast::<u8>(), first_px.as_mut_ptr(), 4);
        libc::munmap(mapped, 4096);
    }
    assert_eq!(first_px, [0x33, 0x22, 0x11, 0xFF]);

    let (h_pres, _, _) =
        read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(2))
            .expect("watcher PRESENT");
    assert_eq!(h_pres.msg_type, KDSP_MSG_PRESENT);

    stop_watch.store(true, Ordering::Release);
    unsafe {
        libc::close(nw);
    }
    watcher.join().unwrap();

    // Reject invalid DMA-BUF fourcc / stride cleanly.
    let dmabuf_fd = create_sealed_staging_fd(4096).expect("fd");
    assert!(sink
        .register_host_dmabuf_slot(
            DMABUF_SLOT_BASE,
            dmabuf_fd.as_raw_fd(),
            64,
            64,
            256,
            0,
            0xDEAD_BEEF,
            DRM_FORMAT_MOD_LINEAR,
            0
        )
        .is_err());
    assert!(sink
        .register_host_dmabuf_slot(
            DMABUF_SLOT_BASE,
            dmabuf_fd.as_raw_fd(),
            64,
            64,
            16,
            0,
            DRM_FORMAT_XRGB8888,
            DRM_FORMAT_MOD_LINEAR,
            0
        )
        .is_err());

    let policy = HotplugPolicy {
        gpu_drain_timeout: Some(Duration::from_millis(80)),
        ..HotplugPolicy::default()
    };
    let metal = VirtioMetal::new_dormant(64 * 1024 * 1024, policy, None, None, None).unwrap();
    metal.set_display_sink(Arc::clone(&sink) as Arc<dyn DisplaySink>);

    // Without QUIESCE_ACK, VirtioMetal::quiesce_for_snapshot MUST fail closed with EBUSY!
    let q_err = metal
        .quiesce_for_snapshot()
        .expect_err("must fail without QUIESCE_ACK");
    assert!(q_err.contains("EBUSY"), "unexpected error: {q_err}");
    assert_eq!(mb.video_viewers(), 0);
    let _ = read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(1));

    // With QUIESCE_ACK, VirtioMetal::quiesce_for_snapshot succeeds and resume restores viewers!
    let peer_raw = peer_fd.as_raw_fd();
    let ack_t = thread::spawn(move || {
        let (hq, pq, _) = read_packet_with_timeout(peer_raw, Duration::from_secs(1)).unwrap();
        let qreq = QuiesceReqPayload::decode(&pq).unwrap();
        let b = QuiesceAckPayload {
            quiesce_seq: qreq.quiesce_seq,
            status: 0,
            released_slots: 1,
        }
        .encode();
        send_kdsp_packet(
            peer_raw,
            &DisplayIpcHeader::new(KDSP_MSG_QUIESCE_ACK, b.len() as u32, hq.vm_id, hq.generation),
            &b,
            &[],
        )
        .unwrap();
    });
    metal.quiesce_for_snapshot().expect("quiesce passes");
    ack_t.join().unwrap();

    metal.resume_display_after_snapshot();
    assert_eq!(mb.video_viewers(), 1);
    sink.shutdown();
}

#[test]
fn dmabuf_quiesce_sticky_unconfirmed_state_and_exact_frame_seq_release() {
    // 1. Exact frame_seq matching: frame_seq == 0 MUST NOT release an in-flight slot.
    let (sink, peer_fd) = create_sink_with_mock_handshake(
        6006,
        1,
        DisplayMode::standard(64, 64),
        KDSP_HELLO_FLAG_SHM_CAP | KDSP_HELLO_FLAG_DMABUF_CAP,
        KDSP_CAP_SHM | KDSP_CAP_DMABUF_XRGB8888 | KDSP_CAP_DMABUF_ARGB8888,
        Duration::from_millis(10),
    );
    let mut pixels = [0x20u8, 0x30, 0x40, 0xFF].repeat(64 * 64);
    for slot in 0..3u8 {
        pixels[0] = slot + 1;
        let _ = sink
            .present_shm(ShmFrame {
                seq: u64::from(slot) + 1,
                width: 64,
                height: 64,
                mtl_pixel_format: MTL_PF_BGRA8_UNORM,
                bytes_per_row: 64 * 4,
                pixels: &pixels,
            })
            .expect("present shm");
        let _ = read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(1)).unwrap();
        let _ = read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(1)).unwrap();
    }

    // Send frame_seq == 0 for slot 0: must NOT clear in_flight!
    let zero_rel = FrameReleasePayload {
        slot_id: 0,
        release_flags: 0,
        frame_seq: 0,
    }
    .encode();
    send_kdsp_packet(
        peer_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_FRAME_RELEASE, zero_rel.len() as u32, 6006, 1),
        &zero_rel,
        &[],
    )
    .unwrap();
    let dl = Instant::now() + Duration::from_secs(1);
    while sink.released_frames() < 1 && Instant::now() < dl {
        thread::sleep(Duration::from_millis(5));
    }
    pixels[0] = 0xAA;
    let _ = sink
        .present_shm(ShmFrame {
            seq: 4,
            width: 64,
            height: 64,
            mtl_pixel_format: MTL_PF_BGRA8_UNORM,
            bytes_per_row: 64 * 4,
            pixels: &pixels,
        })
        .expect("coalesced present while slot 0 remains busy");
    assert_eq!(sink.coalesced_frames(), 1);

    // 2. Atomic DisplaySink::present_dmabuf selects, registers, and presents under tx_mu.
    let dmabuf_fd = create_sealed_staging_fd(64 * 64 * 4).expect("mock dmabuf");
    let seq = sink
        .present_dmabuf(DmabufFrame {
            width: 64,
            height: 64,
            drm_fourcc: DRM_FORMAT_XRGB8888,
            modifier: DRM_FORMAT_MOD_LINEAR,
            stride: 64 * 4,
            fd: dmabuf_fd.as_raw_fd(),
        })
        .expect("present_dmabuf");
    assert_eq!(seq, 4);
    let (hr, _, fds) = read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(1)).unwrap();
    assert_eq!(hr.msg_type, KDSP_MSG_REGISTER_DMABUF_SLOT);
    assert_eq!(fds.len(), 1);
    let (hp, _, _) = read_packet_with_timeout(peer_fd.as_raw_fd(), Duration::from_secs(1)).unwrap();
    assert_eq!(hp.msg_type, KDSP_MSG_PRESENT);

    // Stale or zero frame_seq FALLBACK release MUST NOT downgrade DMA-BUF capabilities!
    for bad_seq in [0u64, 999u64] {
        let stale_fb = FrameReleasePayload {
            slot_id: DMABUF_SLOT_BASE,
            release_flags: KDSP_RELEASE_FLAG_FALLBACK,
            frame_seq: bad_seq,
        }
        .encode();
        send_kdsp_packet(
            peer_fd.as_raw_fd(),
            &DisplayIpcHeader::new(KDSP_MSG_FRAME_RELEASE, stale_fb.len() as u32, 6006, 1),
            &stale_fb,
            &[],
        )
        .unwrap();
    }
    let dl_fb = Instant::now() + Duration::from_secs(1);
    while sink.released_frames() < 3 && Instant::now() < dl_fb {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(sink.dmabuf_fallbacks(), 0);
    assert_ne!(sink.sink_caps() & KDSP_CAP_DMABUF_XRGB8888, 0);

    // Non-zero QUIESCE_ACK status MUST fail closed with EBUSY and latch unconfirmed state.
    let peer_raw = peer_fd.as_raw_fd();
    let reject_t = thread::spawn(move || {
        let (hq, pq, _) = read_packet_with_timeout(peer_raw, Duration::from_secs(1)).unwrap();
        assert_eq!(hq.msg_type, KDSP_MSG_QUIESCE_REQ);
        let qreq = QuiesceReqPayload::decode(&pq).unwrap();
        let ack = QuiesceAckPayload {
            quiesce_seq: qreq.quiesce_seq,
            status: -libc::ETIMEDOUT,
            released_slots: 0,
        }
        .encode();
        send_kdsp_packet(
            peer_raw,
            &DisplayIpcHeader::new(KDSP_MSG_QUIESCE_ACK, ack.len() as u32, hq.vm_id, hq.generation),
            &ack,
            &[],
        )
        .unwrap();
    });
    let err1 = sink
        .quiesce_for_snapshot(Duration::from_secs(1))
        .expect_err("non-zero QUIESCE_ACK must fail closed");
    assert!(err1.contains("EBUSY"), "err1={err1}");
    reject_t.join().unwrap();

    // Even after peer disconnects and dmabuf_slots was cleared, retry quiesce MUST still fail
    // closed because DMA-BUF release was never confirmed!
    drop(peer_fd);
    let dl_disc = Instant::now() + Duration::from_secs(1);
    while sink.is_connected() && Instant::now() < dl_disc {
        thread::sleep(Duration::from_millis(5));
    }
    let err2 = sink
        .quiesce_for_snapshot(Duration::from_millis(100))
        .expect_err("retry quiesce after disconnect must remain fail-closed");
    assert!(err2.contains("EBUSY"), "err2={err2}");
    sink.shutdown();

    // 3. Peer disconnects BEFORE first quiesce while DMA-BUF is in flight -> both first and
    //    second quiesce calls fail closed with EBUSY.
    let (sink2, peer_fd2) = create_sink_with_mock_handshake(
        6007,
        1,
        DisplayMode::standard(64, 64),
        KDSP_HELLO_FLAG_SHM_CAP | KDSP_HELLO_FLAG_DMABUF_CAP,
        KDSP_CAP_SHM | KDSP_CAP_DMABUF_XRGB8888,
        Duration::from_millis(10),
    );
    let dmabuf_fd2 = create_sealed_staging_fd(64 * 64 * 4).expect("mock dmabuf 2");
    sink2
        .present_dmabuf(DmabufFrame {
            width: 64,
            height: 64,
            drm_fourcc: DRM_FORMAT_XRGB8888,
            modifier: DRM_FORMAT_MOD_LINEAR,
            stride: 64 * 4,
            fd: dmabuf_fd2.as_raw_fd(),
        })
        .expect("present_dmabuf 2");
    let _ = read_packet_with_timeout(peer_fd2.as_raw_fd(), Duration::from_secs(1)).unwrap();
    let _ = read_packet_with_timeout(peer_fd2.as_raw_fd(), Duration::from_secs(1)).unwrap();

    drop(peer_fd2);
    let dl_disc2 = Instant::now() + Duration::from_secs(1);
    while sink2.is_connected() && Instant::now() < dl_disc2 {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(sink2
        .quiesce_for_snapshot(Duration::from_millis(100))
        .unwrap_err()
        .contains("EBUSY"));
    assert!(sink2
        .quiesce_for_snapshot(Duration::from_millis(100))
        .unwrap_err()
        .contains("EBUSY"));
    sink2.shutdown();
}
