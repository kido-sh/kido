use super::prelude::*;
use super::{make_temp_fd, MockCompositor};

// ---------------------------------------------------------------------------
// 5. VkSeamlessClient SCM_RIGHTS + AgentConnection framing tests
// ---------------------------------------------------------------------------

#[test]
fn vk_seamless_client_transact_with_scm_rights_and_evict() {
    let mut fds = [-1 as RawFd; 2];
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_SEQPACKET;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_DGRAM;
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, sock_type, 0, fds.as_mut_ptr()) },
        0
    );
    let client_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let server_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    let worker = thread::spawn(move || {
        // Expect 3 packets: PING (0 FD), BLIT_IOSURFACE (1 FD -> return sync_fd), EVICT (0 FD).
        for expect_fd in [false, true, false] {
            let mut req_buf = [0u8; VK_SEAMLESS_REQ_SIZE];
            let mut iov = libc::iovec {
                iov_base: req_buf.as_mut_ptr().cast(),
                iov_len: req_buf.len(),
            };
            #[repr(C)]
            union CmsgBuf {
                buf: [u8; 64],
                _align: libc::cmsghdr,
            }
            let mut cmsg_buf = CmsgBuf { buf: [0u8; 64] };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast() };
            msg.msg_controllen = 64 as _;
            let n = unsafe { libc::recvmsg(server_fd.as_raw_fd(), &mut msg, 0) };
            assert_eq!(n as usize, VK_SEAMLESS_REQ_SIZE);

            let mut got_fd = None;
            unsafe {
                let cm = libc::CMSG_FIRSTHDR(&msg);
                if !cm.is_null() && (*cm).cmsg_type == libc::SCM_RIGHTS {
                    let mut rfd: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        libc::CMSG_DATA(cm),
                        (&mut rfd as *mut RawFd).cast::<u8>(),
                        std::mem::size_of::<RawFd>(),
                    );
                    got_fd = Some(OwnedFd::from_raw_fd(rfd));
                }
            }
            assert_eq!(got_fd.is_some(), expect_fd);
            drop(got_fd);

            let req = VkSeamlessRequest::decode(&req_buf).unwrap();
            let resp = VkSeamlessResponse {
                magic: VK_SEAMLESS_MAGIC,
                version: VK_SEAMLESS_VERSION,
                op: req.op,
                seq: req.seq,
                status: 0,
                src_width: req.dst_width,
                src_height: req.dst_height,
                blit_us: 165,
                flags: if expect_fd { VK_RESP_FLAG_HAS_SYNC_FD } else { 0 },
            };
            let resp_bytes = resp.encode();
            let mut riov = libc::iovec {
                iov_base: resp_bytes.as_ptr() as *mut libc::c_void,
                iov_len: resp_bytes.len(),
            };
            let mut rmsg: libc::msghdr = unsafe { std::mem::zeroed() };
            rmsg.msg_iov = &mut riov;
            rmsg.msg_iovlen = 1;
            let mut rcmsg = CmsgBuf { buf: [0u8; 64] };
            let sync_fd = if expect_fd {
                Some(make_temp_fd(b"sync"))
            } else {
                None
            };
            if let Some(ref sfd) = sync_fd {
                let fd_val = sfd.as_raw_fd();
                let fd_bytes = std::mem::size_of::<RawFd>();
                rmsg.msg_control = unsafe { rcmsg.buf.as_mut_ptr().cast() };
                rmsg.msg_controllen = unsafe { libc::CMSG_SPACE(fd_bytes as u32) } as _;
                unsafe {
                    let cm = libc::CMSG_FIRSTHDR(&rmsg);
                    (*cm).cmsg_level = libc::SOL_SOCKET;
                    (*cm).cmsg_type = libc::SCM_RIGHTS;
                    (*cm).cmsg_len = libc::CMSG_LEN(fd_bytes as u32) as _;
                    std::ptr::copy_nonoverlapping(
                        (&fd_val as *const RawFd).cast::<u8>(),
                        libc::CMSG_DATA(cm),
                        fd_bytes,
                    );
                }
            }
            let wn = unsafe { libc::sendmsg(server_fd.as_raw_fd(), &rmsg, 0) };
            assert_eq!(wn as usize, VK_SEAMLESS_RESP_SIZE);
        }
    });

    let mut client = VkSeamlessClient::from_fd(client_fd);
    let ping = client.ping().unwrap();
    assert_eq!(ping.op, VK_OP_PING);
    assert_eq!(ping.status, 0);

    let dummy_dmabuf = make_temp_fd(b"dmabuf");
    let (blit, sync_fd) = client
        .blit_iosurface(
            [7u8; 16],
            99,
            1280,
            800,
            5120,
            DRM_FORMAT_ARGB8888,
            DRM_FORMAT_MOD_LINEAR,
            None,
            Some(dummy_dmabuf.as_raw_fd()),
        )
        .unwrap();
    assert_eq!(blit.op, VK_OP_BLIT_IOSURFACE);
    assert_eq!(blit.blit_us, 165);
    assert!(sync_fd.is_some());

    let evict = client.evict_dmabuf(99).unwrap();
    assert_eq!(evict.op, VK_OP_EVICT_DMABUF);
    assert_eq!(evict.status, 0);

    worker.join().unwrap();
}

#[test]
fn agent_connection_framed_stream_roundtrip() {
    assert_eq!(
        AgentEndpoint::parse_vsock("3:5500").unwrap(),
        AgentEndpoint::Vsock { cid: 3, port: 5500 }
    );
    assert!(AgentEndpoint::parse_vsock("3:0").is_err());

    let (fd_a, fd_b) = test_socketpair().unwrap();
    let mut host = AgentConnection::from_fd(fd_a);
    let mut guest = AgentConnection::from_fd(fd_b);

    host.queue_hello(&HelloMessage::host_default(1, true, false))
        .unwrap();
    host.queue_frame_ack(FrameAckPayload {
        wid: 9,
        seq: 12,
        status: 0,
    })
    .unwrap();
    host.queue_input_event(InputEventPayload::key(9, 28, true, 0, 0, 5000))
        .unwrap();
    host.queue_window_pos_sync(WindowPosSyncPayload {
        wid: 9,
        x: 100,
        y: 200,
        flags: 0,
    })
    .unwrap();
    assert!(host.flush_nonblock().unwrap());

    assert!(guest.read_available().unwrap());
    let mut types = VecDeque::new();
    while let Some((hdr, _payload)) = guest.next_frame().unwrap() {
        types.push_back(hdr.msg_type);
    }
    assert_eq!(
        types,
        VecDeque::from([
            AGENT_MSG_HELLO,
            AGENT_MSG_FRAME_ACK,
            AGENT_MSG_INPUT_EVENT,
            AGENT_MSG_WINDOW_POS_SYNC,
        ])
    );
}

// ---------------------------------------------------------------------------
// 6. Wallpaper URI parsing & Demo Glass Card premultiplied alpha tests
// ---------------------------------------------------------------------------

#[test]
fn wallpaper_uri_parsing_and_format_detection() {
    let p = parse_gsettings_file_uri("'file:///usr/share/backgrounds/My%20Wallpaper.png'").unwrap();
    assert_eq!(p.to_str().unwrap(), "/usr/share/backgrounds/My Wallpaper.png");
    assert!(parse_gsettings_file_uri("'https://example.invalid/wall.png'").is_err());
    assert!(parse_gsettings_file_uri("''").is_err());

    let png_bytes = b"\x89PNG\r\n\x1a\nfake-png-body";
    let jpg_bytes = b"\xFF\xD8\xFF\xE0fake-jpg-body";
    assert_eq!(detect_image_format(png_bytes), Some(WallpaperFormat::Png));
    assert_eq!(detect_image_format(jpg_bytes), Some(WallpaperFormat::Jpeg));
    assert_eq!(detect_image_format(b"GIF89a"), None);

    let tmp_path = std::env::temp_dir().join(format!(
        "kido-seamless-wall-test-{}.png",
        std::process::id()
    ));
    std::fs::write(&tmp_path, png_bytes).unwrap();
    let loaded = load_wallpaper_file(&tmp_path).unwrap();
    let _ = std::fs::remove_file(&tmp_path);
    assert_eq!(loaded.format, WallpaperFormat::Png);
    assert_eq!(loaded.bytes, png_bytes);
}

#[test]
fn demo_glass_card_has_transparent_corners_drop_shadow_and_premultiplied_alpha() {
    let layout = DemoWindowLayout::new(320, 220);
    let buf = render_demo_glass_bgra(&layout, 0.0);
    let w = layout.surface_width as usize;
    let h = layout.surface_height as usize;
    assert_eq!(buf.len(), w * h * 4);

    // Far top-left exterior pixel (0, 0) must be fully transparent (A == 0).
    assert_eq!(buf[3], 0);

    // Every pixel must obey premultiplied alpha invariant: B,G,R <= A.
    let mut shadow_fringe_pixels = 0usize;
    let mut interior_translucent_pixels = 0usize;
    for px in buf.chunks_exact(4) {
        let (b, g, r, a) = (px[0], px[1], px[2], px[3]);
        assert!(b <= a && g <= a && r <= a, "non-premultiplied pixel ({b},{g},{r},{a})");
        if b == 0 && g == 0 && r == 0 && a > 0 && a < 200 {
            shadow_fringe_pixels += 1;
        }
        if a > 120 && a < 250 {
            interior_translucent_pixels += 1;
        }
    }
    assert!(shadow_fringe_pixels > 200, "expected soft drop-shadow fringe pixels");
    assert!(interior_translucent_pixels > 10_000, "expected translucent glass body pixels");
}


#[test]
fn vk_cookie_prefix_salted_and_enoent_retries_once_with_dmabuf_fd() {
    let (wl_a, wl_b) = test_socketpair().unwrap();
    let srv_t = thread::spawn(move || {
        let mut srv = MockCompositor::new(wl_b);
        for _ in 0..30 {
            srv.step_all();
            thread::sleep(Duration::from_millis(5));
        }
    });
    let wl = SeamlessWaylandClient::from_connection(WlConnection::from_fd(wl_a), None, true)
        .unwrap();
    assert_ne!(
        wl.cookie_prefix() >> 32,
        0,
        "cookie prefix must carry a non-zero per-session high 32-bit salt"
    );
    drop(wl);
    srv_t.join().unwrap();

    // Test VkSeamlessClient::blit_iosurface_with_retry on -ENOENT cache eviction.
    let mut fds = [-1 as RawFd; 2];
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_SEQPACKET;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_DGRAM;
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, sock_type, 0, fds.as_mut_ptr()) },
        0
    );
    let client_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let server_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    let worker = thread::spawn(move || {
        // Call 1: cached (0 FD) -> reply -ENOENT with src_width > 0 (LRU miss).
        // Call 2: retry (1 FD) -> reply status = 0.
        for (attempt, expect_fd) in [(0usize, false), (1usize, true)] {
            let mut req_buf = [0u8; VK_SEAMLESS_REQ_SIZE];
            let mut iov = libc::iovec {
                iov_base: req_buf.as_mut_ptr().cast(),
                iov_len: req_buf.len(),
            };
            #[repr(C)]
            union CmsgBuf {
                buf: [u8; 64],
                _align: libc::cmsghdr,
            }
            let mut cmsg_buf = CmsgBuf { buf: [0u8; 64] };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast() };
            msg.msg_controllen = 64 as _;
            let n = unsafe { libc::recvmsg(server_fd.as_raw_fd(), &mut msg, 0) };
            assert_eq!(n as usize, VK_SEAMLESS_REQ_SIZE);

            let mut got_fd = None;
            unsafe {
                let cm = libc::CMSG_FIRSTHDR(&msg);
                if !cm.is_null() && (*cm).cmsg_type == libc::SCM_RIGHTS {
                    let mut rfd: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        libc::CMSG_DATA(cm),
                        (&mut rfd as *mut RawFd).cast::<u8>(),
                        std::mem::size_of::<RawFd>(),
                    );
                    got_fd = Some(OwnedFd::from_raw_fd(rfd));
                }
            }
            assert_eq!(got_fd.is_some(), expect_fd);
            drop(got_fd);

            let req = VkSeamlessRequest::decode(&req_buf).unwrap();
            let resp = VkSeamlessResponse {
                magic: VK_SEAMLESS_MAGIC,
                version: VK_SEAMLESS_VERSION,
                op: req.op,
                seq: req.seq,
                status: if attempt == 0 { -libc::ENOENT } else { 0 },
                src_width: 640,
                src_height: 480,
                blit_us: 150,
                flags: 0,
            };
            let bytes = resp.encode();
            assert_eq!(
                unsafe {
                    libc::send(
                        server_fd.as_raw_fd(),
                        bytes.as_ptr().cast(),
                        bytes.len(),
                        0,
                    )
                } as usize,
                VK_SEAMLESS_RESP_SIZE
            );
        }
    });

    let mut vk = VkSeamlessClient::from_fd(client_fd);
    let dmabuf_fd = make_temp_fd(b"bo");
    let mut vk_registered = true;
    let (resp, _sync) = vk
        .blit_iosurface_with_retry(
            [1u8; 16],
            0xABCD_0000_0000_0001,
            640,
            480,
            2560,
            DRM_FORMAT_ARGB8888,
            DRM_FORMAT_MOD_LINEAR,
            None,
            dmabuf_fd.as_raw_fd(),
            &mut vk_registered,
        )
        .unwrap();
    assert_eq!(resp.status, 0);
    assert!(vk_registered);
    worker.join().unwrap();
}


#[test]
fn gbm_stride_cap_and_vk_evict_transport_error_propagation() {
    // Exact 256 MiB (8192 * 32768) passes; padded stride exceeding 256 MiB fails.
    assert!(validate_gbm_stride_bytes(8192, 8192, 32768).is_ok());
    assert!(validate_gbm_stride_bytes(8192, 8192, 33024).is_err());
    assert!(validate_gbm_stride_bytes(640, 480, 2000).is_err());

    // evict_dmabuf must return Err on worker timeout/disconnect (not silently succeed).
    let mut fds = [-1 as RawFd; 2];
    #[cfg(target_os = "linux")]
    let sock_ty = libc::SOCK_SEQPACKET;
    #[cfg(not(target_os = "linux"))]
    let sock_ty = libc::SOCK_DGRAM;
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, sock_ty, 0, fds.as_mut_ptr()) },
        0
    );
    let mut vk = VkSeamlessClient::from_fd(unsafe { OwnedFd::from_raw_fd(fds[0]) });
    let _silent_peer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    vk.set_io_timeout(Duration::from_millis(50));
    assert!(vk.evict_dmabuf(0x1111_0000_0000_0001).is_err());
}

