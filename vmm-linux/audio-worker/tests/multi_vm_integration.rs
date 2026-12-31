#![allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]

//! End-to-end multi-VM integration tests for `kido-audio-worker` over real `AF_UNIX`
//! (`SOCK_SEQPACKET` + `SCM_RIGHTS` sealed `memfd` on Linux) and control sockets.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kido_audio_ipc::protocol::{
    AudioIpcMsg, MicPolicy, SampleFormat, StreamCtrlOp, StreamDirection, IPC_PACKET_SIZE, MSG_BYE,
    MSG_HELLO_RESP, MSG_OPEN_STREAM_RESP, MSG_REBIND_RESP, MSG_STREAM_CTRL_RESP, STATUS_BAD_MSG,
    STATUS_MIC_BUSY, STATUS_NO_STREAM, STATUS_OK, STATUS_STALE_GENERATION,
};
use kido_audio_ipc::ring::{ExpectedRingMeta, RingConsumer, RingProducer, WakeupFd};
use kido_audio_ipc::transport::{default_runtime_dir, ensure_private_socket_dir, AudioIpcConn};

use kido_audio_worker::control::send_control_command;
use kido_audio_worker::host::alsa::AlsaHostBackend;
use kido_audio_worker::host::null::NullHostBackend;
use kido_audio_worker::host::pipewire::{
    build_pipewire_stream_properties, detect_active_sound_server, probe_libpipewire,
};
use kido_audio_worker::host::{HostAudioBackend, HostInputSource, HostOutputSink};
use kido_audio_worker::wav::encode_s16_wav;
use kido_audio_worker::{AudioWorkerServer, HostAudioSourceInfo};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_rt_path(subdir: &str, prefix: &str, ext: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = ensure_private_socket_dir(&default_runtime_dir().unwrap().join(subdir)).unwrap();
    dir.join(format!("e2e-{prefix}-{}-{n}.{ext}", std::process::id()))
}

fn rpc(conn: &AudioIpcConn, msg: &AudioIpcMsg) -> (AudioIpcMsg, Vec<std::os::unix::io::OwnedFd>) {
    conn.send_packet(&msg.encode().unwrap(), &[]).unwrap();
    let mut buf = [0u8; IPC_PACKET_SIZE];
    let fds = conn.recv_packet(&mut buf).unwrap();
    (AudioIpcMsg::decode(&buf).unwrap(), fds)
}

#[test]
fn end_to_end_multi_vm_mix_fanout_exclusive_wav_injection_and_session_security() {
    let ipc_sock = unique_rt_path("ipc", "main", "sock");
    let ctl_sock = unique_rt_path("ctl", "main", "ctl");
    let wav_path = unique_rt_path("ctl", "inject", "wav");

    let rec_out = Arc::new(Mutex::new(Vec::<f32>::new()));
    let shared_mic = Arc::new(Mutex::new(VecDeque::<f32>::new()));
    let excl_mics = Arc::new(Mutex::new(HashMap::<String, VecDeque<f32>>::new()));
    let sources = vec![
        HostAudioSourceInfo {
            id: "usb-mic-alpha".to_string(),
            name: "USB Mic Alpha".to_string(),
            backend: "null".to_string(),
            is_default: true,
        },
        HostAudioSourceInfo {
            id: "usb-mic-beta".to_string(),
            name: "USB Mic Beta".to_string(),
            backend: "null".to_string(),
            is_default: false,
        },
    ];
    let backend = Arc::new(NullHostBackend::with_test_hooks(
        Arc::clone(&rec_out),
        Arc::clone(&shared_mic),
        sources,
        Arc::clone(&excl_mics),
    ));

    let server =
        AudioWorkerServer::start_with_backend(ipc_sock.clone(), ctl_sock.clone(), backend).unwrap();

    // Starting a second server on the same active socket must fail without disrupting server 1.
    assert!(AudioWorkerServer::start_with_backend(
        ipc_sock.clone(),
        ctl_sock.clone(),
        Arc::new(NullHostBackend::default()),
    )
    .is_err());

    // Connect VM-1 and VM-2 over real AF_UNIX sockets (SOCK_SEQPACKET on Linux).
    let c1 = AudioIpcConn::connect(&ipc_sock, Some(Duration::from_secs(2))).unwrap();
    let c2 = AudioIpcConn::connect(&ipc_sock, Some(Duration::from_secs(2))).unwrap();

    let (h1, _) = rpc(
        &c1,
        &AudioIpcMsg::hello_req("vm-mac-1", 0, &MicPolicy::Share).unwrap(),
    );
    assert_eq!(h1.msg_type, MSG_HELLO_RESP);
    assert_eq!(h1.status, STATUS_OK);
    let g1 = h1.generation;
    assert_eq!(g1, 1);

    let (h2, _) = rpc(
        &c2,
        &AudioIpcMsg::hello_req("vm-mac-2", 0, &MicPolicy::Share).unwrap(),
    );
    assert_eq!(h2.msg_type, MSG_HELLO_RESP);
    assert_eq!(h2.status, STATUS_OK);
    let g2 = h2.generation;
    assert_eq!(g2, 1);

    // Cross-VM session hijack attempt (c1 sending vm-mac-2) must be rejected.
    let (hijack, _) = rpc(
        &c1,
        &AudioIpcMsg::stream_ctrl("vm-mac-2", g2, 1, StreamDirection::Playback, StreamCtrlOp::Stop)
            .unwrap(),
    );
    assert_eq!(hijack.status, STATUS_STALE_GENERATION);

    // Start before opening any stream must return STATUS_NO_STREAM.
    let (no_stream, _) = rpc(
        &c1,
        &AudioIpcMsg::stream_ctrl("vm-mac-1", g1, 1, StreamDirection::Playback, StreamCtrlOp::Start)
            .unwrap(),
    );
    assert_eq!(no_stream.status, STATUS_NO_STREAM);

    // Open playback + capture streams (receive sealed memfd + validated wakeup via SCM_RIGHTS).
    let (p1_resp, mut p1_fds) = rpc(
        &c1,
        &AudioIpcMsg::open_stream_req(
            "vm-mac-1",
            g1,
            StreamDirection::Playback,
            48_000,
            2,
            SampleFormat::F32Le,
            16_384,
            1_920,
            0,
        )
        .unwrap(),
    );
    assert_eq!(p1_resp.msg_type, MSG_OPEN_STREAM_RESP);
    assert_eq!(p1_resp.status, STATUS_OK);
    assert!(p1_resp.stream_id > 0);
    assert_eq!(p1_fds.len(), 2);
    let _p1_wake = WakeupFd::from_received_fd(p1_fds.pop().unwrap()).unwrap();
    let mut p1_ring = RingProducer::from_received_fd(
        &p1_fds[0],
        ExpectedRingMeta {
            direction: StreamDirection::Playback,
            sample_rate: 48_000,
            channels: 2,
            format: SampleFormat::F32Le,
            generation: g1,
            capacity: 16_384,
        },
    )
    .unwrap();

    // Stale stream_id on STREAM_CTRL cannot close or stop p1.
    let (bad_sid, _) = rpc(
        &c1,
        &AudioIpcMsg::stream_ctrl(
            "vm-mac-1",
            g1,
            p1_resp.stream_id + 999,
            StreamDirection::Playback,
            StreamCtrlOp::Close,
        )
        .unwrap(),
    );
    assert_eq!(bad_sid.status, STATUS_STALE_GENERATION);

    let (p2_resp, p2_fds) = rpc(
        &c2,
        &AudioIpcMsg::open_stream_req(
            "vm-mac-2",
            g2,
            StreamDirection::Playback,
            48_000,
            2,
            SampleFormat::F32Le,
            16_384,
            1_920,
            0,
        )
        .unwrap(),
    );
    assert_eq!(p2_resp.status, STATUS_OK);
    let mut p2_ring = RingProducer::from_received_fd(
        &p2_fds[0],
        ExpectedRingMeta {
            direction: StreamDirection::Playback,
            sample_rate: 48_000,
            channels: 2,
            format: SampleFormat::F32Le,
            generation: g2,
            capacity: 16_384,
        },
    )
    .unwrap();

    let (m1_resp, m1_fds) = rpc(
        &c1,
        &AudioIpcMsg::open_stream_req(
            "vm-mac-1",
            g1,
            StreamDirection::Capture,
            48_000,
            2,
            SampleFormat::S16Le,
            16_384,
            1_920,
            0,
        )
        .unwrap(),
    );
    assert_eq!(m1_resp.status, STATUS_OK);
    let mut m1_ring = RingConsumer::from_received_fd(
        &m1_fds[0],
        ExpectedRingMeta {
            direction: StreamDirection::Capture,
            sample_rate: 48_000,
            channels: 2,
            format: SampleFormat::S16Le,
            generation: g1,
            capacity: 16_384,
        },
    )
    .unwrap();

    let (m2_resp, m2_fds) = rpc(
        &c2,
        &AudioIpcMsg::open_stream_req(
            "vm-mac-2",
            g2,
            StreamDirection::Capture,
            48_000,
            2,
            SampleFormat::S16Le,
            16_384,
            1_920,
            0,
        )
        .unwrap(),
    );
    assert_eq!(m2_resp.status, STATUS_OK);
    let mut m2_ring = RingConsumer::from_received_fd(
        &m2_fds[0],
        ExpectedRingMeta {
            direction: StreamDirection::Capture,
            sample_rate: 48_000,
            channels: 2,
            format: SampleFormat::S16Le,
            generation: g2,
            capacity: 16_384,
        },
    )
    .unwrap();

    // Start all 4 streams using their exact server-assigned stream_ids.
    for (c, id, gen, sid, dir) in [
        (&c1, "vm-mac-1", g1, p1_resp.stream_id, StreamDirection::Playback),
        (&c1, "vm-mac-1", g1, m1_resp.stream_id, StreamDirection::Capture),
        (&c2, "vm-mac-2", g2, p2_resp.stream_id, StreamDirection::Playback),
        (&c2, "vm-mac-2", g2, m2_resp.stream_id, StreamDirection::Capture),
    ] {
        let (r, _) = rpc(c, &AudioIpcMsg::stream_ctrl(id, gen, sid, dir, StreamCtrlOp::Start).unwrap());
        assert_eq!(r.msg_type, MSG_STREAM_CTRL_RESP);
        assert_eq!(r.status, STATUS_OK);
    }

    // Verify control socket `list-vms`, `list-sources`, `set-gain`, `mute-out`.
    let vms_out = send_control_command(&ctl_sock, "list-vms").unwrap();
    assert!(vms_out.contains("vm=vm-mac-1 gen=1"));
    assert!(vms_out.contains("vm=vm-mac-2 gen=1"));

    let src_out = send_control_command(&ctl_sock, "list-sources").unwrap();
    assert!(src_out.contains("id=usb-mic-alpha"));
    assert!(src_out.contains("id=usb-mic-beta"));

    // Oversized control request (> 4096 bytes) is rejected cleanly without crashing worker.
    {
        let mut raw_ctl = UnixStream::connect(&ctl_sock).unwrap();
        let big = "a".repeat(8192) + "\n";
        let _ = raw_ctl.write_all(big.as_bytes());
        let _ = raw_ctl.shutdown(std::net::Shutdown::Write);
        let mut resp = String::new();
        BufReader::new(raw_ctl).read_line(&mut resp).unwrap();
        assert!(resp.starts_with("ERR"), "expected ERR, got {resp}");
    }

    send_control_command(&ctl_sock, "set-gain vm-mac-1 0.5").unwrap();
    send_control_command(&ctl_sock, "mute-out vm-mac-2 off").unwrap();

    // 1. Multi-VM playback mixing over real rings (vm-1 @ 0.4 * 0.5 = 0.2, vm-2 @ 0.3 = 0.5 total).
    let pcm1: Vec<u8> = (0..960).flat_map(|_| 0.4f32.to_le_bytes()).collect();
    let pcm2: Vec<u8> = (0..960).flat_map(|_| 0.3f32.to_le_bytes()).collect();
    rec_out.lock().unwrap().clear();
    assert_eq!(p1_ring.write_bytes(&pcm1, 8), pcm1.len());
    assert_eq!(p2_ring.write_bytes(&pcm2, 8), pcm2.len());

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut saw_mixed = false;
    while Instant::now() < deadline {
        let samples = rec_out.lock().unwrap();
        if samples.iter().any(|&s| (s - 0.5).abs() < 1e-3) {
            saw_mixed = true;
            break;
        }
        drop(samples);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_mixed, "expected mixed 0.50 sample from vm-mac-1 + vm-mac-2");

    // 2. Live WAV `inject all` fans out identical non-zero PCM to BOTH VMs!
    let tone: Vec<i16> = (0..960 * 4).map(|_| 12_000i16).collect();
    std::fs::write(&wav_path, encode_s16_wav(48_000, 2, &tone)).unwrap();
    let inj_out =
        send_control_command(&ctl_sock, &format!("inject all {}", wav_path.display())).unwrap();
    assert!(inj_out.contains("injected target=all frames_48k=1920"));

    let deadline2 = Instant::now() + Duration::from_secs(2);
    let mut vm1_saw_tone = false;
    let mut vm2_saw_tone = false;
    let mut buf = vec![0u8; 1920];
    while Instant::now() < deadline2 && (!vm1_saw_tone || !vm2_saw_tone) {
        let n1 = m1_ring.read_bytes(&mut buf, 4);
        if n1 >= 4 {
            for ch in buf[..n1].chunks_exact(2) {
                let v = i16::from_le_bytes([ch[0], ch[1]]);
                if (v - 12_000).abs() <= 4 {
                    vm1_saw_tone = true;
                    break;
                }
            }
        }
        let n2 = m2_ring.read_bytes(&mut buf, 4);
        if n2 >= 4 {
            for ch in buf[..n2].chunks_exact(2) {
                let v = i16::from_le_bytes([ch[0], ch[1]]);
                if (v - 12_000).abs() <= 4 {
                    vm2_saw_tone = true;
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(vm1_saw_tone, "vm-mac-1 did not receive broadcast injected WAV");
    assert!(vm2_saw_tone, "vm-mac-2 did not receive broadcast injected WAV");

    // 3. Exclusive mic pinning conflict via control socket AND handshake.
    send_control_command(&ctl_sock, "set-mic vm-mac-1 exclusive:usb-mic-alpha").unwrap();
    let conflict = send_control_command(&ctl_sock, "set-mic vm-mac-2 exclusive:usb-mic-alpha");
    assert!(conflict.is_err(), "second VM must not hijack exclusive mic");

    let c3 = AudioIpcConn::connect(&ipc_sock, Some(Duration::from_secs(2))).unwrap();
    let (h3, _) = rpc(
        &c3,
        &AudioIpcMsg::hello_req(
            "vm-mac-3",
            0,
            &MicPolicy::Exclusive("usb-mic-alpha".to_string()),
        )
        .unwrap(),
    );
    assert_eq!(h3.status, STATUS_MIC_BUSY);

    // 4. Generation fencing on rebind and operator override preservation.
    let (stale_rebind, _) = rpc(
        &c1,
        &AudioIpcMsg::rebind_req("vm-mac-1", g1, g1, &MicPolicy::Share).unwrap(),
    );
    assert_eq!(stale_rebind.status, STATUS_STALE_GENERATION);

    let (ok_rebind, _) = rpc(
        &c1,
        &AudioIpcMsg::rebind_req("vm-mac-1", g1, g1 + 1, &MicPolicy::Share).unwrap(),
    );
    assert_eq!(ok_rebind.msg_type, MSG_REBIND_RESP);
    assert_eq!(ok_rebind.status, STATUS_OK);
    assert_eq!(ok_rebind.generation, 2);
    assert!(p1_ring.is_peer_closed());
    assert!(m1_ring.is_peer_closed());

    // Because operator explicitly set vm-mac-1 to exclusive:usb-mic-alpha, rebind preserved it.
    // Releasing vm-mac-1 via operator `set-mic vm-mac-1 share` allows vm-mac-2 to claim it.
    assert!(send_control_command(&ctl_sock, "set-mic vm-mac-2 exclusive:usb-mic-alpha").is_err());
    send_control_command(&ctl_sock, "set-mic vm-mac-1 share").unwrap();
    send_control_command(&ctl_sock, "set-mic vm-mac-2 exclusive:usb-mic-alpha").unwrap();

    // Duplicate HELLO on already-authenticated c1 must be rejected with STATUS_BAD_MSG.
    let (dup_hello, _) = rpc(
        &c1,
        &AudioIpcMsg::hello_req("vm-other", 0, &MicPolicy::Share).unwrap(),
    );
    assert_eq!(dup_hello.status, STATUS_BAD_MSG);

    let bye = AudioIpcMsg {
        msg_type: MSG_BYE,
        generation: 2,
        vm_id: "vm-mac-1".to_string(),
        ..AudioIpcMsg::default()
    };
    let _ = c1.send_packet(&bye.encode().unwrap(), &[]);
    let status_out = send_control_command(&ctl_sock, "status").unwrap();
    assert!(status_out.contains("backend=null"));

    server.shutdown();
    let _ = std::fs::remove_file(&wav_path);
}

#[test]
fn pipewire_property_and_host_backend_probe_smoke() {
    let props =
        build_pipewire_stream_properties("kido-vm1-mic", Some("alsa_input.usb-001")).unwrap();
    assert!(props.contains("target.object = \"alsa_input.usb-001\""));
    assert!(props.contains("node.dont-fallback = true"));

    let _pw_lib = probe_libpipewire();
    let active_srv = detect_active_sound_server();
    if active_srv.is_some() {
        assert!(
            AlsaHostBackend::try_new(false).is_err(),
            "ALSA backend must refuse exclusive open when {active_srv:?} is active"
        );
    }
}

#[test]
fn hello_and_rebind_refresh_sources_off_lock_and_reject_unresolved_numeric_serial() {
    use std::sync::atomic::AtomicUsize;

    struct SerialAliasBackend {
        list_calls: AtomicUsize,
        known_serials: Mutex<HashMap<String, String>>,
    }

    impl HostAudioBackend for SerialAliasBackend {
        fn name(&self) -> &'static str {
            "serial-mock"
        }

        fn canonicalize_source_id(&self, target: &str) -> Result<String, String> {
            let map = self.known_serials.lock().unwrap();
            if let Some(canon) = map.get(target) {
                return Ok(canon.clone());
            }
            if !target.is_empty() && target.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("unresolved numeric source serial '{target}'"));
            }
            Ok(target.to_string())
        }

        fn list_sources(&self) -> Vec<HostAudioSourceInfo> {
            let n = self.list_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let mut map = self.known_serials.lock().unwrap();
            map.insert("1043".to_string(), "alsa_input.usb-mic-1043".to_string());
            if n >= 2 {
                map.insert("2044".to_string(), "alsa_input.usb-mic-2044".to_string());
            }
            Vec::new()
        }

        fn open_output(&self) -> Result<Box<dyn HostOutputSink>, String> {
            NullHostBackend::default().open_output()
        }

        fn open_exclusive_input(&self, target: &str) -> Result<Box<dyn HostInputSource>, String> {
            NullHostBackend::default().open_exclusive_input(target)
        }

        fn open_shared_input(
            &self,
            excluded_targets: &[String],
        ) -> Result<Box<dyn HostInputSource>, String> {
            NullHostBackend::default().open_shared_input(excluded_targets)
        }
    }

    let ipc_sock = unique_rt_path("ipc", "serial", "sock");
    let ctl_sock = unique_rt_path("ctl", "serial", "ctl");
    let backend = Arc::new(SerialAliasBackend {
        list_calls: AtomicUsize::new(0),
        known_serials: Mutex::new(HashMap::new()),
    });
    let server = AudioWorkerServer::start_with_backend(
        ipc_sock.clone(),
        ctl_sock.clone(),
        Arc::clone(&backend) as Arc<dyn HostAudioBackend>,
    )
    .unwrap();

    // Unresolved numeric serial on HELLO fails closed with STATUS_BAD_MSG after refreshing sources.
    let c_bad = AudioIpcConn::connect(&ipc_sock, Some(Duration::from_secs(2))).unwrap();
    let (h_bad, _) = rpc(
        &c_bad,
        &AudioIpcMsg::hello_req("vm-bad", 0, &MicPolicy::Exclusive("9999".to_string())).unwrap(),
    );
    assert_eq!(h_bad.status, STATUS_BAD_MSG);
    assert_eq!(backend.list_calls.load(Ordering::SeqCst), 1);

    // Valid numeric serial on HELLO resolves to canonical node.name; second VM cannot claim
    // the same mic by its canonical name.
    let c1 = AudioIpcConn::connect(&ipc_sock, Some(Duration::from_secs(2))).unwrap();
    let (h1, _) = rpc(
        &c1,
        &AudioIpcMsg::hello_req("vm-1", 0, &MicPolicy::Exclusive("1043".to_string())).unwrap(),
    );
    assert_eq!(h1.status, STATUS_OK);
    let c2 = AudioIpcConn::connect(&ipc_sock, Some(Duration::from_secs(2))).unwrap();
    let (h2, _) = rpc(
        &c2,
        &AudioIpcMsg::hello_req(
            "vm-2",
            0,
            &MicPolicy::Exclusive("alsa_input.usb-mic-1043".to_string()),
        )
        .unwrap(),
    );
    assert_eq!(h2.status, STATUS_MIC_BUSY);

    // REBIND with a newly hot-plugged numeric serial refreshes sources and resolves cleanly;
    // REBIND with an unknown numeric serial fails closed.
    let calls_before_rebind = backend.list_calls.load(Ordering::SeqCst);
    let (rb_bad, _) = rpc(
        &c1,
        &AudioIpcMsg::rebind_req(
            "vm-1",
            h1.generation,
            h1.generation + 1,
            &MicPolicy::Exclusive("8888".to_string()),
        )
        .unwrap(),
    );
    assert_eq!(rb_bad.status, STATUS_BAD_MSG);
    assert!(backend.list_calls.load(Ordering::SeqCst) > calls_before_rebind);

    let (rb_ok, _) = rpc(
        &c1,
        &AudioIpcMsg::rebind_req(
            "vm-1",
            h1.generation,
            h1.generation + 1,
            &MicPolicy::Exclusive("2044".to_string()),
        )
        .unwrap(),
    );
    assert_eq!(rb_ok.status, STATUS_OK);

    server.shutdown();
}
