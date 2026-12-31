use super::*;
use super::guest_dma::*;
use super::kmst::*;
use super::launch::*;
use super::proto::*;
use super::resolve::*;
use super::worker::*;

const WORKER_MANIFEST_SUBDIR: &str = "metal-workers.d";

fn default_manifest_dirs_from(xdg_config_home: Option<&str>, home: Option<&str>) -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(4);
    if let Some(xdg) = xdg_config_home.filter(|s| !s.is_empty() && Path::new(s).is_absolute()) {
        dirs.push(PathBuf::from(xdg).join("kido").join(WORKER_MANIFEST_SUBDIR));
    } else if let Some(h) = home.filter(|s| !s.is_empty() && Path::new(s).is_absolute()) {
        dirs.push(
            PathBuf::from(h)
                .join(".config")
                .join("kido")
                .join(WORKER_MANIFEST_SUBDIR),
        );
    }
    dirs.push(PathBuf::from(WORKER_DIR_ETC));
    dirs.push(PathBuf::from(WORKER_DIR_LOCAL));
    dirs.push(PathBuf::from(WORKER_DIR_USR));
    dirs
}

fn discover_manifest_candidates(dirs: &[PathBuf]) -> Vec<MetalWorkerManifest> {
    let mut by_name: HashMap<String, MetalWorkerManifest> = HashMap::new();
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut json_paths: Vec<PathBuf> = rd
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_str().is_some_and(|s| s.ends_with(".json")))
            .map(|e| e.path())
            .collect();
        json_paths.sort();

        for path in json_paths {
            match load_manifest_file(&path) {
                Ok(manifest) => {
                    by_name.entry(manifest.name.clone()).or_insert(manifest);
                }
                Err(err) => {
                    eprintln!(
                        "kido-vmm: skipping invalid metal worker manifest '{}': {err}",
                        path.display()
                    );
                }
            }
        }
    }

    let mut candidates: Vec<MetalWorkerManifest> = by_name.into_values().collect();
    candidates.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.name.cmp(&b.name))
    });
    candidates
}

struct WorkerResolveEnv<'a> {
    explicit: Option<(&'static str, &'a Path)>,
    env_metal_worker: Option<&'a str>,
    env_vk_worker: Option<&'a str>,
    manifest_dirs: &'a [PathBuf],
    fallback_dirs: &'a [PathBuf],
    probe_timeout: Duration,
}

fn resolve_metal_worker_with_env(env: &WorkerResolveEnv<'_>) -> Result<WorkerSelection, String> {
    if let Some((flag, p)) = env.explicit {
        if is_executable_file(p) {
            return Ok(WorkerSelection::Explicit {
                path: p.to_path_buf(),
                source: flag,
            });
        }
        return Err(format!("{flag} '{}' is not an executable file", p.display()));
    }
    if let Some(env_p) = env.env_metal_worker.filter(|s| !s.is_empty()) {
        let p = PathBuf::from(env_p);
        if is_executable_file(&p) {
            return Ok(WorkerSelection::Explicit {
                path: p,
                source: "KIDO_METAL_WORKER",
            });
        }
        return Err(format!(
            "KIDO_METAL_WORKER '{}' is not an executable file",
            p.display()
        ));
    }
    if let Some(env_p) = env.env_vk_worker.filter(|s| !s.is_empty()) {
        let p = PathBuf::from(env_p);
        if is_executable_file(&p) {
            return Ok(WorkerSelection::Explicit {
                path: p,
                source: "KIDO_VK_WORKER",
            });
        }
        return Err(format!(
            "KIDO_VK_WORKER '{}' is not an executable file",
            p.display()
        ));
    }

    for candidate in discover_manifest_candidates(env.manifest_dirs) {
        match probe_worker_with_timeout(&candidate.exec, env.probe_timeout) {
            ProbeOutcome::Ready => {
                return Ok(WorkerSelection::Plugin(candidate));
            }
            ProbeOutcome::TimedOut | ProbeOutcome::SpawnError(_) | ProbeOutcome::NotAvailable => {}
        }
    }

    for dir in env.fallback_dirs {
        let c = dir.join("kido-vk-worker");
        if is_executable_file(&c) {
            return Ok(WorkerSelection::DefaultFallback(c));
        }
    }

    Err(
        "no usable Metal GPU worker found (install a worker manifest in metal-workers.d, \
         install kido-vk-worker next to kido-vmm or in PATH, set KIDO_METAL_WORKER, \
         or pass --gpu-worker)"
            .to_string(),
    )
}

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::memory::GuestMemory;
use crate::virtio::pci::VirtioPciDevice;
use crate::virtio::VirtioDevice;


#[test]
fn device_config_builds_from_worker_info() {
    let mut info = [0u8; KMTL_DEV_INFO_LEN];
    info[0..13].copy_from_slice(b"Mali-G610 MC4");
    info[128..136].copy_from_slice(&0x1234_5678u64.to_le_bytes());
    info[136..144].copy_from_slice(&(1u64 << 30).to_le_bytes());
    info[144..152].copy_from_slice(&(1u64 << 30).to_le_bytes());
    info[168..172].copy_from_slice(&1024u32.to_le_bytes());
    info[172..176].copy_from_slice(&1024u32.to_le_bytes());
    info[176..180].copy_from_slice(&64u32.to_le_bytes());
    info[180..184].copy_from_slice(&32768u32.to_le_bytes());
    info[184..188].copy_from_slice(&4096u32.to_le_bytes());
    info[188..192].copy_from_slice(&1u32.to_le_bytes());

    let shm = 512 * 1024 * 1024u64;
    let cfg = make_device_config_from_info(&info, shm).unwrap();
    assert_eq!(read_u32_le(&cfg, 0), KMTL_MAGIC);
    assert_eq!(read_u32_le(&cfg, 4), KMTL_PROTO_VERSION);
    assert_eq!(read_u32_le(&cfg, 8), 16384);
    assert_eq!(read_u32_le(&cfg, 12), 1);
    assert_eq!(read_u64_le(&cfg, 16), shm);
    assert_eq!(read_u64_le(&cfg, 24), shm);
    assert_eq!(read_u64_le(&cfg, 32), shm);
    assert_eq!(read_u32_le(&cfg, 40), 1024);
    assert_eq!(read_u32_le(&cfg, 52), 32768);
    assert_eq!(read_u64_le(&cfg, 56), 0x1234_5678);

    // Verify KMTL_FEAT_DMA_COHERENT propagates through device config flags.
    info[188..192].copy_from_slice(&(1u32 | KMTL_FEAT_DMA_COHERENT).to_le_bytes());
    let cfg_coh = make_device_config_from_info(&info, shm).unwrap();
    assert_ne!(read_u32_le(&cfg_coh, 12) & KMTL_FEAT_DMA_COHERENT, 0);
}

#[test]
fn rpc_framing_roundtrips_over_unix_socketpair() {
    let (mut a, mut b) = UnixStream::pair().unwrap();
    let t = thread::spawn(move || {
        let mut hdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
        b.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[0], KMTL_FRAME_GUEST_RPC);
        let in_len = u32::from_le_bytes(hdr[41..45].try_into().unwrap()) as usize;
        let mut payload = vec![0u8; in_len];
        b.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"hello");

        let mut resp = [0u8; KMTL_RESP_HDR_LEN];
        resp[0..4].copy_from_slice(&0i32.to_le_bytes());
        resp[4..8].copy_from_slice(&5u32.to_le_bytes());
        resp[8..16].copy_from_slice(&42u64.to_le_bytes());
        b.write_all(&resp).unwrap();
        b.write_all(b"world").unwrap();
    });

    let mut req = [0u8; KMTL_REQ_HDR_LEN];
    req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
    req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
    req[8..12].copy_from_slice(&1u32.to_le_bytes());
    let (resp, extra) = exchange_frame(&mut a, KMTL_FRAME_GUEST_RPC, &req, b"hello", 64).unwrap();
    assert_eq!(read_u64_le(&resp, 8), 42);
    assert_eq!(&extra, b"world");
    t.join().unwrap();
}

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kido-metal-plugin-test-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_script(path: &Path, body: &str, mode: u32) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn write_manifest(path: &Path, body: &str, mode: u32) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn json_escape_path(p: &Path) -> String {
    p.to_str()
        .unwrap()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[test]
fn default_manifest_dirs_follow_xdg_and_system_precedence() {
    let with_xdg = default_manifest_dirs_from(Some("/custom/xdg"), Some("/opt/test-home"));
    assert_eq!(
        with_xdg,
        vec![
            PathBuf::from("/custom/xdg/kido/metal-workers.d"),
            PathBuf::from("/etc/kido/metal-workers.d"),
            PathBuf::from("/usr/local/share/kido/metal-workers.d"),
            PathBuf::from("/usr/share/kido/metal-workers.d"),
        ]
    );

    let with_home = default_manifest_dirs_from(None, Some("/opt/test-home"));
    assert_eq!(
        with_home,
        vec![
            PathBuf::from("/opt/test-home/.config/kido/metal-workers.d"),
            PathBuf::from("/etc/kido/metal-workers.d"),
            PathBuf::from("/usr/local/share/kido/metal-workers.d"),
            PathBuf::from("/usr/share/kido/metal-workers.d"),
        ]
    );

    let relative_xdg =
        default_manifest_dirs_from(Some("relative/xdg"), Some("/opt/test-home"));
    assert_eq!(
        relative_xdg[0],
        PathBuf::from("/opt/test-home/.config/kido/metal-workers.d")
    );

    let system_only = default_manifest_dirs_from(None, None);
    assert_eq!(
        system_only,
        vec![
            PathBuf::from("/etc/kido/metal-workers.d"),
            PathBuf::from("/usr/local/share/kido/metal-workers.d"),
            PathBuf::from("/usr/share/kido/metal-workers.d"),
        ]
    );
}

#[test]
fn manifest_json_parsing_and_validation() {
    let ok = parse_manifest_json(
        r#"{
            "api_version": 1,
            "name": "example.native_metal-1",
            "exec": "/usr/libexec/example/metal-worker",
            "priority": 100,
            "description": "forward compatible extra field",
            "meta": {"nested": [true, false, null, 3.14e-2, -42]}
        }"#,
    )
    .unwrap();
    assert_eq!(ok.name, "example.native_metal-1");
    assert_eq!(ok.exec, PathBuf::from("/usr/libexec/example/metal-worker"));
    assert_eq!(ok.priority, 100);

    let default_prio = parse_manifest_json(
        r#"{"api_version": 1, "name": "minimal", "exec": "/bin/true"}"#,
    )
    .unwrap();
    assert_eq!(default_prio.priority, 0);

    let negative_prio = parse_manifest_json(
        r#"{"api_version": 1, "name": "low", "exec": "/bin/true", "priority": -5}"#,
    )
    .unwrap();
    assert_eq!(negative_prio.priority, -5);

    let escaped = parse_manifest_json(
        r#"{"api_version": 1, "name": "esc", "exec": "/usr\/bin\/\u0074rue"}"#,
    )
    .unwrap();
    assert_eq!(escaped.exec, PathBuf::from("/usr/bin/true"));

    let long_name = format!(
        r#"{{"api_version": 1, "name": "{}", "exec": "/bin/true"}}"#,
        "a".repeat(65)
    );
    let bad_cases = [
        "",
        "[]",
        r#"{"api_version": 1, "name": "a", "exec": "/bin/true"} trailing"#,
        r#"{"api_version": 2, "name": "a", "exec": "/bin/true"}"#,
        r#"{"api_version": 0, "name": "a", "exec": "/bin/true"}"#,
        r#"{"name": "a", "exec": "/bin/true"}"#,
        r#"{"api_version": 1, "exec": "/bin/true"}"#,
        r#"{"api_version": 1, "name": "a"}"#,
        r#"{"api_version": 1, "name": "", "exec": "/bin/true"}"#,
        r#"{"api_version": 1, "name": "..", "exec": "/bin/true"}"#,
        r#"{"api_version": 1, "name": "bad/name", "exec": "/bin/true"}"#,
        r#"{"api_version": 1, "name": "bad name", "exec": "/bin/true"}"#,
        r#"{"api_version": 1, "name": "dup", "name": "dup2", "exec": "/bin/true"}"#,
        r#"{"api_version": 1, "name": "f", "exec": "/bin/true", "priority": 1.5}"#,
        r#"{"api_version": 1, "name": "f", "exec": "/bin/true", "priority": 01}"#,
        r#"{"api_version": 1, "name": "nul", "exec": "/bin/\u0000evil"}"#,
        long_name.as_str(),
    ];
    for bad in bad_cases {
        assert!(
            parse_manifest_json(bad).is_err(),
            "expected invalid manifest to fail: {bad}"
        );
    }
}

#[test]
fn explicit_cli_and_env_precedence() {
    let root = TempTestDir::new("precedence");
    let bin_dir = root.path().join("bin");
    let manifests_dir = root.path().join("manifests");
    let fallback_dir = root.path().join("fallback");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&manifests_dir).unwrap();
    std::fs::create_dir_all(&fallback_dir).unwrap();

    let cli_worker = bin_dir.join("cli-worker");
    let env_metal = bin_dir.join("env-metal-worker");
    let env_vk = bin_dir.join("env-vk-worker");
    let plugin_worker = bin_dir.join("plugin-worker");
    let default_vk = fallback_dir.join("kido-vk-worker");
    let non_exec = bin_dir.join("non-exec");

    for p in [&cli_worker, &env_metal, &env_vk, &plugin_worker, &default_vk] {
        write_script(p, "#!/bin/sh\nexit 0\n", 0o755);
    }
    write_script(&non_exec, "#!/bin/sh\nexit 0\n", 0o644);
    write_manifest(
        &manifests_dir.join("10-plugin.json"),
        &format!(
            r#"{{"api_version":1,"name":"plugin","exec":"{}","priority":100}}"#,
            json_escape_path(&plugin_worker)
        ),
        0o644,
    );

    let mdirs = vec![manifests_dir.clone()];
    let fdirs = vec![fallback_dir.clone()];

    // CLI --gpu-worker beats KIDO_METAL_WORKER, KIDO_VK_WORKER, and plugins.
    let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
        explicit: Some(("--gpu-worker", &cli_worker)),
        env_metal_worker: Some(env_metal.to_str().unwrap()),
        env_vk_worker: Some(env_vk.to_str().unwrap()),
        manifest_dirs: &mdirs,
        fallback_dirs: &fdirs,
        probe_timeout: Duration::from_secs(1),
    })
    .unwrap();
    assert_eq!(
        sel,
        WorkerSelection::Explicit {
            path: cli_worker.clone(),
            source: "--gpu-worker",
        }
    );

    // CLI --vk-worker alias works and reports --vk-worker on invalid file.
    let err = resolve_metal_worker_with_env(&WorkerResolveEnv {
        explicit: Some(("--vk-worker", &non_exec)),
        env_metal_worker: Some(env_metal.to_str().unwrap()),
        env_vk_worker: None,
        manifest_dirs: &mdirs,
        fallback_dirs: &fdirs,
        probe_timeout: Duration::from_secs(1),
    })
    .unwrap_err();
    assert!(err.contains("--vk-worker"));

    // KIDO_METAL_WORKER beats KIDO_VK_WORKER and plugins.
    let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
        explicit: None,
        env_metal_worker: Some(env_metal.to_str().unwrap()),
        env_vk_worker: Some(env_vk.to_str().unwrap()),
        manifest_dirs: &mdirs,
        fallback_dirs: &fdirs,
        probe_timeout: Duration::from_secs(1),
    })
    .unwrap();
    assert_eq!(
        sel,
        WorkerSelection::Explicit {
            path: env_metal.clone(),
            source: "KIDO_METAL_WORKER",
        }
    );

    // Empty KIDO_METAL_WORKER falls through to KIDO_VK_WORKER.
    let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
        explicit: None,
        env_metal_worker: Some(""),
        env_vk_worker: Some(env_vk.to_str().unwrap()),
        manifest_dirs: &mdirs,
        fallback_dirs: &fdirs,
        probe_timeout: Duration::from_secs(1),
    })
    .unwrap();
    assert_eq!(
        sel,
        WorkerSelection::Explicit {
            path: env_vk.clone(),
            source: "KIDO_VK_WORKER",
        }
    );

    // Non-executable KIDO_METAL_WORKER fails cleanly without silent fallback.
    let err = resolve_metal_worker_with_env(&WorkerResolveEnv {
        explicit: None,
        env_metal_worker: Some(non_exec.to_str().unwrap()),
        env_vk_worker: Some(env_vk.to_str().unwrap()),
        manifest_dirs: &mdirs,
        fallback_dirs: &fdirs,
        probe_timeout: Duration::from_secs(1),
    })
    .unwrap_err();
    assert!(err.contains("KIDO_METAL_WORKER"));
}

#[test]
fn manifest_discovery_overrides_sorts_and_hardens_security() {
    let root = TempTestDir::new("discovery");
    let bin_dir = root.path().join("bin");
    let high_dir = root.path().join("etc");
    let low_dir = root.path().join("usr_share");
    let unsticky_dir = root.path().join("unsticky");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&high_dir).unwrap();
    std::fs::create_dir_all(&low_dir).unwrap();
    std::fs::create_dir_all(&unsticky_dir).unwrap();
    std::fs::set_permissions(&unsticky_dir, std::fs::Permissions::from_mode(0o777)).unwrap();

    let worker_override = bin_dir.join("worker-override");
    let worker_orig = bin_dir.join("worker-orig");
    let worker_alpha = bin_dir.join("worker-alpha");
    let worker_beta = bin_dir.join("worker-beta");
    let worker_non_exec = bin_dir.join("worker-non-exec");
    let worker_world_writable = bin_dir.join("worker-world-writable");
    let worker_in_unsticky = unsticky_dir.join("worker-unsticky");
    let exec_subdir = bin_dir.join("exec-is-dir");
    std::fs::create_dir_all(&exec_subdir).unwrap();

    for p in [
        &worker_override,
        &worker_orig,
        &worker_alpha,
        &worker_beta,
        &worker_in_unsticky,
    ] {
        write_script(p, "#!/bin/sh\nexit 0\n", 0o755);
    }
    write_script(&worker_non_exec, "#!/bin/sh\nexit 0\n", 0o644);
    write_script(&worker_world_writable, "#!/bin/sh\nexit 0\n", 0o777);

    // Higher-precedence dir overrides same name "shared-worker".
    write_manifest(
        &high_dir.join("50-shared.json"),
        &format!(
            r#"{{"api_version":1,"name":"shared-worker","exec":"{}","priority":50}}"#,
            json_escape_path(&worker_override)
        ),
        0o644,
    );
    write_manifest(
        &low_dir.join("50-shared.json"),
        &format!(
            r#"{{"api_version":1,"name":"shared-worker","exec":"{}","priority":200}}"#,
            json_escape_path(&worker_orig)
        ),
        0o644,
    );

    // Equal priority tie-broken lexicographically by name: alpha before beta.
    write_manifest(
        &low_dir.join("01-beta.json"),
        &format!(
            r#"{{"api_version":1,"name":"beta","exec":"{}","priority":80}}"#,
            json_escape_path(&worker_beta)
        ),
        0o644,
    );
    write_manifest(
        &low_dir.join("02-alpha.json"),
        &format!(
            r#"{{"api_version":1,"name":"alpha","exec":"{}","priority":80}}"#,
            json_escape_path(&worker_alpha)
        ),
        0o644,
    );

    // Non-.json file must be ignored.
    write_manifest(
        &high_dir.join("99-ignored.txt"),
        &format!(
            r#"{{"api_version":1,"name":"ignored","exec":"{}","priority":999}}"#,
            json_escape_path(&worker_alpha)
        ),
        0o644,
    );

    // Broken & insecure manifests that must all be skipped without failing discovery.
    write_manifest(&high_dir.join("bad-json.json"), "{not valid json", 0o644);
    write_manifest(
        &high_dir.join("bad-version.json"),
        &format!(
            r#"{{"api_version":99,"name":"v99","exec":"{}","priority":500}}"#,
            json_escape_path(&worker_alpha)
        ),
        0o644,
    );
    write_manifest(
        &high_dir.join("bad-relative.json"),
        r#"{"api_version":1,"name":"rel","exec":"relative/worker","priority":500}"#,
        0o644,
    );
    write_manifest(
        &high_dir.join("bad-non-exec.json"),
        &format!(
            r#"{{"api_version":1,"name":"noexec","exec":"{}","priority":500}}"#,
            json_escape_path(&worker_non_exec)
        ),
        0o644,
    );
    write_manifest(
        &high_dir.join("bad-dir-exec.json"),
        &format!(
            r#"{{"api_version":1,"name":"direxec","exec":"{}","priority":500}}"#,
            json_escape_path(&exec_subdir)
        ),
        0o644,
    );
    write_manifest(
        &high_dir.join("bad-world-writable.json"),
        &format!(
            r#"{{"api_version":1,"name":"ww","exec":"{}","priority":500}}"#,
            json_escape_path(&worker_world_writable)
        ),
        0o644,
    );
    write_manifest(
        &high_dir.join("bad-unsticky-parent.json"),
        &format!(
            r#"{{"api_version":1,"name":"unsticky","exec":"{}","priority":500}}"#,
            json_escape_path(&worker_in_unsticky)
        ),
        0o644,
    );
    write_manifest(
        &high_dir.join("bad-ww-manifest.json"),
        &format!(
            r#"{{"api_version":1,"name":"wwm","exec":"{}","priority":500}}"#,
            json_escape_path(&worker_alpha)
        ),
        0o666,
    );
    let oversized = format!(
        r#"{{"api_version":1,"name":"big","exec":"{}","pad":"{}"}}"#,
        json_escape_path(&worker_alpha),
        "x".repeat((MAX_MANIFEST_BYTES as usize) + 128)
    );
    write_manifest(&high_dir.join("bad-oversized.json"), &oversized, 0o644);

    let candidates = discover_manifest_candidates(&[high_dir, low_dir]);
    assert_eq!(candidates.len(), 3);
    assert_eq!(candidates[0].name, "alpha");
    assert_eq!(candidates[0].priority, 80);
    assert_eq!(candidates[1].name, "beta");
    assert_eq!(candidates[1].priority, 80);
    assert_eq!(candidates[2].name, "shared-worker");
    assert_eq!(candidates[2].priority, 50);
    assert_eq!(candidates[2].exec, worker_override);
}

#[test]
fn probe_selects_skips_times_out_and_falls_back() {
    let root = TempTestDir::new("probe");
    let bin_dir = root.path().join("bin");
    let fallback_dir = root.path().join("fallback");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&fallback_dir).unwrap();

    let worker_ok = bin_dir.join("worker-ok");
    let worker_fail = bin_dir.join("worker-fail");
    let worker_hang = bin_dir.join("worker-hang");
    let default_vk = fallback_dir.join("kido-vk-worker");

    write_script(
        &worker_ok,
        "#!/bin/sh\nif [ \"$1\" = \"--probe\" ]; then exit 0; fi\nexit 1\n",
        0o755,
    );
    write_script(
        &worker_fail,
        "#!/bin/sh\nexit 1\n",
        0o755,
    );
    write_script(
        &worker_hang,
        "#!/bin/sh\nsleep 30\nexit 0\n",
        0o755,
    );
    write_script(&default_vk, "#!/bin/sh\nexit 0\n", 0o755);

    // Case 1: High-priority failing worker skipped, lower-priority ready worker selected.
    let m1 = root.path().join("m1");
    std::fs::create_dir_all(&m1).unwrap();
    write_manifest(
        &m1.join("10-fail.json"),
        &format!(
            r#"{{"api_version":1,"name":"high-fail","exec":"{}","priority":200}}"#,
            json_escape_path(&worker_fail)
        ),
        0o644,
    );
    write_manifest(
        &m1.join("20-ok.json"),
        &format!(
            r#"{{"api_version":1,"name":"low-ok","exec":"{}","priority":50}}"#,
            json_escape_path(&worker_ok)
        ),
        0o644,
    );
    let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
        explicit: None,
        env_metal_worker: None,
        env_vk_worker: None,
        manifest_dirs: &[m1],
        fallback_dirs: std::slice::from_ref(&fallback_dir),
        probe_timeout: Duration::from_secs(1),
    })
    .unwrap();
    assert_eq!(
        sel,
        WorkerSelection::Plugin(MetalWorkerManifest {
            name: "low-ok".to_string(),
            exec: worker_ok.clone(),
            priority: 50,
        })
    );

    // Case 2: Hanging worker is timed out, killed promptly, and skipped to next candidate.
    let m2 = root.path().join("m2");
    std::fs::create_dir_all(&m2).unwrap();
    write_manifest(
        &m2.join("10-hang.json"),
        &format!(
            r#"{{"api_version":1,"name":"high-hang","exec":"{}","priority":300}}"#,
            json_escape_path(&worker_hang)
        ),
        0o644,
    );
    write_manifest(
        &m2.join("20-ok.json"),
        &format!(
            r#"{{"api_version":1,"name":"fallback-plugin","exec":"{}","priority":10}}"#,
            json_escape_path(&worker_ok)
        ),
        0o644,
    );
    let start = Instant::now();
    let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
        explicit: None,
        env_metal_worker: None,
        env_vk_worker: None,
        manifest_dirs: &[m2],
        fallback_dirs: std::slice::from_ref(&fallback_dir),
        probe_timeout: Duration::from_millis(200),
    })
    .unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "hanging probe took too long: {elapsed:?}"
    );
    assert_eq!(
        sel,
        WorkerSelection::Plugin(MetalWorkerManifest {
            name: "fallback-plugin".to_string(),
            exec: worker_ok.clone(),
            priority: 10,
        })
    );

    // Case 3: All manifest probes fail -> falls back to built-in kido-vk-worker.
    let m3 = root.path().join("m3");
    std::fs::create_dir_all(&m3).unwrap();
    write_manifest(
        &m3.join("10-fail.json"),
        &format!(
            r#"{{"api_version":1,"name":"only-fail","exec":"{}","priority":100}}"#,
            json_escape_path(&worker_fail)
        ),
        0o644,
    );
    let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
        explicit: None,
        env_metal_worker: None,
        env_vk_worker: None,
        manifest_dirs: std::slice::from_ref(&m3),
        fallback_dirs: &[fallback_dir],
        probe_timeout: Duration::from_secs(1),
    })
    .unwrap();
    assert_eq!(sel, WorkerSelection::DefaultFallback(default_vk));

    // Case 4: No ready plugins and no default worker -> clean error.
    let err = resolve_metal_worker_with_env(&WorkerResolveEnv {
        explicit: None,
        env_metal_worker: None,
        env_vk_worker: None,
        manifest_dirs: &[m3],
        fallback_dirs: &[],
        probe_timeout: Duration::from_secs(1),
    })
    .unwrap_err();
    assert!(err.contains("no usable Metal GPU worker found"));
}

struct MockWorkerBehavior {
    name: String,
    registry_id: u64,
    max_buffer_length: u64,
    rec_working_set: u64,
    features: u32,
    gpu_family_mask: u64,
    commit_gate: Option<Arc<(Mutex<bool>, Condvar)>>,
    commit_entered: Option<Arc<(Mutex<bool>, Condvar)>>,
    blit_fills: Arc<Mutex<Vec<(u64, u64, u8)>>>,
    reset_count: Arc<AtomicUsize>,
}

impl MockWorkerBehavior {
    fn fast(name: &str, registry_id: u64) -> Self {
        Self {
            name: name.to_string(),
            registry_id,
            max_buffer_length: 64u64 << 30,
            rec_working_set: 2u64 << 50, // 2 PiB to test full 64-bit PB-scale metadata
            features: KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_DMA_COHERENT,
            gpu_family_mask: KMTL_FAM_COMMON1
                | KMTL_FAM_COMMON2
                | KMTL_FAM_COMMON3
                | KMTL_FAM_METAL3,
            commit_gate: None,
            commit_entered: None,
            blit_fills: Arc::new(Mutex::new(Vec::new())),
            reset_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn graphics_capable_gpu(name: &str, registry_id: u64) -> Self {
        let mut b = Self::fast(name, registry_id);
        b.features = KMTL_FEAT_UNIFIED_MEMORY
            | KMTL_FEAT_NATIVE_METALLIB
            | KMTL_FEAT_BFLOAT16
            | KMTL_FEAT_SIMDGROUP_MATRIX
            | KMTL_FEAT_DMA_COHERENT
            | KMTL_FEAT_GRAPHICS;
        b.gpu_family_mask = KMTL_ALL_APPLE_FAMILY_MASK
            | KMTL_FAM_COMMON1
            | KMTL_FAM_COMMON2
            | KMTL_FAM_COMMON3
            | KMTL_FAM_MAC2
            | KMTL_FAM_METAL3
            | KMTL_FAM_METAL4;
        b
    }
}

fn spawn_mock_worker(behavior: MockWorkerBehavior) -> (UnixStream, JoinHandle<()>) {
    let (vmm_sock, mut worker_sock) = UnixStream::pair().unwrap();
    let handle = thread::spawn(move || {
        let mut next_handle = 100u64;
        let mut next_shm_off = 0u64;
        loop {
            let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
            if worker_sock.read_exact(&mut fhdr).is_err() {
                break;
            }
            let kind = fhdr[0];
            let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
            let mut in_payload = vec![0u8; in_len];
            if in_len > 0 && worker_sock.read_exact(&mut in_payload).is_err() {
                break;
            }
            if kind == KMTL_FRAME_VMM_RESET {
                behavior.reset_count.fetch_add(1, Ordering::AcqRel);
                let resp = [0u8; KMTL_RESP_HDR_LEN];
                if worker_sock.write_all(&resp).is_err() {
                    break;
                }
                continue;
            }
            let opcode = read_u32_le(req, 8);
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            let mut extra = Vec::new();
            match opcode {
                KMTL_OP_GET_DEVICE_INFO => {
                    let mut info = [0u8; KMTL_DEV_INFO_LEN];
                    let nb = behavior.name.as_bytes();
                    let copy_len = nb.len().min(127);
                    info[..copy_len].copy_from_slice(&nb[..copy_len]);
                    info[128..136].copy_from_slice(&behavior.registry_id.to_le_bytes());
                    info[136..144].copy_from_slice(&behavior.max_buffer_length.to_le_bytes());
                    info[144..152].copy_from_slice(&behavior.rec_working_set.to_le_bytes());
                    info[152..160].copy_from_slice(&(64u64 << 20).to_le_bytes());
                    info[160..168].copy_from_slice(&behavior.gpu_family_mask.to_le_bytes());
                    info[168..172].copy_from_slice(&1024u32.to_le_bytes());
                    info[172..176].copy_from_slice(&1024u32.to_le_bytes());
                    info[176..180].copy_from_slice(&64u32.to_le_bytes());
                    info[180..184].copy_from_slice(&32768u32.to_le_bytes());
                    info[184..188].copy_from_slice(&16384u32.to_le_bytes());
                    info[188..192].copy_from_slice(&behavior.features.to_le_bytes());
                    resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                    extra.extend_from_slice(&info);
                }
                KMTL_OP_CREATE_TEXTURE => {
                    if (behavior.features & KMTL_FEAT_GRAPHICS) != 0 {
                        let h = next_handle;
                        next_handle += 1;
                        resp[8..16].copy_from_slice(&h.to_le_bytes());
                    } else {
                        resp = make_error_resp(KMTL_ERR_UNSUPP);
                    }
                }
                KMTL_OP_CLIENT_OPEN | KMTL_OP_CLIENT_CLOSE | KMTL_OP_DESTROY_BUFFER
                | KMTL_OP_DESTROY_QUEUE => {}
                KMTL_OP_CREATE_BUFFER => {
                    let length = read_u64_le(req, 24);
                    let opts = read_u64_le(req, 32);
                    let storage_mode = (opts & KMTL_RESOURCE_STORAGE_MODE_MASK)
                        >> KMTL_RESOURCE_STORAGE_MODE_SHIFT;
                    let h = next_handle;
                    next_handle += 1;
                    resp[8..16].copy_from_slice(&h.to_le_bytes());
                    if storage_mode == KMTL_STORAGE_MODE_PRIVATE {
                        resp[16..24].copy_from_slice(&KMTL_SHM_OFFSET_NONE.to_le_bytes());
                    } else {
                        let aligned = (length + 0x3fff) & !0x3fff;
                        resp[16..24].copy_from_slice(&next_shm_off.to_le_bytes());
                        next_shm_off += aligned;
                    }
                    resp[24..32].copy_from_slice(&length.to_le_bytes());
                }
                KMTL_OP_CREATE_QUEUE => {
                    let h = next_handle;
                    next_handle += 1;
                    resp[8..16].copy_from_slice(&h.to_le_bytes());
                }
                KMTL_OP_COMMIT_COMMAND_BUFFER => {
                    // Parse blit fill commands if present to verify GPU zeroization.
                    let mut off = 0usize;
                    while off + 8 <= in_payload.len() {
                        let op = u16::from_le_bytes(in_payload[off..off + 2].try_into().unwrap());
                        let sz = u32::from_le_bytes(in_payload[off + 4..off + 8].try_into().unwrap())
                            as usize;
                        if sz < 8 || off + sz > in_payload.len() {
                            break;
                        }
                        if op == KMTL_CMD_BLIT_FILL_BUFFER && sz >= 40 {
                            let dst = read_u64_le(&in_payload, off + 8);
                            let len = read_u64_le(&in_payload, off + 24);
                            let val = in_payload[off + 32];
                            behavior.blit_fills.lock().unwrap().push((dst, len, val));
                        }
                        off += sz;
                    }
                    if let Some(ref entered) = behavior.commit_entered {
                        let mut g = entered.0.lock().unwrap();
                        *g = true;
                        entered.1.notify_all();
                    }
                    if let Some(ref gate) = behavior.commit_gate {
                        let mut open = gate.0.lock().unwrap();
                        while !*open {
                            open = gate.1.wait(open).unwrap();
                        }
                    }
                }
                _ => {
                    resp = make_error_resp(KMTL_ERR_UNSUPP);
                }
            }
            if worker_sock.write_all(&resp).is_err() {
                break;
            }
            if !extra.is_empty() && worker_sock.write_all(&extra).is_err() {
                break;
            }
        }
    });
    (vmm_sock, handle)
}

struct TestBar4Mapper {
    mapped: Mutex<BTreeMap<u32, (u64, u64)>>,
}

impl TestBar4Mapper {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            mapped: Mutex::new(BTreeMap::new()),
        })
    }

    fn active_count(&self) -> usize {
        self.mapped.lock().unwrap().len()
    }
}

impl Bar4SliceMapper for TestBar4Mapper {
    fn map_slice(
        &self,
        slice_id: u32,
        bar4_offset: u64,
        backing: Arc<ShmBacking>,
        _dma_coherent: bool,
    ) -> Result<Option<Arc<dyn ShmDirtySync>>, String> {
        self.mapped
            .lock()
            .unwrap()
            .insert(slice_id, (bar4_offset, backing.size()));
        Ok(None)
    }
    fn unmap_slice(&self, slice_id: u32) -> Result<(), String> {
        self.mapped.lock().unwrap().remove(&slice_id);
        Ok(())
    }
    fn bar4_gpa(&self) -> Option<u64> {
        Some(0x80_0000_0000)
    }
}

struct RecordingZeroizer {
    events: Mutex<Vec<VramZeroizeEvent>>,
}

impl RecordingZeroizer {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
        })
    }
}

impl VramZeroizer for RecordingZeroizer {
    fn on_zeroize(&self, event: &VramZeroizeEvent) {
        self.events.lock().unwrap().push(event.clone());
    }
}

struct TestVirtioHarness {
    mem: Arc<GuestMemory>,
    vpci: Arc<VirtioPciDevice>,
    spi_backend: Arc<crate::irq::test_util::MockSpiBackend>,
    desc_gpa: u64,
    avail_gpa: u64,
    used_gpa: u64,
    qsize: u16,
    slot_stride: u64,
    next_avail: AtomicU32,
    next_used: AtomicU32,
    next_buf_slot: AtomicU32,
}

impl TestVirtioHarness {
    fn new(metal: Arc<VirtioMetal>) -> Self {
        Self::with_queue_size(metal, 32)
    }

    fn with_queue_size(metal: Arc<VirtioMetal>, qsize: u16) -> Self {
        use crate::irq::test_util::MockSpiBackend;
        use crate::irq::SpiMux;
        use crate::memory::RAM_BASE;
        use crate::virtio::pci::{
            COMMON_DEVICE_STATUS, COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT,
            COMMON_QUEUE_DESC, COMMON_QUEUE_DEVICE, COMMON_QUEUE_DRIVER, COMMON_QUEUE_ENABLE,
            COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE,
        };
        use crate::virtio::{VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FEATURES_OK};
        const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
        const VIRTIO_STATUS_DRIVER: u8 = 2;

        let slot_stride: u64 = if qsize <= 32 { 0x20000 } else { 0x4000 };
        let mem_len = (4 * 1024 * 1024usize)
            .max(0x20000 + ((qsize as usize) / 2) * (slot_stride as usize));
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; mem_len]));
        let spi_backend = MockSpiBackend::new();
        let mux = SpiMux::new(spi_backend.clone());
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioMetalAdapter(Arc::clone(&metal))),
            Arc::clone(&mem),
            mux.line(9, 3),
        ));
        metal.set_vpci(&vpci);
        vpci.set_bus_master(true);

        let desc_gpa = RAM_BASE + 0x1000;
        let avail_gpa = RAM_BASE + 0x6000;
        let used_gpa = RAM_BASE + 0x8000;

        vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE, &1u32.to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );
        vpci.bar_write(COMMON_QUEUE_SELECT, &0u16.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_SIZE, &qsize.to_le_bytes());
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

        Self {
            mem,
            vpci,
            spi_backend,
            desc_gpa,
            avail_gpa,
            used_gpa,
            qsize,
            slot_stride,
            next_avail: AtomicU32::new(0),
            next_used: AtomicU32::new(0),
            next_buf_slot: AtomicU32::new(0),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_async(
        &self,
        opcode: u32,
        client_id: u32,
        handle: u64,
        arg0: u64,
        arg1: u64,
        in_payload: &[u8],
        out_extra_cap: usize,
    ) -> (u16, u64) {
        use crate::memory::RAM_BASE;
        use crate::pci::VIRTIO_NOTIFY_OFF;

        let max_slots = (self.qsize / 2) as u32;
        let slot = self.next_buf_slot.fetch_add(1, Ordering::AcqRel) % max_slots;
        let d_in = (slot * 2) as u16;
        let d_out = d_in + 1;
        let req_gpa = RAM_BASE + 0x20000 + (slot as u64) * self.slot_stride;
        let resp_gpa = req_gpa + self.slot_stride / 2;

        let mut req_buf = Vec::with_capacity(KMTL_REQ_HDR_LEN + in_payload.len());
        req_buf.extend_from_slice(&KMTL_MAGIC.to_le_bytes());
        req_buf.extend_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
        req_buf.extend_from_slice(&opcode.to_le_bytes());
        req_buf.extend_from_slice(&client_id.to_le_bytes());
        req_buf.extend_from_slice(&handle.to_le_bytes());
        req_buf.extend_from_slice(&arg0.to_le_bytes());
        req_buf.extend_from_slice(&arg1.to_le_bytes());
        req_buf.extend_from_slice(in_payload);
        self.mem.write_slice(req_gpa, &req_buf).unwrap();

        let resp_len = KMTL_RESP_HDR_LEN + out_extra_cap;
        self.mem.write_slice(resp_gpa, &vec![0u8; resp_len]).unwrap();

        let write_desc = |idx: u16, addr: u64, len: u32, flags: u16, next: u16| {
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&addr.to_le_bytes());
            raw[8..12].copy_from_slice(&len.to_le_bytes());
            raw[12..14].copy_from_slice(&flags.to_le_bytes());
            raw[14..16].copy_from_slice(&next.to_le_bytes());
            self.mem
                .write_slice(self.desc_gpa + (idx as u64) * 16, &raw)
                .unwrap();
        };
        // VIRTQ_DESC_F_NEXT = 1, VIRTQ_DESC_F_WRITE = 2
        write_desc(d_in, req_gpa, req_buf.len() as u32, 1, d_out);
        write_desc(d_out, resp_gpa, resp_len as u32, 2, 0);

        let avail_idx = self.next_avail.fetch_add(1, Ordering::AcqRel) as u16;
        let ring_off = self.avail_gpa + 4 + ((avail_idx % self.qsize) as u64) * 2;
        self.mem.write_slice(ring_off, &d_in.to_le_bytes()).unwrap();
        let new_idx = avail_idx.wrapping_add(1);
        self.mem
            .write_slice(self.avail_gpa + 2, &new_idx.to_le_bytes())
            .unwrap();

        self.vpci
            .bar_write(VIRTIO_NOTIFY_OFF as u64, &0u16.to_le_bytes());
        (d_in, resp_gpa)
    }

    fn wait_completion(&self, timeout: Duration) -> Option<(u16, u32)> {
        let deadline = Instant::now() + timeout;
        loop {
            let mut idx_bytes = [0u8; 2];
            self.mem
                .read_slice(self.used_gpa + 2, &mut idx_bytes)
                .unwrap();
            let used_idx = u16::from_le_bytes(idx_bytes);
            let cur = self.next_used.load(Ordering::Acquire) as u16;
            if used_idx != cur {
                let elem_off = self.used_gpa + 4 + ((cur % self.qsize) as u64) * 8;
                let mut raw = [0u8; 8];
                self.mem.read_slice(elem_off, &mut raw).unwrap();
                let head = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as u16;
                let len = u32::from_le_bytes(raw[4..8].try_into().unwrap());
                self.next_used.store(cur.wrapping_add(1) as u32, Ordering::Release);
                return Some((head, len));
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn rpc(
        &self,
        opcode: u32,
        client_id: u32,
        handle: u64,
        arg0: u64,
        arg1: u64,
        in_payload: &[u8],
        out_extra_cap: usize,
    ) -> ([u8; KMTL_RESP_HDR_LEN], Vec<u8>) {
        let (head, resp_gpa) =
            self.submit_async(opcode, client_id, handle, arg0, arg1, in_payload, out_extra_cap);
        let (done_head, _len) = self
            .wait_completion(Duration::from_secs(2))
            .expect("RPC timed out");
        assert_eq!(done_head, head);
        let mut resp_hdr = [0u8; KMTL_RESP_HDR_LEN];
        self.mem.read_slice(resp_gpa, &mut resp_hdr).unwrap();
        let extra_len = read_u32_le(&resp_hdr, 4) as usize;
        let mut extra = vec![0u8; extra_len];
        if extra_len > 0 {
            self.mem
                .read_slice(resp_gpa + KMTL_RESP_HDR_LEN as u64, &mut extra)
                .unwrap();
        }
        (resp_hdr, extra)
    }
}

#[test]
fn hotplug_multi_gpu_0_to_2_to_1_to_0_and_zero_hol_blocking() {
    use crate::pci::VIRTIO_ISR_OFF;

    let mapper = TestBar4Mapper::new();
    let zeroizer = RecordingZeroizer::new();
    let policy = HotplugPolicy {
        max_slots: 16,
        min_lease_floor: Duration::from_millis(5),
        rate_per_sec: 100.0,
        rate_burst: 16.0,
        prewarm_pool_cap: 0,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(
        256u64 << 30,
        policy,
        Some(Arc::clone(&mapper) as Arc<dyn Bar4SliceMapper>),
        None,
        None,
    )
    .unwrap();
    metal.set_zeroizer(Arc::clone(&zeroizer) as Arc<dyn VramZeroizer>);
    let harness = TestVirtioHarness::new(Arc::clone(&metal));

    // 0 active devices: dormant, LIST_DEVICES returns 0 entries, GET_DEVICE_INFO returns NOENT
    assert!(metal.is_dormant());
    assert_eq!(metal.active_device_count(), 0);
    assert_eq!(metal.topology_epoch(), 0);
    assert_eq!(mapper.active_count(), 0);

    let (resp0, extra0) = harness.rpc(KMTL_OP_LIST_DEVICES, 0, 0, 0, 0, &[], 4096);
    assert_eq!(i32::from_le_bytes(resp0[0..4].try_into().unwrap()), 0);
    assert_eq!(read_u64_le(&extra0, 0), 0); // topology_epoch
    assert_eq!(read_u32_le(&extra0, 8), 0); // count
    assert_eq!(read_u32_le(&extra0, 12), 0); // total_count

    let (info_err, _) = harness.rpc(KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, &[], 256);
    assert_eq!(
        i32::from_le_bytes(info_err[0..4].try_into().unwrap()),
        KMTL_ERR_NOENT
    );

    // Attach slot 0 (fast) and slot 1 (slow gated) -> 0 -> 2
    let (sock0, w0) = spawn_mock_worker(MockWorkerBehavior::fast("FastGPU-0", 0x100));
    let shm0 = ShmBacking::new_anonymous(4 << 20).unwrap();
    let s0 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "fast:0".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock0,
            shm0,
            false,
        )
        .unwrap();
    assert_eq!(s0.slot_id, 0);
    assert!(!metal.is_dormant());
    assert_eq!(metal.topology_epoch(), 1);
    assert!(harness.spi_backend.level(9));
    let mut isr = [0u8; 1];
    harness.vpci.bar_read(VIRTIO_ISR_OFF as u64, &mut isr);
    assert_ne!(isr[0] & 2, 0);

    let gate1 = Arc::new((Mutex::new(false), Condvar::new()));
    let entered1 = Arc::new((Mutex::new(false), Condvar::new()));
    let mut b1 = MockWorkerBehavior::fast("SlowGPU-1", 0x200);
    b1.commit_gate = Some(Arc::clone(&gate1));
    b1.commit_entered = Some(Arc::clone(&entered1));
    let (sock1, w1) = spawn_mock_worker(b1);
    let shm1 = ShmBacking::new_anonymous(4 << 20).unwrap();
    let s1 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "slow:1".to_string(),
                slot_id: Some(1),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock1,
            shm1,
            false,
        )
        .unwrap();
    assert_eq!(s1.slot_id, 1);
    assert_ne!(s0.bar4_offset, s1.bar4_offset);
    assert_eq!(metal.active_device_count(), 2);
    assert_eq!(metal.topology_epoch(), 2);
    assert_eq!(mapper.active_count(), 2);

    // LIST_DEVICES reports 2 slots
    let (list_r, list_extra) = harness.rpc(KMTL_OP_LIST_DEVICES, 0, 0, 0, 0, &[], 4096);
    assert_eq!(i32::from_le_bytes(list_r[0..4].try_into().unwrap()), 0);
    assert_eq!(read_u32_le(&list_extra, 8), 2);
    assert_eq!(read_u32_le(&list_extra, 12), 2);

    // Open client 1 on slot 0 and client 2 on slot 1
    let (o0, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 1, 0, 0, s0.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(o0[0..4].try_into().unwrap()), 0);
    let (o1, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 2, 0, 1, s1.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(o1[0..4].try_into().unwrap()), 0);

    // Block slot 1 inside COMMIT_COMMAND_BUFFER, then verify slot 0 completes immediately (zero HoL blocking)
    let (slow_head, _slow_resp) =
        harness.submit_async(KMTL_OP_COMMIT_COMMAND_BUFFER, 2, 1, 0, 0, &[], 0);
    {
        let mut g = entered1.0.lock().unwrap();
        while !*g {
            g = entered1.1.wait(g).unwrap();
        }
    }
    let (fast_head, fast_resp_gpa) =
        harness.submit_async(KMTL_OP_CREATE_BUFFER, 1, 0, 65536, 0, &[], 0);
    let (done_head, _) = harness
        .wait_completion(Duration::from_millis(500))
        .expect("fast slot 0 must not be head-of-line blocked by slow slot 1");
    assert_eq!(done_head, fast_head);
    let mut fast_hdr = [0u8; KMTL_RESP_HDR_LEN];
    harness.mem.read_slice(fast_resp_gpa, &mut fast_hdr).unwrap();
    assert_eq!(i32::from_le_bytes(fast_hdr[0..4].try_into().unwrap()), 0);

    // Unblock slow slot 1 and close both clients
    {
        let mut g = gate1.0.lock().unwrap();
        *g = true;
        gate1.1.notify_all();
    }
    let (done_slow, _) = harness.wait_completion(Duration::from_secs(2)).unwrap();
    assert_eq!(done_slow, slow_head);

    let _ = harness.rpc(KMTL_OP_CLIENT_CLOSE, 2, 0, 0, 0, &[], 0);
    let _ = harness.rpc(KMTL_OP_CLIENT_CLOSE, 1, 0, 0, 0, &[], 0);

    thread::sleep(Duration::from_millis(8));

    // Detach slot 1 (2 -> 1) and slot 0 (1 -> 0)
    let d1 = metal
        .detach_slot(DetachRequest {
            slot_id: Some(1),
            target: None,
            timeout: Duration::from_millis(200),
            force: false,
        })
        .unwrap();
    assert!(!d1.forced);
    assert_eq!(d1.active_devices, 1);
    assert!(!metal.is_dormant());
    assert_eq!(mapper.active_count(), 1);

    let d0 = metal
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            target: None,
            timeout: Duration::from_millis(200),
            force: false,
        })
        .unwrap();
    assert!(!d0.forced);
    assert_eq!(d0.active_devices, 0);
    assert!(metal.is_dormant());
    assert_eq!(mapper.active_count(), 0);
    assert_eq!(metal.zeroize_pass_count(), 2);
    assert_eq!(zeroizer.events.lock().unwrap().len(), 2);

    w0.join().unwrap();
    w1.join().unwrap();
}

#[test]
fn hotplug_force_detach_timeout_escalation_returns_dev_removed() {
    let policy = HotplugPolicy {
        max_slots: 16,
        min_lease_floor: Duration::from_millis(5),
        rate_per_sec: 100.0,
        rate_burst: 16.0,
        prewarm_pool_cap: 0,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(256u64 << 30, policy, None, None, None).unwrap();
    let harness = TestVirtioHarness::new(Arc::clone(&metal));

    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let mut b = MockWorkerBehavior::fast("HungGPU", 0x300);
    b.commit_gate = Some(Arc::clone(&gate));
    b.commit_entered = Some(Arc::clone(&entered));
    let (sock, w) = spawn_mock_worker(b);
    let shm = ShmBacking::new_anonymous(4 << 20).unwrap();

    metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "hung".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock,
            shm,
            false,
        )
        .unwrap();

    let (o, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 7, 0, 0, 0, &[], 0);
    assert_eq!(i32::from_le_bytes(o[0..4].try_into().unwrap()), 0);

    // Submit hung CB
    let (cb_head, cb_resp_gpa) =
        harness.submit_async(KMTL_OP_COMMIT_COMMAND_BUFFER, 7, 1, 0, 0, &[], 0);
    {
        let mut g = entered.0.lock().unwrap();
        while !*g {
            g = entered.1.wait(g).unwrap();
        }
    }

    thread::sleep(Duration::from_millis(8));
    let start = Instant::now();
    let rep = metal
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            target: None,
            timeout: Duration::from_millis(25),
            force: false,
        })
        .unwrap();
    assert!(rep.forced);
    assert_eq!(rep.failed_inflight, 1);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(metal.is_dormant());

    // In-flight CB descriptor must be completed with KMTL_ERR_DEV_REMOVED
    let (done_head, _) = harness.wait_completion(Duration::from_secs(1)).unwrap();
    assert_eq!(done_head, cb_head);
    let mut cb_hdr = [0u8; KMTL_RESP_HDR_LEN];
    harness.mem.read_slice(cb_resp_gpa, &mut cb_hdr).unwrap();
    assert_eq!(
        i32::from_le_bytes(cb_hdr[0..4].try_into().unwrap()),
        KMTL_ERR_DEV_REMOVED
    );

    // Subsequent RPC on tombstoned client returns KMTL_ERR_DEV_REMOVED cleanly
    let (post_hdr, _) = harness.rpc(KMTL_OP_CREATE_BUFFER, 7, 0, 4096, 0, &[], 0);
    assert_eq!(
        i32::from_le_bytes(post_hdr[0..4].try_into().unwrap()),
        KMTL_ERR_DEV_REMOVED
    );
    // CLIENT_CLOSE succeeds cleanly on tombstoned client
    let (close_hdr, _) = harness.rpc(KMTL_OP_CLIENT_CLOSE, 7, 0, 0, 0, &[], 0);
    assert_eq!(i32::from_le_bytes(close_hdr[0..4].try_into().unwrap()), 0);

    // Release gate so mock worker thread exits
    {
        let mut g = gate.0.lock().unwrap();
        *g = true;
        gate.1.notify_all();
    }
    w.join().unwrap();
}

#[test]
fn hotplug_antidos_lease_floor_and_token_bucket_rate_limit() {
    let policy = HotplugPolicy {
        max_slots: 16,
        min_lease_floor: Duration::from_millis(5),
        rate_per_sec: 2.0,
        rate_burst: 4.0,
        prewarm_pool_cap: 0,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(256u64 << 30, policy, None, None, None).unwrap();

    // Attach with explicit 30ms lease floor (> 5ms)
    let (sock0, w0) = spawn_mock_worker(MockWorkerBehavior::fast("LeaseGPU", 0x400));
    metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "lease".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::from_millis(30),
                ..Default::default()
            },
            sock0,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();

    // Immediate detach rejected with EBUSY (minimum lease floor)
    let err = metal
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            target: None,
            timeout: Duration::from_millis(50),
            force: true,
        })
        .unwrap_err();
    assert!(err.contains("EBUSY"), "expected EBUSY, got: {err}");

    // Wait past lease floor and detach succeeds
    thread::sleep(Duration::from_millis(35));
    metal
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            target: None,
            timeout: Duration::from_millis(50),
            force: false,
        })
        .unwrap();
    w0.join().unwrap();

    // Token bucket exhaustion: burst=4 (we already spent 3 tokens above: attach, failed detach, detach)
    let (sock1, w1) = spawn_mock_worker(MockWorkerBehavior::fast("BurstGPU-1", 0x401));
    metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "b1".to_string(),
                slot_id: Some(1),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock1,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();

    // Next immediate attach exceeds burst -> EBUSY
    let (sock2, w2) = spawn_mock_worker(MockWorkerBehavior::fast("BurstGPU-2", 0x402));
    let rate_err = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "b2".to_string(),
                slot_id: Some(2),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock2,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap_err();
    assert!(rate_err.contains("EBUSY"), "expected EBUSY, got: {rate_err}");

    metal.shutdown();
    w1.join().unwrap();
    w2.join().unwrap();
}

#[test]
fn hotplug_vram_zeroization_gpu_blit_and_shm_scrub() {
    let zeroizer = RecordingZeroizer::new();
    let policy = HotplugPolicy {
        max_slots: 16,
        min_lease_floor: Duration::from_millis(5),
        rate_per_sec: 100.0,
        rate_burst: 16.0,
        prewarm_pool_cap: 0,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(256u64 << 30, policy, None, None, None).unwrap();
    metal.set_zeroizer(Arc::clone(&zeroizer) as Arc<dyn VramZeroizer>);
    let harness = TestVirtioHarness::new(Arc::clone(&metal));

    let behavior = MockWorkerBehavior::fast("ZeroizeGPU", 0x500);
    let blit_fills = Arc::clone(&behavior.blit_fills);
    let reset_count = Arc::clone(&behavior.reset_count);
    let (sock, w) = spawn_mock_worker(behavior);
    let shm = ShmBacking::new_anonymous(4 << 20).unwrap();
    // Write tenant secrets into SHM backing
    unsafe {
        std::ptr::write_bytes(shm.host_ptr(), 0xA5, 4096);
    }

    metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "zeroize".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock,
            shm,
            false,
        )
        .unwrap();

    let _ = harness.rpc(KMTL_OP_CLIENT_OPEN, 3, 0, 0, 0, &[], 0);
    // Allocate both shared and private buffers and leave client open so detach forces zeroize pass
    let (buf_sh, _) = harness.rpc(KMTL_OP_CREATE_BUFFER, 3, 0, 1 << 20, 0, &[], 0);
    let h_sh = read_u64_le(&buf_sh, 8);
    let (buf_pr, _) = harness.rpc(
        KMTL_OP_CREATE_BUFFER,
        3,
        0,
        2 << 20,
        KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT,
        &[],
        0,
    );
    let h_pr = read_u64_le(&buf_pr, 8);

    thread::sleep(Duration::from_millis(8));
    let rep = metal
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            target: None,
            timeout: Duration::from_millis(10),
            force: false,
        })
        .unwrap();
    assert!(rep.forced);
    assert!(rep.gpu_blit_executed);
    assert!(rep.zeroized_bytes >= (4 << 20));
    assert_eq!(reset_count.load(Ordering::Acquire), 1);

    let fills = blit_fills.lock().unwrap();
    assert_eq!(fills.len(), 2);
    assert!(fills.iter().any(|&(h, sz, val)| h == h_sh && sz == (1 << 20) && val == 0));
    assert!(fills.iter().any(|&(h, sz, val)| h == h_pr && sz == (2 << 20) && val == 0));

    let events = zeroizer.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert!(events[0].gpu_blit_executed);
    assert_eq!(events[0].buffer_count, 2);

    w.join().unwrap();
}

#[test]
fn hotplug_pb_scale_64bit_private_zero_bar4_and_unbounded_slot_id() {
    assert_eq!(parse_gpu_bar_size("256G").unwrap(), 256u64 << 30);
    assert_eq!(parse_gpu_bar_size("1T").unwrap(), 1u64 << 40);
    assert_eq!(parse_gpu_bar_size("4TiB").unwrap(), 4u64 << 40);
    assert_eq!(parse_gpu_bar_size("16T").unwrap(), 16u64 << 40);
    assert!(parse_gpu_bar_size("32M").is_err());
    assert!(parse_gpu_bar_size("64T").is_err());

    let policy = HotplugPolicy {
        max_slots: 64,
        min_lease_floor: Duration::from_millis(5),
        rate_per_sec: 100.0,
        rate_burst: 16.0,
        prewarm_pool_cap: 2,
        ..Default::default()
    };
    // 4 TiB BAR4 virtual aperture
    let metal = VirtioMetal::new_dormant(4u64 << 40, policy, None, None, None).unwrap();
    let harness = TestVirtioHarness::new(Arc::clone(&metal));

    // Attach at slot_id = 1000 (proves no 16-slot protocol cap) with 2 PiB private VRAM
    let (sock, w) = spawn_mock_worker(MockWorkerBehavior::fast("PBScale-GPU", 0x999));
    let s = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "remote:cluster-pb".to_string(),
                slot_id: Some(1000),
                memory_bytes: 8 << 20,
                private_vram_bytes: Some(2u64 << 50),
                ..Default::default()
            },
            sock,
            ShmBacking::new_anonymous(8 << 20).unwrap(),
            true,
        )
        .unwrap();
    assert_eq!(s.slot_id, 1000);
    assert_eq!(s.private_vram_bytes, 2u64 << 50);

    let (list_r, list_extra) = harness.rpc(KMTL_OP_LIST_DEVICES, 0, 0, 0, 0, &[], 4096);
    assert_eq!(i32::from_le_bytes(list_r[0..4].try_into().unwrap()), 0);
    assert_eq!(read_u32_le(&list_extra, 8), 1);
    let entry = &list_extra[KMTL_LIST_DEVICES_HDR_LEN..KMTL_LIST_DEVICES_HDR_LEN + KMTL_DEVICE_SLOT_INFO_LEN];
    assert_eq!(read_u32_le(entry, 0), 1000);
    assert_eq!(read_u64_le(entry, 32), 2u64 << 50); // 2 PiB private_vram_bytes

    // Open slot_id = 1000 and allocate a zero-BAR4 MTLStorageModePrivate 64 GiB buffer
    let (o, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 42, 0, 1000, s.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(o[0..4].try_into().unwrap()), 0);
    assert_eq!(read_u64_le(&o, 16), 1000);

    // Compute-only Linux slots must not advertise KMTL_FEAT_GRAPHICS and must reject graphics opcodes.
    let slot_flags = read_u32_le(entry, 48 + 188);
    assert_eq!(slot_flags & KMTL_FEAT_GRAPHICS, 0);
    let (gfx_r, _) = harness.rpc(KMTL_OP_CREATE_TEXTURE, 42, 0, 0, 0, &[0u8; 80], 0);
    assert_eq!(i32::from_le_bytes(gfx_r[0..4].try_into().unwrap()), KMTL_ERR_UNSUPP);
    let (rpso_r, _) = harness.rpc(KMTL_OP_CREATE_RENDER_PIPELINE, 42, 0, 0, 0, &[0u8; 192], 0);
    assert_eq!(i32::from_le_bytes(rpso_r[0..4].try_into().unwrap()), KMTL_ERR_UNSUPP);

    let (priv_buf, _) = harness.rpc(
        KMTL_OP_CREATE_BUFFER,
        42,
        0,
        64u64 << 30,
        KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT,
        &[],
        0,
    );
    assert_eq!(i32::from_le_bytes(priv_buf[0..4].try_into().unwrap()), 0);
    assert_eq!(read_u64_le(&priv_buf, 16), KMTL_SHM_OFFSET_NONE);
    assert_eq!(read_u64_le(&priv_buf, 24), 64u64 << 30);

    let _ = harness.rpc(KMTL_OP_CLIENT_CLOSE, 42, 0, 0, 0, &[], 0);

    // Verify JSON parsing and GPU_LS formatting
    let ls_json = metal.handle_control_command("GPU_LS").unwrap();
    assert!(ls_json.contains("\"slot_id\":1000"));
    assert!(ls_json.contains("2251799813685248")); // 2 PiB in bytes

    let parsed_attach = parse_attach_request_json(
        r#"{"spec":"remote:h200","slot_id":32,"memory_mb":256,"lease_min_ms":20,"timeout_ms":5000}"#,
    )
    .unwrap();
    assert_eq!(parsed_attach.spec, "remote:h200");
    assert_eq!(parsed_attach.slot_id, Some(32));
    assert_eq!(parsed_attach.memory_bytes, 256u64 << 20);
    assert_ne!(parsed_attach.flags & KMTL_SLOT_FLAG_REMOTE, 0);

    let parsed_detach =
        parse_detach_request_json(r#"{"dev":"gpu1000","timeout_ms":1000,"force":true}"#)
            .unwrap();
    assert_eq!(parsed_detach.target.as_deref(), Some("gpu1000"));
    assert!(parsed_detach.force);

    // Graceful detach stashes clean worker into prewarm pool, drain_prewarmed_pool clears it
    thread::sleep(Duration::from_millis(8));
    metal
        .detach_slot(DetachRequest {
            slot_id: None,
            target: Some("gpu1000".to_string()),
            timeout: Duration::from_millis(200),
            force: false,
        })
        .unwrap();
    assert_eq!(metal.prewarmed_count(), 1);
    metal.drain_prewarmed_pool();
    assert_eq!(metal.prewarmed_count(), 0);
    assert!(metal.is_dormant());
    w.join().unwrap();
}

#[test]
fn gpu_capability_profile_validation_capping_and_rpc_gating() {
    // 1. Contradiction validation and JSON parsing.
    assert!(GpuProfile {
        mode: GpuMode::Auto,
        min_metal: Some(4),
        max_metal: Some(3),
        min_family: None,
        max_family: None,
    }
    .validate_config()
    .is_err());

    assert!(GpuProfile {
        mode: GpuMode::Auto,
        min_metal: None,
        max_metal: None,
        min_family: Some(GpuFamily::Apple(9)),
        max_family: Some(GpuFamily::Apple(7)),
    }
    .validate_config()
    .is_err());

    assert!(GpuProfile {
        mode: GpuMode::Auto,
        min_metal: Some(4),
        max_metal: None,
        min_family: None,
        max_family: Some(GpuFamily::Apple(7)),
    }
    .validate_config()
    .is_err());

    let parsed = parse_attach_request_json(
        r#"{"spec":"local","mode":"compute","min_metal":2,"max_metal":"metal3","min_family":"apple7","max_family":"apple7"}"#,
    )
    .unwrap();
    assert_eq!(parsed.profile.mode, GpuMode::Compute);
    assert_eq!(parsed.profile.min_metal, Some(2));
    assert_eq!(parsed.profile.max_metal, Some(3));
    assert_eq!(parsed.profile.min_family, Some(GpuFamily::Apple(7)));
    assert_eq!(parsed.profile.max_family, Some(GpuFamily::Apple(7)));

    assert!(parse_attach_request_json(r#"{"mode":"render"}"#).is_err());
    assert!(parse_attach_request_json(r#"{"min_metal":4,"max_metal":3}"#).is_err());
    assert!(parse_attach_request_json(r#"{"min_family":"apple9","max_family":"apple7"}"#).is_err());

    let policy = HotplugPolicy {
        max_slots: 16,
        min_lease_floor: Duration::from_millis(5),
        rate_per_sec: 100.0,
        rate_burst: 32.0,
        prewarm_pool_cap: 2,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(256u64 << 20, policy, None, None, None).unwrap();
    let harness = TestVirtioHarness::new(Arc::clone(&metal));

    // 2. Compute-only Linux worker MUST reject mode=graphics cleanly.
    let (comp_sock, comp_w) = spawn_mock_worker(MockWorkerBehavior::fast("H100-Compute", 0x100));
    let err = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "vk".to_string(),
                memory_bytes: 8 << 20,
                profile: GpuProfile {
                    mode: GpuMode::Graphics,
                    ..Default::default()
                },
                ..Default::default()
            },
            comp_sock,
            ShmBacking::new_anonymous(8 << 20).unwrap(),
            false,
        )
        .unwrap_err();
    assert!(err.contains("KMTL_FEAT_GRAPHICS"), "unexpected error: {err}");
    assert!(metal.is_dormant());
    comp_w.join().unwrap();

    // 3. Graphics-capable mock worker capped to compute + metal3 + apple7.
    let (gfx_sock, gfx_w) =
        spawn_mock_worker(MockWorkerBehavior::graphics_capable_gpu("Kido Virtual GPU", 0x505));
    let summary = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "local".to_string(),
                slot_id: Some(0),
                memory_bytes: 8 << 20,
                profile: GpuProfile {
                    mode: GpuMode::Compute,
                    min_metal: Some(2),
                    max_metal: Some(3),
                    min_family: Some(GpuFamily::Apple(7)),
                    max_family: Some(GpuFamily::Apple(7)),
                },
                ..Default::default()
            },
            gfx_sock,
            ShmBacking::new_anonymous(8 << 20).unwrap(),
            true,
        )
        .unwrap();
    assert_eq!(summary.mode, "compute");
    assert_eq!(summary.metal_api, "metal3");
    assert_eq!(summary.family, "apple7");
    assert_eq!(summary.features & KMTL_FEAT_GRAPHICS as u64, 0);
    assert_eq!(summary.features & KMTL_FEAT_BFLOAT16 as u64, 0);
    assert_ne!(summary.features & KMTL_FEAT_SIMDGROUP_MATRIX as u64, 0);
    assert_ne!(summary.gpu_family_mask & KMTL_FAM_APPLE7, 0);
    assert_eq!(
        summary.gpu_family_mask & (KMTL_FAM_APPLE8 | KMTL_FAM_APPLE9 | KMTL_FAM_APPLE10),
        0
    );
    assert_ne!(summary.gpu_family_mask & KMTL_FAM_METAL3, 0);
    assert_eq!(summary.gpu_family_mask & KMTL_FAM_METAL4, 0);

    // Verify PCI config flags mask off KMTL_FEAT_GRAPHICS.
    let mut cfg_flags = [0u8; 4];
    VirtioMetalAdapter(Arc::clone(&metal)).read_config(12, &mut cfg_flags);
    assert_eq!(u32::from_le_bytes(cfg_flags) & KMTL_FEAT_GRAPHICS, 0);

    // Verify GET_DEVICE_INFO returns the masked capabilities.
    let (info_r, info_extra) = harness.rpc(KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, &[], 256);
    assert_eq!(i32::from_le_bytes(info_r[0..4].try_into().unwrap()), 0);
    assert_eq!(read_u64_le(&info_extra, 160), summary.gpu_family_mask);
    assert_eq!(read_u32_le(&info_extra, 188) as u64, summary.features);

    // Verify GPU_LS JSON exposes mode, metal_api, family, features, gpu_family_mask.
    let ls = metal.handle_control_command("GPU_LS").unwrap();
    assert!(ls.contains("\"mode\":\"compute\""), "ls={ls}");
    assert!(ls.contains("\"metal_api\":\"metal3\""), "ls={ls}");
    assert!(ls.contains("\"family\":\"apple7\""), "ls={ls}");
    assert!(ls.contains("\"features\":"), "ls={ls}");
    assert!(ls.contains("\"gpu_family_mask\":"), "ls={ls}");

    // Open client on compute-only capped slot: graphics opcodes and render commands must fail with KMTL_ERR_UNSUPP.
    let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 7, 0, 0, summary.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);
    let (tex_r, _) = harness.rpc(KMTL_OP_CREATE_TEXTURE, 7, 0, 0, 0, &[0u8; 80], 0);
    assert_eq!(i32::from_le_bytes(tex_r[0..4].try_into().unwrap()), KMTL_ERR_UNSUPP);

    let (q_r, _) = harness.rpc(KMTL_OP_CREATE_QUEUE, 7, 0, 0, 0, &[], 0);
    assert_eq!(i32::from_le_bytes(q_r[0..4].try_into().unwrap()), 0);
    let q_handle = read_u64_le(&q_r, 8);

    // Build a command stream containing KMTL_CMD_BEGIN_RENDER_PASS (op=40) and confirm rejection.
    let mut render_cmd = vec![0u8; 16];
    render_cmd[0..2].copy_from_slice(&40u16.to_le_bytes());
    render_cmd[4..8].copy_from_slice(&16u32.to_le_bytes());
    let (cb_render_r, _) = harness.rpc(
        KMTL_OP_COMMIT_COMMAND_BUFFER,
        7,
        q_handle,
        0,
        0,
        &render_cmd,
        0,
    );
    assert_eq!(
        i32::from_le_bytes(cb_render_r[0..4].try_into().unwrap()),
        KMTL_ERR_UNSUPP
    );

    // Compute/blit command stream still succeeds on the same compute-only slot.
    let mut blit_cmd = vec![0u8; 16];
    blit_cmd[0..2].copy_from_slice(&KMTL_CMD_BEGIN_BLIT.to_le_bytes());
    blit_cmd[4..8].copy_from_slice(&8u32.to_le_bytes());
    blit_cmd[8..10].copy_from_slice(&KMTL_CMD_END_ENCODER.to_le_bytes());
    blit_cmd[12..16].copy_from_slice(&8u32.to_le_bytes());
    let (cb_blit_r, _) = harness.rpc(
        KMTL_OP_COMMIT_COMMAND_BUFFER,
        7,
        q_handle,
        0,
        0,
        &blit_cmd,
        0,
    );
    assert_eq!(i32::from_le_bytes(cb_blit_r[0..4].try_into().unwrap()), 0);
    let _ = harness.rpc(KMTL_OP_CLIENT_CLOSE, 7, 0, 0, 0, &[], 0);

    // 4. Graphics-enabled slot on another graphics-capable worker allows CREATE_TEXTURE.
    let (gfx2_sock, gfx2_w) =
        spawn_mock_worker(MockWorkerBehavior::graphics_capable_gpu("Kido Virtual GPU", 0x506));
    let s1 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "local".to_string(),
                slot_id: Some(1),
                memory_bytes: 8 << 20,
                profile: GpuProfile {
                    mode: GpuMode::Graphics,
                    min_metal: Some(4),
                    max_metal: None,
                    min_family: Some(GpuFamily::Apple(10)),
                    max_family: None,
                },
                ..Default::default()
            },
            gfx2_sock,
            ShmBacking::new_anonymous(8 << 20).unwrap(),
            false,
        )
        .unwrap();
    assert_eq!(s1.mode, "graphics");
    assert_eq!(s1.metal_api, "metal4");
    assert_eq!(s1.family, "apple10");
    assert_ne!(s1.features & KMTL_FEAT_GRAPHICS as u64, 0);
    assert_eq!(s1.features & KMTL_FEAT_DISPLAY as u64, 0);
    let (eff_no_disp, _) = GpuProfile {
        mode: GpuMode::Graphics,
        ..Default::default()
    }
    .apply(
        (KMTL_FEAT_GRAPHICS | KMTL_FEAT_DISPLAY) as u64,
        KMTL_FAM_COMMON3,
    );
    assert_ne!(eff_no_disp & KMTL_FEAT_GRAPHICS as u64, 0);
    assert_eq!(eff_no_disp & KMTL_FEAT_DISPLAY as u64, 0);
    let (o1, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 8, 0, 1, s1.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(o1[0..4].try_into().unwrap()), 0);
    let (tex1, _) = harness.rpc(KMTL_OP_CREATE_TEXTURE, 8, 0, 0, 0, &[0u8; 80], 0);
    assert_eq!(i32::from_le_bytes(tex1[0..4].try_into().unwrap()), 0);
    let _ = harness.rpc(KMTL_OP_CLIENT_CLOSE, 8, 0, 0, 0, &[], 0);

    // Detach slot 0 and slot 1 cleanly; verify prewarmed slot 0 preserved raw hardware caps.
    thread::sleep(Duration::from_millis(8));
    metal
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            target: None,
            timeout: Duration::from_millis(200),
            force: false,
        })
        .unwrap();
    {
        let st = metal.state.lock().unwrap();
        assert_eq!(st.prewarmed.len(), 1);
        let raw_flags = read_u32_le(&st.prewarmed[0].dev_info, 188);
        let raw_fam = read_u64_le(&st.prewarmed[0].dev_info, 160);
        assert_ne!(raw_flags & KMTL_FEAT_GRAPHICS, 0);
        assert_ne!(raw_fam & KMTL_FAM_APPLE10, 0);
        assert_ne!(raw_fam & KMTL_FAM_METAL4, 0);
    }
    metal
        .detach_slot(DetachRequest {
            slot_id: Some(1),
            target: None,
            timeout: Duration::from_millis(200),
            force: false,
        })
        .unwrap();
    metal.drain_prewarmed_pool();
    gfx_w.join().unwrap();
    gfx2_w.join().unwrap();
}

#[test]
fn completion_page_bar4_translation_and_detach_signal() {
    let policy = HotplugPolicy {
        max_slots: 16,
        min_lease_floor: Duration::from_millis(1),
        rate_per_sec: 100.0,
        rate_burst: 32.0,
        prewarm_pool_cap: 0,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(256u64 << 20, policy, None, None, None).unwrap();
    let harness = TestVirtioHarness::new(Arc::clone(&metal));

    // Slot 0 occupies BAR4 offset 0..8 MiB so slot 1 gets a non-zero BAR4 offset (8 MiB).
    let (s0_sock, s0_w) = spawn_mock_worker(MockWorkerBehavior::fast("Dummy0", 0x10));
    let _s0 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "vk0".to_string(),
                slot_id: Some(0),
                memory_bytes: 8 << 20,
                ..Default::default()
            },
            s0_sock,
            ShmBacking::new_anonymous(8 << 20).unwrap(),
            false,
        )
        .unwrap();

    // Custom worker for slot 1 that advertises KMTL_FEAT_COMPLETION_PAGE and handles OP 5.
    let (host_s, mut worker_s) = UnixStream::pair().unwrap();
    let comp_off: u64 = 0x4000;
    let comp_len: u64 = 0x4000;
    let worker_thread = thread::spawn(move || {
        loop {
            let mut hdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
            if worker_s.read_exact(&mut hdr).is_err() {
                break;
            }
            let kind = hdr[0];
            let req = &hdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(hdr[41..45].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; in_len];
            if in_len > 0 && worker_s.read_exact(&mut payload).is_err() {
                break;
            }
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            let mut extra = Vec::new();
            if kind != KMTL_FRAME_VMM_RESET {
                let op = read_u32_le(req, 8);
                match op {
                    KMTL_OP_GET_DEVICE_INFO => {
                        let mut info = [0u8; KMTL_DEV_INFO_LEN];
                        info[0..4].copy_from_slice(b"V3D7");
                        info[128..136].copy_from_slice(&0x7110u64.to_le_bytes());
                        info[136..144].copy_from_slice(&(8u64 << 20).to_le_bytes());
                        info[144..152].copy_from_slice(&(8u64 << 20).to_le_bytes());
                        info[184..188].copy_from_slice(&16384u32.to_le_bytes());
                        info[188..192].copy_from_slice(
                            &(KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_COMPLETION_PAGE)
                                .to_le_bytes(),
                        );
                        resp[4..8]
                            .copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                        extra = info.to_vec();
                    }
                    KMTL_OP_GET_COMPLETION_PAGE => {
                        resp[8..16].copy_from_slice(&64u64.to_le_bytes());
                        resp[16..24].copy_from_slice(&comp_off.to_le_bytes());
                        resp[24..32].copy_from_slice(&comp_len.to_le_bytes());
                    }
                    _ => {}
                }
            }
            if worker_s.write_all(&resp).is_err() || worker_s.write_all(&extra).is_err() {
                break;
            }
        }
    });

    let shm1 = ShmBacking::new_anonymous(8 << 20).unwrap();
    let s1 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "vk1".to_string(),
                slot_id: Some(1),
                memory_bytes: 8 << 20,
                ..Default::default()
            },
            host_s,
            Arc::clone(&shm1),
            false,
        )
        .unwrap();
    assert_ne!(s1.features & KMTL_FEAT_COMPLETION_PAGE as u64, 0);
    assert_eq!(s1.bar4_offset, 8 << 20);

    let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 42, 0, 1, s1.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);

    let (cp_r, _) = harness.rpc(KMTL_OP_GET_COMPLETION_PAGE, 42, 0, 0, 0, &[], 0);
    assert_eq!(i32::from_le_bytes(cp_r[0..4].try_into().unwrap()), 0);
    assert_eq!(read_u64_le(&cp_r, 8), 64);
    assert_eq!(read_u64_le(&cp_r, 16), s1.bar4_offset + comp_off);
    assert_eq!(read_u64_le(&cp_r, 24), comp_len);

    // Seed slot 0 generation = 1, then verify mark_comp_pages_removed signals DEV_REMOVED.
    unsafe {
        let gen_ptr = shm1.host_ptr().add(comp_off as usize + 20).cast::<u32>();
        AtomicU32::from_ptr(gen_ptr).store(1, Ordering::Release);
    }
    {
        let st = metal.state.lock().unwrap();
        let slot1 = st.slots.get(&1).unwrap();
        slot1.mark_comp_pages_removed();
    }
    unsafe {
        let err_ptr = shm1.host_ptr().add(comp_off as usize + 16).cast::<i32>();
        let gen_ptr = shm1.host_ptr().add(comp_off as usize + 20).cast::<u32>();
        assert_eq!(
            AtomicI32::from_ptr(err_ptr).load(Ordering::Acquire),
            KMTL_ERR_DEV_REMOVED
        );
        assert_eq!(AtomicU32::from_ptr(gen_ptr).load(Ordering::Acquire), 2);
    }

    let _ = harness.rpc(KMTL_OP_CLIENT_CLOSE, 42, 0, 0, 0, &[], 0);
    thread::sleep(Duration::from_millis(8));
    metal
        .detach_slot(DetachRequest {
            slot_id: Some(1),
            target: None,
            timeout: Duration::from_millis(200),
            force: false,
        })
        .unwrap();
    metal
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            target: None,
            timeout: Duration::from_millis(200),
            force: false,
        })
        .unwrap();
    worker_thread.join().unwrap();
    s0_w.join().unwrap();
}

#[test]
fn bar4_aperture_reserve_splits_and_rejects_overlap() {
    let mut ap = Bar4Aperture::new(64 << 20).unwrap();
    assert!(ap.reserve(16 << 20, 8 << 20));
    assert!(!ap.reserve(16 << 20, 4 << 20)); // overlap start
    assert!(!ap.reserve(20 << 20, 8 << 20)); // overlap end
    assert!(ap.reserve(0, 16 << 20));
    assert!(ap.reserve(24 << 20, 40 << 20));
    assert!(ap.alloc(SHM_PAGE_SIZE).is_none());
    assert!(ap.free(16 << 20, 8 << 20));
    assert_eq!(ap.alloc(4 << 20), Some(16 << 20));
}

#[test]
fn kmst_header_and_slot_roundtrip() {
    let hdr = KmstHeader {
        flags: 0,
        host_page_size: 16384,
        shm_limit_bytes: 256 << 20,
        next_handle: 42,
        next_session_tok: 7,
        topology_epoch: 3,
        hotplug_next_gen: 5,
        hotplug_max_slots: 16,
        section_count: 2,
    };
    let raw = hdr.encode();
    assert_eq!(raw.len(), KMST_HDR_LEN);
    assert_eq!(KmstHeader::decode(&raw).unwrap(), hdr);
    let mut bad = raw;
    bad[0] ^= 0xff;
    assert!(KmstHeader::decode(&bad).is_err());

    let mut info = [0u8; KMTL_DEV_INFO_LEN];
    info[0..4].copy_from_slice(b"V3D7");
    let rec = KmstSlotRec {
        slot_id: 2,
        generation: 9,
        state: KMTL_SLOT_STATE_ONLINE,
        flags: KMTL_SLOT_FLAG_REMOVABLE,
        bar4_offset: 64 << 20,
        bar4_size: 32 << 20,
        private_vram_bytes: 128 << 20,
        lease_min_ns: 5_000_000,
        effective_features: (KMTL_FEAT_MULTI_DEVICE | KMTL_FEAT_GRAPHICS) as u64,
        effective_family_mask: KMTL_FAM_COMMON3 | KMTL_FAM_METAL3,
        spec: "auto".to_string(),
        info,
    };
    let mut enc = Vec::new();
    rec.encode(&mut enc);
    assert_eq!(enc.len(), KMST_SLOT_REC_LEN);
    let dec = KmstSlotRec::decode(&enc).unwrap();
    assert_eq!(dec.slot_id, 2);
    assert_eq!(dec.generation, 9);
    assert_eq!(dec.bar4_offset, 64 << 20);
    assert_eq!(dec.bar4_size, 32 << 20);
    assert_eq!(dec.spec, "auto");
    assert_eq!(&dec.info[0..4], b"V3D7");
}

#[test]
fn virtio_metal_live_checkpoint_and_restore_roundtrip() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "kido-metal-ckpt-test-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let policy = HotplugPolicy {
        max_slots: 8,
        min_lease_floor: Duration::from_millis(5),
        rate_per_sec: 100.0,
        rate_burst: 16.0,
        prewarm_pool_cap: 0,
        ..Default::default()
    };

    // Dormant VirtioMetal writes no GPU checkpoint files.
    let dormant = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
    assert!(!dormant.checkpoint_to_dir(&tmp_dir, true).unwrap());
    assert!(!tmp_dir.join(KMST_FILE_NAME).exists());

    // Spawn a checkpoint-capable mock worker for slot 0.
    let spawn_ckpt_worker = |expect_restore: bool| -> (UnixStream, JoinHandle<()>, Arc<AtomicU32>) {
        let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
        let restored_hits = Arc::new(AtomicU32::new(0));
        let hits_c = Arc::clone(&restored_hits);
        let h = thread::spawn(move || {
            loop {
                let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
                if ws.read_exact(&mut fhdr).is_err() {
                    break;
                }
                let kind = fhdr[0];
                let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
                let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
                let mut in_buf = vec![0u8; in_len];
                if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                    break;
                }
                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                let mut extra = Vec::new();
                if kind == KMTL_FRAME_CHECKPOINT {
                    let sid = read_u64_le(req, 24) as u32;
                    let sgen = (read_u64_le(req, 32) >> 32) as u32;
                    let mut secs = Vec::new();
                    let mut sc = 0u32;
                    // KMST_SEC_CLIENTS: client 7 with completion page at offset 0, 64 slots
                    let mut csec = Vec::new();
                    csec.extend_from_slice(&7u32.to_le_bytes());
                    csec.extend_from_slice(&sid.to_le_bytes());
                    csec.extend_from_slice(&sgen.to_le_bytes());
                    csec.extend_from_slice(&(2u32 | 8u32).to_le_bytes());
                    csec.extend_from_slice(&0u64.to_le_bytes());
                    csec.extend_from_slice(&0u64.to_le_bytes()); // comp_off
                    csec.extend_from_slice(&16384u64.to_le_bytes()); // comp_len
                    csec.extend_from_slice(&64u32.to_le_bytes()); // comp_cnt
                    csec.extend_from_slice(&1u64.to_le_bytes()); // mask
                    csec.extend_from_slice(&[0u8; (KMTL_MAX_COMP_SLOTS as usize) * 4]);
                    append_kmst_section(&mut secs, KMST_SEC_CLIENTS, 1, &csec, &mut sc);
                    // KMST_SEC_BUFFERS: handle 101 at offset 65536, len 65536
                    let mut bsec = Vec::new();
                    bsec.extend_from_slice(&101u64.to_le_bytes());
                    bsec.extend_from_slice(&7u32.to_le_bytes());
                    bsec.extend_from_slice(&sid.to_le_bytes());
                    bsec.extend_from_slice(&0u32.to_le_bytes());
                    bsec.extend_from_slice(&0u64.to_le_bytes());
                    bsec.extend_from_slice(&65536u64.to_le_bytes());
                    bsec.extend_from_slice(&65536u64.to_le_bytes());
                    bsec.extend_from_slice(&65536u64.to_le_bytes());
                    bsec.push(0u8);
                    bsec.extend_from_slice(&0u64.to_le_bytes());
                    append_kmst_section(&mut secs, KMST_SEC_BUFFERS, 1, &bsec, &mut sc);

                    let whdr = KmstHeader {
                        flags: 0,
                        host_page_size: 16384,
                        shm_limit_bytes: 8 << 20,
                        next_handle: 200,
                        next_session_tok: 0,
                        topology_epoch: 0,
                        hotplug_next_gen: 0,
                        hotplug_max_slots: 0,
                        section_count: sc,
                    };
                    extra.extend_from_slice(&whdr.encode());
                    extra.extend_from_slice(&secs);
                    resp[4..8].copy_from_slice(&(extra.len() as u32).to_le_bytes());
                } else if kind == KMTL_FRAME_RESTORE {
                    assert!(expect_restore);
                    let (hdr, secs) = parse_kmst_sections(&in_buf).unwrap();
                    assert_eq!(hdr.next_handle, 200);
                    assert!(secs.iter().any(|&(t, _, _)| t == KMST_SEC_SLOTS));
                    assert!(secs.iter().any(|&(t, _, _)| t == KMST_SEC_BUFFERS));
                    hits_c.fetch_add(1, Ordering::AcqRel);
                    resp[16..24].copy_from_slice(&2u64.to_le_bytes());
                } else if kind == KMTL_FRAME_VMM_RESET {
                    // ok
                } else if kind != KMTL_FRAME_GUEST_RPC && kind != KMTL_FRAME_GUEST_RPC_PREFLUSHED {
                    // Simulate legacy worker rejecting unknown FD frame kinds like kido-vk-worker.c.
                    let msg = b"unknown frame kind";
                    resp[0..4].copy_from_slice(&KMTL_ERR_INVAL.to_le_bytes());
                    resp[4..8].copy_from_slice(&(msg.len() as u32).to_le_bytes());
                    extra.extend_from_slice(msg);
                } else {
                    let opcode = read_u32_le(req, 8);
                    if opcode == KMTL_OP_GET_DEVICE_INFO {
                        let mut info = [0u8; KMTL_DEV_INFO_LEN];
                        info[0..7].copy_from_slice(b"MockGPU");
                        info[128..136].copy_from_slice(&0xCAFEu64.to_le_bytes());
                        info[136..144].copy_from_slice(&(8u64 << 20).to_le_bytes());
                        info[144..152].copy_from_slice(&(8u64 << 20).to_le_bytes());
                        info[160..168].copy_from_slice(&(KMTL_FAM_COMMON3 | KMTL_FAM_METAL3).to_le_bytes());
                        info[168..172].copy_from_slice(&1024u32.to_le_bytes());
                        info[172..176].copy_from_slice(&1024u32.to_le_bytes());
                        info[176..180].copy_from_slice(&64u32.to_le_bytes());
                        info[180..184].copy_from_slice(&16384u32.to_le_bytes());
                        info[184..188].copy_from_slice(&16384u32.to_le_bytes());
                        let feats = KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_GRAPHICS | KMTL_FEAT_COMPLETION_PAGE;
                        info[188..192].copy_from_slice(&feats.to_le_bytes());
                        resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                        extra.extend_from_slice(&info);
                    }
                }
                if ws.write_all(&resp).is_err() {
                    break;
                }
                if !extra.is_empty() && ws.write_all(&extra).is_err() {
                    break;
                }
            }
        });
        (vmm_sock, h, restored_hits)
    };

    let metal1 = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
    let (sock1, w1, _) = spawn_ckpt_worker(false);
    let shm1 = ShmBacking::new_anonymous(8 << 20).unwrap();
    // Write recognizable BAR4 data at offset 65536 (rest stays zero holes).
    unsafe {
        let p = shm1.host_ptr().add(65536);
        std::ptr::copy_nonoverlapping(b"LIVE-GPU-FORK-OK".as_ptr(), p, 16);
    }
    let s0 = metal1
        .attach_slot_with_stream(
            AttachRequest {
                spec: "auto".to_string(),
                slot_id: Some(0),
                memory_bytes: 8 << 20,
                ..Default::default()
            },
            sock1,
            Arc::clone(&shm1),
            false,
        )
        .unwrap();
    assert_eq!(s0.slot_id, 0);

    metal1.quiesce_for_snapshot().unwrap();
    assert!(metal1.checkpoint_to_dir(&tmp_dir, true).unwrap());
    assert_eq!(peek_kmst_bar_size(&tmp_dir), Some(64 << 20));
    assert!(tmp_dir.join(KMST_BAR4_FILE_NAME).exists());

    // Restore into a brand-new VirtioMetal and verify BAR4 bytes + slot metadata!
    let metal2 = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let mut child_threads = Vec::new();
    let mut child_hits = Vec::new();
    let restored = metal2
        .restore_from_snapshot_dir_with_factory(&tmp_dir, |_spec, bar4_size, load_fn| {
            let shm = ShmBacking::new_anonymous(bar4_size)?;
            load_fn(&shm)?;
            let (mut sock, th, hits) = spawn_ckpt_worker(true);
            let (raw_dev_info, device_name) =
                handshake_worker_stream(&mut sock, Duration::from_secs(5))?;
            child_threads.push(th);
            child_hits.push(hits);
            Ok(RestoredWorker {
                sock: Some(sock),
                shm: Some(shm),
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                child: None,
                shader_cache: None,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                display_channel: None,
                raw_dev_info,
                device_name,
            })
        })
        .unwrap();
    assert!(restored);
    assert_eq!(child_hits.len(), 1);
    assert_eq!(child_hits[0].load(Ordering::Acquire), 1);

    let slots2 = metal2.list_slots();
    assert_eq!(slots2.len(), 1);
    assert_eq!(slots2[0].slot_id, s0.slot_id);
    assert_eq!(slots2[0].generation, s0.generation);
    assert_eq!(slots2[0].bar4_offset, s0.bar4_offset);
    assert_eq!(slots2[0].bar4_size, s0.bar4_size);
    assert_eq!(slots2[0].active_clients, 1);

    {
        let st2 = metal2.state.lock().unwrap();
        assert!(st2.clients.contains_key(&7));
        let rt2 = st2.slots.get(&0).unwrap();
        assert_eq!(
            rt2.tracked_buffers.lock().unwrap().get(&(7, 101)),
            Some(&65536)
        );
        assert_eq!(
            rt2.tracked_comp_pages.lock().unwrap().get(&7),
            Some(&(0, 64))
        );
        let mut got = [0u8; 16];
        unsafe {
            std::ptr::copy_nonoverlapping(rt2.shm.host_ptr().add(65536), got.as_mut_ptr(), 16);
        }
        assert_eq!(&got, b"LIVE-GPU-FORK-OK");
    }

    metal1.shutdown();
    metal2.shutdown();
    w1.join().unwrap();
    for th in child_threads {
        th.join().unwrap();
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

fn recv_frame_with_opt_fd(
    sock: &mut UnixStream,
) -> io::Result<([u8; 1 + KMTL_REQ_HDR_LEN + 8], Option<File>)> {
    use std::os::unix::io::FromRawFd;

    let mut hdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
    let mut received_fd: Option<File> = None;
    let mut got = 0usize;
    while got < hdr.len() {
        let mut iov = libc::iovec {
            iov_base: unsafe { hdr.as_mut_ptr().add(got) }.cast::<libc::c_void>(),
            iov_len: hdr.len() - got,
        };
        let mut cmsg_buf = [0u64; 16];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = std::mem::size_of_val(&cmsg_buf) as _;
        let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed during recvmsg",
            ));
        }
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET
                    && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                {
                    let fd_ptr = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                    let raw_fd = std::ptr::read_unaligned(fd_ptr);
                    if received_fd.is_none() {
                        received_fd = Some(File::from_raw_fd(raw_fd));
                    } else {
                        libc::close(raw_fd);
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        got += n as usize;
    }
    Ok((hdr, received_fd))
}

#[test]
fn oss_unrestricted_defaults_and_explicit_quota_enforcement() {
    // Default unrestricted policy, BAR size ceiling, and virtqueue size.
    assert_eq!(MAX_GPU_MIB, (MAX_GPU_BAR_BYTES >> 20) as usize);
    assert_eq!(MAX_GPU_MIB, 16 * 1024 * 1024);
    assert_eq!(QUEUE_MAX_SIZE, 1024);

    let def: MetalPolicy = MetalPolicy::default();
    assert_eq!(def.max_slots, u32::MAX);
    assert_eq!(def.rate_per_sec, 0.0);
    assert_eq!(def.rate_burst, 0.0);
    assert_eq!(def.prewarm_pool_cap, usize::MAX);
    assert_eq!(def.gpu_drain_timeout, Some(Duration::from_secs(30)));

    // Unrestricted OSS default allows rapid burst attach/detach with zero rate-limit rejections
    // and uncapped prewarm pooling.
    let open_policy = MetalPolicy {
        min_lease_floor: Duration::ZERO,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(256u64 << 20, open_policy, None, None, None).unwrap();
    assert_eq!(
        VirtioMetalAdapter(Arc::clone(&metal)).queue_max_sizes(),
        &[1024, 1024]
    );

    let mut threads = Vec::new();
    for i in 0u32..10 {
        let (sock, th) = spawn_mock_worker(MockWorkerBehavior::fast("OpenGPU", 0x700 + i as u64));
        threads.push(th);
        metal
            .attach_slot_with_stream(
                AttachRequest {
                    spec: format!("open:{i}"),
                    slot_id: Some(i),
                    memory_bytes: 4 << 20,
                    lease_min: Duration::ZERO,
                    ..Default::default()
                },
                sock,
                ShmBacking::new_anonymous(4 << 20).unwrap(),
                true,
            )
            .unwrap();
    }
    assert_eq!(metal.active_device_count(), 10);
    thread::sleep(Duration::from_millis(8));
    for i in 0u32..10 {
        metal
            .detach_slot(DetachRequest {
                slot_id: Some(i),
                target: None,
                timeout: Duration::from_millis(200),
                force: false,
            })
            .unwrap();
    }
    assert_eq!(metal.prewarmed_count(), 10);
    metal.drain_prewarmed_pool();
    assert_eq!(metal.prewarmed_count(), 0);

    // >64 concurrent RPCs queued behind a gated command buffer succeed without NOMEM.
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let mut b = MockWorkerBehavior::fast("DeepQueueGPU", 0x888);
    b.commit_gate = Some(Arc::clone(&gate));
    b.commit_entered = Some(Arc::clone(&entered));
    let (qsock, qw) = spawn_mock_worker(b);
    threads.push(qw);
    let s0 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "deep".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            qsock,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    let harness = TestVirtioHarness::with_queue_size(Arc::clone(&metal), 256);
    let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 1, 0, 0, s0.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);

    let (cb_head, cb_resp) =
        harness.submit_async(KMTL_OP_COMMIT_COMMAND_BUFFER, 1, 1, 0, 0, &[], 0);
    {
        let mut g = entered.0.lock().unwrap();
        while !*g {
            g = entered.1.wait(g).unwrap();
        }
    }
    // Enqueue 95 additional RPCs (96 total > old 64-job sync_channel cap).
    let mut resp_gpas = vec![(cb_head, cb_resp)];
    for _ in 0..95 {
        resp_gpas.push(harness.submit_async(KMTL_OP_CREATE_BUFFER, 1, 0, 4096, 0, &[], 0));
    }
    {
        let mut g = gate.0.lock().unwrap();
        *g = true;
        gate.1.notify_all();
    }
    let mut completed = 0usize;
    while completed < resp_gpas.len() {
        assert!(
            harness.wait_completion(Duration::from_secs(5)).is_some(),
            "timed out waiting for completion {completed}/{}",
            resp_gpas.len()
        );
        completed += 1;
    }
    for &(_, resp_gpa) in &resp_gpas {
        let mut hdr = [0u8; KMTL_RESP_HDR_LEN];
        harness.mem.read_slice(resp_gpa, &mut hdr).unwrap();
        assert_eq!(i32::from_le_bytes(hdr[0..4].try_into().unwrap()), 0);
    }
    metal.shutdown();
    for th in threads {
        th.join().unwrap();
    }

    // Explicit finite quota policy still strictly enforces max_slots and rate_burst.
    let slot_capped_policy = MetalPolicy {
        max_slots: 1,
        min_lease_floor: Duration::ZERO,
        prewarm_pool_cap: 0,
        ..Default::default()
    };
    let slot_capped =
        VirtioMetal::new_dormant(64u64 << 20, slot_capped_policy, None, None, None).unwrap();
    let (sc0, sw0) = spawn_mock_worker(MockWorkerBehavior::fast("SlotCap0", 0x8F0));
    slot_capped
        .attach_slot_with_stream(
            AttachRequest {
                spec: "sc0".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sc0,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    let (sc1, sw1) = spawn_mock_worker(MockWorkerBehavior::fast("SlotCap1", 0x8F1));
    let slot_err = slot_capped
        .attach_slot_with_stream(
            AttachRequest {
                spec: "sc1".to_string(),
                slot_id: Some(1),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sc1,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap_err();
    assert!(
        slot_err.contains("max_slots") || slot_err.contains("ENOSPC"),
        "expected max_slots limit error, got: {slot_err}"
    );
    slot_capped.shutdown();
    sw0.join().unwrap();
    sw1.join().unwrap();

    let tight_policy = MetalPolicy {
        max_slots: 16,
        min_lease_floor: Duration::ZERO,
        rate_per_sec: 1.0,
        rate_burst: 1.0,
        prewarm_pool_cap: 0,
        ..Default::default()
    };
    let tight = VirtioMetal::new_dormant(64u64 << 20, tight_policy, None, None, None).unwrap();
    let (ts0, tw0) = spawn_mock_worker(MockWorkerBehavior::fast("Quota0", 0x900));
    tight
        .attach_slot_with_stream(
            AttachRequest {
                spec: "q0".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            ts0,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    let (ts1, tw1) = spawn_mock_worker(MockWorkerBehavior::fast("Quota1", 0x901));
    let err = tight
        .attach_slot_with_stream(
            AttachRequest {
                spec: "q1".to_string(),
                slot_id: Some(1),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            ts1,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap_err();
    assert!(err.contains("EBUSY"), "expected rate-limit EBUSY, got: {err}");
    tight.shutdown();
    tw0.join().unwrap();
    tw1.join().unwrap();
}

#[test]
fn scm_rights_fd_checkpoint_and_restore_over_256mib_sparse_kmst() {
    const SPARSE_BUF_BYTES: u64 = 300 * 1024 * 1024; // 300 MiB (> 256 MiB KMST_MAX_BLOB_BYTES)
    const HEAD_TAG: &[u8] = b"HEAD-300M";
    const TAIL_TAG: &[u8] = b"TAIL-300M";

    static TEST_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let tmp_dir = std::env::temp_dir().join(format!(
        "kido-metal-fd-ckpt-300m-{}-{}",
        std::process::id(),
        TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let observed_drain_ms = Arc::new(AtomicU64::new(u64::MAX));
    let restore_verified = Arc::new(AtomicU32::new(0));

    let spawn_fd_worker = |obs_drain: Arc<AtomicU64>,
                           obs_restore: Arc<AtomicU32>|
     -> (UnixStream, JoinHandle<()>) {
        let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || {
            loop {
                let Ok((fhdr, opt_fd)) = recv_frame_with_opt_fd(&mut ws) else {
                    break;
                };
                let kind = fhdr[0];
                let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
                let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
                let out_cap = u32::from_le_bytes(fhdr[45..49].try_into().unwrap());
                let mut in_buf = vec![0u8; in_len];
                if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                    break;
                }
                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                let mut extra = Vec::new();
                if kind == KMTL_FRAME_CHECKPOINT_FD {
                    assert_eq!(in_len, 0);
                    assert_eq!(out_cap, 1024);
                    let mut fd_file = opt_fd.expect("expected SCM_RIGHTS writable FD");
                    let drain_ms = read_u64_le(req, 16);
                    let sid = read_u64_le(req, 24) as u32;
                    let arg1 = read_u64_le(req, 32);
                    let sgen = (arg1 >> 32) as u32;
                    obs_drain.store(drain_ms, Ordering::Release);

                    // Write header + KMST_SEC_CLIENTS + 300 MiB sparse KMST_SEC_BUFFERS.
                    let mut csec = Vec::new();
                    csec.extend_from_slice(&7u32.to_le_bytes());
                    csec.extend_from_slice(&sid.to_le_bytes());
                    csec.extend_from_slice(&sgen.to_le_bytes());
                    csec.extend_from_slice(&(2u32 | 8u32).to_le_bytes());
                    csec.extend_from_slice(&0u64.to_le_bytes());
                    csec.extend_from_slice(&0u64.to_le_bytes());
                    csec.extend_from_slice(&16384u64.to_le_bytes());
                    csec.extend_from_slice(&64u32.to_le_bytes());
                    csec.extend_from_slice(&1u64.to_le_bytes());
                    csec.extend_from_slice(&[0u8; (KMTL_MAX_COMP_SLOTS as usize) * 4]);

                    let mut bmeta = Vec::with_capacity(61);
                    bmeta.extend_from_slice(&505u64.to_le_bytes()); // handle
                    bmeta.extend_from_slice(&7u32.to_le_bytes()); // client_id
                    bmeta.extend_from_slice(&sid.to_le_bytes()); // slot_id
                    bmeta.extend_from_slice(&0u32.to_le_bytes()); // flags
                    bmeta.extend_from_slice(&0u64.to_le_bytes()); // opts
                    bmeta.extend_from_slice(&KMTL_SHM_OFFSET_NONE.to_le_bytes()); // private buf
                    bmeta.extend_from_slice(&SPARSE_BUF_BYTES.to_le_bytes()); // alloc_len
                    bmeta.extend_from_slice(&SPARSE_BUF_BYTES.to_le_bytes()); // req_len
                    bmeta.push(1u8); // has_data
                    bmeta.extend_from_slice(&SPARSE_BUF_BYTES.to_le_bytes()); // data_len = 300 MiB
                    assert_eq!(bmeta.len(), 61);

                    let whdr = KmstHeader {
                        flags: 0,
                        host_page_size: 16384,
                        shm_limit_bytes: 8 << 20,
                        next_handle: 999,
                        next_session_tok: 0,
                        topology_epoch: 0,
                        hotplug_next_gen: 0,
                        hotplug_max_slots: 0,
                        section_count: 2,
                    };
                    fd_file.write_all(&whdr.encode()).unwrap();
                    let mut sc = 0u32;
                    write_kmst_section_to_file(&mut fd_file, KMST_SEC_CLIENTS, 1, &csec, &mut sc)
                        .unwrap();
                    let bsec_len = 61u64 + SPARSE_BUF_BYTES;
                    write_kmst_section_hdr(&mut fd_file, KMST_SEC_BUFFERS, 1, bsec_len)
                        .unwrap();
                    fd_file.write_all(&bmeta).unwrap();
                    let payload_start = fd_file.stream_position().unwrap();
                    fd_file.write_all(HEAD_TAG).unwrap();
                    fd_file
                        .seek(SeekFrom::Start(
                            payload_start + SPARSE_BUF_BYTES - TAIL_TAG.len() as u64,
                        ))
                        .unwrap();
                    fd_file.write_all(TAIL_TAG).unwrap();
                    fd_file.flush().unwrap();
                } else if kind == KMTL_FRAME_RESTORE_FD {
                    assert_eq!(in_len, 0);
                    assert_eq!(out_cap, 1024);
                    let mut fd_file = opt_fd.expect("expected SCM_RIGHTS read-only FD");
                    let sid = read_u64_le(req, 24) as u32;
                    let advertised_len = read_u64_le(req, 32);
                    let actual_len = fd_file.metadata().unwrap().len();
                    assert_eq!(sid, 0);
                    assert_eq!(advertised_len, actual_len);
                    assert!(actual_len > KMST_MAX_BLOB_BYTES as u64);

                    let (hdr, secs) = scan_kmst_file_sections(&mut fd_file).unwrap();
                    assert_eq!(hdr.next_handle, 999);
                    let &(_, count, bstart, blen) = secs
                        .iter()
                        .find(|&&(t, _, _, _)| t == KMST_SEC_BUFFERS)
                        .expect("missing KMST_SEC_BUFFERS");
                    assert_eq!(count, 1);
                    assert_eq!(blen, 61 + SPARSE_BUF_BYTES);
                    fd_file.seek(SeekFrom::Start(bstart + 61)).unwrap();
                    let mut head = [0u8; 9];
                    fd_file.read_exact(&mut head).unwrap();
                    assert_eq!(&head, HEAD_TAG);
                    fd_file
                        .seek(SeekFrom::Start(
                            bstart + 61 + SPARSE_BUF_BYTES - TAIL_TAG.len() as u64,
                        ))
                        .unwrap();
                    let mut tail = [0u8; 9];
                    fd_file.read_exact(&mut tail).unwrap();
                    assert_eq!(&tail, TAIL_TAG);

                    obs_restore.fetch_add(1, Ordering::AcqRel);
                    resp[16..24].copy_from_slice(&2u64.to_le_bytes());
                } else if kind == KMTL_FRAME_VMM_RESET {
                    // ok
                } else {
                    let opcode = read_u32_le(req, 8);
                    if opcode == KMTL_OP_GET_DEVICE_INFO {
                        let mut info = [0u8; KMTL_DEV_INFO_LEN];
                        info[0..7].copy_from_slice(b"FdGPU01");
                        info[128..136].copy_from_slice(&0xF00Du64.to_le_bytes());
                        info[136..144].copy_from_slice(&(8u64 << 20).to_le_bytes());
                        info[144..152].copy_from_slice(&(8u64 << 20).to_le_bytes());
                        info[160..168]
                            .copy_from_slice(&(KMTL_FAM_COMMON3 | KMTL_FAM_METAL3).to_le_bytes());
                        info[184..188].copy_from_slice(&16384u32.to_le_bytes());
                        let feats = KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_COMPLETION_PAGE;
                        info[188..192].copy_from_slice(&feats.to_le_bytes());
                        resp[4..8]
                            .copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                        extra.extend_from_slice(&info);
                    }
                }
                if ws.write_all(&resp).is_err() {
                    break;
                }
                if !extra.is_empty() && ws.write_all(&extra).is_err() {
                    break;
                }
            }
        });
        (vmm_sock, h)
    };

    let policy = MetalPolicy {
        min_lease_floor: Duration::ZERO,
        prewarm_pool_cap: 0,
        gpu_drain_timeout: Some(Duration::from_millis(4321)),
        ..Default::default()
    };
    let metal1 = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
    let (sock1, w1) = spawn_fd_worker(
        Arc::clone(&observed_drain_ms),
        Arc::clone(&restore_verified),
    );
    metal1
        .attach_slot_with_stream(
            AttachRequest {
                spec: "auto".to_string(),
                slot_id: Some(0),
                memory_bytes: 8 << 20,
                ..Default::default()
            },
            sock1,
            ShmBacking::new_anonymous(8 << 20).unwrap(),
            false,
        )
        .unwrap();

    metal1.quiesce_for_snapshot().unwrap();
    assert!(metal1.checkpoint_to_dir(&tmp_dir, true).unwrap());
    assert_eq!(observed_drain_ms.load(Ordering::Acquire), 4321);
    let kmst_len = std::fs::metadata(tmp_dir.join(KMST_FILE_NAME))
        .unwrap()
        .len();
    assert!(
        kmst_len > SPARSE_BUF_BYTES && kmst_len > KMST_MAX_BLOB_BYTES as u64,
        "expected >300 MiB merged KMST file, got {kmst_len}"
    );

    let metal2 = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let mut child_threads = Vec::new();
    let restored = metal2
        .restore_from_snapshot_dir_with_factory(&tmp_dir, |_spec, bar4_size, load_fn| {
            let shm = ShmBacking::new_anonymous(bar4_size)?;
            load_fn(&shm)?;
            let (mut sock, th) = spawn_fd_worker(
                Arc::clone(&observed_drain_ms),
                Arc::clone(&restore_verified),
            );
            let (raw_dev_info, device_name) =
                handshake_worker_stream(&mut sock, Duration::from_secs(5))?;
            child_threads.push(th);
            Ok(RestoredWorker {
                sock: Some(sock),
                shm: Some(shm),
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                child: None,
                shader_cache: None,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                display_channel: None,
                raw_dev_info,
                device_name,
            })
        })
        .unwrap();
    assert!(restored);
    assert_eq!(restore_verified.load(Ordering::Acquire), 1);

    {
        let st2 = metal2.state.lock().unwrap();
        assert!(st2.clients.contains_key(&7));
        let rt2 = st2.slots.get(&0).unwrap();
        assert_eq!(
            rt2.tracked_buffers.lock().unwrap().get(&(7, 505)),
            Some(&SPARSE_BUF_BYTES)
        );
    }

    metal1.shutdown();
    metal2.shutdown();
    w1.join().unwrap();
    for th in child_threads {
        th.join().unwrap();
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn checkpoint_drain_timeout_ebusy_preserves_socket_and_unlimited_zero() {
    static TEST_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let tmp_dir = std::env::temp_dir().join(format!(
        "kido-metal-ebusy-test-{}-{}",
        std::process::id(),
        TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let fail_first = Arc::new(AtomicBool::new(true));
    let fail_c = Arc::clone(&fail_first);
    let seen_drain_ms = Arc::new(Mutex::new(Vec::<u64>::new()));
    let seen_c = Arc::clone(&seen_drain_ms);

    let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
    let worker = thread::spawn(move || {
        loop {
            let Ok((fhdr, opt_fd)) = recv_frame_with_opt_fd(&mut ws) else {
                break;
            };
            let kind = fhdr[0];
            let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
            let mut in_buf = vec![0u8; in_len];
            if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                break;
            }
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            let mut extra = Vec::new();
            if kind == KMTL_FRAME_CHECKPOINT_FD {
                seen_c.lock().unwrap().push(read_u64_le(req, 16));
                if fail_c.swap(false, Ordering::AcqRel) {
                    let msg = b"gpu drain fence busy";
                    resp[0..4].copy_from_slice(&KMTL_ERR_BUSY.to_le_bytes());
                    resp[4..8].copy_from_slice(&(msg.len() as u32).to_le_bytes());
                    extra.extend_from_slice(msg);
                } else {
                    let mut f = opt_fd.expect("expected writable checkpoint FD");
                    let whdr = KmstHeader {
                        flags: 0,
                        host_page_size: 16384,
                        shm_limit_bytes: 4 << 20,
                        next_handle: 10,
                        next_session_tok: 0,
                        topology_epoch: 0,
                        hotplug_next_gen: 0,
                        hotplug_max_slots: 0,
                        section_count: 0,
                    };
                    f.write_all(&whdr.encode()).unwrap();
                    f.flush().unwrap();
                }
            } else if kind != KMTL_FRAME_VMM_RESET {
                let opcode = read_u32_le(req, 8);
                if opcode == KMTL_OP_GET_DEVICE_INFO {
                    let mut info = [0u8; KMTL_DEV_INFO_LEN];
                    info[0..7].copy_from_slice(b"BusyGPU");
                    info[128..136].copy_from_slice(&0xBEEFu64.to_le_bytes());
                    info[136..144].copy_from_slice(&(4u64 << 20).to_le_bytes());
                    info[144..152].copy_from_slice(&(4u64 << 20).to_le_bytes());
                    info[184..188].copy_from_slice(&16384u32.to_le_bytes());
                    info[188..192].copy_from_slice(&KMTL_FEAT_UNIFIED_MEMORY.to_le_bytes());
                    resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                    extra.extend_from_slice(&info);
                }
            }
            if ws.write_all(&resp).is_err() {
                break;
            }
            if !extra.is_empty() && ws.write_all(&extra).is_err() {
                break;
            }
        }
    });

    let policy_none = MetalPolicy {
        min_lease_floor: Duration::ZERO,
        prewarm_pool_cap: 0,
        gpu_drain_timeout: None,
        ..Default::default()
    };
    assert_eq!(policy_none.effective_drain_timeout(), None);
    assert_eq!(
        MetalPolicy {
            gpu_drain_timeout: Some(Duration::ZERO),
            ..Default::default()
        }
        .effective_drain_timeout(),
        None
    );

    let metal = VirtioMetal::new_dormant(64 << 20, policy_none, None, None, None).unwrap();
    metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "busy".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            vmm_sock,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();

    // First checkpoint hits KMTL_ERR_BUSY -> propagated as EBUSY, temp files cleaned up, socket stays alive!
    let err = metal.checkpoint_to_dir(&tmp_dir, true).unwrap_err();
    assert!(err.contains("EBUSY"), "expected EBUSY, got: {err}");
    assert!(!tmp_dir.join(KMST_FILE_NAME).exists());
    assert_eq!(std::fs::read_dir(&tmp_dir).unwrap().count(), 0);

    // Retry checkpoint on the SAME slot succeeds (proving socket stayed healthy after EBUSY).
    assert!(metal.checkpoint_to_dir(&tmp_dir, false).unwrap());
    assert!(tmp_dir.join(KMST_FILE_NAME).exists());
    // Unlimited drain timeout sends u64::MAX on KMTL_FRAME_CHECKPOINT_FD (matching vk_checkpoint_save.c).
    assert_eq!(*seen_drain_ms.lock().unwrap(), vec![u64::MAX, u64::MAX]);

    metal.shutdown();
    worker.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // Verify quiesce_for_snapshot handles huge Duration without Instant::now() + d overflow panic.
    let policy_huge = MetalPolicy {
        min_lease_floor: Duration::ZERO,
        prewarm_pool_cap: 0,
        gpu_drain_timeout: Some(Duration::MAX),
        ..Default::default()
    };
    let metal_huge =
        VirtioMetal::new_dormant(64 << 20, policy_huge, None, None, None).unwrap();
    assert!(metal_huge.quiesce_for_snapshot().is_ok());
    metal_huge.shutdown();
}

#[test]
fn queue_max_size_inflight_cap_and_reset_wake_coalescing() {
    let policy = MetalPolicy {
        min_lease_floor: Duration::ZERO,
        prewarm_pool_cap: 0,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64u64 << 20, policy, None, None, None).unwrap();
    let harness = TestVirtioHarness::new(Arc::clone(&metal));

    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let mut b = MockWorkerBehavior::fast("CapResetGPU", 0xAB1);
    b.commit_gate = Some(Arc::clone(&gate));
    b.commit_entered = Some(Arc::clone(&entered));
    let reset_count = Arc::clone(&b.reset_count);
    let (sock, w) = spawn_mock_worker(b);

    let s0 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "cap".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();

    let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 5, 0, 0, s0.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);

    // 1. Simulate slot at QUEUE_MAX_SIZE (1024) inflight RPCs -> next RPC rejected with NOMEM.
    let slot_arc = {
        let st = metal.state.lock().unwrap();
        Arc::clone(st.slots.get(&0).unwrap())
    };
    slot_arc
        .inflight_rpcs
        .store(QUEUE_MAX_SIZE as usize, Ordering::Release);
    let (nomem_r, _) = harness.rpc(KMTL_OP_CREATE_BUFFER, 5, 0, 4096, 0, &[], 0);
    assert_eq!(
        i32::from_le_bytes(nomem_r[0..4].try_into().unwrap()),
        KMTL_ERR_NOMEM
    );
    assert_eq!(
        slot_arc.inflight_rpcs.load(Ordering::Acquire),
        QUEUE_MAX_SIZE as usize
    );
    assert_eq!(metal.inflight_bytes.load(Ordering::Acquire), 0);

    // Restoring inflight_rpcs allows subsequent RPCs cleanly.
    slot_arc.inflight_rpcs.store(0, Ordering::Release);
    let (ok_r, _) = harness.rpc(KMTL_OP_CREATE_BUFFER, 5, 0, 4096, 0, &[], 0);
    assert_eq!(i32::from_le_bytes(ok_r[0..4].try_into().unwrap()), 0);

    // 2. Block worker inside COMMIT_COMMAND_BUFFER, fire 100 rapid resets -> WakeReset coalesces.
    let (cb_head, _) = harness.submit_async(KMTL_OP_COMMIT_COMMAND_BUFFER, 5, 1, 0, 0, &[], 0);
    {
        let mut g = entered.0.lock().unwrap();
        while !*g {
            g = entered.1.wait(g).unwrap();
        }
    }
    let adapter = VirtioMetalAdapter(Arc::clone(&metal));
    for _ in 0..100 {
        adapter.reset();
    }
    assert!(slot_arc.reset_wake_pending.load(Ordering::Acquire));

    // Release worker gate; all 100 resets coalesce into 1 KMTL_FRAME_VMM_RESET.
    {
        let mut g = gate.0.lock().unwrap();
        *g = true;
        gate.1.notify_all();
    }
    let (done_head, _) = harness.wait_completion(Duration::from_secs(2)).unwrap();
    assert_eq!(done_head, cb_head);
    metal.quiesce_for_snapshot().unwrap();
    assert_eq!(reset_count.load(Ordering::Acquire), 1);
    assert!(!slot_arc.reset_wake_pending.load(Ordering::Acquire));

    // A fresh reset after draining still wakes the worker and increments reset_count to 2.
    adapter.reset();
    metal.quiesce_for_snapshot().unwrap();
    assert_eq!(reset_count.load(Ordering::Acquire), 2);

    metal.shutdown();
    w.join().unwrap();
}

#[test]
fn crafted_sparse_kmst_buffers_huge_count_rejected_without_oom() {
    static SPARSE_BAD_SEQ: AtomicU64 = AtomicU64::new(1);
    let path = std::env::temp_dir().join(format!(
        "kido-kmst-huge-cnt-{}-{}.kmst",
        std::process::id(),
        SPARSE_BAD_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path);

    // 2_000_000 records * 61 B = 122 MB > 64 MiB KMST_MAX_META_BYTES, backed by a sparse hole.
    let fake_count: u32 = 2_000_000;
    let fake_sec_len: u64 = (fake_count as u64) * 61;
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let hdr = KmstHeader {
            flags: 0,
            host_page_size: 16384,
            shm_limit_bytes: 64 << 20,
            next_handle: 1,
            next_session_tok: 0,
            topology_epoch: 1,
            hotplug_next_gen: 1,
            hotplug_max_slots: u32::MAX,
            section_count: 1,
        };
        f.write_all(&hdr.encode()).unwrap();
        write_kmst_section_hdr(&mut f, KMST_SEC_BUFFERS, fake_count, fake_sec_len).unwrap();
        f.set_len(KMST_HDR_LEN as u64 + KMST_SEC_HDR_LEN as u64 + fake_sec_len)
            .unwrap();
    }

    let start = Instant::now();
    let mut ro = open_regular_readonly(&path).unwrap();
    let err = parse_kmst_meta_from_file(&mut ro)
        .err()
        .expect("expected huge buffer metadata count to be rejected");
    assert!(
        err.contains("safety bound"),
        "unexpected error for huge KMST_SEC_BUFFERS count: {err}"
    );
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "rejection should happen before looping over 2M records"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn worker_resource_limit_args_drain_timeout_clamped_and_scoped_to_vk_worker() {
    let vk = Path::new("/usr/local/libexec/kido/kido-vk-worker");
    let vk_arch = Path::new("/opt/bin/kido-vk-worker-aarch64");
    let third_party = Path::new("/usr/local/bin/custom-metal-worker");

    let drain_val = |args: &[String]| -> String {
        let idx = args
            .iter()
            .position(|a| a == "--gpu-drain-timeout")
            .expect("--gpu-drain-timeout missing");
        args[idx + 1].clone()
    };

    assert_eq!(
        drain_val(&VirtioMetal::worker_resource_limit_args(
            vk,
            64u64 << 20,
            Some(Duration::from_secs(30))
        )),
        "30000"
    );
    assert_eq!(
        drain_val(&VirtioMetal::worker_resource_limit_args(vk, 64u64 << 20, None)),
        "30000"
    );
    assert_eq!(
        drain_val(&VirtioMetal::worker_resource_limit_args(
            vk_arch,
            64u64 << 20,
            Some(Duration::from_millis(4500))
        )),
        "4500"
    );
    // Oversized drain timeouts clamp strictly to KMTL_CAP_TIMEOUT_MS (3,600,000 ms).
    assert_eq!(
        drain_val(&VirtioMetal::worker_resource_limit_args(
            vk,
            64u64 << 20,
            Some(Duration::from_secs(99_999))
        )),
        "3600000"
    );
    assert!(VirtioMetal::worker_resource_limit_args(
        third_party,
        64u64 << 20,
        Some(Duration::from_secs(30))
    )
    .is_empty());

    // Chunk split caps are omitted by default so kido-vk-worker uses its GPU profile limits,
    // and emitted only when explicitly configured with positive overrides.
    let default_args = VirtioMetal::worker_resource_limit_args_with_chunk_overrides(
        vk,
        64u64 << 20,
        None,
        None,
        None,
    );
    assert!(!default_args.iter().any(|a| a == "--max-chunk-dispatches"));
    assert!(!default_args.iter().any(|a| a == "--max-chunk-workgroups"));

    let zero_args = VirtioMetal::worker_resource_limit_args_with_chunk_overrides(
        vk,
        64u64 << 20,
        None,
        Some(0),
        Some(0),
    );
    assert!(!zero_args.iter().any(|a| a == "--max-chunk-dispatches"));
    assert!(!zero_args.iter().any(|a| a == "--max-chunk-workgroups"));

    assert_eq!(
        VirtioMetal::resolve_worker_chunk_limits(None, None),
        (None, None)
    );
    assert_eq!(
        VirtioMetal::resolve_worker_chunk_limits(Some("0"), Some("  ")),
        (None, None)
    );
    assert_eq!(
        VirtioMetal::resolve_worker_chunk_limits(Some("bad"), Some("-1")),
        (None, None)
    );
    assert_eq!(
        VirtioMetal::resolve_worker_chunk_limits(Some("512"), Some("8388608")),
        (Some(512), Some(8_388_608))
    );

    let override_args = VirtioMetal::worker_resource_limit_args_with_chunk_overrides(
        vk,
        64u64 << 20,
        None,
        Some(512),
        Some(8_388_608),
    );
    let flag_val = |args: &[String], flag: &str| -> String {
        let idx = args
            .iter()
            .position(|a| a == flag)
            .unwrap_or_else(|| panic!("{flag} missing"));
        args[idx + 1].clone()
    };
    assert_eq!(flag_val(&override_args, "--max-chunk-dispatches"), "512");
    assert_eq!(
        flag_val(&override_args, "--max-chunk-workgroups"),
        "8388608"
    );

    // Per-VM VRAM cap bounds UMA hosts to <= 50% host RAM while honoring explicit overrides.
    assert_eq!(
        VirtioMetal::resolve_worker_max_vram_bytes(2u64 << 30, Some(16u64 << 30), None),
        4u64 << 30
    );
    assert_eq!(
        VirtioMetal::resolve_worker_max_vram_bytes(512u64 << 20, Some(8u64 << 30), None),
        2u64 << 30
    );
    assert_eq!(
        VirtioMetal::resolve_worker_max_vram_bytes(4u64 << 30, Some(6u64 << 30), None),
        4u64 << 30
    );
    assert_eq!(
        VirtioMetal::resolve_worker_max_vram_bytes(
            512u64 << 20,
            Some(16u64 << 30),
            Some("12884901888")
        ),
        12u64 << 30
    );
    assert_eq!(
        VirtioMetal::resolve_worker_max_vram_bytes(2u64 << 30, Some(16u64 << 30), Some("0")),
        4u64 << 30
    );
    assert_eq!(
        VirtioMetal::resolve_worker_max_vram_bytes(2u64 << 30, Some(16u64 << 30), Some("1024")),
        2u64 << 30
    );
}

#[test]
fn isolated_shader_cache_dir_0700_env_isolation_and_teardown_cleanup() {
    let base = TempTestDir::new("strict-shader-cache");
    let c1 = IsolatedShaderCacheDir::create(Some(base.path())).unwrap();
    let c2 = IsolatedShaderCacheDir::create(Some(base.path())).unwrap();
    assert_ne!(c1.root(), c2.root(), "distinct VMs must never share shader cache dirs");

    for root in [c1.root(), c2.root()] {
        let meta = std::fs::symlink_metadata(root).unwrap();
        assert!(meta.is_dir() && !meta.file_type().is_symlink());
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    }

    let envs = c1.env_pairs();
    let get_env = |k: &str| {
        envs.iter()
            .find(|(ek, _)| *ek == k)
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    assert_eq!(get_env("KIDO_ISOLATION"), "strict");
    for key in [
        "MESA_SHADER_CACHE_DIR",
        "MESA_GLSL_CACHE_DIR",
        "XDG_CACHE_HOME",
        "__GL_SHADER_DISK_CACHE_PATH",
        "NV_CACHE_DIR",
        "CUDA_CACHE_PATH",
        "TMPDIR",
    ] {
        let p = PathBuf::from(get_env(key));
        assert!(p.starts_with(c1.root()), "{key} must reside inside private root");
        let meta = std::fs::symlink_metadata(&p).unwrap();
        assert!(meta.is_dir() && !meta.file_type().is_symlink());
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    }

    // Write dummy shader cache file and verify Drop removes the entire private tree.
    let dummy = PathBuf::from(get_env("MESA_SHADER_CACHE_DIR")).join("shader.bin");
    std::fs::write(&dummy, b"compiled-shader").unwrap();
    let root1 = c1.root().to_path_buf();
    let root2 = c2.root().to_path_buf();
    drop(c1);
    assert!(!root1.exists(), "private shader cache dir must be removed on Drop");
    assert!(root2.exists(), "dropping VM1 cache must not touch VM2 cache");
    drop(c2);
    assert!(!root2.exists());
}

#[test]
fn strict_shutdown_executes_vram_blit_zeroize_and_reset_before_teardown() {
    let blit_fills = Arc::new(Mutex::new(Vec::new()));
    let reset_count = Arc::new(AtomicUsize::new(0));
    let mut behavior = MockWorkerBehavior::fast("strict-vram", 0x9001);
    behavior.blit_fills = Arc::clone(&blit_fills);
    behavior.reset_count = Arc::clone(&reset_count);
    let (sock, worker_th) = spawn_mock_worker(behavior);

    let policy = HotplugPolicy {
        strict_isolation: true,
        shutdown_zeroize_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let mapper = TestBar4Mapper::new();
    let metal = VirtioMetal::new_dormant(
        64 << 20,
        policy,
        Some(Arc::clone(&mapper) as Arc<dyn Bar4SliceMapper>),
        None,
        None,
    )
    .unwrap();
    let zeroizer = RecordingZeroizer::new();
    metal.set_zeroizer(Arc::clone(&zeroizer) as Arc<dyn VramZeroizer>);
    let harness = TestVirtioHarness::new(Arc::clone(&metal));

    let shm = ShmBacking::new_anonymous(4 << 20).unwrap();
    // Dirty SHM so we also verify host SHM zeroization after GPU VRAM blit.
    unsafe {
        std::ptr::write_bytes(shm.host_ptr(), 0xA5, 4096);
    }
    let s0 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "strict-vram".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock,
            Arc::clone(&shm),
            true,
        )
        .unwrap();
    assert_eq!(mapper.active_count(), 1);

    let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 7, 0, 0, s0.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);

    // Allocate a private GPU buffer (storage mode Private) tracked on the slot.
    let priv_opts = KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT;
    let (buf_r, _) = harness.rpc(KMTL_OP_CREATE_BUFFER, 7, 0, 128 * 1024, priv_opts, &[], 0);
    assert_eq!(i32::from_le_bytes(buf_r[0..4].try_into().unwrap()), 0);
    let buf_handle = read_u64_le(&buf_r, 8);
    assert_ne!(buf_handle, 0);

    // VM-exit shutdown (without explicit detach_slot) must blit-fill-zero + reset BEFORE kill/unmap.
    metal.shutdown();
    worker_th.join().unwrap();

    assert_eq!(mapper.active_count(), 0);
    assert_eq!(metal.zeroize_pass_count(), 1);
    assert!(metal.total_zeroized_bytes() >= 4 << 20);
    assert_eq!(reset_count.load(Ordering::Acquire), 1);

    let fills = blit_fills.lock().unwrap();
    assert!(
        fills
            .iter()
            .any(|&(dst, len, val)| dst == buf_handle && len == 128 * 1024 && val == 0),
        "expected GPU blit-fill-zero on shutdown for private buffer {buf_handle}, got {fills:?}"
    );
    let events = zeroizer.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert!(events[0].gpu_blit_executed);
    assert_eq!(events[0].buffer_count, 1);
}

#[test]
fn strict_shutdown_bounded_on_hung_worker_without_deadlock() {
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let mut behavior = MockWorkerBehavior::fast("hung-vram", 0x9002);
    behavior.commit_entered = Some(Arc::clone(&entered));
    behavior.commit_gate = Some(Arc::clone(&gate));
    let (sock, worker_th) = spawn_mock_worker(behavior);

    let policy = HotplugPolicy {
        strict_isolation: true,
        shutdown_zeroize_timeout: Duration::from_millis(120),
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let zeroizer = RecordingZeroizer::new();
    metal.set_zeroizer(Arc::clone(&zeroizer) as Arc<dyn VramZeroizer>);
    let harness = TestVirtioHarness::new(Arc::clone(&metal));

    let s0 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "hung-vram".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 9, 0, 0, s0.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);

    // Wedge the mock worker inside COMMIT_COMMAND_BUFFER.
    let _ = harness.submit_async(KMTL_OP_COMMIT_COMMAND_BUFFER, 9, 1, 0, 0, &[], 0);
    {
        let mut g = entered.0.lock().unwrap();
        while !*g {
            g = entered.1.wait(g).unwrap();
        }
    }

    // Release gate only on a background timer AFTER shutdown should already have returned via timeout.
    let gate_rel = Arc::clone(&gate);
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(400));
        let mut g = gate_rel.0.lock().unwrap();
        *g = true;
        gate_rel.1.notify_all();
    });

    let t0 = Instant::now();
    metal.shutdown();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(350),
        "strict shutdown hung on wedged worker ({elapsed:?})"
    );
    let events = zeroizer.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert!(!events[0].gpu_blit_executed);

    releaser.join().unwrap();
    worker_th.join().unwrap();
}

#[test]
fn prewarm_reuse_preserves_live_worker_socket_for_post_reuse_rpc() {
    let behavior = MockWorkerBehavior::fast("prewarm-live", 0x9003);
    let (sock, worker_th) = spawn_mock_worker(behavior);

    let policy = HotplugPolicy {
        strict_isolation: false,
        min_lease_floor: Duration::ZERO,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let harness = TestVirtioHarness::new(Arc::clone(&metal));

    let shm = ShmBacking::new_anonymous(4 << 20).unwrap();
    let s0 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "prewarm-live".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sock,
            shm,
            true,
        )
        .unwrap();
    assert_eq!(s0.slot_id, 0);
    thread::sleep(Duration::from_millis(10));

    // Detach cleanly so the scrubbed worker is stashed in the prewarm pool and SlotRuntime drops.
    let rep = metal
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            target: None,
            force: false,
            timeout: Duration::from_secs(1),
        })
        .unwrap();
    assert!(!rep.forced);
    assert_eq!(metal.prewarmed_count(), 1);

    // Pop from prewarm pool (mirroring Linux attach_slot reuse), re-attach, and verify a live RPC succeeds.
    let (reused_sock, reused_shm) = {
        let mut st = metal.state.lock().unwrap();
        let mut w = st.prewarmed.remove(0);
        assert!(w.shm.as_ref().unwrap().restore_rw());
        (w.sock.take().unwrap(), w.shm.take().unwrap())
    };
    let s1 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "prewarm-live".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            reused_sock,
            reused_shm,
            false,
        )
        .unwrap();

    let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 11, 0, 0, s1.generation as u64, &[], 0);
    assert_eq!(
        i32::from_le_bytes(open_r[0..4].try_into().unwrap()),
        0,
        "reused prewarmed worker socket must remain open for live RPCs after SlotRuntime::drop"
    );
    let priv_opts = KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT;
    let (buf_r, _) = harness.rpc(KMTL_OP_CREATE_BUFFER, 11, 0, 64 * 1024, priv_opts, &[], 0);
    assert_eq!(i32::from_le_bytes(buf_r[0..4].try_into().unwrap()), 0);

    metal.shutdown();
    worker_th.join().unwrap();
}

#[test]
fn gpu_worker_env_allowlist_excludes_secrets_and_loader_vars() {
    let forbidden_exact = [
        "CREDENTIALS_DIRECTORY",
        "KIDO_NODE_TOKEN",
        "KIDO_JOIN_TOKEN",
        "DATABASE_URL",
        "GCONV_PATH",
        "HOSTALIASES",
        "RES_OPTIONS",
        "IFS",
        "ENV",
        "BASH_ENV",
        "KIDO_GPU_SPEC",
    ];
    let forbidden_prefixes = [
        "KIDO_NODE_TLS_",
        "KIDO_GATEWAY_TLS_",
        "AWS_",
        "STRIPE_",
        "LD_",
        "DYLD_",
        "MESA_DISK_CACHE_",
    ];
    for &key in GPU_WORKER_ENV_ALLOWLIST {
        assert!(
            !forbidden_exact.contains(&key),
            "forbidden var '{key}' in GPU_WORKER_ENV_ALLOWLIST"
        );
        for prefix in forbidden_prefixes {
            assert!(
                !key.starts_with(prefix),
                "forbidden prefix '{prefix}' matched '{key}'"
            );
        }
    }
}

#[test]
fn probe_worker_isolates_env_closes_non_cloexec_fd_and_reports_spawn_error() {
    let td = TempTestDir::new("probe-iso");
    let report = td.path().join("report.txt");
    let probe_bin = td.path().join("mock-probe");
    let mut raw_pipe = [-1 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe(raw_pipe.as_mut_ptr()) }, 0);
    let leak_fd = raw_pipe[0];
    assert_eq!(unsafe { libc::fcntl(leak_fd, libc::F_SETFD, 0) }, 0);
    let script = format!(
        "#!/bin/sh\n\
fd_status=closed\n\
if [ -e /dev/fd/{leak_fd} ] || [ -e /proc/self/fd/{leak_fd} ]; then\n\
  if ( : <&{leak_fd} ) 2>/dev/null; then fd_status=open; fi\n\
fi\n\
printf '%s\\n' \"$fd_status\" > {report}\n\
env >> {report}\n\
exit 0\n",
        leak_fd = leak_fd,
        report = report.display(),
    );
    std::fs::write(&probe_bin, script).unwrap();
    std::fs::set_permissions(&probe_bin, std::fs::Permissions::from_mode(0o700)).unwrap();

    let outcome = probe_worker_with_timeout(&probe_bin, Duration::from_secs(5));
    unsafe {
        libc::close(raw_pipe[0]);
        libc::close(raw_pipe[1]);
    }
    assert_eq!(outcome, ProbeOutcome::Ready);

    let contents = std::fs::read_to_string(&report).unwrap();
    let mut lines = contents.lines();
    assert_eq!(
        lines.next(),
        Some("closed"),
        "non-CLOEXEC parent pipe FD must be closed on execve"
    );
    for line in lines {
        if let Some((k, _)) = line.split_once('=') {
            // POSIX /bin/sh may populate PWD, SHLVL, or _ internally on startup.
            let allowed = GPU_WORKER_ENV_ALLOWLIST.contains(&k)
                || matches!(k, "PWD" | "SHLVL" | "_");
            assert!(allowed, "probe worker inherited unexpected env var '{k}'");
        }
    }

    // Verify execve failure still returns SpawnError (exec-error pipe intact).
    let missing = td.path().join("does-not-exist-worker");
    match probe_worker_with_timeout(&missing, Duration::from_secs(2)) {
        ProbeOutcome::SpawnError(_) => {}
        other => panic!("expected SpawnError for missing binary, got {other:?}"),
    }
}

#[test]
fn gpu_worker_pre_exec_preserves_exec_error_pipe_with_closed_stdin() {
    use std::os::unix::io::{FromRawFd, OwnedFd};

    const CHILD_ENV: &str = "KIDO_GPU_TEST_CLOSED_STDIN";
    if std::env::var_os(CHILD_ENV).is_none() {
        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = Command::new(exe);
        cmd.args([
            "--exact",
            "virtio::metal::tests::gpu_worker_pre_exec_preserves_exec_error_pipe_with_closed_stdin",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(|| {
                libc::close(0);
                Ok(())
            });
        }
        let out = cmd.output().expect("spawn closed-stdin child");
        assert!(
            out.status.success(),
            "child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    let make_high_pipe = |min_fd: libc::c_int| -> (OwnedFd, OwnedFd) {
        let mut p = [-1 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
        let r0 = unsafe { OwnedFd::from_raw_fd(p[0]) };
        let w0 = unsafe { OwnedFd::from_raw_fd(p[1]) };
        let rh = unsafe { libc::fcntl(r0.as_raw_fd(), libc::F_DUPFD_CLOEXEC, min_fd) };
        let wh = unsafe { libc::fcntl(w0.as_raw_fd(), libc::F_DUPFD_CLOEXEC, min_fd) };
        assert!(rh >= min_fd && wh >= min_fd);
        unsafe { (OwnedFd::from_raw_fd(rh), OwnedFd::from_raw_fd(wh)) }
    };
    let (sock_r, sock_w) = make_high_pipe(6);
    let (shm_r, shm_w) = make_high_pipe(8);
    unsafe {
        libc::close(3);
        libc::close(4);
    }

    let sock_raw = sock_w.as_raw_fd();
    let shm_raw = shm_w.as_raw_fd();
    let td = TempTestDir::new("gpu-closed-stdin");
    let missing = td.path().join("missing-gpu-worker");
    let mut cmd = Command::new(&missing);
    apply_gpu_worker_env(&mut cmd);
    cmd.stdin(Stdio::null())
        .args(["--sock-fd", &sock_raw.to_string(), "--shm-fd", &shm_raw.to_string()]);
    unsafe {
        cmd.pre_exec(move || {
            mark_gpu_worker_fds_cloexec_from(3);
            if libc::fcntl(sock_raw, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(shm_raw, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let err = cmd
        .spawn()
        .expect_err("missing worker must return Err(NotFound)");
    assert_eq!(err.kind(), io::ErrorKind::NotFound);

    drop(sock_w);
    drop(shm_w);
    for (label, fd) in [("sock", sock_r), ("shm", shm_r)] {
        let mut f = File::from(fd);
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).unwrap();
        assert!(buf.is_empty(), "{label} fd received unexpected bytes: {buf:?}");
    }
}

#[test]
fn metal_worker_spec_hardening_resource_limits_and_kmst_bounds() {
    use std::os::unix::fs::PermissionsExt;

    // 1. Raw executable paths, traversal, separators, NUL, and control chars are rejected.
    for bad in [
        "/bin/sh",
        "/usr/local/bin/evil",
        "../evil",
        "sub/worker",
        "sub\\worker",
        "vk\x00evil",
        "vk\nevil",
        "vk\revil",
        "vk:../sub",
        "vk:/etc/passwd",
        ":foo",
        "vk:",
        "vk:bad space",
        "vk:bad\u{00e9}",
        "vk:bad;cmd",
    ] {
        assert!(
            validate_worker_spec(bad).is_err(),
            "expected validate_worker_spec to reject {bad:?}"
        );
        assert!(
            resolve_metal_worker_for_spec(bad, None).is_err(),
            "expected resolve_metal_worker_for_spec to reject {bad:?}"
        );
        let mut rec = [0u8; KMST_SLOT_REC_LEN];
        let sb = bad.as_bytes();
        let n = sb.len().min(127);
        rec[64..64 + n].copy_from_slice(&sb[..n]);
        if !bad.contains('\0') {
            assert!(
                KmstSlotRec::decode(&rec).is_err(),
                "expected KmstSlotRec::decode to reject {bad:?}"
            );
        }
    }
    // Oversized worker spec (> 127 bytes) is rejected.
    let too_long_spec = "a".repeat(128);
    assert!(validate_worker_spec(&too_long_spec).is_err());
    assert!(resolve_metal_worker_for_spec(&too_long_spec, None).is_err());
    // Invalid non-UTF-8 bytes in KMST slot record spec are rejected.
    let mut non_utf8_rec = [0u8; KMST_SLOT_REC_LEN];
    non_utf8_rec[64..66].copy_from_slice(&[0xff, 0xfe]);
    assert!(KmstSlotRec::decode(&non_utf8_rec).is_err());

    // parse_attach_request_json rejects raw path specs and overflowing memory_mb.
    assert!(parse_attach_request_json(r#"{"spec":"/bin/sh"}"#).is_err());
    assert!(parse_attach_request_json(r#"{"spec":"../evil"}"#).is_err());
    assert!(parse_attach_request_json(r#"{"memory_mb":18446744073709551615}"#).is_err());

    // 2. JsonParser::parse_hex4 handles multi-byte UTF-8 without panicking.
    let mut bad_json = String::from("{\"spec\":\"\\u");
    bad_json.push('\u{00e9}');
    bad_json.push_str("\"}");
    assert!(parse_attach_request_json(&bad_json).is_err());

    // 3. Operator-pinned --gpu-worker overrides named spec selection.
    let td = TempTestDir::new("metal-spec-override");
    let fake_exec = td.path().join("pinned-worker");
    std::fs::write(&fake_exec, b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&fake_exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (sel, sub) = resolve_metal_worker_for_spec(
        "custom-name:gpu0",
        Some(("--gpu-worker", fake_exec.as_path())),
    )
    .unwrap();
    assert_eq!(sel.path(), fake_exec.as_path());
    assert_eq!(sub.as_deref(), Some("gpu0"));

    // 4. worker_resource_limit_args emits explicit non-zero limits for kido-vk-worker only.
    let vk_args = VirtioMetal::worker_resource_limit_args(
        Path::new("/usr/bin/kido-vk-worker"),
        128u64 << 20,
        None,
    );
    for flag in [
        "--max-inflight-cmds",
        "--max-clients",
        "--max-shm-bytes",
        "--max-vram-bytes",
        "--max-buffers-per-client",
        "--gpu-drain-timeout",
        "--gpu-fence-timeout",
        "--gpu-compile-timeout",
    ] {
        let idx = vk_args
            .iter()
            .position(|a| a == flag)
            .unwrap_or_else(|| panic!("missing flag {flag} in {vk_args:?}"));
        let val: u64 = vk_args[idx + 1].parse().unwrap();
        assert!(val > 0, "flag {flag} must be non-zero, got {val}");
    }
    assert!(VirtioMetal::worker_resource_limit_args(
        Path::new("/usr/bin/third-party-worker"),
        128u64 << 20,
        None,
    )
    .is_empty());

    // 5. Hardened policy disables GPU_ATTACH and snapshot restore unless allow_hardened_gpu=true.
    let mut pol = HotplugPolicy::default();
    assert!(!pol.allow_hardened_gpu);
    pol.strict_isolation = true;
    let dev = VirtioMetal::new_dormant(MIN_GPU_BAR_BYTES, pol, None, None, None).unwrap();
    let attach_err = dev
        .handle_control_command(r#"GPU_ATTACH {"spec":"auto"}"#)
        .expect_err("hardened VirtioMetal must reject GPU_ATTACH by default");
    assert!(attach_err.contains("EPERM"), "unexpected attach error: {attach_err}");
    let snap_dir = td.path().join("snap");
    std::fs::create_dir_all(&snap_dir).unwrap();
    std::fs::write(snap_dir.join(KMST_FILE_NAME), b"stub").unwrap();
    let rest_err = dev
        .restore_from_snapshot_dir_with_factory(&snap_dir, |_, _, _| {
            unreachable!("factory must not run under hardened isolation")
        })
        .expect_err("hardened VirtioMetal must reject GPU snapshot restore by default");
    assert!(rest_err.contains("EPERM"), "unexpected restore error: {rest_err}");

    // 6. cmd_stream_has_cmd fails closed (returns true) on truncated or misaligned streams.
    assert!(cmd_stream_has_cmd(&[0u8; 3], |_| false));
    let mut bad_hdr = [0u8; 8];
    bad_hdr[4..8].copy_from_slice(&16u32.to_le_bytes()); // claims 16 bytes but stream ends
    assert!(cmd_stream_has_cmd(&bad_hdr, |_| false));

    // 7. parse_kmst_meta_from_file rejects duplicate client_id and cumulative metadata > 64 MiB.
    let dup_path = td.path().join("dup-clients.kmst");
    let mut dup_bytes = Vec::new();
    let mut sec_count = 0u32;
    let mut c_payload = Vec::new();
    for _ in 0..2 {
        let mut rec = [0u8; 24];
        rec[0..4].copy_from_slice(&7u32.to_le_bytes()); // duplicate client_id = 7
        c_payload.extend_from_slice(&rec);
    }
    let mut secs_buf = Vec::new();
    append_kmst_section(&mut secs_buf, KMST_SEC_CLIENTS, 2, &c_payload, &mut sec_count);
    let hdr = KmstHeader {
        flags: 0,
        host_page_size: 4096,
        shm_limit_bytes: MIN_GPU_BAR_BYTES,
        next_handle: 1,
        next_session_tok: 1,
        topology_epoch: 1,
        hotplug_next_gen: 1,
        hotplug_max_slots: 4,
        section_count: sec_count,
    };
    dup_bytes.extend_from_slice(&hdr.encode());
    dup_bytes.extend_from_slice(&secs_buf);
    std::fs::write(&dup_path, &dup_bytes).unwrap();
    let mut dup_f = File::open(&dup_path).unwrap();
    let dup_err = match parse_kmst_meta_from_file(&mut dup_f) {
        Err(e) => e,
        Ok(_) => panic!("duplicate client_id must fail closed"),
    };
    assert!(dup_err.contains("duplicate client_id"), "unexpected error: {dup_err}");

    // Oversized single KMST_SEC_SLOTS section exceeding KMST_MAX_META_BYTES (sparse file, zero RAM).
    let big_path = td.path().join("huge-meta.kmst");
    let big_payload_len = KMST_MAX_META_BYTES + KMST_SLOT_REC_LEN as u64;
    let mut big_f = File::create(&big_path).unwrap();
    let big_hdr = KmstHeader {
        section_count: 1,
        ..hdr
    };
    big_f.write_all(&big_hdr.encode()).unwrap();
    let mut shdr = [0u8; KMST_SEC_HDR_LEN];
    shdr[0..4].copy_from_slice(&KMST_SEC_SLOTS.to_le_bytes());
    shdr[4..8].copy_from_slice(&((big_payload_len / KMST_SLOT_REC_LEN as u64) as u32).to_le_bytes());
    shdr[8..16].copy_from_slice(&big_payload_len.to_le_bytes());
    big_f.write_all(&shdr).unwrap();
    big_f
        .set_len(KMST_HDR_LEN as u64 + KMST_SEC_HDR_LEN as u64 + big_payload_len)
        .unwrap();
    drop(big_f);
    let mut big_r = File::open(&big_path).unwrap();
    let big_err = match parse_kmst_meta_from_file(&mut big_r) {
        Err(e) => e,
        Ok(_) => panic!("oversized KMST metadata section must fail closed"),
    };
    assert!(big_err.contains("safety bound"), "unexpected error: {big_err}");

    // 8. validate_root_owned_path_and_ancestors rejects non-root dirs, relative paths, and symlinks;
    //    resolve_metal_worker_for_spec("auto"/"local"/"vk"/"" with explicit=None) never picks
    //    user-owned temp directories.
    assert!(validate_root_owned_path_and_ancestors(Path::new("rel/dir"), "test").is_err());
    assert!(validate_root_owned_path_and_ancestors(td.path(), "test").is_err());
    assert!(discover_verified_root_manifest_candidates(&[td.path().to_path_buf()]).is_empty());
    for spec_auto in ["", "auto", "local", "auto:gpu0", "local:0", "vk"] {
        if let Ok((sel, _)) = resolve_metal_worker_for_spec(spec_auto, None) {
            assert!(
                validate_root_owned_path_and_ancestors(sel.path(), "resolved").is_ok(),
                "spec {spec_auto:?} resolved to non-root-verified path {:?}",
                sel.path()
            );
        }
    }
}

#[test]
fn vram_zeroize_reports_false_when_second_chunk_fails() {
    let (mut vmm_sock, mut worker_sock) = UnixStream::pair().unwrap();
    // 16,385 buffers -> 2 chunks (16,384 + 1). Worker succeeds chunk 0, fails chunk 1.
    let tracked: Vec<(u32, u64, u64)> = (1u64..=16_385).map(|h| (1u32, h, 4096u64)).collect();
    let peer = thread::spawn(move || {
        let mut commit_idx = 0u32;
        let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
        loop {
            if worker_sock.read_exact(&mut fhdr).is_err() {
                break;
            }
            let kind = fhdr[0];
            let req_hdr = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(
                fhdr[1 + KMTL_REQ_HDR_LEN..1 + KMTL_REQ_HDR_LEN + 4]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let mut payload = vec![0u8; in_len];
            if in_len > 0 {
                worker_sock.read_exact(&mut payload).unwrap();
            }
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            if kind == KMTL_FRAME_GUEST_RPC {
                let op = u32::from_le_bytes(req_hdr[8..12].try_into().unwrap());
                if op == KMTL_OP_CREATE_QUEUE {
                    resp[8..16].copy_from_slice(&99u64.to_le_bytes());
                } else if op == KMTL_OP_COMMIT_COMMAND_BUFFER {
                    commit_idx += 1;
                    if commit_idx == 2 {
                        resp[0..4].copy_from_slice(&(-5i32).to_le_bytes());
                    }
                }
            }
            worker_sock.write_all(&resp).unwrap();
            if kind == KMTL_FRAME_VMM_RESET {
                break;
            }
        }
    });
    let (gpu_blit_ok, blit_bytes, clean_reset) =
        run_worker_vram_zeroize_and_reset_bounded(&mut vmm_sock, &tracked, Duration::from_secs(5));
    peer.join().unwrap();
    assert!(!gpu_blit_ok, "partial multi-chunk zeroize must report gpu_blit_executed=false");
    assert_eq!(blit_bytes, 16_384 * 4096);
    assert!(clean_reset);
}

#[test]
fn gpu_profile_apply_with_display_gating() {
    let hw_feat = (KMTL_FEAT_GRAPHICS | KMTL_FEAT_DISPLAY | KMTL_FEAT_MULTI_DEVICE) as u64;
    let hw_fam = KMTL_FAM_COMMON3 | KMTL_FAM_METAL3;

    let auto_prof = GpuProfile::default();
    let (f_off, _) = auto_prof.apply_with_display(hw_feat, hw_fam, false);
    assert_eq!(f_off & KMTL_FEAT_DISPLAY as u64, 0);
    assert_eq!(f_off & KMTL_FEAT_INPUT as u64, 0);

    let (f_on, _) = auto_prof.apply_with_display(hw_feat, hw_fam, true);
    assert_ne!(f_on & KMTL_FEAT_DISPLAY as u64, 0);
    assert_ne!(f_on & KMTL_FEAT_INPUT as u64, 0);

    let compute_prof = GpuProfile {
        mode: GpuMode::Compute,
        ..Default::default()
    };
    let (f_comp, _) = compute_prof.apply_with_display(hw_feat, hw_fam, true);
    assert_eq!(f_comp & KMTL_FEAT_DISPLAY as u64, 0);
    assert_eq!(f_comp & KMTL_FEAT_INPUT as u64, 0);
}

#[test]
fn virtio_metal_inline_poll_input_bridge() {
    use crate::web_display::{
        KmtlInputEvent, WebDisplayConfig, WebDisplayServer, KMTL_INPUT_EVENT_LEN,
        KMTL_INPUT_POLL_RESP_LEN, KMTL_INPUT_TIER_WEB_COALESCED, KMTL_IN_EV_KEY_DOWN,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    let srv = WebDisplayServer::start(WebDisplayConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        token: None,
        width: 320,
        height: 240,
        max_viewers: 2,
        default_input_only: false,
    })
    .unwrap();

    let metal = VirtioMetal::new_dormant(
        512u64 << 20,
        HotplugPolicy::default(),
        None,
        None,
        None,
    )
    .unwrap();
    metal.set_web_display(Arc::clone(&srv));

    let (vmm_sock, worker_sock) = UnixStream::pair().unwrap();
    let worker_handle = thread::spawn(move || {
        let mut ws = worker_sock;
        let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
        loop {
            if ws.read_exact(&mut fhdr).is_err() {
                break;
            }
            let kind = fhdr[0];
            let req_hdr = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(
                fhdr[1 + KMTL_REQ_HDR_LEN..1 + KMTL_REQ_HDR_LEN + 4]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let mut payload = vec![0u8; in_len];
            if in_len > 0 && ws.read_exact(&mut payload).is_err() {
                break;
            }
            let op = u32::from_le_bytes(req_hdr[8..12].try_into().unwrap());
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            if kind == KMTL_FRAME_GUEST_RPC && op == KMTL_OP_GET_DEVICE_INFO {
                let mut info = [0u8; KMTL_DEV_INFO_LEN];
                info[0..11].copy_from_slice(b"MockDisplay");
                info[160..168].copy_from_slice(&(KMTL_FAM_COMMON3 | KMTL_FAM_METAL3).to_le_bytes());
                let flags = KMTL_FEAT_GRAPHICS | KMTL_FEAT_DISPLAY;
                info[188..192].copy_from_slice(&flags.to_le_bytes());
                resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                let _ = ws.write_all(&resp);
                let _ = ws.write_all(&info);
            } else {
                let _ = ws.write_all(&resp);
            }
        }
    });

    let shm = ShmBacking::new_anonymous(4 << 20).unwrap();
    let summary = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "mock-display".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            vmm_sock,
            shm,
            false,
        )
        .unwrap();
    assert_ne!(summary.features & KMTL_FEAT_DISPLAY as u64, 0);
    assert_ne!(summary.features & KMTL_FEAT_INPUT as u64, 0);

    let harness = TestVirtioHarness::new(Arc::clone(&metal));
    // Unregistered client fails with KMTL_ERR_PERM.
    let (perm_resp, _) = harness.rpc(KMTL_OP_POLL_INPUT, 77, 0, 16, 0, &[], 512);
    assert_eq!(
        i32::from_le_bytes(perm_resp[0..4].try_into().unwrap()),
        KMTL_ERR_PERM
    );

    // Open client 77 on slot 0.
    let (open_resp, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 77, 0, 0, 0, &[], 0);
    assert_eq!(i32::from_le_bytes(open_resp[0..4].try_into().unwrap()), 0);

    // Push a synthetic key event into WebDisplayServer and poll it via VirtioMetal.
    assert!(srv.input_queue().push(KmtlInputEvent {
        timestamp_ns: 42_000,
        ev_type: KMTL_IN_EV_KEY_DOWN,
        code: 36,
        flags: 0,
        x_q16: 0,
        y_q16: 0,
        dx_q16: 0,
        dy_q16: 0,
    }));
    let (poll_resp, poll_extra) = harness.rpc(KMTL_OP_POLL_INPUT, 77, 0, 16, 0, &[], 1024);
    assert_eq!(i32::from_le_bytes(poll_resp[0..4].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(poll_resp[16..24].try_into().unwrap()), 1);
    assert_eq!(poll_extra.len(), KMTL_INPUT_POLL_RESP_LEN + KMTL_INPUT_EVENT_LEN);
    assert_eq!(
        u32::from_le_bytes(poll_extra[0..4].try_into().unwrap()),
        KMTL_INPUT_TIER_WEB_COALESCED
    );
    let ev_off = KMTL_INPUT_POLL_RESP_LEN;
    assert_eq!(
        u16::from_le_bytes(poll_extra[ev_off + 8..ev_off + 10].try_into().unwrap()),
        KMTL_IN_EV_KEY_DOWN
    );
    assert_eq!(
        u16::from_le_bytes(poll_extra[ev_off + 10..ev_off + 12].try_into().unwrap()),
        36
    );

    metal.shutdown();
    let _ = worker_handle.join();
    srv.shutdown();
}

#[test]
fn initial_attach_parked_thread_wakes_on_drop_without_explicit_shutdown() {
    let metal = VirtioMetal::new_dormant(
        64 << 20,
        HotplugPolicy::default(),
        None,
        None,
        None,
    )
    .unwrap();
    let exited = Arc::new(AtomicBool::new(false));
    let exited_bg = Arc::clone(&exited);
    let shutdown_sig = Arc::clone(&metal.initial_attach_shutdown);
    let (bg_dropped_tx, bg_dropped_rx) = std::sync::mpsc::sync_channel::<()>(1);
    metal.initial_attach_pending.store(true, Ordering::Release);
    let weak = Arc::downgrade(&metal);
    let metal_bg = Arc::clone(&metal);
    let handle = thread::spawn(move || {
        {
            let _g = metal_bg.initial_attach_mu.lock().unwrap();
            metal_bg.initial_attach_pending.store(false, Ordering::Release);
            metal_bg.initial_attach_cv.notify_all();
        }
        drop(metal_bg);
        let _ = bg_dropped_tx.send(());
        let (ref mu, ref cv) = *shutdown_sig;
        let mut stopped = mu.lock().unwrap();
        while !*stopped {
            stopped = cv.wait(stopped).unwrap();
        }
        exited_bg.store(true, Ordering::Release);
    });
    *metal.initial_attach_mu.lock().unwrap() = Some(handle);

    // Synchronization entry points wait for initial attach readiness cleanly.
    metal.quiesce_for_snapshot().unwrap();
    assert!(!metal.initial_attach_pending.load(Ordering::Acquire));

    // Wait until the background thread releases its temporary Arc clone before dropping
    // the main Arc so Drop deterministically runs on this thread and joins the parked worker.
    bg_dropped_rx.recv().unwrap();

    // Dropping the last Arc without calling shutdown() must run Drop, wake the parked
    // thread, and reclaim VirtioMetal cleanly without an Arc reference cycle.
    drop(metal);
    assert!(weak.upgrade().is_none());
    assert!(exited.load(Ordering::Acquire));
}

#[test]
fn isolated_shader_cache_overrides_kido_metal_cache_dir() {
    let base_dir = std::env::temp_dir().join(format!(
        "kido-metal-cache-iso-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&base_dir);
    let cache = IsolatedShaderCacheDir::create(Some(&base_dir)).unwrap();
    let envs = cache.env_pairs();
    let metal_pair = envs
        .iter()
        .find(|(k, _)| *k == "KIDO_METAL_CACHE_DIR")
        .expect("KIDO_METAL_CACHE_DIR must be set by IsolatedShaderCacheDir");
    assert!(
        Path::new(&metal_pair.1).starts_with(cache.root()),
        "KIDO_METAL_CACHE_DIR must point inside isolated cache root: {}",
        metal_pair.1
    );

    let mut cmd = Command::new("/bin/true");
    cmd.env("KIDO_METAL_CACHE_DIR", "/tmp/host-shared-metal-cache");
    cache.apply_to_command(&mut cmd);
    let applied: Vec<(String, Option<String>)> = cmd
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|s| s.to_string_lossy().into_owned()),
            )
        })
        .collect();
    let found = applied
        .iter()
        .rev()
        .find(|(k, _)| k == "KIDO_METAL_CACHE_DIR")
        .and_then(|(_, v)| v.as_deref());
    assert_eq!(found, Some(metal_pair.1.as_str()));
    drop(cache);
    let _ = std::fs::remove_dir_all(&base_dir);
}

#[test]
fn failed_bar4_unmap_skips_shm_scrub_and_prewarm_and_display_slot_not_pooled() {
    struct FailingUnmapBar4 {
        fail_unmap: AtomicBool,
    }
    impl Bar4SliceMapper for FailingUnmapBar4 {
        fn map_slice(
            &self,
            _slice_id: u32,
            _bar4_offset: u64,
            _backing: Arc<ShmBacking>,
            _dma_coherent: bool,
        ) -> Result<Option<Arc<dyn ShmDirtySync>>, String> {
            Ok(None)
        }
        fn unmap_slice(&self, _slice_id: u32) -> Result<(), String> {
            if self.fail_unmap.load(Ordering::Acquire) {
                Err("simulated hv_vm_unmap failure".to_string())
            } else {
                Ok(())
            }
        }
        fn bar4_gpa(&self) -> Option<u64> {
            Some(0x80_0000_0000)
        }
    }

    // 1. Failing unmap_slice must not scrub SHM or stash the worker in prewarmed.
    let mapper = Arc::new(FailingUnmapBar4 {
        fail_unmap: AtomicBool::new(true),
    });
    let metal = VirtioMetal::new_dormant(
        64 << 20,
        HotplugPolicy::default(),
        Some(mapper),
        None,
        None,
    )
    .unwrap();
    let (parent_sock, worker_handle) =
        spawn_mock_worker(MockWorkerBehavior::fast("mock-gpu", 1));
    let shm = ShmBacking::new_shared(4 << 20).unwrap();
    let summary = metal
        .attach_slot_internal(
            AttachRequest {
                spec: "mock".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            parent_sock,
            Arc::clone(&shm),
            None,
            None,
            None,
            None,
            Some("mock-key".to_string()),
            true,
            false,
        )
        .unwrap();
    thread::sleep(Duration::from_millis(10));
    let _ = metal
        .detach_slot(DetachRequest {
            slot_id: Some(summary.slot_id),
            force: false,
            timeout: Duration::from_secs(1),
            ..Default::default()
        })
        .unwrap();
    // Prewarmed pool stays empty because unmap failed.
    assert!(metal.state.lock().unwrap().prewarmed.is_empty());
    // SHM was not PROT_NONE'd because Stage-2 still referenced it; verify it stays readable.
    let sentinel = unsafe { std::ptr::read_volatile(shm.host_ptr()) };
    let _ = sentinel;
    metal.shutdown();
    let _ = worker_handle.join();

    // 2. Display-attached slots (has_display_channel=true) must never be pooled on clean detach.
    let metal2 = VirtioMetal::new_dormant(
        64 << 20,
        HotplugPolicy::default(),
        None,
        None,
        None,
    )
    .unwrap();
    let (parent_sock2, worker_handle2) =
        spawn_mock_worker(MockWorkerBehavior::fast("mock-gpu-disp", 2));
    let shm2 = ShmBacking::new_shared(4 << 20).unwrap();
    let mb = Arc::new(
        crate::web_display::DisplayMailbox::create(
            crate::web_display::DISP_MAILBOX_DEFAULT_SLOT_BYTES,
            64,
            64,
        )
        .unwrap(),
    );
    let (nr, nw) = crate::web_display::create_notify_pipe().unwrap();
    unsafe { libc::close(nw) };
    let nr_owned = unsafe { OwnedFd::from_raw_fd(nr) };
    let summary2 = metal2
        .attach_slot_internal(
            AttachRequest {
                spec: "mock".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            parent_sock2,
            shm2,
            None,
            None,
            Some((mb, nr_owned)),
            None,
            Some("mock-disp-key".to_string()),
            true,
            false,
        )
        .unwrap();
    thread::sleep(Duration::from_millis(10));
    let _ = metal2
        .detach_slot(DetachRequest {
            slot_id: Some(summary2.slot_id),
            force: false,
            timeout: Duration::from_secs(1),
            ..Default::default()
        })
        .unwrap();
    assert!(metal2.state.lock().unwrap().prewarmed.is_empty());
    metal2.shutdown();
    let _ = worker_handle2.join();
}

#[test]
fn checkpoint_single_slot_fd_commits_in_place_without_copy() {
    use std::os::unix::fs::MetadataExt;

    static TEST_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let tmp_dir = std::env::temp_dir().join(format!(
        "kido-metal-inplace-kmst-{}-{}",
        std::process::id(),
        TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let worker_ino = Arc::new(AtomicU64::new(0));
    let worker_ino_c = Arc::clone(&worker_ino);

    let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
    let worker = thread::spawn(move || {
        loop {
            let Ok((fhdr, opt_fd)) = recv_frame_with_opt_fd(&mut ws) else {
                break;
            };
            let kind = fhdr[0];
            let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
            let mut in_buf = vec![0u8; in_len];
            if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                break;
            }
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            let mut extra = Vec::new();
            if kind == KMTL_FRAME_CHECKPOINT_FD {
                let mut f = opt_fd.expect("expected writable checkpoint FD");
                worker_ino_c.store(f.metadata().unwrap().ino(), Ordering::Release);
                let whdr = KmstHeader {
                    flags: 0,
                    host_page_size: 16384,
                    shm_limit_bytes: 4 << 20,
                    next_handle: 77,
                    next_session_tok: 0,
                    topology_epoch: 0,
                    hotplug_next_gen: 0,
                    hotplug_max_slots: 0,
                    section_count: 2,
                };
                f.write_all(&whdr.encode()).unwrap();
                let mut sh1 = [0u8; KMST_SEC_HDR_LEN];
                sh1[0..4].copy_from_slice(&KMST_SEC_SLOTS.to_le_bytes());
                sh1[4..8].copy_from_slice(&1u32.to_le_bytes());
                sh1[8..16].copy_from_slice(&(KMST_SLOT_REC_LEN as u64).to_le_bytes());
                f.write_all(&sh1).unwrap();
                f.write_all(&vec![0u8; KMST_SLOT_REC_LEN]).unwrap();

                let mut client_rec = Vec::with_capacity(24);
                client_rec.extend_from_slice(&42u32.to_le_bytes());
                client_rec.extend_from_slice(&0u32.to_le_bytes());
                client_rec.extend_from_slice(&1u32.to_le_bytes());
                client_rec.extend_from_slice(&0u32.to_le_bytes());
                client_rec.extend_from_slice(&99u64.to_le_bytes());
                let mut sh2 = [0u8; KMST_SEC_HDR_LEN];
                sh2[0..4].copy_from_slice(&KMST_SEC_CLIENTS.to_le_bytes());
                sh2[4..8].copy_from_slice(&1u32.to_le_bytes());
                sh2[8..16].copy_from_slice(&(client_rec.len() as u64).to_le_bytes());
                f.write_all(&sh2).unwrap();
                f.write_all(&client_rec).unwrap();
                f.flush().unwrap();
            } else if kind != KMTL_FRAME_VMM_RESET {
                let opcode = read_u32_le(req, 8);
                if opcode == KMTL_OP_GET_DEVICE_INFO {
                    let mut info = [0u8; KMTL_DEV_INFO_LEN];
                    info[0..9].copy_from_slice(b"InPlaceGP");
                    info[128..136].copy_from_slice(&0xBEEFu64.to_le_bytes());
                    info[136..144].copy_from_slice(&(4u64 << 20).to_le_bytes());
                    info[144..152].copy_from_slice(&(4u64 << 20).to_le_bytes());
                    info[184..188].copy_from_slice(&16384u32.to_le_bytes());
                    info[188..192].copy_from_slice(&KMTL_FEAT_UNIFIED_MEMORY.to_le_bytes());
                    resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                    extra.extend_from_slice(&info);
                }
            }
            if ws.write_all(&resp).is_err() {
                break;
            }
            if !extra.is_empty() && ws.write_all(&extra).is_err() {
                break;
            }
        }
    });

    let metal = VirtioMetal::new_dormant(
        64 << 20,
        HotplugPolicy::default(),
        None,
        None,
        None,
    )
    .unwrap();
    let shm = ShmBacking::new_shared(4 << 20).unwrap();
    metal
        .attach_slot_internal(
            AttachRequest {
                spec: "native-gpu-0".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            vmm_sock,
            shm,
            None,
            None,
            None,
            None,
            None,
            true,
            false,
        )
        .unwrap();

    assert!(metal.checkpoint_to_dir(&tmp_dir, true).unwrap());
    let kmst_path = tmp_dir.join(KMST_FILE_NAME);
    let final_ino = std::fs::metadata(&kmst_path).unwrap().ino();
    assert_eq!(
        final_ino,
        worker_ino.load(Ordering::Acquire),
        "single-slot FD checkpoint must rename worker file in place without copying"
    );

    let mut kmst_file = open_regular_readonly(&kmst_path).unwrap();
    let parsed = parse_kmst_meta_from_file(&mut kmst_file).unwrap();
    assert_eq!(parsed.hdr.next_handle, 77);
    assert_eq!(parsed.hdr.section_count, 2);
    assert_eq!(parsed.slots.len(), 1);
    assert_eq!(parsed.slots[0].spec, "native-gpu-0");
    assert_eq!(parsed.slots[0].bar4_size, 4 << 20);
    assert_eq!(parsed.clients.len(), 1);
    assert_eq!(parsed.clients[0].client_id, 42);

    metal.shutdown();
    worker.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn kmst_scan_rejects_trailing_bytes() {
    use std::io::Write;

    let tmp_dir = std::env::temp_dir().join(format!(
        "kido-kmst-trailing-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let path = tmp_dir.join("worker.kmst");

    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let hdr = KmstHeader {
        flags: 0,
        host_page_size: DARWIN_PAGE_SIZE,
        shm_limit_bytes: 4 << 20,
        next_handle: 2,
        next_session_tok: 0,
        topology_epoch: 1,
        hotplug_next_gen: 2,
        hotplug_max_slots: 1,
        section_count: 1,
    };
    f.write_all(&hdr.encode()).unwrap();
    write_kmst_section_hdr(&mut f, KMST_SEC_CLIENTS, 0, 0).unwrap();
    f.flush().unwrap();

    // Exact file length passes scan cleanly.
    let (decoded, secs) = scan_kmst_file_sections(&mut f).unwrap();
    assert_eq!(decoded.section_count, 1);
    assert_eq!(secs.len(), 1);

    // Trailing garbage bytes after the last declared section must be rejected.
    f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
    f.flush().unwrap();
    let err = scan_kmst_file_sections(&mut f).unwrap_err();
    assert!(err.contains("trailing bytes"), "unexpected error: {err}");

    drop(f);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn guest_dmabuf_extent_validation_enforces_alignment_bounds_and_limits() {
    use super::bar4::validate_guest_dmabuf_request;
    let host_pg = 4096u64;
    let ram_base = 0x4000_0000u64;
    let ram_len = 64u64 << 20;
    let mem = GuestMemory::allocate(ram_base, ram_len as usize).unwrap();

    let build_payload = |length: u64,
                         options: u64,
                         page_size: u32,
                         page_offset: u32,
                         reserved: u32,
                         extents: &[(u64, u64)]|
     -> Vec<u8> {
        let mut p = Vec::with_capacity(
            KMTL_CREATE_GUEST_PAGES_HDR_LEN + extents.len() * KMTL_GPA_EXTENT_LEN,
        );
        p.extend_from_slice(&length.to_le_bytes());
        p.extend_from_slice(&options.to_le_bytes());
        p.extend_from_slice(&page_size.to_le_bytes());
        p.extend_from_slice(&(extents.len() as u32).to_le_bytes());
        p.extend_from_slice(&page_offset.to_le_bytes());
        p.extend_from_slice(&reserved.to_le_bytes());
        for &(gpa, len) in extents {
            p.extend_from_slice(&gpa.to_le_bytes());
            p.extend_from_slice(&len.to_le_bytes());
        }
        p
    };

    // Valid scattered 16 KiB guest extents with non-zero sub-page offset.
    let ok_pay = build_payload(
        24576,
        0,
        16384,
        256,
        0,
        &[(ram_base + 0x10000, 16384), (ram_base + 0x40000, 16384)],
    );
    let v = validate_guest_dmabuf_request(&ok_pay, host_pg, 128 << 20, |g, l| {
        mem.gpa_to_backing_offset(g, l).ok()
    })
    .unwrap();
    assert_eq!(v.logical_length, 24576);
    assert_eq!(v.page_offset, 256);
    assert_eq!(v.total_mapped_bytes, 32768);
    assert_eq!(v.memfd_slices, vec![(0x10000, 16384), (0x40000, 16384)]);

    // Reject reserved != 0, PRIVATE storage mode, bad page_size, page_offset >= page_size.
    let bad_rsv = build_payload(4096, 0, 4096, 0, 1, &[(ram_base, 4096)]);
    assert_eq!(
        validate_guest_dmabuf_request(&bad_rsv, host_pg, 0, |g, l| {
            mem.gpa_to_backing_offset(g, l).ok()
        }),
        Err(KMTL_ERR_INVAL)
    );
    let priv_opts = KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT;
    let bad_priv = build_payload(4096, priv_opts, 4096, 0, 0, &[(ram_base, 4096)]);
    assert_eq!(
        validate_guest_dmabuf_request(&bad_priv, host_pg, 0, |g, l| {
            mem.gpa_to_backing_offset(g, l).ok()
        }),
        Err(KMTL_ERR_INVAL)
    );
    let bad_pg = build_payload(4096, 0, 8192, 0, 0, &[(ram_base, 4096)]);
    assert_eq!(
        validate_guest_dmabuf_request(&bad_pg, host_pg, 0, |g, l| {
            mem.gpa_to_backing_offset(g, l).ok()
        }),
        Err(KMTL_ERR_INVAL)
    );
    let bad_poff = build_payload(4096, 0, 4096, 4096, 0, &[(ram_base, 8192)]);
    assert_eq!(
        validate_guest_dmabuf_request(&bad_poff, host_pg, 0, |g, l| {
            mem.gpa_to_backing_offset(g, l).ok()
        }),
        Err(KMTL_ERR_INVAL)
    );

    // Reject unaligned GPA, out-of-RAM GPA, GPA+len overflow, insufficient mapped bytes, and bloat.
    let unaligned = build_payload(4096, 0, 4096, 0, 0, &[(ram_base + 512, 4096)]);
    assert_eq!(
        validate_guest_dmabuf_request(&unaligned, host_pg, 0, |g, l| {
            mem.gpa_to_backing_offset(g, l).ok()
        }),
        Err(KMTL_ERR_INVAL)
    );
    let oob = build_payload(4096, 0, 4096, 0, 0, &[(ram_base + ram_len, 4096)]);
    assert_eq!(
        validate_guest_dmabuf_request(&oob, host_pg, 0, |g, l| {
            mem.gpa_to_backing_offset(g, l).ok()
        }),
        Err(KMTL_ERR_INVAL)
    );
    let ovf = build_payload(4096, 0, 4096, 0, 0, &[(u64::MAX - 4095, 8192)]);
    assert_eq!(
        validate_guest_dmabuf_request(&ovf, host_pg, 0, |g, l| {
            mem.gpa_to_backing_offset(g, l).ok()
        }),
        Err(KMTL_ERR_INVAL)
    );
    let short_map = build_payload(8192, 0, 4096, 0, 0, &[(ram_base, 4096)]);
    assert_eq!(
        validate_guest_dmabuf_request(&short_map, host_pg, 0, |g, l| {
            mem.gpa_to_backing_offset(g, l).ok()
        }),
        Err(KMTL_ERR_INVAL)
    );
    let bloated = build_payload(4096, 0, 4096, 0, 0, &[(ram_base, 32768)]);
    assert_eq!(
        validate_guest_dmabuf_request(&bloated, host_pg, 0, |g, l| {
            mem.gpa_to_backing_offset(g, l).ok()
        }),
        Err(KMTL_ERR_INVAL)
    );
}

#[test]
fn virtio_metal_masks_guest_dmabuf_without_shared_memfd_and_blocks_checkpoint_when_pinned() {
    let policy = HotplugPolicy::default();
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let ram = Arc::new(GuestMemory::allocate(0x4000_0000, 16 << 20).unwrap());
    ram.enable_dma_dirty_tracking();
    metal.set_guest_memory(Arc::clone(&ram));

    // Worker advertises KMTL_FEAT_GUEST_DMABUF + KMTL_FEAT_SHARED_OVERFLOW, and records CLIENT_OPEN handle.
    let seen_caps = Arc::new(AtomicU64::new(0));
    let seen_caps_w = Arc::clone(&seen_caps);
    let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
    let worker = thread::spawn(move || {
        loop {
            let Ok((fhdr, _opt_fd)) = recv_frame_with_opt_fd(&mut ws) else {
                break;
            };
            let kind = fhdr[0];
            let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
            let mut in_buf = vec![0u8; in_len];
            if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                break;
            }
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            let mut extra = Vec::new();
            if kind != KMTL_FRAME_VMM_RESET {
                let op = read_u32_le(req, 8);
                match op {
                    KMTL_OP_GET_DEVICE_INFO => {
                        let mut info = [0u8; KMTL_DEV_INFO_LEN];
                        info[0..8].copy_from_slice(b"TestGPU\0");
                        let feats = KMTL_FEAT_UNIFIED_MEMORY
                            | KMTL_FEAT_GUEST_DMABUF
                            | KMTL_FEAT_SHARED_OVERFLOW;
                        info[INFO_OFF_FLAGS..INFO_OFF_FLAGS + 4]
                            .copy_from_slice(&feats.to_le_bytes());
                        resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                        extra.extend_from_slice(&info);
                    }
                    KMTL_OP_CLIENT_OPEN => {
                        seen_caps_w.store(read_u64_le(req, 16), Ordering::Release);
                    }
                    _ => {}
                }
            }
            if ws.write_all(&resp).is_err() {
                break;
            }
            if !extra.is_empty() && ws.write_all(&extra).is_err() {
                break;
            }
        }
    });

    let shm = ShmBacking::new_shared(4 << 20).unwrap();
    let summary = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "test-gpu".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            vmm_sock,
            shm,
            true,
        )
        .unwrap();

    // Anonymous GuestMemory must mask off KMTL_FEAT_GUEST_DMABUF while preserving KMTL_FEAT_SHARED_OVERFLOW.
    assert_eq!(summary.features & (KMTL_FEAT_GUEST_DMABUF as u64), 0);
    assert_ne!(summary.features & (KMTL_FEAT_SHARED_OVERFLOW as u64), 0);

    // CLIENT_OPEN req.handle (client_caps) is forwarded intact to the worker.
    let harness = TestVirtioHarness::new(Arc::clone(&metal));
    let caps = KMTL_CLIENT_CAP_SHARED_OVERFLOW | KMTL_CLIENT_CAP_GUEST_DMABUF;
    let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 5, caps, 0, summary.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);
    assert_eq!(seen_caps.load(Ordering::Acquire), caps);

    // Active pinned guest-dmabuf buffers must mark GPAs dirty on quiesce and fail-closed on checkpoint.
    let pg = crate::memory::host_page_size() as u64;
    {
        let st = metal.state.lock().unwrap();
        let slot = st.slots.get(&0).unwrap();
        slot.tracked_guest_dmabufs
            .lock()
            .unwrap()
            .insert((5, 99), vec![(0x4000_0000 + 2 * pg, pg)]);
    }
    metal.quiesce_for_snapshot().unwrap();
    let dirty_bm = ram.take_dma_dirty_bitmap();
    assert_ne!(dirty_bm[0] & (1u64 << 2), 0);

    let tmp_dir = std::env::temp_dir().join(format!(
        "kido-gdma-ckpt-reject-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let err = metal.checkpoint_to_dir(&tmp_dir, true).unwrap_err();
    assert!(err.contains("EBUSY") && err.contains("guest-dmabuf"), "unexpected error: {err}");

    metal.shutdown();
    worker.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn virtio_metal_display_sink_mode_and_input_routing() {
    use super::display::{DisplayCapabilities, DisplayMode, DisplaySink, ShmFrame};

    struct RecordingSink {
        mode: Mutex<DisplayMode>,
        supports_input: bool,
        input_polls: AtomicUsize,
    }

    impl DisplaySink for RecordingSink {
        fn capabilities(&self) -> DisplayCapabilities {
            DisplayCapabilities {
                supports_shm: true,
                supports_dmabuf: false,
                supports_iosurface: false,
                supports_input: self.supports_input,
                supports_mode_switch: true,
                max_width: 8192,
                max_height: 8192,
            }
        }

        fn mode(&self) -> DisplayMode {
            *self.mode.lock().unwrap()
        }

        fn set_mode(&self, mode: DisplayMode) -> Result<(), String> {
            *self.mode.lock().unwrap() = mode;
            Ok(())
        }

        fn present_shm(&self, _frame: ShmFrame<'_>) -> Result<u64, String> {
            Ok(1)
        }

        fn poll_input_wire(&self, _max_events: u32, out_cap: usize) -> Option<(u32, u32, Vec<u8>)> {
            self.input_polls.fetch_add(1, Ordering::AcqRel);
            if out_cap < 48 {
                return None;
            }
            Some((0, 0, vec![0u8; 48]))
        }
    }

    let sink = Arc::new(RecordingSink {
        mode: Mutex::new(DisplayMode::new(800, 600, 1.0, 120).unwrap()),
        supports_input: true,
        input_polls: AtomicUsize::new(0),
    });
    let metal = VirtioMetal::new_dormant(
        512u64 << 20,
        HotplugPolicy::default(),
        None,
        None,
        None,
    )
    .unwrap();
    metal.set_display_sink(Arc::clone(&sink) as Arc<dyn DisplaySink>);

    let (vmm_sock, worker_sock) = UnixStream::pair().unwrap();
    let worker = thread::spawn(move || {
        let mut ws = worker_sock;
        let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
        loop {
            if ws.read_exact(&mut fhdr).is_err() {
                break;
            }
            let req_hdr = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(
                fhdr[1 + KMTL_REQ_HDR_LEN..1 + KMTL_REQ_HDR_LEN + 4]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let mut payload = vec![0u8; in_len];
            if in_len > 0 && ws.read_exact(&mut payload).is_err() {
                break;
            }
            let op = u32::from_le_bytes(req_hdr[8..12].try_into().unwrap());
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            if op == KMTL_OP_GET_DEVICE_INFO {
                let mut info = [0u8; KMTL_DEV_INFO_LEN];
                info[0..8].copy_from_slice(b"MockSink");
                info[160..168].copy_from_slice(&(KMTL_FAM_COMMON3 | KMTL_FAM_METAL3).to_le_bytes());
                let flags = KMTL_FEAT_GRAPHICS | KMTL_FEAT_DISPLAY;
                info[188..192].copy_from_slice(&flags.to_le_bytes());
                resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                let _ = ws.write_all(&resp);
                let _ = ws.write_all(&info);
            } else if op == KMTL_OP_CONFIGURE_SURFACE {
                // Return struct kmtl_surface_info (32 bytes): 2560x1440 @ 2.0x (scale_milli=2000).
                let mut sinfo = [0u8; 32];
                sinfo[0..4].copy_from_slice(&2560u32.to_le_bytes());
                sinfo[4..8].copy_from_slice(&1440u32.to_le_bytes());
                sinfo[8..12].copy_from_slice(&1280u32.to_le_bytes());
                sinfo[12..16].copy_from_slice(&720u32.to_le_bytes());
                sinfo[16..20].copy_from_slice(&2000u32.to_le_bytes());
                resp[4..8].copy_from_slice(&32u32.to_le_bytes());
                let _ = ws.write_all(&resp);
                let _ = ws.write_all(&sinfo);
            } else {
                let _ = ws.write_all(&resp);
            }
        }
    });

    let shm = ShmBacking::new_anonymous(4 << 20).unwrap();
    let summary = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "mock-sink".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            vmm_sock,
            shm,
            false,
        )
        .unwrap();
    assert_ne!(summary.features & (KMTL_FEAT_DISPLAY as u64), 0);
    assert_ne!(summary.features & (KMTL_FEAT_INPUT as u64), 0);

    let harness = TestVirtioHarness::new(Arc::clone(&metal));
    let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 9, 0, 0, 0, &[], 0);
    assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);

    // CONFIGURE_SURFACE propagates negotiated mode to DisplaySink::set_mode while keeping refresh_hz.
    let (cfg_r, cfg_extra) = harness.rpc(KMTL_OP_CONFIGURE_SURFACE, 9, 1, 0, 0, &[0u8; 32], 64);
    assert_eq!(i32::from_le_bytes(cfg_r[0..4].try_into().unwrap()), 0);
    assert_eq!(cfg_extra.len(), 32);
    assert_eq!(sink.mode(), DisplayMode::new(2560, 1440, 2.0, 120).unwrap());

    // POLL_INPUT routes directly through DisplaySink::poll_input_wire.
    let (poll_r, poll_extra) = harness.rpc(KMTL_OP_POLL_INPUT, 9, 0, 8, 0, &[], 128);
    assert_eq!(i32::from_le_bytes(poll_r[0..4].try_into().unwrap()), 0);
    assert_eq!(poll_extra.len(), 48);
    assert_eq!(sink.input_polls.load(Ordering::Acquire), 1);

    // Replacing sink with a non-input NullDisplaySink makes POLL_INPUT return KMTL_ERR_UNSUPP.
    metal.set_display_sink(Arc::new(super::display::NullDisplaySink::new(
        DisplayMode::standard(1280, 720),
    )));
    let (unsupp_r, _) = harness.rpc(KMTL_OP_POLL_INPUT, 9, 0, 8, 0, &[], 128);
    assert_eq!(
        i32::from_le_bytes(unsupp_r[0..4].try_into().unwrap()),
        KMTL_ERR_UNSUPP
    );

    metal.shutdown();
    worker.join().unwrap();
}

#[test]
fn guest_dmabuf_detach_skips_vram_zeroize_and_marks_dirty() {
    let policy = HotplugPolicy {
        min_lease_floor: Duration::from_millis(1),
        gpu_drain_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let ram = Arc::new(GuestMemory::allocate(0x4000_0000, 4 << 20).unwrap());
    ram.enable_dma_dirty_tracking();
    metal.set_guest_memory(Arc::clone(&ram));

    let zeroized_handles = Arc::new(Mutex::new(Vec::<u64>::new()));
    let zeroized_w = Arc::clone(&zeroized_handles);
    let saw_zeroize_flag = Arc::new(AtomicBool::new(false));
    let saw_flag_w = Arc::clone(&saw_zeroize_flag);
    let (vmm_sock, worker_sock) = UnixStream::pair().unwrap();

    let worker = thread::spawn(move || {
        let mut ws = worker_sock;
        let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
        let mut next_h = 100u64;
        loop {
            if ws.read_exact(&mut fhdr).is_err() {
                break;
            }
            let kind = fhdr[0];
            let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
            let mut in_buf = vec![0u8; in_len];
            if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                break;
            }
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            let mut extra = Vec::new();
            if kind == KMTL_FRAME_GUEST_RPC {
                let op = read_u32_le(req, 8);
                match op {
                    KMTL_OP_GET_DEVICE_INFO => {
                        let mut info = [0u8; KMTL_DEV_INFO_LEN];
                        info[0..8].copy_from_slice(b"ZeroGPU\0");
                        let feats = KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_GUEST_DMABUF;
                        info[INFO_OFF_FLAGS..INFO_OFF_FLAGS + 4]
                            .copy_from_slice(&feats.to_le_bytes());
                        resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                        extra.extend_from_slice(&info);
                    }
                    KMTL_OP_CREATE_BUFFER => {
                        next_h += 1;
                        resp[8..16].copy_from_slice(&next_h.to_le_bytes());
                        resp[16..24].copy_from_slice(&KMTL_SHM_OFFSET_NONE.to_le_bytes());
                        resp[24..32].copy_from_slice(&read_u64_le(req, 24).to_le_bytes());
                    }
                    KMTL_OP_CREATE_QUEUE => {
                        resp[8..16].copy_from_slice(&77u64.to_le_bytes());
                    }
                    KMTL_OP_COMMIT_COMMAND_BUFFER => {
                        let mut off = 0usize;
                        while off + 8 <= in_buf.len() {
                            let cop = u16::from_le_bytes(in_buf[off..off + 2].try_into().unwrap());
                            let cflags =
                                u16::from_le_bytes(in_buf[off + 2..off + 4].try_into().unwrap());
                            let csz = u32::from_le_bytes(in_buf[off + 4..off + 8].try_into().unwrap())
                                as usize;
                            if cop == KMTL_CMD_BLIT_FILL_BUFFER && off + 16 <= in_buf.len() {
                                let dst_h = read_u64_le(&in_buf, off + 8);
                                zeroized_w.lock().unwrap().push(dst_h);
                                if (cflags & KMTL_BLIT_FILL_FLAG_VRAM_ZEROIZE) != 0 {
                                    saw_flag_w.store(true, Ordering::Release);
                                }
                            }
                            if csz < 8 || off + csz > in_buf.len() {
                                break;
                            }
                            off += csz;
                        }
                    }
                    _ => {}
                }
            }
            if ws.write_all(&resp).is_err() {
                break;
            }
            if !extra.is_empty() && ws.write_all(&extra).is_err() {
                break;
            }
        }
    });

    let shm = ShmBacking::new_shared(4 << 20).unwrap();
    let summary = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "zero-gpu".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::from_millis(1),
                ..Default::default()
            },
            vmm_sock,
            shm,
            true,
        )
        .unwrap();

    let harness = TestVirtioHarness::new(Arc::clone(&metal));
    let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 5, 0, 0, summary.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);

    // Create a normal private VRAM buffer (tracked_buffers -> MUST be zeroized on detach).
    let (cb_r, _) = harness.rpc(
        KMTL_OP_CREATE_BUFFER,
        5,
        0,
        65536,
        KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT,
        &[],
        0,
    );
    assert_eq!(i32::from_le_bytes(cb_r[0..4].try_into().unwrap()), 0);
    let vram_handle = read_u64_le(&cb_r, 8);

    // Simulate an active guest-dmabuf handle (exclusively in tracked_guest_dmabufs, NEVER zeroized).
    let guest_dmabuf_handle = 999u64;
    let pg = crate::memory::host_page_size() as u64;
    {
        let st = metal.state.lock().unwrap();
        let slot = st.slots.get(&0).unwrap();
        slot.tracked_guest_dmabufs
            .lock()
            .unwrap()
            .insert((5, guest_dmabuf_handle), vec![(0x4000_0000 + 3 * pg, pg)]);
        // Even if defensively duplicated in tracked_buffers, detach_slot must filter it out.
        slot.tracked_buffers
            .lock()
            .unwrap()
            .insert((5, guest_dmabuf_handle), pg);
    }

    thread::sleep(Duration::from_millis(10));
    let report = metal
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            force: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(report.slot_id, 0);

    let zlist = zeroized_handles.lock().unwrap().clone();
    assert!(
        zlist.contains(&vram_handle),
        "private VRAM handle {vram_handle} must be zeroized on detach"
    );
    assert!(
        !zlist.contains(&guest_dmabuf_handle),
        "guest-dmabuf handle {guest_dmabuf_handle} must NEVER be zeroized on detach"
    );
    assert!(saw_zeroize_flag.load(Ordering::Acquire));

    // detach_slot must mark all pinned guest-dmabuf GPAs dirty in DmaDirtyTracker.
    let dirty_bm = ram.take_dma_dirty_bitmap();
    assert_ne!(
        dirty_bm[0] & (1u64 << 3),
        0,
        "detach_slot must mark guest-dmabuf GPA page 3 dirty"
    );

    // CLIENT_CLOSE after confirmed detach teardown returns KMTL_OK.
    let (close_r, _) = harness.rpc(KMTL_OP_CLIENT_CLOSE, 5, 0, 0, 0, &[], 0);
    assert_eq!(i32::from_le_bytes(close_r[0..4].try_into().unwrap()), 0);

    metal.shutdown();
    worker.join().unwrap();
}

#[test]
fn guest_dmabuf_reset_drains_synchronously_clears_tracking_and_marks_dirty() {
    let policy = HotplugPolicy {
        gpu_drain_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let ram = Arc::new(GuestMemory::allocate(0x4000_0000, 4 << 20).unwrap());
    ram.enable_dma_dirty_tracking();
    metal.set_guest_memory(Arc::clone(&ram));

    let reset_seen = Arc::new(AtomicUsize::new(0));
    let reset_seen_w = Arc::clone(&reset_seen);
    let quiesce_seen = Arc::new(AtomicUsize::new(0));
    let quiesce_seen_w = Arc::clone(&quiesce_seen);
    let (vmm_sock, worker_sock) = UnixStream::pair().unwrap();

    let worker = thread::spawn(move || {
        let mut ws = worker_sock;
        let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
        loop {
            if ws.read_exact(&mut fhdr).is_err() {
                break;
            }
            let kind = fhdr[0];
            let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
            let mut in_buf = vec![0u8; in_len];
            if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                break;
            }
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            let mut extra = Vec::new();
            if kind == KMTL_FRAME_VMM_RESET {
                reset_seen_w.fetch_add(1, Ordering::AcqRel);
            } else if kind == KMTL_FRAME_VMM_QUIESCE {
                quiesce_seen_w.fetch_add(1, Ordering::AcqRel);
            } else if kind == KMTL_FRAME_GUEST_RPC && read_u32_le(req, 8) == KMTL_OP_GET_DEVICE_INFO
            {
                let mut info = [0u8; KMTL_DEV_INFO_LEN];
                info[0..8].copy_from_slice(b"RstGPU\0\0");
                resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                extra.extend_from_slice(&info);
            }
            if ws.write_all(&resp).is_err() {
                break;
            }
            if !extra.is_empty() && ws.write_all(&extra).is_err() {
                break;
            }
        }
    });

    let shm = ShmBacking::new_shared(4 << 20).unwrap();
    metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "rst-gpu".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            vmm_sock,
            shm,
            true,
        )
        .unwrap();

    let pg = crate::memory::host_page_size() as u64;
    {
        let st = metal.state.lock().unwrap();
        let slot = st.slots.get(&0).unwrap();
        slot.tracked_guest_dmabufs
            .lock()
            .unwrap()
            .insert((5, 88), vec![(0x4000_0000 + 5 * pg, pg)]);
    }

    // quiesce_for_snapshot sends KMTL_FRAME_VMM_QUIESCE to the worker.
    metal.quiesce_for_snapshot().unwrap();
    assert_eq!(quiesce_seen.load(Ordering::Acquire), 1);

    // can_checkpoint fails immediately with EBUSY before any RAM write.
    let err = metal.can_checkpoint().unwrap_err();
    assert!(err.contains("EBUSY") && err.contains("guest-dmabuf"));

    // persist_snapshot_artifacts must reject BEFORE writing ram.bin.
    let snap_dir = std::env::temp_dir().join(format!(
        "kido-gdma-precheck-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&snap_dir);
    std::fs::create_dir_all(&snap_dir).unwrap();
    let perr = crate::persist_snapshot_artifacts(
        &snap_dir,
        &ram,
        None,
        None,
        false,
        Some(&metal),
        None,
        |_, _| Ok(()),
    )
    .unwrap_err();
    assert!(perr.contains("EBUSY") && perr.contains("guest-dmabuf"));
    assert!(
        !snap_dir.join(crate::snapshot::RAM_FILE_NAME).exists(),
        "ram.bin must not be written when GPU pre-check fails"
    );
    let _ = std::fs::remove_dir_all(&snap_dir);

    // Clear dirty bitmap before reset to verify reset itself marks the pinned GPA dirty.
    let _ = ram.take_dma_dirty_bitmap();

    // reset() waits synchronously for KMTL_FRAME_VMM_RESET, clears tracked_guest_dmabufs,
    // and marks previously pinned GPAs dirty.
    let adapter = VirtioMetalAdapter(Arc::clone(&metal));
    adapter.reset();
    assert_eq!(reset_seen.load(Ordering::Acquire), 1);
    {
        let st = metal.state.lock().unwrap();
        let slot = st.slots.get(&0).unwrap();
        assert!(slot.tracked_guest_dmabufs.lock().unwrap().is_empty());
    }
    let dirty_after_reset = ram.take_dma_dirty_bitmap();
    assert_ne!(dirty_after_reset[0] & (1u64 << 5), 0);

    // Subsequent can_checkpoint() succeeds cleanly because stale entries were cleared.
    metal.can_checkpoint().unwrap();

    metal.shutdown();
    worker.join().unwrap();
}

#[test]
fn web_display_sink_preserves_set_mode_and_ignores_secondary_surfaces() {
    use super::display::{DisplayMode, DisplaySink, WebDisplaySink};
    use crate::web_display::{WebDisplayConfig, WebDisplayServer};

    let srv = WebDisplayServer::start(WebDisplayConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        token: None,
        width: 800,
        height: 600,
        max_viewers: 2,
        default_input_only: false,
    })
    .unwrap();
    let sink = Arc::new(WebDisplaySink::new(Arc::clone(&srv)));
    assert_eq!(sink.mode().width, 800);
    assert_eq!(sink.mode().height, 600);

    // set_mode() updates both WebDisplaySink::mode() and WebDisplayServer::default_size().
    let target_mode = DisplayMode::new(1920, 1080, 2.0, 60).unwrap();
    sink.set_mode(target_mode).unwrap();
    assert_eq!(sink.mode(), target_mode);
    assert_eq!(srv.default_size(), (1920, 1080));

    let metal = VirtioMetal::new_dormant(64 << 20, HotplugPolicy::default(), None, None, None).unwrap();
    metal.set_display_sink(Arc::clone(&sink) as Arc<dyn DisplaySink>);

    let (vmm_sock, worker_sock) = UnixStream::pair().unwrap();
    let worker = thread::spawn(move || {
        let mut ws = worker_sock;
        let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
        let mut next_surf = 0u64;
        loop {
            if ws.read_exact(&mut fhdr).is_err() {
                break;
            }
            let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
            let mut in_buf = vec![0u8; in_len];
            if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                break;
            }
            let op = read_u32_le(req, 8);
            let cid = read_u32_le(req, 12);
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            let mut extra = Vec::new();
            match op {
                KMTL_OP_GET_DEVICE_INFO => {
                    let mut info = [0u8; KMTL_DEV_INFO_LEN];
                    info[0..8].copy_from_slice(b"DispGPU\0");
                    let flags = KMTL_FEAT_GRAPHICS | KMTL_FEAT_DISPLAY;
                    info[INFO_OFF_FLAGS..INFO_OFF_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
                    resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                    extra.extend_from_slice(&info);
                }
                KMTL_OP_CREATE_SURFACE => {
                    next_surf += 1;
                    resp[8..16].copy_from_slice(&next_surf.to_le_bytes());
                    let mut sinfo = [0u8; 32];
                    let (w, h, sm) = if cid == 10 {
                        (2560u32, 1440u32, 2000u32)
                    } else {
                        (640u32, 480u32, 1000u32)
                    };
                    sinfo[0..4].copy_from_slice(&w.to_le_bytes());
                    sinfo[4..8].copy_from_slice(&h.to_le_bytes());
                    sinfo[16..20].copy_from_slice(&sm.to_le_bytes());
                    resp[4..8].copy_from_slice(&32u32.to_le_bytes());
                    extra.extend_from_slice(&sinfo);
                }
                KMTL_OP_CONFIGURE_SURFACE => {
                    let mut sinfo = [0u8; 32];
                    sinfo[0..4].copy_from_slice(&320u32.to_le_bytes());
                    sinfo[4..8].copy_from_slice(&240u32.to_le_bytes());
                    sinfo[16..20].copy_from_slice(&1000u32.to_le_bytes());
                    resp[4..8].copy_from_slice(&32u32.to_le_bytes());
                    extra.extend_from_slice(&sinfo);
                }
                _ => {}
            }
            if ws.write_all(&resp).is_err() {
                break;
            }
            if !extra.is_empty() && ws.write_all(&extra).is_err() {
                break;
            }
        }
    });

    let shm = ShmBacking::new_anonymous(4 << 20).unwrap();
    metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "disp-gpu".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            vmm_sock,
            shm,
            false,
        )
        .unwrap();

    let harness = TestVirtioHarness::new(Arc::clone(&metal));
    let _ = harness.rpc(KMTL_OP_CLIENT_OPEN, 10, 0, 0, 0, &[], 0);
    let _ = harness.rpc(KMTL_OP_CLIENT_OPEN, 11, 0, 0, 0, &[], 0);

    // Primary surface from client 10 updates VM-wide display mode.
    let (s1_r, _) = harness.rpc(KMTL_OP_CREATE_SURFACE, 10, 0, 0, 0, &[0u8; 32], 64);
    assert_eq!(i32::from_le_bytes(s1_r[0..4].try_into().unwrap()), 0);
    assert_eq!(sink.mode(), DisplayMode::new(2560, 1440, 2.0, 60).unwrap());

    // Secondary surface from unrelated client 11 must NOT clobber VM-wide display mode or scale.
    let (s2_r, _) = harness.rpc(KMTL_OP_CREATE_SURFACE, 11, 0, 0, 0, &[0u8; 32], 64);
    assert_eq!(i32::from_le_bytes(s2_r[0..4].try_into().unwrap()), 0);
    let s2_h = read_u64_le(&s2_r, 8);
    let (c2_r, _) = harness.rpc(KMTL_OP_CONFIGURE_SURFACE, 11, s2_h, 0, 0, &[0u8; 32], 64);
    assert_eq!(i32::from_le_bytes(c2_r[0..4].try_into().unwrap()), 0);
    assert_eq!(sink.mode(), DisplayMode::new(2560, 1440, 2.0, 60).unwrap());

    metal.shutdown();
    worker.join().unwrap();
    srv.shutdown();
}

#[test]
fn gpu_backend_spec_validation_and_parsing() {
    let good_specs: &[&str] = &[
        "auto",
        "vulkan",
        "metal",
        "null",
    ];
    for good in good_specs {
        assert!(
            validate_worker_spec(good).is_ok(),
            "expected validate_worker_spec to accept {good:?}"
        );
        assert_eq!(
            parse_gpu_backend_spec(&format!("  {good}  ")).unwrap(),
            *good
        );
    }

    for bad_spec in [
        "bad=name",
        "bad=name:pci=0",
        "vulkan:",
        ":pci=0000:03:00.0",
        "vulkan:pci=..",
        "vulkan:pci=0/1",
        "vulkan:pci=0\\1",
        "vulkan:pci=0;id",
        "vulkan:pci=0 1",
        "vulkan:pci=\x00",
    ] {
        assert!(
            validate_worker_spec(bad_spec).is_err(),
            "expected validate_worker_spec to reject {bad_spec:?}"
        );
        assert!(
            parse_gpu_backend_spec(bad_spec).is_err(),
            "expected parse_gpu_backend_spec to reject {bad_spec:?}"
        );
    }

    for bad_backend in ["", "   ", "local", "vk", "opengl", "custom-unknown:pci=0"] {
        assert!(
            parse_gpu_backend_spec(bad_backend).is_err(),
            "expected parse_gpu_backend_spec to reject {bad_backend:?}"
        );
    }

    assert_eq!(
        select_restore_worker_spec("vulkan:gpu0", ""),
        "auto"
    );
    assert_eq!(
        select_restore_worker_spec("vulkan", "auto"),
        "auto"
    );
    assert_eq!(
        select_restore_worker_spec("metal", "vulkan"),
        "vulkan"
    );
}

#[test]
fn worker_routing_auto_ranking_explicit_backends_and_fail_closed() {
    let manifest = |name: &str, priority: i32| MetalWorkerManifest {
        name: name.to_string(),
        exec: PathBuf::from(format!("/usr/libexec/kido/{name}-worker")),
        priority,
    };

    // 1. In auto/local/"", null is never auto-selected and manifests rank in
    //    (priority DESC, name ASC) order.
    let candidates = vec![
        manifest("null", 999),
        manifest("vulkan", 50),
        manifest("custom-beta", 100),
        manifest("custom-alpha", 100),
    ];
    let mut probed = Vec::new();
    let (sel, sub) = resolve_metal_worker_for_spec_with(
        "auto",
        None,
        candidates.clone(),
        |_| None,
        |exec| {
            probed.push(exec.to_path_buf());
            if exec == Path::new("/usr/libexec/kido/vulkan-worker") {
                ProbeOutcome::Ready
            } else {
                ProbeOutcome::NotAvailable
            }
        },
    )
    .unwrap();
    assert_eq!(sub, None);
    assert_eq!(sel, WorkerSelection::Plugin(manifest("vulkan", 50)));
    assert_eq!(
        probed,
        vec![
            PathBuf::from("/usr/libexec/kido/custom-alpha-worker"),
            PathBuf::from("/usr/libexec/kido/custom-beta-worker"),
            PathBuf::from("/usr/libexec/kido/vulkan-worker"),
        ],
        "manifests must probe in (priority DESC, name ASC) order and never probe null"
    );


    // 3. Auto falls back to default sibling binary when no manifest is Ready.
    let expected_default = default_sibling_worker_name();
    let mut sibling_queries = Vec::new();
    let (sel, _) = resolve_metal_worker_for_spec_with(
        "local",
        None,
        vec![manifest("null", 999), manifest("vulkan", 100)],
        |bin| {
            sibling_queries.push(bin.to_string());
            Some(PathBuf::from(format!("/opt/kido/{bin}")))
        },
        |_| ProbeOutcome::NotAvailable,
    )
    .unwrap();
    assert_eq!(sibling_queries, vec![expected_default.to_string()]);
    assert_eq!(
        sel,
        WorkerSelection::DefaultFallback(PathBuf::from(format!("/opt/kido/{expected_default}")))
    );

    // 4. Explicit backend name with matching manifest probes and fails closed on probe failure.
    let probe_fail = resolve_metal_worker_for_spec_with(
        "vulkan",
        None,
        vec![manifest("vulkan", 100)],
        |_| Some(PathBuf::from("/opt/kido/kido-vk-worker")),
        |_| ProbeOutcome::NotAvailable,
    )
    .unwrap_err();
    assert!(probe_fail.contains("vulkan"));

    // 5. Explicit backend name without matching manifest resolves its exact sibling binary.
    let sibling_cases: &[(&str, &str, Option<&str>)] = &[
        ("vulkan", "kido-vk-worker", None),
        ("vulkan:gpu0", "kido-vk-worker", Some("gpu0")),
        ("metal", "kido-metal-worker", None),
        ("null", "kido-null-gpu-worker", None),
    ];
    for &(spec, expected_bin, expected_sub) in sibling_cases {
        let mut queried = Vec::new();
        let (sel, sub) = resolve_metal_worker_for_spec_with(
            spec,
            None,
            Vec::new(),
            |bin| {
                queried.push(bin.to_string());
                if bin == expected_bin {
                    Some(PathBuf::from(format!("/opt/kido/{bin}")))
                } else {
                    None
                }
            },
            |_| ProbeOutcome::NotAvailable,
        )
        .unwrap();
        assert_eq!(queried, vec![expected_bin.to_string()]);
        assert_eq!(
            sel,
            WorkerSelection::DefaultFallback(PathBuf::from(format!("/opt/kido/{expected_bin}")))
        );
        assert_eq!(sub.as_deref(), expected_sub, "subspec mismatch for {spec}");
    }

    // 6. Explicit backend fails closed when neither manifest nor expected sibling exists
    //    (must never silently fall back to kido-vk-worker).
    let fail_closed_cases: &[(&str, &str)] = &[
        ("null", "kido-null-gpu-worker"),
        ("metal", "kido-metal-worker"),
        ("vulkan", "kido-vk-worker"),
    ];
    for &(spec, expected_bin) in fail_closed_cases {
        let err = resolve_metal_worker_for_spec_with(
            spec,
            None,
            Vec::new(),
            |bin| {
                if bin != expected_bin && bin == "kido-vk-worker" {
                    Some(PathBuf::from("/opt/kido/kido-vk-worker"))
                } else {
                    None
                }
            },
            |_| ProbeOutcome::NotAvailable,
        )
        .unwrap_err();
        assert!(
            err.contains(spec) && err.contains(expected_bin),
            "expected error mentioning '{spec}' and '{expected_bin}', got: {err}"
        );
    }

    // 7. verified_sibling_worker_in_dir rejects symlinks, non-exec, and group/world-writable files.
    let td = TempTestDir::new("sibling-verify");
    let ok_bin = td.path().join("kido-vk-worker-ok");
    write_script(&ok_bin, "#!/bin/sh\nexit 0\n", 0o755);
    assert_eq!(
        verified_sibling_worker_in_dir(td.path(), "kido-vk-worker-ok"),
        Some(ok_bin.clone())
    );

    let sym_bin = td.path().join("kido-null-gpu-worker");
    std::os::unix::fs::symlink(&ok_bin, &sym_bin).unwrap();
    assert_eq!(
        verified_sibling_worker_in_dir(td.path(), "kido-null-gpu-worker"),
        None
    );

    let writable_bin = td.path().join("kido-vk-worker");
    write_script(&writable_bin, "#!/bin/sh\nexit 0\n", 0o775);
    assert_eq!(
        verified_sibling_worker_in_dir(td.path(), "kido-vk-worker"),
        None
    );

    let non_exec_bin = td.path().join("kido-metal-worker");
    write_script(&non_exec_bin, "#!/bin/sh\nexit 0\n", 0o644);
    assert_eq!(
        verified_sibling_worker_in_dir(td.path(), "kido-metal-worker"),
        None
    );

    std::fs::set_permissions(td.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(
        verified_sibling_worker_in_dir(td.path(), "kido-vk-worker-ok"),
        None
    );
    std::fs::set_permissions(td.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn builtin_worker_recognition_and_kmtl_capture_env_forwarding() {
    let builtin_workers: &[&str] = &[
        "/usr/libexec/kido/kido-vk-worker",
        "/usr/libexec/kido/kido-metal-worker",
        "/usr/libexec/kido/kido-null-gpu-worker",
        "/usr/libexec/kido/kido-null-gpu-worker-aarch64",
    ];
    for builtin in builtin_workers {
        let p = Path::new(builtin);
        assert!(
            VirtioMetal::is_builtin_worker(p),
            "expected built-in worker recognition for {builtin}"
        );
        assert!(
            !VirtioMetal::worker_resource_limit_args(p, 64u64 << 20, None).is_empty(),
            "expected resource limit args for {builtin}"
        );
    }

    let third_party = Path::new("/usr/libexec/third-party/custom-gpu-worker");
    assert!(!VirtioMetal::is_builtin_worker(third_party));
    assert!(VirtioMetal::worker_resource_limit_args(third_party, 64u64 << 20, None).is_empty());

    assert!(GPU_WORKER_ENV_ALLOWLIST.contains(&"KIDO_VK_CACHE_DIR"));

    assert!(
        !GPU_WORKER_ENV_ALLOWLIST.contains(&"KIDO_KMTL_CAPTURE"),
        "KIDO_KMTL_CAPTURE must never be forwarded during --probe"
    );

    let env_val = |cmd: &Command, key: &str| -> Option<String> {
        cmd.get_envs().find_map(|(k, v)| {
            (k == std::ffi::OsStr::new(key))
                .then(|| v.map(|val| val.to_string_lossy().into_owned()))
                .flatten()
        })
    };

    let mut normal_cmd = Command::new("/bin/true");
    apply_kmtl_capture_env(
        &mut normal_cmd,
        false,
        Some(std::ffi::OsStr::new("/tmp/capture.kmtl")),
    );
    assert_eq!(
        env_val(&normal_cmd, "KIDO_KMTL_CAPTURE").as_deref(),
        Some("/tmp/capture.kmtl")
    );

    let mut empty_cmd = Command::new("/bin/true");
    apply_kmtl_capture_env(&mut empty_cmd, false, Some(std::ffi::OsStr::new("")));
    assert_eq!(env_val(&empty_cmd, "KIDO_KMTL_CAPTURE"), None);

    let mut strict_cmd = Command::new("/bin/true");
    apply_kmtl_capture_env(
        &mut strict_cmd,
        true,
        Some(std::ffi::OsStr::new("/tmp/capture.kmtl")),
    );
    assert_eq!(env_val(&strict_cmd, "KIDO_KMTL_CAPTURE"), None);
}

#[test]
fn kmst_restore_decouples_saved_spec_to_destination_backend_policy() {
    let spawn_restore_mock = || -> (UnixStream, JoinHandle<()>) {
        let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || loop {
            let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
            if ws.read_exact(&mut fhdr).is_err() {
                break;
            }
            let kind = fhdr[0];
            let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
            let mut in_buf = vec![0u8; in_len];
            if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                break;
            }
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            let mut extra = Vec::new();
            if kind == KMTL_FRAME_VMM_QUIESCE || kind == KMTL_FRAME_VMM_RESET {
                // ok
            } else if kind == KMTL_FRAME_CHECKPOINT {
                let whdr = KmstHeader {
                    flags: 0,
                    host_page_size: 16384,
                    shm_limit_bytes: 8 << 20,
                    next_handle: 100,
                    next_session_tok: 0,
                    topology_epoch: 0,
                    hotplug_next_gen: 0,
                    hotplug_max_slots: 0,
                    section_count: 0,
                };
                extra.extend_from_slice(&whdr.encode());
                resp[4..8].copy_from_slice(&(extra.len() as u32).to_le_bytes());
            } else if kind == KMTL_FRAME_RESTORE {
                let (_hdr, secs) = parse_kmst_sections(&in_buf).unwrap();
                assert!(secs.iter().any(|&(t, _, _)| t == KMST_SEC_SLOTS));
            } else if kind != KMTL_FRAME_GUEST_RPC && kind != KMTL_FRAME_GUEST_RPC_PREFLUSHED {
                let msg = b"unknown frame kind";
                resp[0..4].copy_from_slice(&KMTL_ERR_INVAL.to_le_bytes());
                resp[4..8].copy_from_slice(&(msg.len() as u32).to_le_bytes());
                extra.extend_from_slice(msg);
            } else {
                let opcode = read_u32_le(req, 8);
                if opcode == KMTL_OP_GET_DEVICE_INFO {
                    let mut info = [0u8; KMTL_DEV_INFO_LEN];
                    info[0..7].copy_from_slice(b"MockGPU");
                    info[128..136].copy_from_slice(&0xCAFEu64.to_le_bytes());
                    info[136..144].copy_from_slice(&(8u64 << 20).to_le_bytes());
                    info[144..152].copy_from_slice(&(8u64 << 20).to_le_bytes());
                    info[160..168]
                        .copy_from_slice(&(KMTL_FAM_COMMON3 | KMTL_FAM_METAL3).to_le_bytes());
                    info[188..192].copy_from_slice(
                        &(KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_GRAPHICS).to_le_bytes(),
                    );
                    resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                    extra.extend_from_slice(&info);
                }
            }
            if ws.write_all(&resp).is_err() {
                break;
            }
            if !extra.is_empty() && ws.write_all(&extra).is_err() {
                break;
            }
        });
        (vmm_sock, h)
    };

    let tmp_dir = std::env::temp_dir().join(format!(
        "kido-kmst-cross-backend-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let policy = HotplugPolicy {
        min_lease_floor: Duration::from_millis(5),
        ..Default::default()
    };
    let metal1 = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
    let shm1 = ShmBacking::new_anonymous(8 << 20).unwrap();
    let (sock1, w1) = spawn_restore_mock();
    metal1
        .attach_slot_with_stream(
            AttachRequest {
                spec: "vulkan:pci=0000:01:00.0".to_string(),
                slot_id: Some(0),
                memory_bytes: 8 << 20,
                ..Default::default()
            },
            sock1,
            Arc::clone(&shm1),
            false,
        )
        .unwrap();
    assert_eq!(metal1.list_slots()[0].spec, "vulkan:pci=0000:01:00.0");

    metal1.quiesce_for_snapshot().unwrap();
    assert!(metal1.checkpoint_to_dir(&tmp_dir, true).unwrap());

    // 1. Default destination policy ("auto") must NOT leak the saved "vulkan:..." spec.
    let metal_auto = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
    assert_eq!(metal_auto.gpu_backend(), "auto");
    let mut seen_auto_specs = Vec::new();
    let mut threads = Vec::new();
    let restored = metal_auto
        .restore_from_snapshot_dir_with_factory(&tmp_dir, |spec, bar4_size, load_fn| {
            seen_auto_specs.push(spec.to_string());
            let shm = ShmBacking::new_anonymous(bar4_size)?;
            load_fn(&shm)?;
            let (mut sock, th) = spawn_restore_mock();
            let (raw_dev_info, device_name) =
                handshake_worker_stream(&mut sock, Duration::from_secs(5))?;
            threads.push(th);
            Ok(RestoredWorker {
                sock: Some(sock),
                shm: Some(shm),
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                child: None,
                shader_cache: None,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                display_channel: None,
                raw_dev_info,
                device_name,
            })
        })
        .unwrap();
    assert!(restored);
    assert_eq!(seen_auto_specs, vec!["auto".to_string()]);
    assert_eq!(metal_auto.list_slots()[0].spec, "auto");

    // 2. Explicit destination policy ("vulkan") overrides saved spec and propagates into
    //    active slot metadata and subsequent checkpoints.
    let metal_vk = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
    metal_vk.set_gpu_backend("vulkan".to_string());
    assert_eq!(metal_vk.gpu_backend(), "vulkan");
    let mut seen_vk_specs = Vec::new();
    let restored_vk = metal_vk
        .restore_from_snapshot_dir_with_factory(&tmp_dir, |spec, bar4_size, load_fn| {
            seen_vk_specs.push(spec.to_string());
            let shm = ShmBacking::new_anonymous(bar4_size)?;
            load_fn(&shm)?;
            let (mut sock, th) = spawn_restore_mock();
            let (raw_dev_info, device_name) =
                handshake_worker_stream(&mut sock, Duration::from_secs(5))?;
            threads.push(th);
            Ok(RestoredWorker {
                sock: Some(sock),
                shm: Some(shm),
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                child: None,
                shader_cache: None,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                display_channel: None,
                raw_dev_info,
                device_name,
            })
        })
        .unwrap();
    assert!(restored_vk);
    assert_eq!(seen_vk_specs, vec!["vulkan".to_string()]);
    assert_eq!(metal_vk.list_slots()[0].spec, "vulkan");

    let tmp_dir2 = std::env::temp_dir().join(format!(
        "kido-kmst-cross-backend-reckpt-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir2);
    std::fs::create_dir_all(&tmp_dir2).unwrap();
    metal_vk.quiesce_for_snapshot().unwrap();
    assert!(metal_vk.checkpoint_to_dir(&tmp_dir2, true).unwrap());
    let mut reckpt_file = File::open(tmp_dir2.join(KMST_FILE_NAME)).unwrap();
    let parsed_reckpt = parse_kmst_meta_from_file(&mut reckpt_file).unwrap();
    assert_eq!(parsed_reckpt.slots.len(), 1);
    assert_eq!(parsed_reckpt.slots[0].spec, "vulkan");

    metal1.shutdown();
    metal_auto.shutdown();
    metal_vk.shutdown();
    w1.join().unwrap();
    for th in threads {
        th.join().unwrap();
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let _ = std::fs::remove_dir_all(&tmp_dir2);
}

#[test]
fn vmm_reset_non_ok_reply_and_dead_socket_retain_guest_dmabufs_and_reap_child() {
    let spawn_reset_fail_worker = || -> (UnixStream, JoinHandle<()>) {
        let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || {
            let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
            loop {
                if ws.read_exact(&mut fhdr).is_err() {
                    break;
                }
                let kind = fhdr[0];
                let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
                let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
                let mut in_buf = vec![0u8; in_len];
                if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                    break;
                }
                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                let mut extra = Vec::new();
                if kind == KMTL_FRAME_VMM_RESET {
                    resp[0..4].copy_from_slice(&KMTL_ERR_GPU.to_le_bytes());
                } else if kind == KMTL_FRAME_GUEST_RPC
                    && read_u32_le(req, 8) == KMTL_OP_GET_DEVICE_INFO
                {
                    let mut info = [0u8; KMTL_DEV_INFO_LEN];
                    info[0..10].copy_from_slice(b"FailRstGPU");
                    resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                    extra.extend_from_slice(&info);
                }
                if ws.write_all(&resp).is_err() {
                    break;
                }
                if !extra.is_empty() && ws.write_all(&extra).is_err() {
                    break;
                }
            }
        });
        (vmm_sock, h)
    };

    let policy = HotplugPolicy {
        min_lease_floor: Duration::ZERO,
        gpu_drain_timeout: Some(Duration::from_secs(2)),
        ..Default::default()
    };
    let pg = crate::memory::host_page_size() as u64;

    // 1. Stream-only slot (no child process): non-OK VMM_RESET must NOT publish
    //    applied_reset_gen, must NOT clear tracked_guest_dmabufs, and must NOT pool worker.
    let metal1 = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
    let ram1 = Arc::new(GuestMemory::allocate(0x4000_0000, 4 << 20).unwrap());
    ram1.enable_dma_dirty_tracking();
    metal1.set_guest_memory(Arc::clone(&ram1));
    let (sock1, w1) = spawn_reset_fail_worker();
    metal1
        .attach_slot_with_stream(
            AttachRequest {
                spec: "fail-rst-stream".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sock1,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            true,
        )
        .unwrap();
    {
        let st = metal1.state.lock().unwrap();
        let slot = st.slots.get(&0).unwrap();
        slot.tracked_guest_dmabufs
            .lock()
            .unwrap()
            .insert((5, 77), vec![(0x4000_0000 + 4 * pg, pg)]);
    }
    VirtioMetalAdapter(Arc::clone(&metal1)).reset();
    {
        let st = metal1.state.lock().unwrap();
        let slot = st.slots.get(&0).unwrap();
        let (applied, failed) = *slot.applied_reset_gen.0.lock().unwrap();
        let desired = slot.desired_reset_gen.load(Ordering::Acquire);
        assert!(
            applied < desired,
            "failed VMM_RESET must not advance applied_reset_gen ({applied} vs {desired})"
        );
        assert!(
            failed >= desired,
            "failed VMM_RESET must record failed generation ({failed} vs {desired})"
        );
        assert!(
            !slot.tracked_guest_dmabufs.lock().unwrap().is_empty(),
            "tracked_guest_dmabufs must remain populated when VMM_RESET fails without child reap"
        );
        assert!(slot.returned_sock.lock().unwrap().is_none());
    }
    assert!(metal1.can_checkpoint().is_err());
    metal1.shutdown();
    w1.join().unwrap();

    // 2. External child worker: non-OK VMM_RESET during reset() must kill+reap the child
    //    process, retain tracked_guest_dmabufs (reaping does not prove GPU hardware job
    //    retirement), block checkpointing, mark extents dirty, and set DEVICE_NEEDS_RESET.
    let metal2 = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
    let ram2 = Arc::new(GuestMemory::allocate(0x4000_0000, 4 << 20).unwrap());
    ram2.enable_dma_dirty_tracking();
    metal2.set_guest_memory(Arc::clone(&ram2));
    let (sock2, w2) = spawn_reset_fail_worker();
    let child2 = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let child2_pid = child2.id() as libc::pid_t;
    metal2
        .attach_slot_internal(
            AttachRequest {
                spec: "fail-rst-child".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sock2,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            Some(child2),
            None,
            None,
            None,
            Some("fail-rst-child-key".to_string()),
            false,
            false,
        )
        .unwrap();
    let harness2 = TestVirtioHarness::new(Arc::clone(&metal2));
    {
        let st = metal2.state.lock().unwrap();
        let slot = st.slots.get(&0).unwrap();
        slot.tracked_guest_dmabufs
            .lock()
            .unwrap()
            .insert((6, 99), vec![(0x4000_0000 + 6 * pg, pg)]);
    }
    let _ = ram2.take_dma_dirty_bitmap();
    harness2
        .vpci
        .bar_write(crate::virtio::pci::COMMON_DEVICE_STATUS, &[0]);
    let mut status_after = [0u8; 1];
    harness2
        .vpci
        .bar_read(crate::virtio::pci::COMMON_DEVICE_STATUS, &mut status_after);
    assert_ne!(
        status_after[0] & crate::virtio::VIRTIO_STATUS_DEVICE_NEEDS_RESET,
        0,
        "failed guest-DMA reset must leave DEVICE_NEEDS_RESET set (got {:#x})",
        status_after[0]
    );
    {
        let st = metal2.state.lock().unwrap();
        let slot = st.slots.get(&0).unwrap();
        assert_eq!(slot.applied_reset_gen.0.lock().unwrap().0, 0);
        assert!(slot.was_child_reaped(), "child worker must be killed and reaped");
        assert!(
            !slot.tracked_guest_dmabufs.lock().unwrap().is_empty(),
            "tracked_guest_dmabufs must remain populated without confirmed KMTL_OK reset"
        );
        assert!(
            !st.unconfirmed_guest_dma_extents.is_empty(),
            "unconfirmed guest-DMA extents must be recorded on failed reset"
        );
    }
    assert!(
        metal2.can_checkpoint().is_err(),
        "checkpoint must fail closed after unconfirmed guest-DMA reset"
    );
    assert_ne!(
        unsafe { libc::kill(child2_pid, 0) },
        0,
        "killed worker child pid {child2_pid} must no longer exist"
    );
    let dirty2 = ram2.take_dma_dirty_bitmap();
    assert_ne!(dirty2[0] & (1u64 << 6), 0);
    metal2.shutdown();
    w2.join().unwrap();

    // 3. detach_slot with non-OK VMM_RESET must NEVER pool the worker and must kill+reap child.
    let metal3 = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
    let (sock3, w3) = spawn_reset_fail_worker();
    let child3 = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let child3_pid = child3.id() as libc::pid_t;
    metal3
        .attach_slot_internal(
            AttachRequest {
                spec: "fail-detach-child".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sock3,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            Some(child3),
            None,
            None,
            None,
            Some("never-pool-key".to_string()),
            false,
            false,
        )
        .unwrap();
    thread::sleep(Duration::from_millis(10));
    metal3
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            force: false,
            timeout: Duration::from_secs(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        metal3.prewarmed_count(),
        0,
        "worker that returned non-OK VMM_RESET must never enter prewarm pool"
    );
    assert_ne!(
        unsafe { libc::kill(child3_pid, 0) },
        0,
        "detach_slot must kill and reap worker child on failed VMM_RESET"
    );
    metal3.shutdown();
    w3.join().unwrap();

    // 4. detach_slot on stream-only worker with pinned guest dmabufs and non-OK VMM_RESET
    //    must fail closed on subsequent CLIENT_CLOSE so guest never unpins live DMA pages.
    let metal4 = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let (sock4, w4) = spawn_reset_fail_worker();
    let s4 = metal4
        .attach_slot_with_stream(
            AttachRequest {
                spec: "fail-detach-stream".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sock4,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            true,
        )
        .unwrap();
    let harness4 = TestVirtioHarness::new(Arc::clone(&metal4));
    let (open_r, _) = harness4.rpc(KMTL_OP_CLIENT_OPEN, 9, 0, 0, s4.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);
    {
        let st = metal4.state.lock().unwrap();
        let slot = st.slots.get(&0).unwrap();
        slot.tracked_guest_dmabufs
            .lock()
            .unwrap()
            .insert((9, 123), vec![(0x4000_0000, pg)]);
    }
    thread::sleep(Duration::from_millis(10));
    metal4
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            force: true,
            timeout: Duration::from_secs(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(metal4.prewarmed_count(), 0);
    let (close_r, _) = harness4.rpc(KMTL_OP_CLIENT_CLOSE, 9, 0, 0, 0, &[], 0);
    assert_eq!(
        i32::from_le_bytes(close_r[0..4].try_into().unwrap()),
        KMTL_ERR_DEV_REMOVED,
        "CLIENT_CLOSE must fail closed when detach teardown was not confirmed"
    );
    metal4.shutdown();
    w4.join().unwrap();
}

#[test]
fn concurrent_attach_reserves_slot_id_atomically_without_overwrite() {
    use std::sync::mpsc;

    let spawn_gated_handshake_worker = |name: &'static str,
                                        entered_tx: mpsc::Sender<()>,
                                        release_rx: mpsc::Receiver<bool>|
     -> (UnixStream, JoinHandle<()>) {
        let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || {
            let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
            let mut first = true;
            loop {
                if ws.read_exact(&mut fhdr).is_err() {
                    break;
                }
                let kind = fhdr[0];
                let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
                let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
                let mut in_buf = vec![0u8; in_len];
                if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                    break;
                }
                if first {
                    first = false;
                    let _ = entered_tx.send(());
                    let succeed = release_rx.recv().unwrap_or(false);
                    if !succeed {
                        break;
                    }
                }
                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                let mut extra = Vec::new();
                if kind == KMTL_FRAME_GUEST_RPC && read_u32_le(req, 8) == KMTL_OP_GET_DEVICE_INFO {
                    let mut info = [0u8; KMTL_DEV_INFO_LEN];
                    let bytes = name.as_bytes();
                    info[..bytes.len()].copy_from_slice(bytes);
                    resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                    extra.extend_from_slice(&info);
                }
                if ws.write_all(&resp).is_err() {
                    break;
                }
                if !extra.is_empty() && ws.write_all(&extra).is_err() {
                    break;
                }
            }
        });
        (vmm_sock, h)
    };

    // 1. Two concurrent auto-slot attaches (max_slots=2) get distinct slot IDs (0 and 1).
    let policy2 = HotplugPolicy {
        max_slots: 2,
        min_lease_floor: Duration::ZERO,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy2, None, None, None).unwrap();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (sock1, w1) = spawn_gated_handshake_worker("SlotOneGPU", entered_tx, release_rx);
    let m1 = Arc::clone(&metal);
    let t1 = thread::spawn(move || {
        m1.attach_slot_with_stream(
            AttachRequest {
                spec: "gpu-a".to_string(),
                slot_id: None,
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock1,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
    });
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    // Explicit request for reserved slot 0 must fail with EEXIST while t1 is mid-handshake.
    let (sock_dup, w_dup) = spawn_mock_worker(MockWorkerBehavior::fast("DupGPU", 1));
    let dup_err = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "gpu-dup".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock_dup,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap_err();
    assert!(dup_err.contains("EEXIST"), "expected EEXIST, got: {dup_err}");

    // Auto-slot attach while slot 0 is pending must pick slot 1 without colliding.
    let (sock2, w2) = spawn_mock_worker(MockWorkerBehavior::fast("SlotTwoGPU", 2));
    let s2 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "gpu-b".to_string(),
                slot_id: None,
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock2,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    assert_eq!(s2.slot_id, 1);

    // Now both slots (pending 0 + live 1) fill max_slots=2 -> third attach fails with ENOSPC.
    let (sock3, w3) = spawn_mock_worker(MockWorkerBehavior::fast("SlotThreeGPU", 3));
    let full_err = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "gpu-c".to_string(),
                slot_id: None,
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock3,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap_err();
    assert!(full_err.contains("ENOSPC"), "expected ENOSPC, got: {full_err}");

    release_tx.send(true).unwrap();
    let s1 = t1.join().unwrap().unwrap();
    assert_eq!(s1.slot_id, 0);
    let slots = metal.list_slots();
    assert_eq!(slots.len(), 2);
    assert_eq!(slots[0].name, "SlotOneGPU");
    assert_eq!(slots[1].name, "SlotTwoGPU");
    metal.shutdown();
    w1.join().unwrap();
    w2.join().unwrap();
    let _ = w_dup.join();
    let _ = w3.join();

    // 2. Failed handshake releases the pending slot_id reservation cleanly.
    let policy1 = HotplugPolicy {
        max_slots: 1,
        min_lease_floor: Duration::ZERO,
        ..Default::default()
    };
    let metal_fail = VirtioMetal::new_dormant(64 << 20, policy1, None, None, None).unwrap();
    let (e2_tx, e2_rx) = mpsc::channel();
    let (r2_tx, r2_rx) = mpsc::channel();
    let (sock_f, w_f) = spawn_gated_handshake_worker("FailHandshakeGPU", e2_tx, r2_rx);
    let mf = Arc::clone(&metal_fail);
    let tf = thread::spawn(move || {
        mf.attach_slot_with_stream(
            AttachRequest {
                spec: "gpu-fail".to_string(),
                slot_id: None,
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock_f,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
    });
    e2_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    r2_tx.send(false).unwrap();
    assert!(tf.join().unwrap().is_err());

    let (sock_ok, w_ok) = spawn_mock_worker(MockWorkerBehavior::fast("RecoveredGPU", 4));
    let s_ok = metal_fail
        .attach_slot_with_stream(
            AttachRequest {
                spec: "gpu-ok".to_string(),
                slot_id: None,
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock_ok,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    assert_eq!(s_ok.slot_id, 0);
    metal_fail.shutdown();
    w_f.join().unwrap();
    w_ok.join().unwrap();
}

#[test]
fn concurrent_detach_rejects_duplicate_and_preserves_replacement_generation() {
    let policy = HotplugPolicy {
        min_lease_floor: Duration::ZERO,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let (sock1, w1) = spawn_mock_worker(MockWorkerBehavior::fast("Gen1GPU", 10));
    let s1 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "gen1".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sock1,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    let harness = TestVirtioHarness::new(Arc::clone(&metal));
    let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 3, 0, 0, s1.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);
    thread::sleep(Duration::from_millis(10));

    // Start a non-forced detach that blocks in graceful drain because client 3 is open.
    let m_detach = Arc::clone(&metal);
    let detach_thread = thread::spawn(move || {
        m_detach.detach_slot(DetachRequest {
            slot_id: Some(0),
            force: false,
            timeout: Duration::from_millis(250),
            ..Default::default()
        })
    });

    // Wait until slot 0 transitions to REMOVAL_REQUESTED.
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let state = {
            let st = metal.state.lock().unwrap();
            st.slots
                .get(&0)
                .map(|s| s.state.load(Ordering::Acquire))
                .unwrap_or(KMTL_SLOT_STATE_REMOVED)
        };
        if state == KMTL_SLOT_STATE_REMOVAL_REQUESTED {
            break;
        }
        assert!(Instant::now() < wait_deadline, "slot never entered REMOVAL_REQUESTED");
        thread::sleep(Duration::from_millis(2));
    }

    // Second concurrent detach targeting the same slot MUST be rejected with EBUSY.
    let dup_err = metal
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            force: true,
            timeout: Duration::from_millis(50),
            ..Default::default()
        })
        .unwrap_err();
    assert!(
        dup_err.contains("EBUSY"),
        "concurrent detach must fail with EBUSY, got: {dup_err}"
    );

    // Let the first detach complete, then attach a replacement GPU (gen 2) to slot 0.
    let rep1 = detach_thread.join().unwrap().unwrap();
    assert_eq!(rep1.slot_id, 0);
    assert_eq!(rep1.generation, s1.generation);

    let (sock2, w2) = spawn_mock_worker(MockWorkerBehavior::fast("Gen2GPU", 20));
    let s2 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "gen2".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sock2,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    assert_eq!(s2.slot_id, 0);
    assert!(s2.generation > s1.generation);
    let live = metal.list_slots();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].generation, s2.generation);
    assert_eq!(live[0].name, "Gen2GPU");

    metal.shutdown();
    w1.join().unwrap();
    w2.join().unwrap();
}

#[test]
fn checkpoint_bar4_read_synchronizes_with_concurrent_teardown_prot_none() {
    use std::sync::Barrier;

    let td = TempTestDir::new("bar4-prot-none-race");

    // 1. Already-protected backing fails closed without SIGSEGV.
    let shm_prot = ShmBacking::new_anonymous(4 << 20).unwrap();
    unsafe {
        std::ptr::write_bytes(shm_prot.host_ptr().add(65536), 0xAB, 4096);
    }
    shm_prot.teardown_zero_and_protect();
    let p_prot = td.path().join("already-protected.shm");
    let err = write_bar4_sparse(&p_prot, &[(0, Arc::clone(&shm_prot))], false).unwrap_err();
    assert!(
        err.contains("torn down"),
        "expected torn-down error on PROT_NONE backing, got: {err}"
    );

    // 2. Concurrent write_bar4_sparse vs teardown_zero_and_protect never SIGSEGVs.
    for iter in 0..16u32 {
        let shm = ShmBacking::new_anonymous(4 << 20).unwrap();
        unsafe {
            for page_idx in (0..64usize).step_by(4) {
                std::ptr::write_bytes(shm.host_ptr().add(page_idx * 16384), 0x5A, 16384);
            }
        }
        let barrier = Arc::new(Barrier::new(2));
        let b_tear = Arc::clone(&barrier);
        let shm_tear = Arc::clone(&shm);
        let tear_t = thread::spawn(move || {
            b_tear.wait();
            shm_tear.teardown_zero_and_protect();
        });

        let out_path = td.path().join(format!("race-{iter}.shm"));
        barrier.wait();
        let res = write_bar4_sparse(&out_path, &[(0, Arc::clone(&shm))], false);
        tear_t.join().unwrap();

        match res {
            Ok(total) => {
                assert_eq!(total, 4 << 20);
                let restored = ShmBacking::new_anonymous(4 << 20).unwrap();
                let f = File::open(&out_path).unwrap();
                let flen = f.metadata().unwrap().len();
                load_bar4_sparse(&f, flen, 0, &restored).unwrap();
                let guard = restored.try_read_slice().unwrap();
                assert_eq!(guard.as_slice()[0], 0x5A);
            }
            Err(e) => {
                assert!(
                    e.contains("torn down"),
                    "unexpected concurrent write_bar4_sparse error: {e}"
                );
            }
        }
    }
}

#[test]
fn load_bar4_sparse_rejects_truncated_image_fail_closed() {
    let td = TempTestDir::new("bar4-truncated");
    let path = td.path().join(KMST_BAR4_FILE_NAME);

    let src = ShmBacking::new_anonymous(4 << 20).unwrap();
    unsafe {
        std::ptr::copy_nonoverlapping(b"BAR4-OK-DATA".as_ptr(), src.host_ptr().add(65536), 12);
    }
    let total = write_bar4_sparse(&path, &[(0, Arc::clone(&src))], false).unwrap();
    assert_eq!(total, 4 << 20);

    // Full sparse image loads cleanly (holes inside [0, file_len) remain valid).
    let dst_ok = ShmBacking::new_anonymous(4 << 20).unwrap();
    let f_full = File::open(&path).unwrap();
    load_bar4_sparse(&f_full, total, 0, &dst_ok).unwrap();
    let view = dst_ok.try_read_slice().unwrap();
    assert_eq!(&view.as_slice()[65536..65548], b"BAR4-OK-DATA");
    assert_eq!(&view.as_slice()[0..16], &[0u8; 16]);
    drop(f_full);

    // Partial truncation (bar4_off + shm_len > file_len) must fail closed.
    {
        let f_trunc = OpenOptions::new().write(true).open(&path).unwrap();
        f_trunc.set_len(2 << 20).unwrap();
    }
    let f_partial = File::open(&path).unwrap();
    let dst_bad = ShmBacking::new_anonymous(4 << 20).unwrap();
    let err_partial = load_bar4_sparse(&f_partial, 2 << 20, 0, &dst_bad).unwrap_err();
    assert!(
        err_partial.contains("truncated"),
        "expected truncated error for partial BAR4 image, got: {err_partial}"
    );

    // Slice starting at or past EOF (bar4_off >= file_len) must also fail closed.
    let err_eof = load_bar4_sparse(&f_partial, 2 << 20, 2 << 20, &dst_bad).unwrap_err();
    assert!(
        err_eof.contains("truncated"),
        "expected truncated error when bar4_off >= file_len, got: {err_eof}"
    );

    // Zero-byte BAR4 image must fail closed rather than restoring silent zeroes.
    {
        let f_zero = OpenOptions::new().write(true).open(&path).unwrap();
        f_zero.set_len(0).unwrap();
    }
    let f_empty = File::open(&path).unwrap();
    let err_empty = load_bar4_sparse(&f_empty, 0, 0, &dst_bad).unwrap_err();
    assert!(
        err_empty.contains("truncated"),
        "expected truncated error for 0-byte BAR4 image, got: {err_empty}"
    );
}

#[test]
fn attach_slot_internal_closes_display_notify_fd_on_early_error_and_rejects_parent_dir_exec() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let policy = HotplugPolicy {
        max_slots: 1,
        min_lease_floor: Duration::ZERO,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();

    // Fill slot 0 so a second attach fails early inside attach_slot_internal (ENOSPC).
    let (s0, w0) = spawn_mock_worker(MockWorkerBehavior::fast("FillGPU", 1));
    metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "fill".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            s0,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();

    let mb = Arc::new(
        crate::web_display::DisplayMailbox::create(
            crate::web_display::DISP_MAILBOX_DEFAULT_SLOT_BYTES,
            64,
            64,
        )
        .unwrap(),
    );
    let (nr, nw) = crate::web_display::create_notify_pipe().unwrap();
    unsafe { libc::close(nw) };
    let nr_owned = unsafe { OwnedFd::from_raw_fd(nr) };
    let nr_raw = nr_owned.as_raw_fd();
    assert!(unsafe { libc::fcntl(nr_raw, libc::F_GETFD) } >= 0);

    let (s1, w1) = spawn_mock_worker(MockWorkerBehavior::fast("OverflowGPU", 2));
    let err = metal
        .attach_slot_internal(
            AttachRequest {
                spec: "overflow".to_string(),
                slot_id: None,
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            s1,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            None,
            None,
            Some((mb, nr_owned)),
            None,
            None,
            false,
            false,
        )
        .unwrap_err();
    assert!(err.contains("ENOSPC"), "expected ENOSPC, got: {err}");
    assert_eq!(
        unsafe { libc::fcntl(nr_raw, libc::F_GETFD) },
        -1,
        "notify_r FD must be closed on early attach_slot_internal error"
    );
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::EBADF)
    );

    // validate_manifest_exec must reject both intermediate and trailing '..' path components.
    assert!(validate_manifest_exec(Path::new("/usr/bin/../bin/true")).is_err());
    assert!(validate_manifest_exec(Path::new("/usr/bin/..")).is_err());

    metal.shutdown();
    w0.join().unwrap();
    let _ = w1.join();
}

#[test]
fn vm_worker_spawner_keeps_child_alive_after_requester_thread_exits() {
    let spawner = Arc::new(WorkerSpawner::new());
    let sp1 = Arc::clone(&spawner);
    let mut child1 = thread::spawn(move || {
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(target_os = "linux")]
        unsafe {
            cmd.pre_exec(|| {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        sp1.spawn(cmd).unwrap()
    })
    .join()
    .unwrap();

    // Requester thread has exited; child must remain alive (even with PR_SET_PDEATHSIG on Linux).
    thread::sleep(Duration::from_millis(40));
    assert!(
        child1.try_wait().unwrap().is_none(),
        "worker child must survive after short-lived requester thread exits"
    );
    let tid1 = spawner.spawner_thread_id().unwrap();

    let sp2 = Arc::clone(&spawner);
    let mut child2 = thread::spawn(move || {
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        sp2.spawn(cmd).unwrap()
    })
    .join()
    .unwrap();
    let tid2 = spawner.spawner_thread_id().unwrap();
    assert_eq!(
        tid1, tid2,
        "all worker spawns must reuse the single VM-scoped spawner thread"
    );
    assert!(child2.try_wait().unwrap().is_none());

    let _ = child1.kill();
    let _ = child1.wait();
    let _ = child2.kill();
    let _ = child2.wait();
    spawner.shutdown();
    assert!(spawner.spawn(Command::new("/bin/true")).is_err());
}

#[test]
fn shmem_thp_udmabuf_bug_kernel_range_matches_linux_6_11_through_7_1() {
    for unaffected in [
        "5.15.0",
        "6.1.90",
        "6.6.44-lts",
        "6.10.14",
        "7.2.0",
        "7.2.1-generic",
        "7.3.0",
        "8.0.0",
        "",
        "invalid",
        "6",
    ] {
        assert!(
            !super::bar4::is_shmem_thp_udmabuf_bug_kernel(unaffected),
            "expected kernel '{unaffected}' to be unaffected"
        );
    }
    for affected in [
        "6.11.0",
        "6.11.11-arch1-1",
        "6.12.5",
        "6.14.0-rc1+",
        "6.18.50-rpi",
        "7.0.0",
        "7.1.0",
        "7.1.9-generic",
    ] {
        assert!(
            super::bar4::is_shmem_thp_udmabuf_bug_kernel(affected),
            "expected kernel '{affected}' to be flagged as affected"
        );
    }
    for enabled_mode in [
        "[always] within_size advise never deny force\n",
        "always [within_size] advise never deny force\n",
        "always within_size advise never deny [force]\n",
    ] {
        assert!(
            super::bar4::is_shmem_thp_enabled_mode(enabled_mode),
            "expected shmem_enabled mode '{enabled_mode}' to trigger guard"
        );
    }
    for safe_mode in [
        "always within_size [advise] never deny force\n",
        "always within_size advise [never] deny force\n",
        "always within_size advise never [deny] force\n",
        "",
    ] {
        assert!(
            !super::bar4::is_shmem_thp_enabled_mode(safe_mode),
            "expected shmem_enabled mode '{safe_mode}' to stay enabled"
        );
    }
}

#[test]
fn failed_vmm_reset_completes_queued_rpcs_without_stranding() {
    let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
    let worker = thread::spawn(move || {
        let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
        loop {
            if ws.read_exact(&mut fhdr).is_err() {
                break;
            }
            let kind = fhdr[0];
            let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
            let mut in_buf = vec![0u8; in_len];
            if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                break;
            }
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            let mut extra = Vec::new();
            if kind == KMTL_FRAME_VMM_RESET {
                resp[0..4].copy_from_slice(&KMTL_ERR_GPU.to_le_bytes());
            } else if kind == KMTL_FRAME_GUEST_RPC && read_u32_le(req, 8) == KMTL_OP_GET_DEVICE_INFO
            {
                let mut info = [0u8; KMTL_DEV_INFO_LEN];
                info[0..9].copy_from_slice(b"DrainGPU\0");
                resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                extra.extend_from_slice(&info);
            }
            if ws.write_all(&resp).is_err() {
                break;
            }
            if !extra.is_empty() && ws.write_all(&extra).is_err() {
                break;
            }
        }
    });

    let policy = HotplugPolicy {
        min_lease_floor: Duration::ZERO,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let s0 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "drain-test".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            vmm_sock,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    let harness = TestVirtioHarness::new(Arc::clone(&metal));
    let adapter = VirtioMetalAdapter(Arc::clone(&metal));
    adapter.reset();

    // Subsequent RPCs after a failed VMM_RESET must complete with KMTL_ERR_IO (never hang).
    let (r1, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 4, 0, 0, s0.generation as u64, &[], 0);
    assert_eq!(
        i32::from_le_bytes(r1[0..4].try_into().unwrap()),
        KMTL_ERR_IO
    );
    let (r2, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 5, 0, 0, s0.generation as u64, &[], 0);
    assert_eq!(
        i32::from_le_bytes(r2[0..4].try_into().unwrap()),
        KMTL_ERR_IO
    );
    let inflight = metal
        .state
        .lock()
        .unwrap()
        .slots
        .get(&0)
        .unwrap()
        .inflight_rpcs
        .load(Ordering::Acquire);
    assert_eq!(inflight, 0);

    metal.shutdown();
    worker.join().unwrap();
}

#[test]
fn restored_removal_requested_slot_detaches_and_vm_shutdown_cancels_drain() {
    let policy = HotplugPolicy {
        min_lease_floor: Duration::ZERO,
        ..Default::default()
    };

    // 1. A slot restored in REMOVAL_REQUESTED (detaching == false) can still finish detaching.
    let metal1 = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
    let (sock1, w1) = spawn_mock_worker(MockWorkerBehavior::fast("RestoredRemGPU", 31));
    metal1
        .attach_slot_with_stream(
            AttachRequest {
                spec: "restored-rem".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sock1,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    {
        let st = metal1.state.lock().unwrap();
        st.slots
            .get(&0)
            .unwrap()
            .state
            .store(KMTL_SLOT_STATE_REMOVAL_REQUESTED, Ordering::Release);
    }
    thread::sleep(Duration::from_millis(10));
    let rep = metal1
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            force: true,
            timeout: Duration::from_millis(50),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(rep.slot_id, 0);
    assert_eq!(rep.active_devices, 0);
    metal1.shutdown();
    w1.join().unwrap();

    // 2. begin_vm_shutdown() immediately cancels a long graceful detach drain.
    let metal2 = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let (sock2, w2) = spawn_mock_worker(MockWorkerBehavior::fast("CancelDrainGPU", 32));
    let s2 = metal2
        .attach_slot_with_stream(
            AttachRequest {
                spec: "cancel-drain".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sock2,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    let harness = TestVirtioHarness::new(Arc::clone(&metal2));
    let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 7, 0, 0, s2.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);
    thread::sleep(Duration::from_millis(10));

    let m_det = Arc::clone(&metal2);
    let start = Instant::now();
    let det_t = thread::spawn(move || {
        m_det.detach_slot(DetachRequest {
            slot_id: Some(0),
            force: false,
            timeout: Duration::from_secs(30),
            ..Default::default()
        })
    });
    let wait_dl = Instant::now() + Duration::from_secs(2);
    loop {
        let state = metal2
            .state
            .lock()
            .unwrap()
            .slots
            .get(&0)
            .map(|s| s.state.load(Ordering::Acquire))
            .unwrap_or(KMTL_SLOT_STATE_REMOVED);
        if state == KMTL_SLOT_STATE_REMOVAL_REQUESTED {
            break;
        }
        assert!(Instant::now() < wait_dl);
        thread::sleep(Duration::from_millis(2));
    }
    metal2.begin_vm_shutdown();
    let rep2 = det_t.join().unwrap().unwrap();
    assert!(rep2.forced);
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "begin_vm_shutdown() must wake graceful detach drain promptly (elapsed {:?})",
        start.elapsed()
    );
    metal2.shutdown();
    w2.join().unwrap();
}

#[test]
fn reset_and_checkpoint_enforce_barriers_on_detaching_slots() {
    let policy = HotplugPolicy {
        min_lease_floor: Duration::ZERO,
        gpu_drain_timeout: Some(Duration::from_secs(2)),
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let ram = Arc::new(GuestMemory::allocate(0x4000_0000, 4 << 20).unwrap());
    ram.enable_dma_dirty_tracking();
    metal.set_guest_memory(Arc::clone(&ram));

    let (sock, w) = spawn_mock_worker(MockWorkerBehavior::fast("DetachingBarrierGPU", 33));
    let s0 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "detaching-barrier".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sock,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    let pg = crate::memory::host_page_size() as u64;
    let slot = {
        let mut st = metal.state.lock().unwrap();
        let slot = st.slots.remove(&0).unwrap();
        slot.tracked_guest_dmabufs
            .lock()
            .unwrap()
            .insert((4, 55), vec![(0x4000_0000 + 2 * pg, pg)]);
        st.detaching_slots
            .insert((0, s0.generation), Arc::clone(&slot));
        slot
    };

    // can_checkpoint() must reject while a detaching slot still holds pinned guest dmabufs.
    let err = metal.can_checkpoint().unwrap_err();
    assert!(err.contains("EBUSY"), "expected EBUSY, got: {err}");

    // Device reset() must wait until detaching slot confirms teardown_done.
    let slot_bg = Arc::clone(&slot);
    let ram_bg = Arc::clone(&ram);
    let done_flag = Arc::new(AtomicBool::new(false));
    let done_flag_bg = Arc::clone(&done_flag);
    let finisher = thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        slot_bg.tracked_guest_dmabufs.lock().unwrap().clear();
        ram_bg.mark_dma_dirty_gpa(0x4000_0000 + 2 * pg, pg as usize);
        done_flag_bg.store(true, Ordering::Release);
        let (lock, cv) = &slot_bg.teardown_done;
        *lock.lock().unwrap() = Some(true);
        cv.notify_all();
    });

    VirtioMetalAdapter(Arc::clone(&metal)).reset();
    assert!(
        done_flag.load(Ordering::Acquire),
        "reset() must wait for detaching_slots teardown confirmation before returning"
    );
    finisher.join().unwrap();

    metal.state.lock().unwrap().detaching_slots.clear();
    slot.shutdown_flag.store(true, Ordering::Release);
    drop(slot.tx.lock().unwrap().take());
    if let Some(h) = slot.worker.lock().unwrap().take() {
        h.join().unwrap();
    }
    drop(slot);
    metal.shutdown();
    w.join().unwrap();
}

#[test]
fn detach_with_unconfirmed_guest_dmabuf_keeps_client_close_and_checkpoint_fail_closed() {
    use std::process::{Command, Stdio};

    let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
    let worker = thread::spawn(move || {
        let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
        loop {
            if ws.read_exact(&mut fhdr).is_err() {
                break;
            }
            let kind = fhdr[0];
            let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
            let mut in_buf = vec![0u8; in_len];
            if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                break;
            }
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            let mut extra = Vec::new();
            if kind == KMTL_FRAME_VMM_RESET {
                resp[0..4].copy_from_slice(&KMTL_ERR_GPU.to_le_bytes());
            } else if kind == KMTL_FRAME_GUEST_RPC && read_u32_le(req, 8) == KMTL_OP_GET_DEVICE_INFO
            {
                let mut info = [0u8; KMTL_DEV_INFO_LEN];
                info[0..12].copy_from_slice(b"FailDmaGPU\0\0");
                resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                extra.extend_from_slice(&info);
            }
            if ws.write_all(&resp).is_err() {
                break;
            }
            if !extra.is_empty() && ws.write_all(&extra).is_err() {
                break;
            }
        }
    });

    let policy = HotplugPolicy {
        min_lease_floor: Duration::ZERO,
        gpu_drain_timeout: Some(Duration::from_secs(2)),
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let ram = Arc::new(GuestMemory::allocate(0x4000_0000, 4 << 20).unwrap());
    ram.enable_dma_dirty_tracking();
    metal.set_guest_memory(Arc::clone(&ram));

    let child = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let s0 = metal
        .attach_slot_internal(
            AttachRequest {
                spec: "fail-dma-detach".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            vmm_sock,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            Some(child),
            None,
            None,
            None,
            None,
            false,
            false,
        )
        .unwrap();
    let harness = TestVirtioHarness::new(Arc::clone(&metal));
    let (open_r, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 11, 0, 0, s0.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(open_r[0..4].try_into().unwrap()), 0);

    let pg = crate::memory::host_page_size() as u64;
    {
        let st = metal.state.lock().unwrap();
        st.slots
            .get(&0)
            .unwrap()
            .tracked_guest_dmabufs
            .lock()
            .unwrap()
            .insert((11, 501), vec![(0x4000_0000 + 3 * pg, pg)]);
    }
    thread::sleep(Duration::from_millis(10));
    metal
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            force: true,
            timeout: Duration::from_millis(50),
            ..Default::default()
        })
        .unwrap();

    // Even after child reap and removal from detaching_slots, VMM_RESET failed so
    // CLIENT_CLOSE must fail closed (DEV_REMOVED) and checkpoint/quiesce must return EBUSY.
    let (close_r, _) = harness.rpc(KMTL_OP_CLIENT_CLOSE, 11, 0, 0, 0, &[], 0);
    assert_eq!(
        i32::from_le_bytes(close_r[0..4].try_into().unwrap()),
        KMTL_ERR_DEV_REMOVED
    );
    assert!(metal.can_checkpoint().unwrap_err().contains("EBUSY"));
    assert!(metal.quiesce_for_snapshot().unwrap_err().contains("EBUSY"));

    metal.shutdown();
    worker.join().unwrap();
}

#[test]
fn delayed_client_close_on_detaching_slot_preserves_replacement_client_binding() {
    let policy = HotplugPolicy {
        min_lease_floor: Duration::ZERO,
        gpu_drain_timeout: Some(Duration::from_secs(2)),
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let (sock0, w0) = spawn_mock_worker(MockWorkerBehavior::fast("OldSlotGPU", 40));
    let (sock1, w1) = spawn_mock_worker(MockWorkerBehavior::fast("NewSlotGPU", 41));
    let s0 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "old-slot".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock0,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    let s1 = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "new-slot".to_string(),
                slot_id: Some(1),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock1,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();

    let harness = TestVirtioHarness::new(Arc::clone(&metal));
    let (r0, _) = harness.rpc(KMTL_OP_CLIENT_OPEN, 77, 0, 0, s0.generation as u64, &[], 0);
    assert_eq!(i32::from_le_bytes(r0[0..4].try_into().unwrap()), 0);

    // Move slot 0 into detaching_slots with teardown_done still pending and tombstoned client 77.
    let old_slot = {
        let mut st = metal.state.lock().unwrap();
        let slot = st.slots.remove(&0).unwrap();
        slot.state
            .store(KMTL_SLOT_STATE_REMOVED, Ordering::Release);
        st.clients.get_mut(&77).unwrap().removed = true;
        st.detaching_slots
            .insert((0, s0.generation), Arc::clone(&slot));
        slot
    };

    // Simulate concurrent replacement binding of client 77 onto slot 1 while CLIENT_CLOSE
    // for old slot 0 is waiting on old_slot.teardown_done.
    let m_bg = Arc::clone(&metal);
    let old_slot_bg = Arc::clone(&old_slot);
    let repl_gen = s1.generation;
    let replacer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        {
            let mut st = m_bg.state.lock().unwrap();
            st.clients.insert(
                77,
                ClientBinding {
                    slot_id: 1,
                    generation: repl_gen,
                    removed: false,
                    client_caps: 0,
                },
            );
        }
        let (lock, cv) = &old_slot_bg.teardown_done;
        *lock.lock().unwrap() = Some(true);
        cv.notify_all();
    });

    let (close_r, _) = harness.rpc(KMTL_OP_CLIENT_CLOSE, 77, 0, 0, 0, &[], 0);
    assert_eq!(i32::from_le_bytes(close_r[0..4].try_into().unwrap()), 0);
    replacer.join().unwrap();

    {
        let st = metal.state.lock().unwrap();
        let b = st
            .clients
            .get(&77)
            .expect("replacement client binding on slot 1 must not be deleted");
        assert_eq!(b.slot_id, 1);
        assert_eq!(b.generation, s1.generation);
        assert!(!b.removed);
    }

    metal.state.lock().unwrap().detaching_slots.clear();
    old_slot.shutdown_flag.store(true, Ordering::Release);
    drop(old_slot.tx.lock().unwrap().take());
    if let Some(h) = old_slot.worker.lock().unwrap().take() {
        h.join().unwrap();
    }
    drop(old_slot);
    metal.shutdown();
    w0.join().unwrap();
    w1.join().unwrap();
}

#[test]
fn quiesce_fails_closed_when_slot_sender_vanishes_and_vm_shutdown_unblocks_wedged_quiesce_detach() {
    let policy = HotplugPolicy {
        min_lease_floor: Duration::ZERO,
        gpu_drain_timeout: Some(Duration::from_secs(2)),
        ..Default::default()
    };

    // 1. quiesce_for_snapshot must NOT silently succeed if slot.tx is None without
    //    confirmed teardown_done.
    let metal1 = VirtioMetal::new_dormant(64 << 20, policy.clone(), None, None, None).unwrap();
    let (sock1, w1) = spawn_mock_worker(MockWorkerBehavior::fast("LostTxGPU", 42));
    metal1
        .attach_slot_with_stream(
            AttachRequest {
                spec: "lost-tx".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock1,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    let lost_slot = Arc::clone(metal1.state.lock().unwrap().slots.get(&0).unwrap());
    let saved_tx = lost_slot.tx.lock().unwrap().take();
    let err = metal1.quiesce_for_snapshot().unwrap_err();
    assert!(
        err.contains("EBUSY"),
        "missing slot sender without confirmed teardown must fail closed with EBUSY, got: {err}"
    );
    drop(saved_tx);
    metal1.shutdown();
    w1.join().unwrap();

    // 2. Graceful detach while worker thread is blocked in VMM_QUIESCE must wake
    //    immediately on begin_vm_shutdown() instead of hanging VM exit.
    let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
    let quiesce_entered = Arc::new(AtomicBool::new(false));
    let qe_bg = Arc::clone(&quiesce_entered);
    let wedged_worker = thread::spawn(move || {
        let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
        loop {
            if ws.read_exact(&mut fhdr).is_err() {
                break;
            }
            let kind = fhdr[0];
            let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
            let mut in_buf = vec![0u8; in_len];
            if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                break;
            }
            if kind == KMTL_FRAME_VMM_QUIESCE {
                qe_bg.store(true, Ordering::Release);
                // Hold the socket open without replying until peer shuts down the socket.
                let mut probe = [0u8; 1];
                let _ = ws.read(&mut probe);
                break;
            }
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            let mut extra = Vec::new();
            if kind == KMTL_FRAME_GUEST_RPC && read_u32_le(req, 8) == KMTL_OP_GET_DEVICE_INFO {
                let mut info = [0u8; KMTL_DEV_INFO_LEN];
                info[0..14].copy_from_slice(b"WedgedQuiesce\0");
                resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                extra.extend_from_slice(&info);
            }
            if ws.write_all(&resp).is_err() {
                break;
            }
            if !extra.is_empty() && ws.write_all(&extra).is_err() {
                break;
            }
        }
    });

    let long_policy = HotplugPolicy {
        min_lease_floor: Duration::ZERO,
        gpu_drain_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    };
    let metal2 = VirtioMetal::new_dormant(64 << 20, long_policy, None, None, None).unwrap();
    metal2
        .attach_slot_with_stream(
            AttachRequest {
                spec: "wedged-quiesce".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            vmm_sock,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    thread::sleep(Duration::from_millis(10));

    let m_q = Arc::clone(&metal2);
    let quiesce_t = thread::spawn(move || m_q.quiesce_for_snapshot());
    let wait_dl = Instant::now() + Duration::from_secs(2);
    while !quiesce_entered.load(Ordering::Acquire) {
        assert!(Instant::now() < wait_dl, "worker never entered VMM_QUIESCE");
        thread::sleep(Duration::from_millis(2));
    }

    let m_det = Arc::clone(&metal2);
    let start = Instant::now();
    let det_t = thread::spawn(move || {
        m_det.detach_slot(DetachRequest {
            slot_id: Some(0),
            force: false,
            timeout: Duration::from_secs(30),
            ..Default::default()
        })
    });
    thread::sleep(Duration::from_millis(30));
    metal2.begin_vm_shutdown();

    let det_res = det_t.join().unwrap();
    assert!(det_res.is_ok(), "detach must finish cleanly on VM shutdown: {det_res:?}");
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "begin_vm_shutdown must unblock graceful detach wedged in VMM_QUIESCE promptly (elapsed {:?})",
        start.elapsed()
    );
    let _ = quiesce_t.join().unwrap();

    // New attaches after begin_vm_shutdown must be rejected with EBUSY.
    let (sock_late, w_late) = spawn_mock_worker(MockWorkerBehavior::fast("LateGPU", 43));
    let late_err = metal2
        .attach_slot_with_stream(
            AttachRequest {
                spec: "late-attach".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            sock_late,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap_err();
    assert!(late_err.contains("EBUSY"), "expected EBUSY, got: {late_err}");

    metal2.shutdown();
    wedged_worker.join().unwrap();
    w_late.join().unwrap();
}

#[test]
fn successful_vmm_reset_does_not_double_drain_next_generation_guest_dmabufs() {
    let policy = HotplugPolicy {
        min_lease_floor: Duration::ZERO,
        gpu_drain_timeout: Some(Duration::from_secs(2)),
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let ram = Arc::new(GuestMemory::allocate(0x4000_0000, 4 << 20).unwrap());
    ram.enable_dma_dirty_tracking();
    metal.set_guest_memory(Arc::clone(&ram));

    let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
    let metal_for_worker = Arc::clone(&metal);
    let pg = crate::memory::host_page_size() as u64;
    let worker = thread::spawn(move || {
        let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
        loop {
            if ws.read_exact(&mut fhdr).is_err() {
                break;
            }
            let kind = fhdr[0];
            let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
            let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
            let mut in_buf = vec![0u8; in_len];
            if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                break;
            }
            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            let mut extra = Vec::new();
            if kind == KMTL_FRAME_GUEST_RPC && read_u32_le(req, 8) == KMTL_OP_GET_DEVICE_INFO {
                let mut info = [0u8; KMTL_DEV_INFO_LEN];
                info[0..14].copy_from_slice(b"SingleDrainOK\0");
                resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                extra.extend_from_slice(&info);
            } else if kind == KMTL_FRAME_VMM_RESET {
                // Return KMTL_OK; after the slot worker finishes apply_slot_vmm_reset and
                // drains old handles, a concurrent next-gen import arrives.
                if ws.write_all(&resp).is_err() {
                    break;
                }
                let m2 = Arc::clone(&metal_for_worker);
                thread::spawn(move || {
                    let dl = Instant::now() + Duration::from_secs(2);
                    while Instant::now() < dl {
                        let applied = m2
                            .state
                            .lock()
                            .unwrap()
                            .slots
                            .get(&0)
                            .map(|s| s.applied_reset_gen.0.lock().unwrap().0)
                            .unwrap_or(0);
                        if applied >= 1 {
                            if let Some(slot) = m2.state.lock().unwrap().slots.get(&0).cloned() {
                                slot.tracked_guest_dmabufs
                                    .lock()
                                    .unwrap()
                                    .insert((2, 200), vec![(0x4000_0000 + 8 * pg, pg)]);
                            }
                            break;
                        }
                        thread::yield_now();
                    }
                });
                continue;
            }
            if ws.write_all(&resp).is_err() {
                break;
            }
            if !extra.is_empty() && ws.write_all(&extra).is_err() {
                break;
            }
        }
    });

    metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "single-drain".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                ..Default::default()
            },
            vmm_sock,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap();
    {
        let st = metal.state.lock().unwrap();
        let slot = st.slots.get(&0).unwrap();
        slot.tracked_guest_dmabufs
            .lock()
            .unwrap()
            .insert((1, 100), vec![(0x4000_0000 + 2 * pg, pg)]);
    }
    let _ = ram.take_dma_dirty_bitmap();
    VirtioMetalAdapter(Arc::clone(&metal)).reset();
    let dirty = ram.take_dma_dirty_bitmap();
    assert_ne!(
        dirty[0] & (1u64 << 2),
        0,
        "old-generation guest dmabuf extent must be marked dirty by worker reset"
    );

    // Wait briefly for the next-generation insert thread to run and verify wait_slot_reset_or_reap
    // did not drain newly inserted next-gen entries.
    thread::sleep(Duration::from_millis(30));
    {
        let st = metal.state.lock().unwrap();
        let slot = st.slots.get(&0).unwrap();
        let gdmas = slot.tracked_guest_dmabufs.lock().unwrap();
        assert!(
            !gdmas.contains_key(&(1, 100)),
            "old-generation dmabuf handle must be drained by apply_slot_vmm_reset"
        );
        assert!(
            gdmas.contains_key(&(2, 200)),
            "next-generation dmabuf handle must survive reset waiter return"
        );
    }

    metal.shutdown();
    worker.join().unwrap();
}

#[test]
fn begin_vm_shutdown_interrupts_wedged_worker_handshake() {
    let policy = HotplugPolicy {
        min_lease_floor: Duration::ZERO,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let (vmm_sock, _peer_keepopen) = UnixStream::pair().unwrap();

    let m_att = Arc::clone(&metal);
    let start = Instant::now();
    let att_t = thread::spawn(move || {
        m_att.attach_slot_with_stream(
            AttachRequest {
                spec: "wedged-handshake".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                timeout: Duration::from_secs(30),
                ..Default::default()
            },
            vmm_sock,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
    });

    // Wait until handshake socket is registered, then trigger VM shutdown.
    let wait_dl = Instant::now() + Duration::from_secs(2);
    while metal.handshake_sockets.lock().unwrap().is_empty() {
        assert!(Instant::now() < wait_dl, "handshake socket never registered");
        thread::sleep(Duration::from_millis(2));
    }
    metal.begin_vm_shutdown();

    let res = att_t.join().unwrap();
    assert!(res.is_err(), "wedged handshake must fail on VM shutdown");
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "begin_vm_shutdown must interrupt wedged handshake promptly (elapsed {:?})",
        start.elapsed()
    );
    assert!(metal.handshake_sockets.lock().unwrap().is_empty());
    metal.shutdown();
}

#[test]
fn external_worker_failed_reset_quarantines_shared_bar4_and_enforces_cap() {
    use std::process::{Command, Stdio};

    let spawn_fail_reset_worker = || -> (UnixStream, JoinHandle<()>) {
        let (vmm_sock, mut ws) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || {
            let mut fhdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
            loop {
                if ws.read_exact(&mut fhdr).is_err() {
                    break;
                }
                let kind = fhdr[0];
                let req = &fhdr[1..1 + KMTL_REQ_HDR_LEN];
                let in_len = u32::from_le_bytes(fhdr[41..45].try_into().unwrap()) as usize;
                let mut in_buf = vec![0u8; in_len];
                if in_len > 0 && ws.read_exact(&mut in_buf).is_err() {
                    break;
                }
                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                let mut extra = Vec::new();
                if kind == KMTL_FRAME_VMM_RESET {
                    resp[0..4].copy_from_slice(&KMTL_ERR_GPU.to_le_bytes());
                } else if kind == KMTL_FRAME_GUEST_RPC
                    && read_u32_le(req, 8) == KMTL_OP_GET_DEVICE_INFO
                {
                    let mut info = [0u8; KMTL_DEV_INFO_LEN];
                    info[0..12].copy_from_slice(b"QuarantineGP");
                    resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                    extra.extend_from_slice(&info);
                }
                if ws.write_all(&resp).is_err() {
                    break;
                }
                if !extra.is_empty() && ws.write_all(&extra).is_err() {
                    break;
                }
            }
        });
        (vmm_sock, h)
    };

    let policy = HotplugPolicy {
        min_lease_floor: Duration::ZERO,
        gpu_drain_timeout: Some(Duration::from_secs(2)),
        max_quarantined_bar4_bytes: 4 << 20,
        ..Default::default()
    };
    let metal = VirtioMetal::new_dormant(64 << 20, policy, None, None, None).unwrap();
    let (sock1, w1) = spawn_fail_reset_worker();
    let shm1 = ShmBacking::new_shared(4 << 20).unwrap();
    assert!(shm1.has_shared_fd());
    shm1.with_rw_access(|ptr, _| unsafe {
        *ptr = 0xA5;
    });
    let child1 = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    metal
        .attach_slot_internal(
            AttachRequest {
                spec: "quarantine-bar4".to_string(),
                slot_id: Some(0),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sock1,
            Arc::clone(&shm1),
            Some(child1),
            None,
            None,
            None,
            None,
            false,
            false,
        )
        .unwrap();

    thread::sleep(Duration::from_millis(10));
    metal
        .detach_slot(DetachRequest {
            slot_id: Some(0),
            force: true,
            timeout: Duration::from_millis(50),
            ..Default::default()
        })
        .unwrap();

    // Shared BAR4 backing must be quarantined (never zeroed/unmapped-for-reuse) when
    // external worker failed VMM_RESET, even with zero explicit guest_dmabuf_handles.
    assert!(shm1.is_quarantined());
    assert!(!shm1.restore_rw());
    assert!(shm1.try_read_slice().is_none());
    assert_eq!(unsafe { *shm1.host_ptr() }, 0xA5);
    assert_eq!(metal.quarantined_bar4_bytes(), 4 << 20);
    assert!(metal.can_checkpoint().unwrap_err().contains("EBUSY"));
    assert!(metal.quiesce_for_snapshot().unwrap_err().contains("EBUSY"));

    // Quarantine cap (4 MiB) is now exhausted: subsequent attach must fail closed.
    let (sock2, w2) = spawn_fail_reset_worker();
    let err = metal
        .attach_slot_with_stream(
            AttachRequest {
                spec: "blocked-by-quarantine".to_string(),
                slot_id: Some(1),
                memory_bytes: 4 << 20,
                lease_min: Duration::ZERO,
                ..Default::default()
            },
            sock2,
            ShmBacking::new_anonymous(4 << 20).unwrap(),
            false,
        )
        .unwrap_err();
    assert!(err.contains("quarantine budget"), "unexpected error: {err}");

    metal.shutdown();
    w1.join().unwrap();
    w2.join().unwrap();
}
