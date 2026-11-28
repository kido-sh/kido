use kido_trust::{
    ROOT_METADATA_SCHEMA, ROOT_SSHSIG_NAMESPACE, RootEnvelope, RootMetadata, RootSignature,
    base64_decode_strict, build_root_envelope, parse_root_key_openssh,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const OS_VER: &str = "26.5";
const OS_BUILD: &str = "25F74";
const ARCH: &str = "arm64e";

struct Harness {
    dir: tempfile::TempDir,
}

impl Harness {
    fn new() -> Self {
        Harness {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn keygen(&self, name: &str) -> PathBuf {
        let key = self.path(name);
        let ok = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
            .arg(&key)
            .status()
            .unwrap()
            .success();
        assert!(ok, "ssh-keygen failed for {name}");
        key
    }

    fn pub_path(&self, name: &str) -> PathBuf {
        self.path(&format!("{name}.pub"))
    }

    fn ssh_sign_raw(&self, key_name: &str, namespace: &str, file: &Path) -> PathBuf {
        let default_sig = PathBuf::from(format!("{}.sig", file.display()));
        let _ = fs::remove_file(&default_sig);
        let ok = Command::new("ssh-keygen")
            .args(["-q", "-Y", "sign", "-n", namespace, "-f"])
            .arg(self.path(key_name))
            .arg("--")
            .arg(file)
            .status()
            .unwrap()
            .success();
        assert!(ok, "ssh-keygen -Y sign failed for {key_name}");
        let unique_sig = PathBuf::from(format!("{}.{key_name}.{namespace}.sig", file.display()));
        fs::rename(&default_sig, &unique_sig).unwrap();
        unique_sig
    }

    fn kl_repo(args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_kl-repo"))
            .args(args)
            .output()
            .unwrap()
    }

    fn kl_repo_ok(args: &[&str]) -> Output {
        let out = Self::kl_repo(args);
        assert!(
            out.status.success(),
            "kl-repo {args:?} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn kl(&self, root_name: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_kl"))
            .arg("--root")
            .arg(self.path(root_name))
            .args(args)
            .output()
            .unwrap()
    }

    fn pack_sample_repo(&self, repo_dir: &Path) {
        let tree = self.path("tree");
        fs::create_dir_all(tree.join("usr/lib")).unwrap();
        fs::write(tree.join("usr/lib/libdemo.dylib"), b"demo dylib bytes").unwrap();
        Self::kl_repo_ok(&[
            "--repo",
            repo_dir.to_str().unwrap(),
            "--os-version",
            OS_VER,
            "--os-build",
            OS_BUILD,
            "--channel",
            "latest",
            "pack",
            "--arch",
            ARCH,
            "--from",
            tree.to_str().unwrap(),
            "--name",
            "demo",
            "--version",
            "1.0",
            "--license",
            "MIT",
            "--summary",
            "demo library",
            "usr/lib/libdemo.dylib",
        ]);
    }

    fn publish_timestamp(&self, repo_dir: &Path, version: u64, sign_keys: &[&str]) {
        let v = version.to_string();
        let repo_s = repo_dir.to_str().unwrap();
        Self::kl_repo_ok(&[
            "--repo",
            repo_s,
            "--os-version",
            OS_VER,
            "--os-build",
            OS_BUILD,
            "--channel",
            "latest",
            "index",
            "--arch",
            ARCH,
            "--version",
            &v,
        ]);
        Self::kl_repo_ok(&[
            "--repo",
            repo_s,
            "--os-version",
            OS_VER,
            "--os-build",
            OS_BUILD,
            "--channel",
            "latest",
            "timestamp",
            "--version",
            &v,
        ]);
        let key_paths: Vec<String> = sign_keys
            .iter()
            .map(|k| self.path(k).to_str().unwrap().to_owned())
            .collect();
        let mut sign_args = vec![
            "--repo",
            repo_s,
            "--os-version",
            OS_VER,
            "--os-build",
            OS_BUILD,
            "--channel",
            "latest",
            "sign",
        ];
        for kp in &key_paths {
            sign_args.push("--key");
            sign_args.push(kp);
        }
        Self::kl_repo_ok(&sign_args);
    }
}

struct CraftSpec<'a> {
    version: u64,
    expires: &'a str,
    root_threshold: u32,
    root_keys: &'a [&'a str],
    ts_threshold: u32,
    ts_keys: &'a [&'a str],
    signers: &'a [&'a str],
    namespace: &'a str,
}

impl Harness {
    fn craft_signed_envelope(&self, spec: &CraftSpec<'_>) -> Vec<u8> {
        let root_keys = spec
            .root_keys
            .iter()
            .map(|n| {
                parse_root_key_openssh(&fs::read_to_string(self.pub_path(n)).unwrap(), None)
                    .unwrap()
            })
            .collect();
        let timestamp_keys = spec
            .ts_keys
            .iter()
            .map(|n| {
                parse_root_key_openssh(&fs::read_to_string(self.pub_path(n)).unwrap(), None)
                    .unwrap()
            })
            .collect();
        let meta = RootMetadata {
            schema: ROOT_METADATA_SCHEMA.to_owned(),
            kl_version: "v1".to_owned(),
            version: spec.version,
            expires: spec.expires.to_owned(),
            root_threshold: spec.root_threshold,
            root_keys,
            timestamp_threshold: spec.ts_threshold,
            timestamp_keys,
        };
        let unsigned = build_root_envelope(&meta, Vec::new()).unwrap();
        let payload_bytes = base64_decode_strict(&unsigned.payload).unwrap();
        let payload_file = self.path(&format!("craft-payload-v{}.json", spec.version));
        fs::write(&payload_file, &payload_bytes).unwrap();
        let mut signatures = Vec::new();
        for signer in spec.signers {
            let sig_path = self.ssh_sign_raw(signer, spec.namespace, &payload_file);
            let sshsig = fs::read_to_string(&sig_path).unwrap();
            let rk =
                parse_root_key_openssh(&fs::read_to_string(self.pub_path(signer)).unwrap(), None)
                    .unwrap();
            signatures.push(RootSignature {
                key_id: rk.id,
                sshsig,
            });
        }
        let env = RootEnvelope {
            schema: unsigned.schema,
            payload: unsigned.payload,
            signatures,
        };
        serde_json::to_vec_pretty(&env).unwrap()
    }
}

#[derive(Clone)]
enum OverrideReply {
    Status(u16),
    Body(Vec<u8>),
}

struct HttpServer {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
    overrides: Arc<Mutex<BTreeMap<String, OverrideReply>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl HttpServer {
    fn start(root: PathBuf) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_bg = Arc::clone(&requests);
        let overrides = Arc::new(Mutex::new(BTreeMap::new()));
        let ov_bg = Arc::clone(&overrides);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let root_c = root.clone();
                        let reqs_c = Arc::clone(&reqs_bg);
                        let ov_c = Arc::clone(&ov_bg);
                        thread::spawn(move || {
                            handle_conn(stream, &root_c, &reqs_c, &ov_c);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        HttpServer {
            url: format!("http://{addr}"),
            requests,
            overrides,
            stop,
            handle: Some(handle),
        }
    }

    fn set_override(&self, path: &str, reply: OverrideReply) {
        self.overrides
            .lock()
            .unwrap()
            .insert(path.to_owned(), reply);
    }

    fn clear_overrides(&self) {
        self.overrides.lock().unwrap().clear();
    }

    fn recorded_paths(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_conn(
    mut stream: TcpStream,
    root: &Path,
    requests: &Arc<Mutex<Vec<String>>>,
    overrides: &Arc<Mutex<BTreeMap<String, OverrideReply>>>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
        return;
    }
    loop {
        let mut hdr = String::new();
        if reader.read_line(&mut hdr).is_err() || hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
            break;
        }
    }
    let req_path = req_line.split_whitespace().nth(1).unwrap_or("/").to_owned();
    requests.lock().unwrap().push(req_path.clone());

    let ov = overrides.lock().unwrap().get(&req_path).cloned();
    if let Some(reply) = ov {
        match reply {
            OverrideReply::Status(code) => {
                let reason = match code {
                    302 => "Found",
                    404 => "Not Found",
                    503 => "Service Unavailable",
                    _ => "Error",
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
            OverrideReply::Body(body) => {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&body);
            }
        }
        return;
    }

    let rel = req_path.trim_start_matches('/');
    if rel.is_empty()
        || rel
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        let _ = write!(
            stream,
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        return;
    }
    match fs::read(root.join(rel)) {
        Ok(body) => {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(&body);
        }
        Err(_) => {
            let _ = write!(
                stream,
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
    }
}

fn assert_ok(out: &Output) {
    assert!(
        out.status.success(),
        "expected success:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_err_contains(out: &Output, needle: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "expected failure containing {needle:?}, but succeeded:\nstdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        stderr.contains(needle),
        "expected {needle:?} in stderr: {stderr}"
    );
}

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn setup_revocation_fixture(h: &Harness) -> (PathBuf, PathBuf, PathBuf, HttpServer) {
    h.keygen("cold_root");
    h.keygen("release_a");
    h.keygen("release_b");

    let repo = h.path("repo");
    h.pack_sample_repo(&repo);
    h.publish_timestamp(&repo, 1, &["release_a"]);

    let root1 = repo.join("v1/root.1.json");
    Harness::kl_repo_ok(&[
        "root-init",
        "--kl-version",
        "v1",
        "--expires-days",
        "365",
        "--root-threshold",
        "1",
        "--root-key",
        h.pub_path("cold_root").to_str().unwrap(),
        "--timestamp-threshold",
        "1",
        "--timestamp-key",
        h.pub_path("release_a").to_str().unwrap(),
        "--sign-key",
        h.path("cold_root").to_str().unwrap(),
        "-o",
        root1.to_str().unwrap(),
    ]);

    let srv = HttpServer::start(repo.clone());
    let client_root = h.path("client");
    fs::create_dir_all(client_root.join("etc/kl")).unwrap();
    fs::copy(&root1, client_root.join("etc/kl/root.1.json")).unwrap();
    fs::write(
        client_root.join("etc/kl.conf"),
        format!(
            "repo = {}\nkl_version = v1\nos_version = {OS_VER}\nos_build = {OS_BUILD}\nchannel = latest\narch = {ARCH}\nroot_bootstrap = /etc/kl/root.1.json\n",
            srv.url
        ),
    )
    .unwrap();
    (repo, root1, client_root, srv)
}

#[test]
fn compromised_release_key_revocation_and_key_status_end_to_end() {
    let h = Harness::new();
    let (repo, root1, client_root, _srv) = setup_revocation_fixture(&h);

    let status_before = h.kl("client", &["key", "status"]);
    assert_ok(&status_before);
    let sb = String::from_utf8(status_before.stdout).unwrap();
    assert!(sb.contains("mode: tuf-two-tier-root"), "{sb}");
    assert!(sb.contains("root_version: 1"), "{sb}");
    assert!(sb.contains("(not cached yet)"), "{sb}");

    // Fail-closed: cannot combine legacy --keys with configured TUF root_bootstrap.
    assert_err_contains(
        &h.kl(
            "client",
            &[
                "--keys",
                h.pub_path("release_a").to_str().unwrap(),
                "update",
            ],
        ),
        "cannot use legacy --keys",
    );

    // 1. Initial `kl update` succeeds under root.1 + release_a.
    assert_ok(&h.kl("client", &["update"]));
    assert!(client_root.join("var/db/kl/root.json").is_file());

    // 2. Publish root.2 revoking release_a and authorizing release_b.
    let root2 = repo.join("v1/root.2.json");
    Harness::kl_repo_ok(&[
        "root-rotate",
        "--prev",
        root1.to_str().unwrap(),
        "--expires-days",
        "365",
        "--timestamp-key",
        h.pub_path("release_b").to_str().unwrap(),
        "--sign-key",
        h.path("cold_root").to_str().unwrap(),
        "-o",
        root2.to_str().unwrap(),
    ]);

    // Timestamp v2 signed by revoked release_a MUST BE REJECTED!
    h.publish_timestamp(&repo, 2, &["release_a"]);
    assert_err_contains(&h.kl("client", &["update"]), "not from a trusted key");

    // Root.2 was latched to disk even though timestamp v2 failed.
    let status_after = h.kl("client", &["key", "status"]);
    assert_ok(&status_after);
    let sa = String::from_utf8(status_after.stdout).unwrap();
    assert!(sa.contains("root_version: 2"), "{sa}");
    assert!(sa.contains("(present)"), "{sa}");

    // 3. Re-sign timestamp v2 with new release_b -> SUCCEEDS and installs demo!
    h.publish_timestamp(&repo, 2, &["release_b"]);
    assert_ok(&h.kl("client", &["update"]));
    assert_ok(&h.kl("client", &["add", "demo"]));
    assert_eq!(
        fs::read(client_root.join("usr/lib/libdemo.dylib")).unwrap(),
        b"demo dylib bytes"
    );
}

#[test]
fn rollback_and_primary_503_fail_closed_end_to_end() {
    let h = Harness::new();
    let (repo, root1, client_root, srv) = setup_revocation_fixture(&h);

    let root2 = repo.join("v1/root.2.json");
    Harness::kl_repo_ok(&[
        "root-rotate",
        "--prev",
        root1.to_str().unwrap(),
        "--expires-days",
        "365",
        "--timestamp-key",
        h.pub_path("release_b").to_str().unwrap(),
        "--sign-key",
        h.path("cold_root").to_str().unwrap(),
        "-o",
        root2.to_str().unwrap(),
    ]);
    h.publish_timestamp(&repo, 2, &["release_b"]);
    assert_ok(&h.kl("client", &["update"]));

    // Local cached root rollback to v1 MUST be rejected by state.json root_seen!
    fs::copy(&root1, client_root.join("var/db/kl/root.json")).unwrap();
    assert_err_contains(
        &h.kl("client", &["update"]),
        "older than root version 2 seen before",
    );

    // Server serving root.1 at /v1/root.3.json MUST be rejected as rollback!
    fs::copy(&root2, client_root.join("var/db/kl/root.json")).unwrap();
    srv.set_override(
        "/v1/root.3.json",
        OverrideReply::Body(fs::read(&root1).unwrap()),
    );
    assert_err_contains(
        &h.kl("client", &["update"]),
        "older than root version 2 seen before",
    );

    // Fail-closed on primary 503 during root update check!
    srv.set_override("/v1/root.3.json", OverrideReply::Status(503));
    assert_err_contains(&h.kl("client", &["update"]), "503");

    srv.clear_overrides();
    assert_ok(&h.kl("client", &["update"]));
}

fn airgap_sign_root1(h: &Harness, root1: &Path) {
    Harness::kl_repo_ok(&[
        "root-init",
        "--kl-version",
        "v1",
        "--expires-days",
        "365",
        "--root-threshold",
        "2",
        "--root-key",
        h.pub_path("r1").to_str().unwrap(),
        "--root-key",
        h.pub_path("r2").to_str().unwrap(),
        "--root-key",
        h.pub_path("r3").to_str().unwrap(),
        "--timestamp-threshold",
        "1",
        "--timestamp-key",
        h.pub_path("ts1").to_str().unwrap(),
        "-o",
        root1.to_str().unwrap(),
    ]);
    let payload1 = h.path("root1.payload.json");
    Harness::kl_repo_ok(&[
        "root-export-payload",
        "--root",
        root1.to_str().unwrap(),
        "-o",
        payload1.to_str().unwrap(),
    ]);
    // Wrong namespace signature MUST be refused by root-attach-sig!
    let wrong_ns_sig = h.ssh_sign_raw("r1", kl::NAMESPACE, &payload1);
    assert_err_contains(
        &Harness::kl_repo(&[
            "root-attach-sig",
            "--root",
            root1.to_str().unwrap(),
            "--sig",
            wrong_ns_sig.to_str().unwrap(),
        ]),
        "wrong SSHSIG namespace",
    );
    let sig1_r1 = h.ssh_sign_raw("r1", ROOT_SSHSIG_NAMESPACE, &payload1);
    let sig1_r2 = h.ssh_sign_raw("r2", ROOT_SSHSIG_NAMESPACE, &payload1);
    Harness::kl_repo_ok(&[
        "root-attach-sig",
        "--root",
        root1.to_str().unwrap(),
        "--sig",
        sig1_r1.to_str().unwrap(),
    ]);
    assert_err_contains(
        &Harness::kl_repo(&[
            "root-attach-sig",
            "--root",
            root1.to_str().unwrap(),
            "--sig",
            sig1_r1.to_str().unwrap(),
        ]),
        "already attached",
    );
    Harness::kl_repo_ok(&[
        "root-attach-sig",
        "--root",
        root1.to_str().unwrap(),
        "--sig",
        sig1_r2.to_str().unwrap(),
    ]);
}

fn airgap_rotate_root2(h: &Harness, root1: &Path, root2: &Path) {
    Harness::kl_repo_ok(&[
        "root-rotate",
        "--prev",
        root1.to_str().unwrap(),
        "--expires-days",
        "365",
        "--root-threshold",
        "2",
        "--root-key",
        h.pub_path("r3").to_str().unwrap(),
        "--root-key",
        h.pub_path("r4").to_str().unwrap(),
        "--root-key",
        h.pub_path("r5").to_str().unwrap(),
        "--timestamp-threshold",
        "1",
        "--timestamp-key",
        h.pub_path("ts2").to_str().unwrap(),
        "-o",
        root2.to_str().unwrap(),
    ]);
    let payload2 = h.path("root2.payload.json");
    Harness::kl_repo_ok(&[
        "root-export-payload",
        "--root",
        root2.to_str().unwrap(),
        "-o",
        payload2.to_str().unwrap(),
    ]);
    for signer in ["r1", "r3", "r4"] {
        let sig_file = h.ssh_sign_raw(signer, ROOT_SSHSIG_NAMESPACE, &payload2);
        Harness::kl_repo_ok(&[
            "root-attach-sig",
            "--root",
            root2.to_str().unwrap(),
            "--prev",
            root1.to_str().unwrap(),
            "--sig",
            sig_file.to_str().unwrap(),
        ]);
    }
}

#[test]
fn two_of_three_threshold_rotation_chain_and_airgapped_signing_roundtrip() {
    let h = Harness::new();
    for k in ["r1", "r2", "r3", "r4", "r5", "ts1", "ts2", "ts3"] {
        h.keygen(k);
    }

    let repo = h.path("repo");
    h.pack_sample_repo(&repo);

    // Step 1: Air-gapped 2-of-3 root.1 (r1, r2, r3; ts1).
    let root1 = repo.join("v1/root.1.json");
    airgap_sign_root1(&h, &root1);

    // Step 2: Air-gapped rotate root.1 -> root.2 (root {r3, r4, r5}, ts2).
    let root2 = repo.join("v1/root.2.json");
    airgap_rotate_root2(&h, &root1, &root2);

    // Step 3: Inline rotate root.2 -> root.3 upgrading timestamp to 2-of-2 (ts2, ts3).
    let root3 = repo.join("v1/root.3.json");
    Harness::kl_repo_ok(&[
        "root-rotate",
        "--prev",
        root2.to_str().unwrap(),
        "--expires-days",
        "365",
        "--timestamp-threshold",
        "2",
        "--timestamp-key",
        h.pub_path("ts2").to_str().unwrap(),
        "--timestamp-key",
        h.pub_path("ts3").to_str().unwrap(),
        "--sign-key",
        h.path("r4").to_str().unwrap(),
        "--sign-key",
        h.path("r5").to_str().unwrap(),
        "-o",
        root3.to_str().unwrap(),
    ]);

    h.publish_timestamp(&repo, 1, &["ts2", "ts3"]);
    let ts_path = repo.join(format!("v1/26/5/0/{OS_BUILD}/latest/timestamp.json"));

    let verify_out = Harness::kl_repo_ok(&[
        "root-verify",
        root1.to_str().unwrap(),
        root2.to_str().unwrap(),
        root3.to_str().unwrap(),
        "--timestamp",
        ts_path.to_str().unwrap(),
    ]);
    assert!(
        String::from_utf8(verify_out.stdout)
            .unwrap()
            .contains("verified root chain v1 -> v3")
    );
    assert_err_contains(
        &Harness::kl_repo(&[
            "root-verify",
            root1.to_str().unwrap(),
            root3.to_str().unwrap(),
        ]),
        "expected root version 2, got 3",
    );

    let srv = HttpServer::start(repo);
    assert_ok(&h.kl(
        "client",
        &[
            "--repo",
            &srv.url,
            "--os-version",
            OS_VER,
            "--os-build",
            OS_BUILD,
            "--arch",
            ARCH,
            "--root-bootstrap",
            root1.to_str().unwrap(),
            "add",
            "demo",
        ],
    ));
    let status = h.kl("client", &["key", "status"]);
    assert_ok(&status);
    let st = String::from_utf8(status.stdout).unwrap();
    assert!(st.contains("root_version: 3"), "{st}");
    assert!(st.contains("root_threshold: 2/3"), "{st}");
    assert!(st.contains("timestamp_threshold: 2/2"), "{st}");
}

#[test]
fn mirror_withholding_attack_is_defeated_by_primary_only_root_fetching() {
    let h = Harness::new();
    h.keygen("cold_root");
    h.keygen("release_a");
    h.keygen("release_b");

    let primary_dir = h.path("primary");
    h.pack_sample_repo(&primary_dir);
    h.publish_timestamp(&primary_dir, 1, &["release_a"]);

    let root1 = primary_dir.join("v1/root.1.json");
    Harness::kl_repo_ok(&[
        "root-init",
        "--kl-version",
        "v1",
        "--expires-days",
        "365",
        "--root-threshold",
        "1",
        "--root-key",
        h.pub_path("cold_root").to_str().unwrap(),
        "--timestamp-threshold",
        "1",
        "--timestamp-key",
        h.pub_path("release_a").to_str().unwrap(),
        "--sign-key",
        h.path("cold_root").to_str().unwrap(),
        "-o",
        root1.to_str().unwrap(),
    ]);

    // Malicious mirror withholds root.2 (404) and serves timestamp v2 signed by revoked release_a!
    let evil_mirror_dir = h.path("evil-mirror");
    copy_dir_all(&primary_dir, &evil_mirror_dir);
    h.publish_timestamp(&evil_mirror_dir, 2, &["release_a"]);

    let root2 = primary_dir.join("v1/root.2.json");
    Harness::kl_repo_ok(&[
        "root-rotate",
        "--prev",
        root1.to_str().unwrap(),
        "--expires-days",
        "365",
        "--timestamp-key",
        h.pub_path("release_b").to_str().unwrap(),
        "--sign-key",
        h.path("cold_root").to_str().unwrap(),
        "-o",
        root2.to_str().unwrap(),
    ]);

    let primary_srv = HttpServer::start(primary_dir);
    let mirror_srv = HttpServer::start(evil_mirror_dir);
    primary_srv.set_override(
        &format!("/v1/26/5/0/{OS_BUILD}/latest/timestamp.json"),
        OverrideReply::Status(503),
    );

    let out = h.kl(
        "client",
        &[
            "--repo",
            &primary_srv.url,
            "--mirror",
            &mirror_srv.url,
            "--os-version",
            OS_VER,
            "--os-build",
            OS_BUILD,
            "--arch",
            ARCH,
            "--root-bootstrap",
            root1.to_str().unwrap(),
            "update",
        ],
    );
    assert!(
        !out.status.success(),
        "revoked mirror timestamp must be rejected"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not from a trusted key"),
        "expected revoked key rejection in stderr: {stderr}"
    );
    assert!(
        mirror_srv
            .recorded_paths()
            .iter()
            .all(|p| !p.contains("/root.")),
        "mirror must NEVER be queried for root metadata: {:?}",
        mirror_srv.recorded_paths()
    );
    assert!(
        primary_srv
            .recorded_paths()
            .iter()
            .any(|p| p == "/v1/root.2.json"),
        "primary must have been queried for /v1/root.2.json: {:?}",
        primary_srv.recorded_paths()
    );
}

fn adversarial_fixture(h: &Harness) -> (HttpServer, PathBuf, String, String) {
    for k in ["r1", "r2", "r3", "r4", "ts1"] {
        h.keygen(k);
    }
    let now = OffsetDateTime::now_utc();
    let future = (now + time::Duration::days(30)).format(&Rfc3339).unwrap();
    let past = (now - time::Duration::days(10)).format(&Rfc3339).unwrap();

    let repo = h.path("repo");
    h.pack_sample_repo(&repo);
    h.publish_timestamp(&repo, 1, &["ts1"]);

    let root1_bytes = h.craft_signed_envelope(&CraftSpec {
        version: 1,
        expires: &future,
        root_threshold: 2,
        root_keys: &["r1", "r2", "r3"],
        ts_threshold: 1,
        ts_keys: &["ts1"],
        signers: &["r1", "r2"],
        namespace: ROOT_SSHSIG_NAMESPACE,
    });
    let root1 = h.path("root.1.json");
    fs::write(&root1, &root1_bytes).unwrap();
    let srv = HttpServer::start(repo);
    (srv, root1, future, past)
}

fn kl_update_with_bootstrap(
    h: &Harness,
    srv: &HttpServer,
    client: &str,
    bootstrap: &Path,
) -> Output {
    h.kl(
        client,
        &[
            "--repo",
            &srv.url,
            "--os-version",
            OS_VER,
            "--os-build",
            OS_BUILD,
            "--arch",
            ARCH,
            "--root-bootstrap",
            bootstrap.to_str().unwrap(),
            "update",
        ],
    )
}

#[test]
fn rejects_threshold_bypass_missing_cross_sigs_gap_and_namespace_replay_over_http() {
    let h = Harness::new();
    let (srv, root1, future, _past) = adversarial_fixture(&h);

    // 1. Duplicate signature threshold bypass: r1 twice + r4.
    let dup_sig_v2 = h.craft_signed_envelope(&CraftSpec {
        version: 2,
        expires: &future,
        root_threshold: 1,
        root_keys: &["r4"],
        ts_threshold: 1,
        ts_keys: &["ts1"],
        signers: &["r1", "r1", "r4"],
        namespace: ROOT_SSHSIG_NAMESPACE,
    });
    srv.set_override("/v1/root.2.json", OverrideReply::Body(dup_sig_v2));
    assert_err_contains(
        &kl_update_with_bootstrap(&h, &srv, "c_dup", &root1),
        "insufficient previous root signatures",
    );

    // 2. Missing old-root cross-signature: self-signed by r4 only.
    let no_old_v2 = h.craft_signed_envelope(&CraftSpec {
        version: 2,
        expires: &future,
        root_threshold: 1,
        root_keys: &["r4"],
        ts_threshold: 1,
        ts_keys: &["ts1"],
        signers: &["r4"],
        namespace: ROOT_SSHSIG_NAMESPACE,
    });
    srv.set_override("/v1/root.2.json", OverrideReply::Body(no_old_v2));
    assert_err_contains(
        &kl_update_with_bootstrap(&h, &srv, "c_no_old", &root1),
        "insufficient previous root signatures",
    );

    // 3. Missing new-root self-signature: old r1+r2 without new r4.
    let no_new_v2 = h.craft_signed_envelope(&CraftSpec {
        version: 2,
        expires: &future,
        root_threshold: 1,
        root_keys: &["r4"],
        ts_threshold: 1,
        ts_keys: &["ts1"],
        signers: &["r1", "r2"],
        namespace: ROOT_SSHSIG_NAMESPACE,
    });
    srv.set_override("/v1/root.2.json", OverrideReply::Body(no_new_v2));
    assert_err_contains(
        &kl_update_with_bootstrap(&h, &srv, "c_no_new", &root1),
        "insufficient new root signatures",
    );

    // 4. Version gap: root.3 served at /v1/root.2.json.
    let gap_v3 = h.craft_signed_envelope(&CraftSpec {
        version: 3,
        expires: &future,
        root_threshold: 2,
        root_keys: &["r1", "r2", "r3"],
        ts_threshold: 1,
        ts_keys: &["ts1"],
        signers: &["r1", "r2"],
        namespace: ROOT_SSHSIG_NAMESPACE,
    });
    srv.set_override("/v1/root.2.json", OverrideReply::Body(gap_v3));
    assert_err_contains(
        &kl_update_with_bootstrap(&h, &srv, "c_gap", &root1),
        "expected root version 2, got 3",
    );

    // 5. Cross-namespace signature replay: timestamp namespace inside root.2.json.
    let bad_ns_v2 = h.craft_signed_envelope(&CraftSpec {
        version: 2,
        expires: &future,
        root_threshold: 2,
        root_keys: &["r1", "r2", "r3"],
        ts_threshold: 1,
        ts_keys: &["ts1"],
        signers: &["r1", "r2"],
        namespace: kl::NAMESPACE,
    });
    srv.set_override("/v1/root.2.json", OverrideReply::Body(bad_ns_v2));
    assert_err_contains(
        &kl_update_with_bootstrap(&h, &srv, "c_ns", &root1),
        "insufficient previous root signatures",
    );
}

#[test]
fn handles_expired_roots_oversized_payload_and_chain_dos_over_http() {
    let h = Harness::new();
    let (srv, root1, future, past) = adversarial_fixture(&h);

    // 1. Valid root.1 chaining to EXPIRED root.2 -> REJECTED!
    let expired_v2 = h.craft_signed_envelope(&CraftSpec {
        version: 2,
        expires: &past,
        root_threshold: 2,
        root_keys: &["r1", "r2", "r3"],
        ts_threshold: 1,
        ts_keys: &["ts1"],
        signers: &["r1", "r2"],
        namespace: ROOT_SSHSIG_NAMESPACE,
    });
    srv.set_override("/v1/root.2.json", OverrideReply::Body(expired_v2));
    assert_err_contains(
        &kl_update_with_bootstrap(&h, &srv, "c_exp_final", &root1),
        "root metadata version 2 expired",
    );

    // 2. EXPIRED root.1 chaining to VALID root.2 -> ACCEPTED (TUF Section 5.3)!
    let expired_v1 = h.craft_signed_envelope(&CraftSpec {
        version: 1,
        expires: &past,
        root_threshold: 2,
        root_keys: &["r1", "r2", "r3"],
        ts_threshold: 1,
        ts_keys: &["ts1"],
        signers: &["r1", "r2"],
        namespace: ROOT_SSHSIG_NAMESPACE,
    });
    let exp_root1_path = h.path("expired.root.1.json");
    fs::write(&exp_root1_path, &expired_v1).unwrap();
    let valid_v2 = h.craft_signed_envelope(&CraftSpec {
        version: 2,
        expires: &future,
        root_threshold: 2,
        root_keys: &["r1", "r2", "r3"],
        ts_threshold: 1,
        ts_keys: &["ts1"],
        signers: &["r1", "r2"],
        namespace: ROOT_SSHSIG_NAMESPACE,
    });
    srv.set_override("/v1/root.2.json", OverrideReply::Body(valid_v2));
    assert_ok(&kl_update_with_bootstrap(
        &h,
        &srv,
        "c_exp_inter",
        &exp_root1_path,
    ));

    // 3. Oversized root payload (> 256 KiB) -> REJECTED cleanly!
    let huge = vec![b' '; usize::try_from(kido_trust::MAX_ROOT_BYTES).unwrap() + 16];
    srv.set_override("/v1/root.2.json", OverrideReply::Body(huge));
    assert_err_contains(
        &kl_update_with_bootstrap(&h, &srv, "c_huge", &root1),
        "is larger than",
    );

    // 4. Chain DoS (> 64 hops) -> REJECTED cleanly!
    srv.clear_overrides();
    let simple_v1 = h.craft_signed_envelope(&CraftSpec {
        version: 1,
        expires: &future,
        root_threshold: 1,
        root_keys: &["r1"],
        ts_threshold: 1,
        ts_keys: &["ts1"],
        signers: &["r1"],
        namespace: ROOT_SSHSIG_NAMESPACE,
    });
    let simple_v1_path = h.path("simple.root.1.json");
    fs::write(&simple_v1_path, &simple_v1).unwrap();
    for ver in 2..=(kido_trust::MAX_ROOT_HOPS + 2) {
        let env = h.craft_signed_envelope(&CraftSpec {
            version: ver,
            expires: &future,
            root_threshold: 1,
            root_keys: &["r1"],
            ts_threshold: 1,
            ts_keys: &["ts1"],
            signers: &["r1"],
            namespace: ROOT_SSHSIG_NAMESPACE,
        });
        srv.set_override(&format!("/v1/root.{ver}.json"), OverrideReply::Body(env));
    }
    assert_err_contains(
        &kl_update_with_bootstrap(&h, &srv, "c_dos", &simple_v1_path),
        "exceeds maximum of 64 hops",
    );
}

#[test]
fn key_status_works_in_legacy_single_key_mode() {
    let h = Harness::new();
    h.keygen("legacy");
    let out = h.kl(
        "legacy_client",
        &[
            "--keys",
            h.pub_path("legacy").to_str().unwrap(),
            "key",
            "status",
        ],
    );
    assert_ok(&out);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("mode: legacy-single-key"), "{text}");
    assert!(text.contains("trusted_keys:"), "{text}");
}
