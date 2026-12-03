use kido_trust::{
    MAX_PQ_ROOT_BYTES, MAX_ROOT_HOPS, PQ_ROOT_ENVELOPE_SCHEMA, PQ_ROOT_METADATA_SCHEMA,
    PQ_ROOT_NAMESPACE, PqRootEnvelope, PqRootKey, PqRootMetadata, PqSignatureAlgorithm,
    PqSigningKey, TrustPolicy, base64_decode_strict, base64_encode, build_pq_root_envelope,
};
use kl::keyfile::{PassphraseSource, load_signing_key_file};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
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

    fn keygen_root(&self, name: &str) -> PathBuf {
        self.keygen(name, "slh-dsa-sha2-256s")
    }

    fn keygen_ts(&self, name: &str) -> PathBuf {
        self.keygen(name, "ml-dsa-87")
    }

    fn keygen(&self, name: &str, alg: &str) -> PathBuf {
        let key = self.path(name);
        Self::kl_repo_ok(&[
            "keygen",
            "--alg",
            alg,
            "--comment",
            name,
            "--no-passphrase",
            "-o",
            key.to_str().unwrap(),
        ]);
        key
    }

    fn pub_path(&self, name: &str) -> PathBuf {
        self.path(&format!("{name}.pub"))
    }

    fn load_root_sk(&self, name: &str) -> PqSigningKey {
        load_signing_key_file(
            &self.path(name),
            PqSignatureAlgorithm::SlhDsaSha2_256s,
            PassphraseSource::NoPassphrase,
        )
        .unwrap()
    }

    fn pq_sign_payload_raw(&self, key_name: &str, namespace: &str, payload_file: &Path) -> PathBuf {
        let sk = self.load_root_sk(key_name);
        let payload = fs::read(payload_file).unwrap();
        let sig = sk.sign(namespace, &payload).unwrap();
        let unique_sig =
            PathBuf::from(format!("{}.{key_name}.{namespace}.sig", payload_file.display()));
        fs::write(&unique_sig, sig.to_json_pretty().unwrap()).unwrap();
        unique_sig
    }

    fn kl_repo(args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_kl-repo"))
            .args(args)
            .output()
            .unwrap()
    }

    fn kl_repo_env(args: &[&str], env_key: &str, env_val: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_kl-repo"))
            .env(env_key, env_val)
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
                PqRootKey::parse_encoded(
                    &fs::read_to_string(self.pub_path(n)).unwrap(),
                    None,
                    TrustPolicy::Cnsa2Max,
                )
                .unwrap()
            })
            .collect();
        let operational_keys = spec
            .ts_keys
            .iter()
            .map(|n| {
                PqRootKey::parse_encoded(
                    &fs::read_to_string(self.pub_path(n)).unwrap(),
                    None,
                    TrustPolicy::Cnsa2Max,
                )
                .unwrap()
            })
            .collect();
        let meta = PqRootMetadata {
            schema: PQ_ROOT_METADATA_SCHEMA.to_owned(),
            kl_version: "v2".to_owned(),
            version: spec.version,
            expires: spec.expires.to_owned(),
            root_threshold: spec.root_threshold,
            root_keys,
            operational_threshold: spec.ts_threshold,
            operational_keys,
        };
        let unsigned_bytes = build_pq_root_envelope(&meta, &[]).unwrap();
        let unsigned: PqRootEnvelope = serde_json::from_slice(&unsigned_bytes).unwrap();
        let payload_bytes = base64_decode_strict(&unsigned.payload).unwrap();
        let mut signatures = Vec::new();
        for signer in spec.signers {
            let sk = self.load_root_sk(signer);
            signatures.push(sk.sign(spec.namespace, &payload_bytes).unwrap());
        }
        let env = PqRootEnvelope {
            schema: PQ_ROOT_ENVELOPE_SCHEMA.to_owned(),
            payload: base64_encode(&payload_bytes),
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

fn generate_encrypted_test_keys(h: &Harness) -> (PathBuf, [PathBuf; 3], PathBuf) {
    for bad_alg in ["ed25519", "ssh-ed25519", "rsa", "ecdsa-sha2-nistp256"] {
        assert_err_contains(
            &Harness::kl_repo(&[
                "keygen",
                "--alg",
                bad_alg,
                "--no-passphrase",
                "-o",
                h.path("bad.key").to_str().unwrap(),
            ]),
            "classical-only algorithm",
        );
    }

    let pw_file = h.path("root.pass");
    fs::write(&pw_file, "offline-vault-passphrase-2026\n").unwrap();

    let roots = [
        h.path("offline-root-1.key"),
        h.path("offline-root-2.key"),
        h.path("offline-root-3.key"),
    ];
    for (idx, key_path) in roots.iter().enumerate() {
        let num = idx + 1;
        let out = Harness::kl_repo_env(
            &[
                "keygen",
                "--alg",
                "slh-dsa-sha2-256s",
                "--comment",
                &format!("offline-root-{num}"),
                "--passphrase-env",
                "KL_TEST_PW",
                "-o",
                key_path.to_str().unwrap(),
            ],
            "KL_TEST_PW",
            "offline-vault-passphrase-2026",
        );
        assert_ok(&out);
        let mode = fs::symlink_metadata(key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "private key must be 0600");
        let raw_key = fs::read_to_string(key_path).unwrap();
        assert!(raw_key.contains("\"argon2id-aes256gcm\""));
        assert!(!raw_key.contains("secret_key"));
        let pub_text = fs::read_to_string(format!("{}.pub", key_path.display())).unwrap();
        assert!(pub_text.starts_with("slh-dsa-sha2-256s:"));
    }

    let ts_key = h.path("online-ts.key");
    let ts_out = Harness::kl_repo(&[
        "keygen",
        "--alg",
        "ml-dsa-87",
        "--comment",
        "online-ts-1",
        "--passphrase-file",
        pw_file.to_str().unwrap(),
        "-o",
        ts_key.to_str().unwrap(),
    ]);
    assert_ok(&ts_out);
    assert_eq!(
        fs::symlink_metadata(&ts_key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let ts_pub_text = fs::read_to_string(format!("{}.pub", ts_key.display())).unwrap();
    assert!(ts_pub_text.starts_with("ml-dsa-87:"));
    (pw_file, roots, ts_key)
}

fn assert_root_init_rejects_bad_passphrase_and_wrong_algorithms(
    r1: &Path,
    r2: &Path,
    r1_pub: &str,
    r2_pub: &str,
    r3_pub: &str,
    ts_pub: &str,
    root1: &Path,
) {
    assert_err_contains(
        &Harness::kl_repo_env(
            &[
                "root-init",
                "--kl-version",
                "v2",
                "--root-threshold",
                "2",
                "--root-key",
                r1_pub,
                "--root-key",
                r2_pub,
                "--root-key",
                r3_pub,
                "--timestamp-threshold",
                "1",
                "--timestamp-key",
                ts_pub,
                "--sign-key",
                r1.to_str().unwrap(),
                "--sign-key",
                r2.to_str().unwrap(),
                "--passphrase-env",
                "KL_TEST_PW",
                "-o",
                root1.to_str().unwrap(),
            ],
            "KL_TEST_PW",
            "wrong-passphrase",
        ),
        "wrong passphrase",
    );

    assert_err_contains(
        &Harness::kl_repo(&[
            "root-init",
            "--kl-version",
            "v2",
            "--root-threshold",
            "1",
            "--root-key",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILz5YT7jyCbPGi+HGUjjcYZR1ttoHPy+2RGqcAiIPiny old@kido.sh",
            "--timestamp-threshold",
            "1",
            "--timestamp-key",
            ts_pub,
            "-o",
            root1.to_str().unwrap(),
        ]),
        "classical-only algorithm",
    );

    assert_err_contains(
        &Harness::kl_repo(&[
            "root-init",
            "--kl-version",
            "v2",
            "--root-threshold",
            "1",
            "--root-key",
            ts_pub,
            "--timestamp-threshold",
            "1",
            "--timestamp-key",
            ts_pub,
            "-o",
            root1.to_str().unwrap(),
        ]),
        "must use slh-dsa-sha2-256s",
    );
    assert_err_contains(
        &Harness::kl_repo(&[
            "root-init",
            "--kl-version",
            "v2",
            "--root-threshold",
            "1",
            "--root-key",
            r1_pub,
            "--timestamp-threshold",
            "1",
            "--timestamp-key",
            r1_pub,
            "-o",
            root1.to_str().unwrap(),
        ]),
        "must use ml-dsa-87",
    );
}

fn assert_kl_fails_closed_and_installs_demo(h: &Harness, repo_s: &str, root1: &Path) {
    assert_err_contains(
        &h.kl(
            "empty_client",
            &[
                "--repo",
                &format!("file://{repo_s}"),
                "--os-version",
                OS_VER,
                "--os-build",
                OS_BUILD,
                "--arch",
                ARCH,
                "update",
            ],
        ),
        if kl::trust::EMBEDDED_ROOT_JSON.trim().is_empty() {
            "no post-quantum TUF bootstrap root configured"
        } else {
            "signature is not from a trusted key"
        },
    );

    let fake_v1_root = h.path("legacy-v1-root.json");
    fs::write(
        &fake_v1_root,
        r#"{"schema":"kido-kl-root-envelope-v1","payload":"e30=","signatures":[]}"#,
    )
    .unwrap();
    assert_err_contains(
        &h.kl(
            "classical_client",
            &[
                "--root-bootstrap",
                fake_v1_root.to_str().unwrap(),
                "key",
                "status",
            ],
        ),
        "classical-only algorithm",
    );

    assert_ok(&h.kl(
        "pq_client",
        &[
            "--repo",
            &format!("file://{repo_s}"),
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
    assert_eq!(
        fs::read(h.path("pq_client/usr/lib/libdemo.dylib")).unwrap(),
        b"demo dylib bytes"
    );
}

#[test]
fn keygen_encrypted_argon2id_aes256gcm_end_to_end_and_classical_rejection() {
    let h = Harness::new();
    let (pw_file, [r1, r2, r3], ts_key) = generate_encrypted_test_keys(&h);
    let r1_pub = format!("{}.pub", r1.display());
    let r2_pub = format!("{}.pub", r2.display());
    let r3_pub = format!("{}.pub", r3.display());
    let ts_pub = format!("{}.pub", ts_key.display());
    let repo = h.path("repo");
    let root1 = repo.join("v2/root.1.json");

    assert_root_init_rejects_bad_passphrase_and_wrong_algorithms(
        &r1, &r2, &r1_pub, &r2_pub, &r3_pub, &ts_pub, &root1,
    );

    assert_ok(&Harness::kl_repo(&[
        "root-init",
        "--kl-version",
        "v2",
        "--expires-days",
        "365",
        "--root-threshold",
        "2",
        "--root-key",
        &r1_pub,
        "--root-key",
        &r2_pub,
        "--root-key",
        &r3_pub,
        "--timestamp-threshold",
        "1",
        "--timestamp-key",
        &ts_pub,
        "--sign-key",
        r1.to_str().unwrap(),
        "--sign-key",
        r2.to_str().unwrap(),
        "--passphrase-file",
        pw_file.to_str().unwrap(),
        "-o",
        root1.to_str().unwrap(),
    ]));

    h.pack_sample_repo(&repo);
    let repo_s = repo.to_str().unwrap();
    for sub in [
        vec!["index", "--arch", ARCH, "--version", "1"],
        vec!["timestamp", "--version", "1"],
    ] {
        let mut args = vec![
            "--repo",
            repo_s,
            "--os-version",
            OS_VER,
            "--os-build",
            OS_BUILD,
        ];
        args.extend(sub);
        Harness::kl_repo_ok(&args);
    }
    assert_err_contains(
        &Harness::kl_repo_env(
            &[
                "--repo",
                repo_s,
                "--os-version",
                OS_VER,
                "--os-build",
                OS_BUILD,
                "sign",
                "--key",
                ts_key.to_str().unwrap(),
                "--passphrase-env",
                "KL_TS_PW",
            ],
            "KL_TS_PW",
            "not-the-passphrase",
        ),
        "wrong passphrase",
    );
    assert_ok(&Harness::kl_repo(&[
        "--repo",
        repo_s,
        "--os-version",
        OS_VER,
        "--os-build",
        OS_BUILD,
        "sign",
        "--key",
        ts_key.to_str().unwrap(),
        "--passphrase-file",
        pw_file.to_str().unwrap(),
    ]));
    assert_kl_fails_closed_and_installs_demo(&h, repo_s, &root1);
}

fn setup_revocation_fixture(h: &Harness) -> (PathBuf, PathBuf, PathBuf, HttpServer) {
    h.keygen_root("cold_root");
    h.keygen_ts("release_a");
    h.keygen_ts("release_b");

    let repo = h.path("repo");
    h.pack_sample_repo(&repo);
    h.publish_timestamp(&repo, 1, &["release_a"]);

    let root1 = repo.join("v2/root.1.json");
    Harness::kl_repo_ok(&[
        "root-init",
        "--kl-version",
        "v2",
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
            "repo = {}\nkl_version = v2\nos_version = {OS_VER}\nos_build = {OS_BUILD}\nchannel = latest\narch = {ARCH}\nroot_bootstrap = /etc/kl/root.1.json\n",
            srv.url
        ),
    )
    .unwrap();
    (repo, root1, client_root, srv)
}

#[test]
fn compromised_release_key_revocation_and_key_status_end_to_end() {
    let h = Harness::new();
    let (repo, root1, client_root, srv) = setup_revocation_fixture(&h);

    let status_before = h.kl("client", &["key", "status"]);
    assert_ok(&status_before);
    let sb = String::from_utf8(status_before.stdout).unwrap();
    assert!(sb.contains("mode: pq-tuf-v2"), "{sb}");
    assert!(sb.contains("slh-dsa-sha2-256s"), "{sb}");
    assert!(sb.contains("ml-dsa-87"), "{sb}");
    assert!(sb.contains("root_version: 1"), "{sb}");
    assert!(sb.contains("(not cached yet)"), "{sb}");

    // 1. Initial `kl update` succeeds under root.1 + ML-DSA-87 release_a.
    assert_ok(&h.kl("client", &["update"]));
    assert!(client_root.join("var/db/kl/root.json").is_file());

    // Tampered ML-DSA-87 timestamp signature is rejected!
    let sig_path = repo.join(format!("v2/26/5/0/{OS_BUILD}/latest/timestamp.json.sig"));
    let orig_sig = fs::read(&sig_path).unwrap();
    let mut sig_json: serde_json::Value = serde_json::from_slice(&orig_sig).unwrap();
    let mut raw_sig =
        base64_decode_strict(sig_json["signatures"][0]["signature"].as_str().unwrap()).unwrap();
    raw_sig[42] ^= 0x01;
    sig_json["signatures"][0]["signature"] = serde_json::Value::String(base64_encode(&raw_sig));
    fs::write(&sig_path, serde_json::to_vec(&sig_json).unwrap()).unwrap();
    assert_err_contains(&h.kl("client", &["update"]), "not from a trusted key");

    // Classical OpenSSH PEM signature in timestamp.json.sig is rejected fail-closed!
    fs::write(
        &sig_path,
        "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n",
    )
    .unwrap();
    assert_err_contains(&h.kl("client", &["update"]), "classical-only algorithm");
    fs::write(&sig_path, &orig_sig).unwrap();

    // 2. Publish root.2 revoking release_a and authorizing release_b.
    let root2 = repo.join("v2/root.2.json");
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

    // 3. Re-sign timestamp v2 with new ML-DSA-87 release_b -> SUCCEEDS and installs demo!
    h.publish_timestamp(&repo, 2, &["release_b"]);
    assert_ok(&h.kl("client", &["update"]));
    assert_ok(&h.kl("client", &["add", "demo"]));
    assert_eq!(
        fs::read(client_root.join("usr/lib/libdemo.dylib")).unwrap(),
        b"demo dylib bytes"
    );

    // Tampered SLH-DSA-SHA2-256s signature in root.3.json MUST BE REJECTED!
    let root3 = repo.join("v2/root.3.json");
    Harness::kl_repo_ok(&[
        "root-rotate",
        "--prev",
        root2.to_str().unwrap(),
        "--expires-days",
        "365",
        "--sign-key",
        h.path("cold_root").to_str().unwrap(),
        "-o",
        root3.to_str().unwrap(),
    ]);
    let mut r3_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&root3).unwrap()).unwrap();
    let mut r3_sig =
        base64_decode_strict(r3_json["signatures"][0]["signature"].as_str().unwrap()).unwrap();
    r3_sig[100] ^= 0x80;
    r3_json["signatures"][0]["signature"] = serde_json::Value::String(base64_encode(&r3_sig));
    srv.set_override(
        "/v2/root.3.json",
        OverrideReply::Body(serde_json::to_vec(&r3_json).unwrap()),
    );
    assert_err_contains(
        &h.kl("client", &["update"]),
        "insufficient previous root signatures",
    );
}

#[test]
fn rollback_and_primary_503_fail_closed_end_to_end() {
    let h = Harness::new();
    let (repo, root1, client_root, srv) = setup_revocation_fixture(&h);

    let root2 = repo.join("v2/root.2.json");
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

    // Server serving root.1 at /v2/root.3.json MUST be rejected as rollback!
    fs::copy(&root2, client_root.join("var/db/kl/root.json")).unwrap();
    srv.set_override(
        "/v2/root.3.json",
        OverrideReply::Body(fs::read(&root1).unwrap()),
    );
    assert_err_contains(
        &h.kl("client", &["update"]),
        "older than root version 2 seen before",
    );

    // Fail-closed on primary 503 during root update check!
    srv.set_override("/v2/root.3.json", OverrideReply::Status(503));
    assert_err_contains(&h.kl("client", &["update"]), "503");

    srv.clear_overrides();
    assert_ok(&h.kl("client", &["update"]));
}

fn airgap_sign_root1(h: &Harness, root1: &Path) {
    Harness::kl_repo_ok(&[
        "root-init",
        "--kl-version",
        "v2",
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
    let wrong_ns_sig = h.pq_sign_payload_raw("r1", kl::NAMESPACE, &payload1);
    assert_err_contains(
        &Harness::kl_repo(&[
            "root-attach-sig",
            "--root",
            root1.to_str().unwrap(),
            "--sig",
            wrong_ns_sig.to_str().unwrap(),
        ]),
        "wrong PQ root namespace",
    );
    // Classical SSHSIG PEM MUST be refused by root-attach-sig!
    let fake_ssh_sig = h.path("fake.sshsig");
    fs::write(
        &fake_ssh_sig,
        "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n",
    )
    .unwrap();
    assert_err_contains(
        &Harness::kl_repo(&[
            "root-attach-sig",
            "--root",
            root1.to_str().unwrap(),
            "--sig",
            fake_ssh_sig.to_str().unwrap(),
        ]),
        "classical-only algorithm",
    );

    // Offline sign with native `kl-repo root-sign-payload`!
    let sig1_r1 = h.path("root1.r1.sig");
    let sig1_r2 = h.path("root1.r2.sig");
    Harness::kl_repo_ok(&[
        "root-sign-payload",
        "--key",
        h.path("r1").to_str().unwrap(),
        "--payload",
        payload1.to_str().unwrap(),
        "-o",
        sig1_r1.to_str().unwrap(),
    ]);
    Harness::kl_repo_ok(&[
        "root-sign-payload",
        "--key",
        h.path("r2").to_str().unwrap(),
        "--payload",
        payload1.to_str().unwrap(),
        "-o",
        sig1_r2.to_str().unwrap(),
    ]);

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
        let sig_file = h.path(&format!("root2.{signer}.sig"));
        Harness::kl_repo_ok(&[
            "root-sign-payload",
            "--key",
            h.path(signer).to_str().unwrap(),
            "--payload",
            payload2.to_str().unwrap(),
            "-o",
            sig_file.to_str().unwrap(),
        ]);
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
    for k in ["r1", "r2", "r3", "r4", "r5"] {
        h.keygen_root(k);
    }
    for k in ["ts1", "ts2", "ts3"] {
        h.keygen_ts(k);
    }

    let repo = h.path("repo");
    h.pack_sample_repo(&repo);

    // Air-gapped 2-of-3 SLH-DSA-SHA2-256s root.1 (r1, r2, r3; ts1).
    let root1 = repo.join("v2/root.1.json");
    airgap_sign_root1(&h, &root1);

    // Air-gapped rotate root.1 -> root.2 (root {r3, r4, r5}, ts2).
    let root2 = repo.join("v2/root.2.json");
    airgap_rotate_root2(&h, &root1, &root2);

    // Inline rotate root.2 -> root.3 upgrading timestamp to 2-of-2 ML-DSA-87 (ts2, ts3).
    let root3 = repo.join("v2/root.3.json");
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
    let ts_path = repo.join(format!("v2/26/5/0/{OS_BUILD}/latest/timestamp.json"));

    let verify_out = Harness::kl_repo_ok(&[
        "root-verify",
        "--kl-version",
        "v2",
        root1.to_str().unwrap(),
        root2.to_str().unwrap(),
        root3.to_str().unwrap(),
        "--timestamp",
        ts_path.to_str().unwrap(),
    ]);
    assert!(
        String::from_utf8(verify_out.stdout)
            .unwrap()
            .contains("verified PQ root chain v1 -> v3")
    );
    assert_err_contains(
        &Harness::kl_repo(&[
            "root-verify",
            "--kl-version",
            "v2",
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
    assert!(st.contains("mode: pq-tuf-v2"), "{st}");
    assert!(st.contains("root_version: 3"), "{st}");
    assert!(st.contains("root_threshold: 2/3"), "{st}");
    assert!(st.contains("timestamp_threshold: 2/2"), "{st}");
}

#[test]
fn mirror_withholding_attack_is_defeated_by_primary_only_root_fetching() {
    let h = Harness::new();
    h.keygen_root("cold_root");
    h.keygen_ts("release_a");
    h.keygen_ts("release_b");

    let primary_dir = h.path("primary");
    h.pack_sample_repo(&primary_dir);
    h.publish_timestamp(&primary_dir, 1, &["release_a"]);

    let root1 = primary_dir.join("v2/root.1.json");
    Harness::kl_repo_ok(&[
        "root-init",
        "--kl-version",
        "v2",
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

    let evil_mirror_dir = h.path("evil-mirror");
    copy_dir_all(&primary_dir, &evil_mirror_dir);
    h.publish_timestamp(&evil_mirror_dir, 2, &["release_a"]);

    let root2 = primary_dir.join("v2/root.2.json");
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
        &format!("/v2/26/5/0/{OS_BUILD}/latest/timestamp.json"),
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
            .any(|p| p == "/v2/root.2.json"),
        "primary must have been queried for /v2/root.2.json: {:?}",
        primary_srv.recorded_paths()
    );
}

fn adversarial_fixture(h: &Harness) -> (HttpServer, PathBuf, String, String) {
    for k in ["r1", "r2", "r3", "r4"] {
        h.keygen_root(k);
    }
    h.keygen_ts("ts1");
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
        namespace: PQ_ROOT_NAMESPACE,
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
        namespace: PQ_ROOT_NAMESPACE,
    });
    srv.set_override("/v2/root.2.json", OverrideReply::Body(dup_sig_v2));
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
        namespace: PQ_ROOT_NAMESPACE,
    });
    srv.set_override("/v2/root.2.json", OverrideReply::Body(no_old_v2));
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
        namespace: PQ_ROOT_NAMESPACE,
    });
    srv.set_override("/v2/root.2.json", OverrideReply::Body(no_new_v2));
    assert_err_contains(
        &kl_update_with_bootstrap(&h, &srv, "c_no_new", &root1),
        "insufficient new root signatures",
    );

    // 4. Version gap: root.3 served at /v2/root.2.json.
    let gap_v3 = h.craft_signed_envelope(&CraftSpec {
        version: 3,
        expires: &future,
        root_threshold: 2,
        root_keys: &["r1", "r2", "r3"],
        ts_threshold: 1,
        ts_keys: &["ts1"],
        signers: &["r1", "r2"],
        namespace: PQ_ROOT_NAMESPACE,
    });
    srv.set_override("/v2/root.2.json", OverrideReply::Body(gap_v3));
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
    srv.set_override("/v2/root.2.json", OverrideReply::Body(bad_ns_v2));
    assert_err_contains(
        &kl_update_with_bootstrap(&h, &srv, "c_ns", &root1),
        "insufficient previous root signatures",
    );

    // 6. Classical downgrade envelope served at /v2/root.2.json is rejected fail-closed!
    srv.set_override(
        "/v2/root.2.json",
        OverrideReply::Body(
            br#"{"schema":"kido-kl-root-envelope-v1","payload":"e30=","signatures":[]}"#.to_vec(),
        ),
    );
    assert_err_contains(
        &kl_update_with_bootstrap(&h, &srv, "c_classical", &root1),
        "classical-only algorithm",
    );
}

fn populate_parallel_chain_dos(h: &Harness, srv: &HttpServer, future: &str) -> PathBuf {
    let simple_v1 = h.craft_signed_envelope(&CraftSpec {
        version: 1,
        expires: future,
        root_threshold: 1,
        root_keys: &["r1"],
        ts_threshold: 1,
        ts_keys: &["ts1"],
        signers: &["r1"],
        namespace: PQ_ROOT_NAMESPACE,
    });
    let simple_v1_path = h.path("simple.root.1.json");
    fs::write(&simple_v1_path, &simple_v1).unwrap();

    let root_pub = PqRootKey::parse_encoded(
        &fs::read_to_string(h.pub_path("r1")).unwrap(),
        None,
        TrustPolicy::Cnsa2Max,
    )
    .unwrap();
    let ts_pub = PqRootKey::parse_encoded(
        &fs::read_to_string(h.pub_path("ts1")).unwrap(),
        None,
        TrustPolicy::Cnsa2Max,
    )
    .unwrap();
    let signer_bytes = h.load_root_sk("r1").to_bytes();

    let total_hops = usize::try_from(MAX_ROOT_HOPS + 1).unwrap();
    let workers = thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .min(16);
    let versions: Vec<u64> = (2..=(MAX_ROOT_HOPS + 2)).collect();
    let chunk_len = total_hops.div_ceil(workers);
    let signed_hops: Vec<(u64, Vec<u8>)> = thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in versions.chunks(chunk_len) {
            let root_pub = root_pub.clone();
            let ts_pub = ts_pub.clone();
            let expires = future.to_owned();
            let sk_bytes = signer_bytes.clone();
            handles.push(scope.spawn(move || {
                let sk = PqSigningKey::from_bytes(
                    PqSignatureAlgorithm::SlhDsaSha2_256s,
                    sk_bytes.as_slice(),
                )
                .unwrap();
                chunk
                    .iter()
                    .map(|&ver| {
                        let meta = PqRootMetadata {
                            schema: PQ_ROOT_METADATA_SCHEMA.to_owned(),
                            kl_version: "v2".to_owned(),
                            version: ver,
                            expires: expires.clone(),
                            root_threshold: 1,
                            root_keys: vec![root_pub.clone()],
                            operational_threshold: 1,
                            operational_keys: vec![ts_pub.clone()],
                        };
                        (ver, build_pq_root_envelope(&meta, &[&sk]).unwrap())
                    })
                    .collect::<Vec<_>>()
            }));
        }
        let mut all = Vec::with_capacity(total_hops);
        for hnd in handles {
            all.extend(hnd.join().unwrap());
        }
        all
    });
    for (ver, env) in signed_hops {
        srv.set_override(&format!("/v2/root.{ver}.json"), OverrideReply::Body(env));
    }
    simple_v1_path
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
        namespace: PQ_ROOT_NAMESPACE,
    });
    srv.set_override("/v2/root.2.json", OverrideReply::Body(expired_v2));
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
        namespace: PQ_ROOT_NAMESPACE,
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
        namespace: PQ_ROOT_NAMESPACE,
    });
    srv.set_override("/v2/root.2.json", OverrideReply::Body(valid_v2));
    assert_ok(&kl_update_with_bootstrap(
        &h,
        &srv,
        "c_exp_inter",
        &exp_root1_path,
    ));

    // 3. Oversized root payload (> MAX_PQ_ROOT_BYTES) -> REJECTED cleanly!
    let huge = vec![b' '; usize::try_from(MAX_PQ_ROOT_BYTES).unwrap() + 16];
    srv.set_override("/v2/root.2.json", OverrideReply::Body(huge));
    assert_err_contains(
        &kl_update_with_bootstrap(&h, &srv, "c_huge", &root1),
        "is larger than",
    );

    // 4. Chain DoS (> MAX_ROOT_HOPS = 64) -> REJECTED cleanly!
    srv.clear_overrides();
    let simple_v1_path = populate_parallel_chain_dos(&h, &srv, &future);
    assert_err_contains(
        &kl_update_with_bootstrap(&h, &srv, "c_dos", &simple_v1_path),
        "exceeds maximum of 64 hops",
    );
}
