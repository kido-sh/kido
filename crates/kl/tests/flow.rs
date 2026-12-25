use kido_trust::{
    DualBlobRef, OsVersion, PQ_TIMESTAMP_SCHEMA, PqTimestamp, RepoTarget, sha3_512_hex, sha512_hex,
};
use kl::db::{Db, Installed};
use kl::install::{Journal, Op};
use kl::manifest::{FileEntry, Kind, Manifest};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

const DEFAULT_OS: &str = "26.1.1";
const DEFAULT_BUILD: &str = "24B56";
const DEFAULT_ARCH: &str = "arm64e";

struct SharedKeys {
    _dir: tempfile::TempDir,
    signer_key: PathBuf,
    stranger_key: PathBuf,
    root1_bytes: Vec<u8>,
}

fn shared_keys() -> &'static SharedKeys {
    static KEYS: OnceLock<SharedKeys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let root_key = dir.path().join("cold-root.key");
        let signer_key = dir.path().join("signer.key");
        let stranger_key = dir.path().join("stranger.key");
        let root1 = dir.path().join("root.1.json");

        for (alg, path, comment) in [
            ("slh-dsa-sha2-256s", &root_key, "shared-root"),
            ("ml-dsa-87", &signer_key, "shared-signer"),
            ("ml-dsa-87", &stranger_key, "shared-stranger"),
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_kl-repo"))
                .args([
                    "keygen",
                    "--alg",
                    alg,
                    "--comment",
                    comment,
                    "--no-passphrase",
                    "-o",
                ])
                .arg(path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "kl-repo keygen failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let root_pub = format!("{}.pub", root_key.display());
        let signer_pub = format!("{}.pub", signer_key.display());
        let out = Command::new(env!("CARGO_BIN_EXE_kl-repo"))
            .args([
                "root-init",
                "--kl-version",
                "v2",
                "--expires-days",
                "365",
                "--root-threshold",
                "1",
                "--root-key",
                &root_pub,
                "--timestamp-threshold",
                "1",
                "--timestamp-key",
                &signer_pub,
                "--sign-key",
                root_key.to_str().unwrap(),
                "-o",
                root1.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "kl-repo root-init failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let root1_bytes = fs::read(&root1).unwrap();
        SharedKeys {
            _dir: dir,
            signer_key,
            stranger_key,
            root1_bytes,
        }
    })
}

struct World {
    dir: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let w = World {
            dir: tempfile::tempdir().unwrap(),
        };
        let keys = shared_keys();
        fs::write(w.path("root.1.json"), &keys.root1_bytes).unwrap();
        let repo_v2 = w.path("repo/v2");
        fs::create_dir_all(&repo_v2).unwrap();
        fs::write(repo_v2.join("root.1.json"), &keys.root1_bytes).unwrap();
        w
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn key_path(&self, name: &str) -> PathBuf {
        let keys = shared_keys();
        match name {
            "signer" => keys.signer_key.clone(),
            "stranger" => keys.stranger_key.clone(),
            other => self.path(other),
        }
    }

    fn repo_in(repo_dir: &Path, os_ver: &str, build: &str, channel: &str, args: &[&str]) -> Output {
        let out = Command::new(env!("CARGO_BIN_EXE_kl-repo"))
            .arg("--repo")
            .arg(repo_dir)
            .arg("--os-version")
            .arg(os_ver)
            .arg("--os-build")
            .arg(build)
            .arg("--channel")
            .arg(channel)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "kl-repo {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn repo(&self, args: &[&str]) -> Output {
        Self::repo_in(
            &self.path("repo"),
            DEFAULT_OS,
            DEFAULT_BUILD,
            "latest",
            args,
        )
    }

    fn kl_raw(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_kl"))
            .arg("--root")
            .arg(self.path("root"))
            .args(args)
            .output()
            .unwrap()
    }

    fn kl_with_bootstrap(&self, bootstrap: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_kl"))
            .arg("--root")
            .arg(self.path("root"))
            .arg("--repo")
            .arg(format!("file://{}", self.path("repo").display()))
            .arg("--os-version")
            .arg(DEFAULT_OS)
            .arg("--os-build")
            .arg(DEFAULT_BUILD)
            .arg("--arch")
            .arg(DEFAULT_ARCH)
            .arg("--root-bootstrap")
            .arg(bootstrap)
            .args(args)
            .output()
            .unwrap()
    }

    fn kl(&self, args: &[&str]) -> Output {
        self.kl_with_bootstrap(&self.path("root.1.json"), args)
    }

    fn tree(&self) -> PathBuf {
        let from = self.path("tree");
        fs::create_dir_all(from.join("usr/lib")).unwrap();
        fs::create_dir_all(from.join("usr/bin")).unwrap();
        fs::create_dir_all(from.join("usr/share/foo/doc")).unwrap();
        fs::write(from.join("usr/lib/libfoo.dylib"), b"not really a dylib").unwrap();
        let _ = fs::remove_file(from.join("usr/lib/libfoo.1.dylib"));
        symlink("libfoo.dylib", from.join("usr/lib/libfoo.1.dylib")).unwrap();
        fs::write(from.join("usr/share/foo/data.txt"), b"foo data\n").unwrap();
        fs::write(from.join("usr/share/foo/doc/README"), b"read me\n").unwrap();
        fs::write(from.join("usr/lib/libbar.dylib"), b"bar").unwrap();
        fs::write(from.join("usr/bin/python3"), b"#!/bin/sh\necho py\n").unwrap();
        from
    }

    fn publish_in(
        &self,
        repo_dir: &Path,
        target: (&str, &str, &str),
        version: u64,
        expires: Option<&str>,
        key: &str,
    ) {
        let (os_ver, build, channel) = target;
        let v = version.to_string();
        Self::repo_in(
            repo_dir,
            os_ver,
            build,
            channel,
            &["index", "--arch", DEFAULT_ARCH, "--version", &v],
        );
        let mut ts = vec!["timestamp", "--version", &v];
        if let Some(e) = expires {
            ts.extend(["--expires", e]);
        }
        Self::repo_in(repo_dir, os_ver, build, channel, &ts);
        let key_path = self.key_path(key);
        Self::repo_in(
            repo_dir,
            os_ver,
            build,
            channel,
            &["sign", "--key", key_path.to_str().unwrap()],
        );
    }

    fn publish(&self, version: u64, expires: Option<&str>, key: &str) {
        self.publish_in(
            &self.path("repo"),
            (DEFAULT_OS, DEFAULT_BUILD, "latest"),
            version,
            expires,
            key,
        );
    }

    fn pack_both_in(&self, repo_dir: &Path, os_ver: &str, build: &str, channel: &str) {
        let from = self.tree();
        let from = from.to_str().unwrap();
        Self::repo_in(
            repo_dir,
            os_ver,
            build,
            channel,
            &[
                "pack",
                "--arch",
                DEFAULT_ARCH,
                "--from",
                from,
                "--name",
                "foo",
                "--version",
                "1.0",
                "--license",
                "MIT",
                "--summary",
                "the foo library",
                "usr/lib/libfoo.dylib",
                "usr/lib/libfoo.1.dylib",
                "usr/share/foo",
            ],
        );
        Self::repo_in(
            repo_dir,
            os_ver,
            build,
            channel,
            &[
                "pack",
                "--arch",
                DEFAULT_ARCH,
                "--from",
                from,
                "--name",
                "bar",
                "--version",
                "2.0",
                "--license",
                "MIT",
                "--summary",
                "bar, which needs foo",
                "--depend",
                "foo",
                "usr/lib/libbar.dylib",
            ],
        );
    }

    fn pack_both(&self) {
        self.pack_both_in(&self.path("repo"), DEFAULT_OS, DEFAULT_BUILD, "latest");
    }
}

struct HttpRepoServer {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

#[derive(Clone, Copy)]
enum ServerMode {
    Files,
    Status503,
    Redirect302,
}

impl HttpRepoServer {
    fn start(root: PathBuf) -> Self {
        Self::start_with_mode(root, ServerMode::Files)
    }

    fn start_error() -> Self {
        Self::start_with_mode(PathBuf::new(), ServerMode::Status503)
    }

    fn start_redirect() -> Self {
        Self::start_with_mode(PathBuf::new(), ServerMode::Redirect302)
    }

    fn start_with_mode(root: PathBuf, mode: ServerMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_bg = Arc::clone(&requests);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let root_c = root.clone();
                        let reqs_c = Arc::clone(&reqs_bg);
                        thread::spawn(move || {
                            handle_http_conn(stream, &root_c, &reqs_c, mode);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        HttpRepoServer {
            url: format!("http://{addr}"),
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn recorded_paths(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for HttpRepoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_http_conn(
    mut stream: TcpStream,
    root: &Path,
    requests: &Arc<Mutex<Vec<String>>>,
    mode: ServerMode,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
        return;
    }
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).is_err()
            || header == "\r\n"
            || header == "\n"
            || header.is_empty()
        {
            break;
        }
    }
    let req_path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_owned();
    requests.lock().unwrap().push(req_path.clone());

    match mode {
        ServerMode::Status503 => {
            let _ = write!(
                stream,
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            return;
        }
        ServerMode::Redirect302 => {
            let _ = write!(
                stream,
                "HTTP/1.1 302 Found\r\nLocation: http://evil.example/pwn\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            return;
        }
        ServerMode::Files => {}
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
    let file_path = root.join(rel);
    match fs::read(&file_path) {
        Ok(body) => {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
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

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn ok(out: &Output) {
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn fails_with(out: &Output, text: &str) {
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "succeeded, expected an error containing {text:?}"
    );
    assert!(err.contains(text), "expected {text:?} in: {err}");
}

fn nothing_installed(root: &Path) {
    assert!(!root.join("usr").exists(), "files reached the root");
    let db = Db::open(root).unwrap();
    assert!(
        db.installed().unwrap().is_empty(),
        "the database lists packages"
    );
    assert!(!db.staging().exists(), "staging was left behind");
}

#[test]
fn installs_verifies_and_removes() {
    let w = World::new();
    w.pack_both();
    w.publish(1, None, "signer");
    ok(&w.kl(&["add", "bar"]));
    let root = w.path("root");
    assert_eq!(fs::read(root.join("usr/lib/libbar.dylib")).unwrap(), b"bar");
    assert_eq!(
        fs::read(root.join("usr/lib/libfoo.dylib")).unwrap(),
        b"not really a dylib"
    );
    assert_eq!(
        fs::read_link(root.join("usr/lib/libfoo.1.dylib")).unwrap(),
        Path::new("libfoo.dylib")
    );
    assert_eq!(
        fs::read(root.join("usr/share/foo/doc/README")).unwrap(),
        b"read me\n"
    );
    let list = String::from_utf8(w.kl(&["list"]).stdout).unwrap();
    assert_eq!(list, "bar 2.0\nfoo 1.0 (dependency)\n");
    ok(&w.kl(&["verify"]));
    let which = String::from_utf8(w.kl(&["which", "/usr/lib/libfoo.dylib"]).stdout).unwrap();
    assert_eq!(which, "/usr/lib/libfoo.dylib: foo\n");

    fs::write(root.join("usr/share/foo/data.txt"), b"changed by hand\n").unwrap();
    let verify = w.kl(&["verify"]);
    assert!(!verify.status.success());
    assert_eq!(
        String::from_utf8(verify.stdout).unwrap(),
        "foo: usr/share/foo/data.txt: changed\n"
    );

    let rm = w.kl(&["rm", "bar"]);
    ok(&rm);
    assert!(String::from_utf8_lossy(&rm.stderr).contains("kept usr/share/foo/data.txt"));
    assert!(!root.join("usr/lib/libbar.dylib").exists());
    assert!(!root.join("usr/lib/libfoo.dylib").exists());
    assert!(fs::symlink_metadata(root.join("usr/lib/libfoo.1.dylib")).is_err());
    assert!(!root.join("usr/share/foo/doc").exists());
    assert_eq!(
        fs::read(root.join("usr/share/foo/data.txt")).unwrap(),
        b"changed by hand\n"
    );
    assert!(Db::open(&root).unwrap().installed().unwrap().is_empty());
}

#[test]
fn refuses_a_tampered_package() {
    let w = World::new();
    w.pack_both();
    w.publish(1, None, "signer");
    let blobs = w.path("repo/v2/blobs/sha512");
    for entry in fs::read_dir(&blobs).unwrap() {
        let path = entry.unwrap().path();
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x55;
        fs::write(&path, bytes).unwrap();
    }
    let out = w.kl(&["add", "foo"]);
    assert!(!out.status.success());
    nothing_installed(&w.path("root"));
}

#[test]
fn refuses_a_package_that_unpacks_cleanly_but_has_another_hash() {
    let w = World::new();
    w.pack_both();
    w.publish(1, None, "signer");
    let entry = w.path("repo/v2/26/1/1/24B56/latest/arm64e/packages.d/foo.json");
    let mut package: kl::index::Package =
        serde_json::from_slice(&fs::read(&entry).unwrap()).unwrap();
    let blob = w.path("repo/v2/blobs/sha512").join(&package.blob.sha512);
    let plain = zstd::decode_all(fs::read(&blob).unwrap().as_slice()).unwrap();
    let other = zstd::encode_all(plain.as_slice(), 1).unwrap();
    package.blob.size = other.len() as u64;
    fs::write(&blob, other).unwrap();
    fs::write(&entry, serde_json::to_vec(&package).unwrap()).unwrap();

    // kl-repo index itself refuses to publish a corrupted blob.
    let bad_index = Command::new(env!("CARGO_BIN_EXE_kl-repo"))
        .args([
            "--repo",
            w.path("repo").to_str().unwrap(),
            "--os-version",
            DEFAULT_OS,
            "--os-build",
            DEFAULT_BUILD,
            "index",
            "--arch",
            DEFAULT_ARCH,
            "--version",
            "2",
        ])
        .output()
        .unwrap();
    assert!(
        !bad_index.status.success(),
        "kl-repo index should refuse corrupted blob on disk"
    );

    // Craft a signed index pointing to the recompressed blob (different hash) to test kl client.
    let target_dir = w.path("repo/v2/26/1/1/24B56/latest/arm64e");
    let target = RepoTarget::new(
        "v2",
        OsVersion::parse(DEFAULT_OS).unwrap(),
        DEFAULT_BUILD,
        "latest",
    )
    .unwrap();
    let idx = kl::index::Index {
        version: 2,
        target,
        arch: DEFAULT_ARCH.into(),
        packages: vec![package],
    };
    let idx_bytes = serde_json::to_vec_pretty(&idx).unwrap();
    let idx_ref = DualBlobRef::of(&idx_bytes);
    fs::write(
        target_dir.join(format!("index.{}.json", idx_ref.sha512)),
        &idx_bytes,
    )
    .unwrap();
    fs::write(
        target_dir.join("CURRENT"),
        serde_json::to_vec(&idx_ref).unwrap(),
    )
    .unwrap();
    w.repo(&["timestamp", "--version", "2"]);
    let key = w.key_path("signer");
    w.repo(&["sign", "--key", key.to_str().unwrap()]);

    fails_with(&w.kl(&["add", "foo"]), "does not match");
    nothing_installed(&w.path("root"));
}

#[test]
fn refuses_tampered_sha3_512_even_when_sha512_matches_and_rejects_sha256_only_metadata() {
    let w = World::new();
    w.pack_both();
    w.publish(1, None, "signer");

    // Mutate ONLY sha3_512 in the signed index while keeping sha512 and size intact.
    let entry = w.path("repo/v2/26/1/1/24B56/latest/arm64e/packages.d/foo.json");
    let mut package: kl::index::Package =
        serde_json::from_slice(&fs::read(&entry).unwrap()).unwrap();
    package.blob.sha3_512 = "0".repeat(128);
    let target_dir = w.path("repo/v2/26/1/1/24B56/latest/arm64e");
    let target = RepoTarget::new(
        "v2",
        OsVersion::parse(DEFAULT_OS).unwrap(),
        DEFAULT_BUILD,
        "latest",
    )
    .unwrap();
    let idx = kl::index::Index {
        version: 2,
        target: target.clone(),
        arch: DEFAULT_ARCH.into(),
        packages: vec![package],
    };
    let idx_bytes = serde_json::to_vec_pretty(&idx).unwrap();
    let idx_ref = DualBlobRef::of(&idx_bytes);
    fs::write(
        target_dir.join(format!("index.{}.json", idx_ref.sha512)),
        &idx_bytes,
    )
    .unwrap();
    fs::write(
        target_dir.join("CURRENT"),
        serde_json::to_vec(&idx_ref).unwrap(),
    )
    .unwrap();
    w.repo(&["timestamp", "--version", "2"]);
    let key = w.key_path("signer");
    w.repo(&["sign", "--key", key.to_str().unwrap()]);

    fails_with(&w.kl(&["add", "foo"]), "does not match");
    nothing_installed(&w.path("root"));

    // Classical SHA-256-only timestamp JSON signed by valid ML-DSA-87 key is rejected fail-closed!
    let legacy_ts = serde_json::json!({
        "version": 3,
        "expires": "2099-01-01T00:00:00Z",
        "target": target,
        "indexes": {
            "arm64e": {
                "sha256": "a".repeat(64),
                "size": 10
            }
        }
    });
    let ts_path = w.path("repo/v2/26/1/1/24B56/latest/timestamp.json");
    let ts_bytes = serde_json::to_vec_pretty(&legacy_ts).unwrap();
    fs::write(&ts_path, &ts_bytes).unwrap();
    // Sign directly with ML-DSA-87 so signature passes and timestamp body parser must reject sha256!
    let sk = kl::keyfile::load_signing_key_file(
        &key,
        kido_trust::PqSignatureAlgorithm::MlDsa87,
        kl::keyfile::PassphraseSource::NoPassphrase,
    )
    .unwrap();
    let sig = kido_trust::PqSignatureBundle::new(vec![sk.sign(kl::NAMESPACE, &ts_bytes).unwrap()])
        .unwrap()
        .to_json_pretty()
        .unwrap();
    fs::write(w.path("repo/v2/26/1/1/24B56/latest/timestamp.json.sig"), sig).unwrap();

    fails_with(&w.kl(&["update"]), "classical-only algorithm");
}

fn pack_big(w: &World) -> kl::index::Package {
    let from = w.path("bigtree");
    fs::create_dir_all(from.join("usr/share/big")).unwrap();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let bytes: Vec<u8> = (0..9 << 20)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()[0]
        })
        .collect();
    fs::write(from.join("usr/share/big/blob.bin"), bytes).unwrap();
    w.repo(&[
        "pack",
        "--arch",
        DEFAULT_ARCH,
        "--from",
        from.to_str().unwrap(),
        "--name",
        "big",
        "--version",
        "1",
        "--license",
        "MIT",
        "usr/share/big",
    ]);
    serde_json::from_slice(
        &fs::read(w.path("repo/v2/26/1/1/24B56/latest/arm64e/packages.d/big.json")).unwrap(),
    )
    .unwrap()
}

#[test]
fn installs_a_large_package_chunk_by_chunk() {
    let w = World::new();
    let entry = pack_big(&w);
    assert!(entry.blob.size > 2 * kido_trust::CHUNK_SIZE);
    assert!(
        entry.chunks.is_some(),
        "a large blob should list chunk hashes"
    );
    w.publish(1, None, "signer");
    ok(&w.kl(&["add", "big"]));
    assert_eq!(
        fs::read(w.path("root/usr/share/big/blob.bin"))
            .unwrap()
            .len(),
        9 << 20
    );
}

#[test]
fn stops_at_the_first_tampered_chunk() {
    let w = World::new();
    let entry = pack_big(&w);
    w.publish(1, None, "signer");
    let blob = w.path("repo/v2/blobs/sha512").join(&entry.blob.sha512);
    let mut bytes = fs::read(&blob).unwrap();
    bytes[usize::try_from(kido_trust::CHUNK_SIZE).unwrap() + 10] ^= 1;
    fs::write(&blob, bytes).unwrap();
    fails_with(&w.kl(&["add", "big"]), "chunk 1 of the blob does not match");
    nothing_installed(&w.path("root"));
}

#[test]
fn refuses_a_large_package_without_chunk_hashes() {
    let w = World::new();
    let mut entry = pack_big(&w);
    entry.chunks = None;
    let path = w.path("repo/v2/26/1/1/24B56/latest/arm64e/packages.d/big.json");
    fs::write(&path, serde_json::to_vec(&entry).unwrap()).unwrap();
    w.publish(1, None, "signer");
    fails_with(&w.kl(&["add", "big"]), "lists no chunk hashes");
    nothing_installed(&w.path("root"));
}

#[test]
fn refuses_a_signature_from_another_key() {
    let w = World::new();
    w.pack_both();
    w.publish(1, None, "stranger");
    fails_with(&w.kl(&["add", "foo"]), "not from a trusted key");
    nothing_installed(&w.path("root"));
}

#[test]
fn refuses_expired_metadata() {
    let w = World::new();
    w.pack_both();
    w.publish(1, Some("2000-01-01T00:00:00Z"), "signer");
    fails_with(&w.kl(&["add", "foo"]), "expired");
    nothing_installed(&w.path("root"));
}

#[test]
fn refuses_to_go_back_to_older_metadata() {
    let w = World::new();
    w.pack_both();
    w.publish(5, None, "signer");
    ok(&w.kl(&["update"]));
    w.publish(4, None, "signer");
    fails_with(&w.kl(&["add", "foo"]), "older than version 5");
    nothing_installed(&w.path("root"));
}

#[test]
fn refuses_to_overwrite_a_file_no_package_owns() {
    let w = World::new();
    w.pack_both();
    w.publish(1, None, "signer");
    let root = w.path("root");
    fs::create_dir_all(root.join("usr/lib")).unwrap();
    fs::write(root.join("usr/lib/libfoo.dylib"), b"the system's own").unwrap();
    fails_with(&w.kl(&["add", "foo"]), "exists and no package owns it");
    assert_eq!(
        fs::read(root.join("usr/lib/libfoo.dylib")).unwrap(),
        b"the system's own"
    );
    assert!(!root.join("usr/share").exists());
}

fn evil_blob(manifest: &Manifest, extra: &[(&str, &[u8])]) -> Vec<u8> {
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    {
        let mut tar = tar::Builder::new(&mut encoder);
        let json = serde_json::to_vec(manifest).unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_size(json.len() as u64);
        h.set_mode(0o644);
        tar.append_data(&mut h, ".kl/manifest.json", json.as_slice())
            .unwrap();
        for (path, data) in extra {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            let name = h.as_old_mut().name.as_mut();
            name[..path.len()].copy_from_slice(path.as_bytes());
            h.set_cksum();
            tar.append(&h, *data).unwrap();
        }
        tar.finish().unwrap();
    }
    encoder.finish().unwrap()
}

fn publish_evil(w: &World, manifest: &Manifest, blob: &[u8]) {
    let blob_ref = DualBlobRef::of(blob);
    fs::create_dir_all(w.path("repo/v2/blobs/sha512")).unwrap();
    fs::write(w.path("repo/v2/blobs/sha512").join(&blob_ref.sha512), blob).unwrap();
    let files: Vec<String> = manifest
        .files
        .iter()
        .filter(|f| f.kind != Kind::Dir)
        .map(|f| f.path.clone())
        .collect();
    let package = kl::index::Package {
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        summary: String::new(),
        license: "MIT".into(),
        blob: blob_ref,
        installed_size: 1 << 20,
        chunks: None,
        provides: vec![],
        depends: vec![],
        files,
    };
    let target_dir = w.path("repo/v2/26/1/1/24B56/latest/arm64e");
    fs::create_dir_all(&target_dir).unwrap();
    let target = RepoTarget::new(
        "v2",
        OsVersion::parse(DEFAULT_OS).unwrap(),
        DEFAULT_BUILD,
        "latest",
    )
    .unwrap();
    let idx = kl::index::Index {
        version: 1,
        target: target.clone(),
        arch: DEFAULT_ARCH.into(),
        packages: vec![package],
    };
    let idx_bytes = serde_json::to_vec_pretty(&idx).unwrap();
    let idx_ref = DualBlobRef::of(&idx_bytes);
    fs::write(
        target_dir.join(format!("index.{}.json", idx_ref.sha512)),
        &idx_bytes,
    )
    .unwrap();
    let ts = PqTimestamp {
        schema: PQ_TIMESTAMP_SCHEMA.to_owned(),
        version: 1,
        expires: "2099-01-01T00:00:00Z".into(),
        target,
        indexes: [(DEFAULT_ARCH.to_owned(), idx_ref)].into(),
    };
    let stamp = w.path("repo/v2/26/1/1/24B56/latest/timestamp.json");
    fs::write(&stamp, serde_json::to_vec_pretty(&ts).unwrap()).unwrap();
    let key = w.key_path("signer");
    w.repo(&["sign", "--key", key.to_str().unwrap()]);
}

fn evil_manifest(files: Vec<FileEntry>) -> Manifest {
    Manifest {
        name: "evil".into(),
        version: "1".into(),
        arch: DEFAULT_ARCH.into(),
        license: "MIT".into(),
        summary: String::new(),
        provides: vec![],
        depends: vec![],
        files,
    }
}

#[test]
fn refuses_a_package_that_writes_outside_its_manifest() {
    let w = World::new();
    let data: &[u8] = b"pwned";
    let manifest = evil_manifest(vec![FileEntry {
        path: "usr/lib/ok.dylib".into(),
        kind: Kind::File,
        mode: 0o644,
        size: Some(data.len() as u64),
        sha512: Some(sha512_hex(data)),
        sha3_512: Some(sha3_512_hex(data)),
        target: None,
    }]);
    let blob = evil_blob(&manifest, &[("usr/lib/../../etc/evil", data)]);
    publish_evil(&w, &manifest, &blob);
    fails_with(&w.kl(&["add", "evil"]), "is not in the manifest");
    nothing_installed(&w.path("root"));
    assert!(!w.path("etc").exists());
}

#[test]
fn refuses_a_manifest_with_a_path_outside_the_managed_directories() {
    let w = World::new();
    let data: &[u8] = b"pwned";
    let manifest = evil_manifest(vec![FileEntry {
        path: "etc/sudoers".into(),
        kind: Kind::File,
        mode: 0o644,
        size: Some(data.len() as u64),
        sha512: Some(sha512_hex(data)),
        sha3_512: Some(sha3_512_hex(data)),
        target: None,
    }]);
    let blob = evil_blob(&manifest, &[("etc/sudoers", data)]);
    publish_evil(&w, &manifest, &blob);
    fails_with(
        &w.kl(&["add", "evil"]),
        "outside the directories kl manages",
    );
    nothing_installed(&w.path("root"));
}

#[test]
fn refuses_a_symlink_that_escapes() {
    let w = World::new();
    let manifest = evil_manifest(vec![FileEntry {
        path: "usr/lib/escape".into(),
        kind: Kind::Symlink,
        mode: 0o777,
        size: None,
        sha512: None,
        sha3_512: None,
        target: Some("../../etc".into()),
    }]);
    let blob = evil_blob(&manifest, &[]);
    publish_evil(&w, &manifest, &blob);
    fails_with(
        &w.kl(&["add", "evil"]),
        "points outside the directories kl manages",
    );
    nothing_installed(&w.path("root"));
}

#[test]
fn finishes_an_interrupted_transaction() {
    let w = World::new();
    let root = w.path("root");
    let db = Db::open(&root).unwrap();
    let staged = db.staging().join("foo/usr/lib");
    fs::create_dir_all(&staged).unwrap();
    fs::write(staged.join("libfoo.dylib"), b"foo").unwrap();
    let manifest = Manifest {
        name: "foo".into(),
        version: "1.0".into(),
        arch: DEFAULT_ARCH.into(),
        license: "MIT".into(),
        summary: String::new(),
        provides: vec![],
        depends: vec![],
        files: vec![FileEntry {
            path: "usr/lib/libfoo.dylib".into(),
            kind: Kind::File,
            mode: 0o644,
            size: Some(3),
            sha512: Some(sha512_hex(b"foo")),
            sha3_512: Some(sha3_512_hex(b"foo")),
            target: None,
        }],
    };
    let journal = Journal {
        ops: vec![Op::Rename {
            from: "var/db/kl/staging/foo/usr/lib/libfoo.dylib".into(),
            to: "usr/lib/libfoo.dylib".into(),
        }],
        put: vec![Installed {
            manifest,
            blob: DualBlobRef::of(b"blob"),
        }],
        world: ["foo".to_owned()].into(),
        ..Journal::default()
    };
    let journal_path = db.journal();
    let staging_path = db.staging();
    fs::write(&journal_path, serde_json::to_vec(&journal).unwrap()).unwrap();
    // Simulate process exit after crash so the OS releases the exclusive DB lock.
    drop(db);
    let out = w.kl(&["list"]);
    ok(&out);
    assert!(String::from_utf8_lossy(&out.stderr).contains("finished an interrupted transaction"));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "foo 1.0\n");
    assert_eq!(fs::read(root.join("usr/lib/libfoo.dylib")).unwrap(), b"foo");
    assert!(!journal_path.exists());
    assert!(!staging_path.exists());
}

#[test]
fn refuses_cross_build_timestamp_replay_attack() {
    let w = World::new();
    let repo = w.path("repo");
    w.pack_both_in(&repo, "26.1.1", "24B52", "latest");
    w.publish_in(&repo, ("26.1.1", "24B52", "latest"), 1, None, "signer");
    w.pack_both_in(&repo, "26.1.1", "24B56", "latest");
    w.publish_in(&repo, ("26.1.1", "24B56", "latest"), 1, None, "signer");

    let src_dir = repo.join("v2/26/1/1/24B52/latest");
    let dst_dir = repo.join("v2/26/1/1/24B56/latest");
    fs::copy(
        src_dir.join("timestamp.json"),
        dst_dir.join("timestamp.json"),
    )
    .unwrap();
    fs::copy(
        src_dir.join("timestamp.json.sig"),
        dst_dir.join("timestamp.json.sig"),
    )
    .unwrap();

    fails_with(
        &w.kl(&["add", "foo"]),
        "signed metadata is for target v2/26/1/1/24B52/latest, not v2/26/1/1/24B56/latest",
    );
    nothing_installed(&w.path("root"));
}

#[test]
fn rejects_path_traversal_and_malformed_target_cli_flags_and_legacy_keys_flag() {
    let w = World::new();
    let repo_url = format!("file://{}", w.path("repo").display());
    let bootstrap = w.path("root.1.json");
    let bootstrap = bootstrap.to_str().unwrap();

    // Legacy --keys flag must no longer exist on kl CLI.
    let legacy_flag = w.kl_raw(&["--keys", bootstrap, "key", "status"]);
    assert!(!legacy_flag.status.success());

    for extra in [
        vec![
            "--kl-version",
            "../v2",
            "--os-version",
            "26.1.1",
            "--os-build",
            "24B56",
        ],
        vec![
            "--kl-version",
            "v0",
            "--os-version",
            "26.1.1",
            "--os-build",
            "24B56",
        ],
        vec!["--os-version", "26.1.1", "--os-build", "../24B56"],
        vec!["--os-version", "26.1.1", "--os-build", ".hidden"],
        vec![
            "--os-version",
            "26.1.1",
            "--os-build",
            "24B56",
            "--channel",
            "../latest",
        ],
        vec![
            "--os-version",
            "26.1.1",
            "--os-build",
            "24B56",
            "--channel",
            "beta",
        ],
        vec!["--os-version", "26", "--os-build", "24B56"],
    ] {
        let mut args = vec![
            "--repo",
            &repo_url,
            "--root-bootstrap",
            bootstrap,
            "--arch",
            DEFAULT_ARCH,
        ];
        args.extend(extra);
        args.push("update");
        let out = w.kl_raw(&args);
        assert!(
            !out.status.success(),
            "expected failure for {args:?}, got stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn deduplicates_shared_blobs_across_multiple_os_builds() {
    let w = World::new();
    let repo = w.path("repo");
    w.pack_both_in(&repo, "26.1.1", "24B52", "latest");
    w.publish_in(&repo, ("26.1.1", "24B52", "latest"), 1, None, "signer");
    w.pack_both_in(&repo, "26.1.1", "24B56", "latest");
    w.publish_in(&repo, ("26.1.1", "24B56", "latest"), 1, None, "signer");
    w.pack_both_in(&repo, "27.0", "26B118", "latest");
    w.publish_in(&repo, ("27.0", "26B118", "latest"), 1, None, "signer");

    let blob_count = fs::read_dir(repo.join("v2/blobs/sha512")).unwrap().count();
    assert_eq!(
        blob_count, 2,
        "expected exactly 2 deduplicated blobs across 3 OS builds"
    );
    assert!(
        repo.join("v2/26/1/1/24B52/latest/timestamp.json.sig")
            .is_file()
    );
    assert!(
        repo.join("v2/26/1/1/24B56/latest/timestamp.json.sig")
            .is_file()
    );
    assert!(
        repo.join("v2/27/0/0/26B118/latest/timestamp.json.sig")
            .is_file()
    );

    let repo_url = format!("file://{}", repo.display());
    let bootstrap = w.path("root.1.json");
    ok(&w.kl_raw(&[
        "--repo",
        &repo_url,
        "--os-version",
        "27.0",
        "--os-build",
        "26B118",
        "--arch",
        DEFAULT_ARCH,
        "--root-bootstrap",
        bootstrap.to_str().unwrap(),
        "add",
        "bar",
    ]));
    assert_eq!(
        fs::read(w.path("root/usr/lib/libbar.dylib")).unwrap(),
        b"bar"
    );
}

#[test]
fn incrementally_indexes_new_package_without_repacking_existing_ones() {
    let w = World::new();
    let repo = w.path("repo");
    w.pack_both_in(&repo, DEFAULT_OS, DEFAULT_BUILD, "latest");
    w.publish_in(
        &repo,
        (DEFAULT_OS, DEFAULT_BUILD, "latest"),
        1,
        None,
        "signer",
    );

    let pkg_d = repo.join("v2/26/1/1/24B56/latest/arm64e/packages.d");
    fs::remove_dir_all(&pkg_d).unwrap();
    let blobs_before: Vec<_> = fs::read_dir(repo.join("v2/blobs/sha512"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(blobs_before.len(), 2);

    let from = w.path("tree");
    World::repo_in(
        &repo,
        DEFAULT_OS,
        DEFAULT_BUILD,
        "latest",
        &[
            "pack",
            "--arch",
            DEFAULT_ARCH,
            "--from",
            from.to_str().unwrap(),
            "--name",
            "py",
            "--version",
            "3.13",
            "--license",
            "PSF-2.0",
            "--summary",
            "python3 runtime",
            "usr/bin/python3",
        ],
    );
    w.publish_in(
        &repo,
        (DEFAULT_OS, DEFAULT_BUILD, "latest"),
        2,
        None,
        "signer",
    );

    let search_out = w.kl(&["search", ""]);
    ok(&search_out);
    let listing = String::from_utf8(search_out.stdout).unwrap();
    assert!(listing.contains("foo 1.0"), "{listing}");
    assert!(listing.contains("bar 2.0"), "{listing}");
    assert!(listing.contains("py 3.13"), "{listing}");

    ok(&w.kl(&["add", "bar", "py"]));
    assert_eq!(
        fs::read(w.path("root/usr/bin/python3")).unwrap(),
        b"#!/bin/sh\necho py\n"
    );
    assert_eq!(
        fs::read(w.path("root/usr/lib/libfoo.dylib")).unwrap(),
        b"not really a dylib"
    );
}

#[test]
fn auto_detects_system_version_plist_and_default_etc_kl_root_json() {
    let w = World::new();
    let repo = w.path("repo");
    w.pack_both_in(&repo, "26.5", "25F79", "latest");
    w.publish_in(&repo, ("26.5", "25F79", "latest"), 1, None, "signer");

    let root = w.path("root");
    fs::create_dir_all(root.join("System/Library/CoreServices")).unwrap();
    fs::write(
        root.join("System/Library/CoreServices/SystemVersion.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>ProductBuildVersion</key>
	<string>25F79</string>
	<key>ProductName</key>
	<string>KidoDarwin</string>
	<key>ProductVersion</key>
	<string>26.5</string>
</dict>
</plist>"#,
    )
    .unwrap();
    fs::create_dir_all(root.join("etc/kl")).unwrap();
    fs::copy(w.path("root.1.json"), root.join("etc/kl/root.json")).unwrap();
    fs::write(
        root.join("etc/kl.conf"),
        format!(
            "repo = file://{}\nkl_version = v2\nchannel = latest\narch = arm64e\n",
            repo.display()
        ),
    )
    .unwrap();

    // Run kl with NO --repo, --os-version, --os-build, --channel, --arch, or --root-bootstrap flags!
    ok(&w.kl_raw(&["add", "foo"]));
    assert_eq!(
        fs::read(root.join("usr/lib/libfoo.dylib")).unwrap(),
        b"not really a dylib"
    );

    // Rollback state is keyed per target (v2/26/5/0/25F79/latest vs nightly).
    w.pack_both_in(&repo, "26.5", "25F79", "nightly");
    w.publish_in(&repo, ("26.5", "25F79", "nightly"), 2, None, "signer");
    ok(&w.kl_raw(&["--channel", "nightly", "update"]));
    w.publish_in(&repo, ("26.5", "25F79", "nightly"), 1, None, "signer");
    fails_with(
        &w.kl_raw(&["--channel", "nightly", "update"]),
        "older than version 2",
    );
    ok(&w.kl_raw(&["update"]));
}

#[test]
fn which_answers_for_both_dylibs_and_non_dylib_binaries() {
    let w = World::new();
    let repo = w.path("repo");
    let from = w.tree();
    let from = from.to_str().unwrap();
    World::repo_in(
        &repo,
        DEFAULT_OS,
        DEFAULT_BUILD,
        "latest",
        &[
            "pack",
            "--arch",
            DEFAULT_ARCH,
            "--from",
            from,
            "--name",
            "foo",
            "--version",
            "1.0",
            "--license",
            "MIT",
            "usr/lib/libfoo.dylib",
        ],
    );
    World::repo_in(
        &repo,
        DEFAULT_OS,
        DEFAULT_BUILD,
        "latest",
        &[
            "pack",
            "--arch",
            DEFAULT_ARCH,
            "--from",
            from,
            "--name",
            "python3",
            "--version",
            "3.13",
            "--license",
            "PSF-2.0",
            "usr/bin/python3",
        ],
    );
    w.publish(1, None, "signer");

    let py_before = w.kl(&["which", "/usr/bin/python3"]);
    ok(&py_before);
    assert_eq!(
        String::from_utf8(py_before.stdout).unwrap(),
        "/usr/bin/python3: not installed; it comes with python3 (kl add python3)\n"
    );
    let lib_before = w.kl(&["which", "/usr/lib/libfoo.dylib"]);
    ok(&lib_before);
    assert_eq!(
        String::from_utf8(lib_before.stdout).unwrap(),
        "/usr/lib/libfoo.dylib: not installed; it comes with foo (kl add foo)\n"
    );

    ok(&w.kl(&["add", "python3"]));
    let py_after = w.kl(&["which", "/usr/bin/python3"]);
    ok(&py_after);
    assert_eq!(
        String::from_utf8(py_after.stdout).unwrap(),
        "/usr/bin/python3: python3\n"
    );
}

#[test]
fn end_to_end_http_server_verifies_exact_v2_wire_urls() {
    let w = World::new();
    let repo = w.path("repo");
    w.pack_both_in(&repo, "27.0", "26B118", "latest");
    w.publish_in(&repo, ("27.0", "26B118", "latest"), 1, None, "signer");

    let server = HttpRepoServer::start(repo);
    let bootstrap = w.path("root.1.json");
    let bootstrap = bootstrap.to_str().unwrap();

    ok(&w.kl_raw(&[
        "--repo",
        &server.url,
        "--os-version",
        "27.0",
        "--os-build",
        "26B118",
        "--arch",
        DEFAULT_ARCH,
        "--root-bootstrap",
        bootstrap,
        "add",
        "bar",
    ]));
    ok(&w.kl_raw(&["verify"]));

    let paths = server.recorded_paths();
    assert!(
        paths.iter().any(|p| p == "/v2/root.2.json"),
        "expected root probe /v2/root.2.json in {paths:?}"
    );
    assert!(
        paths
            .iter()
            .any(|p| p == "/v2/27/0/0/26B118/latest/timestamp.json"),
        "expected padded v2/27/0/0 timestamp URL in {paths:?}"
    );
    assert!(
        paths
            .iter()
            .any(|p| p == "/v2/27/0/0/26B118/latest/timestamp.json.sig"),
        "expected timestamp.json.sig URL in {paths:?}"
    );
    assert!(
        paths.iter().any(|p| {
            p.starts_with("/v2/27/0/0/26B118/latest/arm64e/index.")
                && Path::new(p)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        }),
        "expected hash-addressed index URL in {paths:?}"
    );
    assert!(
        paths.iter().any(|p| p.starts_with("/v2/blobs/sha512/")),
        "expected shared v2/blobs/sha512 URL in {paths:?}"
    );

    ok(&w.kl_raw(&["--arch", DEFAULT_ARCH, "rm", "bar"]));
    assert!(
        Db::open(&w.path("root"))
            .unwrap()
            .installed()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn zero_trust_mirror_installs_and_falls_back_on_down_redirect_or_corrupt_chunk() {
    let w = World::new();
    let primary_dir = w.path("repo");
    let big_entry = pack_big(&w);
    w.pack_both();
    w.publish(2, None, "signer");

    let good_mirror_dir = w.path("mirror-good");
    copy_dir_all(&primary_dir, &good_mirror_dir);
    let good_mirror = HttpRepoServer::start(good_mirror_dir);
    let primary_srv = HttpRepoServer::start(primary_dir.clone());
    let bootstrap = w.path("root.1.json");
    let bootstrap = bootstrap.to_str().unwrap();

    ok(&w.kl_raw(&[
        "--repo",
        &primary_srv.url,
        "--mirror",
        &good_mirror.url,
        "--os-version",
        DEFAULT_OS,
        "--os-build",
        DEFAULT_BUILD,
        "--arch",
        DEFAULT_ARCH,
        "--root-bootstrap",
        bootstrap,
        "add",
        "foo",
    ]));
    assert!(
        good_mirror
            .recorded_paths()
            .iter()
            .any(|p| p.starts_with("/v2/blobs/sha512/")),
        "mirror should have served the package blob"
    );
    assert!(
        primary_srv.recorded_paths().iter().all(|p| {
            p.ends_with("/root.2.json")
                || p.ends_with("/timestamp.json")
                || p.ends_with("/timestamp.json.sig")
        }),
        "primary should only serve root/timestamp metadata when mirror is healthy: {:?}",
        primary_srv.recorded_paths()
    );
    ok(&w.kl_raw(&["verify"]));

    let down_mirror = HttpRepoServer::start_error();
    let redirect_mirror = HttpRepoServer::start_redirect();
    let bad_chunk_mirror_dir = w.path("mirror-bad-chunk");
    copy_dir_all(&primary_dir, &bad_chunk_mirror_dir);
    let bad_blob = bad_chunk_mirror_dir
        .join("v2/blobs/sha512")
        .join(&big_entry.blob.sha512);
    let mut bytes = fs::read(&bad_blob).unwrap();
    bytes[usize::try_from(kido_trust::CHUNK_SIZE).unwrap() + 17] ^= 0xff;
    fs::write(&bad_blob, bytes).unwrap();
    let bad_chunk_mirror = HttpRepoServer::start(bad_chunk_mirror_dir);

    let out = w.kl_raw(&[
        "--repo",
        &primary_srv.url,
        "--mirror",
        &down_mirror.url,
        "--mirror",
        &redirect_mirror.url,
        "--mirror",
        &bad_chunk_mirror.url,
        "--os-version",
        DEFAULT_OS,
        "--os-build",
        DEFAULT_BUILD,
        "--arch",
        DEFAULT_ARCH,
        "--root-bootstrap",
        bootstrap,
        "add",
        "big",
    ]);
    ok(&out);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("trying next source"), "{stderr}");
    assert!(
        stderr.contains("302"),
        "expected 302 refusal warning: {stderr}"
    );
    assert!(
        stderr.contains("chunk 1 of the blob does not match"),
        "{stderr}"
    );
    assert!(
        primary_srv
            .recorded_paths()
            .iter()
            .any(|p| p.starts_with("/v2/blobs/sha512/"))
    );
    ok(&w.kl_raw(&["verify"]));
}

#[test]
fn zero_trust_mirror_falls_back_on_stale_or_wrong_build_metadata() {
    let w = World::new();
    let primary_dir = w.path("repo");
    w.pack_both();
    w.publish(2, None, "signer");
    let primary_srv = HttpRepoServer::start(primary_dir);
    let bootstrap = w.path("root.1.json");
    let bootstrap = bootstrap.to_str().unwrap();

    // Advance client's seen timestamp version to 2 first.
    ok(&w.kl_raw(&[
        "--repo",
        &primary_srv.url,
        "--os-version",
        DEFAULT_OS,
        "--os-build",
        DEFAULT_BUILD,
        "--arch",
        DEFAULT_ARCH,
        "--root-bootstrap",
        bootstrap,
        "update",
    ]));

    // Primary returns 404 for root.2.json (no root rotation), 503 for timestamp.json so mirrors'
    // timestamps are evaluated directly while primary root check succeeds cleanly!
    let primary_ts_down_dir = w.path("primary-ts-down");
    fs::create_dir_all(primary_ts_down_dir.join("v2")).unwrap();
    let primary_ts_down = HttpRepoServer::start(primary_ts_down_dir);

    let stale_mirror_dir = w.path("mirror-stale");
    w.pack_both_in(&stale_mirror_dir, DEFAULT_OS, DEFAULT_BUILD, "latest");
    w.publish_in(
        &stale_mirror_dir,
        (DEFAULT_OS, DEFAULT_BUILD, "latest"),
        1,
        None,
        "signer",
    );
    let stale_mirror = HttpRepoServer::start(stale_mirror_dir);

    let wrong_build_dir = w.path("mirror-wrong-build");
    w.pack_both_in(&wrong_build_dir, "26.1.1", "24B52", "latest");
    w.publish_in(
        &wrong_build_dir,
        ("26.1.1", "24B52", "latest"),
        9,
        None,
        "signer",
    );
    let evil_dst = wrong_build_dir.join("v2/26/1/1/24B56/latest");
    fs::create_dir_all(&evil_dst).unwrap();
    fs::copy(
        wrong_build_dir.join("v2/26/1/1/24B52/latest/timestamp.json"),
        evil_dst.join("timestamp.json"),
    )
    .unwrap();
    fs::copy(
        wrong_build_dir.join("v2/26/1/1/24B52/latest/timestamp.json.sig"),
        evil_dst.join("timestamp.json.sig"),
    )
    .unwrap();
    let wrong_build_mirror = HttpRepoServer::start(wrong_build_dir);

    let fresh_mirror_dir = w.path("mirror-fresh");
    w.pack_both_in(&fresh_mirror_dir, DEFAULT_OS, DEFAULT_BUILD, "latest");
    w.publish_in(
        &fresh_mirror_dir,
        (DEFAULT_OS, DEFAULT_BUILD, "latest"),
        3,
        None,
        "signer",
    );
    let fresh_mirror = HttpRepoServer::start(fresh_mirror_dir);

    let root = w.path("root");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(
        root.join("etc/kl.conf"),
        format!(
            "repo = {}\nmirror = {}\nmirror = {}\nmirror = {}\nos_version = {DEFAULT_OS}\nos_build = {DEFAULT_BUILD}\narch = {DEFAULT_ARCH}\n",
            primary_ts_down.url, stale_mirror.url, wrong_build_mirror.url, fresh_mirror.url
        ),
    )
    .unwrap();

    let out = w.kl_raw(&["add", "bar"]);
    ok(&out);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("older than version 2"), "{stderr}");
    assert!(
        stderr.contains("24B52/latest, not v2/26/1/1/24B56/latest"),
        "{stderr}"
    );
    assert_eq!(fs::read(root.join("usr/lib/libbar.dylib")).unwrap(), b"bar");
    ok(&w.kl_raw(&["verify"]));

    // Permission tampering detection by `kl verify`.
    fs::set_permissions(
        root.join("usr/lib/libbar.dylib"),
        fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    let verify_bad_mode = w.kl_raw(&["verify"]);
    assert!(!verify_bad_mode.status.success());
    assert!(
        String::from_utf8_lossy(&verify_bad_mode.stdout).contains("usr/lib/libbar.dylib: changed")
    );
}

#[test]
fn list_available_and_bare_search_enumerate_remote_packages() {
    let w = World::new();
    w.pack_both();
    w.publish(1, None, "signer");

    let bare_search = w.kl(&["search"]);
    ok(&bare_search);
    let bare_out = String::from_utf8(bare_search.stdout).unwrap();
    assert!(bare_out.contains("foo 1.0: the foo library"), "{bare_out}");
    assert!(
        bare_out.contains("bar 2.0: bar, which needs foo"),
        "{bare_out}"
    );

    let filtered_search = w.kl(&["search", "bar"]);
    ok(&filtered_search);
    let filtered_out = String::from_utf8(filtered_search.stdout).unwrap();
    assert!(
        filtered_out.contains("bar 2.0: bar, which needs foo"),
        "{filtered_out}"
    );
    assert!(!filtered_out.contains("foo 1.0"), "{filtered_out}");

    let before_list = w.kl(&["list"]);
    ok(&before_list);
    assert_eq!(String::from_utf8(before_list.stdout).unwrap(), "");

    let before_avail = w.kl(&["list", "-a"]);
    ok(&before_avail);
    let before_avail_out = String::from_utf8(before_avail.stdout).unwrap();
    assert!(
        before_avail_out.contains("foo 1.0: the foo library"),
        "{before_avail_out}"
    );
    assert!(
        before_avail_out.contains("bar 2.0: bar, which needs foo"),
        "{before_avail_out}"
    );
    assert!(
        !before_avail_out.contains("[installed]"),
        "{before_avail_out}"
    );

    ok(&w.kl(&["add", "foo"]));

    for flag in ["-a", "--available", "--all"] {
        let after_avail = w.kl(&["list", flag]);
        ok(&after_avail);
        let out = String::from_utf8(after_avail.stdout).unwrap();
        assert!(
            out.contains("foo 1.0 [installed]: the foo library"),
            "flag={flag} out={out}"
        );
        assert!(
            out.contains("bar 2.0: bar, which needs foo"),
            "flag={flag} out={out}"
        );
        assert!(
            !out.contains("bar 2.0 [installed]"),
            "flag={flag} out={out}"
        );
    }

    let after_list = w.kl(&["list"]);
    ok(&after_list);
    assert_eq!(String::from_utf8(after_list.stdout).unwrap(), "foo 1.0\n");
}

#[test]
fn installs_verifies_removes_bin_package_and_refuses_clobbering_base_bin() {
    let w = World::new();
    let from = w.path("tree");
    fs::create_dir_all(from.join("bin")).unwrap();
    fs::create_dir_all(from.join("usr/bin")).unwrap();
    fs::write(from.join("bin/bash"), b"#!/bin/sh\necho bash\n").unwrap();
    fs::set_permissions(from.join("bin/bash"), fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("../../bin/bash", from.join("usr/bin/bash")).unwrap();
    fs::write(from.join("bin/sh"), b"#!/bin/sh\necho clobber\n").unwrap();
    fs::set_permissions(from.join("bin/sh"), fs::Permissions::from_mode(0o755)).unwrap();

    let from_s = from.to_str().unwrap();
    w.repo(&[
        "pack",
        "--arch",
        DEFAULT_ARCH,
        "--from",
        from_s,
        "--name",
        "bash",
        "--version",
        "5.2.37",
        "--license",
        "GPL-3.0-or-later",
        "--summary",
        "GNU Bourne-Again SHell",
        "bin/bash",
        "usr/bin/bash",
    ]);
    w.repo(&[
        "pack",
        "--arch",
        DEFAULT_ARCH,
        "--from",
        from_s,
        "--name",
        "base-sh-clobber",
        "--version",
        "1.0",
        "--license",
        "MIT",
        "--summary",
        "attempts to overwrite unmanaged /bin/sh",
        "bin/sh",
    ]);
    w.publish(1, None, "signer");

    // Pre-populate an unmanaged base-image /bin/sh.
    let root = w.path("root");
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::write(root.join("bin/sh"), b"base-image-sh").unwrap();

    // Installing a package into /bin/bash + /usr/bin/bash succeeds cleanly.
    ok(&w.kl(&["add", "bash"]));
    assert_eq!(
        fs::read(root.join("bin/bash")).unwrap(),
        b"#!/bin/sh\necho bash\n"
    );
    assert_eq!(
        fs::read_link(root.join("usr/bin/bash")).unwrap(),
        Path::new("../../bin/bash")
    );
    let which = w.kl(&["which", "/bin/bash"]);
    ok(&which);
    assert_eq!(
        String::from_utf8(which.stdout).unwrap(),
        "/bin/bash: bash\n"
    );
    ok(&w.kl(&["verify"]));

    // Refuses to overwrite unmanaged base-image /bin/sh.
    let clobber = w.kl(&["add", "base-sh-clobber"]);
    assert!(!clobber.status.success());
    assert_eq!(fs::read(root.join("bin/sh")).unwrap(), b"base-image-sh");

    // Removing bash cleanly deletes both /bin/bash and /usr/bin/bash while preserving /bin/sh.
    ok(&w.kl(&["rm", "bash"]));
    assert!(!root.join("bin/bash").exists());
    assert!(!root.join("usr/bin/bash").exists());
    assert_eq!(fs::read(root.join("bin/sh")).unwrap(), b"base-image-sh");
}
