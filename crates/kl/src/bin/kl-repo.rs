use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Args, Parser, Subcommand};
use goblin::mach::{Mach, MachO, SingleArch};
use kido_trust::{
    CHUNK_SIZE, DEFAULT_CHANNEL, DEFAULT_KL_VERSION, DualBlobRef, DualChunkList, DualHashingReader,
    MAX_ROOT_HOPS, ML_DSA_87_ALG, OsVersion, PQ_ROOT_ENVELOPE_SCHEMA, PQ_ROOT_METADATA_SCHEMA,
    PQ_ROOT_NAMESPACE, PQ_TIMESTAMP_SCHEMA, PqRootEnvelope, PqRootKey, PqRootMetadata,
    PqSignatureAlgorithm, PqSignatureBundle, PqSigningKey, PqTimestamp, RepoTarget,
    SLH_DSA_SHA2_256S_ALG, TrustPolicy, attach_pq_root_signature, base64_decode_strict,
    base64_encode, build_pq_root_envelope, decode_pq_root_envelope,
    parse_and_verify_pq_bootstrap_root, parse_pq_timestamp, sha3_512_hex, sha512_hex,
    verify_pq_root_not_expired, verify_pq_root_update,
};
use kl::db::write_atomic;
use kl::index::{Index, Package};
use kl::keyfile::{
    Argon2Config, PassphraseSource, load_signing_key_file, resolve_keygen_passphrase,
    write_keypair_files,
};
use kl::manifest::{
    FileEntry, Kind, MANIFEST_PATH, Manifest, check_name, check_path, resolve_link,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

#[derive(Parser)]
#[command(
    name = "kl-repo",
    version,
    about = "Build and sign a post-quantum kl v2 repository"
)]
struct Cli {
    #[arg(long, global = true)]
    repo: Option<PathBuf>,
    #[arg(long, global = true, default_value = DEFAULT_KL_VERSION)]
    kl_version: String,
    #[arg(long, global = true)]
    os_version: Option<String>,
    #[arg(long, global = true)]
    os_build: Option<String>,
    #[arg(long, global = true, default_value = DEFAULT_CHANNEL)]
    channel: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone, Debug)]
struct PassphraseFlags {
    #[arg(
        long,
        conflicts_with = "passphrase_file",
        help = "Read key passphrase from environment variable"
    )]
    passphrase_env: Option<String>,
    #[arg(
        long,
        conflicts_with = "passphrase_env",
        help = "Read key passphrase from file"
    )]
    passphrase_file: Option<PathBuf>,
}

impl PassphraseFlags {
    fn as_source(&self) -> PassphraseSource<'_> {
        if let Some(var) = &self.passphrase_env {
            PassphraseSource::Env(var)
        } else if let Some(path) = &self.passphrase_file {
            PassphraseSource::File(path)
        } else {
            PassphraseSource::Prompt
        }
    }
}

#[derive(Args)]
struct KeygenCli {
    #[arg(
        long,
        help = "Post-quantum signature algorithm: slh-dsa-sha2-256s or ml-dsa-87"
    )]
    alg: String,
    #[arg(short = 'o', long = "output", help = "Output private key path")]
    output: PathBuf,
    #[arg(long, help = "Optional key label metadata")]
    comment: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["passphrase_file", "no_passphrase"],
        help = "Read encryption passphrase from environment variable"
    )]
    passphrase_env: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["passphrase_env", "no_passphrase"],
        help = "Read encryption passphrase from file"
    )]
    passphrase_file: Option<PathBuf>,
    #[arg(
        long,
        conflicts_with_all = ["passphrase_env", "passphrase_file"],
        help = "Write unencrypted private key (for automated test fixtures only)"
    )]
    no_passphrase: bool,
    #[arg(long, help = "Overwrite existing key files if present")]
    force: bool,
}

#[derive(Subcommand)]
enum Cmd {
    Keygen(KeygenCli),
    Pack {
        #[arg(long)]
        arch: String,
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        license: String,
        #[arg(long, default_value = "")]
        summary: String,
        #[arg(long = "depend")]
        depends: Vec<String>,
        #[arg(required = true)]
        paths: Vec<String>,
    },
    Index {
        #[arg(long)]
        arch: String,
        #[arg(long)]
        version: u64,
    },
    Timestamp {
        #[arg(long)]
        version: u64,
        #[arg(long, default_value_t = 7)]
        days: i64,
        #[arg(long)]
        expires: Option<String>,
    },
    Sign {
        #[arg(long = "key", required = true)]
        keys: Vec<PathBuf>,
        #[arg(long)]
        arch: Option<String>,
        #[command(flatten)]
        passphrase: PassphraseFlags,
    },
    RootInit(RootInitCli),
    RootRotate(RootRotateCli),
    RootExportPayload {
        #[arg(long)]
        root: PathBuf,
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
    },
    RootSignPayload {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        payload: PathBuf,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        #[command(flatten)]
        passphrase: PassphraseFlags,
    },
    RootAttachSig {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        sig: PathBuf,
        #[arg(long)]
        prev: Option<PathBuf>,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    RootVerify {
        #[arg(required = true)]
        roots: Vec<PathBuf>,
        #[arg(long)]
        timestamp: Option<PathBuf>,
        #[arg(long)]
        timestamp_sig: Option<PathBuf>,
        #[arg(long)]
        now: Option<String>,
    },
}

#[derive(Args)]
struct RootInitCli {
    #[arg(long, default_value_t = 365)]
    expires_days: i64,
    #[arg(long)]
    expires: Option<String>,
    #[arg(long, default_value_t = 1)]
    root_threshold: u32,
    #[arg(long = "root-key", required = true)]
    root_keys: Vec<String>,
    #[arg(long, default_value_t = 1)]
    timestamp_threshold: u32,
    #[arg(long = "timestamp-key", required = true)]
    timestamp_keys: Vec<String>,
    #[arg(long = "sign-key")]
    sign_keys: Vec<PathBuf>,
    #[command(flatten)]
    passphrase: PassphraseFlags,
    #[arg(short = 'o', long = "output")]
    output: PathBuf,
}

#[derive(Args)]
struct RootRotateCli {
    #[arg(long)]
    prev: PathBuf,
    #[arg(long, default_value_t = 365)]
    expires_days: i64,
    #[arg(long)]
    expires: Option<String>,
    #[arg(long)]
    root_threshold: Option<u32>,
    #[arg(long = "root-key")]
    root_keys: Vec<String>,
    #[arg(long)]
    timestamp_threshold: Option<u32>,
    #[arg(long = "timestamp-key")]
    timestamp_keys: Vec<String>,
    #[arg(long = "sign-key")]
    sign_keys: Vec<PathBuf>,
    #[command(flatten)]
    passphrase: PassphraseFlags,
    #[arg(short = 'o', long = "output")]
    output: PathBuf,
}

struct PackArgs<'a> {
    arch: &'a str,
    from: &'a Path,
    name: &'a str,
    version: &'a str,
    license: &'a str,
    summary: &'a str,
    depends: &'a [String],
    paths: &'a [String],
}

fn require_repo_target(cli: &Cli) -> Result<(&Path, RepoTarget)> {
    let repo = cli
        .repo
        .as_deref()
        .ok_or_else(|| anyhow!("--repo is required"))?;
    let os_version = cli
        .os_version
        .as_deref()
        .ok_or_else(|| anyhow!("--os-version is required"))?;
    let os_build = cli
        .os_build
        .as_deref()
        .ok_or_else(|| anyhow!("--os-build is required"))?;
    let target = RepoTarget::new(
        &cli.kl_version,
        OsVersion::parse(os_version)?,
        os_build,
        &cli.channel,
    )?;
    Ok((repo, target))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match &cli.cmd {
        Cmd::Keygen(args) => keygen(args),
        Cmd::Pack {
            arch,
            from,
            name,
            version,
            license,
            summary,
            depends,
            paths,
        } => {
            let (repo, target) = require_repo_target(&cli)?;
            pack(
                repo,
                &target,
                &PackArgs {
                    arch,
                    from,
                    name,
                    version,
                    license,
                    summary,
                    depends,
                    paths,
                },
            )
        }
        Cmd::Index { arch, version } => {
            let (repo, target) = require_repo_target(&cli)?;
            index(repo, &target, arch, *version)
        }
        Cmd::Timestamp {
            version,
            days,
            expires,
        } => {
            let (repo, target) = require_repo_target(&cli)?;
            timestamp(repo, &target, *version, *days, expires.as_deref())
        }
        Cmd::Sign {
            keys,
            arch,
            passphrase,
        } => {
            let (repo, target) = require_repo_target(&cli)?;
            sign(repo, &target, keys, arch.as_deref(), passphrase.as_source())
        }
        Cmd::RootInit(args) => root_init(&cli.kl_version, args),
        Cmd::RootRotate(args) => root_rotate(args),
        Cmd::RootExportPayload { root, output } => root_export_payload(root, output),
        Cmd::RootSignPayload {
            key,
            payload,
            output,
            passphrase,
        } => root_sign_payload(key, payload, output.as_deref(), passphrase.as_source()),
        Cmd::RootAttachSig {
            root,
            sig,
            prev,
            output,
        } => root_attach_sig(root, sig, prev.as_deref(), output.as_deref()),
        Cmd::RootVerify {
            roots,
            timestamp,
            timestamp_sig,
            now,
        } => root_verify(
            &cli,
            roots,
            timestamp.as_deref(),
            timestamp_sig.as_deref(),
            now.as_deref(),
        ),
    }
}

fn keygen(a: &KeygenCli) -> Result<()> {
    let alg = PqSignatureAlgorithm::parse(a.alg.trim(), TrustPolicy::Cnsa2Max)?;
    let source = if let Some(var) = &a.passphrase_env {
        PassphraseSource::Env(var)
    } else if let Some(path) = &a.passphrase_file {
        PassphraseSource::File(path)
    } else if a.no_passphrase {
        PassphraseSource::NoPassphrase
    } else {
        PassphraseSource::Prompt
    };

    let passphrase = resolve_keygen_passphrase(source, &a.output)?;
    let signing_key = match alg {
        PqSignatureAlgorithm::SlhDsaSha2_256s => PqSigningKey::generate_slh_dsa_sha2_256s()?,
        PqSignatureAlgorithm::MlDsa87 => PqSigningKey::generate_ml_dsa_87()?,
    };
    let pub_path = write_keypair_files(
        &a.output,
        &signing_key,
        a.comment.clone(),
        passphrase.as_deref().map(String::as_str),
        Argon2Config::default(),
        a.force,
    )?;
    let protection = if passphrase.is_some() {
        "encrypted with Argon2id + AES-256-GCM"
    } else {
        "UNENCRYPTED"
    };
    println!(
        "generated {alg} keypair: {} (0600, {protection}) and {}",
        a.output.display(),
        pub_path.display()
    );
    println!("key_id: {}", signing_key.key_id());
    Ok(())
}

fn write_blob_dedup(blobs_dir: &Path, blob_ref: &DualBlobRef, bytes: &[u8]) -> Result<()> {
    blob_ref.validate()?;
    let path = blobs_dir.join(&blob_ref.sha512);
    match fs::symlink_metadata(&path) {
        Ok(md) => {
            ensure!(
                md.is_file(),
                "existing blob path {} is not a regular file",
                path.display()
            );
            verify_blob_on_disk(&path, blob_ref)
                .with_context(|| format!("existing blob {} is corrupt", path.display()))?;
            return Ok(());
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    write_atomic(&path, bytes)
}

fn verify_blob_on_disk(path: &Path, blob_ref: &DualBlobRef) -> Result<()> {
    blob_ref.validate()?;
    let md = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    ensure!(md.is_file(), "{} is not a regular file", path.display());
    ensure!(
        md.len() == blob_ref.size,
        "{} size {} does not match expected {}",
        path.display(),
        md.len(),
        blob_ref.size
    );
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    DualHashingReader::new(file, blob_ref.size)
        .finish(blob_ref)
        .with_context(|| format!("verify {}", path.display()))?;
    Ok(())
}

fn pack(repo: &Path, target: &RepoTarget, a: &PackArgs<'_>) -> Result<()> {
    kl::check_arch(a.arch)?;
    check_name(a.name)?;
    let mut files = BTreeMap::new();
    for p in a.paths {
        collect(a.from, p.trim_matches('/'), &mut files)?;
    }
    let mut provides = BTreeSet::new();
    let mut needs = BTreeSet::new();
    for f in files.values().filter(|f| f.kind == Kind::File) {
        scan(&a.from.join(&f.path), &mut provides, &mut needs)?;
    }
    let provides: Vec<String> = provides.into_iter().map(|p| format!("dylib:{p}")).collect();
    let mut depends: BTreeSet<String> = needs
        .into_iter()
        .map(|p| format!("dylib:{p}"))
        .filter(|d| !provides.contains(d))
        .collect();
    depends.extend(a.depends.iter().cloned());
    let manifest = Manifest {
        name: a.name.to_owned(),
        version: a.version.to_owned(),
        arch: a.arch.to_owned(),
        license: a.license.to_owned(),
        summary: a.summary.to_owned(),
        provides,
        depends: depends.into_iter().collect(),
        files: files.into_values().collect(),
    };
    manifest.validate(a.name, a.version, a.arch)?;
    let blob = archive(a.from, &manifest)?;
    let blob_ref = DualBlobRef::of(&blob);
    let blobs = repo.join(target.pq_blobs_prefix()?);
    fs::create_dir_all(&blobs)?;
    write_blob_dedup(&blobs, &blob_ref, &blob)?;
    let chunks = if blob.len() as u64 > CHUNK_SIZE {
        let list = serde_json::to_vec(&DualChunkList::of(&blob, CHUNK_SIZE))?;
        let list_ref = DualBlobRef::of(&list);
        write_blob_dedup(&blobs, &list_ref, &list)?;
        Some(list_ref)
    } else {
        None
    };
    let file_list: Vec<String> = manifest
        .files
        .iter()
        .filter(|f| f.kind != Kind::Dir)
        .map(|f| f.path.clone())
        .collect();
    let package = Package {
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        summary: manifest.summary.clone(),
        license: manifest.license.clone(),
        installed_size: manifest.file_bytes()?,
        chunks,
        provides: manifest.provides.clone(),
        depends: manifest.depends.clone(),
        files: file_list,
        blob: blob_ref,
    };
    let dir = repo
        .join(target.metadata_prefix()?)
        .join(a.arch)
        .join("packages.d");
    fs::create_dir_all(&dir)?;
    write_atomic(
        &dir.join(format!("{}.json", a.name)),
        &serde_json::to_vec_pretty(&package)?,
    )?;
    println!(
        "{} {}: {} bytes, sha512 {}, sha3-512 {}",
        package.name, package.version, package.blob.size, package.blob.sha512, package.blob.sha3_512
    );
    Ok(())
}

fn no_symlink_ancestors(root: &Path, rel: &str) -> Result<()> {
    let Some(parent) = Path::new(rel).parent() else {
        return Ok(());
    };
    let mut cur = root.to_path_buf();
    for c in parent.components() {
        cur.push(c);
        let md = fs::symlink_metadata(&cur)
            .with_context(|| format!("stat ancestor {}", cur.display()))?;
        ensure!(
            md.is_dir(),
            "ancestor {} is not a real directory (symlinks are not allowed)",
            cur.display()
        );
    }
    Ok(())
}

fn collect(from: &Path, rel: &str, out: &mut BTreeMap<String, FileEntry>) -> Result<()> {
    check_path(rel)?;
    no_symlink_ancestors(from, rel)?;
    let path = from.join(rel);
    let md = fs::symlink_metadata(&path).with_context(|| format!("read {}", path.display()))?;
    let mode = md.permissions().mode() & 0o775;
    let entry = |kind, size, sha512, sha3_512, target| FileEntry {
        path: rel.to_owned(),
        kind,
        mode,
        size,
        sha512,
        sha3_512,
        target,
    };
    if md.file_type().is_symlink() {
        let target = fs::read_link(&path)?
            .to_str()
            .ok_or_else(|| anyhow!("{rel}: target is not UTF-8"))?
            .to_owned();
        resolve_link(rel, &target)?;
        out.insert(
            rel.to_owned(),
            entry(Kind::Symlink, None, None, None, Some(target)),
        );
    } else if md.is_dir() {
        out.insert(rel.to_owned(), entry(Kind::Dir, None, None, None, None));
        let mut names = fs::read_dir(&path)?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<Result<Vec<_>, _>>()?;
        names.sort();
        for n in names {
            let n = n
                .to_str()
                .ok_or_else(|| anyhow!("{rel}: a name is not UTF-8"))?;
            collect(from, &format!("{rel}/{n}"), out)?;
        }
    } else if md.is_file() {
        let bytes = fs::read(&path)?;
        out.insert(
            rel.to_owned(),
            entry(
                Kind::File,
                Some(bytes.len() as u64),
                Some(sha512_hex(&bytes)),
                Some(sha3_512_hex(&bytes)),
                None,
            ),
        );
    } else {
        bail!("{rel} is not a file, a directory or a symlink");
    }
    Ok(())
}

fn scan(path: &Path, provides: &mut BTreeSet<String>, needs: &mut BTreeSet<String>) -> Result<()> {
    let bytes = fs::read(path)?;
    let Ok(mach) = Mach::parse(&bytes) else {
        return Ok(());
    };
    match mach {
        Mach::Binary(m) => record(&m, provides, needs),
        Mach::Fat(fat) => {
            for i in 0..fat.narches {
                if let Ok(SingleArch::MachO(m)) = fat.get(i) {
                    record(&m, provides, needs);
                }
            }
        }
    }
    Ok(())
}

fn record(m: &MachO<'_>, provides: &mut BTreeSet<String>, needs: &mut BTreeSet<String>) {
    if let Some(name) = m.name {
        provides.insert(name.to_owned());
    }
    for lib in m.libs.iter().filter(|l| **l != "self") {
        needs.insert((*lib).to_owned());
    }
}

fn archive(from: &Path, manifest: &Manifest) -> Result<Vec<u8>> {
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 22)?;
    {
        let mut tar = tar::Builder::new(&mut encoder);
        let json = serde_json::to_vec_pretty(manifest)?;
        tar.append_data(
            &mut header(tar::EntryType::Regular, 0o644, json.len() as u64),
            MANIFEST_PATH,
            json.as_slice(),
        )?;
        for f in &manifest.files {
            match f.kind {
                Kind::Dir => tar.append_data(
                    &mut header(tar::EntryType::Directory, f.mode, 0),
                    &f.path,
                    std::io::empty(),
                )?,
                Kind::File => {
                    let bytes = fs::read(from.join(&f.path))?;
                    ensure!(
                        Some(sha512_hex(&bytes)) == f.sha512
                            && Some(sha3_512_hex(&bytes)) == f.sha3_512,
                        "{} changed while it was being packed",
                        f.path
                    );
                    tar.append_data(
                        &mut header(tar::EntryType::Regular, f.mode, bytes.len() as u64),
                        &f.path,
                        bytes.as_slice(),
                    )?;
                }
                Kind::Symlink => tar.append_link(
                    &mut header(tar::EntryType::Symlink, f.mode, 0),
                    &f.path,
                    f.target.as_deref().unwrap_or_default(),
                )?,
            }
        }
        tar.finish()?;
    }
    Ok(encoder.finish()?)
}

fn header(kind: tar::EntryType, mode: u32, size: u64) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(kind);
    h.set_mode(mode);
    h.set_size(size);
    h.set_mtime(0);
    h.set_uid(0);
    h.set_gid(0);
    h
}

fn load_existing_index(repo: &Path, target: &RepoTarget, arch: &str) -> Result<Option<Index>> {
    let target_dir = repo.join(target.metadata_prefix()?);
    let arch_dir = target_dir.join(arch);
    let prev_ref: Option<DualBlobRef> = match fs::read(arch_dir.join("CURRENT")) {
        Ok(b) => Some(DualBlobRef::parse_json(&b).context("read CURRENT")?),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            match fs::read(target_dir.join("timestamp.json")) {
                Ok(b) => {
                    let ts = parse_pq_timestamp(&b).context("read existing timestamp.json")?;
                    ensure!(
                        ts.target == *target,
                        "existing timestamp.json is for {}, not {target}",
                        ts.target
                    );
                    ts.indexes.get(arch).cloned()
                }
                Err(e) if e.kind() == ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            }
        }
        Err(e) => return Err(e.into()),
    };

    let Some(blob_ref) = prev_ref else {
        return Ok(None);
    };
    blob_ref.validate()?;
    let index_path = arch_dir.join(format!("index.{}.json", blob_ref.sha512));
    let bytes =
        fs::read(&index_path).with_context(|| format!("read existing {}", index_path.display()))?;
    blob_ref
        .check(&bytes)
        .with_context(|| format!("verify existing {}", index_path.display()))?;
    let parsed = Index::parse(&bytes, target, arch)
        .with_context(|| format!("parse existing {}", index_path.display()))?;
    Ok(Some(parsed))
}

fn index(repo: &Path, target: &RepoTarget, arch: &str, version: u64) -> Result<()> {
    kl::check_arch(arch)?;
    ensure!(version >= 1, "index version must be at least 1");
    let dir = repo.join(target.metadata_prefix()?).join(arch);
    let mut by_name: BTreeMap<String, Package> = BTreeMap::new();

    if let Some(prev) = load_existing_index(repo, target, arch)? {
        for p in prev.packages {
            by_name.insert(p.name.clone(), p);
        }
    }

    let pkg_dir = dir.join("packages.d");
    match fs::read_dir(&pkg_dir) {
        Ok(entries) => {
            for entry in entries {
                let path = entry?.path();
                if path.extension().is_some_and(|e| e == "json") {
                    let raw = fs::read(&path)?;
                    kido_trust::reject_classical_digest_json(&raw)?;
                    let pkg: Package = serde_json::from_slice(&raw)
                        .with_context(|| format!("read {}", path.display()))?;
                    check_name(&pkg.name)?;
                    by_name.insert(pkg.name.clone(), pkg);
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    ensure!(!by_name.is_empty(), "no packages; run kl-repo pack first");

    let blobs_dir = repo.join(target.pq_blobs_prefix()?);
    for pkg in by_name.values() {
        pkg.blob
            .validate()
            .with_context(|| format!("{} has invalid blob digest", pkg.name))?;
        let blob_path = blobs_dir.join(&pkg.blob.sha512);
        verify_blob_on_disk(&blob_path, &pkg.blob)
            .with_context(|| format!("verify blob for {}", pkg.name))?;
        if let Some(chunks) = &pkg.chunks {
            chunks
                .validate()
                .with_context(|| format!("{} has invalid chunk list digest", pkg.name))?;
            let chunk_path = blobs_dir.join(&chunks.sha512);
            verify_blob_on_disk(&chunk_path, chunks)
                .with_context(|| format!("verify chunk list for {}", pkg.name))?;
        }
    }

    let packages: Vec<Package> = by_name.into_values().collect();
    let bytes = serde_json::to_vec_pretty(&Index {
        version,
        target: target.clone(),
        arch: arch.to_owned(),
        packages,
    })?;
    Index::parse(&bytes, target, arch)?;
    let blob = DualBlobRef::of(&bytes);
    fs::create_dir_all(&dir)?;
    write_atomic(&dir.join(format!("index.{}.json", blob.sha512)), &bytes)?;
    write_atomic(&dir.join("CURRENT"), &serde_json::to_vec(&blob)?)?;
    println!(
        "{target} {arch} index version {version}: sha512 {}",
        blob.sha512
    );
    Ok(())
}

fn timestamp(
    repo: &Path,
    target: &RepoTarget,
    version: u64,
    days: i64,
    expires: Option<&str>,
) -> Result<()> {
    ensure!(version >= 1, "timestamp version must be at least 1");
    ensure!(days >= 1, "--days must be at least 1");
    let dir = repo.join(target.metadata_prefix()?);
    let mut indexes = BTreeMap::new();
    for arch in kl::ARCHES {
        let arch_dir = dir.join(arch);
        match fs::read(arch_dir.join("CURRENT")) {
            Ok(b) => {
                let blob_ref = DualBlobRef::parse_json(&b)
                    .with_context(|| format!("parse CURRENT for {arch}"))?;
                let idx_path = arch_dir.join(format!("index.{}.json", blob_ref.sha512));
                let idx_bytes =
                    fs::read(&idx_path).with_context(|| format!("read {}", idx_path.display()))?;
                blob_ref.check(&idx_bytes)?;
                Index::parse(&idx_bytes, target, arch)?;
                indexes.insert((*arch).to_owned(), blob_ref);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    ensure!(!indexes.is_empty(), "no index; run kl-repo index first");
    let expires = match expires {
        Some(e) => {
            OffsetDateTime::parse(e, &Rfc3339).with_context(|| format!("bad --expires {e:?}"))?;
            e.to_owned()
        }
        None => (OffsetDateTime::now_utc() + Duration::days(days)).format(&Rfc3339)?,
    };
    let ts = PqTimestamp {
        schema: PQ_TIMESTAMP_SCHEMA.to_owned(),
        version,
        expires,
        target: target.clone(),
        indexes,
    };
    write_atomic(
        &dir.join("timestamp.json"),
        &serde_json::to_vec_pretty(&ts)?,
    )?;
    println!(
        "{target} timestamp version {version}, expires {}",
        ts.expires
    );
    Ok(())
}

fn sign(
    repo: &Path,
    target: &RepoTarget,
    keys: &[PathBuf],
    arch: Option<&str>,
    passphrase_source: PassphraseSource<'_>,
) -> Result<()> {
    if let Some(a) = arch {
        kl::check_arch(a)?;
    }
    let dir = repo.join(target.metadata_prefix()?);
    let stamp = dir.join("timestamp.json");
    ensure!(stamp.exists(), "no timestamp; run kl-repo timestamp first");
    let stamp_bytes = fs::read(&stamp)?;
    let ts =
        parse_pq_timestamp(&stamp_bytes).with_context(|| format!("parse {}", stamp.display()))?;
    ensure!(
        ts.target == *target,
        "{} is for {}, not {target}",
        stamp.display(),
        ts.target
    );
    if let Some(a) = arch {
        ensure!(
            ts.indexes.contains_key(a),
            "{} has no {a} index",
            stamp.display()
        );
    }

    let mut signatures = Vec::with_capacity(keys.len());
    let mut seen_ids = BTreeSet::new();
    for key_path in keys {
        let sk = load_signing_key_file(key_path, PqSignatureAlgorithm::MlDsa87, passphrase_source)?;
        let key_id = sk.key_id();
        ensure!(
            seen_ids.insert(key_id.clone()),
            "duplicate signing key {} ({key_id})",
            key_path.display()
        );
        let sig = sk.sign(kl::NAMESPACE, &stamp_bytes)?;
        drop(sk);
        signatures.push(sig);
    }

    let bundle = PqSignatureBundle::new(signatures)?;
    let out = bundle.to_json_pretty()?;
    write_atomic(&dir.join("timestamp.json.sig"), &out)
}

fn looks_like_inline_key(spec: &str) -> bool {
    spec.starts_with(&format!("{SLH_DSA_SHA2_256S_ALG}:"))
        || spec.starts_with(&format!("{SLH_DSA_SHA2_256S_ALG} "))
        || spec.starts_with(&format!("{ML_DSA_87_ALG}:"))
        || spec.starts_with(&format!("{ML_DSA_87_ALG} "))
        || spec.starts_with("ssh-")
        || spec.starts_with("ecdsa-")
        || spec.starts_with("ed25519:")
        || spec.starts_with("rsa:")
        || spec.starts_with("-----BEGIN ")
}

fn parse_pq_key_specs(
    specs: &[String],
    required_alg: PqSignatureAlgorithm,
    role: &str,
) -> Result<Vec<PqRootKey>> {
    let mut out = Vec::new();
    for spec in specs {
        let trimmed = spec.trim();
        if looks_like_inline_key(trimmed) {
            let rk = PqRootKey::parse_encoded(trimmed, None, TrustPolicy::Cnsa2Max)?;
            let vk = rk.to_verifying_key(TrustPolicy::Cnsa2Max)?;
            ensure!(
                vk.algorithm() == required_alg,
                "{role} key must use {required_alg}, got {}",
                vk.algorithm()
            );
            out.push(rk);
        } else {
            let text = fs::read_to_string(trimmed)
                .with_context(|| format!("read public key file {trimmed}"))?;
            let mut found = 0usize;
            for line in text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
            {
                let rk = PqRootKey::parse_encoded(line, None, TrustPolicy::Cnsa2Max)
                    .with_context(|| format!("parse public key in {trimmed}"))?;
                let vk = rk.to_verifying_key(TrustPolicy::Cnsa2Max)?;
                ensure!(
                    vk.algorithm() == required_alg,
                    "{role} key in {trimmed} must use {required_alg}, got {}",
                    vk.algorithm()
                );
                out.push(rk);
                found += 1;
            }
            ensure!(found > 0, "public key file {trimmed} contains no keys");
        }
    }
    Ok(out)
}

fn resolve_expires(days: i64, explicit: Option<&str>) -> Result<String> {
    if let Some(e) = explicit {
        OffsetDateTime::parse(e, &Rfc3339).with_context(|| format!("bad --expires {e:?}"))?;
        Ok(e.to_owned())
    } else {
        ensure!(days >= 1, "--expires-days must be at least 1");
        Ok((OffsetDateTime::now_utc() + Duration::days(days)).format(&Rfc3339)?)
    }
}

fn ensure_parent_dir(path: &Path) -> Result<PathBuf> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&parent).with_context(|| format!("create {}", parent.display()))?;
    Ok(parent)
}

fn sign_root_payload_keys<F>(
    sign_keys: &[PathBuf],
    payload_bytes: &[u8],
    passphrase_source: PassphraseSource<'_>,
    is_authorized: F,
    unauth_msg: &str,
) -> Result<Vec<kido_trust::PqSignature>>
where
    F: Fn(&str) -> bool,
{
    let mut seen_signers = BTreeSet::new();
    let mut signatures = Vec::with_capacity(sign_keys.len());
    for key_path in sign_keys {
        let sk = load_signing_key_file(
            key_path,
            PqSignatureAlgorithm::SlhDsaSha2_256s,
            passphrase_source,
        )?;
        let key_id = sk.key_id();
        ensure!(
            is_authorized(&key_id),
            "signing key {} ({key_id}) {unauth_msg}",
            key_path.display()
        );
        ensure!(
            seen_signers.insert(key_id),
            "duplicate signing key {}",
            key_path.display()
        );
        let sig = sk.sign(PQ_ROOT_NAMESPACE, payload_bytes)?;
        drop(sk);
        signatures.push(sig);
    }
    Ok(signatures)
}

fn root_init(kl_version: &str, a: &RootInitCli) -> Result<()> {
    let root_keys = parse_pq_key_specs(
        &a.root_keys,
        PqSignatureAlgorithm::SlhDsaSha2_256s,
        "offline root",
    )?;
    let operational_keys = parse_pq_key_specs(
        &a.timestamp_keys,
        PqSignatureAlgorithm::MlDsa87,
        "online timestamp",
    )?;
    let expires = resolve_expires(a.expires_days, a.expires.as_deref())?;
    let meta = PqRootMetadata {
        schema: PQ_ROOT_METADATA_SCHEMA.to_owned(),
        kl_version: kl_version.to_owned(),
        version: 1,
        expires,
        root_threshold: a.root_threshold,
        root_keys,
        operational_threshold: a.timestamp_threshold,
        operational_keys,
    };

    let unsigned_bytes = build_pq_root_envelope(&meta, &[])?;
    let (_, payload_bytes, _) = decode_pq_root_envelope(&unsigned_bytes)?;
    let _ = ensure_parent_dir(&a.output)?;
    let allowed_ids: BTreeSet<&str> = meta.root_keys.iter().map(|k| k.id.as_str()).collect();
    let signatures = sign_root_payload_keys(
        &a.sign_keys,
        &payload_bytes,
        a.passphrase.as_source(),
        |id| allowed_ids.contains(id),
        "is not listed in --root-key",
    )?;

    let envelope = PqRootEnvelope {
        schema: PQ_ROOT_ENVELOPE_SCHEMA.to_owned(),
        payload: base64_encode(&payload_bytes),
        signatures,
    };
    let mut out_bytes = serde_json::to_vec_pretty(&envelope)?;
    out_bytes.push(b'\n');

    if envelope.signatures.len() >= a.root_threshold as usize {
        parse_and_verify_pq_bootstrap_root(&out_bytes, kl_version)?;
        write_atomic(&a.output, &out_bytes)?;
        println!(
            "wrote verified PQ root v1 ({}, {}/{} SLH-DSA-SHA2-256s root signatures) to {}",
            meta.kl_version,
            envelope.signatures.len(),
            meta.root_threshold,
            a.output.display()
        );
    } else {
        write_atomic(&a.output, &out_bytes)?;
        println!(
            "wrote partially signed PQ root v1 ({}, {}/{} root signatures) to {}; use root-export-payload, root-sign-payload, and root-attach-sig to complete signing",
            meta.kl_version,
            envelope.signatures.len(),
            meta.root_threshold,
            a.output.display()
        );
    }
    Ok(())
}

fn root_rotate(a: &RootRotateCli) -> Result<()> {
    let prev_bytes =
        fs::read(&a.prev).with_context(|| format!("read previous root {}", a.prev.display()))?;
    let (_, _, prev_meta_raw) = decode_pq_root_envelope(&prev_bytes)?;
    let prev = parse_and_verify_pq_bootstrap_root(&prev_bytes, &prev_meta_raw.kl_version)
        .with_context(|| format!("verify previous root {}", a.prev.display()))?;

    let next_version = prev
        .version()
        .checked_add(1)
        .ok_or_else(|| anyhow!("root version overflow"))?;
    let root_keys = if a.root_keys.is_empty() {
        prev.metadata.root_keys.clone()
    } else {
        parse_pq_key_specs(
            &a.root_keys,
            PqSignatureAlgorithm::SlhDsaSha2_256s,
            "offline root",
        )?
    };
    let operational_keys = if a.timestamp_keys.is_empty() {
        prev.metadata.operational_keys.clone()
    } else {
        parse_pq_key_specs(
            &a.timestamp_keys,
            PqSignatureAlgorithm::MlDsa87,
            "online timestamp",
        )?
    };
    let root_threshold = a.root_threshold.unwrap_or(prev.metadata.root_threshold);
    let operational_threshold = a
        .timestamp_threshold
        .unwrap_or(prev.metadata.operational_threshold);
    let expires = resolve_expires(a.expires_days, a.expires.as_deref())?;

    let next_meta = PqRootMetadata {
        schema: PQ_ROOT_METADATA_SCHEMA.to_owned(),
        kl_version: prev.kl_version().to_owned(),
        version: next_version,
        expires,
        root_threshold,
        root_keys,
        operational_threshold,
        operational_keys,
    };

    let unsigned_bytes = build_pq_root_envelope(&next_meta, &[])?;
    let (_, payload_bytes, _) = decode_pq_root_envelope(&unsigned_bytes)?;
    let _ = ensure_parent_dir(&a.output)?;
    let next_ids: BTreeSet<&str> = next_meta.root_keys.iter().map(|k| k.id.as_str()).collect();
    let signatures = sign_root_payload_keys(
        &a.sign_keys,
        &payload_bytes,
        a.passphrase.as_source(),
        |id| prev.has_root_key(id) || next_ids.contains(id),
        "is not authorized in previous or new root keys",
    )?;

    let envelope = PqRootEnvelope {
        schema: PQ_ROOT_ENVELOPE_SCHEMA.to_owned(),
        payload: base64_encode(&payload_bytes),
        signatures,
    };
    let mut out_bytes = serde_json::to_vec_pretty(&envelope)?;
    out_bytes.push(b'\n');

    match verify_pq_root_update(&prev, &out_bytes) {
        Ok(verified) => {
            write_atomic(&a.output, &out_bytes)?;
            println!(
                "wrote verified PQ root v{} -> v{} ({}, {} signatures) to {}",
                prev.version(),
                verified.version(),
                verified.kl_version(),
                envelope.signatures.len(),
                a.output.display()
            );
        }
        Err(kido_trust::Error::RootThreshold { role, need, got }) => {
            write_atomic(&a.output, &out_bytes)?;
            println!(
                "wrote partially signed PQ root v{} ({}, missing {role} signatures: {got}/{need}) to {}; use root-export-payload, root-sign-payload, and root-attach-sig to complete signing",
                next_meta.version,
                next_meta.kl_version,
                a.output.display()
            );
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn root_export_payload(root: &Path, output: &Path) -> Result<()> {
    let bytes = fs::read(root).with_context(|| format!("read {}", root.display()))?;
    let (env, _, meta) = decode_pq_root_envelope(&bytes)?;
    let payload_bytes = base64_decode_strict(&env.payload)?;
    let _ = ensure_parent_dir(output)?;
    write_atomic(output, &payload_bytes)?;
    println!(
        "exported PQ root v{} ({}) payload ({} bytes) to {}; sign offline with: kl-repo root-sign-payload --key <root.key> --payload {} -o <sig.json>",
        meta.version,
        meta.kl_version,
        payload_bytes.len(),
        output.display(),
        output.display()
    );
    Ok(())
}

fn root_sign_payload(
    key_path: &Path,
    payload_path: &Path,
    output: Option<&Path>,
    passphrase_source: PassphraseSource<'_>,
) -> Result<()> {
    let payload_bytes =
        fs::read(payload_path).with_context(|| format!("read {}", payload_path.display()))?;
    let sk = load_signing_key_file(
        key_path,
        PqSignatureAlgorithm::SlhDsaSha2_256s,
        passphrase_source,
    )?;
    let sig = sk.sign(PQ_ROOT_NAMESPACE, &payload_bytes)?;
    let key_id = sk.key_id();
    drop(sk);

    let default_out = {
        let mut os = payload_path.as_os_str().to_os_string();
        os.push(".sig");
        PathBuf::from(os)
    };
    let dst = output.unwrap_or(&default_out);
    let _ = ensure_parent_dir(dst)?;
    let out_bytes = sig.to_json_pretty()?;
    write_atomic(dst, &out_bytes)?;
    println!(
        "signed {} with SLH-DSA-SHA2-256s key {key_id} -> {}",
        payload_path.display(),
        dst.display()
    );
    Ok(())
}

fn root_attach_sig(
    root: &Path,
    sig_path: &Path,
    prev_path: Option<&Path>,
    output: Option<&Path>,
) -> Result<()> {
    let root_bytes = fs::read(root).with_context(|| format!("read {}", root.display()))?;
    let sig_bytes = fs::read(sig_path).with_context(|| format!("read {}", sig_path.display()))?;
    let prev = match prev_path {
        Some(p) => {
            let prev_bytes = fs::read(p).with_context(|| format!("read {}", p.display()))?;
            let (_, _, prev_meta) = decode_pq_root_envelope(&prev_bytes)?;
            Some(parse_and_verify_pq_bootstrap_root(
                &prev_bytes,
                &prev_meta.kl_version,
            )?)
        }
        None => None,
    };

    let (updated, key_id, meta) = attach_pq_root_signature(&root_bytes, &sig_bytes, prev.as_ref())?;
    let dst = output.unwrap_or(root);
    let _ = ensure_parent_dir(dst)?;
    write_atomic(dst, &updated)?;
    if let Some(prev_root) = &prev {
        match verify_pq_root_update(prev_root, &updated) {
            Ok(_) => println!(
                "attached signature {key_id} to PQ root v{} (transition v{} -> v{} complete)",
                meta.version,
                prev_root.version(),
                meta.version
            ),
            Err(kido_trust::Error::RootThreshold { role, need, got }) => println!(
                "attached signature {key_id} to PQ root v{} (still needs {role} signatures: {got}/{need})",
                meta.version
            ),
            Err(e) => return Err(e.into()),
        }
    } else {
        println!("attached signature {key_id} to PQ root v{}", meta.version);
    }
    Ok(())
}

fn root_verify(
    cli: &Cli,
    roots: &[PathBuf],
    timestamp_path: Option<&Path>,
    timestamp_sig_path: Option<&Path>,
    now_str: Option<&str>,
) -> Result<()> {
    ensure!(!roots.is_empty(), "at least one root file is required");
    let now = match now_str {
        Some(s) => {
            OffsetDateTime::parse(s, &Rfc3339).with_context(|| format!("bad --now {s:?}"))?
        }
        None => OffsetDateTime::now_utc(),
    };

    let first_bytes =
        fs::read(&roots[0]).with_context(|| format!("read {}", roots[0].display()))?;
    let mut current = parse_and_verify_pq_bootstrap_root(&first_bytes, &cli.kl_version)
        .with_context(|| format!("verify bootstrap PQ root {}", roots[0].display()))?;
    let start_version = current.version();

    let mut hops = 0u64;
    for path in &roots[1..] {
        hops = hops.saturating_add(1);
        ensure!(
            hops <= MAX_ROOT_HOPS,
            "root chain exceeds maximum of {MAX_ROOT_HOPS} hops"
        );
        let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        current = verify_pq_root_update(&current, &bytes)
            .with_context(|| format!("verify PQ root update {}", path.display()))?;
    }

    verify_pq_root_not_expired(&current, now)?;

    if let Some(ts_path) = timestamp_path {
        let sig_path = match timestamp_sig_path {
            Some(p) => p.to_path_buf(),
            None => PathBuf::from(format!("{}.sig", ts_path.display())),
        };
        let ts_bytes = fs::read(ts_path).with_context(|| format!("read {}", ts_path.display()))?;
        let sig_bytes =
            fs::read(&sig_path).with_context(|| format!("read {}", sig_path.display()))?;
        let parsed = parse_pq_timestamp(&ts_bytes)
            .with_context(|| format!("parse {}", ts_path.display()))?;
        let want_target = match (&cli.os_version, &cli.os_build) {
            (Some(v), Some(b)) => {
                RepoTarget::new(&cli.kl_version, OsVersion::parse(v)?, b, &cli.channel)?
            }
            (None, None) => parsed.target.clone(),
            _ => bail!("pass both --os-version and --os-build or neither"),
        };
        let ts = current
            .verify_pq_timestamp(kl::NAMESPACE, &ts_bytes, &sig_bytes, &want_target, now, 1)
            .with_context(|| format!("verify timestamp {}", ts_path.display()))?;
        println!(
            "verified PQ root chain v{start_version} -> v{} ({}, expires {}) and timestamp v{} for {}",
            current.version(),
            current.kl_version(),
            current.metadata.expires,
            ts.version,
            ts.target
        );
    } else {
        println!(
            "verified PQ root chain v{start_version} -> v{} ({}, expires {}, root {}/{}, timestamp {}/{})",
            current.version(),
            current.kl_version(),
            current.metadata.expires,
            current.metadata.root_threshold,
            current.metadata.root_keys.len(),
            current.metadata.operational_threshold,
            current.metadata.operational_keys.len()
        );
    }
    Ok(())
}
