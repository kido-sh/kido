use crate::db::{read_file_nofollow, write_atomic_mode};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, anyhow, bail, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use kido_trust::{
    PqSignatureAlgorithm, PqSigningKey, PqVerifyingKey, TrustPolicy, base64_decode_strict,
    base64_encode,
};
use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

pub const KEYFILE_SCHEMA: &str = "kido-pq-key-v1";
pub const ENCRYPTION_ARGON2ID_AES256GCM: &str = "argon2id-aes256gcm";
pub const ENCRYPTION_NONE: &str = "none";
pub const KDF_ALGORITHM_ARGON2ID: &str = "argon2id";
pub const KDF_VERSION_V13: u32 = 19;
pub const CIPHER_ALGORITHM_AES256GCM: &str = "aes-256-gcm";

// OWASP strong Argon2id parameters: 64 MiB memory, 3 iterations, 1 lane.
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 65_536;
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 3;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 1;

const MIN_ARGON2_MEMORY_KIB: u32 = 1_024;
const MAX_ARGON2_MEMORY_KIB: u32 = 1_048_576;
const MIN_ARGON2_ITERATIONS: u32 = 1;
const MAX_ARGON2_ITERATIONS: u32 = 64;
const MIN_ARGON2_PARALLELISM: u32 = 1;
const MAX_ARGON2_PARALLELISM: u32 = 16;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const AES_KEY_LEN: usize = 32;
const MAX_KEYFILE_BYTES: u64 = 128 * 1024;
const MAX_PASSPHRASE_FILE_BYTES: u64 = 4096;
const MAX_COMMENT_LEN: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Config {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for Argon2Config {
    fn default() -> Self {
        Self {
            memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
            iterations: DEFAULT_ARGON2_ITERATIONS,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub algorithm: String,
    pub version: u32,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct CipherBlob {
    pub algorithm: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct PqKeyFile {
    pub schema: String,
    pub algorithm: String,
    pub key_id: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    pub encryption: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<KdfParams>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<CipherBlob>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,
}

#[derive(Clone, Copy, Debug)]
pub enum PassphraseSource<'a> {
    Env(&'a str),
    File(&'a Path),
    NoPassphrase,
    Prompt,
}

#[must_use]
pub fn public_key_path(key_path: &Path) -> PathBuf {
    let mut os = key_path.as_os_str().to_os_string();
    os.push(".pub");
    PathBuf::from(os)
}

pub fn validate_key_comment(comment: &str) -> Result<()> {
    ensure!(
        comment.len() <= MAX_COMMENT_LEN && !comment.bytes().any(|b| b < 0x20 || b == 0x7f),
        "invalid key comment"
    );
    Ok(())
}

fn build_aad(
    schema: &str,
    algorithm: &str,
    key_id: &str,
    public_key: &str,
    encryption: &str,
    kdf: &KdfParams,
) -> String {
    format!(
        "{schema}\0{algorithm}\0{key_id}\0{public_key}\0{encryption}\0{}:v={}:m={}:t={}:p={}",
        kdf.algorithm, kdf.version, kdf.memory_kib, kdf.iterations, kdf.parallelism
    )
}

fn derive_key(passphrase: &str, salt: &[u8], cfg: Argon2Config) -> Result<Zeroizing<[u8; AES_KEY_LEN]>> {
    ensure!(
        (MIN_ARGON2_MEMORY_KIB..=MAX_ARGON2_MEMORY_KIB).contains(&cfg.memory_kib),
        "Argon2id memory_kib {} is out of bounds ({MIN_ARGON2_MEMORY_KIB}..={MAX_ARGON2_MEMORY_KIB})",
        cfg.memory_kib
    );
    ensure!(
        (MIN_ARGON2_ITERATIONS..=MAX_ARGON2_ITERATIONS).contains(&cfg.iterations),
        "Argon2id iterations {} is out of bounds ({MIN_ARGON2_ITERATIONS}..={MAX_ARGON2_ITERATIONS})",
        cfg.iterations
    );
    ensure!(
        (MIN_ARGON2_PARALLELISM..=MAX_ARGON2_PARALLELISM).contains(&cfg.parallelism),
        "Argon2id parallelism {} is out of bounds ({MIN_ARGON2_PARALLELISM}..={MAX_ARGON2_PARALLELISM})",
        cfg.parallelism
    );
    let params = Params::new(
        cfg.memory_kib,
        cfg.iterations,
        cfg.parallelism,
        Some(AES_KEY_LEN),
    )
    .map_err(|e| anyhow!("invalid Argon2id parameters: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut derived = Zeroizing::new([0u8; AES_KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, derived.as_mut())
        .map_err(|e| anyhow!("Argon2id key derivation failed: {e}"))?;
    Ok(derived)
}

pub fn seal_signing_key(
    key: &PqSigningKey,
    comment: Option<String>,
    passphrase: Option<&str>,
    cfg: Argon2Config,
) -> Result<Zeroizing<Vec<u8>>> {
    let clean_comment = match comment {
        Some(c) if !c.is_empty() => {
            validate_key_comment(&c)?;
            Some(c)
        }
        _ => None,
    };
    let vk = key.verifying_key();
    let algorithm = vk.algorithm().as_str().to_owned();
    let key_id = vk.key_id();
    let public_key = base64_encode(&vk.to_bytes());
    let sk_bytes = key.to_bytes();

    let mut kf = if let Some(pw) = passphrase {
        ensure!(!pw.is_empty(), "passphrase cannot be empty");
        let mut salt = [0u8; SALT_LEN];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut salt)
            .map_err(|e| anyhow!("failed to generate random salt: {e}"))?;
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|e| anyhow!("failed to generate random nonce: {e}"))?;

        let kdf = KdfParams {
            algorithm: KDF_ALGORITHM_ARGON2ID.to_owned(),
            version: KDF_VERSION_V13,
            memory_kib: cfg.memory_kib,
            iterations: cfg.iterations,
            parallelism: cfg.parallelism,
            salt: base64_encode(&salt),
        };
        let derived = derive_key(pw, &salt, cfg)?;
        let cipher = Aes256Gcm::new_from_slice(derived.as_ref())
            .map_err(|e| anyhow!("initialize AES-256-GCM: {e}"))?;
        let aad = build_aad(
            KEYFILE_SCHEMA,
            &algorithm,
            &key_id,
            &public_key,
            ENCRYPTION_ARGON2ID_AES256GCM,
            &kdf,
        );
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: sk_bytes.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;

        PqKeyFile {
            schema: KEYFILE_SCHEMA.to_owned(),
            algorithm,
            key_id,
            public_key,
            comment: clean_comment,
            encryption: ENCRYPTION_ARGON2ID_AES256GCM.to_owned(),
            kdf: Some(kdf),
            cipher: Some(CipherBlob {
                algorithm: CIPHER_ALGORITHM_AES256GCM.to_owned(),
                nonce: base64_encode(&nonce_bytes),
                ciphertext: base64_encode(&ciphertext),
            }),
            secret_key: None,
        }
    } else {
        let sk_b64 = base64_encode(&sk_bytes);
        PqKeyFile {
            schema: KEYFILE_SCHEMA.to_owned(),
            algorithm,
            key_id,
            public_key,
            comment: clean_comment,
            encryption: ENCRYPTION_NONE.to_owned(),
            kdf: None,
            cipher: None,
            secret_key: Some(sk_b64),
        }
    };

    let mut out = Zeroizing::new(serde_json::to_vec_pretty(&kf)?);
    out.push(b'\n');
    if let Some(sk) = &mut kf.secret_key {
        sk.zeroize();
    }
    Ok(out)
}

fn decrypt_encrypted_key<F>(kf: &PqKeyFile, get_passphrase: F) -> Result<Zeroizing<Vec<u8>>>
where
    F: FnOnce() -> Result<Zeroizing<String>>,
{
    ensure!(
        kf.secret_key.is_none(),
        "encrypted private key must not contain cleartext secret_key"
    );
    let kdf = kf
        .kdf
        .as_ref()
        .ok_or_else(|| anyhow!("encrypted private key missing kdf parameters"))?;
    let cipher_blob = kf
        .cipher
        .as_ref()
        .ok_or_else(|| anyhow!("encrypted private key missing cipher payload"))?;
    ensure!(
        kdf.algorithm == KDF_ALGORITHM_ARGON2ID,
        "unsupported key KDF {:?}",
        kdf.algorithm
    );
    ensure!(
        kdf.version == KDF_VERSION_V13,
        "unsupported Argon2id version {}",
        kdf.version
    );
    ensure!(
        cipher_blob.algorithm == CIPHER_ALGORITHM_AES256GCM,
        "unsupported key cipher {:?}",
        cipher_blob.algorithm
    );
    let salt = base64_decode_strict(&kdf.salt).context("decode KDF salt")?;
    ensure!(
        salt.len() == SALT_LEN,
        "invalid KDF salt length {}",
        salt.len()
    );
    let nonce_vec = base64_decode_strict(&cipher_blob.nonce).context("decode AEAD nonce")?;
    ensure!(
        nonce_vec.len() == NONCE_LEN,
        "invalid AEAD nonce length {}",
        nonce_vec.len()
    );
    let ciphertext =
        base64_decode_strict(&cipher_blob.ciphertext).context("decode AEAD ciphertext")?;

    let passphrase = get_passphrase()?;
    let derived = derive_key(
        passphrase.as_str(),
        &salt,
        Argon2Config {
            memory_kib: kdf.memory_kib,
            iterations: kdf.iterations,
            parallelism: kdf.parallelism,
        },
    )?;
    let aad = build_aad(
        &kf.schema,
        &kf.algorithm,
        &kf.key_id,
        &kf.public_key,
        &kf.encryption,
        kdf,
    );
    let cipher = Aes256Gcm::new_from_slice(derived.as_ref())
        .map_err(|e| anyhow!("initialize AES-256-GCM: {e}"))?;
    let nonce = Nonce::from_slice(&nonce_vec);
    let pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| {
            anyhow!("failed to decrypt private key (wrong passphrase or corrupted key file)")
        })?;
    Ok(Zeroizing::new(pt))
}

pub fn open_signing_key<F>(bytes: &[u8], get_passphrase: F) -> Result<PqSigningKey>
where
    F: FnOnce() -> Result<Zeroizing<String>>,
{
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim_start();
        if trimmed.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
            || trimmed.starts_with("-----BEGIN RSA PRIVATE KEY-----")
            || trimmed.starts_with("-----BEGIN EC PRIVATE KEY-----")
            || trimmed.starts_with("-----BEGIN PRIVATE KEY-----")
            || trimmed.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----")
        {
            return Err(kido_trust::Error::ClassicalAlgorithmRejected {
                algorithm: "openssh-classical-private-key".to_owned(),
            }
            .into());
        }
    }

    let mut kf: PqKeyFile =
        serde_json::from_slice(bytes).context("parse post-quantum private key JSON")?;
    ensure!(
        kf.schema == KEYFILE_SCHEMA,
        "unsupported private key schema {:?}, expected {KEYFILE_SCHEMA:?}",
        kf.schema
    );
    let alg = PqSignatureAlgorithm::parse(&kf.algorithm, TrustPolicy::Cnsa2Max)?;
    let pub_raw = base64_decode_strict(&kf.public_key)
        .context("decode public_key in private key file")?;
    let expected_vk = PqVerifyingKey::from_bytes(alg, &pub_raw)?;
    ensure!(
        kf.key_id == expected_vk.key_id(),
        "private key key_id {} does not match public key digest {}",
        kf.key_id,
        expected_vk.key_id()
    );

    let plaintext: Zeroizing<Vec<u8>> = match kf.encryption.as_str() {
        ENCRYPTION_ARGON2ID_AES256GCM => decrypt_encrypted_key(&kf, get_passphrase)?,
        ENCRYPTION_NONE => {
            ensure!(
                kf.kdf.is_none() && kf.cipher.is_none(),
                "unencrypted private key must not contain kdf or cipher fields"
            );
            let sk_b64 = kf
                .secret_key
                .as_mut()
                .ok_or_else(|| anyhow!("unencrypted private key missing secret_key"))?;
            let decoded = base64_decode_strict(sk_b64).context("decode secret_key")?;
            sk_b64.zeroize();
            Zeroizing::new(decoded)
        }
        other => bail!("unsupported private key encryption mode {other:?}"),
    };

    let signing_key = PqSigningKey::from_bytes(alg, &plaintext)?;
    ensure!(
        signing_key.verifying_key() == expected_vk,
        "decrypted private key does not match public key header"
    );
    Ok(signing_key)
}

pub fn resolve_keygen_passphrase(
    source: PassphraseSource<'_>,
    key_path: &Path,
) -> Result<Option<Zeroizing<String>>> {
    match source {
        PassphraseSource::Env(var) => Ok(Some(read_passphrase_env(var)?)),
        PassphraseSource::File(path) => Ok(Some(read_passphrase_file(path)?)),
        PassphraseSource::NoPassphrase => {
            eprintln!(
                "kl-repo: warning: --no-passphrase specified; writing UNENCRYPTED private key to {} (for automated test fixtures only)",
                key_path.display()
            );
            Ok(None)
        }
        PassphraseSource::Prompt => {
            let p1 = prompt_passphrase(&format!("Enter passphrase for {}: ", key_path.display()))?;
            ensure!(!p1.is_empty(), "passphrase cannot be empty");
            let p2 = prompt_passphrase("Confirm passphrase: ")?;
            ensure!(p1.as_str() == p2.as_str(), "passphrases do not match");
            Ok(Some(p1))
        }
    }
}

pub fn write_keypair_files(
    key_path: &Path,
    key: &PqSigningKey,
    comment: Option<String>,
    passphrase: Option<&str>,
    cfg: Argon2Config,
    force: bool,
) -> Result<PathBuf> {
    let pub_path = public_key_path(key_path);
    if !force {
        ensure!(
            fs::symlink_metadata(key_path).is_err(),
            "key file {} already exists (pass --force to overwrite)",
            key_path.display()
        );
        ensure!(
            fs::symlink_metadata(&pub_path).is_err(),
            "public key file {} already exists (pass --force to overwrite)",
            pub_path.display()
        );
    }
    if let Some(parent) = key_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }

    let pub_line = format!(
        "{}\n",
        key.verifying_key().to_colon_encoded(comment.as_deref())?
    );
    let sealed = seal_signing_key(key, comment, passphrase, cfg)?;
    write_atomic_mode(key_path, &sealed, 0o600)?;
    write_atomic_mode(&pub_path, pub_line.as_bytes(), 0o644)?;
    Ok(pub_path)
}

pub fn load_signing_key_file(
    path: &Path,
    expected_alg: PqSignatureAlgorithm,
    source: PassphraseSource<'_>,
) -> Result<PqSigningKey> {
    let bytes = Zeroizing::new(
        read_file_nofollow(path, MAX_KEYFILE_BYTES)?
            .ok_or_else(|| anyhow!("private key file {} not found", path.display()))?,
    );
    if let Ok(md) = fs::symlink_metadata(path) {
        let mode = md.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            eprintln!(
                "kl-repo: warning: private key {} has permissive mode {:04o} (recommended 0600)",
                path.display(),
                mode
            );
        }
    }
    let key = open_signing_key(&bytes, || match source {
        PassphraseSource::Env(var) => read_passphrase_env(var),
        PassphraseSource::File(p) => read_passphrase_file(p),
        PassphraseSource::NoPassphrase => {
            bail!(
                "private key {} is encrypted; provide --passphrase-env, --passphrase-file, or interactive prompt",
                path.display()
            )
        }
        PassphraseSource::Prompt => {
            prompt_passphrase(&format!("Enter passphrase for {}: ", path.display()))
        }
    })
    .with_context(|| format!("load private key {}", path.display()))?;

    ensure!(
        key.algorithm() == expected_alg,
        "private key {} uses {}, expected {}",
        path.display(),
        key.algorithm(),
        expected_alg
    );
    Ok(key)
}

fn read_passphrase_env(var: &str) -> Result<Zeroizing<String>> {
    ensure!(!var.is_empty(), "--passphrase-env variable name cannot be empty");
    let raw = std::env::var(var)
        .with_context(|| format!("passphrase environment variable {var:?} is not set"))?;
    let val = Zeroizing::new(raw);
    ensure!(
        !val.is_empty(),
        "passphrase environment variable {var:?} is empty"
    );
    Ok(val)
}

fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>> {
    let bytes = Zeroizing::new(
        read_file_nofollow(path, MAX_PASSPHRASE_FILE_BYTES)?
            .ok_or_else(|| anyhow!("passphrase file {} not found", path.display()))?,
    );
    let mut text = Zeroizing::new(
        String::from_utf8(bytes.to_vec())
            .with_context(|| format!("passphrase file {} is not UTF-8", path.display()))?,
    );
    while text.ends_with('\n') || text.ends_with('\r') {
        text.pop();
    }
    ensure!(
        !text.is_empty(),
        "passphrase file {} is empty",
        path.display()
    );
    Ok(text)
}

struct TermiosGuard<F: AsFd> {
    fd: F,
    saved: Termios,
}

impl<F: AsFd> Drop for TermiosGuard<F> {
    fn drop(&mut self) {
        let _ = tcsetattr(&self.fd, OptionalActions::Now, &self.saved);
    }
}

fn prompt_passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    if let Ok(tty) = OpenOptions::new().read(true).write(true).open("/dev/tty")
        && tty.is_terminal()
    {
        return read_hidden_from_tty(tty, prompt);
    }
    let stdin = io::stdin();
    ensure!(
        stdin.is_terminal(),
        "stdin is not a TTY; pass --passphrase-env <VAR> or --passphrase-file <PATH> (or --no-passphrase for test fixtures)"
    );
    let saved = tcgetattr(&stdin).context("read terminal attributes")?;
    let mut noecho = saved.clone();
    noecho.local_modes.remove(LocalModes::ECHO);
    tcsetattr(&stdin, OptionalActions::Now, &noecho).context("disable terminal echo")?;
    let _guard = TermiosGuard { fd: stdin, saved };

    let mut stderr = io::stderr();
    stderr.write_all(prompt.as_bytes())?;
    stderr.flush()?;

    let mut line = Zeroizing::new(String::new());
    io::stdin().read_line(&mut line)?;
    let _ = stderr.write_all(b"\n");
    let _ = stderr.flush();
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

fn read_hidden_from_tty(mut tty: File, prompt: &str) -> Result<Zeroizing<String>> {
    let saved = tcgetattr(&tty).context("read /dev/tty attributes")?;
    let mut noecho = saved.clone();
    noecho.local_modes.remove(LocalModes::ECHO);
    tcsetattr(&tty, OptionalActions::Now, &noecho).context("disable /dev/tty echo")?;
    let tty_for_guard = tty.try_clone().context("clone /dev/tty descriptor")?;
    let _guard = TermiosGuard {
        fd: tty_for_guard,
        saved,
    };

    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;

    let mut line = Zeroizing::new(String::new());
    let mut reader = BufReader::new(&tty);
    reader.read_line(&mut line)?;
    let _ = tty.write_all(b"\n");
    let _ = tty.flush();
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_and_decrypts_slh_dsa_and_ml_dsa_keys_and_rejects_wrong_passphrase_or_tamper() {
        let sk_root = PqSigningKey::generate_slh_dsa_sha2_256s().unwrap();
        let sk_ts = PqSigningKey::generate_ml_dsa_87().unwrap();

        // Use full OWASP default Argon2id parameters (64 MiB, t=3, p=1).
        let cfg = Argon2Config::default();

        for (sk, comment) in [(&sk_root, "offline-root-1"), (&sk_ts, "online-ts-1")] {
            let sealed = seal_signing_key(
                sk,
                Some(comment.to_owned()),
                Some("correct horse battery staple"),
                cfg,
            )
            .unwrap();

            // Verify keyfile does NOT contain plaintext secret_key.
            let text = std::str::from_utf8(&sealed).unwrap();
            assert!(text.contains(ENCRYPTION_ARGON2ID_AES256GCM));
            assert!(!text.contains("secret_key"));

            // Correct passphrase decrypts cleanly and preserves verifying key.
            let restored = open_signing_key(&sealed, || {
                Ok(Zeroizing::new("correct horse battery staple".to_owned()))
            })
            .unwrap();
            assert_eq!(restored.verifying_key(), sk.verifying_key());

            // Wrong passphrase fails closed.
            let err = open_signing_key(&sealed, || {
                Ok(Zeroizing::new("wrong passphrase".to_owned()))
            })
            .unwrap_err();
            assert!(
                err.to_string().contains("wrong passphrase"),
                "unexpected error: {err}"
            );

            // Tampering AAD-bound header field (memory_kib / comment / algorithm) fails GCM auth.
            let mut doc: serde_json::Value = serde_json::from_slice(&sealed).unwrap();
            let orig_iter = doc["kdf"]["iterations"].as_u64().unwrap();
            doc["kdf"]["iterations"] = serde_json::json!(orig_iter + 1);
            let tampered = serde_json::to_vec(&doc).unwrap();
            assert!(
                open_signing_key(&tampered, || {
                    Ok(Zeroizing::new("correct horse battery staple".to_owned()))
                })
                .is_err()
            );
        }
    }

    #[test]
    fn rejects_classical_openssh_private_key_files() {
        let fake_ssh = b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\n";
        let err = open_signing_key(fake_ssh, || Ok(Zeroizing::new("pw".to_owned()))).unwrap_err();
        assert!(
            err.to_string().contains("classical-only algorithm"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn writes_0600_private_key_and_colon_encoded_public_key_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("root-1.key");
        let sk = PqSigningKey::generate_slh_dsa_sha2_256s().unwrap();
        let pub_path = write_keypair_files(
            &key_path,
            &sk,
            Some("cold-root-1".to_owned()),
            Some("vault-passphrase"),
            Argon2Config::default(),
            false,
        )
        .unwrap();
        assert_eq!(pub_path, dir.path().join("root-1.key.pub"));

        let mode = fs::symlink_metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let pub_text = fs::read_to_string(&pub_path).unwrap();
        assert!(pub_text.starts_with("slh-dsa-sha2-256s:"));
        assert!(pub_text.trim_end().ends_with(" cold-root-1"));

        // Overwriting without --force is refused.
        assert!(
            write_keypair_files(
                &key_path,
                &sk,
                None,
                None,
                Argon2Config::default(),
                false
            )
            .is_err()
        );
    }
}
