use crate::{
    CHUNK_MAX, CHUNK_MIN, Error, MAX_ROOT_HOPS, RepoTarget, base64_decode_strict, base64_encode,
    check_arch, check_kl_version,
};
use fips204::ml_dsa_87;
use fips204::traits::{
    SerDes as MlDsaSerDes, Signer as MlDsaSigner, Verifier as MlDsaVerifier,
};
use fips205::slh_dsa_sha2_256s;
use fips205::traits::{
    SerDes as SlhDsaSerDes, Signer as SlhDsaSigner, Verifier as SlhDsaVerifier,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use sha3::Sha3_512;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Read};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::{Zeroize, Zeroizing};

pub const SLH_DSA_SHA2_256S_ALG: &str = "slh-dsa-sha2-256s";
pub const ML_DSA_87_ALG: &str = "ml-dsa-87";

pub const SLH_DSA_SHA2_256S_PK_LEN: usize = slh_dsa_sha2_256s::PK_LEN;
pub const SLH_DSA_SHA2_256S_SK_LEN: usize = slh_dsa_sha2_256s::SK_LEN;
pub const SLH_DSA_SHA2_256S_SIG_LEN: usize = slh_dsa_sha2_256s::SIG_LEN;

pub const ML_DSA_87_PK_LEN: usize = ml_dsa_87::PK_LEN;
pub const ML_DSA_87_SK_LEN: usize = ml_dsa_87::SK_LEN;
pub const ML_DSA_87_SIG_LEN: usize = ml_dsa_87::SIG_LEN;

pub const SHA512_PREFIX: &str = "sha512:";
pub const SHA3_512_PREFIX: &str = "sha3-512:";
pub const PQ_SIG_SCHEMA: &str = "kido-pq-sig-v1";
pub const PQ_SIG_BUNDLE_SCHEMA: &str = "kido-pq-sig-bundle-v1";
pub const PQ_TIMESTAMP_SCHEMA: &str = "kido-pq-timestamp-v2";
pub const PQ_ROOT_ENVELOPE_SCHEMA: &str = "kido-pq-root-envelope-v1";
pub const PQ_ROOT_METADATA_SCHEMA: &str = "kido-pq-root-v1";
pub const PQ_ROOT_NAMESPACE: &str = "kido-pq-root-v1";
pub const MAX_PQ_NAMESPACE_LEN: usize = 255;
pub const MAX_PQ_ROOT_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_PQ_SIG_BUNDLE_BYTES: u64 = 1024 * 1024;
pub const MAX_PQ_ROOT_KEYS: usize = 32;
pub const MAX_PQ_ROOT_SIGNATURES: usize = 64;

const MAX_KEY_COMMENT_LEN: usize = 256;
const SSHSIG_PEM_PREFIX: &str = "-----BEGIN SSH SIGNATURE-----";
const LEGACY_ROOT_ENVELOPE_SCHEMA: &str = "kido-kl-root-envelope-v1";
const LEGACY_ROOT_METADATA_SCHEMA: &str = "kido-kl-root-v1";

/// Verification policy controlling whether classical-only primitives are accepted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TrustPolicy {
    /// Strict NIST Category 5 / CNSA 2.0 policy: accepts only FIPS 205
    /// SLH-DSA-SHA2-256s, FIPS 204 ML-DSA-87, and SHA-512 / SHA3-512 digests.
    /// Classical-only algorithms (Ed25519, RSA, ECDSA, SHA-256) are rejected fail-closed.
    #[default]
    Cnsa2Max,
    /// Explicit compatibility mode for legacy v1 Ed25519 / SHA-256 fixtures only.
    LegacyV1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PqSignatureAlgorithm {
    #[serde(rename = "slh-dsa-sha2-256s")]
    SlhDsaSha2_256s,
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
}

impl PqSignatureAlgorithm {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SlhDsaSha2_256s => SLH_DSA_SHA2_256S_ALG,
            Self::MlDsa87 => ML_DSA_87_ALG,
        }
    }

    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::SlhDsaSha2_256s => SLH_DSA_SHA2_256S_PK_LEN,
            Self::MlDsa87 => ML_DSA_87_PK_LEN,
        }
    }

    #[must_use]
    pub const fn secret_key_len(self) -> usize {
        match self {
            Self::SlhDsaSha2_256s => SLH_DSA_SHA2_256S_SK_LEN,
            Self::MlDsa87 => ML_DSA_87_SK_LEN,
        }
    }

    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::SlhDsaSha2_256s => SLH_DSA_SHA2_256S_SIG_LEN,
            Self::MlDsa87 => ML_DSA_87_SIG_LEN,
        }
    }

    #[must_use]
    pub const fn is_hash_based(self) -> bool {
        matches!(self, Self::SlhDsaSha2_256s)
    }

    pub fn parse(name: &str, policy: TrustPolicy) -> Result<Self, Error> {
        match name {
            SLH_DSA_SHA2_256S_ALG => Ok(Self::SlhDsaSha2_256s),
            ML_DSA_87_ALG => Ok(Self::MlDsa87),
            other if is_classical_sig_algorithm(other) => {
                let _ = policy;
                Err(Error::ClassicalAlgorithmRejected {
                    algorithm: other.to_owned(),
                })
            }
            other => Err(Error::BadKey(format!(
                "unsupported signature algorithm {other:?}, expected {SLH_DSA_SHA2_256S_ALG:?} or {ML_DSA_87_ALG:?}"
            ))),
        }
    }
}

impl fmt::Display for PqSignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn is_classical_sig_algorithm(alg: &str) -> bool {
    let lower = alg.to_ascii_lowercase();
    lower == "ed25519"
        || lower == "ed448"
        || lower == "ssh-ed25519"
        || lower == "sshsig-ed25519"
        || lower == "ssh-rsa"
        || lower == "ssh-dss"
        || lower == "dsa"
        || lower == "rsa"
        || lower == "p256"
        || lower == "p384"
        || lower == "secp256r1"
        || lower == "secp384r1"
        || lower.starts_with("rsa-")
        || lower.starts_with("ecdsa")
        || lower.starts_with("sk-ssh-ed25519")
        || lower.starts_with("sk-ecdsa")
}

fn validate_comment(comment: &str) -> Result<(), Error> {
    if comment.len() > MAX_KEY_COMMENT_LEN || comment.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::BadKey("invalid key comment".to_owned()));
    }
    Ok(())
}

pub fn reject_classical_digest_json(bytes: &[u8]) -> Result<(), Error> {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return Ok(());
    };
    scan_value_for_classical_digest(&val, 0)
}

fn scan_value_for_classical_digest(val: &serde_json::Value, depth: usize) -> Result<(), Error> {
    if depth > 32 {
        return Err(Error::Parse("JSON nesting depth exceeds limit".to_owned()));
    }
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if matches!(lower.as_str(), "sha256" | "sha1" | "md5") {
                    return Err(Error::ClassicalAlgorithmRejected { algorithm: lower });
                }
                scan_value_for_classical_digest(v, depth + 1)?;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scan_value_for_classical_digest(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn reject_classical_root_envelope_json(bytes: &[u8]) -> Result<(), Error> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim_start();
        if trimmed.starts_with("-----BEGIN ") {
            return Err(Error::ClassicalAlgorithmRejected {
                algorithm: "sshsig-ed25519".to_owned(),
            });
        }
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return Ok(());
    };
    if let Some(obj) = val.as_object() {
        if let Some(schema) = obj.get("schema").and_then(serde_json::Value::as_str)
            && (schema == LEGACY_ROOT_ENVELOPE_SCHEMA || schema == LEGACY_ROOT_METADATA_SCHEMA)
        {
            return Err(Error::ClassicalAlgorithmRejected {
                algorithm: "ssh-ed25519".to_owned(),
            });
        }
        if let Some(sigs) = obj.get("signatures").and_then(serde_json::Value::as_array) {
            for s in sigs {
                if let Some(sobj) = s.as_object() {
                    if sobj.contains_key("sshsig") {
                        return Err(Error::ClassicalAlgorithmRejected {
                            algorithm: "sshsig-ed25519".to_owned(),
                        });
                    }
                    if let Some(alg) = sobj.get("algorithm").and_then(serde_json::Value::as_str)
                        && is_classical_sig_algorithm(alg)
                    {
                        return Err(Error::ClassicalAlgorithmRejected {
                            algorithm: alg.to_owned(),
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

fn check_512_hex_or_reject_classical(field: &str, value: &str) -> Result<(), Error> {
    if valid_hex_512(value) {
        return Ok(());
    }
    if let Some((prefix, _)) = value.split_once(':') {
        let lower = prefix.to_ascii_lowercase();
        if matches!(lower.as_str(), "sha256" | "sha1" | "md5") {
            return Err(Error::ClassicalAlgorithmRejected { algorithm: lower });
        }
    }
    if value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::ClassicalAlgorithmRejected {
            algorithm: "sha256".to_owned(),
        });
    }
    Err(Error::Parse(format!("bad {field} digest {value:?}")))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestAlgorithm {
    Sha512,
    Sha3_512,
}

impl DigestAlgorithm {
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Sha512 => SHA512_PREFIX,
            Self::Sha3_512 => SHA3_512_PREFIX,
        }
    }
}

#[must_use]
pub fn sha512_hex(bytes: &[u8]) -> String {
    hex::encode(Sha512::digest(bytes))
}

#[must_use]
pub fn sha3_512_hex(bytes: &[u8]) -> String {
    hex::encode(Sha3_512::digest(bytes))
}

#[must_use]
pub fn valid_hex_512(s: &str) -> bool {
    s.len() == 128
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[must_use]
pub fn valid_sha512(s: &str) -> bool {
    valid_hex_512(s)
}

#[must_use]
pub fn valid_sha3_512(s: &str) -> bool {
    valid_hex_512(s)
}

#[inline(never)]
fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqDigest {
    pub algorithm: DigestAlgorithm,
    pub hex: String,
}

impl PqDigest {
    #[must_use]
    pub fn sha512(bytes: &[u8]) -> Self {
        Self {
            algorithm: DigestAlgorithm::Sha512,
            hex: sha512_hex(bytes),
        }
    }

    #[must_use]
    pub fn sha3_512(bytes: &[u8]) -> Self {
        Self {
            algorithm: DigestAlgorithm::Sha3_512,
            hex: sha3_512_hex(bytes),
        }
    }

    pub fn parse(prefixed: &str) -> Result<Self, Error> {
        if let Some(rest) = prefixed.strip_prefix(SHA512_PREFIX) {
            if !valid_sha512(rest) {
                return Err(Error::Parse(format!("bad sha512 digest {prefixed:?}")));
            }
            return Ok(Self {
                algorithm: DigestAlgorithm::Sha512,
                hex: rest.to_owned(),
            });
        }
        if let Some(rest) = prefixed.strip_prefix(SHA3_512_PREFIX) {
            if !valid_sha3_512(rest) {
                return Err(Error::Parse(format!("bad sha3-512 digest {prefixed:?}")));
            }
            return Ok(Self {
                algorithm: DigestAlgorithm::Sha3_512,
                hex: rest.to_owned(),
            });
        }
        if let Some((prefix, _)) = prefixed.split_once(':') {
            let lower = prefix.to_ascii_lowercase();
            if matches!(lower.as_str(), "sha256" | "sha1" | "md5") {
                return Err(Error::ClassicalAlgorithmRejected { algorithm: lower });
            }
        }
        Err(Error::Parse(format!(
            "unsupported digest {prefixed:?}, expected sha512:<hex> or sha3-512:<hex>"
        )))
    }

    #[must_use]
    pub fn to_prefixed(&self) -> String {
        format!("{}{}", self.algorithm.prefix(), self.hex)
    }

    pub fn verify(&self, bytes: &[u8]) -> Result<(), Error> {
        let got = match self.algorithm {
            DigestAlgorithm::Sha512 => sha512_hex(bytes),
            DigestAlgorithm::Sha3_512 => sha3_512_hex(bytes),
        };
        if !ct_eq_str(&got, &self.hex) {
            return Err(Error::Hash {
                want: self.to_prefixed(),
                got: format!("{}{got}", self.algorithm.prefix()),
            });
        }
        Ok(())
    }
}

pub fn verify_pq_digest(prefixed: &str, bytes: &[u8]) -> Result<(), Error> {
    let parsed = PqDigest::parse(prefixed)?;
    parsed.verify(bytes)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PqBlobRef {
    pub digest: String,
    pub size: u64,
}

impl PqBlobRef {
    #[must_use]
    pub fn of_sha512(bytes: &[u8]) -> Self {
        Self {
            digest: PqDigest::sha512(bytes).to_prefixed(),
            size: bytes.len() as u64,
        }
    }

    #[must_use]
    pub fn of_sha3_512(bytes: &[u8]) -> Self {
        Self {
            digest: PqDigest::sha3_512(bytes).to_prefixed(),
            size: bytes.len() as u64,
        }
    }

    pub fn check(&self, bytes: &[u8]) -> Result<(), Error> {
        let parsed = PqDigest::parse(&self.digest)?;
        if bytes.len() as u64 != self.size {
            return Err(Error::Size {
                want: self.size,
                got: bytes.len() as u64,
            });
        }
        parsed.verify(bytes)
    }
}

enum PqHasherState {
    Sha512(Box<Sha512>),
    Sha3_512(Box<Sha3_512>),
}

impl PqHasherState {
    fn new(alg: DigestAlgorithm) -> Self {
        match alg {
            DigestAlgorithm::Sha512 => Self::Sha512(Box::new(Sha512::new())),
            DigestAlgorithm::Sha3_512 => Self::Sha3_512(Box::new(Sha3_512::new())),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha512(h) => h.update(data),
            Self::Sha3_512(h) => h.update(data),
        }
    }

    fn finalize_hex(self) -> (DigestAlgorithm, String) {
        match self {
            Self::Sha512(h) => (DigestAlgorithm::Sha512, hex::encode(h.finalize())),
            Self::Sha3_512(h) => (DigestAlgorithm::Sha3_512, hex::encode(h.finalize())),
        }
    }
}

pub struct PqHashingReader<R> {
    inner: R,
    hasher: PqHasherState,
    count: u64,
    limit: u64,
}

impl<R: Read> PqHashingReader<R> {
    pub fn new(inner: R, algorithm: DigestAlgorithm, limit: u64) -> Self {
        Self {
            inner,
            hasher: PqHasherState::new(algorithm),
            count: 0,
            limit,
        }
    }

    pub fn finish(mut self, want: &PqBlobRef) -> Result<(), Error> {
        let parsed = PqDigest::parse(&want.digest)?;
        if let Err(e) = io::copy(&mut self, &mut io::sink()) {
            if self.count > self.limit {
                return Err(Error::Size {
                    want: want.size,
                    got: self.count,
                });
            }
            return Err(Error::Parse(e.to_string()));
        }
        if self.count != want.size {
            return Err(Error::Size {
                want: want.size,
                got: self.count,
            });
        }
        let (alg, got_hex) = self.hasher.finalize_hex();
        if alg != parsed.algorithm {
            return Err(Error::Parse(format!(
                "digest algorithm mismatch: reader used {:?}, blob expects {:?}",
                alg, parsed.algorithm
            )));
        }
        if !ct_eq_str(&got_hex, &parsed.hex) {
            return Err(Error::Hash {
                want: parsed.to_prefixed(),
                got: format!("{}{got_hex}", alg.prefix()),
            });
        }
        Ok(())
    }
}

impl<R: Read> Read for PqHashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count = self
            .count
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other("blob size overflow"))?;
        if self.count > self.limit {
            return Err(io::Error::other("blob is larger than its index entry"));
        }
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

/// Content-addressed blob reference requiring BOTH SHA-512 and SHA3-512 digests.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DualBlobRef {
    pub sha512: String,
    pub sha3_512: String,
    pub size: u64,
}

impl DualBlobRef {
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self {
            sha512: sha512_hex(bytes),
            sha3_512: sha3_512_hex(bytes),
            size: bytes.len() as u64,
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        check_512_hex_or_reject_classical("sha512", &self.sha512)?;
        check_512_hex_or_reject_classical("sha3_512", &self.sha3_512)?;
        Ok(())
    }

    pub fn parse_json(bytes: &[u8]) -> Result<Self, Error> {
        reject_classical_digest_json(bytes)?;
        let blob: Self = serde_json::from_slice(bytes).map_err(|e| Error::Parse(e.to_string()))?;
        blob.validate()?;
        Ok(blob)
    }

    pub fn check(&self, bytes: &[u8]) -> Result<(), Error> {
        self.validate()?;
        if bytes.len() as u64 != self.size {
            return Err(Error::Size {
                want: self.size,
                got: bytes.len() as u64,
            });
        }
        let got_sha512 = sha512_hex(bytes);
        if !ct_eq_str(&got_sha512, &self.sha512) {
            return Err(Error::Hash {
                want: format!("{SHA512_PREFIX}{}", self.sha512),
                got: format!("{SHA512_PREFIX}{got_sha512}"),
            });
        }
        let got_sha3 = sha3_512_hex(bytes);
        if !ct_eq_str(&got_sha3, &self.sha3_512) {
            return Err(Error::Hash {
                want: format!("{SHA3_512_PREFIX}{}", self.sha3_512),
                got: format!("{SHA3_512_PREFIX}{got_sha3}"),
            });
        }
        Ok(())
    }
}

/// Streaming reader verifying both SHA-512 and SHA3-512 in a single pass.
pub struct DualHashingReader<R> {
    inner: R,
    sha512: Box<Sha512>,
    sha3_512: Box<Sha3_512>,
    count: u64,
    limit: u64,
}

impl<R: Read> DualHashingReader<R> {
    pub fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            sha512: Box::new(Sha512::new()),
            sha3_512: Box::new(Sha3_512::new()),
            count: 0,
            limit,
        }
    }

    pub fn finish(mut self, want: &DualBlobRef) -> Result<(), Error> {
        want.validate()?;
        if let Err(e) = io::copy(&mut self, &mut io::sink()) {
            if self.count > self.limit {
                return Err(Error::Size {
                    want: want.size,
                    got: self.count,
                });
            }
            return Err(Error::Parse(e.to_string()));
        }
        if self.count != want.size {
            return Err(Error::Size {
                want: want.size,
                got: self.count,
            });
        }
        let got_sha512 = hex::encode(self.sha512.finalize());
        if !ct_eq_str(&got_sha512, &want.sha512) {
            return Err(Error::Hash {
                want: format!("{SHA512_PREFIX}{}", want.sha512),
                got: format!("{SHA512_PREFIX}{got_sha512}"),
            });
        }
        let got_sha3 = hex::encode(self.sha3_512.finalize());
        if !ct_eq_str(&got_sha3, &want.sha3_512) {
            return Err(Error::Hash {
                want: format!("{SHA3_512_PREFIX}{}", want.sha3_512),
                got: format!("{SHA3_512_PREFIX}{got_sha3}"),
            });
        }
        Ok(())
    }
}

impl<R: Read> Read for DualHashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count = self
            .count
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other("blob size overflow"))?;
        if self.count > self.limit {
            return Err(io::Error::other("blob is larger than its index entry"));
        }
        self.sha512.update(&buf[..n]);
        self.sha3_512.update(&buf[..n]);
        Ok(n)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DualChunkDigest {
    pub sha512: String,
    pub sha3_512: String,
}

impl DualChunkDigest {
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self {
            sha512: sha512_hex(bytes),
            sha3_512: sha3_512_hex(bytes),
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        check_512_hex_or_reject_classical("chunk sha512", &self.sha512)?;
        check_512_hex_or_reject_classical("chunk sha3_512", &self.sha3_512)?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DualChunkList {
    pub chunk_size: u64,
    pub chunks: Vec<DualChunkDigest>,
}

impl DualChunkList {
    #[must_use]
    pub fn of(bytes: &[u8], chunk_size: u64) -> Self {
        let effective = chunk_size.max(1);
        let size = usize::try_from(effective).unwrap_or(usize::MAX);
        Self {
            chunk_size: effective,
            chunks: bytes.chunks(size).map(DualChunkDigest::of).collect(),
        }
    }

    #[must_use]
    pub fn whole(blob: &DualBlobRef) -> Self {
        Self {
            chunk_size: blob.size.max(1),
            chunks: if blob.size == 0 {
                Vec::new()
            } else {
                vec![DualChunkDigest {
                    sha512: blob.sha512.clone(),
                    sha3_512: blob.sha3_512.clone(),
                }]
            },
        }
    }

    pub fn parse_json(bytes: &[u8]) -> Result<Self, Error> {
        reject_classical_digest_json(bytes)?;
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes)
            && let Some(arr) = val.get("chunks").and_then(serde_json::Value::as_array)
            && arr.iter().any(serde_json::Value::is_string)
        {
            return Err(Error::ClassicalAlgorithmRejected {
                algorithm: "sha256".to_owned(),
            });
        }
        serde_json::from_slice(bytes).map_err(|e| Error::Parse(e.to_string()))
    }

    pub fn validate(&self, blob: &DualBlobRef) -> Result<(), Error> {
        if !(CHUNK_MIN..=CHUNK_MAX).contains(&self.chunk_size) {
            return Err(Error::Parse(format!(
                "chunk size {} is out of range",
                self.chunk_size
            )));
        }
        self.validate_coverage(blob)
    }

    fn validate_coverage(&self, blob: &DualBlobRef) -> Result<(), Error> {
        blob.validate()?;
        if self.chunk_size == 0 || self.chunk_size > CHUNK_MAX {
            return Err(Error::Parse(format!(
                "chunk size {} is out of range",
                self.chunk_size
            )));
        }
        let want = blob.size.div_ceil(self.chunk_size);
        if self.chunks.len() as u64 != want {
            return Err(Error::Parse(format!(
                "{} chunk hashes for {want} chunks",
                self.chunks.len()
            )));
        }
        for c in &self.chunks {
            c.validate()?;
        }
        Ok(())
    }
}

pub struct DualChunkReader<R> {
    inner: R,
    chunks: Vec<DualChunkDigest>,
    chunk_size: u64,
    left: u64,
    next: usize,
    buf: Vec<u8>,
    pos: usize,
    whole_sha512: Box<Sha512>,
    whole_sha3_512: Box<Sha3_512>,
    failed: bool,
}

impl<R: Read> DualChunkReader<R> {
    pub fn new(inner: R, list: DualChunkList, blob: &DualBlobRef) -> Result<Self, Error> {
        list.validate_coverage(blob)?;
        Ok(Self {
            inner,
            chunks: list.chunks,
            chunk_size: list.chunk_size,
            left: blob.size,
            next: 0,
            buf: Vec::new(),
            pos: 0,
            whole_sha512: Box::new(Sha512::new()),
            whole_sha3_512: Box::new(Sha3_512::new()),
            failed: false,
        })
    }

    pub fn finish(mut self, blob: &DualBlobRef) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Parse("chunk verification already failed".to_owned()));
        }
        io::copy(&mut self, &mut io::sink()).map_err(|e| Error::Parse(e.to_string()))?;
        if self.failed || self.left != 0 || self.next != self.chunks.len() {
            return Err(Error::Size {
                want: blob.size,
                got: blob.size.saturating_sub(self.left),
            });
        }
        let got_sha512 = hex::encode(self.whole_sha512.finalize());
        if !ct_eq_str(&got_sha512, &blob.sha512) {
            return Err(Error::Hash {
                want: format!("{SHA512_PREFIX}{}", blob.sha512),
                got: format!("{SHA512_PREFIX}{got_sha512}"),
            });
        }
        let got_sha3 = hex::encode(self.whole_sha3_512.finalize());
        if !ct_eq_str(&got_sha3, &blob.sha3_512) {
            return Err(Error::Hash {
                want: format!("{SHA3_512_PREFIX}{}", blob.sha3_512),
                got: format!("{SHA3_512_PREFIX}{got_sha3}"),
            });
        }
        Ok(())
    }

    fn fail<T>(&mut self, err: io::Error) -> io::Result<T> {
        self.failed = true;
        self.buf.clear();
        self.pos = 0;
        Err(err)
    }

    fn fill(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("chunk reader already failed"));
        }
        if self.next == self.chunks.len() {
            if self.left != 0 {
                return self.fail(io::Error::other("chunk list does not cover the blob"));
            }
            let mut extra = [0u8; 1];
            loop {
                match self.inner.read(&mut extra) {
                    Ok(0) => return Ok(()),
                    Ok(_) => {
                        return self
                            .fail(io::Error::other("the blob is longer than its index entry"));
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return self.fail(e),
                }
            }
        }
        let len = usize::try_from(self.chunk_size.min(self.left)).map_err(io::Error::other)?;
        let mut candidate = vec![0u8; len];
        if let Err(e) = self.inner.read_exact(&mut candidate) {
            let err = if e.kind() == io::ErrorKind::UnexpectedEof {
                io::Error::other("the blob is shorter than its index entry")
            } else {
                e
            };
            return self.fail(err);
        }
        let want = &self.chunks[self.next];
        if !ct_eq_str(&sha512_hex(&candidate), &want.sha512)
            || !ct_eq_str(&sha3_512_hex(&candidate), &want.sha3_512)
        {
            return self.fail(io::Error::other(format!(
                "chunk {} of the blob does not match its dual 512-bit digest",
                self.next
            )));
        }
        self.whole_sha512.update(&candidate);
        self.whole_sha3_512.update(&candidate);
        self.left -= len as u64;
        self.next += 1;
        self.buf = candidate;
        self.pos = 0;
        Ok(())
    }
}

impl<R: Read> Read for DualChunkReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::Error::other("chunk reader already failed"));
        }
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
            self.fill()?;
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[must_use]
pub fn pq_key_id(algorithm: PqSignatureAlgorithm, public_key: &[u8]) -> String {
    let mut h = Sha512::new();
    h.update(algorithm.as_str().as_bytes());
    h.update([0u8]);
    h.update(public_key);
    format!("{SHA512_PREFIX}{}", hex::encode(h.finalize()))
}

fn check_namespace(namespace: &str) -> Result<(), Error> {
    if namespace.is_empty() {
        return Err(Error::BadSignature("empty PQ signature namespace".to_owned()));
    }
    if namespace.len() > MAX_PQ_NAMESPACE_LEN {
        return Err(Error::BadSignature(format!(
            "PQ signature namespace length {} exceeds maximum {MAX_PQ_NAMESPACE_LEN}",
            namespace.len()
        )));
    }
    Ok(())
}

#[derive(Clone)]
pub enum PqVerifyingKey {
    SlhDsaSha2_256s(Box<slh_dsa_sha2_256s::PublicKey>),
    MlDsa87(Box<ml_dsa_87::PublicKey>),
}

impl fmt::Debug for PqVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqVerifyingKey")
            .field("algorithm", &self.algorithm())
            .field("key_id", &self.key_id())
            .finish()
    }
}

impl PartialEq for PqVerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm() == other.algorithm() && self.to_bytes() == other.to_bytes()
    }
}

impl Eq for PqVerifyingKey {}

impl PqVerifyingKey {
    pub fn from_bytes(algorithm: PqSignatureAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        match algorithm {
            PqSignatureAlgorithm::SlhDsaSha2_256s => {
                let arr: [u8; SLH_DSA_SHA2_256S_PK_LEN] = bytes.try_into().map_err(|_| {
                    Error::BadKey(format!(
                        "invalid slh-dsa-sha2-256s public key length {}, expected {SLH_DSA_SHA2_256S_PK_LEN}",
                        bytes.len()
                    ))
                })?;
                let pk = slh_dsa_sha2_256s::PublicKey::try_from_bytes(arr)
                    .map_err(|e| Error::BadKey(format!("invalid slh-dsa-sha2-256s key: {e}")))?;
                Ok(Self::SlhDsaSha2_256s(Box::new(pk)))
            }
            PqSignatureAlgorithm::MlDsa87 => {
                let arr: [u8; ML_DSA_87_PK_LEN] = bytes.try_into().map_err(|_| {
                    Error::BadKey(format!(
                        "invalid ml-dsa-87 public key length {}, expected {ML_DSA_87_PK_LEN}",
                        bytes.len()
                    ))
                })?;
                let pk = ml_dsa_87::PublicKey::try_from_bytes(arr)
                    .map_err(|e| Error::BadKey(format!("invalid ml-dsa-87 key: {e}")))?;
                Ok(Self::MlDsa87(Box::new(pk)))
            }
        }
    }

    pub fn parse_encoded_with_comment(
        line: &str,
        policy: TrustPolicy,
    ) -> Result<(Self, Option<String>), Error> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Err(Error::BadKey("empty PQ public key line".to_owned()));
        }
        if trimmed.starts_with("-----BEGIN ") {
            return Err(Error::ClassicalAlgorithmRejected {
                algorithm: "pem-classical".to_owned(),
            });
        }
        let (first, rest) = match trimmed.split_once(char::is_whitespace) {
            Some((head, tail)) => (head, Some(tail.trim_start())),
            None => (trimmed, None),
        };
        let (alg_str, b64, comment_raw) = if let Some((a, b)) = first.split_once(':') {
            (a, b, rest.filter(|s| !s.is_empty()))
        } else {
            let Some(tail) = rest.filter(|s| !s.is_empty()) else {
                // Check classical algorithm name even when payload is absent.
                let _ = PqSignatureAlgorithm::parse(first, policy)?;
                return Err(Error::BadKey(format!(
                    "missing base64 key payload for {first}"
                )));
            };
            match tail.split_once(char::is_whitespace) {
                Some((b, c)) => (first, b, Some(c.trim()).filter(|s| !s.is_empty())),
                None => (first, tail, None),
            }
        };
        let alg = PqSignatureAlgorithm::parse(alg_str, policy)?;
        if b64.is_empty() {
            return Err(Error::BadKey(format!(
                "missing base64 key payload for {alg_str}"
            )));
        }
        let comment = match comment_raw {
            Some(c) => {
                validate_comment(c)?;
                Some(c.to_owned())
            }
            None => None,
        };
        let raw = base64_decode_strict(b64)
            .map_err(|e| Error::BadKey(format!("invalid base64 in {alg_str} public key: {e}")))?;
        Ok((Self::from_bytes(alg, &raw)?, comment))
    }

    pub fn parse_encoded(line: &str, policy: TrustPolicy) -> Result<Self, Error> {
        let (key, _) = Self::parse_encoded_with_comment(line, policy)?;
        Ok(key)
    }

    #[must_use]
    pub fn algorithm(&self) -> PqSignatureAlgorithm {
        match self {
            Self::SlhDsaSha2_256s(_) => PqSignatureAlgorithm::SlhDsaSha2_256s,
            Self::MlDsa87(_) => PqSignatureAlgorithm::MlDsa87,
        }
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::SlhDsaSha2_256s(pk) => pk.clone().into_bytes().to_vec(),
            Self::MlDsa87(pk) => pk.clone().into_bytes().to_vec(),
        }
    }

    #[must_use]
    pub fn to_encoded(&self) -> String {
        format!(
            "{} {}",
            self.algorithm().as_str(),
            base64_encode(&self.to_bytes())
        )
    }

    pub fn to_colon_encoded(&self, comment: Option<&str>) -> Result<String, Error> {
        let base = format!(
            "{}:{}",
            self.algorithm().as_str(),
            base64_encode(&self.to_bytes())
        );
        match comment {
            Some(c) if !c.is_empty() => {
                validate_comment(c)?;
                Ok(format!("{base} {c}"))
            }
            _ => Ok(base),
        }
    }

    #[must_use]
    pub fn key_id(&self) -> String {
        pq_key_id(self.algorithm(), &self.to_bytes())
    }

    pub fn verify_raw(&self, namespace: &str, msg: &[u8], sig_bytes: &[u8]) -> Result<(), Error> {
        check_namespace(namespace)?;
        let ctx = namespace.as_bytes();
        let ok = match self {
            Self::SlhDsaSha2_256s(pk) => {
                let arr: [u8; SLH_DSA_SHA2_256S_SIG_LEN] = sig_bytes.try_into().map_err(|_| {
                    Error::BadSignature(format!(
                        "invalid slh-dsa-sha2-256s signature length {}, expected {SLH_DSA_SHA2_256S_SIG_LEN}",
                        sig_bytes.len()
                    ))
                })?;
                pk.verify(msg, &arr, ctx)
            }
            Self::MlDsa87(pk) => {
                let arr: [u8; ML_DSA_87_SIG_LEN] = sig_bytes.try_into().map_err(|_| {
                    Error::BadSignature(format!(
                        "invalid ml-dsa-87 signature length {}, expected {ML_DSA_87_SIG_LEN}",
                        sig_bytes.len()
                    ))
                })?;
                pk.verify(msg, &arr, ctx)
            }
        };
        if ok {
            Ok(())
        } else {
            Err(Error::Untrusted)
        }
    }

    pub fn verify(&self, namespace: &str, msg: &[u8], sig: &PqSignature) -> Result<(), Error> {
        check_namespace(namespace)?;
        let sig_alg = PqSignatureAlgorithm::parse(&sig.algorithm, TrustPolicy::Cnsa2Max)?;
        if sig_alg != self.algorithm() {
            return Err(Error::BadSignature(format!(
                "signature algorithm {} does not match key algorithm {}",
                sig.algorithm,
                self.algorithm()
            )));
        }
        if sig.namespace != namespace {
            return Err(Error::Untrusted);
        }
        if !ct_eq_str(&sig.key_id, &self.key_id()) {
            return Err(Error::Untrusted);
        }
        let raw = sig.signature_bytes()?;
        self.verify_raw(namespace, msg, &raw)
    }
}

pub enum PqSigningKey {
    SlhDsaSha2_256s(Box<slh_dsa_sha2_256s::PrivateKey>),
    MlDsa87(Box<ml_dsa_87::PrivateKey>),
}

impl fmt::Debug for PqSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqSigningKey")
            .field("algorithm", &self.algorithm())
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

impl PqSigningKey {
    pub fn generate_slh_dsa_sha2_256s() -> Result<Self, Error> {
        let (_pk, sk) = slh_dsa_sha2_256s::try_keygen()
            .map_err(|e| Error::BadKey(format!("slh-dsa-sha2-256s keygen failed: {e}")))?;
        Ok(Self::SlhDsaSha2_256s(Box::new(sk)))
    }

    pub fn generate_ml_dsa_87() -> Result<Self, Error> {
        let (_pk, sk) = ml_dsa_87::try_keygen()
            .map_err(|e| Error::BadKey(format!("ml-dsa-87 keygen failed: {e}")))?;
        Ok(Self::MlDsa87(Box::new(sk)))
    }

    pub fn from_bytes(algorithm: PqSignatureAlgorithm, bytes: &[u8]) -> Result<Self, Error> {
        match algorithm {
            PqSignatureAlgorithm::SlhDsaSha2_256s => {
                let mut arr: [u8; SLH_DSA_SHA2_256S_SK_LEN] = bytes.try_into().map_err(|_| {
                    Error::BadKey(format!(
                        "invalid slh-dsa-sha2-256s secret key length {}, expected {SLH_DSA_SHA2_256S_SK_LEN}",
                        bytes.len()
                    ))
                })?;
                let res = slh_dsa_sha2_256s::PrivateKey::try_from_bytes(arr)
                    .map_err(|e| Error::BadKey(format!("invalid slh-dsa-sha2-256s secret key: {e}")));
                arr.zeroize();
                Ok(Self::SlhDsaSha2_256s(Box::new(res?)))
            }
            PqSignatureAlgorithm::MlDsa87 => {
                let mut arr: [u8; ML_DSA_87_SK_LEN] = bytes.try_into().map_err(|_| {
                    Error::BadKey(format!(
                        "invalid ml-dsa-87 secret key length {}, expected {ML_DSA_87_SK_LEN}",
                        bytes.len()
                    ))
                })?;
                let res = ml_dsa_87::PrivateKey::try_from_bytes(arr)
                    .map_err(|e| Error::BadKey(format!("invalid ml-dsa-87 secret key: {e}")));
                arr.zeroize();
                Ok(Self::MlDsa87(Box::new(res?)))
            }
        }
    }

    #[must_use]
    pub fn algorithm(&self) -> PqSignatureAlgorithm {
        match self {
            Self::SlhDsaSha2_256s(_) => PqSignatureAlgorithm::SlhDsaSha2_256s,
            Self::MlDsa87(_) => PqSignatureAlgorithm::MlDsa87,
        }
    }

    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::SlhDsaSha2_256s(sk) => {
                let arr = Zeroizing::new(sk.clone().into_bytes());
                Zeroizing::new(arr.to_vec())
            }
            Self::MlDsa87(sk) => {
                let arr = Zeroizing::new(sk.clone().into_bytes());
                Zeroizing::new(arr.to_vec())
            }
        }
    }

    #[must_use]
    pub fn verifying_key(&self) -> PqVerifyingKey {
        match self {
            Self::SlhDsaSha2_256s(sk) => {
                PqVerifyingKey::SlhDsaSha2_256s(Box::new(sk.get_public_key()))
            }
            Self::MlDsa87(sk) => PqVerifyingKey::MlDsa87(Box::new(sk.get_public_key())),
        }
    }

    #[must_use]
    pub fn key_id(&self) -> String {
        self.verifying_key().key_id()
    }

    pub fn sign(&self, namespace: &str, msg: &[u8]) -> Result<PqSignature, Error> {
        check_namespace(namespace)?;
        let ctx = namespace.as_bytes();
        let raw_sig = match self {
            Self::SlhDsaSha2_256s(sk) => sk
                .try_sign(msg, ctx, true)
                .map_err(|e| Error::BadSignature(format!("slh-dsa-sha2-256s sign failed: {e}")))?
                .to_vec(),
            Self::MlDsa87(sk) => sk
                .try_sign(msg, ctx)
                .map_err(|e| Error::BadSignature(format!("ml-dsa-87 sign failed: {e}")))?
                .to_vec(),
        };
        Ok(PqSignature {
            schema: PQ_SIG_SCHEMA.to_owned(),
            algorithm: self.algorithm().as_str().to_owned(),
            key_id: self.key_id(),
            namespace: namespace.to_owned(),
            signature: base64_encode(&raw_sig),
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PqSignature {
    pub schema: String,
    pub algorithm: String,
    pub key_id: String,
    pub namespace: String,
    pub signature: String,
}

impl PqSignature {
    pub fn validate(&self, policy: TrustPolicy) -> Result<PqSignatureAlgorithm, Error> {
        if self.schema != PQ_SIG_SCHEMA {
            return Err(Error::BadSignature(format!(
                "unsupported PQ signature schema {:?}, expected {PQ_SIG_SCHEMA:?}",
                self.schema
            )));
        }
        let alg = PqSignatureAlgorithm::parse(&self.algorithm, policy)?;
        check_namespace(&self.namespace)?;
        let _ = PqDigest::parse(&self.key_id)?;
        let raw = self.signature_bytes()?;
        if raw.len() != alg.signature_len() {
            return Err(Error::BadSignature(format!(
                "invalid {} signature length {}, expected {}",
                alg,
                raw.len(),
                alg.signature_len()
            )));
        }
        Ok(alg)
    }

    pub fn parse_json(bytes: &[u8], policy: TrustPolicy) -> Result<Self, Error> {
        if let Ok(text) = std::str::from_utf8(bytes)
            && text.trim_start().starts_with(SSHSIG_PEM_PREFIX)
        {
            return Err(Error::ClassicalAlgorithmRejected {
                algorithm: "sshsig-ed25519".to_owned(),
            });
        }
        let sig: Self = serde_json::from_slice(bytes)
            .map_err(|e| Error::BadSignature(format!("cannot parse PQ signature JSON: {e}")))?;
        let _ = sig.validate(policy)?;
        Ok(sig)
    }

    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(self).map_err(|e| Error::Parse(e.to_string()))
    }

    pub fn to_json_pretty(&self) -> Result<Vec<u8>, Error> {
        let mut out = serde_json::to_vec_pretty(self).map_err(|e| Error::Parse(e.to_string()))?;
        out.push(b'\n');
        Ok(out)
    }

    pub fn signature_bytes(&self) -> Result<Vec<u8>, Error> {
        base64_decode_strict(&self.signature)
            .map_err(|e| Error::BadSignature(format!("invalid base64 signature payload: {e}")))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PqSignatureBundle {
    pub schema: String,
    pub signatures: Vec<PqSignature>,
}

impl PqSignatureBundle {
    pub fn new(signatures: Vec<PqSignature>) -> Result<Self, Error> {
        if signatures.is_empty() {
            return Err(Error::BadSignature(
                "PQ signature bundle cannot be empty".to_owned(),
            ));
        }
        if signatures.len() > MAX_PQ_ROOT_SIGNATURES {
            return Err(Error::BadSignature(format!(
                "too many PQ signatures (max {MAX_PQ_ROOT_SIGNATURES})"
            )));
        }
        for sig in &signatures {
            let _ = sig.validate(TrustPolicy::Cnsa2Max)?;
        }
        Ok(Self {
            schema: PQ_SIG_BUNDLE_SCHEMA.to_owned(),
            signatures,
        })
    }

    pub fn to_json_pretty(&self) -> Result<Vec<u8>, Error> {
        let mut out = serde_json::to_vec_pretty(self).map_err(|e| Error::Parse(e.to_string()))?;
        out.push(b'\n');
        Ok(out)
    }
}

pub fn parse_pq_signatures(bytes: &[u8], policy: TrustPolicy) -> Result<Vec<PqSignature>, Error> {
    if bytes.len() as u64 > MAX_PQ_SIG_BUNDLE_BYTES {
        return Err(Error::BadSignature(format!(
            "PQ signature payload {} bytes exceeds maximum {MAX_PQ_SIG_BUNDLE_BYTES} bytes",
            bytes.len()
        )));
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim_start();
        if trimmed.starts_with(SSHSIG_PEM_PREFIX) || trimmed.starts_with("-----BEGIN ") {
            return Err(Error::ClassicalAlgorithmRejected {
                algorithm: "sshsig-ed25519".to_owned(),
            });
        }
    }
    let val: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| Error::BadSignature(format!("cannot parse PQ signature JSON: {e}")))?;
    let schema = val
        .get("schema")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| Error::BadSignature("missing PQ signature schema".to_owned()))?;
    match schema {
        PQ_SIG_BUNDLE_SCHEMA => {
            let bundle: PqSignatureBundle = serde_json::from_slice(bytes)
                .map_err(|e| Error::BadSignature(format!("cannot parse PQ signature bundle: {e}")))?;
            if bundle.signatures.is_empty() {
                return Err(Error::BadSignature(
                    "PQ signature bundle contains no signatures".to_owned(),
                ));
            }
            if bundle.signatures.len() > MAX_PQ_ROOT_SIGNATURES {
                return Err(Error::BadSignature(format!(
                    "too many PQ signatures (max {MAX_PQ_ROOT_SIGNATURES})"
                )));
            }
            for sig in &bundle.signatures {
                let _ = sig.validate(policy)?;
            }
            Ok(bundle.signatures)
        }
        PQ_SIG_SCHEMA => Ok(vec![PqSignature::parse_json(bytes, policy)?]),
        other => Err(Error::BadSignature(format!(
            "unsupported PQ signature schema {other:?}, expected {PQ_SIG_BUNDLE_SCHEMA:?} or {PQ_SIG_SCHEMA:?}"
        ))),
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PqTimestamp {
    pub schema: String,
    pub version: u64,
    pub expires: String,
    pub target: RepoTarget,
    pub indexes: BTreeMap<String, DualBlobRef>,
}

pub fn parse_pq_timestamp(bytes: &[u8]) -> Result<PqTimestamp, Error> {
    reject_classical_digest_json(bytes)?;
    let ts: PqTimestamp =
        serde_json::from_slice(bytes).map_err(|e| Error::Parse(e.to_string()))?;
    if ts.schema != PQ_TIMESTAMP_SCHEMA {
        return Err(Error::Parse(format!(
            "unsupported PQ timestamp schema {:?}, expected {PQ_TIMESTAMP_SCHEMA:?}",
            ts.schema
        )));
    }
    ts.target.validate()?;
    if ts.version == 0 {
        return Err(Error::Parse(
            "timestamp version must be at least 1".to_owned(),
        ));
    }
    let _ = OffsetDateTime::parse(&ts.expires, &Rfc3339).map_err(|e| Error::Parse(e.to_string()))?;
    for (arch, blob) in &ts.indexes {
        check_arch(arch)?;
        blob.validate()?;
    }
    Ok(ts)
}

pub fn verify_pq_timestamp_body(
    bytes: &[u8],
    want_target: &RepoTarget,
    now: OffsetDateTime,
    seen: u64,
) -> Result<PqTimestamp, Error> {
    let ts = parse_pq_timestamp(bytes)?;
    if ts.target != *want_target {
        return Err(Error::WrongTarget {
            want: Box::new(want_target.clone()),
            got: Box::new(ts.target),
        });
    }
    let expires =
        OffsetDateTime::parse(&ts.expires, &Rfc3339).map_err(|e| Error::Parse(e.to_string()))?;
    if expires <= now {
        return Err(Error::Expired {
            expires: ts.expires,
        });
    }
    if ts.version < seen {
        return Err(Error::Rollback {
            seen,
            got: ts.version,
        });
    }
    Ok(ts)
}

#[derive(Clone, Debug, Default)]
pub struct PqTrustedKeySet {
    keys: BTreeMap<String, PqVerifyingKey>,
}

impl PqTrustedKeySet {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: PqVerifyingKey) -> String {
        let id = key.key_id();
        self.keys.insert(id.clone(), key);
        id
    }

    pub fn parse(text: &str, policy: TrustPolicy) -> Result<Self, Error> {
        let mut set = Self::new();
        for line in text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let key = PqVerifyingKey::parse_encoded(line, policy)?;
            set.insert(key);
        }
        Ok(set)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    #[must_use]
    pub fn get(&self, key_id: &str) -> Option<&PqVerifyingKey> {
        self.keys.get(key_id)
    }

    pub fn verify(
        &self,
        namespace: &str,
        msg: &[u8],
        sig_bytes: &[u8],
        policy: TrustPolicy,
    ) -> Result<String, Error> {
        if self.keys.is_empty() {
            return Err(Error::NoKeys);
        }
        let sig = PqSignature::parse_json(sig_bytes, policy)?;
        self.verify_signature(namespace, msg, &sig)
    }

    pub fn verify_signature(
        &self,
        namespace: &str,
        msg: &[u8],
        sig: &PqSignature,
    ) -> Result<String, Error> {
        if self.keys.is_empty() {
            return Err(Error::NoKeys);
        }
        check_namespace(namespace)?;
        let Some(key) = self.keys.get(&sig.key_id) else {
            return Err(Error::Untrusted);
        };
        key.verify(namespace, msg, sig)?;
        Ok(sig.key_id.clone())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PqRootKey {
    pub id: String,
    pub algorithm: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

impl PqRootKey {
    #[must_use]
    pub fn from_verifying_key(key: &PqVerifyingKey, comment: Option<String>) -> Self {
        Self {
            id: key.key_id(),
            algorithm: key.algorithm().as_str().to_owned(),
            public_key: base64_encode(&key.to_bytes()),
            comment,
        }
    }

    pub fn parse_encoded(
        line: &str,
        comment_override: Option<String>,
        policy: TrustPolicy,
    ) -> Result<Self, Error> {
        let (key, parsed_comment) = PqVerifyingKey::parse_encoded_with_comment(line, policy)?;
        let comment = match comment_override {
            Some(c) if !c.is_empty() => {
                validate_comment(&c)?;
                Some(c)
            }
            Some(_) => None,
            None => parsed_comment,
        };
        Ok(Self::from_verifying_key(&key, comment))
    }

    pub fn to_verifying_key(&self, policy: TrustPolicy) -> Result<PqVerifyingKey, Error> {
        if let Some(c) = &self.comment {
            validate_comment(c)?;
        }
        let alg = PqSignatureAlgorithm::parse(&self.algorithm, policy)?;
        let raw = base64_decode_strict(&self.public_key)
            .map_err(|e| Error::BadKey(format!("invalid base64 key payload: {e}")))?;
        let key = PqVerifyingKey::from_bytes(alg, &raw)?;
        let expected_id = key.key_id();
        if !ct_eq_str(&self.id, &expected_id) {
            return Err(Error::InvalidRoot(format!(
                "PQ key id {} does not match public key digest {expected_id}",
                self.id
            )));
        }
        Ok(key)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PqRootMetadata {
    pub schema: String,
    pub kl_version: String,
    pub version: u64,
    pub expires: String,
    pub root_threshold: u32,
    pub root_keys: Vec<PqRootKey>,
    pub operational_threshold: u32,
    pub operational_keys: Vec<PqRootKey>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PqRootEnvelope {
    pub schema: String,
    pub payload: String,
    pub signatures: Vec<PqSignature>,
}

#[derive(Clone, Debug)]
pub struct VerifiedPqRoot {
    pub metadata: PqRootMetadata,
    pub expires_at: OffsetDateTime,
    pub raw_envelope: Vec<u8>,
    root_keys: PqTrustedKeySet,
    operational_keys: PqTrustedKeySet,
}

impl VerifiedPqRoot {
    #[must_use]
    pub fn version(&self) -> u64 {
        self.metadata.version
    }

    #[must_use]
    pub fn kl_version(&self) -> &str {
        &self.metadata.kl_version
    }

    #[must_use]
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.expires_at <= now
    }

    #[must_use]
    pub fn has_root_key(&self, key_id: &str) -> bool {
        self.root_keys.get(key_id).is_some()
    }

    #[must_use]
    pub fn has_operational_key(&self, key_id: &str) -> bool {
        self.operational_keys.get(key_id).is_some()
    }

    #[must_use]
    pub fn root_keys(&self) -> &PqTrustedKeySet {
        &self.root_keys
    }

    #[must_use]
    pub fn operational_keys(&self) -> &PqTrustedKeySet {
        &self.operational_keys
    }

    pub fn verify_operational_artifact(
        &self,
        namespace: &str,
        payload: &[u8],
        signatures: &[PqSignature],
        now: OffsetDateTime,
    ) -> Result<(), Error> {
        verify_pq_root_not_expired(self, now)?;
        check_namespace(namespace)?;
        let mut verified = BTreeSet::new();
        for sig in signatures {
            let alg = sig.validate(TrustPolicy::Cnsa2Max)?;
            if alg != PqSignatureAlgorithm::MlDsa87 {
                return Err(Error::BadSignature(format!(
                    "operational signature must use {ML_DSA_87_ALG}, got {alg}"
                )));
            }
            if let Ok(key_id) = self.operational_keys.verify_signature(namespace, payload, sig) {
                verified.insert(key_id);
            }
        }
        let got = u32::try_from(verified.len()).unwrap_or(u32::MAX);
        if got < self.metadata.operational_threshold {
            if got == 0 {
                return Err(Error::Untrusted);
            }
            return Err(Error::RootThreshold {
                role: "operational",
                need: self.metadata.operational_threshold,
                got,
            });
        }
        Ok(())
    }

    pub fn verify_pq_timestamp(
        &self,
        namespace: &str,
        bytes: &[u8],
        sig_bytes: &[u8],
        want_target: &RepoTarget,
        now: OffsetDateTime,
        seen: u64,
    ) -> Result<PqTimestamp, Error> {
        want_target.validate()?;
        if want_target.kl_version != self.metadata.kl_version {
            return Err(Error::RootVersionMismatch {
                want: want_target.kl_version.clone(),
                got: self.metadata.kl_version.clone(),
            });
        }
        verify_pq_root_not_expired(self, now)?;
        check_namespace(namespace)?;
        let sigs = parse_pq_signatures(sig_bytes, TrustPolicy::Cnsa2Max)?;
        let mut verified = BTreeSet::new();
        for sig in &sigs {
            let alg = sig.validate(TrustPolicy::Cnsa2Max)?;
            if alg != PqSignatureAlgorithm::MlDsa87 {
                return Err(Error::BadSignature(format!(
                    "timestamp signature must use {ML_DSA_87_ALG}, got {alg}"
                )));
            }
            if let Ok(key_id) = self.operational_keys.verify_signature(namespace, bytes, sig) {
                verified.insert(key_id);
            }
        }
        let got = u32::try_from(verified.len()).unwrap_or(u32::MAX);
        if got < self.metadata.operational_threshold {
            if got == 0 {
                return Err(Error::Untrusted);
            }
            return Err(Error::RootThreshold {
                role: "timestamp",
                need: self.metadata.operational_threshold,
                got,
            });
        }
        verify_pq_timestamp_body(bytes, want_target, now, seen)
    }
}

pub fn build_pq_root_envelope(
    metadata: &PqRootMetadata,
    signers: &[&PqSigningKey],
) -> Result<Vec<u8>, Error> {
    let _ = validate_pq_root_metadata(metadata, None)?;
    if signers.len() > MAX_PQ_ROOT_SIGNATURES {
        return Err(Error::InvalidRoot(format!(
            "too many PQ root signatures (max {MAX_PQ_ROOT_SIGNATURES})"
        )));
    }
    let mut payload_bytes =
        serde_json::to_vec_pretty(metadata).map_err(|e| Error::Parse(e.to_string()))?;
    payload_bytes.push(b'\n');
    let mut signatures = Vec::with_capacity(signers.len());
    for signer in signers {
        if !signer.algorithm().is_hash_based() {
            return Err(Error::InvalidRoot(format!(
                "root-of-trust signer must use hash-based {SLH_DSA_SHA2_256S_ALG}, got {}",
                signer.algorithm()
            )));
        }
        signatures.push(signer.sign(PQ_ROOT_NAMESPACE, &payload_bytes)?);
    }
    let env = PqRootEnvelope {
        schema: PQ_ROOT_ENVELOPE_SCHEMA.to_owned(),
        payload: base64_encode(&payload_bytes),
        signatures,
    };
    let mut out = serde_json::to_vec_pretty(&env).map_err(|e| Error::Parse(e.to_string()))?;
    out.push(b'\n');
    if out.len() as u64 > MAX_PQ_ROOT_BYTES {
        return Err(Error::RootTooLarge {
            limit: MAX_PQ_ROOT_BYTES,
            got: out.len() as u64,
        });
    }
    Ok(out)
}

pub fn decode_pq_root_envelope(
    envelope_bytes: &[u8],
) -> Result<(PqRootEnvelope, Vec<u8>, PqRootMetadata), Error> {
    if envelope_bytes.len() as u64 > MAX_PQ_ROOT_BYTES {
        return Err(Error::RootTooLarge {
            limit: MAX_PQ_ROOT_BYTES,
            got: envelope_bytes.len() as u64,
        });
    }
    reject_classical_root_envelope_json(envelope_bytes)?;
    let env: PqRootEnvelope =
        serde_json::from_slice(envelope_bytes).map_err(|e| Error::Parse(e.to_string()))?;
    if env.schema != PQ_ROOT_ENVELOPE_SCHEMA {
        return Err(Error::InvalidRoot(format!(
            "unsupported PQ root envelope schema {:?}, expected {PQ_ROOT_ENVELOPE_SCHEMA:?}",
            env.schema
        )));
    }
    if env.signatures.len() > MAX_PQ_ROOT_SIGNATURES {
        return Err(Error::InvalidRoot(format!(
            "too many PQ root signatures (max {MAX_PQ_ROOT_SIGNATURES})"
        )));
    }
    let payload_bytes = base64_decode_strict(&env.payload)?;
    if payload_bytes.len() as u64 > MAX_PQ_ROOT_BYTES {
        return Err(Error::RootTooLarge {
            limit: MAX_PQ_ROOT_BYTES,
            got: payload_bytes.len() as u64,
        });
    }
    reject_classical_root_envelope_json(&payload_bytes)?;
    let metadata: PqRootMetadata =
        serde_json::from_slice(&payload_bytes).map_err(|e| Error::Parse(e.to_string()))?;
    let _ = validate_pq_root_metadata(&metadata, None)?;
    Ok((env, payload_bytes, metadata))
}

fn count_valid_pq_root_signatures(
    payload_bytes: &[u8],
    signatures: &[PqSignature],
    trusted: &PqTrustedKeySet,
) -> Result<u32, Error> {
    let mut verified_ids = BTreeSet::new();
    for sig in signatures {
        let alg = sig.validate(TrustPolicy::Cnsa2Max)?;
        if !alg.is_hash_based() {
            return Err(Error::InvalidRoot(format!(
                "root signature must use {SLH_DSA_SHA2_256S_ALG}, got {alg}"
            )));
        }
        if sig.namespace != PQ_ROOT_NAMESPACE {
            continue;
        }
        if let Ok(id) = trusted.verify_signature(PQ_ROOT_NAMESPACE, payload_bytes, sig) {
            verified_ids.insert(id);
        }
    }
    Ok(u32::try_from(verified_ids.len()).unwrap_or(u32::MAX))
}

pub fn parse_and_verify_pq_bootstrap_root(
    envelope_bytes: &[u8],
    expected_kl_version: &str,
) -> Result<VerifiedPqRoot, Error> {
    check_kl_version(expected_kl_version)?;
    let (env, payload_bytes, metadata) = decode_pq_root_envelope(envelope_bytes)?;
    let (expires_at, root_keys, operational_keys) =
        validate_pq_root_metadata(&metadata, Some(expected_kl_version))?;
    let got = count_valid_pq_root_signatures(&payload_bytes, &env.signatures, &root_keys)?;
    if got < metadata.root_threshold {
        return Err(Error::RootThreshold {
            role: "pq bootstrap root",
            need: metadata.root_threshold,
            got,
        });
    }
    Ok(VerifiedPqRoot {
        metadata,
        expires_at,
        raw_envelope: envelope_bytes.to_vec(),
        root_keys,
        operational_keys,
    })
}

pub fn verify_pq_bootstrap_root(
    envelope_bytes: &[u8],
    expected_kl_version: &str,
    now: OffsetDateTime,
) -> Result<VerifiedPqRoot, Error> {
    let verified = parse_and_verify_pq_bootstrap_root(envelope_bytes, expected_kl_version)?;
    verify_pq_root_not_expired(&verified, now)?;
    Ok(verified)
}

pub fn verify_pq_root_update(
    current: &VerifiedPqRoot,
    next_envelope_bytes: &[u8],
) -> Result<VerifiedPqRoot, Error> {
    let (env, payload_bytes, metadata) = decode_pq_root_envelope(next_envelope_bytes)?;
    let (expires_at, next_root_keys, next_op_keys) =
        validate_pq_root_metadata(&metadata, Some(current.kl_version()))?;

    if metadata.version < current.version() {
        return Err(Error::RootRollback {
            seen: current.version(),
            got: metadata.version,
        });
    }
    let want_version = current
        .version()
        .checked_add(1)
        .ok_or_else(|| Error::InvalidRoot("root version overflow".to_owned()))?;
    if metadata.version != want_version {
        return Err(Error::RootVersion {
            want: want_version,
            got: metadata.version,
        });
    }

    let prev_valid =
        count_valid_pq_root_signatures(&payload_bytes, &env.signatures, &current.root_keys)?;
    if prev_valid < current.metadata.root_threshold {
        return Err(Error::RootThreshold {
            role: "previous root",
            need: current.metadata.root_threshold,
            got: prev_valid,
        });
    }

    let next_valid =
        count_valid_pq_root_signatures(&payload_bytes, &env.signatures, &next_root_keys)?;
    if next_valid < metadata.root_threshold {
        return Err(Error::RootThreshold {
            role: "new root",
            need: metadata.root_threshold,
            got: next_valid,
        });
    }

    Ok(VerifiedPqRoot {
        metadata,
        expires_at,
        raw_envelope: next_envelope_bytes.to_vec(),
        root_keys: next_root_keys,
        operational_keys: next_op_keys,
    })
}

pub fn verify_pq_root_not_expired(root: &VerifiedPqRoot, now: OffsetDateTime) -> Result<(), Error> {
    if root.is_expired(now) {
        return Err(Error::RootExpired {
            version: root.metadata.version,
            expires: root.metadata.expires.clone(),
        });
    }
    Ok(())
}

pub fn verify_pq_root_chain<'a>(
    anchor: &VerifiedPqRoot,
    updates: impl IntoIterator<Item = &'a [u8]>,
    now: OffsetDateTime,
) -> Result<VerifiedPqRoot, Error> {
    let mut current = anchor.clone();
    let mut hops = 0u64;
    for next_bytes in updates {
        hops = hops.saturating_add(1);
        if hops > MAX_ROOT_HOPS {
            return Err(Error::RootChainLimit {
                max_hops: MAX_ROOT_HOPS,
            });
        }
        current = verify_pq_root_update(&current, next_bytes)?;
    }
    verify_pq_root_not_expired(&current, now)?;
    Ok(current)
}

pub fn attach_pq_root_signature(
    envelope_bytes: &[u8],
    sig_bytes: &[u8],
    prev: Option<&VerifiedPqRoot>,
) -> Result<(Vec<u8>, String, PqRootMetadata), Error> {
    let (mut env, payload_bytes, metadata) = decode_pq_root_envelope(envelope_bytes)?;
    let (_, next_root_keys, _) = validate_pq_root_metadata(&metadata, None)?;
    let sig = PqSignature::parse_json(sig_bytes, TrustPolicy::Cnsa2Max)?;
    let alg = sig.validate(TrustPolicy::Cnsa2Max)?;
    if !alg.is_hash_based() {
        return Err(Error::BadSignature(format!(
            "root signature must use {SLH_DSA_SHA2_256S_ALG}, got {alg}"
        )));
    }
    if sig.namespace != PQ_ROOT_NAMESPACE {
        return Err(Error::BadSignature(format!(
            "wrong PQ root namespace {:?}, expected {PQ_ROOT_NAMESPACE:?}",
            sig.namespace
        )));
    }

    let verifier_key = if let Some(prev_root) = prev {
        if prev_root.kl_version() != metadata.kl_version {
            return Err(Error::RootVersionMismatch {
                want: prev_root.kl_version().to_owned(),
                got: metadata.kl_version,
            });
        }
        let expected_version = prev_root
            .version()
            .checked_add(1)
            .ok_or_else(|| Error::InvalidRoot("root version overflow".to_owned()))?;
        if metadata.version != expected_version {
            return Err(Error::RootVersion {
                want: expected_version,
                got: metadata.version,
            });
        }
        prev_root
            .root_keys()
            .get(&sig.key_id)
            .or_else(|| next_root_keys.get(&sig.key_id))
            .ok_or(Error::Untrusted)?
    } else {
        next_root_keys.get(&sig.key_id).ok_or(Error::Untrusted)?
    };

    verifier_key.verify(PQ_ROOT_NAMESPACE, &payload_bytes, &sig)?;

    if env.signatures.iter().any(|s| s.key_id == sig.key_id) {
        return Err(Error::InvalidRoot(format!(
            "signature from key {} is already attached",
            sig.key_id
        )));
    }
    if env.signatures.len() >= MAX_PQ_ROOT_SIGNATURES {
        return Err(Error::InvalidRoot(format!(
            "too many PQ root signatures (max {MAX_PQ_ROOT_SIGNATURES})"
        )));
    }
    let key_id = sig.key_id.clone();
    env.signatures.push(sig);
    let mut out = serde_json::to_vec_pretty(&env).map_err(|e| Error::Parse(e.to_string()))?;
    out.push(b'\n');
    if out.len() as u64 > MAX_PQ_ROOT_BYTES {
        return Err(Error::RootTooLarge {
            limit: MAX_PQ_ROOT_BYTES,
            got: out.len() as u64,
        });
    }
    Ok((out, key_id, metadata))
}

fn validate_pq_role_keys(
    role: &'static str,
    threshold: u32,
    keys: &[PqRootKey],
    required_alg: PqSignatureAlgorithm,
) -> Result<PqTrustedKeySet, Error> {
    if keys.is_empty() {
        return Err(Error::InvalidRoot(format!("{role} keys cannot be empty")));
    }
    if keys.len() > MAX_PQ_ROOT_KEYS {
        return Err(Error::InvalidRoot(format!(
            "too many {role} keys (max {MAX_PQ_ROOT_KEYS})"
        )));
    }
    if threshold == 0 || (threshold as usize) > keys.len() {
        return Err(Error::InvalidRoot(format!(
            "invalid {role} threshold {threshold} for {} keys",
            keys.len()
        )));
    }
    let mut set = PqTrustedKeySet::new();
    for rk in keys {
        let vk = rk.to_verifying_key(TrustPolicy::Cnsa2Max)?;
        if vk.algorithm() != required_alg {
            return Err(Error::InvalidRoot(format!(
                "{role} key must use {}, got {}",
                required_alg,
                vk.algorithm()
            )));
        }
        if set.get(&rk.id).is_some() {
            return Err(Error::InvalidRoot(format!(
                "duplicate {role} key id {}",
                rk.id
            )));
        }
        set.insert(vk);
    }
    Ok(set)
}

fn validate_pq_root_metadata(
    metadata: &PqRootMetadata,
    expected_kl_version: Option<&str>,
) -> Result<(OffsetDateTime, PqTrustedKeySet, PqTrustedKeySet), Error> {
    if metadata.schema == LEGACY_ROOT_METADATA_SCHEMA {
        return Err(Error::ClassicalAlgorithmRejected {
            algorithm: "ssh-ed25519".to_owned(),
        });
    }
    if metadata.schema != PQ_ROOT_METADATA_SCHEMA {
        return Err(Error::InvalidRoot(format!(
            "unsupported PQ root metadata schema {:?}, expected {PQ_ROOT_METADATA_SCHEMA:?}",
            metadata.schema
        )));
    }
    check_kl_version(&metadata.kl_version)?;
    if let Some(want) = expected_kl_version
        && metadata.kl_version != want
    {
        return Err(Error::RootVersionMismatch {
            want: want.to_owned(),
            got: metadata.kl_version.clone(),
        });
    }
    if metadata.version == 0 {
        return Err(Error::InvalidRoot(
            "PQ root version must be at least 1".to_owned(),
        ));
    }
    let expires_at = OffsetDateTime::parse(&metadata.expires, &Rfc3339)
        .map_err(|e| Error::Parse(format!("bad PQ root expires timestamp: {e}")))?;
    // Offline roots MUST use stateless hash-based SLH-DSA-SHA2-256s (zero lattice assumption).
    let root_keys = validate_pq_role_keys(
        "pq root",
        metadata.root_threshold,
        &metadata.root_keys,
        PqSignatureAlgorithm::SlhDsaSha2_256s,
    )?;
    // Online timestamp / operational keys MUST use ML-DSA-87.
    let operational_keys = validate_pq_role_keys(
        "pq operational",
        metadata.operational_threshold,
        &metadata.operational_keys,
        PqSignatureAlgorithm::MlDsa87,
    )?;
    Ok((expires_at, root_keys, operational_keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OsVersion;
    #[cfg(feature = "legacy-v1")]
    use crate::{Timestamp, TrustedKeys, verify_timestamp_with_policy};
    #[cfg(feature = "legacy-v1")]
    use std::process::Command;
    use std::time::Instant;
    use time::Duration;

    #[test]
    fn slh_dsa_sha2_256s_root_sign_verify_and_tamper_rejection() {
        let t0 = Instant::now();
        let sk1 = PqSigningKey::generate_slh_dsa_sha2_256s().unwrap();
        let keygen_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let sk2 = PqSigningKey::generate_slh_dsa_sha2_256s().unwrap();
        let pk1 = sk1.verifying_key();
        let pk2 = sk2.verifying_key();

        assert_eq!(pk1.algorithm(), PqSignatureAlgorithm::SlhDsaSha2_256s);
        assert_eq!(pk1.to_bytes().len(), SLH_DSA_SHA2_256S_PK_LEN);
        assert_eq!(sk1.to_bytes().len(), SLH_DSA_SHA2_256S_SK_LEN);

        let payload = b"kido-image-root-manifest-v1";
        let t1 = Instant::now();
        let sig = sk1.sign("root@kido.sh", payload).unwrap();
        let sign_ms = t1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(sig.signature_bytes().unwrap().len(), SLH_DSA_SHA2_256S_SIG_LEN);

        // Round-trip key and signature through encoded/JSON formats.
        let pk_roundtrip =
            PqVerifyingKey::parse_encoded(&pk1.to_encoded(), TrustPolicy::Cnsa2Max).unwrap();
        assert_eq!(pk_roundtrip, pk1);
        let sig_json = sig.to_json().unwrap();
        let sig_parsed = PqSignature::parse_json(&sig_json, TrustPolicy::Cnsa2Max).unwrap();

        let t2 = Instant::now();
        pk_roundtrip
            .verify("root@kido.sh", payload, &sig_parsed)
            .unwrap();
        let verify_ms = t2.elapsed().as_secs_f64() * 1000.0;
        eprintln!(
            "SLH-DSA-SHA2-256s latency: keygen={keygen_ms:.2}ms sign={sign_ms:.2}ms verify={verify_ms:.2}ms (pk={SLH_DSA_SHA2_256S_PK_LEN}B sig={SLH_DSA_SHA2_256S_SIG_LEN}B)"
        );

        // Wrong key rejected.
        assert!(matches!(
            pk2.verify("root@kido.sh", payload, &sig_parsed),
            Err(Error::Untrusted)
        ));
        assert!(matches!(
            pk2.verify_raw("root@kido.sh", payload, &sig_parsed.signature_bytes().unwrap()),
            Err(Error::Untrusted)
        ));

        // Mutated payload rejected.
        let mut mutated = payload.to_vec();
        mutated[0] ^= 0x01;
        assert!(matches!(
            pk1.verify("root@kido.sh", &mutated, &sig_parsed),
            Err(Error::Untrusted)
        ));

        // Wrong namespace rejected.
        assert!(matches!(
            pk1.verify("other@kido.sh", payload, &sig_parsed),
            Err(Error::Untrusted)
        ));

        // Secret key serialization roundtrip.
        let sk_bytes = sk1.to_bytes();
        let sk1_restored =
            PqSigningKey::from_bytes(PqSignatureAlgorithm::SlhDsaSha2_256s, &sk_bytes).unwrap();
        assert_eq!(sk1_restored.verifying_key(), pk1);
    }

    #[test]
    fn ml_dsa_87_operational_sign_verify_and_tamper_rejection() {
        let t0 = Instant::now();
        let sk1 = PqSigningKey::generate_ml_dsa_87().unwrap();
        let keygen_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let sk2 = PqSigningKey::generate_ml_dsa_87().unwrap();
        let pk1 = sk1.verifying_key();
        let pk2 = sk2.verifying_key();

        assert_eq!(pk1.algorithm(), PqSignatureAlgorithm::MlDsa87);
        assert_eq!(pk1.to_bytes().len(), ML_DSA_87_PK_LEN);
        assert_eq!(sk1.to_bytes().len(), ML_DSA_87_SK_LEN);

        let payload = b"kido-snapshot-package-manifest";
        let t1 = Instant::now();
        let sig = sk1.sign("package@kido.sh", payload).unwrap();
        let sign_ms = t1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(sig.signature_bytes().unwrap().len(), ML_DSA_87_SIG_LEN);

        let mut set = PqTrustedKeySet::new();
        let id = set.insert(pk1.clone());
        let sig_json = sig.to_json().unwrap();

        let t2 = Instant::now();
        let verified_id = set
            .verify("package@kido.sh", payload, &sig_json, TrustPolicy::Cnsa2Max)
            .unwrap();
        let verify_ms = t2.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(verified_id, id);
        eprintln!(
            "ML-DSA-87 latency: keygen={keygen_ms:.2}ms sign={sign_ms:.2}ms verify={verify_ms:.2}ms (pk={ML_DSA_87_PK_LEN}B sig={ML_DSA_87_SIG_LEN}B)"
        );

        // Wrong key rejected.
        assert!(matches!(
            pk2.verify("package@kido.sh", payload, &sig),
            Err(Error::Untrusted)
        ));
        assert!(matches!(
            pk2.verify_raw("package@kido.sh", payload, &sig.signature_bytes().unwrap()),
            Err(Error::Untrusted)
        ));

        // Mutated payload rejected.
        let mut mutated = payload.to_vec();
        mutated[5] ^= 0x80;
        assert!(matches!(
            set.verify("package@kido.sh", &mutated, &sig_json, TrustPolicy::Cnsa2Max),
            Err(Error::Untrusted)
        ));

        // Mutated signature bit rejected.
        let mut raw_sig = sig.signature_bytes().unwrap();
        raw_sig[10] ^= 0x01;
        assert!(matches!(
            pk1.verify_raw("package@kido.sh", payload, &raw_sig),
            Err(Error::Untrusted)
        ));

        // Secret key serialization roundtrip.
        let sk_bytes = sk1.to_bytes();
        let sk_restored =
            PqSigningKey::from_bytes(PqSignatureAlgorithm::MlDsa87, &sk_bytes).unwrap();
        assert_eq!(sk_restored.verifying_key(), pk1);
    }

    #[test]
    fn pq_sha512_and_sha3_512_digest_verification_and_sha256_rejection() {
        let data = b"cnsa-2.0-max-artifact-payload";

        let d512 = PqDigest::sha512(data);
        assert!(d512.to_prefixed().starts_with(SHA512_PREFIX));
        assert_eq!(d512.hex.len(), 128);
        verify_pq_digest(&d512.to_prefixed(), data).unwrap();
        assert!(matches!(
            verify_pq_digest(&d512.to_prefixed(), b"tampered"),
            Err(Error::Hash { .. })
        ));

        let d3 = PqDigest::sha3_512(data);
        assert!(d3.to_prefixed().starts_with(SHA3_512_PREFIX));
        assert_eq!(d3.hex.len(), 128);
        verify_pq_digest(&d3.to_prefixed(), data).unwrap();
        assert!(matches!(
            verify_pq_digest(&d3.to_prefixed(), b"tampered"),
            Err(Error::Hash { .. })
        ));

        // Streaming PqHashingReader checks both SHA-512 and SHA3-512 plus size limits.
        let blob512 = PqBlobRef::of_sha512(data);
        blob512.check(data).unwrap();
        PqHashingReader::new(&data[..], DigestAlgorithm::Sha512, blob512.size)
            .finish(&blob512)
            .unwrap();

        let blob3 = PqBlobRef::of_sha3_512(data);
        blob3.check(data).unwrap();
        PqHashingReader::new(&data[..], DigestAlgorithm::Sha3_512, blob3.size)
            .finish(&blob3)
            .unwrap();

        // Classical SHA-256 digest prefix is rejected fail-closed by PQ digest parser.
        let sha256_str = format!("sha256:{}", "a".repeat(64));
        assert!(matches!(
            PqDigest::parse(&sha256_str),
            Err(Error::ClassicalAlgorithmRejected { .. })
        ));
    }

    #[cfg(feature = "legacy-v1")]
    #[test]
    fn cnsa2_max_policy_rejects_classical_ed25519_keys_and_signatures() {
        assert_eq!(TrustPolicy::default(), TrustPolicy::Cnsa2Max);

        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("legacy");
        let ok = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "legacy", "-f"])
            .arg(&key_path)
            .status()
            .unwrap()
            .success();
        assert!(ok);

        let pub_text = std::fs::read_to_string(dir.path().join("legacy.pub")).unwrap();
        let msg_path = dir.path().join("msg");
        let target = RepoTarget::new("v1", OsVersion::parse("26.5").unwrap(), "25F79", "latest")
            .unwrap();
        let now = OffsetDateTime::now_utc();
        let ts = Timestamp {
            version: 1,
            expires: (now + Duration::days(1)).format(&Rfc3339).unwrap(),
            target: target.clone(),
            indexes: BTreeMap::new(),
        };
        let msg = serde_json::to_vec(&ts).unwrap();
        std::fs::write(&msg_path, &msg).unwrap();
        let ok = Command::new("ssh-keygen")
            .args(["-q", "-Y", "sign", "-n", "kl@kido.sh", "-f"])
            .arg(&key_path)
            .arg(&msg_path)
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let sig_pem = std::fs::read(msg_path.with_extension("sig")).unwrap();

        // 1. PqVerifyingKey and PqTrustedKeySet reject ssh-ed25519 keys.
        assert!(matches!(
            PqVerifyingKey::parse_encoded(&pub_text, TrustPolicy::Cnsa2Max),
            Err(Error::ClassicalAlgorithmRejected { .. })
        ));
        assert!(matches!(
            PqTrustedKeySet::parse(&pub_text, TrustPolicy::Cnsa2Max),
            Err(Error::ClassicalAlgorithmRejected { .. })
        ));

        // 2. PqSignature rejects both OpenSSH PEM and JSON ed25519 algorithm tags.
        assert!(matches!(
            PqSignature::parse_json(&sig_pem, TrustPolicy::Cnsa2Max),
            Err(Error::ClassicalAlgorithmRejected { .. })
        ));
        let fake_ed_json = serde_json::json!({
            "schema": PQ_SIG_SCHEMA,
            "algorithm": "ed25519",
            "key_id": format!("{SHA512_PREFIX}{}", "0".repeat(128)),
            "namespace": "kl@kido.sh",
            "signature": base64_encode(&[0u8; 64]),
        });
        assert!(matches!(
            PqSignature::parse_json(
                &serde_json::to_vec(&fake_ed_json).unwrap(),
                TrustPolicy::Cnsa2Max
            ),
            Err(Error::ClassicalAlgorithmRejected { .. })
        ));

        // 3. Legacy TrustedKeys verify_with_policy rejects classical Ed25519 under Cnsa2Max
        //    and accepts only when LegacyV1 is explicitly chosen.
        let legacy_keys = TrustedKeys::parse(&pub_text).unwrap();
        assert!(matches!(
            legacy_keys.verify_with_policy(TrustPolicy::Cnsa2Max, "kl@kido.sh", &msg, &sig_pem),
            Err(Error::ClassicalAlgorithmRejected { .. })
        ));
        assert!(matches!(
            verify_timestamp_with_policy(
                TrustPolicy::Cnsa2Max,
                &legacy_keys,
                "kl@kido.sh",
                &msg,
                &sig_pem,
                &target,
                now,
                0
            ),
            Err(Error::ClassicalAlgorithmRejected { .. })
        ));
        legacy_keys
            .verify_with_policy(TrustPolicy::LegacyV1, "kl@kido.sh", &msg, &sig_pem)
            .unwrap();
        verify_timestamp_with_policy(
            TrustPolicy::LegacyV1,
            &legacy_keys,
            "kl@kido.sh",
            &msg,
            &sig_pem,
            &target,
            now,
            0,
        )
        .unwrap();
    }

    #[test]
    fn pq_root_bundle_enforces_slh_dsa_root_and_delegates_ml_dsa_87_operational() {
        let root_sk = PqSigningKey::generate_slh_dsa_sha2_256s().unwrap();
        let op_sk = PqSigningKey::generate_ml_dsa_87().unwrap();
        let now = OffsetDateTime::now_utc();
        let expires = (now + Duration::days(30)).format(&Rfc3339).unwrap();

        // Attempting to use ML-DSA-87 as an offline root key must be rejected.
        let bad_meta = PqRootMetadata {
            schema: PQ_ROOT_METADATA_SCHEMA.to_owned(),
            kl_version: "v1".to_owned(),
            version: 1,
            expires: expires.clone(),
            root_threshold: 1,
            root_keys: vec![PqRootKey::from_verifying_key(&op_sk.verifying_key(), None)],
            operational_threshold: 1,
            operational_keys: vec![PqRootKey::from_verifying_key(&op_sk.verifying_key(), None)],
        };
        assert!(matches!(
            build_pq_root_envelope(&bad_meta, &[&op_sk]),
            Err(Error::InvalidRoot(_))
        ));

        // Valid SLH-DSA-SHA2-256s root delegating to ML-DSA-87 operational key.
        let meta = PqRootMetadata {
            schema: PQ_ROOT_METADATA_SCHEMA.to_owned(),
            kl_version: "v1".to_owned(),
            version: 1,
            expires,
            root_threshold: 1,
            root_keys: vec![PqRootKey::from_verifying_key(
                &root_sk.verifying_key(),
                Some("offline-root-1".to_owned()),
            )],
            operational_threshold: 1,
            operational_keys: vec![PqRootKey::from_verifying_key(
                &op_sk.verifying_key(),
                Some("release-signer-1".to_owned()),
            )],
        };
        let env_bytes = build_pq_root_envelope(&meta, &[&root_sk]).unwrap();
        let verified_root = verify_pq_bootstrap_root(&env_bytes, "v1", now).unwrap();
        assert_eq!(verified_root.version(), 1);
        assert_eq!(verified_root.root_keys().len(), 1);
        assert_eq!(verified_root.operational_keys().len(), 1);

        let manifest = b"{\"snapshot\":\"sha512:abc\"}";
        let op_sig = op_sk.sign("manifest@kido.sh", manifest).unwrap();
        verified_root
            .verify_operational_artifact("manifest@kido.sh", manifest, &[op_sig], now)
            .unwrap();
    }

    #[test]
    fn dual_512_blob_ref_hashing_reader_and_chunk_reader_verify_both_digests() {
        let chunk_sz = 64 << 10;
        let payload: Vec<u8> = (0..(2 * chunk_sz + 321))
            .map(|i| u8::try_from((i * 31 + 7) % 251).unwrap())
            .collect();
        let blob = DualBlobRef::of(&payload);
        blob.check(&payload).unwrap();
        DualHashingReader::new(payload.as_slice(), blob.size)
            .finish(&blob)
            .unwrap();

        // Tampering sha512 only is caught.
        let mut bad_sha512 = blob.clone();
        bad_sha512.sha512 = "0".repeat(128);
        assert!(matches!(bad_sha512.check(&payload), Err(Error::Hash { .. })));
        assert!(matches!(
            DualHashingReader::new(payload.as_slice(), blob.size).finish(&bad_sha512),
            Err(Error::Hash { .. })
        ));

        // Tampering sha3_512 only is caught.
        let mut bad_sha3 = blob.clone();
        bad_sha3.sha3_512 = "0".repeat(128);
        assert!(matches!(bad_sha3.check(&payload), Err(Error::Hash { .. })));
        assert!(matches!(
            DualHashingReader::new(payload.as_slice(), blob.size).finish(&bad_sha3),
            Err(Error::Hash { .. })
        ));

        // Classical sha256 JSON is rejected fail-closed.
        let classical_json = format!(r#"{{"sha256":"{}","size":10}}"#, "a".repeat(64));
        assert!(matches!(
            DualBlobRef::parse_json(classical_json.as_bytes()),
            Err(Error::ClassicalAlgorithmRejected { .. })
        ));

        // Dual chunk list + DualChunkReader verify every chunk and poison on tamper.
        let list = DualChunkList::of(&payload, chunk_sz as u64);
        list.validate(&blob).unwrap();
        let mut out = Vec::new();
        let mut reader = DualChunkReader::new(payload.as_slice(), list.clone(), &blob).unwrap();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, payload);
        reader.finish(&blob).unwrap();

        let mut bad_payload = payload.clone();
        bad_payload[chunk_sz + 13] ^= 0x01;
        let mut bad_reader = DualChunkReader::new(bad_payload.as_slice(), list, &blob).unwrap();
        let mut sink = Vec::new();
        let err = bad_reader.read_to_end(&mut sink).unwrap_err();
        assert!(err.to_string().contains("chunk 1 of the blob"), "{err}");
        assert!(bad_reader.finish(&blob).is_err());
    }

    #[test]
    fn pq_root_chaining_timestamp_revocation_and_colon_key_format() {
        let r1 = PqSigningKey::generate_slh_dsa_sha2_256s().unwrap();
        let r2 = PqSigningKey::generate_slh_dsa_sha2_256s().unwrap();
        let r3 = PqSigningKey::generate_slh_dsa_sha2_256s().unwrap();
        let ts1 = PqSigningKey::generate_ml_dsa_87().unwrap();
        let ts2 = PqSigningKey::generate_ml_dsa_87().unwrap();

        // Colon-separated public key roundtrip with comment.
        let encoded = r1
            .verifying_key()
            .to_colon_encoded(Some("offline-root-1"))
            .unwrap();
        assert!(encoded.starts_with("slh-dsa-sha2-256s:"));
        let (parsed_vk, comment) =
            PqVerifyingKey::parse_encoded_with_comment(&encoded, TrustPolicy::Cnsa2Max).unwrap();
        assert_eq!(parsed_vk, r1.verifying_key());
        assert_eq!(comment.as_deref(), Some("offline-root-1"));

        // Reject classical colon and whitespace keys.
        assert!(matches!(
            PqVerifyingKey::parse_encoded("ed25519:AAAA", TrustPolicy::Cnsa2Max),
            Err(Error::ClassicalAlgorithmRejected { .. })
        ));
        assert!(matches!(
            PqVerifyingKey::parse_encoded("ssh-ed25519 AAAA test", TrustPolicy::Cnsa2Max),
            Err(Error::ClassicalAlgorithmRejected { .. })
        ));

        let now = OffsetDateTime::now_utc();
        let past = (now - Duration::days(5)).format(&Rfc3339).unwrap();
        let future = (now + Duration::days(30)).format(&Rfc3339).unwrap();

        // Expired root v1 (2-of-3 SLH-DSA-SHA2-256s) chaining to unexpired root v2 rotating ML-DSA-87.
        let m1 = PqRootMetadata {
            schema: PQ_ROOT_METADATA_SCHEMA.to_owned(),
            kl_version: "v2".to_owned(),
            version: 1,
            expires: past,
            root_threshold: 2,
            root_keys: vec![
                PqRootKey::from_verifying_key(&r1.verifying_key(), Some("r1".to_owned())),
                PqRootKey::from_verifying_key(&r2.verifying_key(), Some("r2".to_owned())),
                PqRootKey::from_verifying_key(&r3.verifying_key(), Some("r3".to_owned())),
            ],
            operational_threshold: 1,
            operational_keys: vec![PqRootKey::from_verifying_key(
                &ts1.verifying_key(),
                Some("ts1".to_owned()),
            )],
        };
        let e1 = build_pq_root_envelope(&m1, &[&r1, &r2]).unwrap();
        let v1 = parse_and_verify_pq_bootstrap_root(&e1, "v2").unwrap();
        assert!(verify_pq_root_not_expired(&v1, now).is_err());

        let m2 = PqRootMetadata {
            version: 2,
            expires: future.clone(),
            operational_keys: vec![PqRootKey::from_verifying_key(
                &ts2.verifying_key(),
                Some("ts2".to_owned()),
            )],
            ..m1
        };
        // Build unsigned e2 and attach signatures one by one.
        let e2_unsigned = build_pq_root_envelope(&m2, &[]).unwrap();
        let (_, payload2, _) = decode_pq_root_envelope(&e2_unsigned).unwrap();
        let sig_r2 = r2.sign(PQ_ROOT_NAMESPACE, &payload2).unwrap().to_json().unwrap();
        let sig_r3 = r3.sign(PQ_ROOT_NAMESPACE, &payload2).unwrap().to_json().unwrap();
        let (e2_one, _, _) = attach_pq_root_signature(&e2_unsigned, &sig_r2, Some(&v1)).unwrap();
        assert!(matches!(
            verify_pq_root_update(&v1, &e2_one),
            Err(Error::RootThreshold {
                role: "previous root",
                need: 2,
                got: 1
            })
        ));
        let (e2_two, _, _) = attach_pq_root_signature(&e2_one, &sig_r3, Some(&v1)).unwrap();

        let tip = verify_pq_root_chain(&v1, [e2_two.as_slice()], now).unwrap();
        assert_eq!(tip.version(), 2);

        // Verify PqTimestamp with rotated ML-DSA-87 key; old ts1 is rejected.
        let target =
            RepoTarget::new("v2", OsVersion::parse("26.5").unwrap(), "25F74", "latest").unwrap();
        let ts_doc = PqTimestamp {
            schema: PQ_TIMESTAMP_SCHEMA.to_owned(),
            version: 1,
            expires: future,
            target: target.clone(),
            indexes: [("arm64e".to_owned(), DualBlobRef::of(b"pq-index"))].into(),
        };
        let ts_bytes = serde_json::to_vec_pretty(&ts_doc).unwrap();
        let old_bundle = PqSignatureBundle::new(vec![ts1.sign("kl@kido.sh", &ts_bytes).unwrap()])
            .unwrap()
            .to_json_pretty()
            .unwrap();
        assert!(matches!(
            tip.verify_pq_timestamp("kl@kido.sh", &ts_bytes, &old_bundle, &target, now, 0),
            Err(Error::Untrusted)
        ));

        let new_bundle = PqSignatureBundle::new(vec![ts2.sign("kl@kido.sh", &ts_bytes).unwrap()])
            .unwrap()
            .to_json_pretty()
            .unwrap();
        let verified_ts = tip
            .verify_pq_timestamp("kl@kido.sh", &ts_bytes, &new_bundle, &target, now, 0)
            .unwrap();
        assert_eq!(verified_ts.version, 1);

        // Rollback to root v1 is rejected.
        assert!(matches!(
            verify_pq_root_update(&tip, &e1),
            Err(Error::RootRollback { seen: 2, got: 1 })
        ));
    }
}
