#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, BufRead, Read, Write};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use fips203::ml_kem_1024;
use fips203::traits::{
    Decaps as MlKemDecaps, Encaps as MlKemEncaps, KeyGen as MlKemKeyGen, SerDes as MlKemSerDes,
};
use fips204::ml_dsa_87;
use fips204::traits::{
    SerDes as MlDsaSerDes, Signer as MlDsaSigner, Verifier as MlDsaVerifier,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use kido_aead::Cipher;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;
use sha2::{Digest, Sha512};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::{Zeroize, Zeroizing};

pub const PROTOCOL_VERSION_V3: u8 = 3;
pub const VERSION_V3: &str = "3";
pub const MAX_LINE: usize = 1 << 16;
pub const MAX_FRAME: usize = 1 << 20;
pub const FRAME_HEADER_SIZE: usize = 5;
pub const GCM_TAG_SIZE: usize = 16;

pub const NONCE_SIZE: usize = 32;
pub const X25519_KEY_SIZE: usize = 32;
pub const MLKEM1024_EK_SIZE: usize = ml_kem_1024::EK_LEN;
pub const MLKEM1024_DK_SIZE: usize = ml_kem_1024::DK_LEN;
pub const MLKEM1024_CT_SIZE: usize = ml_kem_1024::CT_LEN;
pub const MLKEM1024_SS_SIZE: usize = fips203::SSK_LEN;

pub const MLDSA87_PK_SIZE: usize = ml_dsa_87::PK_LEN;
pub const MLDSA87_SK_SIZE: usize = ml_dsa_87::SK_LEN;
pub const MLDSA87_SIG_SIZE: usize = ml_dsa_87::SIG_LEN;
pub const MLDSA87_KEY_PREFIX: &str = "mldsa87:";

pub const TRANSCRIPT_V3_SIZE: usize = 64;
pub const BOOT_SECRET_V3_MIN_SIZE: usize = 32;
pub const BOOT_SECRET_V3_SIZE: usize = 64;
pub const BOOT_PROOF_V3_SIZE: usize = 64;

pub const OP_HELLO: &str = "hello";

pub const FRAME_REQUEST: u8 = 7;
pub const FRAME_RESPONSE: u8 = 8;
pub const FRAME_REKEY: u8 = 10;

pub const DEFAULT_REKEY_MAX_FRAMES: u64 = 65_536;
pub const DEFAULT_REKEY_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_CONSECUTIVE_REKEYS: u32 = 4;

pub const TRANSCRIPT_V3_DOMAIN: &[u8] = b"kido-auth-v3 transcript\x00";
pub const AGENT_V3_DOMAIN: &[u8] = b"kido-auth-v3 agent\x00";
pub const REQUEST_V3_DOMAIN: &[u8] = b"kido-auth-v3 request\x00";
pub const BOOT_SECRET_V3_DOMAIN: &[u8] = b"kido-boot-secret-v3\x00";
pub const BOOT_PROOF_V3_DOMAIN: &[u8] = b"kido-boot-proof-v3\x00";
pub const KEY_V3_TO_AGENT: &[u8] = b"kido-aead-v3 client to agent";
pub const KEY_V3_TO_CLIENT: &[u8] = b"kido-aead-v3 agent to client";
pub const REKEY_V3_TO_AGENT: &[u8] = b"kido-aead-v3 rekey client to agent";
pub const REKEY_V3_TO_CLIENT: &[u8] = b"kido-aead-v3 rekey agent to client";

pub const ERR_PQ_REQUIRED: &str =
    "post-quantum kido-auth-v3 required; classical kido-auth-v2 rejected";
pub const ERR_UNAUTHORIZED: &str = "unauthorized";
pub const ERR_BAD_REQUEST: &str = "bad request";

type HmacSha512 = Hmac<Sha512>;

/// Constant-time byte-slice equality without short-circuiting on content mismatches.
#[inline(never)]
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Clone)]
pub struct MlDsa87VerifyingKey {
    inner: Box<ml_dsa_87::PublicKey>,
    raw: Box<[u8; MLDSA87_PK_SIZE]>,
}

impl fmt::Debug for MlDsa87VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa87VerifyingKey")
            .field("len", &MLDSA87_PK_SIZE)
            .finish()
    }
}

impl PartialEq for MlDsa87VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(self.raw.as_slice(), other.raw.as_slice())
    }
}

impl Eq for MlDsa87VerifyingKey {}

impl MlDsa87VerifyingKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let arr: [u8; MLDSA87_PK_SIZE] = bytes.try_into().map_err(|_| {
            format!(
                "invalid ML-DSA-87 public key length {}, expected {MLDSA87_PK_SIZE}",
                bytes.len()
            )
        })?;
        let inner = ml_dsa_87::PublicKey::try_from_bytes(arr)
            .map_err(|e| format!("invalid ML-DSA-87 public key: {e}"))?;
        Ok(Self {
            inner: Box::new(inner),
            raw: Box::new(arr),
        })
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MLDSA87_PK_SIZE] {
        &self.raw
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; MLDSA87_PK_SIZE] {
        *self.raw
    }

    #[must_use]
    pub fn encode_b64url(&self) -> String {
        B64_URL.encode(self.raw.as_slice())
    }

    #[must_use]
    pub fn encode_prefixed(&self) -> String {
        format!("{MLDSA87_KEY_PREFIX}{}", self.encode_b64url())
    }

    pub fn parse_b64url(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        let body = trimmed.strip_prefix(MLDSA87_KEY_PREFIX).unwrap_or(trimmed);
        let raw = B64_URL
            .decode(body.as_bytes())
            .map_err(|_| "not a base64url ML-DSA-87 public key".to_string())?;
        Self::from_bytes(&raw)
    }

    #[must_use]
    pub fn verify(&self, msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
        let Ok(arr): Result<[u8; MLDSA87_SIG_SIZE], _> = sig.try_into() else {
            return false;
        };
        self.inner.verify(msg, &arr, ctx)
    }
}

pub struct MlDsa87SigningKey {
    inner: Box<ml_dsa_87::PrivateKey>,
}

impl fmt::Debug for MlDsa87SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa87SigningKey").finish_non_exhaustive()
    }
}

impl MlDsa87SigningKey {
    pub fn generate() -> Result<Self, String> {
        let (_pk, sk) =
            ml_dsa_87::try_keygen().map_err(|e| format!("ML-DSA-87 keygen failed: {e}"))?;
        Ok(Self {
            inner: Box::new(sk),
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let mut arr: [u8; MLDSA87_SK_SIZE] = bytes.try_into().map_err(|_| {
            format!(
                "invalid ML-DSA-87 secret key length {}, expected {MLDSA87_SK_SIZE}",
                bytes.len()
            )
        })?;
        let res = ml_dsa_87::PrivateKey::try_from_bytes(arr)
            .map_err(|e| format!("invalid ML-DSA-87 secret key: {e}"));
        arr.zeroize();
        Ok(Self {
            inner: Box::new(res?),
        })
    }

    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let arr = Zeroizing::new((*self.inner).clone().into_bytes());
        Zeroizing::new(arr.to_vec())
    }

    #[must_use]
    pub fn clone_key(&self) -> Self {
        Self {
            inner: Box::new((*self.inner).clone()),
        }
    }

    #[must_use]
    pub fn verifying_key(&self) -> MlDsa87VerifyingKey {
        let pk = self.inner.get_public_key();
        let raw = pk.clone().into_bytes();
        MlDsa87VerifyingKey {
            inner: Box::new(pk),
            raw: Box::new(raw),
        }
    }

    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<[u8; MLDSA87_SIG_SIZE], String> {
        self.inner
            .try_sign(msg, ctx)
            .map_err(|e| format!("ML-DSA-87 sign failed: {e}"))
    }

    #[must_use]
    pub fn boot_secret(&self) -> Zeroizing<[u8; BOOT_SECRET_V3_SIZE]> {
        let raw = self.to_bytes();
        let mut mac = <HmacSha512 as Mac>::new_from_slice(raw.as_slice())
            .expect("HMAC-SHA512 accepts any key size");
        mac.update(BOOT_SECRET_V3_DOMAIN);
        let out: [u8; BOOT_SECRET_V3_SIZE] = mac.finalize().into_bytes().into();
        Zeroizing::new(out)
    }
}

fn de_null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

fn de_opt_b64<'de, D>(d: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<String>::deserialize(d)? {
        None => Ok(Vec::new()),
        Some(s) => B64_STD.decode(s.as_bytes()).map_err(serde::de::Error::custom),
    }
}

fn ser_opt_b64<S>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match v {
        Some(b) => s.serialize_str(&B64_STD.encode(b)),
        None => s.serialize_none(),
    }
}

fn ser_vec_b64<S>(v: &[u8], s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    s.serialize_str(&B64_STD.encode(v))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HelloV3 {
    pub v: u8,
    #[serde(default, deserialize_with = "de_null_default")]
    pub op: String,
    #[serde(
        default,
        deserialize_with = "de_opt_b64",
        serialize_with = "ser_vec_b64"
    )]
    pub nonce: Vec<u8>,
    #[serde(
        default,
        deserialize_with = "de_opt_b64",
        serialize_with = "ser_vec_b64"
    )]
    pub x25519_eph: Vec<u8>,
    #[serde(
        default,
        deserialize_with = "de_opt_b64",
        serialize_with = "ser_vec_b64"
    )]
    pub mlkem1024_ek: Vec<u8>,
    #[serde(
        default,
        deserialize_with = "de_opt_b64",
        serialize_with = "ser_vec_b64",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub agent_key: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ChallengeV3 {
    #[serde(default)]
    pub v: u8,
    #[serde(default)]
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_opt_b64_opt",
        serialize_with = "ser_opt_b64"
    )]
    pub nonce: Option<Vec<u8>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_opt_b64_opt",
        serialize_with = "ser_opt_b64"
    )]
    pub key: Option<Vec<u8>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_opt_b64_opt",
        serialize_with = "ser_opt_b64"
    )]
    pub x25519_eph: Option<Vec<u8>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_opt_b64_opt",
        serialize_with = "ser_opt_b64"
    )]
    pub mlkem1024_ct: Option<Vec<u8>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_opt_b64_opt",
        serialize_with = "ser_opt_b64"
    )]
    pub sig: Option<Vec<u8>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_opt_b64_opt",
        serialize_with = "ser_opt_b64"
    )]
    pub proof: Option<Vec<u8>>,
}

fn de_opt_b64_opt<'de, D>(d: D) -> Result<Option<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<String>::deserialize(d)? {
        None => Ok(None),
        Some(s) => B64_STD
            .decode(s.as_bytes())
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

impl ChallengeV3 {
    #[must_use]
    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            v: PROTOCOL_VERSION_V3,
            ok: false,
            error: Some(msg.into()),
            nonce: None,
            key: None,
            x25519_eph: None,
            mlkem1024_ct: None,
            sig: None,
            proof: None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct SignedRequestRaw<'a> {
    #[serde(default, deserialize_with = "de_opt_b64")]
    sig: Vec<u8>,
    #[serde(borrow, default)]
    req: Option<&'a RawValue>,
}

#[must_use]
pub fn transcript_hash_v3(
    client_nonce: &[u8; NONCE_SIZE],
    client_x25519_eph: &[u8; X25519_KEY_SIZE],
    client_mlkem1024_ek: &[u8; MLKEM1024_EK_SIZE],
    agent_nonce: &[u8; NONCE_SIZE],
    agent_x25519_eph: &[u8; X25519_KEY_SIZE],
    agent_mlkem1024_ct: &[u8; MLKEM1024_CT_SIZE],
    agent_mldsa87_pk: &[u8; MLDSA87_PK_SIZE],
) -> [u8; TRANSCRIPT_V3_SIZE] {
    let mut h = Sha512::new();
    h.update(TRANSCRIPT_V3_DOMAIN);
    h.update(VERSION_V3.as_bytes());
    h.update(client_nonce);
    h.update(client_x25519_eph);
    h.update(client_mlkem1024_ek);
    h.update(agent_nonce);
    h.update(agent_x25519_eph);
    h.update(agent_mlkem1024_ct);
    h.update(agent_mldsa87_pk);
    h.finalize().into()
}

#[must_use]
pub fn agent_sig_digest_v3(transcript: &[u8; TRANSCRIPT_V3_SIZE]) -> [u8; TRANSCRIPT_V3_SIZE] {
    let mut h = Sha512::new();
    h.update(AGENT_V3_DOMAIN);
    h.update(transcript);
    h.finalize().into()
}

#[must_use]
pub fn request_sig_digest_v3(
    transcript: &[u8; TRANSCRIPT_V3_SIZE],
    raw_req: &[u8],
) -> [u8; TRANSCRIPT_V3_SIZE] {
    let mut h = Sha512::new();
    h.update(REQUEST_V3_DOMAIN);
    h.update(transcript);
    h.update(raw_req);
    h.finalize().into()
}

#[must_use]
pub fn boot_proof_v3(secret: &[u8], transcript: &[u8; TRANSCRIPT_V3_SIZE]) -> [u8; BOOT_PROOF_V3_SIZE] {
    let mut mac =
        <HmacSha512 as Mac>::new_from_slice(secret).expect("HMAC-SHA512 accepts any key size");
    mac.update(BOOT_PROOF_V3_DOMAIN);
    mac.update(transcript);
    mac.finalize().into_bytes().into()
}

pub fn parse_boot_secret_v3(s: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let raw = Zeroizing::new(
        B64_URL
            .decode(s.trim().as_bytes())
            .map_err(|_| "not a base64url boot secret".to_string())?,
    );
    if raw.len() != BOOT_SECRET_V3_MIN_SIZE && raw.len() != BOOT_SECRET_V3_SIZE {
        return Err(format!(
            "boot secret must be {BOOT_SECRET_V3_MIN_SIZE} or {BOOT_SECRET_V3_SIZE} bytes"
        ));
    }
    Ok(raw)
}

#[must_use]
pub fn encode_boot_secret_v3(secret: &[u8]) -> String {
    B64_URL.encode(secret)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RekeyPolicy {
    pub max_frames: u64,
    pub max_bytes: u64,
}

impl Default for RekeyPolicy {
    fn default() -> Self {
        Self {
            max_frames: DEFAULT_REKEY_MAX_FRAMES,
            max_bytes: DEFAULT_REKEY_MAX_BYTES,
        }
    }
}

impl RekeyPolicy {
    #[must_use]
    pub const fn new(max_frames: u64, max_bytes: u64) -> Self {
        Self {
            max_frames,
            max_bytes,
        }
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.max_frames > 0 || self.max_bytes > 0
    }

    #[must_use]
    pub fn should_rekey(&self, frames_in_epoch: u64, bytes_in_epoch: u64, next_len: u64) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let frame_hit = self.max_frames > 0 && frames_in_epoch >= self.max_frames;
        let byte_hit = self.max_bytes > 0
            && frames_in_epoch > 0
            && (bytes_in_epoch >= self.max_bytes
                || bytes_in_epoch.saturating_add(next_len) > self.max_bytes);
        frame_hit || byte_hit
    }
}

/// Directional AES-256-GCM cipher paired with a forward-secret HKDF-SHA512 ratcheting chain key.
pub struct DirectionKeyMaterial {
    cipher: Cipher,
    chain_key: Zeroizing<[u8; 32]>,
    rekey_label: &'static [u8],
    epoch: u64,
}

impl DirectionKeyMaterial {
    fn from_hkdf(hk: &Hkdf<Sha512>, init_label: &[u8], rekey_label: &'static [u8]) -> Self {
        let mut okm = Zeroizing::new([0u8; 64]);
        hk.expand(init_label, &mut *okm)
            .expect("64-byte HKDF-SHA512 output is valid");
        let aead_key: &[u8; 32] = okm[..32].try_into().expect("32-byte AES-256 key");
        let mut chain = Zeroizing::new([0u8; 32]);
        chain.copy_from_slice(&okm[32..64]);
        let cipher = Cipher::new(aead_key);
        Self {
            cipher,
            chain_key: chain,
            rekey_label,
            epoch: 0,
        }
    }

    #[must_use]
    pub fn cipher(&self) -> &Cipher {
        &self.cipher
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Ratchets the directional cipher and chain key forward to `next_epoch` using HKDF-SHA512,
    /// zeroizing both the previous AES-256-GCM key schedule and previous chain key.
    pub fn ratchet_to(&mut self, next_epoch: u64) -> Result<(), PqFrameError> {
        let expected = self.epoch.checked_add(1).ok_or(PqFrameError::Sequence)?;
        if next_epoch != expected {
            return Err(PqFrameError::Protocol(format!(
                "proto: unexpected rekey epoch {next_epoch}, expected {expected}"
            )));
        }
        let salt = next_epoch.to_be_bytes();
        let hk = Hkdf::<Sha512>::new(Some(&salt), &*self.chain_key);
        let mut okm = Zeroizing::new([0u8; 64]);
        hk.expand(self.rekey_label, &mut *okm)
            .expect("64-byte HKDF-SHA512 ratchet output is valid");
        let next_aead: &[u8; 32] = okm[..32].try_into().expect("32-byte AES-256 key");
        let mut next_chain = Zeroizing::new([0u8; 32]);
        next_chain.copy_from_slice(&okm[32..64]);
        self.cipher = Cipher::new(next_aead);
        self.chain_key = next_chain;
        self.epoch = next_epoch;
        Ok(())
    }
}

/// Derives directional `(to_agent, to_client)` AES-256-GCM + ratchet key material from the
/// hybrid `ML-KEM-1024 || X25519` shared secrets and the `SHA-512` transcript hash.
#[must_use]
pub fn derive_v3_channel_keys(
    ss_mlkem1024: &[u8; MLKEM1024_SS_SIZE],
    ss_x25519: &[u8; X25519_KEY_SIZE],
    transcript: &[u8; TRANSCRIPT_V3_SIZE],
) -> (DirectionKeyMaterial, DirectionKeyMaterial) {
    let mut ikm = Zeroizing::new([0u8; MLKEM1024_SS_SIZE + X25519_KEY_SIZE]);
    ikm[..MLKEM1024_SS_SIZE].copy_from_slice(ss_mlkem1024);
    ikm[MLKEM1024_SS_SIZE..].copy_from_slice(ss_x25519);
    let hk = Hkdf::<Sha512>::new(Some(transcript), &*ikm);
    let to_agent = DirectionKeyMaterial::from_hkdf(&hk, KEY_V3_TO_AGENT, REKEY_V3_TO_AGENT);
    let to_client = DirectionKeyMaterial::from_hkdf(&hk, KEY_V3_TO_CLIENT, REKEY_V3_TO_CLIENT);
    (to_agent, to_client)
}

#[derive(Debug)]
pub enum PqFrameError {
    Eof,
    TooLarge,
    Auth,
    Sequence,
    Protocol(String),
    Io(io::Error),
}

impl PqFrameError {
    #[must_use]
    pub fn clone_sticky(&self) -> Self {
        match self {
            Self::Eof => Self::Eof,
            Self::TooLarge => Self::TooLarge,
            Self::Auth => Self::Auth,
            Self::Sequence => Self::Sequence,
            Self::Protocol(s) => Self::Protocol(s.clone()),
            Self::Io(e) => Self::Io(io::Error::new(e.kind(), e.to_string())),
        }
    }
}

impl fmt::Display for PqFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => write!(f, "EOF"),
            Self::TooLarge => write!(f, "proto: frame too large"),
            Self::Auth => write!(
                f,
                "proto: a frame failed authentication; the connection was tampered with"
            ),
            Self::Sequence => write!(f, "proto: frame sequence numbers exhausted"),
            Self::Protocol(s) => write!(f, "{s}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for PqFrameError {}

#[derive(Debug)]
pub enum PqReadRequestError {
    Unauthorized,
    BadRequest(String),
    Channel(PqFrameError),
}

impl fmt::Display for PqReadRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "{ERR_UNAUTHORIZED}"),
            Self::BadRequest(s) => write!(f, "{ERR_BAD_REQUEST}: {s}"),
            Self::Channel(e) => write!(f, "bad request: {e}"),
        }
    }
}

impl std::error::Error for PqReadRequestError {}

#[derive(Debug)]
pub enum ClientHandshakeError {
    NoChallenge(String),
    Refused(String),
    AgentIdentity,
    BootProof,
    Protocol(String),
    Io(io::Error),
}

impl fmt::Display for ClientHandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoChallenge(s) => write!(f, "no challenge from agent: {s}"),
            Self::Refused(s) => write!(f, "agent refused connection: {s}"),
            Self::AgentIdentity => write!(f, "agent failed ML-DSA-87 identity verification"),
            Self::BootProof => write!(f, "agent failed HMAC-SHA512 boot proof verification"),
            Self::Protocol(s) => write!(f, "kido-auth-v3 protocol error: {s}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ClientHandshakeError {}

fn seq_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

pub fn write_line<W: Write, T: Serialize>(mut w: W, v: &T) -> io::Result<()> {
    let mut buf =
        serde_json::to_vec(v).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if buf.len() >= MAX_LINE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("proto: line of {} bytes exceeds {MAX_LINE}", buf.len()),
        ));
    }
    buf.push(b'\n');
    w.write_all(&buf)
}

pub fn read_line_bounded<R: BufRead>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let buf = match r.fill_buf() {
            Ok(b) => b,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            if line.is_empty() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.len() >= MAX_LINE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("proto: line exceeds {MAX_LINE} bytes"),
                ));
            }
            return Ok(line);
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let chunk = &buf[..pos];
            let has_cr = if let Some(&last) = chunk.last() {
                last == b'\r'
            } else {
                line.last() == Some(&b'\r')
            };
            let content_len = line.len() + pos - usize::from(has_cr);
            if content_len >= MAX_LINE {
                r.consume(pos + 1);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("proto: line exceeds {MAX_LINE} bytes"),
                ));
            }
            line.extend_from_slice(chunk);
            r.consume(pos + 1);
            if has_cr {
                line.pop();
            }
            return Ok(line);
        }
        let n = buf.len();
        let new_len = line.len() + n;
        if new_len > MAX_LINE || (new_len == MAX_LINE && buf.last() != Some(&b'\r')) {
            r.consume(n);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("proto: line exceeds {MAX_LINE} bytes"),
            ));
        }
        line.extend_from_slice(buf);
        r.consume(n);
    }
}

pub struct PqChannelWriter<W> {
    w: W,
    keys: DirectionKeyMaterial,
    wseq: u64,
    bytes_in_epoch: u64,
    rekey_policy: RekeyPolicy,
    rekey_count: u64,
    wbuf: Vec<u8>,
    werr: Option<PqFrameError>,
}

impl<W> PqChannelWriter<W> {
    #[must_use]
    pub fn writer_mut(&mut self) -> &mut W {
        &mut self.w
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.keys.epoch()
    }

    #[must_use]
    pub fn rekey_count(&self) -> u64 {
        self.rekey_count
    }

    pub fn set_rekey_policy(&mut self, policy: RekeyPolicy) {
        self.rekey_policy = policy;
    }
}

impl<W: Write> PqChannelWriter<W> {
    fn write_sealed_raw(&mut self, typ: u8, payload: &[u8]) -> Result<(), PqFrameError> {
        if self.wseq == u64::MAX {
            self.werr = Some(PqFrameError::Sequence);
            return Err(PqFrameError::Sequence);
        }
        let mut hdr = [0u8; FRAME_HEADER_SIZE];
        hdr[0] = typ;
        let len_u32 = u32::try_from(payload.len()).map_err(|_| PqFrameError::TooLarge)?;
        hdr[1..5].copy_from_slice(&len_u32.to_be_bytes());

        let total = FRAME_HEADER_SIZE + payload.len() + GCM_TAG_SIZE;
        self.wbuf.clear();
        self.wbuf.reserve(total);
        self.wbuf.extend_from_slice(&hdr);
        self.wbuf.extend_from_slice(payload);

        let nonce = seq_nonce(self.wseq);
        let tag = self
            .keys
            .cipher()
            .encrypt_in_place_detached(&nonce, &hdr, &mut self.wbuf[FRAME_HEADER_SIZE..])
            .map_err(|()| {
                self.werr = Some(PqFrameError::Auth);
                PqFrameError::Auth
            })?;
        self.wbuf.extend_from_slice(&tag);
        self.wseq += 1;

        if let Err(e) = self.w.write_all(&self.wbuf) {
            let fe = PqFrameError::Io(e);
            self.werr = Some(fe.clone_sticky());
            return Err(fe);
        }
        Ok(())
    }

    /// Emits an authenticated `FRAME_REKEY` carrying the next epoch number and immediately
    /// ratchets the directional AES-256-GCM key and chain secret via HKDF-SHA512.
    pub fn rekey(&mut self) -> Result<u64, PqFrameError> {
        if let Some(ref err) = self.werr {
            return Err(err.clone_sticky());
        }
        let next_epoch = self.keys.epoch().checked_add(1).ok_or_else(|| {
            self.werr = Some(PqFrameError::Sequence);
            PqFrameError::Sequence
        })?;
        self.write_sealed_raw(FRAME_REKEY, &next_epoch.to_be_bytes())?;
        if let Err(e) = self.keys.ratchet_to(next_epoch) {
            self.werr = Some(e.clone_sticky());
            return Err(e);
        }
        self.wseq = 0;
        self.bytes_in_epoch = 0;
        self.rekey_count += 1;
        Ok(next_epoch)
    }

    pub fn write_frame(&mut self, typ: u8, payload: &[u8]) -> Result<(), PqFrameError> {
        if payload.len() > MAX_FRAME {
            return Err(PqFrameError::TooLarge);
        }
        if typ == FRAME_REKEY {
            return Err(PqFrameError::Protocol(
                "proto: use rekey() to emit FRAME_REKEY".to_owned(),
            ));
        }
        if let Some(ref err) = self.werr {
            return Err(err.clone_sticky());
        }
        if self
            .rekey_policy
            .should_rekey(self.wseq, self.bytes_in_epoch, payload.len() as u64)
        {
            let _ = self.rekey()?;
        }
        self.write_sealed_raw(typ, payload)?;
        self.bytes_in_epoch = self.bytes_in_epoch.saturating_add(payload.len() as u64);
        Ok(())
    }

    pub fn write_message<T: Serialize>(&mut self, typ: u8, v: &T) -> Result<(), PqFrameError> {
        let b = serde_json::to_vec(v)
            .map_err(|e| PqFrameError::Protocol(format!("marshal: {e}")))?;
        if b.len() >= MAX_LINE {
            return Err(PqFrameError::Protocol(format!(
                "proto: message of {} bytes exceeds {MAX_LINE}",
                b.len()
            )));
        }
        self.write_frame(typ, &b)
    }
}

pub struct PqChannelReader<R> {
    r: R,
    keys: DirectionKeyMaterial,
    rseq: u64,
    bytes_in_epoch: u64,
    rekey_count: u64,
    rerr: Option<PqFrameError>,
    transcript: [u8; TRANSCRIPT_V3_SIZE],
}

impl<R> PqChannelReader<R> {
    #[must_use]
    pub fn reader_mut(&mut self) -> &mut R {
        &mut self.r
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.keys.epoch()
    }

    #[must_use]
    pub fn rekey_count(&self) -> u64 {
        self.rekey_count
    }

    #[must_use]
    pub fn transcript(&self) -> &[u8; TRANSCRIPT_V3_SIZE] {
        &self.transcript
    }
}

fn read_header_exact<R: Read>(
    r: &mut R,
    hdr: &mut [u8; FRAME_HEADER_SIZE],
) -> Result<(), PqFrameError> {
    let mut off = 0;
    while off < FRAME_HEADER_SIZE {
        match r.read(&mut hdr[off..]) {
            Ok(0) => {
                if off == 0 {
                    return Err(PqFrameError::Eof);
                }
                return Err(PqFrameError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF in frame header",
                )));
            }
            Ok(n) => off += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(PqFrameError::Io(e)),
        }
    }
    Ok(())
}

impl<R: Read> PqChannelReader<R> {
    pub fn read_frame(&mut self) -> Result<(u8, Vec<u8>), PqFrameError> {
        self.read_frame_max(MAX_FRAME)
    }

    pub fn read_frame_max(&mut self, max: usize) -> Result<(u8, Vec<u8>), PqFrameError> {
        if let Some(ref err) = self.rerr {
            return Err(err.clone_sticky());
        }
        let mut consecutive_rekeys = 0u32;
        loop {
            match self.open_next(max) {
                Ok((FRAME_REKEY, payload)) => {
                    consecutive_rekeys += 1;
                    if consecutive_rekeys > MAX_CONSECUTIVE_REKEYS {
                        let err = PqFrameError::Protocol(
                            "proto: too many consecutive rekey frames".to_owned(),
                        );
                        self.rerr = Some(err.clone_sticky());
                        return Err(err);
                    }
                    let epoch_bytes: [u8; 8] = match payload.try_into() {
                        Ok(b) => b,
                        Err(_) => {
                            let err = PqFrameError::Protocol(
                                "proto: invalid FRAME_REKEY payload length".to_owned(),
                            );
                            self.rerr = Some(err.clone_sticky());
                            return Err(err);
                        }
                    };
                    let next_epoch = u64::from_be_bytes(epoch_bytes);
                    if let Err(e) = self.keys.ratchet_to(next_epoch) {
                        self.rerr = Some(e.clone_sticky());
                        return Err(e);
                    }
                    self.rseq = 0;
                    self.bytes_in_epoch = 0;
                    self.rekey_count += 1;
                }
                Ok((typ, payload)) => {
                    self.bytes_in_epoch = self.bytes_in_epoch.saturating_add(payload.len() as u64);
                    return Ok((typ, payload));
                }
                Err(e) => {
                    self.rerr = Some(e.clone_sticky());
                    return Err(e);
                }
            }
        }
    }

    fn open_next(&mut self, max: usize) -> Result<(u8, Vec<u8>), PqFrameError> {
        let mut hdr = [0u8; FRAME_HEADER_SIZE];
        read_header_exact(&mut self.r, &mut hdr)?;
        let n = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if n > max {
            return Err(PqFrameError::TooLarge);
        }
        if self.rseq == u64::MAX {
            return Err(PqFrameError::Sequence);
        }
        let mut buf = vec![0u8; n + GCM_TAG_SIZE];
        self.r.read_exact(&mut buf).map_err(PqFrameError::Io)?;
        let (ct, tag_slice) = buf.split_at_mut(n);
        let tag: &[u8; 16] = (&*tag_slice).try_into().expect("16-byte GCM tag");
        let nonce = seq_nonce(self.rseq);
        self.keys
            .cipher()
            .decrypt_in_place_detached(&nonce, &hdr, ct, tag)
            .map_err(|()| PqFrameError::Auth)?;
        buf.truncate(n);
        self.rseq += 1;
        Ok((hdr[0], buf))
    }

    pub fn read_signed_request_raw(
        &mut self,
        host_pk: &MlDsa87VerifyingKey,
    ) -> Result<Zeroizing<Vec<u8>>, PqReadRequestError> {
        let (typ, payload) = self
            .read_frame_max(MAX_LINE - 1)
            .map_err(PqReadRequestError::Channel)?;
        let payload = Zeroizing::new(payload);
        if typ != FRAME_REQUEST {
            let err = PqFrameError::Protocol(format!("proto: got frame type {typ}, want a request"));
            self.rerr = Some(err.clone_sticky());
            return Err(PqReadRequestError::Channel(err));
        }
        let sr: SignedRequestRaw<'_> = serde_json::from_slice(&payload)
            .map_err(|e| PqReadRequestError::BadRequest(e.to_string()))?;
        let raw_req = match sr.req {
            Some(r) if !r.get().is_empty() => r.get().as_bytes(),
            _ => return Err(PqReadRequestError::Unauthorized),
        };
        if sr.sig.len() != MLDSA87_SIG_SIZE {
            return Err(PqReadRequestError::Unauthorized);
        }
        let digest = request_sig_digest_v3(&self.transcript, raw_req);
        if !host_pk.verify(&digest, &sr.sig, REQUEST_V3_DOMAIN) {
            return Err(PqReadRequestError::Unauthorized);
        }
        Ok(Zeroizing::new(raw_req.to_vec()))
    }
}

#[must_use]
pub fn new_v3_channel_pair<W, R>(
    ss_mlkem1024: &[u8; MLKEM1024_SS_SIZE],
    ss_x25519: &[u8; X25519_KEY_SIZE],
    transcript: [u8; TRANSCRIPT_V3_SIZE],
    is_client: bool,
    rekey_policy: RekeyPolicy,
    w: W,
    r: R,
) -> (PqChannelWriter<W>, PqChannelReader<R>) {
    let (to_agent, to_client) = derive_v3_channel_keys(ss_mlkem1024, ss_x25519, &transcript);
    let (seal, open) = if is_client {
        (to_agent, to_client)
    } else {
        (to_client, to_agent)
    };
    (
        PqChannelWriter {
            w,
            keys: seal,
            wseq: 0,
            bytes_in_epoch: 0,
            rekey_policy,
            rekey_count: 0,
            wbuf: Vec::new(),
            werr: None,
        },
        PqChannelReader {
            r,
            keys: open,
            rseq: 0,
            bytes_in_epoch: 0,
            rekey_count: 0,
            rerr: None,
            transcript,
        },
    )
}

pub struct AgentChallengeV3Parts {
    pub challenge: ChallengeV3,
    pub seal: DirectionKeyMaterial,
    pub open: DirectionKeyMaterial,
    pub transcript: [u8; TRANSCRIPT_V3_SIZE],
}

/// Core agent side of `kido-auth-v3`: validates `HelloV3`, runs hybrid `ML-KEM-1024 + X25519`,
/// derives directional `AES-256-GCM` + `HKDF-SHA512` ratchet keys, and signs the `SHA-512`
/// transcript with `ML-DSA-87`.
pub fn agent_challenge_v3_parts(
    identity: &MlDsa87SigningKey,
    boot: Option<&[u8]>,
    hello: &HelloV3,
) -> Result<AgentChallengeV3Parts, String> {
    if hello.v != PROTOCOL_VERSION_V3 {
        return Err(ERR_PQ_REQUIRED.to_owned());
    }
    if hello.op != OP_HELLO {
        return Err("hello: unexpected op".to_owned());
    }
    let client_nonce: [u8; NONCE_SIZE] = hello
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| "hello: invalid nonce length".to_string())?;
    let client_x25519_bytes: [u8; X25519_KEY_SIZE] = hello
        .x25519_eph
        .as_slice()
        .try_into()
        .map_err(|_| "hello: invalid X25519 ephemeral key length".to_string())?;
    let client_ek_bytes: [u8; MLKEM1024_EK_SIZE] = hello
        .mlkem1024_ek
        .as_slice()
        .try_into()
        .map_err(|_| "hello: invalid ML-KEM-1024 encapsulation key length".to_string())?;

    let ek = ml_kem_1024::EncapsKey::try_from_bytes(client_ek_bytes)
        .map_err(|e| format!("hello: invalid ML-KEM-1024 encapsulation key: {e}"))?;
    let (ssk_mlkem, ct_mlkem) = ek
        .try_encaps()
        .map_err(|e| format!("ML-KEM-1024 encapsulation failed: {e}"))?;
    let ct_bytes = ct_mlkem.into_bytes();
    let ss_mlkem = Zeroizing::new(ssk_mlkem.into_bytes());

    let peer_x25519 = X25519PublicKey::from(client_x25519_bytes);
    let eph = EphemeralSecret::random_from_rng(OsRng);
    let agent_x25519 = X25519PublicKey::from(&eph);
    let shared_x25519 = eph.diffie_hellman(&peer_x25519);
    if !shared_x25519.was_contributory() {
        return Err("hello: low-order X25519 public key".to_owned());
    }
    let ss_x25519 = Zeroizing::new(*shared_x25519.as_bytes());

    let mut agent_nonce = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut agent_nonce);
    let agent_pk = identity.verifying_key();
    let agent_pk_bytes = agent_pk.as_bytes();

    let transcript = transcript_hash_v3(
        &client_nonce,
        &client_x25519_bytes,
        &client_ek_bytes,
        &agent_nonce,
        agent_x25519.as_bytes(),
        &ct_bytes,
        agent_pk_bytes,
    );

    let (to_agent, to_client) = derive_v3_channel_keys(&ss_mlkem, &ss_x25519, &transcript);

    let agent_digest = agent_sig_digest_v3(&transcript);
    let sig = identity.sign(&agent_digest, AGENT_V3_DOMAIN)?;
    let proof = boot.map(|s| boot_proof_v3(s, &transcript).to_vec());

    let challenge = ChallengeV3 {
        v: PROTOCOL_VERSION_V3,
        ok: false,
        error: None,
        nonce: Some(agent_nonce.to_vec()),
        key: Some(agent_pk_bytes.to_vec()),
        x25519_eph: Some(agent_x25519.as_bytes().to_vec()),
        mlkem1024_ct: Some(ct_bytes.to_vec()),
        sig: Some(sig.to_vec()),
        proof,
    };
    Ok(AgentChallengeV3Parts {
        challenge,
        seal: to_client,
        open: to_agent,
        transcript,
    })
}

/// Agent side of `kido-auth-v3`: validates client HelloV3, encapsulates to ML-KEM-1024 ek,
/// performs ephemeral X25519 DH, derives directional AES-256-GCM + ratchet keys via HKDF-SHA512,
/// and signs the SHA-512 transcript with the agent's ML-DSA-87 identity key.
pub fn agent_challenge_v3<W, R>(
    identity: &MlDsa87SigningKey,
    boot: Option<&[u8]>,
    hello: &HelloV3,
    rekey_policy: RekeyPolicy,
    w: W,
    r: R,
) -> Result<(ChallengeV3, PqChannelWriter<W>, PqChannelReader<R>), String> {
    let parts = agent_challenge_v3_parts(identity, boot, hello)?;
    let cw = PqChannelWriter {
        w,
        keys: parts.seal,
        wseq: 0,
        bytes_in_epoch: 0,
        rekey_policy,
        rekey_count: 0,
        wbuf: Vec::new(),
        werr: None,
    };
    let cr = PqChannelReader {
        r,
        keys: parts.open,
        rseq: 0,
        bytes_in_epoch: 0,
        rekey_count: 0,
        rerr: None,
        transcript: parts.transcript,
    };
    Ok((parts.challenge, cw, cr))
}

pub struct ClientHelloV3State {
    client_nonce: [u8; NONCE_SIZE],
    x25519_secret: EphemeralSecret,
    x25519_pub: [u8; X25519_KEY_SIZE],
    mlkem_ek: Box<[u8; MLKEM1024_EK_SIZE]>,
    mlkem_dk: Box<ml_kem_1024::DecapsKey>,
}

impl ClientHelloV3State {
    pub fn initiate(pinned_agent_pk: Option<&MlDsa87VerifyingKey>) -> Result<(HelloV3, Self), String> {
        let mut client_nonce = [0u8; NONCE_SIZE];
        OsRng.fill_bytes(&mut client_nonce);

        let x25519_secret = EphemeralSecret::random_from_rng(OsRng);
        let x25519_pub = *X25519PublicKey::from(&x25519_secret).as_bytes();

        let (ek, dk) = ml_kem_1024::KG::try_keygen()
            .map_err(|e| format!("ML-KEM-1024 keygen failed: {e}"))?;
        let mlkem_ek = Box::new(ek.into_bytes());

        let hello = HelloV3 {
            v: PROTOCOL_VERSION_V3,
            op: OP_HELLO.to_owned(),
            nonce: client_nonce.to_vec(),
            x25519_eph: x25519_pub.to_vec(),
            mlkem1024_ek: mlkem_ek.to_vec(),
            agent_key: pinned_agent_pk
                .map(|k| k.as_bytes().to_vec())
                .unwrap_or_default(),
        };
        Ok((
            hello,
            Self {
                client_nonce,
                x25519_secret,
                x25519_pub,
                mlkem_ek,
                mlkem_dk: Box::new(dk),
            },
        ))
    }

    pub fn finish<W, R>(
        self,
        challenge: &ChallengeV3,
        boot_secret: Option<&[u8]>,
        pinned_agent_pk: Option<&MlDsa87VerifyingKey>,
        rekey_policy: RekeyPolicy,
        w: W,
        r: R,
    ) -> Result<(MlDsa87VerifyingKey, PqChannelWriter<W>, PqChannelReader<R>), ClientHandshakeError> {
        if let Some(ref err_msg) = challenge.error
            && !err_msg.is_empty()
        {
            return Err(ClientHandshakeError::Refused(err_msg.clone()));
        }
        if challenge.v != PROTOCOL_VERSION_V3 {
            return Err(ClientHandshakeError::Protocol(format!(
                "expected protocol version {PROTOCOL_VERSION_V3}, got {}",
                challenge.v
            )));
        }
        let agent_nonce: [u8; NONCE_SIZE] = challenge
            .nonce
            .as_deref()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| ClientHandshakeError::Protocol("missing or invalid agent nonce".into()))?;
        let agent_pk_bytes: [u8; MLDSA87_PK_SIZE] = challenge
            .key
            .as_deref()
            .and_then(|b| b.try_into().ok())
            .ok_or(ClientHandshakeError::AgentIdentity)?;
        let agent_x25519_bytes: [u8; X25519_KEY_SIZE] = challenge
            .x25519_eph
            .as_deref()
            .and_then(|b| b.try_into().ok())
            .ok_or(ClientHandshakeError::AgentIdentity)?;
        let ct_bytes: [u8; MLKEM1024_CT_SIZE] = challenge
            .mlkem1024_ct
            .as_deref()
            .and_then(|b| b.try_into().ok())
            .ok_or(ClientHandshakeError::AgentIdentity)?;
        let sig_bytes = challenge
            .sig
            .as_deref()
            .ok_or(ClientHandshakeError::AgentIdentity)?;

        if let Some(expected) = pinned_agent_pk
            && !ct_eq(&agent_pk_bytes, expected.as_bytes())
        {
            return Err(ClientHandshakeError::AgentIdentity);
        }
        let agent_pk = MlDsa87VerifyingKey::from_bytes(&agent_pk_bytes)
            .map_err(|_| ClientHandshakeError::AgentIdentity)?;

        let transcript = transcript_hash_v3(
            &self.client_nonce,
            &self.x25519_pub,
            &self.mlkem_ek,
            &agent_nonce,
            &agent_x25519_bytes,
            &ct_bytes,
            &agent_pk_bytes,
        );

        let agent_digest = agent_sig_digest_v3(&transcript);
        if !agent_pk.verify(&agent_digest, sig_bytes, AGENT_V3_DOMAIN) {
            return Err(ClientHandshakeError::AgentIdentity);
        }

        if pinned_agent_pk.is_none() {
            let secret = boot_secret.ok_or(ClientHandshakeError::BootProof)?;
            let want_proof = boot_proof_v3(secret, &transcript);
            let got_proof = challenge
                .proof
                .as_deref()
                .ok_or(ClientHandshakeError::BootProof)?;
            if !ct_eq(got_proof, &want_proof) {
                return Err(ClientHandshakeError::BootProof);
            }
        }

        let ct = ml_kem_1024::CipherText::try_from_bytes(ct_bytes)
            .map_err(|_| ClientHandshakeError::AgentIdentity)?;
        let ssk_mlkem = self
            .mlkem_dk
            .try_decaps(&ct)
            .map_err(|_| ClientHandshakeError::AgentIdentity)?;
        let ss_mlkem = Zeroizing::new(ssk_mlkem.into_bytes());

        let shared_x25519 = self
            .x25519_secret
            .diffie_hellman(&X25519PublicKey::from(agent_x25519_bytes));
        if !shared_x25519.was_contributory() {
            return Err(ClientHandshakeError::AgentIdentity);
        }
        let ss_x25519 = Zeroizing::new(*shared_x25519.as_bytes());

        let (cw, cr) =
            new_v3_channel_pair(&ss_mlkem, &ss_x25519, transcript, true, rekey_policy, w, r);
        Ok((agent_pk, cw, cr))
    }
}

/// Complete client side of `kido-auth-v3`: exchanges `HelloV3`/`ChallengeV3`, authenticates the
/// agent (ML-DSA-87 + optional HMAC-SHA512 boot proof), establishes the ratcheting AES-256-GCM
/// channel, signs `req` with the host's ML-DSA-87 key, and transmits sealed `FRAME_REQUEST`.
pub fn client_handshake_v3<W: Write, R: BufRead, T: Serialize>(
    mut w: W,
    mut br: R,
    host_sk: &MlDsa87SigningKey,
    boot_secret: Option<&[u8]>,
    pinned_agent_pk: Option<&MlDsa87VerifyingKey>,
    req: &T,
    rekey_policy: RekeyPolicy,
) -> Result<(MlDsa87VerifyingKey, PqChannelWriter<W>, PqChannelReader<R>), ClientHandshakeError> {
    let (hello, state) = ClientHelloV3State::initiate(pinned_agent_pk)
        .map_err(ClientHandshakeError::Protocol)?;
    write_line(&mut w, &hello).map_err(|e| ClientHandshakeError::NoChallenge(e.to_string()))?;
    let ch_line =
        read_line_bounded(&mut br).map_err(|e| ClientHandshakeError::NoChallenge(e.to_string()))?;
    let challenge: ChallengeV3 = serde_json::from_slice(&ch_line)
        .map_err(|e| ClientHandshakeError::NoChallenge(e.to_string()))?;

    let (agent_pk, mut cw, cr) =
        state.finish(&challenge, boot_secret, pinned_agent_pk, rekey_policy, w, br)?;

    let body = Zeroizing::new(
        serde_json::to_vec(req).map_err(|e| ClientHandshakeError::Protocol(e.to_string()))?,
    );
    let digest = request_sig_digest_v3(cr.transcript(), &body);
    let sig = host_sk
        .sign(&digest, REQUEST_V3_DOMAIN)
        .map_err(ClientHandshakeError::Protocol)?;
    let req_str = std::str::from_utf8(&body)
        .map_err(|e| ClientHandshakeError::Protocol(e.to_string()))?;
    let signed = Zeroizing::new(format!(
        r#"{{"sig":"{}","req":{req_str}}}"#,
        B64_STD.encode(sig)
    ));
    if signed.len() >= MAX_LINE {
        return Err(ClientHandshakeError::Protocol(format!(
            "request of {} bytes exceeds {MAX_LINE}",
            signed.len()
        )));
    }
    cw.write_frame(FRAME_REQUEST, signed.as_bytes())
        .map_err(|e| ClientHandshakeError::Protocol(e.to_string()))?;
    Ok((agent_pk, cw, cr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor};
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::{Duration, Instant};

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct TestReq {
        op: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        env: Vec<String>,
    }

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct TestResp {
        ok: bool,
        version: String,
    }

    #[test]
    fn wire_sizes_fit_comfortably_within_max_line() {
        let agent_sk = MlDsa87SigningKey::generate().unwrap();
        let agent_pk = agent_sk.verifying_key();
        let host_sk = MlDsa87SigningKey::generate().unwrap();
        let boot = host_sk.boot_secret();

        let (hello_unpinned, _) = ClientHelloV3State::initiate(None).unwrap();
        let hello_unpinned_bytes = serde_json::to_vec(&hello_unpinned).unwrap();
        let (hello_pinned, _) = ClientHelloV3State::initiate(Some(&agent_pk)).unwrap();
        let hello_pinned_bytes = serde_json::to_vec(&hello_pinned).unwrap();

        let (challenge, _, _) = agent_challenge_v3(
            &agent_sk,
            Some(boot.as_slice()),
            &hello_pinned,
            RekeyPolicy::default(),
            io::sink(),
            io::empty(),
        )
        .unwrap();
        let challenge_bytes = serde_json::to_vec(&challenge).unwrap();

        let dummy_req = br#"{"op":"ping"}"#;
        let fake_sig = vec![0u8; MLDSA87_SIG_SIZE];
        let signed_req = format!(
            r#"{{"sig":"{}","req":{}}}"#,
            B64_STD.encode(&fake_sig),
            std::str::from_utf8(dummy_req).unwrap()
        );

        eprintln!(
            "kido-auth-v3 wire sizes: HelloV3(unpinned)={}B, HelloV3(pinned)={}B, ChallengeV3={}B, SignedRequest(ping)={}B (MAX_LINE={}B)",
            hello_unpinned_bytes.len(),
            hello_pinned_bytes.len(),
            challenge_bytes.len(),
            signed_req.len(),
            MAX_LINE
        );

        assert!(hello_unpinned_bytes.len() < 4096);
        assert!(hello_pinned_bytes.len() < 8192);
        assert!(challenge_bytes.len() < 16_384);
        assert!(signed_req.len() < 8192);
        assert!(challenge_bytes.len() < MAX_LINE);
    }

    #[test]
    fn full_v3_handshake_roundtrip_over_loopback_tcp() {
        let agent_sk = MlDsa87SigningKey::generate().unwrap();
        let agent_pk = agent_sk.verifying_key();
        let host_sk = MlDsa87SigningKey::generate().unwrap();
        let host_pk = host_sk.verifying_key();
        let boot = host_sk.boot_secret();

        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();

        let srv_agent_sk = agent_sk.clone_key();
        let srv_host_pk = host_pk.clone();
        let srv_boot = Zeroizing::new(*boot);
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = ln.accept().unwrap();
                let _ = stream.set_nodelay(true);
                let mut br = BufReader::new(stream.try_clone().unwrap());
                let line = read_line_bounded(&mut br).unwrap();
                let hello: HelloV3 = serde_json::from_slice(&line).unwrap();
                let (ch, mut cw, mut cr) = agent_challenge_v3(
                    &srv_agent_sk,
                    Some(srv_boot.as_slice()),
                    &hello,
                    RekeyPolicy::default(),
                    stream.try_clone().unwrap(),
                    br,
                )
                .unwrap();
                write_line(&stream, &ch).unwrap();
                let raw = cr.read_signed_request_raw(&srv_host_pk).unwrap();
                let req: TestReq = serde_json::from_slice(&raw).unwrap();
                assert_eq!(req.op, "exec");
                assert_eq!(req.env, vec!["SECRET=cnsa2-max"]);
                cw.write_message(
                    FRAME_RESPONSE,
                    &TestResp {
                        ok: true,
                        version: VERSION_V3.to_owned(),
                    },
                )
                .unwrap();
                cw.write_frame(1, b"hello-pq-world").unwrap();
            }
        });

        let req = TestReq {
            op: "exec".to_owned(),
            env: vec!["SECRET=cnsa2-max".to_owned()],
        };

        // 1. First contact (unpinned, verified via HMAC-SHA512 boot proof).
        {
            let s = TcpStream::connect(addr).unwrap();
            let _ = s.set_nodelay(true);
            let br = BufReader::new(s.try_clone().unwrap());
            let (got_pk, _cw, mut cr) = client_handshake_v3(
                s,
                br,
                &host_sk,
                Some(boot.as_slice()),
                None,
                &req,
                RekeyPolicy::default(),
            )
            .unwrap();
            assert_eq!(got_pk, agent_pk);
            let (typ, payload) = cr.read_frame().unwrap();
            assert_eq!(typ, FRAME_RESPONSE);
            let resp: TestResp = serde_json::from_slice(&payload).unwrap();
            assert!(resp.ok && resp.version == "3");
            let (typ, data) = cr.read_frame().unwrap();
            assert_eq!(typ, 1);
            assert_eq!(data, b"hello-pq-world");
        }

        // 2. Subsequent pinned connection (no boot secret required).
        {
            let s = TcpStream::connect(addr).unwrap();
            let _ = s.set_nodelay(true);
            let br = BufReader::new(s.try_clone().unwrap());
            let (got_pk, _cw, mut cr) = client_handshake_v3(
                s,
                br,
                &host_sk,
                None,
                Some(&agent_pk),
                &req,
                RekeyPolicy::default(),
            )
            .unwrap();
            assert_eq!(got_pk, agent_pk);
            let (typ, payload) = cr.read_frame().unwrap();
            assert_eq!(typ, FRAME_RESPONSE);
            let resp: TestResp = serde_json::from_slice(&payload).unwrap();
            assert!(resp.ok && resp.version == "3");
            let (typ, data) = cr.read_frame().unwrap();
            assert_eq!(typ, 1);
            assert_eq!(data, b"hello-pq-world");
        }

        server.join().unwrap();
    }

    #[test]
    fn rejects_key_substitution_wrong_keys_low_order_x25519_and_bad_boot_proof() {
        let agent_sk = MlDsa87SigningKey::generate().unwrap();
        let agent_pk = agent_sk.verifying_key();
        let impostor_sk = MlDsa87SigningKey::generate().unwrap();
        let host_sk = MlDsa87SigningKey::generate().unwrap();
        let wrong_host_sk = MlDsa87SigningKey::generate().unwrap();
        let boot = host_sk.boot_secret();

        // Low-order X25519 public key rejected by agent.
        let (mut bad_hello, _) = ClientHelloV3State::initiate(None).unwrap();
        bad_hello.x25519_eph = vec![0u8; 32];
        assert!(
            agent_challenge_v3(
                &agent_sk,
                Some(boot.as_slice()),
                &bad_hello,
                RekeyPolicy::default(),
                io::sink(),
                io::empty()
            )
            .is_err()
        );

        // Classical v2 hello (v=2) rejected with ERR_PQ_REQUIRED.
        let (mut v2_hello, _) = ClientHelloV3State::initiate(None).unwrap();
        v2_hello.v = 2;
        let err = agent_challenge_v3(
            &agent_sk,
            Some(boot.as_slice()),
            &v2_hello,
            RekeyPolicy::default(),
            io::sink(),
            io::empty(),
        )
        .err()
        .unwrap();
        assert_eq!(err, ERR_PQ_REQUIRED);

        // Wrong pinned agent identity rejected.
        let (hello, state) = ClientHelloV3State::initiate(Some(&agent_pk)).unwrap();
        let (impostor_ch, _, _) = agent_challenge_v3(
            &impostor_sk,
            Some(boot.as_slice()),
            &hello,
            RekeyPolicy::default(),
            io::sink(),
            io::empty(),
        )
        .unwrap();
        assert!(matches!(
            state.finish(
                &impostor_ch,
                None,
                Some(&agent_pk),
                RekeyPolicy::default(),
                io::sink(),
                io::empty()
            ),
            Err(ClientHandshakeError::AgentIdentity)
        ));

        // MITM mutating mlkem1024_ct or x25519_eph breaks ML-DSA-87 transcript signature.
        for tamper_ct in [false, true] {
            let (hello, state) = ClientHelloV3State::initiate(Some(&agent_pk)).unwrap();
            let (mut ch, _, _) = agent_challenge_v3(
                &agent_sk,
                None,
                &hello,
                RekeyPolicy::default(),
                io::sink(),
                io::empty(),
            )
            .unwrap();
            if tamper_ct {
                ch.mlkem1024_ct.as_mut().unwrap()[0] ^= 0x01;
            } else {
                ch.x25519_eph.as_mut().unwrap()[0] ^= 0x01;
            }
            assert!(matches!(
                state.finish(
                    &ch,
                    None,
                    Some(&agent_pk),
                    RekeyPolicy::default(),
                    io::sink(),
                    io::empty()
                ),
                Err(ClientHandshakeError::AgentIdentity)
            ));
        }

        // First contact with missing or wrong boot proof rejected.
        let (hello, state) = ClientHelloV3State::initiate(None).unwrap();
        let (ch, _, _) = agent_challenge_v3(
            &agent_sk,
            None,
            &hello,
            RekeyPolicy::default(),
            io::sink(),
            io::empty(),
        )
        .unwrap();
        assert!(matches!(
            state.finish(
                &ch,
                Some(boot.as_slice()),
                None,
                RekeyPolicy::default(),
                io::sink(),
                io::empty()
            ),
            Err(ClientHandshakeError::BootProof)
        ));

        // Wrong host ML-DSA-87 request signature rejected with Unauthorized.
        let (hello, state) = ClientHelloV3State::initiate(Some(&agent_pk)).unwrap();
        let mut c2a = Vec::new();
        let (ch, _, _) = agent_challenge_v3(
            &agent_sk,
            None,
            &hello,
            RekeyPolicy::default(),
            io::sink(),
            io::empty(),
        )
        .unwrap();
        let (_, mut cli_w, cli_r) = state
            .finish(
                &ch,
                None,
                Some(&agent_pk),
                RekeyPolicy::default(),
                &mut c2a,
                io::empty(),
            )
            .unwrap();
        let raw_body = br#"{"op":"ping"}"#;
        let digest = request_sig_digest_v3(cli_r.transcript(), raw_body);
        let bad_sig = wrong_host_sk.sign(&digest, REQUEST_V3_DOMAIN).unwrap();
        let signed = format!(
            r#"{{"sig":"{}","req":{}}}"#,
            B64_STD.encode(bad_sig),
            std::str::from_utf8(raw_body).unwrap()
        );
        cli_w.write_frame(FRAME_REQUEST, signed.as_bytes()).unwrap();

        // Re-derive matching agent reader with same transcript/secrets via loopback pair.
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        let srv_agent_sk = agent_sk.clone_key();
        let srv_host_pk = host_sk.verifying_key();
        let t = thread::spawn(move || {
            let (s, _) = ln.accept().unwrap();
            let mut br = BufReader::new(s.try_clone().unwrap());
            let line = read_line_bounded(&mut br).unwrap();
            let h: HelloV3 = serde_json::from_slice(&line).unwrap();
            let (ch, _, mut cr) = agent_challenge_v3(
                &srv_agent_sk,
                None,
                &h,
                RekeyPolicy::default(),
                s.try_clone().unwrap(),
                br,
            )
            .unwrap();
            write_line(&s, &ch).unwrap();
            cr.read_signed_request_raw(&srv_host_pk)
        });
        let s = TcpStream::connect(addr).unwrap();
        let br = BufReader::new(s.try_clone().unwrap());
        let _ = client_handshake_v3(
            s,
            br,
            &wrong_host_sk,
            None,
            Some(&agent_pk),
            &TestReq {
                op: "ping".to_owned(),
                env: Vec::new(),
            },
            RekeyPolicy::default(),
        )
        .unwrap();
        assert!(matches!(
            t.join().unwrap(),
            Err(PqReadRequestError::Unauthorized)
        ));
    }

    #[test]
    fn automatic_frame_rekey_mid_stream_and_epoch_tamper_rejection() {
        let ss_kem = [0xA5u8; MLKEM1024_SS_SIZE];
        let ss_x25519 = [0x5Au8; X25519_KEY_SIZE];
        let transcript = [0x77u8; TRANSCRIPT_V3_SIZE];

        // Trigger rekeying aggressively every 3 frames or 256 bytes.
        let policy = RekeyPolicy::new(3, 256);
        let mut wire = Vec::new();
        let (mut cli_w, _) =
            new_v3_channel_pair(&ss_kem, &ss_x25519, transcript, true, policy, &mut wire, io::empty());

        let mut sent = Vec::new();
        for i in 0..25usize {
            let len = 32 + (i * 19) % 180;
            let payload: Vec<u8> = (0..len).map(|j| ((i * 31 + j * 7) & 0xff) as u8).collect();
            cli_w.write_frame(0, &payload).unwrap();
            sent.push(payload);
        }
        // Also perform an explicit forced mid-stream rekey followed by one final frame.
        let forced_epoch = cli_w.rekey().unwrap();
        cli_w.write_frame(0, b"post-forced-rekey").unwrap();
        sent.push(b"post-forced-rekey".to_vec());

        let cli_epoch = cli_w.epoch();
        let cli_rekeys = cli_w.rekey_count();
        assert!(cli_epoch >= 8, "expected multiple rekeys, got {cli_epoch}");
        assert_eq!(cli_epoch, forced_epoch);
        assert_eq!(cli_rekeys, cli_epoch);
        drop(cli_w);

        let (_, mut agt_r) = new_v3_channel_pair(
            &ss_kem,
            &ss_x25519,
            transcript,
            false,
            policy,
            io::sink(),
            Cursor::new(wire.clone()),
        );
        for (idx, expected) in sent.iter().enumerate() {
            let (typ, got) = agt_r.read_frame().unwrap();
            assert_eq!(typ, 0, "frame {idx} type mismatch");
            assert_eq!(&got, expected, "frame {idx} payload mismatch");
        }
        assert_eq!(agt_r.epoch(), cli_epoch);
        assert_eq!(agt_r.rekey_count(), cli_rekeys);

        // Replaying an epoch-0 frame into an epoch-1 reader MUST fail authentication.
        let mut epoch0_frame = Vec::new();
        let (mut w0, _) = new_v3_channel_pair(
            &ss_kem,
            &ss_x25519,
            transcript,
            true,
            RekeyPolicy::new(100, 1 << 20),
            &mut epoch0_frame,
            io::empty(),
        );
        w0.write_frame(0, b"epoch-zero").unwrap();
        let mut after_rekey = Vec::new();
        let (mut w1, _) = new_v3_channel_pair(
            &ss_kem,
            &ss_x25519,
            transcript,
            true,
            RekeyPolicy::new(100, 1 << 20),
            &mut after_rekey,
            io::empty(),
        );
        w1.rekey().unwrap();
        after_rekey.extend_from_slice(&epoch0_frame);
        let (_, mut r1) = new_v3_channel_pair(
            &ss_kem,
            &ss_x25519,
            transcript,
            false,
            RekeyPolicy::default(),
            io::sink(),
            Cursor::new(after_rekey),
        );
        assert!(matches!(r1.read_frame(), Err(PqFrameError::Auth)));

        // Consecutive empty FRAME_REKEY flood exceeding MAX_CONSECUTIVE_REKEYS MUST be rejected.
        let mut flood = Vec::new();
        let (mut wf, _) = new_v3_channel_pair(
            &ss_kem,
            &ss_x25519,
            transcript,
            true,
            RekeyPolicy::default(),
            &mut flood,
            io::empty(),
        );
        for _ in 0..=MAX_CONSECUTIVE_REKEYS {
            wf.rekey().unwrap();
        }
        wf.write_frame(0, b"after-flood").unwrap();
        let (_, mut rf) = new_v3_channel_pair(
            &ss_kem,
            &ss_x25519,
            transcript,
            false,
            RekeyPolicy::default(),
            io::sink(),
            Cursor::new(flood),
        );
        assert!(matches!(rf.read_frame(), Err(PqFrameError::Protocol(_))));
    }

    #[test]
    fn bench_v3_loopback_handshake_and_rekey_throughput() {
        let agent_sk = MlDsa87SigningKey::generate().unwrap();
        let agent_pk = agent_sk.verifying_key();
        let host_sk = MlDsa87SigningKey::generate().unwrap();
        let host_pk = host_sk.verifying_key();

        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        let iters = 20usize;

        let srv_agent_sk = agent_sk.clone_key();
        let srv_host_pk = host_pk.clone();
        let server = thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(move || {
                for _ in 0..iters {
                    let (stream, _) = ln.accept().unwrap();
                    let _ = stream.set_nodelay(true);
                    let mut br = BufReader::new(stream.try_clone().unwrap());
                    let line = read_line_bounded(&mut br).unwrap();
                    let hello: HelloV3 = serde_json::from_slice(&line).unwrap();
                    let (ch, mut cw, mut cr) = agent_challenge_v3(
                        &srv_agent_sk,
                        None,
                        &hello,
                        RekeyPolicy::default(),
                        stream.try_clone().unwrap(),
                        br,
                    )
                    .unwrap();
                    write_line(&stream, &ch).unwrap();
                    let _raw = cr.read_signed_request_raw(&srv_host_pk).unwrap();
                    cw.write_message(
                        FRAME_RESPONSE,
                        &TestResp {
                            ok: true,
                            version: VERSION_V3.to_owned(),
                        },
                    )
                    .unwrap();
                }
            })
            .unwrap();

        let req = TestReq {
            op: "ping".to_owned(),
            env: Vec::new(),
        };
        let mut samples_us = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let s = TcpStream::connect(addr).unwrap();
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let br = BufReader::new(s.try_clone().unwrap());
            let (_, _cw, mut cr) = client_handshake_v3(
                s,
                br,
                &host_sk,
                None,
                Some(&agent_pk),
                &req,
                RekeyPolicy::default(),
            )
            .unwrap();
            let (typ, _) = cr.read_frame().unwrap();
            assert_eq!(typ, FRAME_RESPONSE);
            samples_us.push(t0.elapsed().as_micros() as u64);
        }
        server.join().unwrap();

        samples_us.sort_unstable();
        let p50_us = samples_us[samples_us.len() / 2];
        let p95_us = samples_us[(samples_us.len() * 95) / 100];
        let mean_us = samples_us.iter().sum::<u64>() as f64 / samples_us.len() as f64;
        eprintln!(
            "kido-auth-v3 loopback TCP handshake ({iters}x): mean={mean_us:.0}us ({:.2}ms) p50={p50_us}us ({:.2}ms) p95={p95_us}us ({:.2}ms)",
            mean_us / 1000.0,
            p50_us as f64 / 1000.0,
            p95_us as f64 / 1000.0,
        );

        // Benchmark 32 KiB AES-256-GCM frames with live automatic FRAME_REKEY.
        let ss_kem = [0x33u8; MLKEM1024_SS_SIZE];
        let ss_x = [0x44u8; X25519_KEY_SIZE];
        let tr = [0x55u8; TRANSCRIPT_V3_SIZE];
        let payload = vec![0xABu8; 32 << 10];
        #[cfg(debug_assertions)]
        let (frame_iters, rekey_bytes) = (256usize, 512u64 << 10);
        #[cfg(not(debug_assertions))]
        let (frame_iters, rekey_bytes) = (2048usize, 4u64 << 20);
        let policy = RekeyPolicy::new(65_536, rekey_bytes);
        let (mut cli_w, _) = new_v3_channel_pair(
            &ss_kem,
            &ss_x,
            tr,
            true,
            policy,
            Vec::<u8>::with_capacity((32 << 10) + 64),
            io::empty(),
        );
        let (_, mut agt_r) = new_v3_channel_pair(
            &ss_kem,
            &ss_x,
            tr,
            false,
            policy,
            io::sink(),
            Cursor::new(Vec::<u8>::new()),
        );
        let t_stream = Instant::now();
        for _ in 0..frame_iters {
            cli_w.w.clear();
            cli_w.write_frame(0, &payload).unwrap();
            std::mem::swap(&mut cli_w.w, agt_r.r.get_mut());
            agt_r.r.set_position(0);
            let (_, got) = agt_r.read_frame().unwrap();
            assert_eq!(got.len(), payload.len());
            std::mem::swap(&mut cli_w.w, agt_r.r.get_mut());
        }
        let elapsed = t_stream.elapsed();
        assert_eq!(cli_w.rekey_count(), agt_r.rekey_count());
        assert!(cli_w.rekey_count() >= 15);
        let total_mib = (frame_iters as f64 * payload.len() as f64) / (1024.0 * 1024.0);
        let mb_s = total_mib / elapsed.as_secs_f64();
        eprintln!(
            "kido-auth-v3 32K AES-256-GCM + auto FRAME_REKEY ({} rekeys / {:.0} MiB): {:.2} MiB/s",
            cli_w.rekey_count(),
            total_mib,
            mb_s
        );
    }
}
