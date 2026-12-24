#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
pub const OP_HELLO_RESUME: &str = "hello_resume";
pub const OP_HELLO_FORK: &str = "hello_fork";

pub const RESUME_TICKET_ID_SIZE: usize = 16;
pub const RESUME_KEY_SIZE: usize = 32;
pub const RESUME_NONCE_SIZE: usize = 16;
pub const RESUME_ACK_SIZE: usize = 32;
pub const FORK_SALT_SIZE: usize = 32;
pub const FORK_ENTROPY_SIZE: usize = 64;
pub const MIGRATE_NONCE_SIZE: usize = 32;

pub const RESUME_MAX_AGE_SECS: u64 = 24 * 60 * 60;
pub const RESUME_MAX_BYTES: u64 = 1 << 30;
pub const RESUME_REPLAY_WINDOW_SIZE: u64 = 64;
pub const RESUME_SEEN_NONCE_CAP: usize = 256;
const MIN_WALL_SECS_FOR_TTL: u64 = 1_700_000_000;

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

pub const KEY_V3_RESUME_MASTER: &[u8] = b"kido-auth-v3 resume master key";
pub const KEY_V3_RESUME_TICKET_ID: &[u8] = b"kido-auth-v3 resume ticket id";
pub const TRANSCRIPT_V3_RESUME_DOMAIN: &[u8] = b"kido-auth-v3 resume transcript\x00";
pub const KEY_V3_RESUME_TO_AGENT: &[u8] = b"kido-aead-v3 resume client to agent";
pub const KEY_V3_RESUME_TO_CLIENT: &[u8] = b"kido-aead-v3 resume agent to client";
pub const REKEY_V3_RESUME_TO_AGENT: &[u8] = b"kido-aead-v3 resume rekey client to agent";
pub const REKEY_V3_RESUME_TO_CLIENT: &[u8] = b"kido-aead-v3 resume rekey agent to client";
pub const RESUME_EARLY_REQ_AAD_DOMAIN: &[u8] = b"kido-auth-v3 resume 0rtt req\x00";
pub const RESUME_ACK_DOMAIN: &[u8] = b"kido-auth-v3 resume ack\x00";

pub const TRANSCRIPT_V3_FORK_DOMAIN: &[u8] = b"kido-auth-v3 fork transcript\x00";
pub const KEY_V3_FORK_TO_AGENT: &[u8] = b"kido-aead-v3 fork client to agent";
pub const KEY_V3_FORK_TO_CLIENT: &[u8] = b"kido-aead-v3 fork agent to client";
pub const REKEY_V3_FORK_TO_AGENT: &[u8] = b"kido-aead-v3 fork rekey client to agent";
pub const REKEY_V3_FORK_TO_CLIENT: &[u8] = b"kido-aead-v3 fork rekey agent to client";
pub const KEY_V3_FORK_CHILD_RESUME: &[u8] = b"kido-auth-v3 fork child resume master";
pub const KEY_V3_FORK_CHILD_TICKET: &[u8] = b"kido-auth-v3 fork child ticket id";
pub const FORK_EARLY_REQ_AAD_DOMAIN: &[u8] = b"kido-auth-v3 fork 0rtt req\x00";
pub const FORK_ACK_DOMAIN: &[u8] = b"kido-auth-v3 fork ack\x00";
pub const KEY_V3_FORK_ATTEMPT_BASE: &[u8] = b"kido-auth-v3 fork attempt base";
pub const KEY_V3_FORK_TO_AGENT_ATTEMPT: &[u8] = b"kido-aead-v3 fork client to agent attempt";
pub const KEY_V3_FORK_TO_CLIENT_ATTEMPT: &[u8] = b"kido-aead-v3 fork agent to client attempt";
pub const FORK_ACK_ATTEMPT_DOMAIN: &[u8] = b"kido-auth-v3 fork ack attempt\x00";
pub const FORK_MIX_CHILD_RESUME_DOMAIN: &[u8] = b"kido-auth-v3 fork mix child resume";
pub const FORK_MIX_CHILD_TICKET_DOMAIN: &[u8] = b"kido-auth-v3 fork mix child ticket";
pub const MIGRATE_REKEY_RESUME_DOMAIN: &[u8] = b"kido-auth-v3 migrate resume key";
pub const MIGRATE_REKEY_TICKET_DOMAIN: &[u8] = b"kido-auth-v3 migrate ticket id";

pub const ERR_PQ_REQUIRED: &str =
    "post-quantum kido-auth-v3 required; classical kido-auth-v2 rejected";
pub const ERR_REKEM_REQUIRED: &str = "kido-auth-v3 full re-KEM handshake required";
pub const ERR_STRICT_FULL_V3_REQUIRED: &str =
    "strict isolation requires full kido-auth-v3 handshake";
pub const ERR_REPLAY_DETECTED: &str = "kido-auth-v3 replay or duplicate nonce rejected";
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

    #[must_use]
    pub fn ok_ack(proof: [u8; RESUME_ACK_SIZE]) -> Self {
        Self {
            v: PROTOCOL_VERSION_V3,
            ok: true,
            error: None,
            nonce: None,
            key: None,
            x25519_eph: None,
            mlkem1024_ct: None,
            sig: None,
            proof: Some(proof.to_vec()),
        }
    }

    #[must_use]
    pub fn ok_ack_with_nonce(proof: [u8; RESUME_ACK_SIZE], nonce: [u8; NONCE_SIZE]) -> Self {
        Self {
            v: PROTOCOL_VERSION_V3,
            ok: true,
            error: None,
            nonce: Some(nonce.to_vec()),
            key: None,
            x25519_eph: None,
            mlkem1024_ct: None,
            sig: None,
            proof: Some(proof.to_vec()),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HelloResumeV3 {
    pub v: u8,
    #[serde(default, deserialize_with = "de_null_default")]
    pub op: String,
    #[serde(
        default,
        deserialize_with = "de_opt_b64",
        serialize_with = "ser_vec_b64"
    )]
    pub ticket_id: Vec<u8>,
    #[serde(default)]
    pub counter: u64,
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
    pub sealed_req: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HelloForkV3 {
    pub v: u8,
    #[serde(default, deserialize_with = "de_null_default")]
    pub op: String,
    #[serde(
        default,
        deserialize_with = "de_opt_b64",
        serialize_with = "ser_vec_b64"
    )]
    pub ticket_id: Vec<u8>,
    #[serde(
        default,
        deserialize_with = "de_opt_b64",
        serialize_with = "ser_vec_b64"
    )]
    pub fork_salt: Vec<u8>,
    #[serde(
        default,
        deserialize_with = "de_opt_b64",
        serialize_with = "ser_vec_b64"
    )]
    pub guest_entropy: Vec<u8>,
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
    pub sealed_req: Vec<u8>,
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
    let (to_agent, to_client, _) =
        derive_v3_channel_and_resume_keys(ss_mlkem1024, ss_x25519, transcript);
    (to_agent, to_client)
}

#[derive(Clone)]
pub struct ResumeKeyMaterial {
    pub ticket_id: [u8; RESUME_TICKET_ID_SIZE],
    pub master_key: Zeroizing<[u8; RESUME_KEY_SIZE]>,
}

impl fmt::Debug for ResumeKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumeKeyMaterial")
            .field("ticket_id_len", &self.ticket_id.len())
            .finish_non_exhaustive()
    }
}

impl ResumeKeyMaterial {
    #[must_use]
    pub fn new(
        ticket_id: [u8; RESUME_TICKET_ID_SIZE],
        master_key: [u8; RESUME_KEY_SIZE],
    ) -> Self {
        Self {
            ticket_id,
            master_key: Zeroizing::new(master_key),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResumePolicy {
    pub max_age: Duration,
    pub max_bytes: u64,
}

impl Default for ResumePolicy {
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(RESUME_MAX_AGE_SECS),
            max_bytes: RESUME_MAX_BYTES,
        }
    }
}

impl ResumePolicy {
    #[must_use]
    pub const fn new(max_age: Duration, max_bytes: u64) -> Self {
        Self { max_age, max_bytes }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeError {
    ReKemRequired,
    StrictRequired,
    ReplayDetected,
    InvalidTicket,
    AuthFailed,
    Protocol(String),
}

impl fmt::Display for ResumeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReKemRequired => write!(f, "{ERR_REKEM_REQUIRED}"),
            Self::StrictRequired => write!(f, "{ERR_STRICT_FULL_V3_REQUIRED}"),
            Self::ReplayDetected => write!(f, "{ERR_REPLAY_DETECTED}"),
            Self::InvalidTicket => write!(f, "{ERR_UNAUTHORIZED}"),
            Self::AuthFailed => write!(f, "{ERR_UNAUTHORIZED}"),
            Self::Protocol(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for ResumeError {}

fn current_wall_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Sliding replay counter window plus bounded nonce uniqueness tracker for `v3-resume`.
#[derive(Debug, Clone)]
pub struct ResumeReplayWindow {
    max_counter: u64,
    seen_mask: u64,
    seen_nonces: VecDeque<[u8; RESUME_NONCE_SIZE]>,
}

impl Default for ResumeReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ResumeReplayWindow {
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_counter: 0,
            seen_mask: 0,
            seen_nonces: VecDeque::with_capacity(32),
        }
    }

    #[must_use]
    pub fn max_counter(&self) -> u64 {
        self.max_counter
    }

    #[must_use]
    pub fn would_accept(&self, counter: u64, nonce: &[u8; RESUME_NONCE_SIZE]) -> bool {
        if counter == 0 || nonce.iter().all(|&b| b == 0) {
            return false;
        }
        if self.seen_nonces.iter().any(|seen| ct_eq(seen, nonce)) {
            return false;
        }
        if self.max_counter == 0 || counter > self.max_counter {
            return true;
        }
        let delta = self.max_counter - counter;
        if delta >= RESUME_REPLAY_WINDOW_SIZE {
            return false;
        }
        (self.seen_mask & (1u64 << delta)) == 0
    }

    pub fn check_and_mark(&mut self, counter: u64, nonce: [u8; RESUME_NONCE_SIZE]) -> bool {
        if !self.would_accept(counter, &nonce) {
            return false;
        }
        if self.max_counter == 0 {
            self.max_counter = counter;
            self.seen_mask = 1;
        } else if counter > self.max_counter {
            let shift = counter - self.max_counter;
            if shift >= RESUME_REPLAY_WINDOW_SIZE {
                self.seen_mask = 1;
            } else {
                self.seen_mask = (self.seen_mask << shift) | 1;
            }
            self.max_counter = counter;
        } else {
            let delta = self.max_counter - counter;
            self.seen_mask |= 1u64 << delta;
        }
        if self.seen_nonces.len() >= RESUME_SEEN_NONCE_CAP {
            self.seen_nonces.pop_front();
        }
        self.seen_nonces.push_back(nonce);
        true
    }
}

/// Agent-side state for an established `v3` resumption master key, enforcing replay rejection
/// and the mandatory 24h / 1 GiB re-KEM rotation ceiling.
pub struct ResumeSessionState {
    ticket: ResumeKeyMaterial,
    created_mono: Instant,
    created_wall_secs: u64,
    bytes_used: Arc<AtomicU64>,
    replay: ResumeReplayWindow,
    generation: u64,
}

impl ResumeSessionState {
    #[must_use]
    pub fn new(ticket: ResumeKeyMaterial, generation: u64) -> Self {
        Self::new_at(ticket, generation, Instant::now(), current_wall_secs())
    }

    #[must_use]
    pub fn new_at(
        ticket: ResumeKeyMaterial,
        generation: u64,
        created_mono: Instant,
        created_wall_secs: u64,
    ) -> Self {
        Self {
            ticket,
            created_mono,
            created_wall_secs,
            bytes_used: Arc::new(AtomicU64::new(0)),
            replay: ResumeReplayWindow::new(),
            generation,
        }
    }

    #[must_use]
    pub fn ticket(&self) -> &ResumeKeyMaterial {
        &self.ticket
    }

    #[must_use]
    pub fn ticket_id(&self) -> &[u8; RESUME_TICKET_ID_SIZE] {
        &self.ticket.ticket_id
    }

    #[must_use]
    pub fn master_key(&self) -> &[u8; RESUME_KEY_SIZE] {
        &self.ticket.master_key
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn bytes_used(&self) -> u64 {
        self.bytes_used.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn bytes_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.bytes_used)
    }

    pub fn record_bytes(&self, n: u64) -> u64 {
        self.bytes_used.fetch_add(n, Ordering::AcqRel).saturating_add(n)
    }

    #[must_use]
    pub fn is_rekem_required(
        &self,
        policy: ResumePolicy,
        now_mono: Instant,
        now_wall_secs: u64,
    ) -> bool {
        if now_mono.saturating_duration_since(self.created_mono) >= policy.max_age {
            return true;
        }
        if self.created_wall_secs >= MIN_WALL_SECS_FOR_TTL
            && now_wall_secs >= self.created_wall_secs
            && now_wall_secs - self.created_wall_secs >= policy.max_age.as_secs()
        {
            return true;
        }
        if self.bytes_used.load(Ordering::Acquire) >= policy.max_bytes {
            return true;
        }
        false
    }

    #[must_use]
    pub fn replay_window(&self) -> &ResumeReplayWindow {
        &self.replay
    }

    pub fn replay_window_mut(&mut self) -> &mut ResumeReplayWindow {
        &mut self.replay
    }
}

/// Derives directional `(to_agent, to_client)` keys and the `v3` resumption master key/ticket ID
/// from a completed hybrid `ML-KEM-1024 + X25519` handshake.
#[must_use]
pub fn derive_v3_channel_and_resume_keys(
    ss_mlkem1024: &[u8; MLKEM1024_SS_SIZE],
    ss_x25519: &[u8; X25519_KEY_SIZE],
    transcript: &[u8; TRANSCRIPT_V3_SIZE],
) -> (DirectionKeyMaterial, DirectionKeyMaterial, ResumeKeyMaterial) {
    let mut ikm = Zeroizing::new([0u8; MLKEM1024_SS_SIZE + X25519_KEY_SIZE]);
    ikm[..MLKEM1024_SS_SIZE].copy_from_slice(ss_mlkem1024);
    ikm[MLKEM1024_SS_SIZE..].copy_from_slice(ss_x25519);
    let hk = Hkdf::<Sha512>::new(Some(transcript), &*ikm);
    let to_agent = DirectionKeyMaterial::from_hkdf(&hk, KEY_V3_TO_AGENT, REKEY_V3_TO_AGENT);
    let to_client = DirectionKeyMaterial::from_hkdf(&hk, KEY_V3_TO_CLIENT, REKEY_V3_TO_CLIENT);
    let mut master_key = Zeroizing::new([0u8; RESUME_KEY_SIZE]);
    hk.expand(KEY_V3_RESUME_MASTER, &mut *master_key)
        .expect("32-byte HKDF-SHA512 resume key is valid");
    let mut ticket_id = [0u8; RESUME_TICKET_ID_SIZE];
    hk.expand(KEY_V3_RESUME_TICKET_ID, &mut ticket_id)
        .expect("16-byte HKDF-SHA512 ticket id is valid");
    (
        to_agent,
        to_client,
        ResumeKeyMaterial {
            ticket_id,
            master_key,
        },
    )
}

#[must_use]
pub fn resume_transcript_v3(
    ticket_id: &[u8; RESUME_TICKET_ID_SIZE],
    counter: u64,
    client_nonce: &[u8; RESUME_NONCE_SIZE],
) -> [u8; TRANSCRIPT_V3_SIZE] {
    let mut h = Sha512::new();
    h.update(TRANSCRIPT_V3_RESUME_DOMAIN);
    h.update(VERSION_V3.as_bytes());
    h.update(ticket_id);
    h.update(counter.to_be_bytes());
    h.update(client_nonce);
    h.finalize().into()
}

/// Derives per-connection `(to_agent, to_client, ack)` key material for `v3-resume` (0-RTT)
/// using `HKDF-SHA512(master_key, resume_transcript)`.
#[must_use]
pub fn derive_v3_resume_keys(
    master_key: &[u8; RESUME_KEY_SIZE],
    transcript: &[u8; TRANSCRIPT_V3_SIZE],
) -> (DirectionKeyMaterial, DirectionKeyMaterial, [u8; RESUME_ACK_SIZE]) {
    let hk = Hkdf::<Sha512>::new(Some(transcript), master_key);
    let to_agent =
        DirectionKeyMaterial::from_hkdf(&hk, KEY_V3_RESUME_TO_AGENT, REKEY_V3_RESUME_TO_AGENT);
    let to_client =
        DirectionKeyMaterial::from_hkdf(&hk, KEY_V3_RESUME_TO_CLIENT, REKEY_V3_RESUME_TO_CLIENT);
    let mut ack = [0u8; RESUME_ACK_SIZE];
    hk.expand(RESUME_ACK_DOMAIN, &mut ack)
        .expect("32-byte HKDF-SHA512 resume ack is valid");
    (to_agent, to_client, ack)
}

pub struct ForkDerivedKeys {
    pub to_agent: DirectionKeyMaterial,
    pub to_client: DirectionKeyMaterial,
    pub attempt_base: Zeroizing<[u8; RESUME_KEY_SIZE]>,
    pub child_resume: ResumeKeyMaterial,
    pub ack: [u8; RESUME_ACK_SIZE],
    pub transcript: [u8; TRANSCRIPT_V3_SIZE],
}

/// Derives per-attempt directional keys and ack MAC bound to both a fresh 32-byte client
/// `client_nonce` and a fresh 32-byte agent `ack_nonce` so retrying, replaying, or MITM-replaying
/// a `HelloForkV3` / `ChallengeV3` never reuses an AES-256-GCM `(key, nonce)` pair.
pub fn derive_v3_fork_attempt_keys(
    attempt_base: &[u8; RESUME_KEY_SIZE],
    parent_ticket_id: &[u8; RESUME_TICKET_ID_SIZE],
    client_nonce: &[u8; NONCE_SIZE],
    ack_nonce: &[u8; NONCE_SIZE],
) -> Result<(DirectionKeyMaterial, DirectionKeyMaterial, [u8; RESUME_ACK_SIZE]), String> {
    if client_nonce.iter().all(|&b| b == 0) {
        return Err("fork client_nonce must be non-zero".to_owned());
    }
    if ack_nonce.iter().all(|&b| b == 0) {
        return Err("fork ack_nonce must be non-zero".to_owned());
    }
    let mut salt = [0u8; NONCE_SIZE * 2];
    salt[..NONCE_SIZE].copy_from_slice(client_nonce);
    salt[NONCE_SIZE..].copy_from_slice(ack_nonce);
    let hk = Hkdf::<Sha512>::new(Some(&salt), attempt_base);

    let mut info_agent =
        Vec::with_capacity(KEY_V3_FORK_TO_AGENT_ATTEMPT.len() + RESUME_TICKET_ID_SIZE);
    info_agent.extend_from_slice(KEY_V3_FORK_TO_AGENT_ATTEMPT);
    info_agent.extend_from_slice(parent_ticket_id);
    let to_agent = DirectionKeyMaterial::from_hkdf(&hk, &info_agent, REKEY_V3_FORK_TO_AGENT);

    let mut info_client =
        Vec::with_capacity(KEY_V3_FORK_TO_CLIENT_ATTEMPT.len() + RESUME_TICKET_ID_SIZE);
    info_client.extend_from_slice(KEY_V3_FORK_TO_CLIENT_ATTEMPT);
    info_client.extend_from_slice(parent_ticket_id);
    let to_client = DirectionKeyMaterial::from_hkdf(&hk, &info_client, REKEY_V3_FORK_TO_CLIENT);

    let mut ack = [0u8; RESUME_ACK_SIZE];
    let mut info_ack = Vec::with_capacity(FORK_ACK_ATTEMPT_DOMAIN.len() + RESUME_TICKET_ID_SIZE);
    info_ack.extend_from_slice(FORK_ACK_ATTEMPT_DOMAIN);
    info_ack.extend_from_slice(parent_ticket_id);
    hk.expand(&info_ack, &mut ack)
        .expect("32-byte HKDF-SHA512 fork attempt ack is valid");

    Ok((to_agent, to_client, ack))
}

#[must_use]
pub fn fork_transcript_v3(
    parent_ticket_id: &[u8; RESUME_TICKET_ID_SIZE],
    fork_salt: &[u8; FORK_SALT_SIZE],
    guest_entropy: &[u8; FORK_ENTROPY_SIZE],
) -> [u8; TRANSCRIPT_V3_SIZE] {
    let mut h = Sha512::new();
    h.update(TRANSCRIPT_V3_FORK_DOMAIN);
    h.update(VERSION_V3.as_bytes());
    h.update(parent_ticket_id);
    h.update(fork_salt);
    h.update(guest_entropy);
    h.finalize().into()
}

/// Derives isolated per-fork directional channel keys and child resumption key material via
/// `HKDF-SHA512(parent_resume_key, fork_salt || guest_entropy)` bound to `parent_ticket_id`.
pub fn derive_v3_fork_keys(
    parent_resume_key: &[u8; RESUME_KEY_SIZE],
    parent_ticket_id: &[u8; RESUME_TICKET_ID_SIZE],
    fork_salt: &[u8; FORK_SALT_SIZE],
    guest_entropy: &[u8],
) -> Result<ForkDerivedKeys, String> {
    let entropy_arr: &[u8; FORK_ENTROPY_SIZE] = guest_entropy
        .try_into()
        .map_err(|_| format!("fork_entropy must be {FORK_ENTROPY_SIZE} bytes"))?;
    let mut salt = Zeroizing::new([0u8; FORK_SALT_SIZE + FORK_ENTROPY_SIZE]);
    salt[..FORK_SALT_SIZE].copy_from_slice(fork_salt);
    salt[FORK_SALT_SIZE..].copy_from_slice(entropy_arr);
    let hk = Hkdf::<Sha512>::new(Some(&*salt), parent_resume_key);
    let transcript = fork_transcript_v3(parent_ticket_id, fork_salt, entropy_arr);

    let mut info_agent = Vec::with_capacity(KEY_V3_FORK_TO_AGENT.len() + RESUME_TICKET_ID_SIZE);
    info_agent.extend_from_slice(KEY_V3_FORK_TO_AGENT);
    info_agent.extend_from_slice(parent_ticket_id);
    let to_agent = DirectionKeyMaterial::from_hkdf(&hk, &info_agent, REKEY_V3_FORK_TO_AGENT);

    let mut info_client = Vec::with_capacity(KEY_V3_FORK_TO_CLIENT.len() + RESUME_TICKET_ID_SIZE);
    info_client.extend_from_slice(KEY_V3_FORK_TO_CLIENT);
    info_client.extend_from_slice(parent_ticket_id);
    let to_client = DirectionKeyMaterial::from_hkdf(&hk, &info_client, REKEY_V3_FORK_TO_CLIENT);

    let mut child_master = Zeroizing::new([0u8; RESUME_KEY_SIZE]);
    let mut info_child =
        Vec::with_capacity(KEY_V3_FORK_CHILD_RESUME.len() + RESUME_TICKET_ID_SIZE);
    info_child.extend_from_slice(KEY_V3_FORK_CHILD_RESUME);
    info_child.extend_from_slice(parent_ticket_id);
    hk.expand(&info_child, &mut *child_master)
        .expect("32-byte HKDF-SHA512 child resume key is valid");

    let mut child_ticket_id = [0u8; RESUME_TICKET_ID_SIZE];
    let mut info_tid = Vec::with_capacity(KEY_V3_FORK_CHILD_TICKET.len() + RESUME_TICKET_ID_SIZE);
    info_tid.extend_from_slice(KEY_V3_FORK_CHILD_TICKET);
    info_tid.extend_from_slice(parent_ticket_id);
    hk.expand(&info_tid, &mut child_ticket_id)
        .expect("16-byte HKDF-SHA512 child ticket id is valid");

    let mut attempt_base = Zeroizing::new([0u8; RESUME_KEY_SIZE]);
    let mut info_base =
        Vec::with_capacity(KEY_V3_FORK_ATTEMPT_BASE.len() + RESUME_TICKET_ID_SIZE);
    info_base.extend_from_slice(KEY_V3_FORK_ATTEMPT_BASE);
    info_base.extend_from_slice(parent_ticket_id);
    hk.expand(&info_base, &mut *attempt_base)
        .expect("32-byte HKDF-SHA512 fork attempt base is valid");

    let mut ack = [0u8; RESUME_ACK_SIZE];
    let mut info_ack = Vec::with_capacity(FORK_ACK_DOMAIN.len() + RESUME_TICKET_ID_SIZE);
    info_ack.extend_from_slice(FORK_ACK_DOMAIN);
    info_ack.extend_from_slice(parent_ticket_id);
    hk.expand(&info_ack, &mut ack)
        .expect("32-byte HKDF-SHA512 fork ack is valid");

    Ok(ForkDerivedKeys {
        to_agent,
        to_client,
        attempt_base,
        child_resume: ResumeKeyMaterial {
            ticket_id: child_ticket_id,
            master_key: child_master,
        },
        ack,
        transcript,
    })
}

/// Mixes optional host-supplied confidential entropy into a fork-derived child resume key.
#[must_use]
pub fn mix_child_resume_key(
    derived: &ResumeKeyMaterial,
    extra_secret: &[u8; RESUME_KEY_SIZE],
) -> ResumeKeyMaterial {
    let hk = Hkdf::<Sha512>::new(Some(extra_secret), &*derived.master_key);
    let mut master_key = Zeroizing::new([0u8; RESUME_KEY_SIZE]);
    hk.expand(FORK_MIX_CHILD_RESUME_DOMAIN, &mut *master_key)
        .expect("32-byte HKDF-SHA512 mixed resume key is valid");
    let mut ticket_id = [0u8; RESUME_TICKET_ID_SIZE];
    hk.expand(FORK_MIX_CHILD_TICKET_DOMAIN, &mut ticket_id)
        .expect("16-byte HKDF-SHA512 mixed ticket id is valid");
    ResumeKeyMaterial {
        ticket_id,
        master_key,
    }
}

/// Derives fresh post-cutover destination node resumption key material for `OP_MIGRATE_REKEY`.
#[must_use]
pub fn derive_v3_migrate_resume_key(
    base_secret: &[u8],
    migrate_nonce: &[u8; MIGRATE_NONCE_SIZE],
    dest_host_key: &[u8],
) -> ResumeKeyMaterial {
    let mut salt = Zeroizing::new(Vec::with_capacity(migrate_nonce.len() + dest_host_key.len()));
    salt.extend_from_slice(migrate_nonce);
    salt.extend_from_slice(dest_host_key);
    let hk = Hkdf::<Sha512>::new(Some(&salt), base_secret);
    let mut master_key = Zeroizing::new([0u8; RESUME_KEY_SIZE]);
    hk.expand(MIGRATE_REKEY_RESUME_DOMAIN, &mut *master_key)
        .expect("32-byte HKDF-SHA512 migrate resume key is valid");
    let mut ticket_id = [0u8; RESUME_TICKET_ID_SIZE];
    hk.expand(MIGRATE_REKEY_TICKET_DOMAIN, &mut ticket_id)
        .expect("16-byte HKDF-SHA512 migrate ticket id is valid");
    ResumeKeyMaterial {
        ticket_id,
        master_key,
    }
}

fn early_req_aad(domain: &[u8], transcript: &[u8; TRANSCRIPT_V3_SIZE]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(domain.len() + TRANSCRIPT_V3_SIZE);
    aad.extend_from_slice(domain);
    aad.extend_from_slice(transcript);
    aad
}

fn seal_early_req(
    cipher: &Cipher,
    aad_domain: &[u8],
    transcript: &[u8; TRANSCRIPT_V3_SIZE],
    raw_req: &[u8],
) -> Result<Vec<u8>, String> {
    if raw_req.is_empty() || raw_req.len() >= MAX_LINE {
        return Err(format!(
            "early request length {} out of bounds (1..{MAX_LINE})",
            raw_req.len()
        ));
    }
    let aad = early_req_aad(aad_domain, transcript);
    let nonce = seq_nonce(0);
    let mut buf = Vec::with_capacity(raw_req.len() + GCM_TAG_SIZE);
    buf.extend_from_slice(raw_req);
    let tag = cipher
        .encrypt_in_place_detached(&nonce, &aad, &mut buf)
        .map_err(|()| "early request AES-256-GCM encryption failed".to_string())?;
    buf.extend_from_slice(&tag);
    Ok(buf)
}

fn open_early_req(
    cipher: &Cipher,
    aad_domain: &[u8],
    transcript: &[u8; TRANSCRIPT_V3_SIZE],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ResumeError> {
    if sealed.len() < GCM_TAG_SIZE + 2 || sealed.len() > MAX_LINE + GCM_TAG_SIZE {
        return Err(ResumeError::AuthFailed);
    }
    let ct_len = sealed.len() - GCM_TAG_SIZE;
    let aad = early_req_aad(aad_domain, transcript);
    let nonce = seq_nonce(0);
    let mut buf = Zeroizing::new(sealed[..ct_len].to_vec());
    let tag: &[u8; GCM_TAG_SIZE] = sealed[ct_len..].try_into().expect("16-byte GCM tag");
    cipher
        .decrypt_in_place_detached(&nonce, &aad, &mut buf, tag)
        .map_err(|()| ResumeError::AuthFailed)?;
    Ok(buf)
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
    byte_budget: Option<Arc<AtomicU64>>,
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

    pub fn set_byte_budget(&mut self, budget: Arc<AtomicU64>) {
        self.byte_budget = Some(budget);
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
        if let Some(ref budget) = self.byte_budget {
            budget.fetch_add(payload.len() as u64, Ordering::Relaxed);
        }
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
    byte_budget: Option<Arc<AtomicU64>>,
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

    pub fn set_byte_budget(&mut self, budget: Arc<AtomicU64>) {
        self.byte_budget = Some(budget);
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
                    if let Some(ref budget) = self.byte_budget {
                        budget.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    }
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
        let total = n.checked_add(GCM_TAG_SIZE).ok_or(PqFrameError::TooLarge)?;
        const INIT_CAP: usize = 16 * 1024;
        const CHUNK: usize = 64 * 1024;
        let mut buf = Vec::with_capacity(total.min(INIT_CAP));
        let mut scratch = [0u8; 8192];
        while buf.len() < total {
            let want = (total - buf.len()).min(scratch.len());
            match self.r.read(&mut scratch[..want]) {
                Ok(0) => {
                    return Err(PqFrameError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF in frame payload",
                    )));
                }
                Ok(got) => {
                    if buf.capacity() < buf.len() + got {
                        let grow = (total - buf.len()).min(buf.capacity().clamp(INIT_CAP, CHUNK));
                        buf.reserve(grow.max(got));
                    }
                    buf.extend_from_slice(&scratch[..got]);
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(PqFrameError::Io(e)),
            }
        }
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
            byte_budget: None,
            wbuf: Vec::new(),
            werr: None,
        },
        PqChannelReader {
            r,
            keys: open,
            rseq: 0,
            bytes_in_epoch: 0,
            rekey_count: 0,
            byte_budget: None,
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
    pub resume_key: ResumeKeyMaterial,
}

/// Core agent side of `kido-auth-v3`: validates `HelloV3`, runs hybrid `ML-KEM-1024 + X25519`,
/// derives directional `AES-256-GCM` + `HKDF-SHA512` ratchet keys and resumption master material,
/// and signs the `SHA-512` transcript with `ML-DSA-87`.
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

    let (to_agent, to_client, resume_key) =
        derive_v3_channel_and_resume_keys(&ss_mlkem, &ss_x25519, &transcript);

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
        resume_key,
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
        byte_budget: None,
        wbuf: Vec::new(),
        werr: None,
    };
    let cr = PqChannelReader {
        r,
        keys: parts.open,
        rseq: 0,
        bytes_in_epoch: 0,
        rekey_count: 0,
        byte_budget: None,
        rerr: None,
        transcript: parts.transcript,
    };
    Ok((parts.challenge, cw, cr))
}

pub struct AgentResumeV3Parts {
    pub challenge: ChallengeV3,
    pub seal: DirectionKeyMaterial,
    pub open: DirectionKeyMaterial,
    pub raw_req: Zeroizing<Vec<u8>>,
    pub transcript: [u8; TRANSCRIPT_V3_SIZE],
    pub counter: u64,
    pub nonce: [u8; RESUME_NONCE_SIZE],
}

/// Verifies and decrypts a 0-RTT `HelloResumeV3` against `ticket` without mutating replay state.
/// Callers MUST commit `(counter, nonce)` into `ResumeReplayWindow` only after this succeeds.
pub fn agent_verify_resume_v3_candidate(
    ticket: &ResumeKeyMaterial,
    hello: &HelloResumeV3,
) -> Result<AgentResumeV3Parts, ResumeError> {
    if hello.v != PROTOCOL_VERSION_V3 {
        return Err(ResumeError::Protocol(ERR_PQ_REQUIRED.to_owned()));
    }
    if hello.op != OP_HELLO_RESUME {
        return Err(ResumeError::Protocol("hello_resume: unexpected op".to_owned()));
    }
    let tid: [u8; RESUME_TICKET_ID_SIZE] = hello
        .ticket_id
        .as_slice()
        .try_into()
        .map_err(|_| ResumeError::InvalidTicket)?;
    if !ct_eq(&tid, &ticket.ticket_id) {
        return Err(ResumeError::InvalidTicket);
    }
    if hello.counter == 0 {
        return Err(ResumeError::ReplayDetected);
    }
    let nonce: [u8; RESUME_NONCE_SIZE] = hello
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| ResumeError::Protocol("hello_resume: invalid nonce length".to_owned()))?;
    if nonce.iter().all(|&b| b == 0) {
        return Err(ResumeError::ReplayDetected);
    }

    let transcript = resume_transcript_v3(&tid, hello.counter, &nonce);
    let (to_agent, to_client, ack) = derive_v3_resume_keys(&ticket.master_key, &transcript);
    let raw_req = open_early_req(
        to_agent.cipher(),
        RESUME_EARLY_REQ_AAD_DOMAIN,
        &transcript,
        &hello.sealed_req,
    )?;

    Ok(AgentResumeV3Parts {
        challenge: ChallengeV3::ok_ack(ack),
        seal: to_client,
        open: to_agent,
        raw_req,
        transcript,
        counter: hello.counter,
        nonce,
    })
}

/// Validates and accepts a 0-RTT `HelloResumeV3` against `state`, enforcing the 24h / 1 GiB
/// re-KEM ceiling, replay counter window, and nonce uniqueness without mutating replay state
/// on authentication failures.
pub fn agent_accept_resume_v3(
    state: &mut ResumeSessionState,
    policy: ResumePolicy,
    hello: &HelloResumeV3,
    now_mono: Instant,
    now_wall_secs: u64,
) -> Result<AgentResumeV3Parts, ResumeError> {
    if state.is_rekem_required(policy, now_mono, now_wall_secs) {
        return Err(ResumeError::ReKemRequired);
    }
    let tid: [u8; RESUME_TICKET_ID_SIZE] = hello
        .ticket_id
        .as_slice()
        .try_into()
        .map_err(|_| ResumeError::InvalidTicket)?;
    if !ct_eq(&tid, state.ticket_id()) {
        return Err(ResumeError::InvalidTicket);
    }
    let nonce: [u8; RESUME_NONCE_SIZE] = hello
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| ResumeError::Protocol("hello_resume: invalid nonce length".to_owned()))?;
    if !state.replay.would_accept(hello.counter, &nonce) {
        return Err(ResumeError::ReplayDetected);
    }

    let parts = agent_verify_resume_v3_candidate(&state.ticket, hello)?;
    if !state.replay.check_and_mark(parts.counter, parts.nonce) {
        return Err(ResumeError::ReplayDetected);
    }
    state.record_bytes(hello.sealed_req.len() as u64);
    Ok(parts)
}

pub struct AgentForkV3Parts {
    pub challenge: ChallengeV3,
    pub seal: DirectionKeyMaterial,
    pub open: DirectionKeyMaterial,
    pub child_resume: ResumeKeyMaterial,
    pub raw_req: Zeroizing<Vec<u8>>,
    pub transcript: [u8; TRANSCRIPT_V3_SIZE],
    pub fork_salt: [u8; FORK_SALT_SIZE],
    pub guest_entropy: [u8; FORK_ENTROPY_SIZE],
}

/// Validates and decrypts a 0-RTT `HelloForkV3` using
/// `HKDF-SHA512(parent_resume_key, fork_salt || guest_entropy)`.
pub fn agent_accept_fork_v3(
    parent_ticket: &ResumeKeyMaterial,
    hello: &HelloForkV3,
) -> Result<AgentForkV3Parts, ResumeError> {
    if hello.v != PROTOCOL_VERSION_V3 {
        return Err(ResumeError::Protocol(ERR_PQ_REQUIRED.to_owned()));
    }
    if hello.op != OP_HELLO_FORK {
        return Err(ResumeError::Protocol("hello_fork: unexpected op".to_owned()));
    }
    let tid: [u8; RESUME_TICKET_ID_SIZE] = hello
        .ticket_id
        .as_slice()
        .try_into()
        .map_err(|_| ResumeError::InvalidTicket)?;
    if !ct_eq(&tid, &parent_ticket.ticket_id) {
        return Err(ResumeError::InvalidTicket);
    }
    let fork_salt: [u8; FORK_SALT_SIZE] = hello
        .fork_salt
        .as_slice()
        .try_into()
        .map_err(|_| ResumeError::Protocol("hello_fork: invalid fork_salt length".to_owned()))?;
    if fork_salt.iter().all(|&b| b == 0) {
        return Err(ResumeError::ReplayDetected);
    }
    let guest_entropy: [u8; FORK_ENTROPY_SIZE] = hello
        .guest_entropy
        .as_slice()
        .try_into()
        .map_err(|_| ResumeError::Protocol("hello_fork: invalid guest_entropy length".to_owned()))?;
    let client_nonce: [u8; NONCE_SIZE] = hello
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| ResumeError::Protocol("hello_fork: invalid client nonce length".to_owned()))?;
    if client_nonce.iter().all(|&b| b == 0) {
        return Err(ResumeError::ReplayDetected);
    }

    let derived = derive_v3_fork_keys(
        &parent_ticket.master_key,
        &parent_ticket.ticket_id,
        &fork_salt,
        &guest_entropy,
    )
    .map_err(ResumeError::Protocol)?;

    let raw_req = open_early_req(
        derived.to_agent.cipher(),
        FORK_EARLY_REQ_AAD_DOMAIN,
        &derived.transcript,
        &hello.sealed_req,
    )?;

    let mut ack_nonce = [0u8; NONCE_SIZE];
    loop {
        OsRng.fill_bytes(&mut ack_nonce);
        if ack_nonce.iter().any(|&b| b != 0) {
            break;
        }
    }
    let (attempt_to_agent, attempt_to_client, attempt_ack) = derive_v3_fork_attempt_keys(
        &derived.attempt_base,
        &parent_ticket.ticket_id,
        &client_nonce,
        &ack_nonce,
    )
    .map_err(ResumeError::Protocol)?;

    Ok(AgentForkV3Parts {
        challenge: ChallengeV3::ok_ack_with_nonce(attempt_ack, ack_nonce),
        seal: attempt_to_client,
        open: attempt_to_agent,
        child_resume: derived.child_resume,
        raw_req,
        transcript: derived.transcript,
        fork_salt,
        guest_entropy,
    })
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

    pub fn finish_with_resume<W, R>(
        self,
        challenge: &ChallengeV3,
        boot_secret: Option<&[u8]>,
        pinned_agent_pk: Option<&MlDsa87VerifyingKey>,
        rekey_policy: RekeyPolicy,
        w: W,
        r: R,
    ) -> Result<
        (
            MlDsa87VerifyingKey,
            ResumeKeyMaterial,
            PqChannelWriter<W>,
            PqChannelReader<R>,
        ),
        ClientHandshakeError,
    > {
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

        let (to_agent, to_client, resume_key) =
            derive_v3_channel_and_resume_keys(&ss_mlkem, &ss_x25519, &transcript);
        let cw = PqChannelWriter {
            w,
            keys: to_agent,
            wseq: 0,
            bytes_in_epoch: 0,
            rekey_policy,
            rekey_count: 0,
            byte_budget: None,
            wbuf: Vec::new(),
            werr: None,
        };
        let cr = PqChannelReader {
            r,
            keys: to_client,
            rseq: 0,
            bytes_in_epoch: 0,
            rekey_count: 0,
            byte_budget: None,
            rerr: None,
            transcript,
        };
        Ok((agent_pk, resume_key, cw, cr))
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
        let (agent_pk, _resume, cw, cr) = self.finish_with_resume(
            challenge,
            boot_secret,
            pinned_agent_pk,
            rekey_policy,
            w,
            r,
        )?;
        Ok((agent_pk, cw, cr))
    }
}

/// Complete client side of `kido-auth-v3`, also returning the derived `ResumeKeyMaterial`
/// for subsequent 0-RTT `v3-resume` and `v3-fork` connections.
pub fn client_handshake_v3_with_resume<W: Write, R: BufRead, T: Serialize>(
    mut w: W,
    mut br: R,
    host_sk: &MlDsa87SigningKey,
    boot_secret: Option<&[u8]>,
    pinned_agent_pk: Option<&MlDsa87VerifyingKey>,
    req: &T,
    rekey_policy: RekeyPolicy,
) -> Result<
    (
        MlDsa87VerifyingKey,
        ResumeKeyMaterial,
        PqChannelWriter<W>,
        PqChannelReader<R>,
    ),
    ClientHandshakeError,
> {
    let (hello, state) = ClientHelloV3State::initiate(pinned_agent_pk)
        .map_err(ClientHandshakeError::Protocol)?;
    write_line(&mut w, &hello).map_err(|e| ClientHandshakeError::NoChallenge(e.to_string()))?;
    let ch_line =
        read_line_bounded(&mut br).map_err(|e| ClientHandshakeError::NoChallenge(e.to_string()))?;
    let challenge: ChallengeV3 = serde_json::from_slice(&ch_line)
        .map_err(|e| ClientHandshakeError::NoChallenge(e.to_string()))?;

    let (agent_pk, resume_key, mut cw, cr) =
        state.finish_with_resume(&challenge, boot_secret, pinned_agent_pk, rekey_policy, w, br)?;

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
    Ok((agent_pk, resume_key, cw, cr))
}

/// Complete client side of `kido-auth-v3`: exchanges `HelloV3`/`ChallengeV3`, authenticates the
/// agent (ML-DSA-87 + optional HMAC-SHA512 boot proof), establishes the ratcheting AES-256-GCM
/// channel, signs `req` with the host's ML-DSA-87 key, and transmits sealed `FRAME_REQUEST`.
pub fn client_handshake_v3<W: Write, R: BufRead, T: Serialize>(
    w: W,
    br: R,
    host_sk: &MlDsa87SigningKey,
    boot_secret: Option<&[u8]>,
    pinned_agent_pk: Option<&MlDsa87VerifyingKey>,
    req: &T,
    rekey_policy: RekeyPolicy,
) -> Result<(MlDsa87VerifyingKey, PqChannelWriter<W>, PqChannelReader<R>), ClientHandshakeError> {
    let (agent_pk, _resume, cw, cr) = client_handshake_v3_with_resume(
        w,
        br,
        host_sk,
        boot_secret,
        pinned_agent_pk,
        req,
        rekey_policy,
    )?;
    Ok((agent_pk, cw, cr))
}

/// Client-side state for issuing 0-RTT `v3-resume` connections with monotonic counters and
/// 24h / 1 GiB re-KEM ceiling tracking.
pub struct ResumeClientTicket {
    ticket: ResumeKeyMaterial,
    created_mono: Instant,
    created_wall_secs: u64,
    next_counter: u64,
    bytes_used: Arc<AtomicU64>,
    policy: ResumePolicy,
}

impl ResumeClientTicket {
    #[must_use]
    pub fn new(ticket: ResumeKeyMaterial, policy: ResumePolicy) -> Self {
        Self::new_at(ticket, policy, Instant::now(), current_wall_secs())
    }

    #[must_use]
    pub fn new_at(
        ticket: ResumeKeyMaterial,
        policy: ResumePolicy,
        created_mono: Instant,
        created_wall_secs: u64,
    ) -> Self {
        Self {
            ticket,
            created_mono,
            created_wall_secs,
            next_counter: 1,
            bytes_used: Arc::new(AtomicU64::new(0)),
            policy,
        }
    }

    #[must_use]
    pub fn ticket(&self) -> &ResumeKeyMaterial {
        &self.ticket
    }

    #[must_use]
    pub fn bytes_used(&self) -> u64 {
        self.bytes_used.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn is_rekem_required(&self) -> bool {
        self.is_rekem_required_at(Instant::now(), current_wall_secs())
    }

    #[must_use]
    pub fn is_rekem_required_at(&self, now_mono: Instant, now_wall_secs: u64) -> bool {
        if self.next_counter == u64::MAX {
            return true;
        }
        if now_mono.saturating_duration_since(self.created_mono) >= self.policy.max_age {
            return true;
        }
        if self.created_wall_secs >= MIN_WALL_SECS_FOR_TTL
            && now_wall_secs >= self.created_wall_secs
            && now_wall_secs - self.created_wall_secs >= self.policy.max_age.as_secs()
        {
            return true;
        }
        self.bytes_used.load(Ordering::Acquire) >= self.policy.max_bytes
    }

    /// Prepares a 0-RTT `HelloResumeV3` carrying the AES-256-GCM encrypted request at `seq=0`
    /// and returns the pending channel state (whose outbound channel starts at `wseq=1`).
    pub fn initiate<T: Serialize>(
        &mut self,
        req: &T,
    ) -> Result<(HelloResumeV3, ClientResumeV3State), ResumeError> {
        self.initiate_at(req, Instant::now(), current_wall_secs())
    }

    pub fn initiate_at<T: Serialize>(
        &mut self,
        req: &T,
        now_mono: Instant,
        now_wall_secs: u64,
    ) -> Result<(HelloResumeV3, ClientResumeV3State), ResumeError> {
        if self.is_rekem_required_at(now_mono, now_wall_secs) {
            return Err(ResumeError::ReKemRequired);
        }
        let counter = self.next_counter;
        self.next_counter = counter.checked_add(1).ok_or(ResumeError::ReKemRequired)?;

        let mut nonce = [0u8; RESUME_NONCE_SIZE];
        loop {
            OsRng.fill_bytes(&mut nonce);
            if nonce.iter().any(|&b| b != 0) {
                break;
            }
        }
        let raw_req = Zeroizing::new(
            serde_json::to_vec(req).map_err(|e| ResumeError::Protocol(e.to_string()))?,
        );
        let transcript = resume_transcript_v3(&self.ticket.ticket_id, counter, &nonce);
        let (to_agent, to_client, expected_ack) =
            derive_v3_resume_keys(&self.ticket.master_key, &transcript);
        let sealed_req = seal_early_req(
            to_agent.cipher(),
            RESUME_EARLY_REQ_AAD_DOMAIN,
            &transcript,
            &raw_req,
        )
        .map_err(ResumeError::Protocol)?;
        self.bytes_used
            .fetch_add(sealed_req.len() as u64, Ordering::Relaxed);

        let hello = HelloResumeV3 {
            v: PROTOCOL_VERSION_V3,
            op: OP_HELLO_RESUME.to_owned(),
            ticket_id: self.ticket.ticket_id.to_vec(),
            counter,
            nonce: nonce.to_vec(),
            sealed_req,
        };
        Ok((
            hello,
            ClientResumeV3State {
                seal: to_agent,
                open: to_client,
                expected_ack,
                transcript,
                bytes_used: Arc::clone(&self.bytes_used),
            },
        ))
    }
}

pub struct ClientResumeV3State {
    seal: DirectionKeyMaterial,
    open: DirectionKeyMaterial,
    expected_ack: [u8; RESUME_ACK_SIZE],
    transcript: [u8; TRANSCRIPT_V3_SIZE],
    bytes_used: Arc<AtomicU64>,
}

impl ClientResumeV3State {
    pub fn finish<W, R>(
        self,
        challenge: &ChallengeV3,
        rekey_policy: RekeyPolicy,
        w: W,
        r: R,
    ) -> Result<(PqChannelWriter<W>, PqChannelReader<R>), ClientHandshakeError> {
        if let Some(ref err_msg) = challenge.error
            && !err_msg.is_empty()
        {
            return Err(ClientHandshakeError::Refused(err_msg.clone()));
        }
        if challenge.v != PROTOCOL_VERSION_V3 || !challenge.ok {
            return Err(ClientHandshakeError::Protocol(
                "v3-resume ack rejected by agent".to_owned(),
            ));
        }
        let got_ack = challenge
            .proof
            .as_deref()
            .ok_or(ClientHandshakeError::AgentIdentity)?;
        if !ct_eq(got_ack, &self.expected_ack) {
            return Err(ClientHandshakeError::AgentIdentity);
        }
        let cw = PqChannelWriter {
            w,
            keys: self.seal,
            wseq: 1,
            bytes_in_epoch: 0,
            rekey_policy,
            rekey_count: 0,
            byte_budget: Some(Arc::clone(&self.bytes_used)),
            wbuf: Vec::new(),
            werr: None,
        };
        let cr = PqChannelReader {
            r,
            keys: self.open,
            rseq: 0,
            bytes_in_epoch: 0,
            rekey_count: 0,
            byte_budget: Some(self.bytes_used),
            rerr: None,
            transcript: self.transcript,
        };
        Ok((cw, cr))
    }
}

/// Complete client side of 0-RTT `kido-auth-v3-resume`: transmits the sealed request in a single
/// `HelloResumeV3` message, verifies the agent's authenticated ack, and returns the ratcheting
/// AES-256-GCM channel (with `wseq=1` after the 0-RTT request at `seq=0`).
pub fn client_handshake_v3_resume<W: Write, R: BufRead, T: Serialize>(
    mut w: W,
    mut br: R,
    ticket: &mut ResumeClientTicket,
    req: &T,
    rekey_policy: RekeyPolicy,
) -> Result<(PqChannelWriter<W>, PqChannelReader<R>), ClientHandshakeError> {
    let (hello, state) = ticket
        .initiate(req)
        .map_err(|e| ClientHandshakeError::Refused(e.to_string()))?;
    write_line(&mut w, &hello).map_err(|e| ClientHandshakeError::NoChallenge(e.to_string()))?;
    let ch_line =
        read_line_bounded(&mut br).map_err(|e| ClientHandshakeError::NoChallenge(e.to_string()))?;
    let challenge: ChallengeV3 = serde_json::from_slice(&ch_line)
        .map_err(|e| ClientHandshakeError::NoChallenge(e.to_string()))?;
    state.finish(&challenge, rekey_policy, w, br)
}

/// Complete client side of 0-RTT `kido-auth-v3-fork`: derives isolated per-fork keys via
/// `HKDF-SHA512(parent_resume_key, fork_salt || guest_entropy)`, transmits sealed `OP_FORK_INIT`,
/// verifies the agent's authenticated ack, and returns `(child_resume, cw, cr)`.
#[allow(clippy::too_many_arguments)]
pub fn client_handshake_v3_fork<W: Write, R: BufRead, T: Serialize>(
    mut w: W,
    mut br: R,
    parent_ticket: &ResumeKeyMaterial,
    fork_salt: [u8; FORK_SALT_SIZE],
    guest_entropy: [u8; FORK_ENTROPY_SIZE],
    req: &T,
    rekey_policy: RekeyPolicy,
) -> Result<(ResumeKeyMaterial, PqChannelWriter<W>, PqChannelReader<R>), ClientHandshakeError> {
    if fork_salt.iter().all(|&b| b == 0) {
        return Err(ClientHandshakeError::Protocol(
            "fork_salt must be non-zero".to_owned(),
        ));
    }
    let derived = derive_v3_fork_keys(
        &parent_ticket.master_key,
        &parent_ticket.ticket_id,
        &fork_salt,
        &guest_entropy,
    )
    .map_err(ClientHandshakeError::Protocol)?;
    let raw_req = Zeroizing::new(
        serde_json::to_vec(req).map_err(|e| ClientHandshakeError::Protocol(e.to_string()))?,
    );
    // Reject reusing the same (ticket_id, fork_salt, guest_entropy) with a distinct request
    // payload so early-req AEAD (derived.to_agent, nonce=0) never encrypts two plaintexts.
    {
        use std::collections::VecDeque;
        use std::sync::{Mutex, OnceLock};
        const MAX_TRACKED_FORK_SALTS: usize = 4096;
        type SeenForkReqCache = Mutex<VecDeque<([u8; 64], [u8; 64])>>;
        static SEEN_FORK_REQS: OnceLock<SeenForkReqCache> = OnceLock::new();
        let mut kh = Sha512::new();
        kh.update(parent_ticket.ticket_id);
        kh.update(fork_salt);
        kh.update(guest_entropy);
        let key_digest: [u8; 64] = kh.finalize().into();
        let req_digest: [u8; 64] = Sha512::digest(&*raw_req).into();
        let cache = SEEN_FORK_REQS.get_or_init(|| Mutex::new(VecDeque::new()));
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, prev_req)) = guard.iter().find(|(k, _)| ct_eq(k, &key_digest)) {
            if !ct_eq(prev_req, &req_digest) {
                return Err(ClientHandshakeError::Protocol(
                    "fork_salt and guest_entropy must not be reused with a different request payload"
                        .to_owned(),
                ));
            }
        } else {
            if guard.len() >= MAX_TRACKED_FORK_SALTS {
                guard.pop_front();
            }
            guard.push_back((key_digest, req_digest));
        }
    }
    let mut client_nonce = [0u8; NONCE_SIZE];
    loop {
        OsRng.fill_bytes(&mut client_nonce);
        if client_nonce.iter().any(|&b| b != 0) {
            break;
        }
    }
    let sealed_req = seal_early_req(
        derived.to_agent.cipher(),
        FORK_EARLY_REQ_AAD_DOMAIN,
        &derived.transcript,
        &raw_req,
    )
    .map_err(ClientHandshakeError::Protocol)?;
    let hello = HelloForkV3 {
        v: PROTOCOL_VERSION_V3,
        op: OP_HELLO_FORK.to_owned(),
        ticket_id: parent_ticket.ticket_id.to_vec(),
        fork_salt: fork_salt.to_vec(),
        guest_entropy: guest_entropy.to_vec(),
        nonce: client_nonce.to_vec(),
        sealed_req,
    };
    write_line(&mut w, &hello).map_err(|e| ClientHandshakeError::NoChallenge(e.to_string()))?;
    let ch_line =
        read_line_bounded(&mut br).map_err(|e| ClientHandshakeError::NoChallenge(e.to_string()))?;
    let challenge: ChallengeV3 = serde_json::from_slice(&ch_line)
        .map_err(|e| ClientHandshakeError::NoChallenge(e.to_string()))?;
    if let Some(ref err_msg) = challenge.error
        && !err_msg.is_empty()
    {
        return Err(ClientHandshakeError::Refused(err_msg.clone()));
    }
    if challenge.v != PROTOCOL_VERSION_V3 || !challenge.ok {
        return Err(ClientHandshakeError::Protocol(
            "v3-fork ack rejected by agent".to_owned(),
        ));
    }
    let ack_nonce: [u8; NONCE_SIZE] = challenge
        .nonce
        .as_deref()
        .and_then(|b| b.try_into().ok())
        .ok_or(ClientHandshakeError::AgentIdentity)?;
    let (attempt_to_agent, attempt_to_client, expected_ack) = derive_v3_fork_attempt_keys(
        &derived.attempt_base,
        &parent_ticket.ticket_id,
        &client_nonce,
        &ack_nonce,
    )
    .map_err(|_| ClientHandshakeError::AgentIdentity)?;
    let got_ack = challenge
        .proof
        .as_deref()
        .ok_or(ClientHandshakeError::AgentIdentity)?;
    if !ct_eq(got_ack, &expected_ack) {
        return Err(ClientHandshakeError::AgentIdentity);
    }
    let cw = PqChannelWriter {
        w,
        keys: attempt_to_agent,
        wseq: 1,
        bytes_in_epoch: 0,
        rekey_policy,
        rekey_count: 0,
        byte_budget: None,
        wbuf: Vec::new(),
        werr: None,
    };
    let cr = PqChannelReader {
        r: br,
        keys: attempt_to_client,
        rseq: 0,
        bytes_in_epoch: 0,
        rekey_count: 0,
        byte_budget: None,
        rerr: None,
        transcript: derived.transcript,
    };
    Ok((derived.child_resume, cw, cr))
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

    #[test]
    fn v3_resume_zero_rtt_replay_rejection_and_rekem_ceilings() {
        let agent_sk = MlDsa87SigningKey::generate().unwrap();
        let host_sk = MlDsa87SigningKey::generate().unwrap();
        let boot = host_sk.boot_secret();

        // Establish master resume key via full ML-KEM-1024 + X25519 + ML-DSA-87 handshake.
        let (hello, cli_state) = ClientHelloV3State::initiate(None).unwrap();
        let agt_parts = agent_challenge_v3_parts(&agent_sk, Some(boot.as_slice()), &hello).unwrap();
        let (_got_pk, cli_resume, _cw, _cr) = cli_state
            .finish_with_resume(
                &agt_parts.challenge,
                Some(boot.as_slice()),
                None,
                RekeyPolicy::default(),
                io::sink(),
                io::empty(),
            )
            .unwrap();
        assert_eq!(cli_resume.ticket_id, agt_parts.resume_key.ticket_id);
        assert_eq!(*cli_resume.master_key, *agt_parts.resume_key.master_key);

        let t0 = Instant::now();
        let wall0 = 1_760_000_000u64;
        let policy = ResumePolicy::default();
        assert_eq!(policy.max_age, Duration::from_secs(24 * 60 * 60));
        assert_eq!(policy.max_bytes, 1 << 30);

        let mut agt_state = ResumeSessionState::new_at(agt_parts.resume_key.clone(), 0, t0, wall0);
        let mut cli_ticket = ResumeClientTicket::new_at(cli_resume.clone(), policy, t0, wall0);

        let req = TestReq {
            op: "ping".to_owned(),
            env: vec!["FAST=0rtt".to_owned()],
        };

        // 0-RTT resume succeeds and allows out-of-order delivery within the 64-entry window.
        let (h1, st1) = cli_ticket.initiate_at(&req, t0, wall0).unwrap();
        let (h2, st2) = cli_ticket.initiate_at(&req, t0, wall0).unwrap();
        assert_eq!(h1.counter, 1);
        assert_eq!(h2.counter, 2);

        // Counter 2 arrives before counter 1: both must succeed.
        let accepted_second =
            agent_accept_resume_v3(&mut agt_state, policy, &h2, t0, wall0).unwrap();
        let parsed2: TestReq = serde_json::from_slice(&accepted_second.raw_req).unwrap();
        assert_eq!(parsed2, req);
        let (mut cli_w2, _cli_r2) = st2
            .finish(
                &accepted_second.challenge,
                RekeyPolicy::default(),
                Vec::<u8>::new(),
                io::empty(),
            )
            .unwrap();
        // Verify subsequent channel frames use seq=1 (never reusing seq=0 from sealed_req).
        cli_w2.write_frame(0, b"followup-after-0rtt").unwrap();
        let wire = cli_w2.w;
        let mut agt_r2 = PqChannelReader {
            r: Cursor::new(wire),
            keys: accepted_second.open,
            rseq: 1,
            bytes_in_epoch: 0,
            rekey_count: 0,
            byte_budget: Some(agt_state.bytes_counter()),
            rerr: None,
            transcript: accepted_second.transcript,
        };
        let (ft, fdata) = agt_r2.read_frame().unwrap();
        assert_eq!(ft, 0);
        assert_eq!(fdata, b"followup-after-0rtt");

        let accepted_first =
            agent_accept_resume_v3(&mut agt_state, policy, &h1, t0, wall0).unwrap();
        assert_eq!(
            serde_json::from_slice::<TestReq>(&accepted_first.raw_req).unwrap(),
            req
        );
        let _ = st1
            .finish(
                &accepted_first.challenge,
                RekeyPolicy::default(),
                io::sink(),
                io::empty(),
            )
            .unwrap();

        // Exact replay of counter 1 or 2 MUST be rejected.
        assert_eq!(
            agent_accept_resume_v3(&mut agt_state, policy, &h1, t0, wall0).err(),
            Some(ResumeError::ReplayDetected)
        );
        assert_eq!(
            agent_accept_resume_v3(&mut agt_state, policy, &h2, t0, wall0).err(),
            Some(ResumeError::ReplayDetected)
        );

        // Tampered sealed_req with a high counter MUST fail auth WITHOUT poisoning replay window.
        let mut forged = h2.clone();
        forged.counter = 10_000;
        forged.nonce = vec![0x99u8; RESUME_NONCE_SIZE];
        forged.sealed_req[0] ^= 0xFF;
        assert_eq!(
            agent_accept_resume_v3(&mut agt_state, policy, &forged, t0, wall0).err(),
            Some(ResumeError::AuthFailed)
        );
        assert_eq!(
            agt_state.replay_window().max_counter(),
            2,
            "failed auth must not advance replay window"
        );

        // Duplicate nonce even with a fresh counter MUST be rejected.
        let mut dup_nonce_req = cli_ticket.initiate_at(&req, t0, wall0).unwrap().0;
        dup_nonce_req.nonce = h1.nonce.clone();
        assert_eq!(
            agent_accept_resume_v3(&mut agt_state, policy, &dup_nonce_req, t0, wall0).err(),
            Some(ResumeError::ReplayDetected)
        );

        // Zero counter and all-zero nonce MUST be rejected.
        let mut zero_ctr = h1.clone();
        zero_ctr.counter = 0;
        zero_ctr.nonce = vec![0x77u8; RESUME_NONCE_SIZE];
        assert_eq!(
            agent_accept_resume_v3(&mut agt_state, policy, &zero_ctr, t0, wall0).err(),
            Some(ResumeError::ReplayDetected)
        );
        let mut zero_nonce = h1.clone();
        zero_nonce.counter = 50;
        zero_nonce.nonce = vec![0u8; RESUME_NONCE_SIZE];
        assert_eq!(
            agent_accept_resume_v3(&mut agt_state, policy, &zero_nonce, t0, wall0).err(),
            Some(ResumeError::ReplayDetected)
        );

        // 24h monotonic ceiling MUST trigger ReKemRequired.
        let (h_ok, _) = cli_ticket.initiate_at(&req, t0, wall0).unwrap();
        assert_eq!(
            agent_accept_resume_v3(
                &mut agt_state,
                policy,
                &h_ok,
                t0 + Duration::from_secs(RESUME_MAX_AGE_SECS),
                wall0,
            )
            .err(),
            Some(ResumeError::ReKemRequired)
        );
        // 24h wall-clock jump (VM paused > 24h) MUST trigger ReKemRequired.
        assert_eq!(
            agent_accept_resume_v3(
                &mut agt_state,
                policy,
                &h_ok,
                t0 + Duration::from_secs(1),
                wall0 + RESUME_MAX_AGE_SECS,
            )
            .err(),
            Some(ResumeError::ReKemRequired)
        );
        // Client-side ticket also enforces 24h ceiling fail-closed.
        assert_eq!(
            cli_ticket
                .initiate_at(&req, t0 + Duration::from_secs(RESUME_MAX_AGE_SECS), wall0)
                .err(),
            Some(ResumeError::ReKemRequired)
        );

        // 1 GiB cumulative byte ceiling MUST trigger ReKemRequired.
        agt_state.record_bytes(RESUME_MAX_BYTES);
        assert_eq!(
            agent_accept_resume_v3(&mut agt_state, policy, &h_ok, t0, wall0).err(),
            Some(ResumeError::ReKemRequired)
        );
    }

    #[test]
    fn v3_fork_key_derivation_sibling_isolation_and_0rtt_roundtrip() {
        let parent_ticket = ResumeKeyMaterial::new([0x11u8; RESUME_TICKET_ID_SIZE], [0x22u8; RESUME_KEY_SIZE]);

        let salt_a = [0xA1u8; FORK_SALT_SIZE];
        let salt_b = [0xB2u8; FORK_SALT_SIZE];
        let ent_a = [0xE1u8; FORK_ENTROPY_SIZE];
        let ent_b = [0xE2u8; FORK_ENTROPY_SIZE];

        let ka = derive_v3_fork_keys(&parent_ticket.master_key, &parent_ticket.ticket_id, &salt_a, &ent_a).unwrap();
        let kb = derive_v3_fork_keys(&parent_ticket.master_key, &parent_ticket.ticket_id, &salt_b, &ent_a).unwrap();
        let kc = derive_v3_fork_keys(&parent_ticket.master_key, &parent_ticket.ticket_id, &salt_a, &ent_b).unwrap();

        // Distinct fork_salt or distinct guest_entropy produces completely distinct child resume keys and tickets.
        assert_ne!(*ka.child_resume.master_key, *parent_ticket.master_key);
        assert_ne!(*ka.child_resume.master_key, *kb.child_resume.master_key);
        assert_ne!(*ka.child_resume.master_key, *kc.child_resume.master_key);
        assert_ne!(ka.child_resume.ticket_id, kb.child_resume.ticket_id);
        assert_ne!(ka.child_resume.ticket_id, kc.child_resume.ticket_id);

        // Mixing optional host-supplied child entropy isolates even further.
        let mixed = mix_child_resume_key(&ka.child_resume, &[0x55u8; RESUME_KEY_SIZE]);
        assert_ne!(*mixed.master_key, *ka.child_resume.master_key);
        assert_ne!(mixed.ticket_id, ka.child_resume.ticket_id);

        // Migration rekey derivation rotates ticket and master key cleanly.
        let mig1 = derive_v3_migrate_resume_key(&*ka.child_resume.master_key, &[0x01u8; MIGRATE_NONCE_SIZE], b"dest-a");
        let mig2 = derive_v3_migrate_resume_key(&*ka.child_resume.master_key, &[0x02u8; MIGRATE_NONCE_SIZE], b"dest-a");
        assert_ne!(*mig1.master_key, *ka.child_resume.master_key);
        assert_ne!(*mig1.master_key, *mig2.master_key);

        // End-to-end 0-RTT v3-fork handshake over loopback TCP.
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        let srv_parent = parent_ticket.clone();
        let srv = thread::spawn(move || {
            let (s, _) = ln.accept().unwrap();
            let mut br = BufReader::new(s.try_clone().unwrap());
            let line = read_line_bounded(&mut br).unwrap();
            let hello: HelloForkV3 = serde_json::from_slice(&line).unwrap();
            let parts = agent_accept_fork_v3(&srv_parent, &hello).unwrap();
            write_line(&s, &parts.challenge).unwrap();
            let req: TestReq = serde_json::from_slice(&parts.raw_req).unwrap();
            assert_eq!(req.op, "fork_init");
            let mut cw = PqChannelWriter {
                w: s,
                keys: parts.seal,
                wseq: 0,
                bytes_in_epoch: 0,
                rekey_policy: RekeyPolicy::default(),
                rekey_count: 0,
                byte_budget: None,
                wbuf: Vec::new(),
                werr: None,
            };
            cw.write_message(
                FRAME_RESPONSE,
                &TestResp {
                    ok: true,
                    version: VERSION_V3.to_owned(),
                },
            )
            .unwrap();
            parts.child_resume
        });

        let s = TcpStream::connect(addr).unwrap();
        let br = BufReader::new(s.try_clone().unwrap());
        let fork_req = TestReq {
            op: "fork_init".to_owned(),
            env: Vec::new(),
        };
        let (cli_child, _cw, mut cr) = client_handshake_v3_fork(
            s,
            br,
            &parent_ticket,
            salt_a,
            ent_a,
            &fork_req,
            RekeyPolicy::default(),
        )
        .unwrap();
        let (typ, payload) = cr.read_frame().unwrap();
        assert_eq!(typ, FRAME_RESPONSE);
        let resp: TestResp = serde_json::from_slice(&payload).unwrap();
        assert!(resp.ok && resp.version == VERSION_V3);
        let srv_child = srv.join().unwrap();
        assert_eq!(cli_child.ticket_id, srv_child.ticket_id);
        assert_eq!(*cli_child.master_key, *srv_child.master_key);
    }

    #[test]
    fn bench_v3_resume_crypto_latency() {
        let ticket = ResumeKeyMaterial::new([0x42u8; RESUME_TICKET_ID_SIZE], [0x24u8; RESUME_KEY_SIZE]);
        let t0 = Instant::now();
        let wall0 = 1_760_000_000u64;
        let policy = ResumePolicy::default();
        let mut agt_state = ResumeSessionState::new_at(ticket.clone(), 0, t0, wall0);
        let mut cli_ticket = ResumeClientTicket::new_at(ticket, policy, t0, wall0);
        let req = TestReq {
            op: "ping".to_owned(),
            env: Vec::new(),
        };
        let iters = 200usize;
        let start = Instant::now();
        for _ in 0..iters {
            let (hello, state) = cli_ticket.initiate_at(&req, t0, wall0).unwrap();
            let parts = agent_accept_resume_v3(&mut agt_state, policy, &hello, t0, wall0).unwrap();
            let _ = state
                .finish(&parts.challenge, RekeyPolicy::default(), io::sink(), io::empty())
                .unwrap();
        }
        let elapsed = start.elapsed();
        let per_iter_us = elapsed.as_secs_f64() * 1_000_000.0 / (iters as f64);
        eprintln!(
            "kido-auth-v3-resume 0-RTT crypto (client+agent, {iters}x): {per_iter_us:.1} us/op"
        );
    }

    #[test]
    fn v3_fork_retries_derive_unique_attempt_keys_and_reject_zero_nonce() {
        let parent_ticket =
            ResumeKeyMaterial::new([0x31u8; RESUME_TICKET_ID_SIZE], [0x62u8; RESUME_KEY_SIZE]);
        let salt = [0x99u8; FORK_SALT_SIZE];
        let ent = [0x77u8; FORK_ENTROPY_SIZE];
        let derived = derive_v3_fork_keys(
            &parent_ticket.master_key,
            &parent_ticket.ticket_id,
            &salt,
            &ent,
        )
        .expect("derive base fork keys");

        // All-zero per-attempt client_nonce or ack_nonce must fail closed.
        let zero_nonce = [0u8; NONCE_SIZE];
        let nonzero_client = [0x42u8; NONCE_SIZE];
        let nonzero_ack = [0x24u8; NONCE_SIZE];
        assert!(derive_v3_fork_attempt_keys(
            &derived.attempt_base,
            &parent_ticket.ticket_id,
            &nonzero_client,
            &zero_nonce,
        )
        .is_err());
        assert!(derive_v3_fork_attempt_keys(
            &derived.attempt_base,
            &parent_ticket.ticket_id,
            &zero_nonce,
            &nonzero_ack,
        )
        .is_err());

        // Deterministic RFC 5869 HKDF-SHA512 known-answer vector for Kido v3 fork attempt ack.
        let (_, _, kat_ack) = derive_v3_fork_attempt_keys(
            &[0x11u8; RESUME_KEY_SIZE],
            &[0x22u8; RESUME_TICKET_ID_SIZE],
            &[0x33u8; NONCE_SIZE],
            &[0x44u8; NONCE_SIZE],
        )
        .expect("kat derive");
        assert_eq!(
            kat_ack,
            [
                0xab, 0x37, 0xe4, 0x77, 0xee, 0x1f, 0x02, 0x84, 0xaf, 0x45, 0x07, 0x0a, 0x56, 0xf6,
                0x0b, 0x37, 0xd7, 0x14, 0x08, 0x52, 0x10, 0x4e, 0x35, 0x91, 0x20, 0x30, 0x42, 0xb0,
                0x86, 0xdf, 0x2f, 0x27,
            ]
        );

        let fork_req = TestReq {
            op: "fork_init".to_owned(),
            env: Vec::new(),
        };
        let raw_req = serde_json::to_vec(&fork_req).unwrap();
        let tr = fork_transcript_v3(&parent_ticket.ticket_id, &salt, &ent);
        let sealed_req = seal_early_req(
            &derived.to_agent.cipher,
            FORK_EARLY_REQ_AAD_DOMAIN,
            &tr,
            &raw_req,
        )
        .unwrap();
        let hello = HelloForkV3 {
            v: 3,
            op: OP_HELLO_FORK.to_owned(),
            ticket_id: parent_ticket.ticket_id.to_vec(),
            fork_salt: salt.to_vec(),
            guest_entropy: ent.to_vec(),
            nonce: nonzero_client.to_vec(),
            sealed_req,
        };
        let mut bad_hello_zero_nonce = HelloForkV3 {
            v: 3,
            op: OP_HELLO_FORK.to_owned(),
            ticket_id: parent_ticket.ticket_id.to_vec(),
            fork_salt: salt.to_vec(),
            guest_entropy: ent.to_vec(),
            nonce: zero_nonce.to_vec(),
            sealed_req: hello.sealed_req.clone(),
        };
        assert!(agent_accept_fork_v3(&parent_ticket, &bad_hello_zero_nonce).is_err());
        bad_hello_zero_nonce.nonce.clear();
        assert!(agent_accept_fork_v3(&parent_ticket, &bad_hello_zero_nonce).is_err());

        // Replaying the exact same HelloForkV3 twice must produce distinct 32-byte nonces,
        // distinct ack proofs, and distinct seq=0 ciphertexts even for identical plaintext.
        let attempt1 = agent_accept_fork_v3(&parent_ticket, &hello).expect("attempt 1");
        let attempt2 = agent_accept_fork_v3(&parent_ticket, &hello).expect("attempt 2");
        let n1 = attempt1.challenge.nonce.as_ref().expect("nonce 1");
        let n2 = attempt2.challenge.nonce.as_ref().expect("nonce 2");
        assert_eq!(n1.len(), NONCE_SIZE);
        assert_eq!(n2.len(), NONCE_SIZE);
        assert!(n1.iter().any(|&b| b != 0));
        assert!(n2.iter().any(|&b| b != 0));
        assert_ne!(n1, n2);
        assert_ne!(attempt1.challenge.proof, attempt2.challenge.proof);

        let seal_once = |keys: DirectionKeyMaterial, msg: &[u8]| -> Vec<u8> {
            let mut out = Vec::new();
            let mut cw = PqChannelWriter {
                w: &mut out,
                keys,
                wseq: 0,
                bytes_in_epoch: 0,
                rekey_policy: RekeyPolicy::default(),
                rekey_count: 0,
                byte_budget: None,
                wbuf: Vec::new(),
                werr: None,
            };
            cw.write_frame(FRAME_RESPONSE, msg).unwrap();
            out
        };
        let ct1 = seal_once(attempt1.seal, br#"{"ok":true,"key":"a"}"#);
        let ct2 = seal_once(attempt2.seal, br#"{"ok":true,"key":"a"}"#);
        assert_ne!(ct1, ct2);

        // Client must reject a fork ack missing nonce or carrying an all-zero nonce.
        for bad_nonce in [None, Some(vec![0u8; NONCE_SIZE])] {
            let ln = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = ln.local_addr().unwrap();
            let srv = thread::spawn(move || {
                let (s, _) = ln.accept().unwrap();
                let mut br = BufReader::new(s.try_clone().unwrap());
                let _ = read_line_bounded(&mut br).unwrap();
                let mut chal = ChallengeV3::ok_ack([0xAAu8; RESUME_ACK_SIZE]);
                chal.nonce = bad_nonce;
                write_line(&s, &chal).unwrap();
            });
            let s = TcpStream::connect(addr).unwrap();
            let br = BufReader::new(s.try_clone().unwrap());
            let err = client_handshake_v3_fork(
                s,
                br,
                &parent_ticket,
                salt,
                ent,
                &fork_req,
                RekeyPolicy::default(),
            )
            .err()
            .expect("client must reject missing or zero fork ack nonce");
            assert!(
                !err.to_string().is_empty(),
                "expected handshake error on bad fork ack nonce"
            );
            srv.join().unwrap();
        }

        // Active MITM replaying a valid ChallengeV3 from attempt 1 onto attempt 2 MUST be rejected
        // because attempt 2 uses a fresh random 32-byte client_nonce bound into expected_ack.
        let ln_mitm = TcpListener::bind("127.0.0.1:0").unwrap();
        let mitm_addr = ln_mitm.local_addr().unwrap();
        let mitm_parent = parent_ticket.clone();
        let mitm_srv = thread::spawn(move || {
            let (s1, _) = ln_mitm.accept().unwrap();
            let mut br1 = BufReader::new(s1.try_clone().unwrap());
            let h1: HelloForkV3 =
                serde_json::from_slice(&read_line_bounded(&mut br1).unwrap()).unwrap();
            let parts1 = agent_accept_fork_v3(&mitm_parent, &h1).unwrap();
            write_line(&s1, &parts1.challenge).unwrap();

            let (s2, _) = ln_mitm.accept().unwrap();
            let mut br2 = BufReader::new(s2.try_clone().unwrap());
            let h2: HelloForkV3 =
                serde_json::from_slice(&read_line_bounded(&mut br2).unwrap()).unwrap();
            assert_ne!(
                h1.nonce, h2.nonce,
                "client_handshake_v3_fork must emit fresh client_nonce per attempt"
            );
            // Replay attempt 1's exact ChallengeV3 onto attempt 2.
            write_line(&s2, &parts1.challenge).unwrap();
        });
        let s1 = TcpStream::connect(mitm_addr).unwrap();
        let br1 = BufReader::new(s1.try_clone().unwrap());
        let _ = client_handshake_v3_fork(
            s1,
            br1,
            &parent_ticket,
            salt,
            ent,
            &fork_req,
            RekeyPolicy::default(),
        )
        .expect("attempt 1 succeeds");
        let s2 = TcpStream::connect(mitm_addr).unwrap();
        let br2 = BufReader::new(s2.try_clone().unwrap());
        let replay_err = client_handshake_v3_fork(
            s2,
            br2,
            &parent_ticket,
            salt,
            ent,
            &fork_req,
            RekeyPolicy::default(),
        )
        .err()
        .expect("replayed ChallengeV3 from attempt 1 must fail attempt 2 ack MAC");
        assert!(matches!(replay_err, ClientHandshakeError::AgentIdentity));
        mitm_srv.join().unwrap();

        // Reusing the same (ticket_id, fork_salt, guest_entropy) with a DIFFERENT request payload fails closed.
        let diff_req = TestReq {
            op: "fork_init".to_owned(),
            env: vec!["MUTATED=1".to_owned()],
        };
        let reuse_err = client_handshake_v3_fork(
            io::sink(),
            io::empty(),
            &parent_ticket,
            salt,
            ent,
            &diff_req,
            RekeyPolicy::default(),
        )
        .err()
        .expect("reusing (fork_salt, guest_entropy) with distinct payload must fail closed");
        assert!(matches!(reuse_err, ClientHandshakeError::Protocol(_)));
    }

    #[test]
    fn pq_channel_reader_handles_truncated_large_frame_incrementally() {
        let mut hdr = Vec::new();
        hdr.push(FRAME_RESPONSE);
        // Declare max allowed 1 MiB payload but supply only 3 trailing bytes.
        hdr.extend_from_slice(&((MAX_FRAME as u32).to_be_bytes()));
        hdr.extend_from_slice(b"abc");
        let derived = derive_v3_fork_keys(
            &[0x5Au8; RESUME_KEY_SIZE],
            &[0xC3u8; RESUME_TICKET_ID_SIZE],
            &[0x11u8; FORK_SALT_SIZE],
            &[0x22u8; FORK_ENTROPY_SIZE],
        )
        .unwrap();
        let mut reader = PqChannelReader {
            r: io::Cursor::new(hdr),
            keys: derived.to_agent,
            rseq: 0,
            bytes_in_epoch: 0,
            rekey_count: 0,
            byte_budget: None,
            rerr: None,
            transcript: [0u8; TRANSCRIPT_V3_SIZE],
        };
        let err = reader.read_frame().unwrap_err();
        assert!(
            matches!(err, PqFrameError::Io(ref e) if e.kind() == io::ErrorKind::UnexpectedEof),
            "unexpected frame error: {err:?}"
        );
    }
}
