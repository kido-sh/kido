use crate::{
    Error, RepoTarget, Timestamp, check_kl_version, parse_ed25519_public_key, sha256_hex,
    valid_sha256, verify_timestamp_body,
};
use serde::{Deserialize, Serialize};
use ssh_key::{Algorithm, PublicKey, SshSig};
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub const ROOT_ENVELOPE_SCHEMA: &str = "kido-kl-root-envelope-v1";
pub const ROOT_METADATA_SCHEMA: &str = "kido-kl-root-v1";
pub const ROOT_SSHSIG_NAMESPACE: &str = "kido-kl-root-v1";
pub const MAX_ROOT_HOPS: u64 = 64;
pub const MAX_ROOT_BYTES: u64 = 256 * 1024;
pub const MAX_ROOT_KEYS: usize = 32;
pub const MAX_ROOT_SIGNATURES: usize = 64;
const MAX_KEY_COMMENT_LEN: usize = 256;

const PEM_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const PEM_END: &str = "-----END SSH SIGNATURE-----";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RootKey {
    pub id: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RootMetadata {
    pub schema: String,
    pub kl_version: String,
    pub version: u64,
    pub expires: String,
    pub root_threshold: u32,
    pub root_keys: Vec<RootKey>,
    pub timestamp_threshold: u32,
    pub timestamp_keys: Vec<RootKey>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RootSignature {
    pub key_id: String,
    pub sshsig: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RootEnvelope {
    pub schema: String,
    pub payload: String,
    pub signatures: Vec<RootSignature>,
}

type KeyMap = BTreeMap<String, PublicKey>;

struct ValidatedMeta {
    expires_at: OffsetDateTime,
    root_keys: KeyMap,
    timestamp_keys: KeyMap,
}

#[derive(Clone, Debug)]
pub struct VerifiedRoot {
    pub metadata: RootMetadata,
    pub expires_at: OffsetDateTime,
    pub raw_envelope: Vec<u8>,
    root_keys: KeyMap,
    timestamp_keys: KeyMap,
}

impl VerifiedRoot {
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
        self.root_keys.contains_key(key_id)
    }

    #[must_use]
    pub fn has_timestamp_key(&self, key_id: &str) -> bool {
        self.timestamp_keys.contains_key(key_id)
    }

    pub fn verify_timestamp(
        &self,
        namespace: &str,
        bytes: &[u8],
        sig_pem: &[u8],
        want_target: &RepoTarget,
        now: OffsetDateTime,
        seen: u64,
    ) -> Result<Timestamp, Error> {
        want_target.validate()?;
        if want_target.kl_version != self.metadata.kl_version {
            return Err(Error::RootVersionMismatch {
                want: want_target.kl_version.clone(),
                got: self.metadata.kl_version.clone(),
            });
        }
        verify_root_not_expired(self, now)?;
        if namespace.is_empty() {
            return Err(Error::BadSignature("empty SSHSIG namespace".to_owned()));
        }
        let sigs = split_sshsig_pems(sig_pem)?;
        let mut verified = BTreeSet::new();
        for sig in &sigs {
            if sig.namespace() != namespace {
                continue;
            }
            let Some((key_id, _)) = sshsig_key_id(sig)? else {
                continue;
            };
            if let Some(trusted_key) = self.timestamp_keys.get(&key_id) {
                if trusted_key.verify(namespace, bytes, sig).is_ok() {
                    verified.insert(key_id);
                }
            }
        }
        let got = u32::try_from(verified.len()).unwrap_or(u32::MAX);
        if got < self.metadata.timestamp_threshold {
            if got == 0 {
                return Err(Error::Untrusted);
            }
            return Err(Error::RootThreshold {
                role: "timestamp",
                need: self.metadata.timestamp_threshold,
                got,
            });
        }
        verify_timestamp_body(bytes, want_target, now, seen)
    }
}

#[must_use]
pub fn ed25519_key_id(raw: &[u8; 32]) -> String {
    sha256_hex(raw)
}

pub fn public_key_id(openssh: &str) -> Result<String, Error> {
    let (_, raw) = parse_ed25519_public_key(openssh)?;
    Ok(ed25519_key_id(&raw))
}

pub fn parse_root_key_openssh(
    openssh: &str,
    comment_override: Option<String>,
) -> Result<RootKey, Error> {
    let trimmed = openssh.trim();
    let (key, raw) = parse_ed25519_public_key(trimmed)?;
    let id = ed25519_key_id(&raw);
    let comment = match comment_override {
        Some(c) if !c.is_empty() => Some(c),
        Some(_) => None,
        None => {
            let c = key.comment().trim();
            if c.is_empty() {
                None
            } else {
                Some(c.to_owned())
            }
        }
    };
    if let Some(c) = &comment {
        validate_comment(c)?;
    }
    let normalized = PublicKey::new(key.key_data().clone(), "")
        .to_openssh()
        .map_err(|e| Error::BadKey(e.to_string()))?;
    Ok(RootKey {
        id,
        public_key: normalized,
        comment,
    })
}

pub fn root_path(kl_version: &str, version: u64) -> Result<String, Error> {
    check_kl_version(kl_version)?;
    if version == 0 {
        return Err(Error::InvalidRoot(
            "root version must be at least 1".to_owned(),
        ));
    }
    Ok(format!("{kl_version}/root.{version}.json"))
}

pub fn build_root_envelope(
    metadata: &RootMetadata,
    signatures: Vec<RootSignature>,
) -> Result<RootEnvelope, Error> {
    let _ = validate_metadata(metadata, None)?;
    if signatures.len() > MAX_ROOT_SIGNATURES {
        return Err(Error::InvalidRoot(format!(
            "too many root signatures (max {MAX_ROOT_SIGNATURES})"
        )));
    }
    let mut payload_bytes =
        serde_json::to_vec_pretty(metadata).map_err(|e| Error::Parse(e.to_string()))?;
    payload_bytes.push(b'\n');
    if payload_bytes.len() as u64 > MAX_ROOT_BYTES {
        return Err(Error::RootTooLarge {
            limit: MAX_ROOT_BYTES,
            got: payload_bytes.len() as u64,
        });
    }
    Ok(RootEnvelope {
        schema: ROOT_ENVELOPE_SCHEMA.to_owned(),
        payload: base64_encode(&payload_bytes),
        signatures,
    })
}

pub fn decode_root_envelope(
    envelope_bytes: &[u8],
) -> Result<(RootEnvelope, Vec<u8>, RootMetadata), Error> {
    if envelope_bytes.len() as u64 > MAX_ROOT_BYTES {
        return Err(Error::RootTooLarge {
            limit: MAX_ROOT_BYTES,
            got: envelope_bytes.len() as u64,
        });
    }
    let envelope: RootEnvelope =
        serde_json::from_slice(envelope_bytes).map_err(|e| Error::Parse(e.to_string()))?;
    if envelope.schema != ROOT_ENVELOPE_SCHEMA {
        return Err(Error::InvalidRoot(format!(
            "unsupported root envelope schema {:?}, expected {ROOT_ENVELOPE_SCHEMA:?}",
            envelope.schema
        )));
    }
    if envelope.signatures.len() > MAX_ROOT_SIGNATURES {
        return Err(Error::InvalidRoot(format!(
            "too many root signatures (max {MAX_ROOT_SIGNATURES})"
        )));
    }
    let payload_bytes = base64_decode_strict(&envelope.payload)?;
    if payload_bytes.len() as u64 > MAX_ROOT_BYTES {
        return Err(Error::RootTooLarge {
            limit: MAX_ROOT_BYTES,
            got: payload_bytes.len() as u64,
        });
    }
    let metadata: RootMetadata =
        serde_json::from_slice(&payload_bytes).map_err(|e| Error::Parse(e.to_string()))?;
    let _ = validate_metadata(&metadata, None)?;
    Ok((envelope, payload_bytes, metadata))
}

pub fn verify_root_signature_pem(payload_bytes: &[u8], sig_pem: &str) -> Result<String, Error> {
    let sig = parse_single_sshsig(sig_pem.as_bytes())?;
    if sig.namespace() != ROOT_SSHSIG_NAMESPACE {
        return Err(Error::BadSignature(format!(
            "wrong SSHSIG namespace {:?}, expected {ROOT_SSHSIG_NAMESPACE:?}",
            sig.namespace()
        )));
    }
    let Some((key_id, pub_key)) = sshsig_key_id(&sig)? else {
        return Err(Error::BadSignature(
            "SSHSIG does not carry an Ed25519 public key".to_owned(),
        ));
    };
    pub_key
        .verify(ROOT_SSHSIG_NAMESPACE, payload_bytes, &sig)
        .map_err(|e| Error::BadSignature(format!("root signature verification failed: {e}")))?;
    Ok(key_id)
}

pub fn attach_root_signature(
    envelope_bytes: &[u8],
    sig_pem: &str,
    prev: Option<&VerifiedRoot>,
) -> Result<(Vec<u8>, String, RootMetadata), Error> {
    let (mut envelope, payload_bytes, metadata) = decode_root_envelope(envelope_bytes)?;
    let validated = validate_metadata(&metadata, None)?;
    let root_keys = validated.root_keys;
    let key_id = verify_root_signature_pem(&payload_bytes, sig_pem)?;
    if let Some(prev_root) = prev {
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
        if !prev_root.has_root_key(&key_id) && !root_keys.contains_key(&key_id) {
            return Err(Error::Untrusted);
        }
    } else if metadata.version == 1 && !root_keys.contains_key(&key_id) {
        return Err(Error::Untrusted);
    }
    if envelope.signatures.iter().any(|s| s.key_id == key_id) {
        return Err(Error::InvalidRoot(format!(
            "signature from key {key_id} is already attached"
        )));
    }
    if envelope.signatures.len() >= MAX_ROOT_SIGNATURES {
        return Err(Error::InvalidRoot(format!(
            "too many root signatures (max {MAX_ROOT_SIGNATURES})"
        )));
    }
    envelope.signatures.push(RootSignature {
        key_id: key_id.clone(),
        sshsig: sig_pem.to_owned(),
    });
    let mut out = serde_json::to_vec_pretty(&envelope).map_err(|e| Error::Parse(e.to_string()))?;
    out.push(b'\n');
    if out.len() as u64 > MAX_ROOT_BYTES {
        return Err(Error::RootTooLarge {
            limit: MAX_ROOT_BYTES,
            got: out.len() as u64,
        });
    }
    Ok((out, key_id, metadata))
}

pub fn parse_and_verify_bootstrap_root(
    envelope_bytes: &[u8],
    expected_kl_version: &str,
) -> Result<VerifiedRoot, Error> {
    check_kl_version(expected_kl_version)?;
    let (envelope, payload_bytes, metadata) = decode_root_envelope(envelope_bytes)?;
    let validated = validate_metadata(&metadata, Some(expected_kl_version))?;
    let valid_sigs =
        count_valid_root_signatures(&payload_bytes, &envelope.signatures, &validated.root_keys)?;
    if valid_sigs < metadata.root_threshold {
        return Err(Error::RootThreshold {
            role: "bootstrap root",
            need: metadata.root_threshold,
            got: valid_sigs,
        });
    }
    Ok(VerifiedRoot {
        metadata,
        expires_at: validated.expires_at,
        raw_envelope: envelope_bytes.to_vec(),
        root_keys: validated.root_keys,
        timestamp_keys: validated.timestamp_keys,
    })
}

pub fn verify_root_update(
    current: &VerifiedRoot,
    next_envelope_bytes: &[u8],
) -> Result<VerifiedRoot, Error> {
    let (envelope, payload_bytes, metadata) = decode_root_envelope(next_envelope_bytes)?;
    let validated = validate_metadata(&metadata, Some(current.kl_version()))?;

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
        count_valid_root_signatures(&payload_bytes, &envelope.signatures, &current.root_keys)?;
    if prev_valid < current.metadata.root_threshold {
        return Err(Error::RootThreshold {
            role: "previous root",
            need: current.metadata.root_threshold,
            got: prev_valid,
        });
    }

    let next_valid =
        count_valid_root_signatures(&payload_bytes, &envelope.signatures, &validated.root_keys)?;
    if next_valid < metadata.root_threshold {
        return Err(Error::RootThreshold {
            role: "new root",
            need: metadata.root_threshold,
            got: next_valid,
        });
    }

    Ok(VerifiedRoot {
        metadata,
        expires_at: validated.expires_at,
        raw_envelope: next_envelope_bytes.to_vec(),
        root_keys: validated.root_keys,
        timestamp_keys: validated.timestamp_keys,
    })
}

pub fn verify_root_not_expired(root: &VerifiedRoot, now: OffsetDateTime) -> Result<(), Error> {
    if root.is_expired(now) {
        return Err(Error::RootExpired {
            version: root.metadata.version,
            expires: root.metadata.expires.clone(),
        });
    }
    Ok(())
}

pub fn verify_root_chain<'a>(
    anchor: &VerifiedRoot,
    updates: impl IntoIterator<Item = &'a [u8]>,
    now: OffsetDateTime,
) -> Result<VerifiedRoot, Error> {
    let mut current = anchor.clone();
    let mut hops = 0u64;
    for next_bytes in updates {
        hops = hops.saturating_add(1);
        if hops > MAX_ROOT_HOPS {
            return Err(Error::RootChainLimit {
                max_hops: MAX_ROOT_HOPS,
            });
        }
        current = verify_root_update(&current, next_bytes)?;
    }
    verify_root_not_expired(&current, now)?;
    Ok(current)
}

fn validate_comment(comment: &str) -> Result<(), Error> {
    if comment.len() > MAX_KEY_COMMENT_LEN || comment.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::InvalidRoot("invalid key comment".to_owned()));
    }
    Ok(())
}

fn validate_role_keys(
    role: &'static str,
    threshold: u32,
    keys: &[RootKey],
) -> Result<KeyMap, Error> {
    if keys.is_empty() {
        return Err(Error::InvalidRoot(format!("{role} keys cannot be empty")));
    }
    if keys.len() > MAX_ROOT_KEYS {
        return Err(Error::InvalidRoot(format!(
            "too many {role} keys (max {MAX_ROOT_KEYS})"
        )));
    }
    if threshold == 0 || (threshold as usize) > keys.len() {
        return Err(Error::InvalidRoot(format!(
            "invalid {role} threshold {threshold} for {} keys",
            keys.len()
        )));
    }
    let mut map = BTreeMap::new();
    for rk in keys {
        if !valid_sha256(&rk.id) {
            return Err(Error::InvalidRoot(format!(
                "invalid {role} key id {:?}",
                rk.id
            )));
        }
        if let Some(comment) = &rk.comment {
            validate_comment(comment)?;
        }
        let (pub_key, raw) = parse_ed25519_public_key(&rk.public_key)?;
        let expected_id = ed25519_key_id(&raw);
        if rk.id != expected_id {
            return Err(Error::InvalidRoot(format!(
                "{role} key id {} does not match public key digest {expected_id}",
                rk.id
            )));
        }
        if map.insert(expected_id.clone(), pub_key).is_some() {
            return Err(Error::InvalidRoot(format!(
                "duplicate {role} key id {expected_id}"
            )));
        }
    }
    Ok(map)
}

fn validate_metadata(
    metadata: &RootMetadata,
    expected_kl_version: Option<&str>,
) -> Result<ValidatedMeta, Error> {
    if metadata.schema != ROOT_METADATA_SCHEMA {
        return Err(Error::InvalidRoot(format!(
            "unsupported root metadata schema {:?}, expected {ROOT_METADATA_SCHEMA:?}",
            metadata.schema
        )));
    }
    check_kl_version(&metadata.kl_version)?;
    if let Some(want) = expected_kl_version {
        if metadata.kl_version != want {
            return Err(Error::RootVersionMismatch {
                want: want.to_owned(),
                got: metadata.kl_version.clone(),
            });
        }
    }
    if metadata.version == 0 {
        return Err(Error::InvalidRoot(
            "root version must be at least 1".to_owned(),
        ));
    }
    let expires_at = OffsetDateTime::parse(&metadata.expires, &Rfc3339)
        .map_err(|e| Error::Parse(format!("bad root expires timestamp: {e}")))?;
    let root_keys = validate_role_keys("root", metadata.root_threshold, &metadata.root_keys)?;
    let timestamp_keys = validate_role_keys(
        "timestamp",
        metadata.timestamp_threshold,
        &metadata.timestamp_keys,
    )?;
    Ok(ValidatedMeta {
        expires_at,
        root_keys,
        timestamp_keys,
    })
}

fn count_valid_root_signatures(
    payload_bytes: &[u8],
    signatures: &[RootSignature],
    trusted: &KeyMap,
) -> Result<u32, Error> {
    let mut verified_ids = BTreeSet::new();
    for entry in signatures {
        if !valid_sha256(&entry.key_id) {
            return Err(Error::BadSignature(format!(
                "invalid root signature key_id {:?}",
                entry.key_id
            )));
        }
        let sig = parse_single_sshsig(entry.sshsig.as_bytes())?;
        let Some((sig_id, _)) = sshsig_key_id(&sig)? else {
            return Err(Error::BadSignature(
                "root signature does not carry an Ed25519 public key".to_owned(),
            ));
        };
        if sig_id != entry.key_id {
            return Err(Error::BadSignature(format!(
                "root signature key_id {} does not match SSHSIG public key {sig_id}",
                entry.key_id
            )));
        }
        if sig.namespace() != ROOT_SSHSIG_NAMESPACE {
            continue;
        }
        if let Some(trusted_key) = trusted.get(&entry.key_id) {
            if trusted_key
                .verify(ROOT_SSHSIG_NAMESPACE, payload_bytes, &sig)
                .is_ok()
            {
                verified_ids.insert(entry.key_id.clone());
            }
        }
    }
    Ok(u32::try_from(verified_ids.len()).unwrap_or(u32::MAX))
}

fn parse_single_sshsig(sig_pem: &[u8]) -> Result<SshSig, Error> {
    let sig = SshSig::from_pem(sig_pem).map_err(|e| Error::BadSignature(e.to_string()))?;
    if sig.version() != SshSig::VERSION {
        return Err(Error::BadSignature(format!(
            "unsupported SSHSIG version {}",
            sig.version()
        )));
    }
    if sig.algorithm() != Algorithm::Ed25519 {
        return Err(Error::BadSignature(format!(
            "unsupported SSHSIG algorithm {}",
            sig.algorithm()
        )));
    }
    Ok(sig)
}

fn sshsig_key_id(sig: &SshSig) -> Result<Option<(String, PublicKey)>, Error> {
    let Some(ed) = sig.public_key().ed25519() else {
        return Ok(None);
    };
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&ed.0)
        .map_err(|e| Error::BadSignature(format!("invalid ed25519 key in SSHSIG: {e}")))?;
    if vk.is_weak() {
        return Err(Error::BadSignature(
            "small-order ed25519 key in SSHSIG".to_owned(),
        ));
    }
    let id = ed25519_key_id(&ed.0);
    let pk = PublicKey::new(sig.public_key().clone(), "");
    Ok(Some((id, pk)))
}

pub fn split_sshsig_pems(sig_pem: &[u8]) -> Result<Vec<SshSig>, Error> {
    let text = std::str::from_utf8(sig_pem)
        .map_err(|_| Error::BadSignature("signature file is not valid UTF-8".to_owned()))?;
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        match &mut current {
            None => {
                if line.trim().is_empty() {
                    continue;
                }
                if line == PEM_BEGIN {
                    let mut buf = String::with_capacity(256);
                    buf.push_str(PEM_BEGIN);
                    buf.push('\n');
                    current = Some(buf);
                } else {
                    return Err(Error::BadSignature(
                        "unexpected text outside SSHSIG PEM block".to_owned(),
                    ));
                }
            }
            Some(buf) => {
                buf.push_str(line);
                buf.push('\n');
                if line == PEM_END {
                    if blocks.len() >= MAX_ROOT_SIGNATURES {
                        return Err(Error::BadSignature(format!(
                            "too many SSHSIG blocks (max {MAX_ROOT_SIGNATURES})"
                        )));
                    }
                    let finished = current.take().unwrap_or_default();
                    blocks.push(parse_single_sshsig(finished.as_bytes())?);
                }
            }
        }
    }

    if current.is_some() {
        return Err(Error::BadSignature(
            "unterminated SSHSIG PEM block".to_owned(),
        ));
    }
    if blocks.is_empty() {
        return Err(Error::BadSignature("no SSHSIG blocks found".to_owned()));
    }
    Ok(blocks)
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode_strict(input: &str) -> Result<Vec<u8>, Error> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err(Error::Parse(
            "invalid base64 payload length (must be a multiple of 4)".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let num_quads = bytes.len() / 4;
    for (idx, quad) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == num_quads;
        let v0 = b64_val(quad[0])?;
        let v1 = b64_val(quad[1])?;
        if quad[2] == b'=' {
            if !is_last || quad[3] != b'=' {
                return Err(Error::Parse("invalid base64 padding".to_owned()));
            }
            if (v1 & 0x0f) != 0 {
                return Err(Error::Parse(
                    "non-canonical trailing bits in base64 payload".to_owned(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if quad[3] == b'=' {
            if !is_last {
                return Err(Error::Parse("invalid base64 padding".to_owned()));
            }
            let v2 = b64_val(quad[2])?;
            if (v2 & 0x03) != 0 {
                return Err(Error::Parse(
                    "non-canonical trailing bits in base64 payload".to_owned(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = b64_val(quad[2])?;
            let v3 = b64_val(quad[3])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    Ok(out)
}

fn b64_val(b: u8) -> Result<u8, Error> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(Error::Parse(format!("invalid base64 byte 0x{b:02x}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlobRef, OsVersion};
    use std::process::Command;
    use time::Duration;

    struct KeyRing {
        dir: tempfile::TempDir,
    }

    impl KeyRing {
        fn new(names: &[&str]) -> Self {
            let dir = tempfile::tempdir().unwrap();
            for name in names {
                let ok = Command::new("ssh-keygen")
                    .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
                    .arg(dir.path().join(name))
                    .status()
                    .unwrap()
                    .success();
                assert!(ok);
            }
            KeyRing { dir }
        }

        fn root_key(&self, name: &str) -> RootKey {
            let text =
                std::fs::read_to_string(self.dir.path().join(format!("{name}.pub"))).unwrap();
            parse_root_key_openssh(&text, None).unwrap()
        }

        fn sign(&self, name: &str, namespace: &str, msg: &[u8]) -> String {
            let file = self.dir.path().join(format!("msg-{name}"));
            std::fs::write(&file, msg).unwrap();
            let sig_path = file.with_extension("sig");
            let _ = std::fs::remove_file(&sig_path);
            let ok = Command::new("ssh-keygen")
                .args(["-q", "-Y", "sign", "-n", namespace, "-f"])
                .arg(self.dir.path().join(name))
                .arg(&file)
                .status()
                .unwrap()
                .success();
            assert!(ok);
            std::fs::read_to_string(&sig_path).unwrap()
        }

        fn signed_envelope(
            &self,
            meta: &RootMetadata,
            signers: &[&str],
            namespace: &str,
        ) -> Vec<u8> {
            let unsigned = build_root_envelope(meta, Vec::new()).unwrap();
            let payload_bytes = base64_decode_strict(&unsigned.payload).unwrap();
            let mut sigs = Vec::new();
            for signer in signers {
                let rk = self.root_key(signer);
                let sshsig = self.sign(signer, namespace, &payload_bytes);
                sigs.push(RootSignature {
                    key_id: rk.id,
                    sshsig,
                });
            }
            let env = RootEnvelope {
                schema: unsigned.schema,
                payload: unsigned.payload,
                signatures: sigs,
            };
            serde_json::to_vec_pretty(&env).unwrap()
        }
    }

    fn make_meta(
        kl_version: &str,
        version: u64,
        expires: OffsetDateTime,
        root_threshold: u32,
        root_keys: Vec<RootKey>,
        timestamp_threshold: u32,
        timestamp_keys: Vec<RootKey>,
    ) -> RootMetadata {
        RootMetadata {
            schema: ROOT_METADATA_SCHEMA.to_owned(),
            kl_version: kl_version.to_owned(),
            version,
            expires: expires.format(&Rfc3339).unwrap(),
            root_threshold,
            root_keys,
            timestamp_threshold,
            timestamp_keys,
        }
    }

    #[test]
    fn strict_base64_roundtrips_rfc4648_and_rejects_non_canonical() {
        for (plain, enc) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(plain.as_bytes()), enc);
            assert_eq!(base64_decode_strict(enc).unwrap(), plain.as_bytes());
        }
        // Non-canonical trailing bits: 'Zh==' has bit 0 set in low 4 bits of 'h'.
        assert!(base64_decode_strict("Zh==").is_err());
        // Non-canonical trailing bits: 'Zm9=' has bit 0 set in low 2 bits of '9'.
        assert!(base64_decode_strict("Zm9=").is_err());
        // Whitespace and unpadded inputs are rejected.
        assert!(base64_decode_strict("Zm9v\n").is_err());
        assert!(base64_decode_strict("Zg").is_err());
        assert!(base64_decode_strict("====").is_err());
    }

    #[test]
    fn chains_one_of_one_and_two_of_three_root_and_timestamp_rotations() {
        let kr = KeyRing::new(&["r1", "r2", "r3", "r4", "t1", "t2", "t3"]);
        let now = OffsetDateTime::now_utc();
        let future = now + Duration::days(30);

        // Start 1-of-1 with r1 and timestamp key t1.
        let m1 = make_meta(
            "v1",
            1,
            future,
            1,
            vec![kr.root_key("r1")],
            1,
            vec![kr.root_key("t1")],
        );
        let e1 = kr.signed_envelope(&m1, &["r1"], ROOT_SSHSIG_NAMESPACE);
        let v1 = parse_and_verify_bootstrap_root(&e1, "v1").unwrap();

        // Rotate to 2-of-3 root keys (r2, r3, r4) and rotate timestamp key to t2.
        let m2 = make_meta(
            "v1",
            2,
            future,
            2,
            vec![kr.root_key("r2"), kr.root_key("r3"), kr.root_key("r4")],
            1,
            vec![kr.root_key("t2")],
        );
        let e2 = kr.signed_envelope(&m2, &["r1", "r2", "r3"], ROOT_SSHSIG_NAMESPACE);

        // Rotate again under 2-of-3 to 2-of-2 timestamp threshold (t2, t3).
        let m3 = make_meta(
            "v1",
            3,
            future,
            2,
            vec![kr.root_key("r2"), kr.root_key("r3"), kr.root_key("r4")],
            2,
            vec![kr.root_key("t2"), kr.root_key("t3")],
        );
        let e3 = kr.signed_envelope(&m3, &["r3", "r4"], ROOT_SSHSIG_NAMESPACE);

        let tip = verify_root_chain(&v1, [e2.as_slice(), e3.as_slice()], now).unwrap();
        assert_eq!(tip.version(), 3);

        // Verify timestamp against tip (2-of-2 timestamp threshold).
        let target =
            RepoTarget::new("v1", OsVersion::parse("26.5").unwrap(), "25F74", "latest").unwrap();
        let ts = Timestamp {
            version: 1,
            expires: (now + Duration::days(1)).format(&Rfc3339).unwrap(),
            target: target.clone(),
            indexes: [("arm64e".to_owned(), BlobRef::of(b"idx"))].into(),
        };
        let ts_bytes = serde_json::to_vec(&ts).unwrap();

        // Revoked t1 fails.
        let sig_t1 = kr.sign("t1", "kl@kido.sh", &ts_bytes);
        assert!(matches!(
            tip.verify_timestamp("kl@kido.sh", &ts_bytes, sig_t1.as_bytes(), &target, now, 0),
            Err(Error::Untrusted)
        ));

        // Only 1-of-2 valid timestamp signature fails threshold.
        let sig_t2 = kr.sign("t2", "kl@kido.sh", &ts_bytes);
        assert!(matches!(
            tip.verify_timestamp("kl@kido.sh", &ts_bytes, sig_t2.as_bytes(), &target, now, 0),
            Err(Error::RootThreshold {
                role: "timestamp",
                need: 2,
                got: 1
            })
        ));

        // Duplicate t2 signature still counts as 1 and fails threshold.
        let dup_t2 = format!("{sig_t2}\n{sig_t2}");
        assert!(matches!(
            tip.verify_timestamp("kl@kido.sh", &ts_bytes, dup_t2.as_bytes(), &target, now, 0),
            Err(Error::RootThreshold {
                role: "timestamp",
                need: 2,
                got: 1
            })
        ));

        // Valid t2 + t3 passes!
        let sig_t3 = kr.sign("t3", "kl@kido.sh", &ts_bytes);
        let both = format!("{sig_t2}\n{sig_t3}");
        let verified_ts = tip
            .verify_timestamp("kl@kido.sh", &ts_bytes, both.as_bytes(), &target, now, 0)
            .unwrap();
        assert_eq!(verified_ts.version, 1);
    }

    #[test]
    fn rejects_duplicate_sig_threshold_bypass_and_missing_cross_sigs() {
        let kr = KeyRing::new(&["r1", "r2", "r3", "r4", "t1"]);
        let now = OffsetDateTime::now_utc();
        let future = now + Duration::days(30);

        let m1 = make_meta(
            "v1",
            1,
            future,
            2,
            vec![kr.root_key("r1"), kr.root_key("r2"), kr.root_key("r3")],
            1,
            vec![kr.root_key("t1")],
        );

        // Duplicate signature from r1 twice when threshold = 2 MUST be rejected!
        let dup_e1 = kr.signed_envelope(&m1, &["r1", "r1"], ROOT_SSHSIG_NAMESPACE);
        assert!(matches!(
            parse_and_verify_bootstrap_root(&dup_e1, "v1"),
            Err(Error::RootThreshold {
                role: "bootstrap root",
                need: 2,
                got: 1
            })
        ));

        let good_e1 = kr.signed_envelope(&m1, &["r1", "r2"], ROOT_SSHSIG_NAMESPACE);
        let v1 = parse_and_verify_bootstrap_root(&good_e1, "v1").unwrap();

        let m2 = make_meta(
            "v1",
            2,
            future,
            1,
            vec![kr.root_key("r4")],
            1,
            vec![kr.root_key("t1")],
        );

        // Missing old-root cross-signature (attacker self-signed root.2 with r4 only).
        let no_old = kr.signed_envelope(&m2, &["r4"], ROOT_SSHSIG_NAMESPACE);
        assert!(matches!(
            verify_root_update(&v1, &no_old),
            Err(Error::RootThreshold {
                role: "previous root",
                need: 2,
                got: 0
            })
        ));

        // Duplicate old-root signature (r1 twice + r4) still fails old threshold 2.
        let dup_old = kr.signed_envelope(&m2, &["r1", "r1", "r4"], ROOT_SSHSIG_NAMESPACE);
        assert!(matches!(
            verify_root_update(&v1, &dup_old),
            Err(Error::RootThreshold {
                role: "previous root",
                need: 2,
                got: 1
            })
        ));

        // Missing new-root self-signature (signed by r1 and r2, but not r4).
        let no_new = kr.signed_envelope(&m2, &["r1", "r2"], ROOT_SSHSIG_NAMESPACE);
        assert!(matches!(
            verify_root_update(&v1, &no_new),
            Err(Error::RootThreshold {
                role: "new root",
                need: 1,
                got: 0
            })
        ));

        // Complete cross-signed transition succeeds.
        let good_e2 = kr.signed_envelope(&m2, &["r1", "r2", "r4"], ROOT_SSHSIG_NAMESPACE);
        assert_eq!(verify_root_update(&v1, &good_e2).unwrap().version(), 2);
    }

    #[test]
    fn rejects_version_gap_rollback_namespace_replay_and_wrong_kl_version() {
        let kr = KeyRing::new(&["r1", "t1"]);
        let now = OffsetDateTime::now_utc();
        let future = now + Duration::days(30);

        let m1 = make_meta(
            "v1",
            1,
            future,
            1,
            vec![kr.root_key("r1")],
            1,
            vec![kr.root_key("t1")],
        );
        let e1 = kr.signed_envelope(&m1, &["r1"], ROOT_SSHSIG_NAMESPACE);
        let v1 = parse_and_verify_bootstrap_root(&e1, "v1").unwrap();

        // Cross-namespace replay: timestamp namespace inside root envelope MUST fail!
        let bad_ns = kr.signed_envelope(&m1, &["r1"], "kl@kido.sh");
        assert!(matches!(
            parse_and_verify_bootstrap_root(&bad_ns, "v1"),
            Err(Error::RootThreshold {
                role: "bootstrap root",
                need: 1,
                got: 0
            })
        ));

        // Version gap: root.1 -> root.3 MUST fail!
        let m3 = make_meta(
            "v1",
            3,
            future,
            1,
            vec![kr.root_key("r1")],
            1,
            vec![kr.root_key("t1")],
        );
        let e3 = kr.signed_envelope(&m3, &["r1"], ROOT_SSHSIG_NAMESPACE);
        assert!(matches!(
            verify_root_update(&v1, &e3),
            Err(Error::RootVersion { want: 2, got: 3 })
        ));

        // Duplicate version root.1 -> root.1 MUST fail!
        assert!(matches!(
            verify_root_update(&v1, &e1),
            Err(Error::RootVersion { want: 2, got: 1 })
        ));

        // Valid root.2 then rollback to root.1 MUST fail!
        let m2 = make_meta(
            "v1",
            2,
            future,
            1,
            vec![kr.root_key("r1")],
            1,
            vec![kr.root_key("t1")],
        );
        let e2 = kr.signed_envelope(&m2, &["r1"], ROOT_SSHSIG_NAMESPACE);
        let v2 = verify_root_update(&v1, &e2).unwrap();
        assert!(matches!(
            verify_root_update(&v2, &e1),
            Err(Error::RootRollback { seen: 2, got: 1 })
        ));

        // Wrong kl_version MUST fail!
        let m2_v2 = make_meta(
            "v2",
            2,
            future,
            1,
            vec![kr.root_key("r1")],
            1,
            vec![kr.root_key("t1")],
        );
        let e2_v2 = kr.signed_envelope(&m2_v2, &["r1"], ROOT_SSHSIG_NAMESPACE);
        assert!(matches!(
            verify_root_update(&v1, &e2_v2),
            Err(Error::RootVersionMismatch { .. })
        ));
    }

    #[test]
    fn allows_expired_intermediate_root_and_rejects_expired_final_root() {
        let kr = KeyRing::new(&["r1", "t1"]);
        let now = OffsetDateTime::now_utc();
        let past = now - Duration::days(10);
        let future = now + Duration::days(30);

        // Expired root.1 chaining to valid root.2 -> ACCEPTED!
        let m1_exp = make_meta(
            "v1",
            1,
            past,
            1,
            vec![kr.root_key("r1")],
            1,
            vec![kr.root_key("t1")],
        );
        let e1_exp = kr.signed_envelope(&m1_exp, &["r1"], ROOT_SSHSIG_NAMESPACE);
        let v1_exp = parse_and_verify_bootstrap_root(&e1_exp, "v1").unwrap();

        let m2_ok = make_meta(
            "v1",
            2,
            future,
            1,
            vec![kr.root_key("r1")],
            1,
            vec![kr.root_key("t1")],
        );
        let e2_ok = kr.signed_envelope(&m2_ok, &["r1"], ROOT_SSHSIG_NAMESPACE);
        let tip = verify_root_chain(&v1_exp, [e2_ok.as_slice()], now).unwrap();
        assert_eq!(tip.version(), 2);

        // Expired root.1 with no update -> REJECTED!
        assert!(matches!(
            verify_root_chain(&v1_exp, std::iter::empty::<&[u8]>(), now),
            Err(Error::RootExpired { version: 1, .. })
        ));

        // Valid root.1 chaining to expired root.2 -> REJECTED!
        let m1_ok = make_meta(
            "v1",
            1,
            future,
            1,
            vec![kr.root_key("r1")],
            1,
            vec![kr.root_key("t1")],
        );
        let e1_ok = kr.signed_envelope(&m1_ok, &["r1"], ROOT_SSHSIG_NAMESPACE);
        let v1_ok = parse_and_verify_bootstrap_root(&e1_ok, "v1").unwrap();

        let m2_exp = make_meta(
            "v1",
            2,
            past,
            1,
            vec![kr.root_key("r1")],
            1,
            vec![kr.root_key("t1")],
        );
        let e2_exp = kr.signed_envelope(&m2_exp, &["r1"], ROOT_SSHSIG_NAMESPACE);
        assert!(matches!(
            verify_root_chain(&v1_ok, [e2_exp.as_slice()], now),
            Err(Error::RootExpired { version: 2, .. })
        ));
    }

    #[test]
    fn enforces_max_hops_oversized_payload_and_key_id_binding() {
        let kr = KeyRing::new(&["r1", "r2", "t1"]);
        let now = OffsetDateTime::now_utc();
        let future = now + Duration::days(30);

        // Oversized envelope rejected immediately.
        let huge = vec![b' '; usize::try_from(MAX_ROOT_BYTES).unwrap() + 1];
        assert!(matches!(
            parse_and_verify_bootstrap_root(&huge, "v1"),
            Err(Error::RootTooLarge { .. })
        ));

        // Spoofed key_id mismatch rejected.
        let mut bad_rk = kr.root_key("r1");
        bad_rk.id = kr.root_key("r2").id;
        let bad_meta = make_meta("v1", 1, future, 1, vec![bad_rk], 1, vec![kr.root_key("t1")]);
        assert!(matches!(
            build_root_envelope(&bad_meta, Vec::new()),
            Err(Error::InvalidRoot(_))
        ));

        // Duplicate key in root_keys rejected.
        let dup_meta = make_meta(
            "v1",
            1,
            future,
            2,
            vec![kr.root_key("r1"), kr.root_key("r1")],
            1,
            vec![kr.root_key("t1")],
        );
        assert!(matches!(
            build_root_envelope(&dup_meta, Vec::new()),
            Err(Error::InvalidRoot(_))
        ));

        // Chain exceeding MAX_ROOT_HOPS rejected cleanly.
        let m1 = make_meta(
            "v1",
            1,
            future,
            1,
            vec![kr.root_key("r1")],
            1,
            vec![kr.root_key("t1")],
        );
        let e1 = kr.signed_envelope(&m1, &["r1"], ROOT_SSHSIG_NAMESPACE);
        let v1 = parse_and_verify_bootstrap_root(&e1, "v1").unwrap();

        let mut chain = Vec::new();
        for ver in 2..=(MAX_ROOT_HOPS + 2) {
            let m = make_meta(
                "v1",
                ver,
                future,
                1,
                vec![kr.root_key("r1")],
                1,
                vec![kr.root_key("t1")],
            );
            chain.push(kr.signed_envelope(&m, &["r1"], ROOT_SSHSIG_NAMESPACE));
        }
        let slices: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
        assert!(matches!(
            verify_root_chain(&v1, slices, now),
            Err(Error::RootChainLimit {
                max_hops: MAX_ROOT_HOPS
            })
        ));
    }
}
