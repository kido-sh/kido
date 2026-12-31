pub mod pq;

pub use pq::{
    DigestAlgorithm, DualBlobRef, DualChunkDigest, DualChunkList, DualChunkReader,
    DualHashingReader, MAX_PQ_NAMESPACE_LEN, MAX_PQ_ROOT_BYTES, MAX_PQ_ROOT_KEYS,
    MAX_PQ_ROOT_SIGNATURES, MAX_PQ_SIG_BUNDLE_BYTES, ML_DSA_87_ALG, ML_DSA_87_PK_LEN,
    ML_DSA_87_SIG_LEN, ML_DSA_87_SK_LEN, PQ_ROOT_ENVELOPE_SCHEMA, PQ_ROOT_METADATA_SCHEMA,
    PQ_ROOT_NAMESPACE, PQ_SIG_BUNDLE_SCHEMA, PQ_SIG_SCHEMA, PQ_TIMESTAMP_SCHEMA, PqBlobRef,
    PqDigest, PqHashingReader, PqRootEnvelope, PqRootKey, PqRootMetadata, PqSignature,
    PqSignatureAlgorithm, PqSignatureBundle, PqSigningKey, PqTimestamp, PqTrustedKeySet,
    PqVerifyingKey, SHA3_512_PREFIX, SHA512_PREFIX, SLH_DSA_SHA2_256S_ALG,
    SLH_DSA_SHA2_256S_PK_LEN, SLH_DSA_SHA2_256S_SIG_LEN, SLH_DSA_SHA2_256S_SK_LEN, TrustPolicy,
    VerifiedPqRoot, attach_pq_root_signature, build_pq_root_envelope, decode_pq_root_envelope,
    parse_and_verify_pq_bootstrap_root, parse_pq_signatures, parse_pq_timestamp, pq_key_id,
    reject_classical_digest_json, sha3_512_hex, sha512_hex, valid_sha3_512, valid_sha512,
    verify_pq_bootstrap_root, verify_pq_digest, verify_pq_root_chain, verify_pq_root_not_expired,
    verify_pq_root_update, verify_pq_timestamp_body,
};

pub type TrustError = Error;

use serde::{Deserialize, Serialize};
use std::fmt;

pub const DEFAULT_KL_VERSION: &str = "v2";
pub const DEFAULT_CHANNEL: &str = "latest";
pub const CHANNELS: &[&str] = &["latest", "nightly"];
pub const ARCHES: &[&str] = &["arm64", "arm64e"];
pub const MAX_ROOT_HOPS: u64 = 64;
pub const CHUNK_SIZE: u64 = 4 << 20;
pub(crate) const CHUNK_MIN: u64 = 64 << 10;
pub(crate) const CHUNK_MAX: u64 = 16 << 20;

#[derive(Debug)]
pub enum Error {
    NoKeys,
    BadKey(String),
    BadSignature(String),
    Untrusted,
    Expired {
        expires: String,
    },
    Rollback {
        seen: u64,
        got: u64,
    },
    WrongTarget {
        want: Box<RepoTarget>,
        got: Box<RepoTarget>,
    },
    InvalidTarget(String),
    Hash {
        want: String,
        got: String,
    },
    Size {
        want: u64,
        got: u64,
    },
    Parse(String),
    InvalidRoot(String),
    RootThreshold {
        role: &'static str,
        need: u32,
        got: u32,
    },
    RootVersion {
        want: u64,
        got: u64,
    },
    RootRollback {
        seen: u64,
        got: u64,
    },
    RootExpired {
        version: u64,
        expires: String,
    },
    RootVersionMismatch {
        want: String,
        got: String,
    },
    RootChainLimit {
        max_hops: u64,
    },
    RootTooLarge {
        limit: u64,
        got: u64,
    },
    ClassicalAlgorithmRejected {
        algorithm: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoKeys => write!(f, "no trusted keys"),
            Error::BadKey(e) => write!(f, "bad trusted key: {e}"),
            Error::BadSignature(e) => write!(f, "bad signature: {e}"),
            Error::Untrusted => write!(f, "signature is not from a trusted key"),
            Error::Expired { expires } => write!(f, "signed metadata expired at {expires}"),
            Error::Rollback { seen, got } => {
                write!(
                    f,
                    "signed metadata version {got} is older than version {seen} seen before"
                )
            }
            Error::WrongTarget { want, got } => {
                write!(f, "signed metadata is for target {got}, not {want}")
            }
            Error::InvalidTarget(e) => write!(f, "invalid repository target: {e}"),
            Error::Hash { want, got } => {
                if want.contains(':') {
                    write!(f, "digest {got} does not match {want}")
                } else {
                    write!(f, "sha256 {got} does not match {want}")
                }
            }
            Error::Size { want, got } => write!(f, "size {got} does not match {want}"),
            Error::Parse(e) => write!(f, "cannot parse signed metadata: {e}"),
            Error::InvalidRoot(e) => write!(f, "invalid root metadata: {e}"),
            Error::RootThreshold { role, need, got } => {
                write!(
                    f,
                    "insufficient {role} signatures: need {need}, verified {got}"
                )
            }
            Error::RootVersion { want, got } => {
                write!(f, "expected root version {want}, got {got}")
            }
            Error::RootRollback { seen, got } => {
                write!(
                    f,
                    "root version {got} is older than root version {seen} seen before"
                )
            }
            Error::RootExpired { version, expires } => {
                write!(f, "root metadata version {version} expired at {expires}")
            }
            Error::RootVersionMismatch { want, got } => {
                write!(f, "root metadata is for {got}, not {want}")
            }
            Error::RootChainLimit { max_hops } => {
                write!(f, "root update chain exceeds maximum of {max_hops} hops")
            }
            Error::RootTooLarge { limit, got } => {
                write!(
                    f,
                    "root metadata size {got} bytes exceeds maximum {limit} bytes"
                )
            }
            Error::ClassicalAlgorithmRejected { algorithm } => {
                write!(
                    f,
                    "classical-only algorithm {algorithm:?} rejected by post-quantum trust policy"
                )
            }
        }
    }
}

impl std::error::Error for Error {}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OsVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl OsVersion {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 2 && parts.len() != 3 {
            return Err(Error::InvalidTarget(format!(
                "bad OS version {s:?}, expected MAJOR.MINOR or MAJOR.MINOR.PATCH"
            )));
        }
        let major = parse_canonical_u32(parts[0], "major", s)?;
        let minor = parse_canonical_u32(parts[1], "minor", s)?;
        let patch = if parts.len() == 3 {
            parse_canonical_u32(parts[2], "patch", s)?
        } else {
            0
        };
        Ok(OsVersion {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for OsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

pub fn parse_canonical_u32(segment: &str, label: &str, raw: &str) -> Result<u32, Error> {
    if segment.is_empty()
        || !segment.bytes().all(|b| b.is_ascii_digit())
        || (segment.len() > 1 && segment.starts_with('0'))
    {
        return Err(Error::InvalidTarget(format!(
            "bad {label} version segment {segment:?} in {raw:?}"
        )));
    }
    segment.parse::<u32>().map_err(|_| {
        Error::InvalidTarget(format!(
            "bad {label} version segment {segment:?} in {raw:?}"
        ))
    })
}

pub fn check_kl_version(kl_version: &str) -> Result<(), Error> {
    let Some(rest) = kl_version.strip_prefix('v') else {
        return Err(Error::InvalidTarget(format!(
            "bad kl_version {kl_version:?}, expected v<positive-integer>"
        )));
    };
    let ok = !rest.is_empty()
        && rest.len() <= 10
        && matches!(rest.as_bytes()[0], b'1'..=b'9')
        && rest.bytes().all(|b| b.is_ascii_digit())
        && rest.parse::<u32>().is_ok();
    if !ok {
        return Err(Error::InvalidTarget(format!(
            "bad kl_version {kl_version:?}, expected v<positive-integer>"
        )));
    }
    Ok(())
}

pub fn check_build(build: &str) -> Result<(), Error> {
    let ok = !build.is_empty()
        && build.len() <= 64
        && !build.starts_with('.')
        && build != "."
        && build != ".."
        && build
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !ok {
        return Err(Error::InvalidTarget(format!("bad build {build:?}")));
    }
    Ok(())
}

pub fn check_channel(channel: &str) -> Result<(), Error> {
    if !CHANNELS.contains(&channel) {
        return Err(Error::InvalidTarget(format!(
            "unknown channel {channel:?}, expected one of: {}",
            CHANNELS.join(", ")
        )));
    }
    Ok(())
}

pub fn check_arch(arch: &str) -> Result<(), Error> {
    if !ARCHES.contains(&arch) {
        return Err(Error::InvalidTarget(format!(
            "unknown architecture {arch:?}, expected one of: {}",
            ARCHES.join(", ")
        )));
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RepoTarget {
    pub kl_version: String,
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub build: String,
    pub channel: String,
}

impl RepoTarget {
    pub fn new(
        kl_version: impl Into<String>,
        os: OsVersion,
        build: impl Into<String>,
        channel: impl Into<String>,
    ) -> Result<Self, Error> {
        let target = RepoTarget {
            kl_version: kl_version.into(),
            major: os.major,
            minor: os.minor,
            patch: os.patch,
            build: build.into(),
            channel: channel.into(),
        };
        target.validate()?;
        Ok(target)
    }

    pub fn validate(&self) -> Result<(), Error> {
        check_kl_version(&self.kl_version)?;
        check_build(&self.build)?;
        check_channel(&self.channel)?;
        Ok(())
    }

    #[must_use]
    pub fn os_version(&self) -> OsVersion {
        OsVersion {
            major: self.major,
            minor: self.minor,
            patch: self.patch,
        }
    }

    pub fn metadata_prefix(&self) -> Result<String, Error> {
        self.validate()?;
        Ok(format!(
            "{}/{}/{}/{}/{}/{}",
            self.kl_version, self.major, self.minor, self.patch, self.build, self.channel
        ))
    }

    pub fn timestamp_path(&self) -> Result<String, Error> {
        Ok(format!("{}/timestamp.json", self.metadata_prefix()?))
    }

    pub fn timestamp_sig_path(&self) -> Result<String, Error> {
        Ok(format!("{}/timestamp.json.sig", self.metadata_prefix()?))
    }

    pub fn pq_index_path(&self, arch: &str, sha512: &str) -> Result<String, Error> {
        check_arch(arch)?;
        if !valid_sha512(sha512) {
            return Err(Error::Parse(format!("bad sha512 {sha512}")));
        }
        Ok(format!(
            "{}/{arch}/index.{sha512}.json",
            self.metadata_prefix()?
        ))
    }

    pub fn pq_blobs_prefix(&self) -> Result<String, Error> {
        check_kl_version(&self.kl_version)?;
        Ok(format!("{}/blobs/sha512", self.kl_version))
    }

    pub fn pq_blob_path(&self, sha512: &str) -> Result<String, Error> {
        if !valid_sha512(sha512) {
            return Err(Error::Parse(format!("bad sha512 {sha512}")));
        }
        Ok(format!("{}/{sha512}", self.pq_blobs_prefix()?))
    }

    pub fn root_path(&self, version: u64) -> Result<String, Error> {
        root_path(&self.kl_version, version)
    }

    pub fn state_key(&self) -> Result<String, Error> {
        self.metadata_prefix()
    }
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

impl fmt::Display for RepoTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}/{}/{}/{}/{}",
            self.kl_version, self.major, self.minor, self.patch, self.build, self.channel
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(os: &str, build: &str, channel: &str) -> RepoTarget {
        RepoTarget::new("v2", OsVersion::parse(os).unwrap(), build, channel).unwrap()
    }

    #[test]
    fn constructs_repo_paths_for_two_and_three_part_versions() {
        let beta = target("26.1.1", "24B52", "latest");
        let release = target("26.1.1", "24B56", "latest");
        let macos26_5 = target("26.5", "25F79", "latest");
        let macos27_0 = target("27.0", "26B118", "latest");

        assert_eq!(beta.metadata_prefix().unwrap(), "v2/26/1/1/24B52/latest");
        assert_eq!(release.metadata_prefix().unwrap(), "v2/26/1/1/24B56/latest");
        assert_eq!(
            macos26_5.metadata_prefix().unwrap(),
            "v2/26/5/0/25F79/latest"
        );
        assert_eq!(
            macos27_0.metadata_prefix().unwrap(),
            "v2/27/0/0/26B118/latest"
        );

        let digest = "a".repeat(128);
        assert_eq!(
            release.timestamp_path().unwrap(),
            "v2/26/1/1/24B56/latest/timestamp.json"
        );
        assert_eq!(
            release.timestamp_sig_path().unwrap(),
            "v2/26/1/1/24B56/latest/timestamp.json.sig"
        );
        assert_eq!(
            release.pq_index_path("arm64e", &digest).unwrap(),
            format!("v2/26/1/1/24B56/latest/arm64e/index.{digest}.json")
        );
        assert_eq!(
            beta.pq_blob_path(&digest).unwrap(),
            format!("v2/blobs/sha512/{digest}")
        );
        assert_eq!(
            release.pq_blob_path(&digest).unwrap(),
            format!("v2/blobs/sha512/{digest}")
        );
        assert_eq!(
            macos27_0.pq_blob_path(&digest).unwrap(),
            format!("v2/blobs/sha512/{digest}")
        );
    }

    #[test]
    fn rejects_invalid_target_components() {
        for bad in [
            "", "v", "v0", "v01", "V1", "1", "v1/", "../v1", "v1 ", "v+1", "v-1",
        ] {
            assert!(
                check_kl_version(bad).is_err(),
                "kl_version {bad:?} was accepted"
            );
        }
        for good in ["v1", "v2", "v10"] {
            check_kl_version(good).unwrap();
        }

        for bad in [
            "",
            "26",
            "26.1.1.1",
            "26..1",
            ".26.1",
            "26.1.",
            "+26.1",
            "-1.0",
            "26.01",
            "026.5",
            "26/1/1",
            "26.5 ",
            "99999999999999.0",
        ] {
            assert!(
                OsVersion::parse(bad).is_err(),
                "os_version {bad:?} was accepted"
            );
        }

        for bad in [
            "",
            ".",
            "..",
            ".24B52",
            "../24B52",
            "24B52/x",
            "24B52\\x",
            "24B 52",
            "24B52?",
            &"A".repeat(65),
        ] {
            assert!(check_build(bad).is_err(), "build {bad:?} was accepted");
        }
        for good in [
            "24B52",
            "24B56",
            "25F79",
            "25F79a",
            "26B118",
            "25F79_1.2-rc1",
        ] {
            check_build(good).unwrap();
        }

        for bad in ["", "beta", "LATEST", "../latest", "latest/x", "a b"] {
            assert!(check_channel(bad).is_err(), "channel {bad:?} was accepted");
        }
        for good in ["latest", "nightly"] {
            check_channel(good).unwrap();
        }

        for bad in ["", "x86_64", "ARM64", "../arm64"] {
            assert!(check_arch(bad).is_err(), "arch {bad:?} was accepted");
        }
    }
}
