use crate::config::{EffectiveConfig, RootBootstrap, read_confined_bytes};
use crate::db::{Db, read_file_nofollow};
use crate::repo::Repo;
use anyhow::{Context, Result, anyhow, bail, ensure};
use kido_trust::{
    MAX_ROOT_BYTES, MAX_ROOT_HOPS, RepoTarget, Timestamp, TrustedKeys, VerifiedRoot,
    parse_and_verify_bootstrap_root, root_path, verify_root_not_expired, verify_root_update,
    verify_timestamp,
};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

pub const EMBEDDED_KEYS: &str = include_str!("../keys/trusted.pub");
const MAX_KEYS_FILE_SIZE: u64 = 64 << 10;

pub enum TrustMode {
    Tuf {
        bootstrap_source: Option<String>,
        cached_path: PathBuf,
        cached_present: bool,
        root: Box<VerifiedRoot>,
    },
    Legacy {
        keys_source: String,
        cached_path: PathBuf,
        keys: TrustedKeys,
    },
}

pub enum TimestampVerifier {
    Tuf(Box<VerifiedRoot>),
    Legacy(TrustedKeys),
}

impl TimestampVerifier {
    pub fn verify_timestamp(
        &self,
        namespace: &str,
        bytes: &[u8],
        sig: &[u8],
        target: &RepoTarget,
        now: OffsetDateTime,
        seen: u64,
    ) -> Result<Timestamp> {
        match self {
            TimestampVerifier::Tuf(root) => {
                Ok(root.verify_timestamp(namespace, bytes, sig, target, now, seen)?)
            }
            TimestampVerifier::Legacy(keys) => Ok(verify_timestamp(
                keys, namespace, bytes, sig, target, now, seen,
            )?),
        }
    }
}

/// Resolves the active trust mode (TUF two-tier root vs legacy single-key) fail-closed.
///
/// Once a TUF root is configured (via `--root-bootstrap` or `root_bootstrap` in `/etc/kl.conf`)
/// or cached in `<root>/var/db/kl/root.json`, legacy `--keys` and embedded single-key mode are
/// refused so trust can never silently downgrade.
pub fn resolve_trust_mode(
    cli_keys: Option<&Path>,
    cfg: &EffectiveConfig,
    db: &Db,
    expected_kl_version: &str,
) -> Result<TrustMode> {
    let cached_path = db.root_path();
    let cached_bytes = db.read_root()?;
    let cached_present = cached_bytes.is_some();
    let has_tuf = cfg.root_bootstrap.is_some() || cached_present;

    if cli_keys.is_some() && has_tuf {
        bail!(
            "cannot use legacy --keys when TUF root trust is configured or cached; pass --root-bootstrap or remove --keys"
        );
    }

    if has_tuf {
        let (bootstrap_source, bootstrap_root) = match &cfg.root_bootstrap {
            Some(RootBootstrap::HostPath(path)) => {
                let bytes = read_file_nofollow(path, MAX_ROOT_BYTES)?
                    .ok_or_else(|| anyhow!("TUF bootstrap root {} not found", path.display()))?;
                let verified = parse_and_verify_bootstrap_root(&bytes, expected_kl_version)
                    .with_context(|| format!("verify TUF bootstrap root {}", path.display()))?;
                (Some(path.display().to_string()), Some(verified))
            }
            Some(RootBootstrap::ConfinedPath(rel)) => {
                let display = db.root.join(rel);
                let bytes = read_confined_bytes(&db.root, rel, MAX_ROOT_BYTES)?
                    .ok_or_else(|| anyhow!("TUF bootstrap root {} not found", display.display()))?;
                let verified = parse_and_verify_bootstrap_root(&bytes, expected_kl_version)
                    .with_context(|| format!("verify TUF bootstrap root {}", display.display()))?;
                (Some(format!("/{rel}")), Some(verified))
            }
            None => (None, None),
        };

        let cached_root = match cached_bytes {
            Some(bytes) => Some(
                parse_and_verify_bootstrap_root(&bytes, expected_kl_version)
                    .with_context(|| format!("verify cached TUF root {}", cached_path.display()))?,
            ),
            None => None,
        };

        let active = match (bootstrap_root, cached_root) {
            (Some(b), Some(c)) => {
                if c.version() >= b.version() {
                    c
                } else {
                    b
                }
            }
            (Some(b), None) => b,
            (None, Some(c)) => c,
            (None, None) => unreachable!("has_tuf implies bootstrap or cached root exists"),
        };

        let seen_root = db
            .state()?
            .root_seen
            .get(expected_kl_version)
            .copied()
            .unwrap_or(0);
        if active.version() < seen_root {
            return Err(kido_trust::Error::RootRollback {
                seen: seen_root,
                got: active.version(),
            }
            .into());
        }

        return Ok(TrustMode::Tuf {
            bootstrap_source,
            cached_path,
            cached_present,
            root: Box::new(active),
        });
    }

    let (keys_source, keys) = match cli_keys {
        Some(path) => {
            let bytes = read_file_nofollow(path, MAX_KEYS_FILE_SIZE)?
                .ok_or_else(|| anyhow!("keys file {} not found", path.display()))?;
            let text = String::from_utf8(bytes)
                .map_err(|_| anyhow!("keys file {} is not UTF-8", path.display()))?;
            (path.display().to_string(), TrustedKeys::parse(&text)?)
        }
        None => ("embedded".to_owned(), TrustedKeys::parse(EMBEDDED_KEYS)?),
    };
    ensure!(
        !keys.is_empty(),
        "this kl has no trusted keys built in; pass --keys or --root-bootstrap"
    );

    Ok(TrustMode::Legacy {
        keys_source,
        cached_path,
        keys,
    })
}

/// Fetches sequential `root.<N+1>.json` updates strictly from the primary origin repository,
/// stopping cleanly ONLY on HTTP 404 (or local `NotFound`). Any 5xx, TLS, network, redirect,
/// oversized, corrupt, or invalid-signature response fails closed.
pub fn refresh_tuf_root(
    primary: &Repo,
    db: &Db,
    initial: VerifiedRoot,
    now: OffsetDateTime,
    persist: bool,
) -> Result<VerifiedRoot> {
    let seen_root = db
        .state()?
        .root_seen
        .get(initial.kl_version())
        .copied()
        .unwrap_or(0);
    if initial.version() < seen_root {
        return Err(kido_trust::Error::RootRollback {
            seen: seen_root,
            got: initial.version(),
        }
        .into());
    }

    let mut current = initial;
    let mut hops = 0u64;
    loop {
        let next_ver = current
            .version()
            .checked_add(1)
            .ok_or_else(|| anyhow!("root version overflow"))?;
        let rel = root_path(current.kl_version(), next_ver)?;
        let Some(next_bytes) = primary
            .read_optional(&rel, MAX_ROOT_BYTES)
            .with_context(|| format!("fetch {rel} from primary {}", primary.url()))?
        else {
            break;
        };
        hops = hops.saturating_add(1);
        if hops > MAX_ROOT_HOPS {
            return Err(kido_trust::Error::RootChainLimit {
                max_hops: MAX_ROOT_HOPS,
            }
            .into());
        }
        current = verify_root_update(&current, &next_bytes)
            .with_context(|| format!("verify {rel} from primary {}", primary.url()))?;
    }

    verify_root_not_expired(&current, now)?;
    if persist {
        db.put_root(&current)?;
    }
    Ok(current)
}
