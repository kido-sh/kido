use crate::config::{EffectiveConfig, RootBootstrap, read_confined_bytes};
use crate::db::{Db, read_file_nofollow};
use crate::repo::Repo;
use anyhow::{Context, Result, anyhow, bail};
use kido_trust::{
    MAX_PQ_ROOT_BYTES, MAX_ROOT_HOPS, VerifiedPqRoot, parse_and_verify_pq_bootstrap_root,
    root_path, verify_pq_root_not_expired, verify_pq_root_update,
};
use std::path::PathBuf;
use time::OffsetDateTime;

/// Optional compile-time embedded post-quantum TUF v2 bootstrap root (`root.1.json`).
/// Left empty in source control until the offline-signed production root is provisioned.
pub const EMBEDDED_ROOT_JSON: &str = include_str!("../keys/root.json");
pub const DEFAULT_CONFINED_ROOT_PATH: &str = "etc/kl/root.json";

pub struct ResolvedTrust {
    pub bootstrap_source: Option<String>,
    pub cached_path: PathBuf,
    pub cached_present: bool,
    pub root: Box<VerifiedPqRoot>,
}

/// Resolves the active post-quantum TUF v2 root fail-closed.
///
/// Classical Ed25519 / single-key trust modes are strictly unsupported. A verified
/// `SLH-DSA-SHA2-256s` bootstrap or cached root must be available from one of:
/// `--root-bootstrap`, `root_bootstrap` in `/etc/kl.conf`, `/etc/kl/root.json`,
/// cached `<root>/var/db/kl/root.json`, or a non-empty embedded `crates/kl/keys/root.json`.
pub fn resolve_trust(
    cfg: &EffectiveConfig,
    db: &Db,
    expected_kl_version: &str,
) -> Result<ResolvedTrust> {
    let cached_path = db.root_path();
    let cached_bytes = db.read_root()?;
    let cached_present = cached_bytes.is_some();

    let (bootstrap_source, bootstrap_root) = match &cfg.root_bootstrap {
        Some(RootBootstrap::HostPath(path)) => {
            let bytes = read_file_nofollow(path, MAX_PQ_ROOT_BYTES)?
                .ok_or_else(|| anyhow!("PQ TUF bootstrap root {} not found", path.display()))?;
            let verified = parse_and_verify_pq_bootstrap_root(&bytes, expected_kl_version)
                .with_context(|| format!("verify PQ TUF bootstrap root {}", path.display()))?;
            (Some(path.display().to_string()), Some(verified))
        }
        Some(RootBootstrap::ConfinedPath(rel)) => {
            let display = db.root.join(rel);
            let bytes = read_confined_bytes(&db.root, rel, MAX_PQ_ROOT_BYTES)?
                .ok_or_else(|| anyhow!("PQ TUF bootstrap root {} not found", display.display()))?;
            let verified = parse_and_verify_pq_bootstrap_root(&bytes, expected_kl_version)
                .with_context(|| format!("verify PQ TUF bootstrap root {}", display.display()))?;
            (Some(format!("/{rel}")), Some(verified))
        }
        None => {
            if let Some(bytes) =
                read_confined_bytes(&db.root, DEFAULT_CONFINED_ROOT_PATH, MAX_PQ_ROOT_BYTES)?
            {
                let display = db.root.join(DEFAULT_CONFINED_ROOT_PATH);
                let verified = parse_and_verify_pq_bootstrap_root(&bytes, expected_kl_version)
                    .with_context(|| {
                        format!("verify PQ TUF bootstrap root {}", display.display())
                    })?;
                (
                    Some(format!("/{DEFAULT_CONFINED_ROOT_PATH}")),
                    Some(verified),
                )
            } else if !EMBEDDED_ROOT_JSON.trim().is_empty() {
                let verified = parse_and_verify_pq_bootstrap_root(
                    EMBEDDED_ROOT_JSON.as_bytes(),
                    expected_kl_version,
                )
                .context("verify embedded PQ TUF bootstrap root")?;
                (Some("embedded".to_owned()), Some(verified))
            } else {
                (None, None)
            }
        }
    };

    let cached_root = match cached_bytes {
        Some(bytes) => Some(
            parse_and_verify_pq_bootstrap_root(&bytes, expected_kl_version)
                .with_context(|| format!("verify cached PQ TUF root {}", cached_path.display()))?,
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
        (None, None) => {
            bail!(
                "no post-quantum TUF bootstrap root configured (no embedded root.json, no /{DEFAULT_CONFINED_ROOT_PATH}, and no cached root); pass --root-bootstrap <root.1.json> or set root_bootstrap in /etc/kl.conf"
            );
        }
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

    Ok(ResolvedTrust {
        bootstrap_source,
        cached_path,
        cached_present,
        root: Box::new(active),
    })
}

/// Fetches sequential `root.<N+1>.json` updates strictly from the primary origin repository,
/// stopping cleanly ONLY on HTTP 404 (or local `NotFound`). Any 5xx, TLS, network, redirect,
/// oversized, classical, corrupt, or invalid-signature response fails closed.
pub fn refresh_tuf_root(
    primary: &Repo,
    db: &Db,
    initial: VerifiedPqRoot,
    now: OffsetDateTime,
    persist: bool,
) -> Result<VerifiedPqRoot> {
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
            .read_optional(&rel, MAX_PQ_ROOT_BYTES)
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
        current = verify_pq_root_update(&current, &next_bytes)
            .with_context(|| format!("verify {rel} from primary {}", primary.url()))?;
    }

    verify_pq_root_not_expired(&current, now)?;
    if persist {
        db.put_root(&current)?;
    }
    Ok(current)
}
