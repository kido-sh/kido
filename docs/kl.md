# kl, the system package manager

kl installs the system libraries and frameworks that KidoDarwin's base image leaves out. It puts each
one where macOS keeps it, under the same install name, so tools built for macOS find it. kl runs
inside a container.

kl ships in the KidoDarwin base image (`/usr/bin/kl` with `/etc/kl.conf`) and pulls pure post-quantum
TUF v2 signed packages from `https://kl.kido.sh` for both portable `arm64` and Apple Silicon
`arm64e`. Trust is anchored exclusively in NIST Category 5 / CNSA 2.0 primitives:

- Offline root-of-trust keys: FIPS 205 `SLH-DSA-SHA2-256s` (stateless hash-based, M-of-N threshold)
- Online timestamp signing keys: FIPS 204 `ML-DSA-87` (delegated by the offline root, M-of-N)
- Artifact and file integrity: dual 512-bit digests (`SHA-512` + `SHA3-512`)
- Classical algorithms (`ssh-ed25519`, RSA, ECDSA, `SHA-256`-only metadata) are rejected fail-closed.

```console
# kl update
# kl add standard swift-runtime
# kl which /usr/bin/python3
/usr/bin/python3: python3
# kl list
libffi 3.5.2 (dependency)
libxml2 2.15.3 (dependency)
python3 3.13.14 (dependency)
standard 1.0.0
swift-runtime 5.10.1
# kl verify
```

## Commands

| Command | What it does |
|---|---|
| `kl add NAME...` | Installs packages and the packages they need. |
| `kl rm NAME...` | Removes packages, and the packages nothing else needs any more. |
| `kl list` | Lists installed packages. A package installed only for another one says so. |
| `kl search TERM` | Finds packages by name or summary. |
| `kl info NAME` | Shows a package's version, size, license, and what it provides and needs. |
| `kl which PATH` | Names the package a file belongs to, whether installed or available in the index. Works for both dylibs (`/usr/lib/libffi.dylib`) and other files (`/usr/bin/python3`). |
| `kl verify [NAME]` | Checks installed files against their dual SHA-512 + SHA3-512 hashes and lists any that changed or went missing. |
| `kl update` | Fetches and checks the newest PQ TUF v2 root metadata chain and package index. |
| `kl key status` | Shows active PQ TUF v2 policy, cached root state, root version, expiry, thresholds, and key IDs. |

### Options

- `--root DIR` installs into another root, such as an image being built.
- `--repo URL` sets the primary repository URL (default `https://kl.kido.sh`).
- `--mirror URL` sets an untrusted mirror URL tried before `--repo`. Repeat `--mirror` to try
  several mirrors in order.
- `--kl-version VER` sets the repository schema version (default `v2`).
- `--os-version X.Y[.Z]` and `--os-build BUILD` select the target OS version and build. Two-part
  versions such as `26.5` or `27.0` are padded to three numeric segments (`26/5/0`, `27/0/0`).
- `--channel latest` is the default. `--channel nightly` gets new versions first.
- `--arch arm64e` or `--arch arm64` picks the build. kl picks arm64e on CPUs with pointer
  authentication, as every Apple Silicon Mac has.
- `--root-bootstrap FILE` pins a post-quantum TUF v2 bootstrap root envelope (`root.<N>.json`).

## Repository layout (v2)

Every kl v2 repository uses the layout below:

```text
https://kl.kido.sh/<kl_version>/root.<N>.json

https://kl.kido.sh/<kl_version>/<major>/<minor>/<patch>/<build>/<channel>/
  timestamp.json
  timestamp.json.sig
  <arch>/
    index.<sha512>.json

https://kl.kido.sh/<kl_version>/blobs/sha512/<sha512_digest>
```

Examples:

- `https://kl.kido.sh/v2/root.1.json`, `https://kl.kido.sh/v2/root.2.json` (immutable, monotonic
  post-quantum root envelopes signed with `SLH-DSA-SHA2-256s`)
- `https://kl.kido.sh/v2/26/5/0/25F74/latest/` (macOS 26.5 padded to three segments)
- `https://kl.kido.sh/v2/27/0/0/26B118/latest/` (macOS 27.0 padded to three segments)
- `https://kl.kido.sh/v2/blobs/sha512/<sha512_digest>` (shared content-addressed blobs across all OS
  versions, builds, and channels under `v2`, verified against both `SHA-512` and `SHA3-512`)

### Cloudflare R2 caching rules

Because every `v2/root.<N>.json` is strictly immutable and self-contained (payload plus signatures
in one JSON file, with no mutable `root.json` pointer file required):

- Immutable objects (`/v2/root.`, `/v2/blobs/`, `/index.`): 1 year Edge TTL and Browser TTL.
  Clients probe `<kl_version>/root.<N+1>.json` sequentially and stop on HTTP 404.
- Mutable channel metadata (`/timestamp.json`, `/timestamp.json.sig`): `Bypass cache` so clients
  never see a split cache between `timestamp.json` and `timestamp.json.sig`.

## Configuration and OS discovery

kl reads defaults from `<root>/etc/kl.conf` if it exists. CLI flags override `/etc/kl.conf`. When
`os_version` or `os_build` is not set by CLI flags or `/etc/kl.conf`, kl reads `ProductVersion` and
`ProductBuildVersion` from `<root>/System/Library/CoreServices/SystemVersion.plist`.

Example `/etc/kl.conf`:

```ini
repo = https://kl.kido.sh
mirror = https://kl-cache.corp.example/kl
mirror = http://10.0.1.10:8080
kl_version = v2
os_version = 26.5
os_build = 25F74
channel = latest
arch = arm64e
root_bootstrap = /etc/kl/root.1.json
```

Instead of `os_version`, `/etc/kl.conf` also accepts `major`, `minor`, and optional `patch`
(default `0`). `mirror` may be repeated to configure multiple mirrors in priority order. When
`root_bootstrap` is set, its path is strictly confined inside `<root>` without symlink escapes.
If neither `--root-bootstrap` nor `root_bootstrap` is set, kl checks `<root>/etc/kl/root.json`,
cached `<root>/var/db/kl/root.json`, and any compile-time embedded `crates/kl/keys/root.json`,
failing closed if none is provisioned.

## Mirrors and transport policy

Mirrors are plain static HTTP or HTTPS servers (such as Nginx, Caddy, S3, or R2) holding the same
`v2/` directory layout. kl treats every mirror as untrusted transport:

- To prevent a stale or malicious mirror from freezing or downgrading a client, kl fetches the
  small signed `timestamp.json` from the primary `--repo` first whenever it is reachable, then
  downloads the content-addressed index and package blobs from mirrors in configured order before
  falling back to the primary repo.
- If the primary repository is unreachable, kl warns on stderr and falls back to mirror timestamps,
  verifying every mirror with the same `ML-DSA-87` signature, target-binding, expiry, and monotonic
  rollback checks and picking the highest verified timestamp version across mirrors.
- If any mirror is down, times out, returns a redirect or non-200 HTTP status, serves stale or
  wrong-build metadata, or serves a tampered blob chunk, kl warns on stderr, discards any staged
  data from that mirror, and falls back to the next mirror and finally to the primary `--repo`.
- Primary repositories require `https://`, `file://`, or loopback `http://` (`127.0.0.1`, `[::1]`,
  `localhost`).
- Explicitly configured mirrors (`--mirror` or `mirror =` in `/etc/kl.conf`) allow `https://`,
  `file://`, and `http://` on loopback or private LAN hosts (RFC 1918 IPv4, IPv6 unique-local or
  link-local, `.local`, `.internal`, or single-label internal hostnames). Resolved IP addresses are
  checked after DNS resolution before connecting, external HTTP proxies are disabled for cleartext
  mirrors, public cleartext `http://` URLs and HTTP redirects are refused.

## What a package can do

- A package can only install into `/usr/lib`, `/usr/libexec`, `/usr/bin`, `/usr/share`, and the
  Frameworks and PrivateFrameworks folders in `/System/Library`.
- Packages carry no scripts. Installing one only adds files.
- kl never overwrites a file that no package owns, and never installs or removes through a symlinked
  folder.
- When kl removes a package, it keeps any file you changed and tells you.

## How kl checks what it downloads

- The repository signs `timestamp.json` (`schema: "kido-pq-timestamp-v2"`) with `ML-DSA-87` keys
  authorized by the verified `SLH-DSA-SHA2-256s` root chain, cryptographically binding the exact
  target (`kl_version`, `major`, `minor`, `patch`, `build`, `channel`), expiry time, monotonic
  version, and per-architecture dual 512-bit index digests.
- kl refuses a timestamp if the `ML-DSA-87` signature threshold is not met by trusted keys, if it
  targets a different OS version, build, schema version, or channel, if it has expired, or if it is
  older than the highest version seen for that target.
- Rollback state in `<root>/var/db/kl/state.json` is keyed per target
  (`<kl_version>/<major>/<minor>/<patch>/<build>/<channel>`), so switching channels or builds never
  resets rollback protection.
- The timestamp names the package index by both `SHA-512` and `SHA3-512`, and the index names every
  package blob, chunk list, and file entry by both `SHA-512` and `SHA3-512`.
- kl checks each package in 4 MiB chunks (both `SHA-512` and `SHA3-512` per chunk) before any byte
  reaches the zstd or tar decoder. A package that was changed stops at the first bad chunk.
- kl unpacks into a staging folder, checks every file's dual 512-bit hashes, and only then moves
  the files into place. If kl is interrupted, the next run validates and finishes the journal.

## Generating post-quantum keys (`kl-repo keygen`)

`kl-repo keygen` generates pure-Rust post-quantum keypairs with zero external tooling. Private keys
are written atomically with mode `0600` and encrypted at rest using `Argon2id` (64 MiB memory,
t=3, p=1) + `AES-256-GCM` (random 16-byte salt, 12-byte nonce, AAD binding schema, algorithm,
key_id, public key, and KDF parameters). Public keys are written to `<key_path>.pub` as
`<algorithm>:<base64> [<comment>]`.

```sh
# Offline root keys (2-of-3 recommended)
kl-repo keygen --alg slh-dsa-sha2-256s -o ./keys/cold-root-1.key --comment "offline-root-1"
kl-repo keygen --alg slh-dsa-sha2-256s -o ./keys/cold-root-2.key --comment "offline-root-2"
kl-repo keygen --alg slh-dsa-sha2-256s -o ./keys/cold-root-3.key --comment "offline-root-3"

# Online timestamp release key
kl-repo keygen --alg ml-dsa-87 -o ./keys/release-ts-1.key --comment "online-ts-1"
```

Passphrase input supports interactive TTY prompts (with confirmation on keygen),
`--passphrase-env <VAR>`, `--passphrase-file <PATH>`, or explicit `--no-passphrase` for automated
test fixtures only.

## Building a repository

`kl-repo` builds and signs a pure post-quantum v2 repository that kl can install from.

```sh
kl-repo --repo ./repo --os-version 26.5 --os-build 25F74 --channel latest \
  pack --arch arm64e --from ./tree --name libfoo --version 1.0 \
  --license MIT --summary "the foo library" usr/lib/libfoo.dylib
kl-repo --repo ./repo --os-version 26.5 --os-build 25F74 --channel latest \
  index --arch arm64e --version 1
kl-repo --repo ./repo --os-version 26.5 --os-build 25F74 --channel latest \
  timestamp --version 1
kl-repo --repo ./repo --os-version 26.5 --os-build 25F74 --channel latest \
  sign --key ./keys/release-ts-1.key
```

- `pack` reads what each Mach-O file provides and needs from its load commands, compresses with zstd
  at level 22, and writes blobs into `<repo>/<kl_version>/blobs/sha512/<sha512>`. Publishing the
  same package across multiple OS builds automatically deduplicates blobs on disk.
- `index` supports incremental publishing: it loads any existing published index for that target and
  architecture, overlays newly packed entries from `packages.d/`, and reuses existing blobs without
  re-packing unchanged packages.
- `sign` validates `timestamp.json`, decrypts the `ML-DSA-87` key(s), writes a `PqSignatureBundle`
  atomically to `timestamp.json.sig`, and zeroizes key material immediately. Repeat `--key` when
  `timestamp_threshold > 1`.

## Post-quantum TUF v2 root rotation and revocation

kl implements TUF Section 5.3 two-role key management separating offline `SLH-DSA-SHA2-256s` cold
root keys from online `ML-DSA-87` release timestamp keys (`timestamp.json.sig`):

- **Immutable envelope (`<kl_version>/root.<N>.json`)**: each root version stores a base64-encoded
  UTF-8 `PqRootMetadata` payload (`schema: "kido-pq-root-v1"`) plus `SLH-DSA-SHA2-256s` signatures
  in the dedicated `kido-pq-root-v1` context (cryptographically separate from `kl@kido.sh`). Key IDs
  are `sha512:<hex>` over `algorithm || 0x00 || public_key_bytes`.
- **Step-by-step chaining (`N -> N+1`)**: every root update must increment `version` by exactly 1,
  match `kl_version`, satisfy `root_threshold` distinct `SLH-DSA-SHA2-256s` signatures from
  `root.<N>`, AND satisfy `root_threshold` distinct signatures from `root.<N+1>`. Intermediate roots
  may be expired so long-offline clients can chain forward; the final tip must be unexpired. Chains
  are capped at 64 hops and 4 MiB per root file.
- **Primary-only root fetching (anti-withholding)**: kl fetches `root.<N+1>.json` strictly from the
  primary `--repo` origin and never from mirrors, stopping cleanly only on HTTP 404. Any 5xx, TLS,
  redirect, classical, or corrupt response fails closed so a compromised mirror or network error
  cannot suppress a revocation.
- **Fail-closed caching**: verified roots are atomically saved (`tmp` + `fsync` + `rename`) to
  `<root>/var/db/kl/root.json` and tracked monotonically in `<root>/var/db/kl/state.json`.

### Managing root metadata with `kl-repo`

Create an initial `v2/root.1.json`:

```sh
kl-repo root-init --kl-version v2 --expires-days 365 \
  --root-threshold 2 \
  --root-key ./keys/cold-root-1.key.pub \
  --root-key ./keys/cold-root-2.key.pub \
  --root-key ./keys/cold-root-3.key.pub \
  --timestamp-threshold 1 \
  --timestamp-key ./keys/release-ts-1.key.pub \
  --sign-key ./keys/cold-root-1.key \
  --sign-key ./keys/cold-root-2.key \
  -o ./repo/v2/root.1.json
```

Air-gapped offline signing workflow (omit `--sign-key` on the online host):

```sh
# 1. Generate unsigned root.2.json rotating timestamp keys (or root keys)
kl-repo root-rotate --prev ./repo/v2/root.1.json --expires-days 365 \
  --timestamp-key ./keys/release-ts-2.key.pub \
  -o ./repo/v2/root.2.json

# 2. Export exact signed payload bytes for the offline signing machine
kl-repo root-export-payload --root ./repo/v2/root.2.json -o ./root.2.payload.json

# 3. On each air-gapped signing host, sign natively with SLH-DSA-SHA2-256s
kl-repo root-sign-payload --key ./keys/cold-root-1.key \
  --payload ./root.2.payload.json -o ./root.2.r1.sig

# 4. Back on the online machine, verify and attach each signature
kl-repo root-attach-sig --root ./repo/v2/root.2.json \
  --prev ./repo/v2/root.1.json --sig ./root.2.r1.sig

# 5. Verify the full root chain and active channel timestamp before publishing
kl-repo root-verify --kl-version v2 ./repo/v2/root.1.json ./repo/v2/root.2.json \
  --timestamp ./repo/v2/26/5/0/25F74/latest/timestamp.json
```

### Emergency compromised release-key revocation runbook

If the online `ML-DSA-87` timestamp signing key (`release-ts-1.key`) is compromised:

1. Generate a fresh `ML-DSA-87` keypair (`kl-repo keygen --alg ml-dsa-87 -o release-ts-2.key`).
2. Run `kl-repo root-rotate --prev v2/root.<N>.json --timestamp-key release-ts-2.key.pub -o v2/root.<N+1>.json`
   and sign `v2/root.<N+1>.json` offline with `root_threshold` `SLH-DSA-SHA2-256s` cold root keys.
3. Verify the chain with `kl-repo root-verify --kl-version v2 v2/root.1.json ... v2/root.<N+1>.json`.
4. Upload `v2/root.<N+1>.json` to the primary origin (`https://kl.kido.sh/v2/root.<N+1>.json`).
   Every client immediately latches `root.<N+1>.json` on its next `kl update` and rejects any
   timestamp signed by `release-ts-1.key`, even when served by a stale or malicious mirror.
5. Re-issue each active channel's `timestamp.json` with a strictly higher `--version` than the
   previously published timestamp and sign it with `release-ts-2.key` using `kl-repo sign`.
6. Upload the re-signed `timestamp.json` and `timestamp.json.sig` to the primary origin. Inspect
   active keys on any client with `kl key status`.
