# Embedded Post-Quantum TUF v2 Bootstrap Root

`root.json` in this directory is embedded into the `kl` binary at compile time
as the default post-quantum TUF v2 bootstrap root (`SLH-DSA-SHA2-256s` offline
root keys delegating `ML-DSA-87` online timestamp keys).

`root.json` contains only public keys and threshold signatures (no private key
material). Callers can override the embedded bootstrap root or pin a private
repository root via:

- `--root-bootstrap <path/to/root.1.json>`
- `root_bootstrap = /etc/kl/root.1.json` in `/etc/kl.conf`
- `/etc/kl/root.json` inside the target root
- a previously cached root in `<root>/var/db/kl/root.json`

If `root.json` is cleared for a custom build, `kl` fails closed unless a
verified PQ TUF v2 bootstrap root is provided through one of the paths above.
