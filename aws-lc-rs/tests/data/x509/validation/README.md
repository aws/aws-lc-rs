# X.509 verification fixtures

These are synthetic DER certificates, not real trust anchors. Tests use a fixed verification time of 2026-01-01 UTC. Unless otherwise noted in `generate.py`, CA certificates are valid from 2020 to 2045 and leaf certificates from 2022 to 2042.

The main path is `server` (or `client`) -> `intermediate` -> `root`. `intermediate-cross` has the same subject and public key as `intermediate`, but is issued by `root-alternate`. `root-reissued` deliberately shares the primary root's subject and key, but not its DER; `root-lookalike` shares only the subject. The expired and constrained root variants keep the primary root's subject and key so the same leaf and intermediate can exercise the anchor checks. The self-issued `root-pathlen-zero` can also be tested with `server-direct` (no intermediates).

The `*-unknown-critical` variants add the unknown extension OID `1.3.6.1.4.1.32473.2`. `server-key-encipherment` retains the server SAN and EKU but permits only key encipherment. `server-ecdsa` -> `intermediate-ecdsa` -> `root-ecdsa` uses ECDSA with SHA-256 at every depth, including the root's self-signature.

`root-email-constrained` (an `rfc822Name` name constraint), `root-pathlen-large` (a path length constraint of 256) and `root-malformed-constraints` (trailing data in Basic Constraints) are unrelated to the other paths. They parse as certificates but cannot be registered as trust anchors.

## Regeneration

Use `uv` and OpenSSL 3.5 or later. From the repository root:

```sh
uv run --python 3.12 aws-lc-rs/tests/data/x509/validation/generate.py
uv run --python 3.12 aws-lc-rs/tests/data/x509/validation/generate.py --check
```

Pass `--openssl /path/to/openssl` if the default executable is too old. The generator pins PyCryptodome and fixes the test keys, PSS salts, certificate serial numbers, and validity intervals. ECDSA signatures use RFC 6979 so they also reproduce byte for byte. Only public certificates are written here. Any signing key files are in a private temporary directory that is removed on exit. The keys are derived from public labels and must never be used outside these fixtures.
