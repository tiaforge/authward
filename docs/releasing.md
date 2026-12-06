# Releasing

GitHub Actions runs the checks and publishes releases.

## What runs where

- **Every branch push and pull request** (`.github/workflows/ci.yml`):
  `cargo fmt --check`, `cargo clippy -D warnings`, `cargo audit` (which
  fails on any advisory against `Cargo.lock` that `.cargo/audit.toml` does
  not list with its reason), and `cargo test` on x86_64 and aarch64. The
  two real-proxy tests run for real there, not skipped:
  `tests/caddy_integration.rs` against the Caddy version
  `deploy/Caddyfile` was verified with (downloaded and checked against
  Caddy's published checksums), and `tests/nginx_cache_integration.rs`
  against Ubuntu's nginx.
- **The Release workflow** (`.github/workflows/release.yml`), started by
  hand. It publishes:
  - `authward-<version>-x86_64-linux.tar.gz` and
    `authward-<version>-aarch64-linux.tar.gz`: the binary, built on Debian
    bookworm (so it runs there and on every newer glibc distribution), with
    `README.md`, `LICENSE.md`, `docs/`, `examples/config.toml` and
    `deploy/Caddyfile`.
  - `SHA256SUMS`.

## Cutting a release

Actions → Release → Run workflow, on `main`, with the version (`0.2.0`;
`0.2.0-rc.1` for a pre-release). The workflow:

1. If `Cargo.toml` is not at that version yet, sets it in `Cargo.toml`
   and `Cargo.lock`, commits "Release 0.2.0" and pushes it to
   `release/v0.2.0`. If it is, the release is `main` as it is.
2. Runs all of CI on that commit, and builds the release binaries.
3. Only once both passed: tags the commit `v0.2.0`, creates the GitHub
   release with the archives and generated notes, and moves `main` to the
   release commit (merging it if `main` moved on meanwhile).
4. Deletes `release/v0.2.0`.

Versions are semver, as Cargo requires: `1.0.0-beta.1`, not `1.0-beta1`.
Anything with a hyphen becomes a GitHub pre-release. The workflow refuses a
version whose tag or release already exists.

**If a run fails before the tag**, nothing has been published: fix the
problem and run it again with the same version. If it fails after the tag
(the release or the move of `main`), use "Re-run failed jobs": the publish
job accepts the tag it already made and finishes the rest.

## Verifying a download

```sh
sha256sum -c --ignore-missing SHA256SUMS
```

Earlier versions were released from a private Forgejo instance; GitHub
releases start at 0.1.0.
