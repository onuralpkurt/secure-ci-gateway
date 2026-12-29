# Contributing

## Security policy changes

Every detection or allowlist change must include a malicious test, benign near-neighbor, test rationale, known bypasses, and an update to the benchmark corpus when applicable. Describe false-positive costs and the trust boundary affected. Do not market ten synthetic cases as a production accuracy guarantee.

## Development

- Use Rust 1.85.0 and commit `Cargo.lock`.
- Run `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, and the corpus benchmark.
- Add dependencies only with a clear need and reproducible lockfile update.
- Do not add secrets, customer data, or real incident artifacts.
- Require independent review for policy, workflow, signing, and release changes.

## Evidence claims

Distinguish SHA-256 digests, signed records, trusted timestamps, and external transparency anchors. A valid signature proves possession of the corresponding private key, not the truth of the signed statement.
