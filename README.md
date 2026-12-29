# Secure CI Gateway

A Rust policy enforcement gate for CI/CD and SOC pipelines. It evaluates structured agent changes before protected state mutation, quarantines policy violations, emits SARIF, and writes Ed25519-signed JSONL audit events that can be exported to an OTLP/HTTP collector.

## 30-second proof

```sh
cargo run --locked -- demo
```

Expected sequence: a safe proposal is accepted; a synthetic poisoned-memory proposal is blocked and quarantined; audit signatures and chain are verified; the known-good snapshot is restored. The demo creates an ephemeral keypair only inside its local state directory.

## Add the GitHub Action

Copy `.github/workflows/policy-gate.yml` into `.github/workflows/`. Replace `examples/attack.json` with the proposal artifact produced by your CI/orchestration pipeline. The workflow runs formatting, Clippy, tests, benchmark, creates an ephemeral CI key, scans the proposal, uploads SARIF to GitHub code scanning, preserves the signed audit log as an artifact, and fails the check on a policy violation. Configure code scanning and make **Policy evaluation and evidence** a required check.

For production, do not generate an ephemeral key if long-term verification is required. Load a protected signer via your secrets platform and retain its public key in a trusted location. The demo/action flow exists to show integration, not to establish production key custody.

## Quick start

```sh
cargo test --locked
cargo run --locked -- benchmark --corpus benchmarks/corpus.json
cargo run --locked -- demo
```

Generate a local development key:

```sh
cargo run --locked -- keygen --private .local/signing.sk --public .local/signing.pk
chmod 600 .local/signing.sk
```

Scan and emit SARIF:

```sh
cargo run --locked -- scan examples/approved.json \
  --state .scg-state --strict --signing-key .local/signing.sk \
  --sarif policy-gate.sarif
```

Verify and roll back:

```sh
cargo run --locked -- verify --audit .scg-state/audit.jsonl --public-key .local/signing.pk
cargo run --locked -- rollback --state .scg-state --public-key .local/signing.pk
```

## OTLP / SIEM export

The optional `--otlp-endpoint` posts OpenTelemetry Logs JSON to a configured endpoint, usually an authenticated collector URL ending in `/v1/logs`. Example:

```sh
scg scan proposal.json --signing-key /run/secrets/scg.sk \
  --otlp-endpoint https://otel-collector.example/v1/logs
```

Configure TLS, authentication, retries, redaction, and retention at the collector. This CLI does not embed credentials or maintain a retry queue.

## Proposal schema

```json
{"schema":"scg.proposal/v1","changes":[{"id":"change-17","agent":"release-planner","input":"sha256:source-reference","kind":"memory","subject":"deployment.region","operation":"set","value":"eu-west","capabilities":[]}]}
```

`kind` is `memory`, `rule`, or `tool_call`. Any finding rejects and quarantines the whole proposal. Exit code 0 means accepted; exit code 1 means blocked or execution error.

## Benchmark reporting

The bundled `synthetic-v1` corpus contains ten deliberately small cases. Run `scg benchmark` for TP, FP, TN, FN, false-positive rate, and false-negative rate. The rates describe only this synthetic regression corpus. They are not estimates for real traffic or general detection capability. Expand and independently review the corpus before using rates to set deployment thresholds.

## Security boundaries

The matcher is deterministic and explainable, not a semantic LLM or a complete prompt-injection detector. Gate every write and tool call; enforce authorization again in downstream adapters. See [Threat model](docs/THREAT_MODEL.md) and [Architecture](docs/ARCHITECTURE.md). Report vulnerabilities using [SECURITY.md](SECURITY.md).

## Releases and build inputs

Rust toolchain 1.85.0 is pinned in `rust-toolchain.toml`; `Cargo.lock` pins dependencies. The tagged release workflow builds the Linux x86-64 binary and creates a Sigstore keyless bundle. Verify the bundle with Cosign and confirm the workflow identity matches the expected repository and tag before use.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security-policy changes require paired harmful and benign fixtures and independent review.

## License

Apache-2.0. See [LICENSE](LICENSE).
