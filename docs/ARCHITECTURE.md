# Architecture

`scg` is a Rust CLI intended to run as a CI gate immediately before protected agent state changes. It accepts `scg.proposal/v1` JSON, sorts changes by stable identifier, evaluates deterministic rules, detects contradictory writes, and emits accepted or quarantined outcomes.

The audit writer produces JSONL records with sequence numbers, actor labels, input and payload digests, prior-event digest, public-key fingerprint, event digest, and Ed25519 signature. `verify` checks the expected public key, every signature, chain continuity, and event digest. The local snapshot is separately hash-checked before rollback.

SARIF 2.1.0 output maps policy findings to GitHub code scanning. The optional OTLP/HTTP JSON exporter sends the signed audit event in an OpenTelemetry Logs request body. Configure the receiving collector to require TLS/authentication and route to the SOC/SIEM.

The local scan path uses atomic decisions at proposal granularity: any finding quarantines the complete proposal. This initial CLI does not provide a long-running service, database transactions, remote policy management, or a pluggable rule language.
