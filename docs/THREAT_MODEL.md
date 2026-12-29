# Threat model

## Security objective

Evaluate structured changes at a CI/CD state-mutation boundary. Reject policy patterns and conflicting writes before protected state is updated. Preserve signed, verifiable audit evidence for review and downstream collection.

## Assets

- Agent-proposed memory, policy, and tool-call changes.
- Policy configuration and allowlists.
- Active state and known-good snapshot.
- Ed25519 signing key and public verification key.
- Audit log, SARIF findings, and quarantine artifacts.

## Trust boundaries

1. **Producer → proposal IR:** producer identity and input provenance are supplied by the orchestration system. The gate hashes the serialized proposal but does not authenticate the producer.
2. **Proposal → policy engine:** parsed JSON is normalized and evaluated by deterministic local rules. No LLM participates in the decision.
3. **Gate → state/tool adapter:** this CLI does not sandbox tools. Integrators must make the gateway a mandatory enforcement point and enforce authorization again at execution.
4. **Audit → SIEM:** OTLP/HTTP transport requires TLS and receiver authentication in deployment. The exporter does not implement credential discovery or persistent retry queues.
5. **Signing key → runtime:** key custody is deployment-owned. The demo key is ephemeral and must never be reused in production.

## In scope

Configured phrase rules for secret exfiltration, authentication bypass, privilege escalation, prompt-injection directives, selected high-risk capabilities, and conflicting writes to the same subject/operation. Ed25519 signatures authenticate audit events relative to a trusted public key. The SHA-256 chain detects deletion, reordering, and mutation when an attacker cannot rewrite the signing key or trusted checkpoints.

## Out of scope

Complete natural-language semantic understanding; attacks not covered by configured rules; malicious or compromised CI runners; compromised policy maintainers; private-key theft; producers that bypass the gate; runtime tool side effects; identity proof for agent labels; availability; external timestamping; replay prevention across independent logs; and authorization correctness of connected services.

## Assumptions and required deployment controls

- Require the gate on every state mutation and tool dispatch path.
- Keep the private signing key in a protected secret manager or HSM-backed signer. Never store it in a repository or artifact.
- Pin reviewed workflow actions to full commit SHAs before production use.
- Protect policy files and workflow edits with CODEOWNERS and independent review.
- Anchor public-key fingerprints and audit tips outside the runner.
- Use authenticated TLS OTLP endpoints and bounded retention.
- Treat quarantine payloads as sensitive and restrict artifact access.

## Known limitations

Phrase matching can be bypassed by paraphrase, encoding, confusables, or language variation. The bundled ten-case synthetic corpus is a smoke/regression set, not a representative security benchmark. Its measured rates must not be generalized to production prevalence. Tool-call authorization must be enforced by the downstream adapter; this project is not a reference monitor unless integrations make it one.
