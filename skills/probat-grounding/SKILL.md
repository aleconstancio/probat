---
name: probat-grounding
description: Emit evidence-anchored Probat Proposal payloads with verbatim evidence hashes, alternatives, unknowns, and strict abstention rules at the commit boundary.
license: MIT
---

# Probat Grounding

Before committing any regulated action or deliverable through Probat (`probat.propose`, `POST /v1/works/{id}/proposals`, or `engine.Propose`), anchor every claim in registered, non-revoked evidence.

## Proposal Contract

1. **Register sources first**: Call `probat.register_evidence` with the exact `source_uri` and `raw_content` (SHA-256 `content_sha256` is computed at registration). Never invent or paraphrase source hashes.
2. **Anchor claims verbatim**: Call `probat.register_claim` with `evidence_id`, `verbatim_quote`, and exact `byte_start`/`byte_end` offsets into the registered evidence.
3. **Populate `Proposal` fields**:
   - `work_id`, `action`, `args`, and optional `artifact` (`ArtifactRef` from `commit_artifact`).
   - `evidence_ids`: Every `Evidence.ID` relied upon (revoked evidence invalidates `ChallengeHash`).
   - `claim_ids`: Every `Claim.ID` supporting assertions in `args` or the committed artifact.
   - `alternatives`: Rejected options (`title`, `rationale`, `risk`) when multiple paths exist.
   - `assumptions` & `unknowns`: Explicit unverified premises and open questions; `unknowns` bind into the anti-TOCTOU `ChallengeHash`.
   - `dissent`: Conflicting views or authority tensions.

## Abstention Rules

- **Abstain rather than fabricate**: If supporting evidence is missing, expired, or revoked, record the gap in `unknowns` and do not assert unsupported facts as grounded claims.
- **No self-approval**: The proposing actor (`actor_id`, `delegated_by`, `mandate_id`) must never attempt to approve its own escalated `Decision`.
- **Seal PII**: Never place raw PII in `Proposal.args` or `LedgerEntry`; pass deliverables through `commit_artifact` so `KeyringVault` masks and seals subject tokens.
