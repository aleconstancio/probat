---
name: probat
description: >-
  Use when executing regulated or high-stakes actions through Probat MCP or
  probat proxy: anchor evidence hashes, respect anti-TOCTOU ChallengeHash
  approvals, and never self-approve or leak PII.
license: MIT
---

# Probat Commit-Boundary Protocol

Use Probat at the deterministic commit boundary for regulated or irreversible agent actions. Domain reasoning stays in your workflow or domain skills; Probat enforces proof, separation of duties, and PII sealing.

## Contract

1. **Prefer `probat proxy`:** when upstream MCP servers run behind `probat proxy`, read-only outputs are automatically hashed as untrusted `Evidence` and privileged writes pause with `approval_required` + `decision_id` + `challenge_hash`.
2. **Five atomic MCP verbs:** when calling `probat mcp` directly, use `probat.evidence` (anchor primary source SHA-256), `probat.propose` (adjudicate privileged action), `probat.approve` (second actor only, bound to `expected_challenge_hash`), `probat.revoke` (invalidate evidence or cascade-kill a `mandate_id`), and `probat.export_bundle` (`bundle` or `dsse`).
3. **Never bypass separation of duties:** the proposing actor or any ancestor/descendant in its delegation chain must never approve its own escalated decision.
4. **Never leak plaintext PII:** keep raw PII out of `Proposal.args` and ledger entries; seal deliverables through `CommitArtifact` / `KeyringVault`.
