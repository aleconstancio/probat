package probat

import "errors"

var (
	// ErrNotFound indicates a requested entity does not exist or is outside the caller's Scope.
	ErrNotFound = errors.New("probat: not found")
	// ErrAlreadyExists indicates a conflicting entity already exists.
	ErrAlreadyExists = errors.New("probat: already exists")
	// ErrConflict indicates an idempotency or version conflict.
	ErrConflict = errors.New("probat: conflict")
	// ErrValidation indicates invalid caller input or schema mismatch.
	ErrValidation = errors.New("probat: validation failed")
	// ErrBlocked indicates a deterministic gate or IFC policy blocked execution.
	ErrBlocked = errors.New("probat: blocked by policy")
	// ErrApprovalRequired indicates execution suspended cleanly awaiting human confirmation.
	ErrApprovalRequired = errors.New("probat: approval required")
	// ErrBudgetExceeded indicates a step, token, or micro-cent cost cap was reached.
	ErrBudgetExceeded = errors.New("probat: budget exceeded")
	// ErrInvalidState indicates an illegal lifecycle state transition.
	ErrInvalidState = errors.New("probat: invalid state transition")
	// ErrSnapshotChanged indicates work artifacts changed since the checkpoint was saved.
	ErrSnapshotChanged = errors.New("probat: snapshot changed")
	// ErrStaleApproval indicates cited evidence was revoked or payload/policy hashes drifted before commit.
	ErrStaleApproval = errors.New("probat: stale approval")
	// ErrSelfApproval indicates the proposer or their delegate attempted to approve their own proposal.
	ErrSelfApproval = errors.New("probat: proposer cannot approve own proposal")
	// ErrUnsigned indicates an AuditBundle lacks a valid cryptographic signature or trust anchor.
	ErrUnsigned = errors.New("probat: unsigned or untrusted bundle")
	// ErrLeaseHeld indicates another worker currently holds a valid lease.
	ErrLeaseHeld = errors.New("probat: lease held")
	// ErrAttemptsExhausted indicates a durable run exhausted its retry budget.
	ErrAttemptsExhausted = errors.New("probat: attempts exhausted")
	// ErrMandateRevoked indicates a mandate or ancestor delegation in the chain was revoked or expired.
	ErrMandateRevoked = errors.New("probat: mandate revoked or expired")
	// ErrDelegationEscalation indicates a delegated sub-agent attempted to widen privilege or expiry beyond its parent.
	ErrDelegationEscalation = errors.New("probat: delegation cannot widen privilege or expiry")
)
