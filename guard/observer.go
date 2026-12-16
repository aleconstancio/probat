package guard

import (
	"context"
	"log/slog"

	"github.com/aleconstancio/probat/v2"
)

// AuditObserver emits structured runtime events omitting raw PII by default.
type AuditObserver struct {
	Logger *slog.Logger
}

var _ probat.Observer = (*AuditObserver)(nil)

// NewAuditObserver creates an AuditObserver writing to logger (or slog.Default()).
func NewAuditObserver(logger *slog.Logger) *AuditObserver {
	if logger == nil {
		logger = slog.Default()
	}
	return &AuditObserver{Logger: logger}
}

// Emit logs canonical runtime events with zero raw PII.
func (o *AuditObserver) Emit(ctx context.Context, ev probat.Event) {
	logger := o.Logger
	if logger == nil {
		logger = slog.Default()
	}
	scope, _ := probat.ScopeFrom(ctx)
	attrs := []any{
		"event.type", string(ev.Type),
		"event.seq", ev.Seq,
		"probat.run_id", ev.RunID,
		"probat.work_id", ev.WorkID,
		"probat.tenant_id", scope.TenantID,
	}
	if scope.ActorID != "" {
		attrs = append(attrs, "probat.actor_id", scope.ActorID)
	}

	switch ev.Type {
	case probat.EventRunStarted, probat.EventStepStarted, probat.EventStepFinished,
		probat.EventProposalEvaluated, probat.EventApprovalRequired, probat.EventApprovalDecided,
		probat.EventArtifactCreated, probat.EventError, probat.EventDone:
		if ev.Type == probat.EventDone {
			if done, err := probat.DecodeEvent[probat.DonePayload](ev); err == nil {
				attrs = append(attrs,
					"probat.cost_micro_cents", done.Usage.CostMicroCents,
				)
			}
		}
		logger.InfoContext(ctx, "probat.audit", attrs...)
	}
}
