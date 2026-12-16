// Command embedded-go demonstrates wrapping a plain Go tool and committing a
// verified deliverable with Probat in under 50 lines.
package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/engine"
	"github.com/aleconstancio/probat/v2/ledger"
)

func main() {
	ctx := context.Background()
	eng, err := engine.New()
	if err != nil {
		panic(err)
	}
	agent := probat.Scope{TenantID: "acme", ActorID: "eino-agent"}
	human := probat.Scope{TenantID: "acme", ActorID: "reviewer-1"}

	ev, _ := eng.RegisterEvidence(ctx, probat.Evidence{
		Scope:      agent,
		SourceURI:  "statute://lgpd/art7",
		RawContent: "Processing requires legal basis.",
		Trust:      probat.TrustUntrustedExternal,
	})

	fileDoc := engine.WrapTool(eng, "file_notice", probat.PrivilegePrivileged, func(_ context.Context, doc string) (string, error) {
		return "filed:" + doc, nil
	})

	_, dec, err := fileDoc(ctx, agent, "work-1", []string{ev.ID}, "notice.pdf")
	if errors.Is(err, probat.ErrApprovalRequired) {
		fmt.Printf("escalated for human confirmation: decision=%s\n", dec.ID)
	}

	_, _ = eng.Approve(ctx, human, engine.ApprovalInput{
		DecisionID:            dec.ID,
		Approved:              true,
		ExpectedChallengeHash: dec.ChallengeHash,
	})
	bundle, _ := eng.ExportBundle(ctx, human, "work-1")
	pub := eng.Signer().(*ledger.Ed25519Signer).PublicKey()
	if err := ledger.VerifyBundle(bundle, pub); err != nil {
		panic(err)
	}
	fmt.Printf("bundle verified offline: %d entries\n", len(bundle.Entries))
}
