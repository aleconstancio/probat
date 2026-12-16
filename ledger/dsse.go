package ledger

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/aleconstancio/probat/v2"
)

const (
	// InTotoStatementType is the in-toto Statement v1 envelope type URI.
	InTotoStatementType = "https://in-toto.io/Statement/v1"
	// ProbatAuditPredicateType identifies a Probat AuditBundle predicate inside an in-toto Statement.
	ProbatAuditPredicateType = "https://probat.dev/attestation/audit-bundle/v2"
	// DSSEPayloadType is the standard MIME type for in-toto DSSE payloads.
	DSSEPayloadType = "application/vnd.in-toto+json"
)

// DSSESignature is a single cryptographic signature inside a DSSEEnvelope.
type DSSESignature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

// DSSEEnvelope implements the Dead Simple Signing Envelope (DSSE) specification
// for portable, offline-verifiable in-toto attestations.
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"` // base64-encoded in-toto Statement JSON
	Signatures  []DSSESignature `json:"signatures"`
}

// InTotoSubject binds an attested artifact or work unit by SHA-256 digest.
type InTotoSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// InTotoStatement wraps a Probat AuditBundle as an in-toto v1 attestation statement.
type InTotoStatement struct {
	Type          string          `json:"_type"`
	Subject       []InTotoSubject `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     AuditBundle     `json:"predicate"`
}

// SealDSSE wraps a sealed AuditBundle into an in-toto Statement v1 signed with DSSE PAE.
func SealDSSE(ctx context.Context, bundle AuditBundle, signer probat.Signer) (DSSEEnvelope, error) {
	if signer == nil {
		return DSSEEnvelope{}, fmt.Errorf("%w: signer is required for DSSE envelope", probat.ErrUnsigned)
	}
	if bundle.BundleHash == "" {
		var err error
		bundle, err = SealBundle(ctx, bundle, signer)
		if err != nil {
			return DSSEEnvelope{}, err
		}
	}

	subjects := []InTotoSubject{
		{
			Name:   "work:" + bundle.TenantID + "/" + bundle.WorkID,
			Digest: map[string]string{"sha256": bundle.BundleHash},
		},
	}
	for i := range bundle.Artifacts {
		art := bundle.Artifacts[i]
		if art.ContentSHA256 != "" {
			subjects = append(subjects, InTotoSubject{
				Name:   art.Name,
				Digest: map[string]string{"sha256": art.ContentSHA256},
			})
		}
	}

	stmt := InTotoStatement{
		Type:          InTotoStatementType,
		Subject:       subjects,
		PredicateType: ProbatAuditPredicateType,
		Predicate:     bundle,
	}
	payloadBytes, err := json.Marshal(stmt)
	if err != nil {
		return DSSEEnvelope{}, fmt.Errorf("ledger: marshal in-toto statement: %w", err)
	}

	pae := dssePAE(DSSEPayloadType, payloadBytes)
	digest := sha256.Sum256(pae)
	sig, err := signer.Sign(ctx, digest)
	if err != nil {
		return DSSEEnvelope{}, fmt.Errorf("ledger: sign DSSE envelope: %w", err)
	}

	return DSSEEnvelope{
		PayloadType: DSSEPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures: []DSSESignature{
			{
				KeyID: signer.KeyID(),
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}, nil
}

// VerifyDSSE verifies a DSSEEnvelope signature against pub and recursively verifies
// the embedded AuditBundle hash chain and Ed25519 signatures 100% offline.
func VerifyDSSE(env DSSEEnvelope, pub ed25519.PublicKey) (AuditBundle, error) {
	if len(pub) != ed25519.PublicKeySize {
		return AuditBundle{}, fmt.Errorf("%w: explicit ed25519 public key is required", probat.ErrUnsigned)
	}
	if env.PayloadType != DSSEPayloadType {
		return AuditBundle{}, fmt.Errorf("%w: unexpected DSSE payloadType %q", probat.ErrValidation, env.PayloadType)
	}
	if len(env.Signatures) == 0 {
		return AuditBundle{}, fmt.Errorf("%w: DSSE envelope has no signatures", probat.ErrUnsigned)
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return AuditBundle{}, fmt.Errorf("%w: decode DSSE payload: %w", probat.ErrValidation, err)
	}

	pae := dssePAE(env.PayloadType, payloadBytes)
	digest := sha256.Sum256(pae)
	verified := false
	for _, s := range env.Signatures {
		sigBytes, decErr := base64.StdEncoding.DecodeString(s.Sig)
		if decErr == nil && ed25519.Verify(pub, digest[:], sigBytes) {
			verified = true
			break
		}
	}
	if !verified {
		return AuditBundle{}, fmt.Errorf("%w: invalid DSSE Ed25519 signature", probat.ErrUnsigned)
	}

	var stmt InTotoStatement
	if err := json.Unmarshal(payloadBytes, &stmt); err != nil {
		return AuditBundle{}, fmt.Errorf("%w: unmarshal in-toto statement: %w", probat.ErrValidation, err)
	}
	if stmt.Type != InTotoStatementType || stmt.PredicateType != ProbatAuditPredicateType {
		return AuditBundle{}, fmt.Errorf("%w: unexpected in-toto statement or predicate type", probat.ErrValidation)
	}
	if err := VerifyBundle(stmt.Predicate, pub); err != nil {
		return AuditBundle{}, err
	}
	return stmt.Predicate, nil
}

// dssePAE implements DSSE Pre-Authentication Encoding:
// "DSSEv1 " + LEN(type) + " " + type + " " + LEN(body) + " " + body
func dssePAE(payloadType string, body []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(body))
	out := make([]byte, 0, len(prefix)+len(body))
	out = append(out, prefix...)
	out = append(out, body...)
	return out
}
