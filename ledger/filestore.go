package ledger

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/aleconstancio/probat/v2"
)

// FileStore is a durable, append-only JSONL hash-chained ledger Store built purely
// on Go stdlib (CGO_ENABLED=0). It reloads and verifies the existing chain on open.
type FileStore struct {
	mu      sync.RWMutex
	path    string
	signer  probat.Signer
	entries map[string][]probat.LedgerEntry // key: tenantID + "\x00" + workID
	now     func() time.Time
}

var _ Store = (*FileStore)(nil)

// OpenFileStore opens or creates an append-only JSONL ledger at path and validates
// all existing hash-chain links on load (failing closed on tamper or corruption).
func OpenFileStore(path string, signer probat.Signer) (*FileStore, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: ledger file path is required", probat.ErrValidation)
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("ledger: create directory %q: %w", dir, err)
		}
	}

	fs := &FileStore{
		path:    path,
		signer:  signer,
		entries: make(map[string][]probat.LedgerEntry),
		now:     func() time.Time { return time.Now().UTC() },
	}

	// #nosec G304 -- path is explicitly provided by the caller/CLI configuration
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return fs, nil
	}
	if err != nil {
		return nil, fmt.Errorf("ledger: open %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64<<10), 4<<20)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var e probat.LedgerEntry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("ledger: corrupt JSONL at line %d: %w", lineNo, err)
		}
		k := e.TenantID + "\x00" + e.WorkID
		chain := fs.entries[k]
		wantSeq := int64(len(chain)) + 1
		wantPrev := ""
		if len(chain) > 0 {
			wantPrev = chain[len(chain)-1].Hash
		}
		if e.Seq != wantSeq || e.PrevHash != wantPrev {
			return nil, fmt.Errorf("ledger: chain break at line %d (seq=%d want=%d)", lineNo, e.Seq, wantSeq)
		}
		digest, err := EntryDigest(e)
		if err != nil {
			return nil, fmt.Errorf("ledger: digest line %d: %w", lineNo, err)
		}
		if hex.EncodeToString(digest[:]) != e.Hash {
			return nil, fmt.Errorf("ledger: hash mismatch at line %d (tampered file)", lineNo)
		}
		fs.entries[k] = append(chain, e)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("ledger: scan %q: %w", path, err)
	}
	return fs, nil
}

// Append seals entry with Seq, PrevHash, Hash, and optional Signature, then durably
// appends a single JSONL line to disk (O_APPEND|O_SYNC) before updating memory state.
func (s *FileStore) Append(ctx context.Context, entry probat.LedgerEntry) (probat.LedgerEntry, error) {
	if entry.TenantID == "" || entry.WorkID == "" || entry.Kind == "" {
		return probat.LedgerEntry{}, fmt.Errorf("%w: tenant_id, work_id, and kind are required", probat.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	k := entry.TenantID + "\x00" + entry.WorkID
	chain := s.entries[k]
	entry.Seq = int64(len(chain)) + 1
	if len(chain) > 0 {
		entry.PrevHash = chain[len(chain)-1].Hash
	} else {
		entry.PrevHash = ""
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = s.now()
	} else {
		entry.CreatedAt = entry.CreatedAt.UTC()
	}

	digest, err := EntryDigest(entry)
	if err != nil {
		return probat.LedgerEntry{}, err
	}
	entry.Hash = hex.EncodeToString(digest[:])

	if s.signer != nil {
		sig, signErr := s.signer.Sign(ctx, digest)
		if signErr != nil {
			return probat.LedgerEntry{}, fmt.Errorf("ledger: sign entry: %w", signErr)
		}
		entry.Signature = hex.EncodeToString(sig)
		entry.KeyID = s.signer.KeyID()
	}

	raw, err := json.Marshal(entry)
	if err != nil {
		return probat.LedgerEntry{}, fmt.Errorf("ledger: marshal entry: %w", err)
	}
	raw = append(raw, '\n')

	// #nosec G304 -- path is explicitly provided by the caller/CLI configuration
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|os.O_SYNC, 0o600)
	if err != nil {
		return probat.LedgerEntry{}, fmt.Errorf("ledger: open for append: %w", err)
	}
	_, writeErr := f.Write(raw)
	closeErr := f.Close()
	if writeErr != nil {
		return probat.LedgerEntry{}, fmt.Errorf("ledger: write entry: %w", writeErr)
	}
	if closeErr != nil {
		return probat.LedgerEntry{}, fmt.Errorf("ledger: close file: %w", closeErr)
	}

	s.entries[k] = append(chain, entry)
	return entry, nil
}

// List returns the ordered ledger entries for (tenantID, workID).
func (s *FileStore) List(_ context.Context, tenantID, workID string) ([]probat.LedgerEntry, error) {
	if tenantID == "" || workID == "" {
		return nil, fmt.Errorf("%w: tenant_id and work_id are required", probat.ErrValidation)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	k := tenantID + "\x00" + workID
	return slices.Clone(s.entries[k]), nil
}
