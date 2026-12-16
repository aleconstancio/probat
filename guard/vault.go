package guard

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"sync"

	"github.com/aleconstancio/probat/v2"
)

// TokenVault seals and unseals reversible PII TokenMaps across distributed workers
// so plaintext PII never appears in durable checkpoints or ledger entries.
type TokenVault interface {
	Seal(ctx context.Context, scope probat.Scope, subjectID string, tm *TokenMap) ([]byte, error)
	Unseal(ctx context.Context, scope probat.Scope, subjectID string, sealed []byte) (*TokenMap, error)
}

// AESGCMTokenVault encrypts TokenMaps with AES-256-GCM bound to tenant_id:subject_id AAD.
// Safe for stateless multi-replica cloud workers sharing a 32-byte key.
type AESGCMTokenVault struct {
	key []byte
}

// NewAESGCMTokenVault creates an AES-256-GCM TokenVault using a 32-byte key.
func NewAESGCMTokenVault(key []byte) (*AESGCMTokenVault, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("%w: AES-256-GCM key must be exactly 32 bytes", probat.ErrValidation)
	}
	cp := make([]byte, 32)
	copy(cp, key)
	return &AESGCMTokenVault{key: cp}, nil
}

// Seal encrypts tm into an authenticated ciphertext envelope bound to scope.TenantID and subjectID.
func (v *AESGCMTokenVault) Seal(_ context.Context, scope probat.Scope, subjectID string, tm *TokenMap) ([]byte, error) {
	return sealWithKey(v.key, scope.TenantID+":"+subjectID, tm)
}

// Unseal authenticates and decrypts a sealed TokenMap envelope for scope.TenantID and subjectID.
func (v *AESGCMTokenVault) Unseal(_ context.Context, scope probat.Scope, subjectID string, sealed []byte) (*TokenMap, error) {
	return unsealWithKey(v.key, scope.TenantID+":"+subjectID, sealed)
}

// SubjectKeyStore persists per-(tenant_id, subject_id) data-encryption keys
// (wrapped by a master KEK when configured). Deleting a key permanently
// crypto-shreds all sealed PII for that subject.
type SubjectKeyStore interface {
	GetSubjectKey(ctx context.Context, tenantID, subjectID string) ([]byte, error)
	SaveSubjectKey(ctx context.Context, tenantID, subjectID string, key []byte) error
	DeleteSubjectKey(ctx context.Context, tenantID, subjectID string) (bool, error)
}

type memorySubjectKeyStore struct {
	mu   sync.RWMutex
	keys map[string][]byte
}

func newMemorySubjectKeyStore() *memorySubjectKeyStore {
	return &memorySubjectKeyStore{keys: make(map[string][]byte)}
}

func (s *memorySubjectKeyStore) GetSubjectKey(_ context.Context, tenantID, subjectID string) ([]byte, error) {
	k := tenantID + "\x00" + subjectID
	s.mu.RLock()
	defer s.mu.RUnlock()
	dek, ok := s.keys[k]
	if !ok {
		return nil, fmt.Errorf("%w: subject key shredded or missing", probat.ErrNotFound)
	}
	cp := make([]byte, len(dek))
	copy(cp, dek)
	return cp, nil
}

func (s *memorySubjectKeyStore) SaveSubjectKey(_ context.Context, tenantID, subjectID string, key []byte) error {
	k := tenantID + "\x00" + subjectID
	cp := make([]byte, len(key))
	copy(cp, key)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[k] = cp
	return nil
}

func (s *memorySubjectKeyStore) DeleteSubjectKey(_ context.Context, tenantID, subjectID string) (bool, error) {
	k := tenantID + "\x00" + subjectID
	s.mu.Lock()
	defer s.mu.Unlock()
	dek, ok := s.keys[k]
	if !ok {
		return false, nil
	}
	clear(dek)
	delete(s.keys, k)
	return true, nil
}

// KeyringOption configures a KeyringVault.
type KeyringOption func(*KeyringVault)

// WithSubjectKeyStore sets the persistence backend for per-subject DEKs.
func WithSubjectKeyStore(store SubjectKeyStore) KeyringOption {
	return func(kv *KeyringVault) {
		if store != nil {
			kv.store = store
		}
	}
}

// WithMasterKey sets a 32-byte AES-256-GCM master KEK used to wrap/unwrap
// per-subject DEKs before persisting them to SubjectKeyStore.
func WithMasterKey(kek []byte) KeyringOption {
	return func(kv *KeyringVault) {
		if len(kek) == 32 {
			cp := make([]byte, 32)
			copy(cp, kek)
			kv.masterKey = cp
		}
	}
}

// KeyringVault implements LGPD/GDPR crypto-shredding: each (tenant_id, subject_id) gets its
// own 32-byte AES-256-GCM data-encryption key. Calling Shred destroys the subject key so
// sealed PII becomes permanently unrecoverable while leaving hash-chained ledger entries intact.
type KeyringVault struct {
	mu        sync.Mutex
	store     SubjectKeyStore
	masterKey []byte
}

// NewKeyringVault creates a crypto-shreddable TokenVault (in-memory by default).
func NewKeyringVault(opts ...KeyringOption) *KeyringVault {
	kv := &KeyringVault{store: newMemorySubjectKeyStore()}
	for _, opt := range opts {
		if opt != nil {
			opt(kv)
		}
	}
	return kv
}

// Seal encrypts tm using the subject's dedicated 32-byte key (generated on first use).
func (kv *KeyringVault) Seal(ctx context.Context, scope probat.Scope, subjectID string, tm *TokenMap) ([]byte, error) {
	if scope.TenantID == "" || subjectID == "" {
		return nil, fmt.Errorf("%w: tenant_id and subject_id are required", probat.ErrValidation)
	}
	aad := scope.TenantID + ":" + subjectID
	kv.mu.Lock()
	stored, err := kv.store.GetSubjectKey(ctx, scope.TenantID, subjectID)
	var dek []byte
	if err == nil {
		dek, err = kv.unwrapDEK(aad, stored)
		kv.mu.Unlock()
		if err != nil {
			return nil, err
		}
	} else {
		dek = make([]byte, 32)
		if _, randErr := io.ReadFull(rand.Reader, dek); randErr != nil {
			kv.mu.Unlock()
			return nil, fmt.Errorf("guard: generate subject key: %w", randErr)
		}
		wrapped, wrapErr := kv.wrapDEK(aad, dek)
		if wrapErr != nil {
			kv.mu.Unlock()
			return nil, wrapErr
		}
		if saveErr := kv.store.SaveSubjectKey(ctx, scope.TenantID, subjectID, wrapped); saveErr != nil {
			kv.mu.Unlock()
			return nil, saveErr
		}
		kv.mu.Unlock()
	}
	return sealWithKey(dek, aad, tm)
}

// Unseal decrypts sealed using the subject's dedicated key, failing closed if shredded.
func (kv *KeyringVault) Unseal(ctx context.Context, scope probat.Scope, subjectID string, sealed []byte) (*TokenMap, error) {
	if len(sealed) == 0 {
		return NewTokenMap(), nil
	}
	stored, err := kv.store.GetSubjectKey(ctx, scope.TenantID, subjectID)
	if err != nil {
		return nil, err
	}
	aad := scope.TenantID + ":" + subjectID
	dek, err := kv.unwrapDEK(aad, stored)
	if err != nil {
		return nil, err
	}
	return unsealWithKey(dek, aad, sealed)
}

// ShredContext permanently destroys the subject's encryption key (LGPD/GDPR right to erasure).
func (kv *KeyringVault) ShredContext(ctx context.Context, tenantID, subjectID string) (bool, error) {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	return kv.store.DeleteSubjectKey(ctx, tenantID, subjectID)
}

// Shred permanently destroys the subject's encryption key (LGPD/GDPR right to erasure).
func (kv *KeyringVault) Shred(tenantID, subjectID string) bool {
	ok, _ := kv.ShredContext(context.Background(), tenantID, subjectID)
	return ok
}

func (kv *KeyringVault) wrapDEK(aadStr string, dek []byte) ([]byte, error) {
	if len(kv.masterKey) == 0 {
		cp := make([]byte, len(dek))
		copy(cp, dek)
		return cp, nil
	}
	return encryptBytes(kv.masterKey, aadStr, dek)
}

func (kv *KeyringVault) unwrapDEK(aadStr string, stored []byte) ([]byte, error) {
	if len(kv.masterKey) == 0 {
		return stored, nil
	}
	return decryptBytes(kv.masterKey, aadStr, stored)
}

func encryptBytes(key []byte, aadStr string, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("guard: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("guard: gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("guard: nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, plain, []byte(aadStr)), nil
}

func decryptBytes(key []byte, aadStr string, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("guard: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("guard: gcm: %w", err)
	}
	ns := gcm.NonceSize()
	if len(sealed) < ns {
		return nil, fmt.Errorf("%w: sealed key payload too short", probat.ErrValidation)
	}
	// #nosec G407 -- nonce is read from the sealed envelope generated via crypto/rand
	plain, err := gcm.Open(nil, sealed[:ns], sealed[ns:], []byte(aadStr))
	if err != nil {
		return nil, fmt.Errorf("%w: unwrap subject key: %w", probat.ErrBlocked, err)
	}
	return plain, nil
}

func sealWithKey(key []byte, aadStr string, tm *TokenMap) ([]byte, error) {
	if tm == nil || tm.Len() == 0 {
		return nil, nil
	}
	plain, err := json.Marshal(tm.Entries())
	if err != nil {
		return nil, fmt.Errorf("guard: marshal token map: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("guard: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("guard: gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("guard: nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, plain, []byte(aadStr)), nil
}

func unsealWithKey(key []byte, aadStr string, sealed []byte) (*TokenMap, error) {
	if len(sealed) == 0 {
		return NewTokenMap(), nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("guard: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("guard: gcm: %w", err)
	}
	ns := gcm.NonceSize()
	if len(sealed) < ns {
		return nil, fmt.Errorf("%w: sealed token payload too short", probat.ErrValidation)
	}
	nonce, ciphertext := sealed[:ns], sealed[ns:]
	// #nosec G407 -- nonce is read from the sealed envelope generated via crypto/rand in sealWithKey
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(aadStr))
	if err != nil {
		return nil, fmt.Errorf("%w: unseal token map: %w", probat.ErrBlocked, err)
	}
	var entries map[string]TokenEntry
	if err := json.Unmarshal(plain, &entries); err != nil {
		return nil, fmt.Errorf("guard: unmarshal token map: %w", err)
	}
	return NewTokenMapFromEntries(entries), nil
}
