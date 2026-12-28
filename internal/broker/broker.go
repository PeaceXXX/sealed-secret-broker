// Package broker implements attestation-gated secret release: a secret is
// envelope-encrypted at rest and is only decrypted for a workload whose
// (simulated) attestation evidence satisfies the secret's release policy.
//
// Clean-room note: this is built from public confidential-computing concepts
// (remote attestation, measurement-based key release, envelope encryption).
// It contains no Intel-internal code, APIs, or non-public details, and the
// evidence format is a simplified JSON stand-in for a real TEE quote.
package broker

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Evidence is a simplified stand-in for verified TEE attestation claims.
// In production these fields would come from verifying a hardware quote
// (e.g. a TDX/SGX quote or a cloud attestation token), never from the
// workload asserting them directly.
type Evidence struct {
	Tenant      string    `json:"tenant"`
	Workload    string    `json:"workload"`
	Measurement string    `json:"measurement"` // hex digest of the workload image
	TCBVersion  int       `json:"tcb_version"`
	Nonce       string    `json:"nonce"` // verifier-issued challenge, single use
	IssuedAt    time.Time `json:"issued_at"`
}

// Policy decides which evidence may release a secret.
type Policy struct {
	Tenant              string        `json:"tenant"`
	AllowedMeasurements []string      `json:"allowed_measurements"`
	MinTCBVersion       int           `json:"min_tcb_version"`
	MaxEvidenceAge      time.Duration `json:"max_evidence_age_ns"`
}

// Secret is the stored form: ciphertext plus a wrapped data-encryption key.
// Plaintext is never stored.
type Secret struct {
	ID         string
	Policy     Policy
	Ciphertext []byte // AES-256-GCM under a per-secret DEK
	WrappedDEK []byte // DEK encrypted under the broker master key
	Revoked    bool
	CreatedAt  time.Time
}

// AuditEntry is one link in a hash-chained, tamper-evident audit log.
type AuditEntry struct {
	Seq      int       `json:"seq"`
	Time     time.Time `json:"time"`
	Event    string    `json:"event"` // created | released | denied | revoked
	SecretID string    `json:"secret_id"`
	Tenant   string    `json:"tenant,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

// Release is a successful, short-lived secret lease.
type Release struct {
	SecretID  string    `json:"secret_id"`
	Plaintext string    `json:"plaintext"`
	ExpiresAt time.Time `json:"expires_at"`
}

var (
	ErrNotFound = errors.New("secret not found")
	ErrRevoked  = errors.New("secret revoked")
	ErrDenied   = errors.New("release denied by policy")
	ErrReplay   = errors.New("evidence nonce already used")
)

// Broker holds secrets, consumed nonces, and the audit chain.
type Broker struct {
	mu        sync.Mutex
	masterKey []byte // 32 bytes; in production this lives in an HSM/KMS
	secrets   map[string]*Secret
	nonces    map[string]bool
	audit     []AuditEntry
	now       func() time.Time
	LeaseTTL  time.Duration
}

// New creates a Broker. masterKey must be 32 bytes.
func New(masterKey []byte) (*Broker, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(masterKey))
	}
	k := make([]byte, 32)
	copy(k, masterKey)
	return &Broker{
		masterKey: k,
		secrets:   map[string]*Secret{},
		nonces:    map[string]bool{},
		now:       time.Now,
		LeaseTTL:  5 * time.Minute,
	}, nil
}

// GenerateMasterKey returns a random 32-byte key (demo use only).
func GenerateMasterKey() ([]byte, error) {
	k := make([]byte, 32)
	_, err := rand.Read(k)
	return k, err
}

func seal(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func open(key, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	return gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
}

// Create envelope-encrypts plaintext under a fresh per-secret DEK and stores
// only ciphertext + wrapped DEK.
func (b *Broker) Create(id string, plaintext []byte, policy Policy) error {
	if id == "" || len(plaintext) == 0 {
		return errors.New("id and plaintext are required")
	}
	if len(policy.AllowedMeasurements) == 0 {
		return errors.New("policy must allow at least one measurement")
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return err
	}
	ct, err := seal(dek, plaintext)
	if err != nil {
		return err
	}
	wrapped, err := seal(b.masterKey, dek)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.secrets[id]; exists {
		return fmt.Errorf("secret %q already exists", id)
	}
	b.secrets[id] = &Secret{ID: id, Policy: policy, Ciphertext: ct, WrappedDEK: wrapped, CreatedAt: b.now()}
	b.appendAuditLocked("created", id, policy.Tenant, "")
	return nil
}

// checkPolicy returns "" if evidence satisfies policy, else the denial reason.
func (b *Broker) checkPolicy(p Policy, ev Evidence) string {
	if ev.Tenant != p.Tenant {
		return "tenant mismatch"
	}
	allowed := false
	for _, m := range p.AllowedMeasurements {
		if ev.Measurement == m {
			allowed = true
			break
		}
	}
	if !allowed {
		return "measurement not in allowlist"
	}
	if ev.TCBVersion < p.MinTCBVersion {
		return fmt.Sprintf("tcb_version %d below minimum %d", ev.TCBVersion, p.MinTCBVersion)
	}
	age := b.now().Sub(ev.IssuedAt)
	if age < 0 || age > p.MaxEvidenceAge {
		return "evidence stale or from the future"
	}
	if ev.Nonce == "" {
		return "missing nonce"
	}
	return ""
}

// Release decrypts a secret only if the evidence satisfies its policy and
// the nonce has not been used before. Every attempt is audit-logged.
func (b *Broker) Release(id string, ev Evidence) (*Release, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.secrets[id]
	if !ok {
		b.appendAuditLocked("denied", id, ev.Tenant, "not found")
		return nil, ErrNotFound
	}
	if s.Revoked {
		b.appendAuditLocked("denied", id, ev.Tenant, "revoked")
		return nil, ErrRevoked
	}
	if reason := b.checkPolicy(s.Policy, ev); reason != "" {
		b.appendAuditLocked("denied", id, ev.Tenant, reason)
		return nil, fmt.Errorf("%w: %s", ErrDenied, reason)
	}
	nonceKey := ev.Tenant + "/" + ev.Nonce
	if b.nonces[nonceKey] {
		b.appendAuditLocked("denied", id, ev.Tenant, "nonce replay")
		return nil, ErrReplay
	}
	b.nonces[nonceKey] = true

	dek, err := open(b.masterKey, s.WrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("unwrap DEK: %w", err)
	}
	pt, err := open(dek, s.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decrypt secret: %w", err)
	}
	b.appendAuditLocked("released", id, ev.Tenant, "workload="+ev.Workload)
	return &Release{SecretID: id, Plaintext: string(pt), ExpiresAt: b.now().Add(b.LeaseTTL)}, nil
}

// Revoke permanently blocks further releases of a secret.
func (b *Broker) Revoke(id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.secrets[id]
	if !ok {
		return ErrNotFound
	}
	s.Revoked = true
	b.appendAuditLocked("revoked", id, s.Policy.Tenant, "")
	return nil
}

func (b *Broker) appendAuditLocked(event, secretID, tenant, detail string) {
	prev := "genesis"
	if n := len(b.audit); n > 0 {
		prev = b.audit[n-1].Hash
	}
	e := AuditEntry{
		Seq: len(b.audit) + 1, Time: b.now().UTC(), Event: event,
		SecretID: secretID, Tenant: tenant, Detail: detail, PrevHash: prev,
	}
	e.Hash = hashEntry(e)
	b.audit = append(b.audit, e)
}

func hashEntry(e AuditEntry) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s",
		e.Seq, e.Time.Format(time.RFC3339Nano), e.Event, e.SecretID, e.Tenant, e.Detail, e.PrevHash)))
	return hex.EncodeToString(h[:])
}

// Audit returns a copy of the audit chain.
func (b *Broker) Audit() []AuditEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]AuditEntry, len(b.audit))
	copy(out, b.audit)
	return out
}

// VerifyAudit recomputes the hash chain; it returns the seq of the first
// tampered entry, or 0 if the chain is intact.
func VerifyAudit(entries []AuditEntry) int {
	prev := "genesis"
	for _, e := range entries {
		if e.PrevHash != prev || hashEntry(e) != e.Hash {
			return e.Seq
		}
		prev = e.Hash
	}
	return 0
}
