package broker

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

const meas = "9f2c1ab4e5d60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"

func testBroker(t *testing.T) *Broker {
	t.Helper()
	key, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	err = b.Create("db-password", []byte("s3cr3t"), Policy{
		Tenant: "acme", AllowedMeasurements: []string{meas},
		MinTCBVersion: 7, MaxEvidenceAge: 2 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func goodEvidence() Evidence {
	return Evidence{Tenant: "acme", Workload: "api", Measurement: meas,
		TCBVersion: 9, Nonce: "n1", IssuedAt: time.Now()}
}

func TestReleaseHappyPath(t *testing.T) {
	b := testBroker(t)
	rel, err := b.Release("db-password", goodEvidence())
	if err != nil {
		t.Fatal(err)
	}
	if rel.Plaintext != "s3cr3t" {
		t.Fatalf("got %q", rel.Plaintext)
	}
}

func TestPlaintextNeverStored(t *testing.T) {
	b := testBroker(t)
	s := b.secrets["db-password"]
	if bytes.Contains(s.Ciphertext, []byte("s3cr3t")) || bytes.Contains(s.WrappedDEK, []byte("s3cr3t")) {
		t.Fatal("plaintext leaked into stored form")
	}
}

func TestDenials(t *testing.T) {
	cases := map[string]func(*Evidence){
		"wrong tenant":      func(e *Evidence) { e.Tenant = "evil" },
		"wrong measurement": func(e *Evidence) { e.Measurement = "deadbeef" },
		"tcb too old":       func(e *Evidence) { e.TCBVersion = 3 },
		"stale evidence":    func(e *Evidence) { e.IssuedAt = time.Now().Add(-10 * time.Minute) },
		"future evidence":   func(e *Evidence) { e.IssuedAt = time.Now().Add(10 * time.Minute) },
		"missing nonce":     func(e *Evidence) { e.Nonce = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			b := testBroker(t)
			ev := goodEvidence()
			mutate(&ev)
			if _, err := b.Release("db-password", ev); !errors.Is(err, ErrDenied) {
				t.Fatalf("want ErrDenied, got %v", err)
			}
		})
	}
}

func TestNonceReplayDenied(t *testing.T) {
	b := testBroker(t)
	if _, err := b.Release("db-password", goodEvidence()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Release("db-password", goodEvidence()); !errors.Is(err, ErrReplay) {
		t.Fatalf("want ErrReplay, got %v", err)
	}
}

func TestRevokedAndNotFound(t *testing.T) {
	b := testBroker(t)
	if _, err := b.Release("nope", goodEvidence()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	if err := b.Revoke("db-password"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Release("db-password", goodEvidence()); !errors.Is(err, ErrRevoked) {
		t.Fatalf("want ErrRevoked, got %v", err)
	}
}

func TestAuditChainTamperDetected(t *testing.T) {
	b := testBroker(t)
	_, _ = b.Release("db-password", goodEvidence())
	entries := b.Audit()
	if bad := VerifyAudit(entries); bad != 0 {
		t.Fatalf("intact chain flagged at seq %d", bad)
	}
	entries[1].Detail = "edited after the fact"
	if bad := VerifyAudit(entries); bad != 2 {
		t.Fatalf("want tamper at seq 2, got %d", bad)
	}
}
