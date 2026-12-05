package abuse

import (
	"errors"
	"testing"
	"time"
)

func TestKeyRateGateLimitsStableIdentity(t *testing.T) {
	t.Parallel()
	gate, err := NewKeyRateGate(2, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 16, 0, 0, 0, 0, time.UTC)
	gate.now = func() time.Time { return now }
	if err := gate.Allow("account-1"); err != nil {
		t.Fatal(err)
	}
	if err := gate.Allow("account-1"); err != nil {
		t.Fatal(err)
	}
	if err := gate.Allow("account-1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("third message err=%v, want rate limited", err)
	}
	if err := gate.Allow("account-2"); err != nil {
		t.Fatalf("independent identity should have its own budget: %v", err)
	}
	now = now.Add(time.Minute)
	if err := gate.Allow("account-1"); err != nil {
		t.Fatalf("budget should refill: %v", err)
	}
}

func TestKeyRateGateAllowNChargesAtomically(t *testing.T) {
	t.Parallel()
	gate, err := NewKeyRateGate(3, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 16, 0, 0, 0, 0, time.UTC)
	gate.now = func() time.Time { return now }

	if err := gate.AllowN("account-1", 2); err != nil {
		t.Fatalf("charge two recipients: %v", err)
	}
	if err := gate.AllowN("account-1", 2); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("over-budget charge err=%v, want rate limited", err)
	}
	// The failed two-unit charge must not partially consume the one remaining
	// token. A one-unit charge should still succeed.
	if err := gate.AllowN("account-1", 1); err != nil {
		t.Fatalf("failed multi-unit charge partially consumed budget: %v", err)
	}
	if err := gate.AllowN("account-1", 1); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("budget should now be exhausted, err=%v", err)
	}
}

func TestKeyRateGateRefundRestoresBudgetUpToCapacity(t *testing.T) {
	t.Parallel()
	gate, err := NewKeyRateGate(3, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 16, 0, 0, 0, 0, time.UTC)
	gate.now = func() time.Time { return now }
	if err := gate.AllowN("account-1", 3); err != nil {
		t.Fatal(err)
	}
	if err := gate.Allow("account-1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("exhausted budget err=%v", err)
	}
	gate.Refund("account-1", 2)
	gate.Refund("account-1", 100) // never beyond capacity
	if err := gate.AllowN("account-1", 3); err != nil {
		t.Fatalf("refunded budget: %v", err)
	}
	if err := gate.Allow("account-1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("refund exceeded capacity: %v", err)
	}
	gate.Refund("unknown", 1) // no state, no effect
}
