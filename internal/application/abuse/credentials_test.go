package abuse

import (
	"testing"
	"time"
)

func TestCredentialGateBlocksFailuresAndResetsOnSuccess(t *testing.T) {
	gate, err := NewCredentialGate(CredentialOptions{
		AttemptRate: 10, AttemptWindow: time.Minute,
		FailureLimit: 3, FailureWindow: 5 * time.Minute, BlockDuration: 10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	gate.now = func() time.Time { return now }
	key := "192.0.2.1|alice"
	for i := 0; i < 2; i++ {
		if err := gate.Allow(key); err != nil {
			t.Fatal(err)
		}
		if gate.RecordFailure(key) {
			t.Fatal("blocked too early")
		}
	}
	if gate.RecordFailure(key) != true {
		t.Fatal("third failure should block")
	}
	if err := gate.Allow(key); !errorsIs(err, ErrBlocked) {
		t.Fatalf("allow while blocked=%v", err)
	}
	now = now.Add(11 * time.Minute)
	if err := gate.Allow(key); err != nil {
		t.Fatalf("block did not expire: %v", err)
	}
	gate.RecordSuccess(key)
	if err := gate.Allow(key); err != nil {
		t.Fatalf("success should leave key usable: %v", err)
	}
}

func TestCredentialGateRateLimitsBeforeFailureThreshold(t *testing.T) {
	gate, _ := NewCredentialGate(CredentialOptions{
		AttemptRate: 2, AttemptWindow: time.Hour,
		FailureLimit: 10, FailureWindow: time.Hour, BlockDuration: time.Hour,
	})
	gate.now = func() time.Time { return time.Unix(1000, 0) }
	if err := gate.Allow("key"); err != nil {
		t.Fatal(err)
	}
	if err := gate.Allow("key"); err != nil {
		t.Fatal(err)
	}
	if err := gate.Allow("key"); !errorsIs(err, ErrRateLimited) {
		t.Fatalf("got %v", err)
	}
}

func errorsIs(err, target error) bool { return err == target }

func TestCredentialGateTrackedStateHasHardBound(t *testing.T) {
	gate, err := NewCredentialGate(CredentialOptions{
		AttemptRate: 10, AttemptWindow: time.Minute,
		FailureLimit: 3, FailureWindow: 5 * time.Minute, BlockDuration: 10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	for i := 0; i < maxTrackedCredentialStates; i++ {
		gate.states[string(rune(i+1))] = &credentialState{lastSeen: now.Add(time.Duration(i) * time.Nanosecond)}
	}
	gate.mu.Lock()
	_ = gate.stateLocked("new-source|user", now.Add(time.Hour))
	got := len(gate.states)
	gate.mu.Unlock()
	if got > maxTrackedCredentialStates {
		t.Fatalf("tracked states=%d limit=%d", got, maxTrackedCredentialStates)
	}
}
