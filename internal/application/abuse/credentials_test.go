package abuse

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func credentialTestOptions() CredentialOptions {
	return CredentialOptions{
		SourceAttemptRate: 20, SourceAttemptWindow: time.Minute,
		AttemptRate: 10, AttemptWindow: time.Minute,
		FailureLimit: 3, FailureWindow: 5 * time.Minute, BlockDuration: 10 * time.Minute,
	}
}

func TestCredentialGateBlocksFailuresAndResetsOnSuccess(t *testing.T) {
	gate, err := NewCredentialGate(credentialTestOptions())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	gate.now = func() time.Time { return now }
	source, credential := "192.0.2.1", "192.0.2.1|alice"
	for i := 0; i < 2; i++ {
		if err := gate.Allow(source, credential); err != nil {
			t.Fatal(err)
		}
		if gate.RecordFailure(credential) {
			t.Fatal("blocked too early")
		}
	}
	if gate.RecordFailure(credential) != true {
		t.Fatal("third failure should block")
	}
	if err := gate.Allow(source, credential); !errors.Is(err, ErrBlocked) {
		t.Fatalf("allow while blocked=%v", err)
	}
	now = now.Add(11 * time.Minute)
	if err := gate.Allow(source, credential); err != nil {
		t.Fatalf("block did not expire: %v", err)
	}
	gate.RecordSuccess(credential)
	if err := gate.Allow(source, credential); err != nil {
		t.Fatalf("success should leave key usable: %v", err)
	}
}

func TestCredentialGateRateLimitsOneCredential(t *testing.T) {
	opts := credentialTestOptions()
	opts.AttemptRate = 2
	opts.AttemptWindow = time.Hour
	opts.SourceAttemptRate = 100
	opts.SourceAttemptWindow = time.Hour
	gate, _ := NewCredentialGate(opts)
	gate.now = func() time.Time { return time.Unix(1000, 0) }
	for i := 0; i < 2; i++ {
		if err := gate.Allow("192.0.2.1", "192.0.2.1|alice"); err != nil {
			t.Fatal(err)
		}
	}
	if err := gate.Allow("192.0.2.1", "192.0.2.1|alice"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("got %v", err)
	}
}

func TestCredentialGateSourceLimitCannotBeBypassedByUsernameRotation(t *testing.T) {
	opts := credentialTestOptions()
	opts.SourceAttemptRate = 3
	opts.SourceAttemptWindow = time.Hour
	opts.AttemptRate = 100
	opts.AttemptWindow = time.Hour
	gate, _ := NewCredentialGate(opts)
	gate.now = func() time.Time { return time.Unix(1000, 0) }
	for i := 0; i < 3; i++ {
		user := fmt.Sprintf("user-%d", i)
		if err := gate.Allow("192.0.2.9", "192.0.2.9|"+user); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if err := gate.Allow("192.0.2.9", "192.0.2.9|fresh-user"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("rotating username bypassed source limiter: %v", err)
	}
	// A different source gets an independent source bucket.
	if err := gate.Allow("192.0.2.10", "192.0.2.10|fresh-user"); err != nil {
		t.Fatalf("different source unexpectedly limited: %v", err)
	}
}

func TestCredentialGateTrackedStateHasHardBound(t *testing.T) {
	gate, err := NewCredentialGate(credentialTestOptions())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	for i := 0; i < maxTrackedCredentialStates; i++ {
		gate.states[fmt.Sprintf("credential:key-%d", i)] = &credentialState{lastSeen: now.Add(time.Duration(i) * time.Nanosecond)}
	}
	gate.mu.Lock()
	_ = gate.stateLocked("credential:new-source|user", now.Add(time.Hour))
	got := len(gate.states)
	gate.mu.Unlock()
	if got > maxTrackedCredentialStates {
		t.Fatalf("tracked states=%d limit=%d", got, maxTrackedCredentialStates)
	}
}
