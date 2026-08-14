package abuse

import (
	"net"
	"testing"
	"time"
)

func TestGateConnectionAndRecipientBlock(t *testing.T) {
	g, err := NewGate(Options{
		MaxConcurrentPerIP: 1,
		ConnectionRate:     2, ConnectionWindow: time.Minute,
		MessageRate: 2, MessageWindow: time.Minute,
		BadRecipientLimit: 2, BadRecipientWindow: time.Minute,
		BlockDuration: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	g.now = func() time.Time { return now }
	ip := net.ParseIP("192.0.2.1")
	release, err := g.AcquireConnection(ip)
	if err != nil {
		t.Fatalf("first connection: %v", err)
	}
	if _, err := g.AcquireConnection(ip); err == nil {
		t.Fatal("expected concurrent connection limit")
	}
	release()
	if g.RecordRecipientFailure(ip) {
		t.Fatal("first failure should not block")
	}
	if !g.RecordRecipientFailure(ip) {
		t.Fatal("second failure should block")
	}
	if err := g.AllowMessage(ip); err != ErrBlocked {
		t.Fatalf("expected block, got %v", err)
	}
	now = now.Add(2 * time.Minute)
	if err := g.AllowMessage(ip); err != nil {
		t.Fatalf("block should expire: %v", err)
	}
}

func TestGateTrackedStateHasHardBound(t *testing.T) {
	g, err := NewGate(Options{
		MaxConcurrentPerIP: 1,
		ConnectionRate:     2, ConnectionWindow: time.Minute,
		MessageRate: 2, MessageWindow: time.Minute,
		BadRecipientLimit: 2, BadRecipientWindow: time.Minute,
		BlockDuration: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	for i := 0; i < maxTrackedIPStates; i++ {
		g.states[string(rune(i+1))] = &ipState{lastSeen: now.Add(time.Duration(i) * time.Nanosecond)}
	}
	g.mu.Lock()
	_ = g.stateLocked("new-source", now.Add(time.Hour))
	got := len(g.states)
	g.mu.Unlock()
	if got > maxTrackedIPStates {
		t.Fatalf("tracked states=%d limit=%d", got, maxTrackedIPStates)
	}
}
