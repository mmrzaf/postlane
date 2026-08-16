package smtpclient

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

type mtastsTestResolver struct {
	mu       sync.Mutex
	txt      []string
	txtCalls int
	ips      []net.IPAddr
}

func (r *mtastsTestResolver) LookupMX(context.Context, string) ([]*net.MX, error) { return nil, nil }

func (r *mtastsTestResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]net.IPAddr(nil), r.ips...), nil
}

func (r *mtastsTestResolver) LookupTXT(context.Context, string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.txtCalls++
	return append([]string(nil), r.txt...), nil
}

func (r *mtastsTestResolver) calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.txtCalls
}

func TestMTASTSCachedPolicyRechecksDNSIDOnBoundedInterval(t *testing.T) {
	now := time.Date(2026, 8, 16, 0, 0, 0, 0, time.UTC)
	resolver := &mtastsTestResolver{txt: []string{"v=STSv1; id=policy-a"}}
	store := newMTASTSStore(resolver, nil, time.Second, 16)
	store.now = func() time.Time { return now }
	store.storePolicyMemory("example.net", mtaSTSPolicy{
		ID: "policy-a", Mode: mtaSTSModeEnforce, MX: []string{"mx.example.net"},
		FetchedAt: now.Add(-time.Hour), ExpiresAt: now.Add(24 * time.Hour), MaxAge: 25 * time.Hour,
	})

	if _, ok, err := store.Policy(context.Background(), "example.net"); err != nil || !ok {
		t.Fatalf("first Policy() ok=%v err=%v", ok, err)
	}
	if _, ok, err := store.Policy(context.Background(), "example.net"); err != nil || !ok {
		t.Fatalf("second Policy() ok=%v err=%v", ok, err)
	}
	if got := resolver.calls(); got != 1 {
		t.Fatalf("TXT lookups=%d, want 1 within refresh interval", got)
	}
	now = now.Add(mtaSTSIDRefreshInterval + time.Second)
	if _, ok, err := store.Policy(context.Background(), "example.net"); err != nil || !ok {
		t.Fatalf("third Policy() ok=%v err=%v", ok, err)
	}
	if got := resolver.calls(); got != 2 {
		t.Fatalf("TXT lookups=%d, want 2 after refresh interval", got)
	}
}

func TestMTASTSChangedIDFetchFailureKeepsUnexpiredPolicy(t *testing.T) {
	now := time.Date(2026, 8, 16, 0, 0, 0, 0, time.UTC)
	resolver := &mtastsTestResolver{
		txt: []string{"v=STSv1; id=policy-b"},
		// Documentation space is intentionally rejected by the public-IP guard,
		// making the policy refresh fail without touching the network.
		ips: []net.IPAddr{{IP: net.ParseIP("203.0.113.10")}},
	}
	store := newMTASTSStore(resolver, nil, time.Second, 16)
	store.now = func() time.Time { return now }
	store.storePolicyMemory("example.net", mtaSTSPolicy{
		ID: "policy-a", Mode: mtaSTSModeEnforce, MX: []string{"mx.example.net"},
		FetchedAt: now.Add(-time.Hour), ExpiresAt: now.Add(24 * time.Hour), MaxAge: 25 * time.Hour,
	})

	policy, ok, err := store.Policy(context.Background(), "example.net")
	if err != nil || !ok {
		t.Fatalf("Policy() ok=%v err=%v", ok, err)
	}
	if policy.ID != "policy-a" || policy.Mode != mtaSTSModeEnforce {
		t.Fatalf("Policy()=%+v, want still-valid cached enforcing policy", policy)
	}
}
