package abuse

import (
	"errors"
	"strings"
	"sync"
	"time"
)

const maxTrackedKeyRateStates = 16_384

// KeyRateGate is a bounded token-bucket limiter for authenticated identities
// such as outbound mail accounts. It intentionally keys on a stable server-
// side identity rather than source IP so a compromised credential cannot evade
// throughput limits by rotating networks.
type KeyRateGate struct {
	mu     sync.Mutex
	rate   int
	window time.Duration
	states map[string]*keyRateState
	now    func() time.Time
}

type keyRateState struct {
	bucket   tokenBucket
	lastSeen time.Time
}

func NewKeyRateGate(rate int, window time.Duration) (*KeyRateGate, error) {
	if rate <= 0 || window <= 0 {
		return nil, errors.New("key rate and window must be positive")
	}
	return &KeyRateGate{rate: rate, window: window, states: make(map[string]*keyRateState), now: time.Now}, nil
}

func (g *KeyRateGate) Allow(key string) error {
	return g.AllowN(key, 1)
}

// AllowN atomically charges count units from one identity budget. It is used
// for recipient-rate limits so one multi-recipient message cannot race or
// partially consume a shared account budget.
func (g *KeyRateGate) AllowN(key string, count int) error {
	key = strings.TrimSpace(key)
	if key == "" || count <= 0 {
		return ErrRateLimited
	}
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()

	state := g.states[key]
	if state == nil {
		g.cleanupLocked(now)
		if len(g.states) >= maxTrackedKeyRateStates {
			g.evictOldestLocked()
		}
		if len(g.states) >= maxTrackedKeyRateStates {
			return ErrRateLimited
		}
		state = &keyRateState{}
		g.states[key] = state
	}
	state.lastSeen = now
	if !takeTokens(&state.bucket, now, g.rate, g.window, count) {
		return ErrRateLimited
	}
	return nil
}

// Available reports whether the identity currently has budget for one more
// unit, without charging it. Protocol adapters use it to refuse work early;
// the service that does the work remains the one that charges.
func (g *KeyRateGate) Available(key string) bool {
	key = strings.TrimSpace(key)
	if key == "" {
		return false
	}
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.states[key]
	if state == nil {
		return true
	}
	probe := state.bucket
	return takeTokens(&probe, now, g.rate, g.window, 1)
}

// Refund returns count units to an identity's budget, up to its capacity. A
// submission that turns out to be a retry of an accepted message queued
// nothing, so it must not use up the budget.
func (g *KeyRateGate) Refund(key string, count int) {
	key = strings.TrimSpace(key)
	g.mu.Lock()
	defer g.mu.Unlock()
	if state := g.states[key]; state != nil && count > 0 {
		state.bucket.tokens = min(state.bucket.tokens+float64(count), float64(g.rate))
	}
}

func (g *KeyRateGate) cleanupLocked(now time.Time) {
	if len(g.states) <= 4096 {
		return
	}
	cutoff := now.Add(-2 * g.window)
	for key, state := range g.states {
		if state.lastSeen.Before(cutoff) {
			delete(g.states, key)
		}
	}
}

func (g *KeyRateGate) evictOldestLocked() {
	var oldestKey string
	var oldest time.Time
	for key, state := range g.states {
		if oldestKey == "" || state.lastSeen.Before(oldest) {
			oldestKey, oldest = key, state.lastSeen
		}
	}
	if oldestKey != "" {
		delete(g.states, oldestKey)
	}
}
