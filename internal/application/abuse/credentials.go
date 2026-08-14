package abuse

import (
	"errors"
	"strings"
	"sync"
	"time"
)

type CredentialOptions struct {
	AttemptRate   int
	AttemptWindow time.Duration
	FailureLimit  int
	FailureWindow time.Duration
	BlockDuration time.Duration
}

const maxTrackedCredentialStates = 16_384

// CredentialGate bounds expensive password verification and repeated bad
// credentials. Keys are deliberately supplied by the protocol adapter so HTTP
// can use source+username behind a reverse proxy while SMTP can use its direct
// peer address+username.
type CredentialGate struct {
	mu     sync.Mutex
	opts   CredentialOptions
	states map[string]*credentialState
	now    func() time.Time
}

type credentialState struct {
	attempts   tokenBucket
	failStart  time.Time
	failures   int
	blockedTil time.Time
	lastSeen   time.Time
}

func NewCredentialGate(opts CredentialOptions) (*CredentialGate, error) {
	if opts.AttemptRate <= 0 || opts.FailureLimit <= 0 {
		return nil, errors.New("credential abuse limits must be positive")
	}
	if opts.AttemptWindow <= 0 || opts.FailureWindow <= 0 || opts.BlockDuration <= 0 {
		return nil, errors.New("credential abuse windows must be positive")
	}
	return &CredentialGate{opts: opts, states: make(map[string]*credentialState), now: time.Now}, nil
}

func (g *CredentialGate) Allow(key string) error {
	key = normalizeCredentialKey(key)
	if key == "" {
		return ErrRateLimited
	}
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.stateLocked(key, now)
	if now.Before(state.blockedTil) {
		return ErrBlocked
	}
	if !takeToken(&state.attempts, now, g.opts.AttemptRate, g.opts.AttemptWindow) {
		return ErrRateLimited
	}
	return nil
}

// RecordFailure returns true when this failure crosses the blocking threshold.
func (g *CredentialGate) RecordFailure(key string) bool {
	key = normalizeCredentialKey(key)
	if key == "" {
		return false
	}
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.stateLocked(key, now)
	if state.failStart.IsZero() || now.Sub(state.failStart) >= g.opts.FailureWindow {
		state.failStart = now
		state.failures = 0
	}
	state.failures++
	if state.failures >= g.opts.FailureLimit {
		state.blockedTil = now.Add(g.opts.BlockDuration)
		state.failures = 0
		state.failStart = now
		return true
	}
	return false
}

func (g *CredentialGate) RecordSuccess(key string) {
	key = normalizeCredentialKey(key)
	if key == "" {
		return
	}
	g.mu.Lock()
	if state := g.states[key]; state != nil {
		state.failures = 0
		state.failStart = time.Time{}
		state.blockedTil = time.Time{}
		state.lastSeen = g.now()
	}
	g.mu.Unlock()
}

func (g *CredentialGate) stateLocked(key string, now time.Time) *credentialState {
	state := g.states[key]
	if state == nil {
		g.cleanupLocked(now)
		if len(g.states) >= maxTrackedCredentialStates {
			g.evictOldestLocked(now)
		}
		state = &credentialState{lastSeen: now}
		g.states[key] = state
	}
	state.lastSeen = now
	return state
}

func (g *CredentialGate) cleanupLocked(now time.Time) {
	if len(g.states) <= 4096 {
		return
	}
	cutoff := now.Add(-2 * g.opts.BlockDuration)
	for key, candidate := range g.states {
		if candidate.lastSeen.Before(cutoff) && candidate.blockedTil.Before(now) {
			delete(g.states, key)
		}
	}
}

func (g *CredentialGate) evictOldestLocked(now time.Time) {
	var oldestKey string
	var oldest time.Time
	// Prefer evicting an unblocked entry so a recent credential block is not
	// weakened merely because an attacker sprayed many distinct usernames.
	for key, candidate := range g.states {
		if now.Before(candidate.blockedTil) {
			continue
		}
		if oldestKey == "" || candidate.lastSeen.Before(oldest) {
			oldestKey, oldest = key, candidate.lastSeen
		}
	}
	if oldestKey == "" {
		for key, candidate := range g.states {
			if oldestKey == "" || candidate.lastSeen.Before(oldest) {
				oldestKey, oldest = key, candidate.lastSeen
			}
		}
	}
	if oldestKey != "" {
		delete(g.states, oldestKey)
	}
}

func normalizeCredentialKey(key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	if len(key) > 512 {
		key = key[:512]
	}
	return key
}
