package abuse

import (
	"errors"
	"strings"
	"sync"
	"time"
)

type CredentialOptions struct {
	SourceAttemptRate   int
	SourceAttemptWindow time.Duration
	AttemptRate         int
	AttemptWindow       time.Duration
	FailureLimit        int
	FailureWindow       time.Duration
	BlockDuration       time.Duration
}

const maxTrackedCredentialStates = 16_384

// CredentialGate bounds expensive password verification and repeated bad
// credentials. It applies two independent token buckets: one to the source
// identity (normally the client IP) and one to source+username. The source
// bucket prevents username rotation from bypassing admission control while the
// credential bucket keeps brute-force attempts against one account tightly
// constrained.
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
	if opts.SourceAttemptRate <= 0 || opts.AttemptRate <= 0 || opts.FailureLimit <= 0 {
		return nil, errors.New("credential abuse limits must be positive")
	}
	if opts.SourceAttemptWindow <= 0 || opts.AttemptWindow <= 0 || opts.FailureWindow <= 0 || opts.BlockDuration <= 0 {
		return nil, errors.New("credential abuse windows must be positive")
	}
	return &CredentialGate{opts: opts, states: make(map[string]*credentialState), now: time.Now}, nil
}

func (g *CredentialGate) Allow(sourceKey, credentialKey string) error {
	sourceKey = normalizeCredentialKey(sourceKey)
	credentialKey = normalizeCredentialKey(credentialKey)
	if sourceKey == "" || credentialKey == "" {
		return ErrRateLimited
	}
	// Prefix the namespaces so an unusual username/source string can never make
	// the source and credential buckets accidentally alias each other.
	sourceKey = "source:" + sourceKey
	credentialKey = "credential:" + credentialKey

	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()

	credential := g.stateLocked(credentialKey, now)
	if now.Before(credential.blockedTil) {
		return ErrBlocked
	}
	source := g.stateLocked(sourceKey, now)
	if !takeToken(&source.attempts, now, g.opts.SourceAttemptRate, g.opts.SourceAttemptWindow) {
		return ErrRateLimited
	}
	if !takeToken(&credential.attempts, now, g.opts.AttemptRate, g.opts.AttemptWindow) {
		return ErrRateLimited
	}
	return nil
}

// RecordFailure returns true when this failure crosses the blocking threshold.
func (g *CredentialGate) RecordFailure(credentialKey string) bool {
	credentialKey = normalizeCredentialKey(credentialKey)
	if credentialKey == "" {
		return false
	}
	credentialKey = "credential:" + credentialKey
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.stateLocked(credentialKey, now)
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

func (g *CredentialGate) RecordSuccess(credentialKey string) {
	credentialKey = normalizeCredentialKey(credentialKey)
	if credentialKey == "" {
		return
	}
	credentialKey = "credential:" + credentialKey
	g.mu.Lock()
	if state := g.states[credentialKey]; state != nil {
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
