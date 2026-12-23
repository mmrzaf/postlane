package abuse

import (
	"errors"
	"net"
	"sync"
	"time"
)

var (
	ErrRateLimited = errors.New("rate limited")
	ErrBlocked     = errors.New("temporarily blocked")
)

const maxTrackedIPStates = 16_384

type Options struct {
	MaxConcurrentPerIP int
	ConnectionRate     int
	ConnectionWindow   time.Duration
	MessageRate        int
	MessageWindow      time.Duration
	BadRecipientLimit  int
	BadRecipientWindow time.Duration
	BlockDuration      time.Duration
}

type Gate struct {
	mu     sync.Mutex
	opts   Options
	states map[string]*ipState
	now    func() time.Time
}

type ipState struct {
	concurrent int
	conn       tokenBucket
	message    tokenBucket
	badStart   time.Time
	badCount   int
	blockedTil time.Time
	lastSeen   time.Time
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func NewGate(opts Options) (*Gate, error) {
	if opts.MaxConcurrentPerIP <= 0 || opts.ConnectionRate <= 0 || opts.MessageRate <= 0 || opts.BadRecipientLimit <= 0 {
		return nil, errors.New("abuse limits must be positive")
	}
	if opts.ConnectionWindow <= 0 || opts.MessageWindow <= 0 || opts.BadRecipientWindow <= 0 || opts.BlockDuration <= 0 {
		return nil, errors.New("abuse windows must be positive")
	}
	return &Gate{opts: opts, states: make(map[string]*ipState), now: time.Now}, nil
}

func (g *Gate) AcquireConnection(ip net.IP) (func(), error) {
	key := SourceKey(ip)
	if key == "" {
		return func() {}, nil
	}
	now := g.now()
	g.mu.Lock()
	state := g.stateLocked(key, now)
	if now.Before(state.blockedTil) {
		g.mu.Unlock()
		return nil, ErrBlocked
	}
	if state.concurrent >= g.opts.MaxConcurrentPerIP || !takeToken(&state.conn, now, g.opts.ConnectionRate, g.opts.ConnectionWindow) {
		g.mu.Unlock()
		return nil, ErrRateLimited
	}
	state.concurrent++
	g.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			if state := g.states[key]; state != nil && state.concurrent > 0 {
				state.concurrent--
				state.lastSeen = g.now()
			}
			g.mu.Unlock()
		})
	}, nil
}

func (g *Gate) AllowMessage(ip net.IP) error {
	key := SourceKey(ip)
	if key == "" {
		return nil
	}
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.stateLocked(key, now)
	if now.Before(state.blockedTil) {
		return ErrBlocked
	}
	if !takeToken(&state.message, now, g.opts.MessageRate, g.opts.MessageWindow) {
		return ErrRateLimited
	}
	return nil
}

// RecordRecipientFailure increments the invalid-recipient strike counter and
// returns true when the client has crossed the threshold and is now blocked.
func (g *Gate) RecordRecipientFailure(ip net.IP) bool {
	key := SourceKey(ip)
	if key == "" {
		return false
	}
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.stateLocked(key, now)
	if state.badStart.IsZero() || now.Sub(state.badStart) >= g.opts.BadRecipientWindow {
		state.badStart = now
		state.badCount = 0
	}
	state.badCount++
	if state.badCount >= g.opts.BadRecipientLimit {
		state.blockedTil = now.Add(g.opts.BlockDuration)
		state.badCount = 0
		state.badStart = now
		return true
	}
	return false
}

func (g *Gate) stateLocked(key string, now time.Time) *ipState {
	state := g.states[key]
	if state == nil {
		g.cleanupLocked(now)
		if len(g.states) >= maxTrackedIPStates {
			if !g.evictOldestIdleLocked(now) {
				// Every tracked source is currently active. Refuse to grow an
				// attacker-controlled map beyond its hard bound; callers will see
				// this transient state as blocked.
				return &ipState{lastSeen: now, blockedTil: now.Add(g.opts.BlockDuration)}
			}
		}
		state = &ipState{lastSeen: now}
		g.states[key] = state
	}
	state.lastSeen = now
	return state
}

func (g *Gate) cleanupLocked(now time.Time) {
	if len(g.states) <= 4096 {
		return
	}
	cutoff := now.Add(-2 * g.opts.BlockDuration)
	for key, candidate := range g.states {
		if candidate.concurrent == 0 && candidate.lastSeen.Before(cutoff) && candidate.blockedTil.Before(now) {
			delete(g.states, key)
		}
	}
}

// evictOldestIdleLocked prefers unblocked sources, so spraying connections from
// many addresses does not lift a block early.
func (g *Gate) evictOldestIdleLocked(now time.Time) bool {
	var victim string
	var victimState *ipState
	for key, candidate := range g.states {
		if candidate.concurrent != 0 {
			continue
		}
		if victimState != nil {
			blocked, victimBlocked := now.Before(candidate.blockedTil), now.Before(victimState.blockedTil)
			if blocked && !victimBlocked || blocked == victimBlocked && !candidate.lastSeen.Before(victimState.lastSeen) {
				continue
			}
		}
		victim, victimState = key, candidate
	}
	if victimState == nil {
		return false
	}
	delete(g.states, victim)
	return true
}

func takeToken(bucket *tokenBucket, now time.Time, capacity int, window time.Duration) bool {
	return takeTokens(bucket, now, capacity, window, 1)
}

func takeTokens(bucket *tokenBucket, now time.Time, capacity int, window time.Duration, count int) bool {
	if count <= 0 || count > capacity {
		return false
	}
	if bucket.last.IsZero() {
		bucket.tokens = float64(capacity)
		bucket.last = now
	}
	elapsed := now.Sub(bucket.last)
	if elapsed > 0 {
		refillPerSecond := float64(capacity) / window.Seconds()
		bucket.tokens += elapsed.Seconds() * refillPerSecond
		if bucket.tokens > float64(capacity) {
			bucket.tokens = float64(capacity)
		}
		bucket.last = now
	}
	if bucket.tokens < float64(count) {
		return false
	}
	bucket.tokens -= float64(count)
	return true
}

// SourceKey names the network client behind an address for rate limits. An IPv6
// client normally controls a whole /64 and could otherwise use a fresh address
// for every attempt. It is empty for a nil or invalid address.
func SourceKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	if v6 := ip.To16(); v6 != nil {
		return v6.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return ""
}
