package smtp

import "sync"

// messageMemoryFactor converts the size of a received message into the memory
// it pins while being processed: the raw buffer, the parsed text/HTML copies,
// and the copy handed to the database driver.
const messageMemoryFactor = 3

// memoryChunk bounds lock traffic: leases grow in steps of this many bytes.
const memoryChunk = 256 * 1024

// MemoryBudget is a global, byte-weighted admission limit shared by every SMTP
// listener. A per-message cap alone lets many concurrent connections buffer
// MaxConnections x MaxMessageBytes at once.
type MemoryBudget struct {
	mu    sync.Mutex
	limit int64
	used  int64
}

func NewMemoryBudget(limit int64) *MemoryBudget { return &MemoryBudget{limit: limit} }

func (b *MemoryBudget) tryReserve(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n > b.limit {
		return false
	}
	b.used += n
	return true
}

func (b *MemoryBudget) release(n int64) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
}

// Lease is one message's reservation. It is used by a single goroutine.
type Lease struct {
	budget *MemoryBudget
	held   int64
}

func (b *MemoryBudget) NewLease() *Lease { return &Lease{budget: b} }

// Grow makes the lease cover a message of rawBytes. It reports false, leaving
// the reservation unchanged, when the global budget cannot cover it.
func (l *Lease) Grow(rawBytes int64) bool {
	want := rawBytes * messageMemoryFactor
	if want <= l.held {
		return true
	}
	step := ((want - l.held + memoryChunk - 1) / memoryChunk) * memoryChunk
	if !l.budget.tryReserve(step) {
		return false
	}
	l.held += step
	return true
}

// Release returns the whole reservation. It is safe to call more than once.
func (l *Lease) Release() {
	if l.held > 0 {
		l.budget.release(l.held)
		l.held = 0
	}
}
