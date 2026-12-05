package smtp

import (
	"bufio"
	"errors"
	"strings"
	"testing"
)

func TestMemoryBudgetAdmission(t *testing.T) {
	budget := NewMemoryBudget(3 * 1024 * 1024)
	a, b := budget.NewLease(), budget.NewLease()
	if !a.Grow(600 * 1024) { // 1.8 MiB
		t.Fatal("first lease should fit")
	}
	if b.Grow(600 * 1024) {
		t.Fatal("second lease should not fit")
	}
	if got := budget.inUse(); got > 3*1024*1024 {
		t.Fatalf("budget exceeded: %d", got)
	}
	a.Release()
	a.Release() // idempotent
	if budget.inUse() != 0 {
		t.Fatalf("inUse after release = %d", budget.inUse())
	}
	if !b.Grow(600 * 1024) {
		t.Fatal("capacity not returned")
	}
}

func TestReadDataDrainsAndReportsExhaustedMemory(t *testing.T) {
	body := strings.Repeat("x", 100) + "\r\n"
	wire := strings.Repeat(body, 50) + ".\r\nQUIT\r\n"
	reader := bufio.NewReader(strings.NewReader(wire))
	lease := NewMemoryBudget(1024).NewLease()
	_, err := readData(reader, 1<<20, 1000, lease.Grow)
	if !errors.Is(err, errDataNoMemory) {
		t.Fatalf("err = %v, want errDataNoMemory", err)
	}
	// The terminator must have been consumed so the session stays in sync.
	if rest, _ := reader.ReadString('\n'); rest != "QUIT\r\n" {
		t.Fatalf("stream not drained to terminator, next line %q", rest)
	}
}

// inUse reports the currently reserved bytes.
func (b *MemoryBudget) inUse() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}
