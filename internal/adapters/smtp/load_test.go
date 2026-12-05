package smtp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"postlane/internal/application/inbound"
)

type slowHandler struct {
	fakeHandler
	delay time.Duration
}

func (h *slowHandler) Accept(ctx context.Context, input inbound.AcceptInput) (inbound.AcceptResult, error) {
	time.Sleep(h.delay)
	return h.fakeHandler.Accept(ctx, input)
}

// TestConcurrentLargeMessagesStayInsideTheMemoryBudget is the measurement behind
// the DATA memory budget: far more simultaneous senders than the budget can
// hold must be answered 250 or 451, never crash, never exceed the reservation,
// and release everything afterwards.
func TestConcurrentLargeMessagesStayInsideTheMemoryBudget(t *testing.T) {
	const (
		clients     = 60
		messageSize = 1 << 20
		maxMessage  = 2 << 20
		budgetMsgs  = 4 // concurrent messages the budget can carry
	)
	budget := NewMemoryBudget(int64(budgetMsgs * messageMemoryFactor * messageSize))
	handler := &slowHandler{delay: 150 * time.Millisecond}
	server, err := NewServer(Config{
		Memory: budget, Hostname: "mail.example.com", ListenAddress: "127.0.0.1:0",
		MaxConnections: clients, MaxRecipients: 10, MaxMessageBytes: maxMessage,
		MaxCommandBytes: 512, MaxDataLineBytes: 998,
		IdleTimeout: 30 * time.Second, CommandTimeout: 30 * time.Second, DataTimeout: 30 * time.Second,
	}, handler, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	var peak atomic.Int64
	stop := make(chan struct{})
	var samplerDone sync.WaitGroup
	samplerDone.Add(1)
	go func() {
		defer samplerDone.Done()
		for {
			select {
			case <-stop:
				return
			default:
				if v := budget.inUse(); v > peak.Load() {
					peak.Store(v)
				}
				time.Sleep(time.Millisecond)
			}
		}
	}()

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	line := strings.Repeat("x", 76) + "\r\n"
	body := strings.Repeat(line, messageSize/len(line))
	var accepted, deferred, other atomic.Int64
	var heapPeak atomic.Uint64
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			serverConn, clientConn := net.Pipe()
			defer clientConn.Close()
			go func() { defer serverConn.Close(); server.handleConnection(ctx, serverConn) }()
			reader := bufio.NewReader(clientConn)
			expect := func(prefix string) string {
				for {
					l, err := reader.ReadString('\n')
					if err != nil {
						return "ERR " + err.Error()
					}
					if len(l) >= 4 && l[3] == '-' {
						continue
					}
					if !strings.HasPrefix(l, prefix) {
						return l
					}
					return prefix
				}
			}
			send := func(s string) { _, _ = io.WriteString(clientConn, s+"\r\n") }
			expect("220")
			send("EHLO load.example")
			expect("250")
			send(fmt.Sprintf("MAIL FROM:<a@example.net> SIZE=%d", len(body)))
			expect("250")
			send("RCPT TO:<support@example.com>")
			expect("250")
			send("DATA")
			switch got := expect("354"); {
			case got == "354":
			case strings.HasPrefix(got, "451"):
				// Refused before any upload: the cheap, intended outcome.
				deferred.Add(1)
				send("QUIT")
				return
			default:
				other.Add(1)
				t.Errorf("unexpected DATA reply %q", got)
				return
			}
			_, _ = io.WriteString(clientConn, body+".\r\n")
			final, _ := reader.ReadString('\n')
			switch {
			case strings.HasPrefix(final, "250"):
				accepted.Add(1)
			case strings.HasPrefix(final, "451"):
				deferred.Add(1)
			default:
				other.Add(1)
				t.Errorf("unexpected final reply %q", final)
			}
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			for {
				old := heapPeak.Load()
				if ms.HeapInuse <= old || heapPeak.CompareAndSwap(old, ms.HeapInuse) {
					break
				}
			}
			send("QUIT")
		}()
	}
	wg.Wait()
	close(stop)
	samplerDone.Wait()

	limit := int64(budgetMsgs * messageMemoryFactor * messageSize)
	if peak.Load() > limit {
		t.Fatalf("reserved %d bytes at peak, budget is %d", peak.Load(), limit)
	}
	if budget.inUse() != 0 {
		t.Fatalf("budget leaked %d bytes", budget.inUse())
	}
	if accepted.Load() == 0 || deferred.Load() == 0 || accepted.Load()+deferred.Load() != clients {
		t.Fatalf("accepted=%d deferred=%d other=%d of %d; want a mix of 250 and 451 only", accepted.Load(), deferred.Load(), other.Load(), clients)
	}
	// 60 unbounded 1 MiB messages would pin well over 180 MiB (x3 factor). The
	// whole budget is 12 MiB, so the heap must stay far below that.
	growth := int64(heapPeak.Load()) - int64(before.HeapInuse)
	if growth > 120<<20 {
		t.Fatalf("heap grew by %d MiB under load; budget did not bound memory", growth>>20)
	}
	t.Logf("%d clients x %d KiB: %d accepted, %d deferred (451); peak reservation %d KiB of %d KiB; heap growth %d MiB",
		clients, messageSize>>10, accepted.Load(), deferred.Load(), peak.Load()>>10, limit>>10, growth>>20)
}
