package observability

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"postlane/internal/domain/textutil"
)

type LogEntry struct {
	Time       time.Time
	Level      slog.Level
	Message    string
	Attributes []LogAttribute
}

type LogAttribute struct {
	Key   string
	Value string
}

// LogStore is a bounded, process-local operational view. It is not a durable
// logging backend: structured stdout/stderr remains the source of truth.
type LogStore struct {
	mu       sync.RWMutex
	capacity int
	entries  []LogEntry
	next     int
	full     bool
}

func NewLogStore(capacity int) *LogStore {
	if capacity < 32 {
		capacity = 32
	}
	if capacity > 10_000 {
		capacity = 10_000
	}
	return &LogStore{capacity: capacity, entries: make([]LogEntry, capacity)}
}

func (s *LogStore) append(entry LogEntry) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.entries[s.next] = entry
	s.next = (s.next + 1) % s.capacity
	if s.next == 0 {
		s.full = true
	}
	s.mu.Unlock()
}

func (s *LogStore) Recent(limit int) []LogEntry {
	if s == nil || limit <= 0 {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	count := s.next
	if s.full {
		count = s.capacity
	}
	if limit > count {
		limit = count
	}
	out := make([]LogEntry, 0, limit)
	for i := 0; i < limit; i++ {
		idx := s.next - 1 - i
		if idx < 0 {
			idx += s.capacity
		}
		entry := s.entries[idx]
		if entry.Time.IsZero() {
			continue
		}
		copyAttrs := append([]LogAttribute(nil), entry.Attributes...)
		entry.Attributes = copyAttrs
		out = append(out, entry)
	}
	return out
}

type teeHandler struct {
	primary slog.Handler
	store   *LogStore
	base    []LogAttribute
	groups  []string
}

func NewTeeHandler(primary slog.Handler, store *LogStore) slog.Handler {
	if primary == nil {
		primary = slog.NewTextHandler(discardWriter{}, nil)
	}
	return &teeHandler{primary: primary, store: store}
}

func (h *teeHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.primary.Enabled(ctx, level)
}

func (h *teeHandler) Handle(ctx context.Context, record slog.Record) error {
	flattened := append([]LogAttribute(nil), h.base...)
	record.Attrs(func(attr slog.Attr) bool {
		flattenAttr(&flattened, strings.Join(h.groups, "."), attr)
		return true
	})
	sort.Slice(flattened, func(i, j int) bool { return flattened[i].Key < flattened[j].Key })
	h.store.append(LogEntry{Time: record.Time, Level: record.Level, Message: record.Message, Attributes: flattened})
	return h.primary.Handle(ctx, record)
}

func (h *teeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clone := *h
	clone.primary = h.primary.WithAttrs(attrs)
	clone.base = append([]LogAttribute(nil), h.base...)
	prefix := strings.Join(h.groups, ".")
	for _, attr := range attrs {
		flattenAttr(&clone.base, prefix, attr)
	}
	return &clone
}

func (h *teeHandler) WithGroup(name string) slog.Handler {
	clone := *h
	clone.primary = h.primary.WithGroup(name)
	clone.groups = append(append([]string(nil), h.groups...), name)
	return &clone
}

func flattenAttr(out *[]LogAttribute, prefix string, attr slog.Attr) {
	attr.Value = attr.Value.Resolve()
	key := attr.Key
	if prefix != "" {
		key = prefix + "." + key
	}
	if attr.Value.Kind() == slog.KindGroup {
		for _, child := range attr.Value.Group() {
			flattenAttr(out, key, child)
		}
		return
	}
	value := fmt.Sprint(attr.Value.Any())
	if len(value) > 500 {
		value = textutil.TruncateUTF8(value, 500) + "…"
	}
	*out = append(*out, LogAttribute{Key: key, Value: value})
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }
