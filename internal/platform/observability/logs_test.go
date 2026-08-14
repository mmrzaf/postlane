package observability

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

func TestLogStoreKeepsNewestEntriesAndSlogGroups(t *testing.T) {
	t.Parallel()
	store := NewLogStore(32)
	logger := slog.New(NewTeeHandler(slog.NewTextHandler(io.Discard, nil), store))

	logger.With("request_id", "r1").WithGroup("smtp").With("peer", "203.0.113.7").Info("accepted", "recipient", "alice@example.com")
	entries := store.Recent(1)
	if len(entries) != 1 || entries[0].Message != "accepted" {
		t.Fatalf("entries=%#v", entries)
	}
	attrs := map[string]string{}
	for _, attr := range entries[0].Attributes {
		attrs[attr.Key] = attr.Value
	}
	if attrs["request_id"] != "r1" {
		t.Fatalf("request_id grouped incorrectly: %#v", attrs)
	}
	if attrs["smtp.peer"] != "203.0.113.7" || attrs["smtp.recipient"] != "alice@example.com" {
		t.Fatalf("smtp attrs=%#v", attrs)
	}
}

func TestLogStoreRingReturnsNewestFirst(t *testing.T) {
	t.Parallel()
	store := NewLogStore(32)
	base := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 40; i++ {
		store.append(LogEntry{Time: base.Add(time.Duration(i) * time.Second), Level: slog.LevelInfo, Message: string(rune('A' + i%26))})
	}
	entries := store.Recent(3)
	if len(entries) != 3 {
		t.Fatalf("len=%d", len(entries))
	}
	if !entries[0].Time.After(entries[1].Time) || !entries[1].Time.After(entries[2].Time) {
		t.Fatalf("entries not newest-first: %#v", entries)
	}
}

func TestTeeHandlerHonorsPrimaryLevel(t *testing.T) {
	t.Parallel()
	store := NewLogStore(32)
	primary := slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelWarn})
	h := NewTeeHandler(primary, store)
	if h.Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("info unexpectedly enabled")
	}
}
