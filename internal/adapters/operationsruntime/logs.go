package operationsruntime

import (
	"strings"

	"postlane/internal/application/operations"
	"postlane/internal/platform/observability"
)

type LogSource struct{ store *observability.LogStore }

func NewLogSource(store *observability.LogStore) *LogSource { return &LogSource{store: store} }

func (s *LogSource) Recent(limit int) []operations.LogEntry {
	entries := s.store.Recent(limit)
	out := make([]operations.LogEntry, 0, len(entries))
	for _, entry := range entries {
		attrs := make([]operations.LogAttribute, 0, len(entry.Attributes))
		for _, attr := range entry.Attributes {
			attrs = append(attrs, operations.LogAttribute{Key: attr.Key, Value: attr.Value})
		}
		out = append(out, operations.LogEntry{Time: entry.Time, Level: strings.ToLower(entry.Level.String()), Message: entry.Message, Attributes: attrs})
	}
	return out
}
