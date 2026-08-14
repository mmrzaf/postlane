package observability

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Metrics owns process-local monotonic counters. Durable gauges such as queue
// depth and stored-message counts are queried through the operations service
// when a snapshot is rendered; they do not belong in this in-memory registry.
type Metrics struct {
	counters sync.Map // map[string]*atomic.Uint64
}

func NewMetrics() *Metrics { return &Metrics{} }

func (m *Metrics) Inc(name string) { m.Add(name, 1) }

func (m *Metrics) Add(name string, delta uint64) {
	if m == nil || delta == 0 {
		return
	}
	name = normalizeMetricName(name)
	if name == "" {
		return
	}
	value, _ := m.counters.LoadOrStore(name, &atomic.Uint64{})
	value.(*atomic.Uint64).Add(delta)
}

func (m *Metrics) Snapshot() map[string]uint64 {
	out := make(map[string]uint64)
	if m == nil {
		return out
	}
	m.counters.Range(func(key, value any) bool {
		out[key.(string)] = value.(*atomic.Uint64).Load()
		return true
	})
	return out
}

func WritePrometheus(w io.Writer, prefix string, counters map[string]uint64, gauges map[string]float64) error {
	prefix = normalizeMetricName(prefix)
	if prefix != "" && !strings.HasSuffix(prefix, "_") {
		prefix += "_"
	}
	counterNames := make([]string, 0, len(counters))
	for name := range counters {
		counterNames = append(counterNames, name)
	}
	sort.Strings(counterNames)
	for _, name := range counterNames {
		full := prefix + normalizeMetricName(name)
		if full == prefix {
			continue
		}
		if _, err := fmt.Fprintf(w, "# TYPE %s counter\n%s %d\n", full, full, counters[name]); err != nil {
			return err
		}
	}
	gaugeNames := make([]string, 0, len(gauges))
	for name := range gauges {
		gaugeNames = append(gaugeNames, name)
	}
	sort.Strings(gaugeNames)
	for _, name := range gaugeNames {
		full := prefix + normalizeMetricName(name)
		if full == prefix {
			continue
		}
		if _, err := fmt.Fprintf(w, "# TYPE %s gauge\n%s %g\n", full, full, gauges[name]); err != nil {
			return err
		}
	}
	return nil
}

func normalizeMetricName(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(value))
	lastUnderscore := false
	for _, r := range value {
		valid := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_'
		if !valid {
			r = '_'
		}
		if r == '_' {
			if lastUnderscore {
				continue
			}
			lastUnderscore = true
		} else {
			lastUnderscore = false
		}
		b.WriteRune(r)
	}
	return strings.Trim(b.String(), "_")
}
