package observability

import (
	"bytes"
	"strings"
	"testing"
)

func TestMetricsSnapshotAndPrometheusOutput(t *testing.T) {
	t.Parallel()
	metrics := NewMetrics()
	metrics.Inc("smtp.connections-total")
	metrics.Add("smtp.connections-total", 2)
	metrics.Inc("http_requests_total")

	snapshot := metrics.Snapshot()
	if got := snapshot["smtp_connections_total"]; got != 3 {
		t.Fatalf("smtp_connections_total=%d", got)
	}
	if got := snapshot["http_requests_total"]; got != 1 {
		t.Fatalf("http_requests_total=%d", got)
	}

	var out bytes.Buffer
	if err := WritePrometheus(&out, "postlane", snapshot, map[string]float64{"queue pending": 4}); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"# TYPE postlane_http_requests_total counter",
		"postlane_http_requests_total 1",
		"# TYPE postlane_smtp_connections_total counter",
		"postlane_smtp_connections_total 3",
		"# TYPE postlane_queue_pending gauge",
		"postlane_queue_pending 4",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("output missing %q:\n%s", want, text)
		}
	}
}
