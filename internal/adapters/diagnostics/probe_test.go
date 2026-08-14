package diagnostics

import (
	"bufio"
	"strings"
	"testing"
)

func TestReadSMTPResponseRejectsOverlongLine(t *testing.T) {
	input := "250-" + strings.Repeat("x", maxSMTPProbeLineBytes+64) + "\r\n250 done\r\n"
	reader := bufio.NewReaderSize(strings.NewReader(input), maxSMTPProbeLineBytes)
	if _, _, err := readSMTPResponse(reader); err == nil {
		t.Fatal("readSMTPResponse() error = nil, want overlong-line error")
	}
}
