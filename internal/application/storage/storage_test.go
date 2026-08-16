package storage

import (
	"math"
	"testing"
)

func TestEstimateMessageBytes(t *testing.T) {
	if got := EstimateMessageBytes(100, 5, 25, 50, []int{10, 20, -1}); got != 210 {
		t.Fatalf("estimate=%d want=210", got)
	}
}

func TestEstimateMessageBytesSaturates(t *testing.T) {
	if int(^uint(0)>>1) < math.MaxInt64 {
		t.Skip("requires a 64-bit int")
	}
	if got := EstimateMessageBytes(math.MaxInt, 1, 0, 0, nil); got != math.MaxInt64 {
		t.Fatalf("estimate=%d want=%d", got, int64(math.MaxInt64))
	}
}

func TestLimitsSystemMailboxQuotaBytes(t *testing.T) {
	tests := []struct {
		name string
		in   Limits
		want int64
	}{
		{name: "normal reserve", in: Limits{MailboxQuotaBytes: 100, MailboxSystemReserveBytes: 20}, want: 120},
		{name: "disabled mailbox quota remains disabled", in: Limits{MailboxQuotaBytes: 0, MailboxSystemReserveBytes: 20}, want: 0},
		{name: "disabled reserve", in: Limits{MailboxQuotaBytes: 100}, want: 100},
		{name: "saturates", in: Limits{MailboxQuotaBytes: math.MaxInt64 - 5, MailboxSystemReserveBytes: 10}, want: math.MaxInt64},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.in.SystemMailboxQuotaBytes(); got != tt.want {
				t.Fatalf("SystemMailboxQuotaBytes() = %d, want %d", got, tt.want)
			}
		})
	}
}
