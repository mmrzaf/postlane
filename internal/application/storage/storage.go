package storage

import (
	"errors"
	"math"
)

var (
	ErrMailboxQuotaExceeded  = errors.New("mailbox storage quota exceeded")
	ErrSystemStorageExceeded = errors.New("system mail storage limit exceeded")
)

type Limits struct {
	MailboxQuotaBytes         int64
	MailboxSystemReserveBytes int64
	SystemMaxBytes            int64
}

func (l Limits) SystemMailboxQuotaBytes() int64 {
	if l.MailboxQuotaBytes <= 0 {
		return 0
	}
	if l.MailboxSystemReserveBytes <= 0 {
		return l.MailboxQuotaBytes
	}
	if l.MailboxQuotaBytes > math.MaxInt64-l.MailboxSystemReserveBytes {
		return math.MaxInt64
	}
	return l.MailboxQuotaBytes + l.MailboxSystemReserveBytes
}

// EstimateMessageBytes returns the logical storage charged for a message. It
// intentionally counts the raw RFC message plus materialized parsed bodies and
// decoded attachment bytes because PostgreSQL stores all of those copies.
// Small row/index overhead is not included; the installation-wide limit is an
// application safety ceiling, not an exact pg_database_size budget.
func EstimateMessageBytes(rawBytes, transportHeaderBytes, textBytes, htmlBytes int, attachmentBytes []int) int64 {
	total := int64(0)
	all := make([]int, 0, 4+len(attachmentBytes))
	all = append(all, rawBytes, transportHeaderBytes, textBytes, htmlBytes)
	all = append(all, attachmentBytes...)
	for _, size := range all {
		if size <= 0 {
			continue
		}
		value := int64(size)
		if value > math.MaxInt64-total {
			return math.MaxInt64
		}
		total += value
	}
	return total
}
