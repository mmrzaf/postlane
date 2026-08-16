package inbound

import (
	"context"

	domainmail "postlane/internal/domain/mail"
)

type Store interface {
	StoreInbound(ctx context.Context, stored StoredMessage) (AcceptResult, error)
}

// CapacityStore is an optional pre-DATA admission check. It is intentionally
// advisory: the final StoreInbound transaction always rechecks quotas under
// lock because usage can change between RCPT and DATA.
type CapacityStore interface {
	CheckMailboxCapacity(ctx context.Context, accountIDs []string, minimumBytes int64) error
}

type Parser interface {
	Parse(raw []byte) (domainmail.Parsed, error)
}
