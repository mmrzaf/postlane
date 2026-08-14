package inbound

import (
	"context"

	domainmail "postlane/internal/domain/mail"
)

type Store interface {
	StoreInbound(ctx context.Context, stored StoredMessage) (AcceptResult, error)
}

type Parser interface {
	Parse(raw []byte) (domainmail.Parsed, error)
}
