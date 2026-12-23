package submission

import (
	"context"

	"postlane/internal/application/routing"
	"postlane/internal/domain/mail"
)

// SenderAuthorizer returns ErrUnauthorizedSender only when the account may not
// use the address. Any other error is a fault to report as temporary.
type SenderAuthorizer interface {
	ListSenders(ctx context.Context, accountID string) ([]SenderIdentity, error)
	AuthorizeSender(ctx context.Context, accountID, address string) (SenderIdentity, error)
	SetSenderName(ctx context.Context, accountID, address, name string) error
}

type RecipientRouter interface {
	ResolveRecipient(ctx context.Context, address string) (routing.ResolvedRecipient, error)
}

type Repository interface {
	StoreOutbound(ctx context.Context, message StoredMessage) (SubmitResult, error)
}

type MessageBuilder interface {
	Build(input mail.BuildInput) ([]byte, error)
}

type MessageParser interface {
	Parse(raw []byte) (mail.Parsed, error)
}

type MessageSigner interface {
	Sign(raw []byte) ([]byte, error)
}
