package submission

import "errors"

var (
	ErrUnauthorizedSender = errors.New("sender address is not authorized for account")
	ErrInvalidSender      = errors.New("invalid sender address")
	ErrInvalidRecipient   = errors.New("invalid recipient address syntax")
	ErrRecipientRejected  = errors.New("recipient address rejected")
	ErrNoRecipients       = errors.New("at least one recipient is required")
	ErrTooManyRecipients  = errors.New("too many recipients")
	ErrMessageTooLarge    = errors.New("message exceeds maximum size")
	ErrInvalidMessage     = errors.New("invalid outbound message")
	ErrRateLimited        = errors.New("outbound account rate limit exceeded")
)
