package submission

import "errors"

var (
	ErrUnauthorizedSender = errors.New("sender address is not authorized for account")
	// ErrCredentialRevoked means the credential an SMTP session authenticated
	// with has since been reset or protected by MFA. It is about the session,
	// not about the message.
	ErrCredentialRevoked = errors.New("submission credential is no longer valid")
	ErrInvalidSender     = errors.New("invalid sender address")
	ErrInvalidRecipient  = errors.New("invalid recipient address syntax")
	ErrRecipientRejected = errors.New("recipient address rejected")
	ErrNoRecipients      = errors.New("at least one recipient is required")
	ErrTooManyRecipients = errors.New("too many recipients")
	ErrMessageTooLarge   = errors.New("message exceeds maximum size")
	ErrInvalidMessage    = errors.New("invalid outbound message")
	ErrRateLimited       = errors.New("outbound account rate limit exceeded")
	// ErrMessageIDReused means the account already sent a different message with
	// this Message-ID. Treating it as a retry would silently drop the new message.
	ErrMessageIDReused = errors.New("message-id already used for a different message")
)

// RejectedRecipientError names the local recipient that has no mailbox. It
// matches ErrRecipientRejected.
type RejectedRecipientError struct{ Address string }

func (e RejectedRecipientError) Error() string { return "recipient address rejected: " + e.Address }

func (e RejectedRecipientError) Is(target error) bool { return target == ErrRecipientRejected }
