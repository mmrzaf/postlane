package routing

import "errors"

var (
	ErrDirectoryAddressNotFound = errors.New("directory address not found")
	ErrDirectoryAccountNotFound = errors.New("directory account not found")

	ErrRecipientNotLocal    = errors.New("recipient domain is not hosted here")
	ErrRecipientNotFound    = errors.New("recipient not found")
	ErrRecipientDisabled    = errors.New("recipient address is disabled")
	ErrRecipientUnavailable = errors.New("recipient has no active receiving mailbox")
)
