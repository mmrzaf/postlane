package identity

import "errors"

var (
	ErrAccountNotFound          = errors.New("account not found")
	ErrAddressNotFound          = errors.New("address not found")
	ErrUsernameConflict         = errors.New("username already exists")
	ErrAddressConflict          = errors.New("address already exists")
	ErrAddressInUse             = errors.New("address is assigned to one or more accounts")
	ErrBootstrapAlreadyComplete = errors.New("bootstrap already completed")
	ErrBootstrapRequired        = errors.New("bootstrap must be completed first")
	ErrInvalidPassword          = errors.New("password must be between 12 and 1024 characters")
	ErrInvalidDisplayName       = errors.New("invalid display name")
	ErrInvalidRole              = errors.New("invalid account role")
	ErrInvalidAssignment        = errors.New("invalid address assignment")
	ErrAssignmentNotFound       = errors.New("address assignment not found")
	ErrInvalidTimeZone          = errors.New("unknown time zone")
	ErrInvalidSignature         = errors.New("signature is too long or contains control characters")
	ErrInvalidSenderName        = errors.New("sender name is too long or contains control characters")
)
