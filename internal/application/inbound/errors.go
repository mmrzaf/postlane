package inbound

import "errors"

var (
	ErrInvalidEnvelope = errors.New("invalid inbound envelope")
	ErrMessageTooLarge = errors.New("message exceeds configured size limit")
	ErrPolicyRejected  = errors.New("message rejected by inbound policy")
	ErrPolicyTemporary = errors.New("message deferred by inbound policy")
)
