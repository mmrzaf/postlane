package smtp

import "errors"

var (
	errLineTooLong     = errors.New("SMTP line too long")
	errDataTooLarge    = errors.New("SMTP DATA exceeds size limit")
	errDataLineTooLong = errors.New("SMTP DATA line exceeds size limit")
)
