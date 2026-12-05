package smtp

import "errors"

var (
	errLineTooLong       = errors.New("SMTP line too long")
	errInvalidLineEnding = errors.New("SMTP line must end with CRLF")
	errDataTooLarge      = errors.New("SMTP DATA exceeds size limit")
	errDataLineTooLong   = errors.New("SMTP DATA line exceeds size limit")
	errDataNoMemory      = errors.New("SMTP DATA memory budget exhausted")
)
