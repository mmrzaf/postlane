package inbound

import (
	"net"
	"time"

	"postlane/internal/application/inboundpolicy"
	"postlane/internal/application/routing"
	domainmail "postlane/internal/domain/mail"
)

type TLSInfo struct {
	Enabled bool
	Version string
	Cipher  string
}

type Envelope struct {
	Sender     string
	Recipients []string
	RemoteIP   net.IP
	HeloName   string
	TLS        TLSInfo
}

type AcceptInput struct {
	Envelope   Envelope
	RawMessage []byte
	ReceivedAt time.Time
	Assessment inboundpolicy.Assessment
}

type StoredMessage struct {
	TraceID          string
	Envelope         Envelope
	Parsed           domainmail.Parsed
	ParseError       string
	RawMessage       []byte
	TransportHeaders []byte
	Deliveries       []routing.MailboxDelivery
	ReceivedAt       time.Time
	Assessment       inboundpolicy.Assessment
}

type AcceptResult struct {
	MessageID string
	TraceID   string
}
