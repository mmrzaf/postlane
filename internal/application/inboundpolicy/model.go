package inboundpolicy

import (
	"net"

	"postlane/internal/domain/authentication"
	domainmail "postlane/internal/domain/mail"
)

type Action string

const (
	ActionAccept Action = "accept"
	ActionSpam   Action = "spam"
	ActionReject Action = "reject"
	ActionDefer  Action = "defer"
)

type AuthInput struct {
	RemoteIP   net.IP
	HeloName   string
	MailFrom   string
	RawMessage []byte
}

type ReputationInput struct {
	RemoteIP net.IP
}

type ReputationResult struct {
	ListedZones []string
	TempErrors  []string
}

type Input struct {
	Auth        AuthInput
	Parsed      domainmail.Parsed
	ParseFailed bool
}

type Assessment struct {
	Action         Action
	Score          int
	Reasons        []string
	Authentication authentication.Results
	DNSBLHits      []string
}
