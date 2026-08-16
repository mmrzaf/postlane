package transportsecurity

import (
	"context"
	"errors"
	"time"
)

var ErrPolicyNotFound = errors.New("transport security policy not found")

type MTASTSPolicy struct {
	Domain    string
	ID        string
	Mode      string
	MX        []string
	FetchedAt time.Time
	ExpiresAt time.Time
}

type MTASTSCache interface {
	GetMTASTSPolicy(ctx context.Context, domain string, now time.Time) (MTASTSPolicy, error)
	PutMTASTSPolicy(ctx context.Context, policy MTASTSPolicy) error
}
