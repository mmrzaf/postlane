package diagnostics

import (
	"context"
	"net"
)

type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupIPAddr(ctx context.Context, name string) ([]net.IPAddr, error)
	LookupAddr(ctx context.Context, address string) ([]string, error)
}

type TLSProbe interface {
	ProbeSMTP(ctx context.Context, host string, port int) (TLSInfo, error)
	ProbeHTTPS(ctx context.Context, host string, port int) (TLSInfo, error)
}

// Recipients reports whether an address of the mail domain accepts mail.
type Recipients interface {
	CheckRecipient(ctx context.Context, address string) (string, error)
}

type DKIMInspector interface {
	Inspect(path string) (DKIMKeyInfo, error)
}
