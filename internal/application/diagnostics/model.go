package diagnostics

import "time"

type Status string

const (
	StatusPass Status = "pass"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
)

type Check struct {
	Key       string
	Name      string
	Status    Status
	Summary   string
	Detail    string
	CheckedAt time.Time
	Duration  time.Duration
}

type Report struct {
	Domain    string
	Hostname  string
	CheckedAt time.Time
	Checks    []Check
}

func (r Report) Counts() (pass, warn, fail int) {
	for _, check := range r.Checks {
		switch check.Status {
		case StatusPass:
			pass++
		case StatusWarn:
			warn++
		case StatusFail:
			fail++
		}
	}
	return
}

type TLSInfo struct {
	Version    string
	Cipher     string
	ServerName string
	Issuer     string
	NotAfter   time.Time
}

type DKIMKeyInfo struct {
	Bits         int
	PublicRecord string
}
