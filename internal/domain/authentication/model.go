package authentication

// Result is an RFC 8601-style authentication result token.
type Result string

const (
	ResultNone      Result = "none"
	ResultPass      Result = "pass"
	ResultFail      Result = "fail"
	ResultSoftFail  Result = "softfail"
	ResultNeutral   Result = "neutral"
	ResultTempError Result = "temperror"
	ResultPermError Result = "permerror"
)

type SPF struct {
	Result   Result
	Domain   string
	Identity string // DMARC records the RFC5321.MailFrom identity.
	Reason   string
}

type DKIMSignature struct {
	Result     Result
	Domain     string
	Identifier string
	Reason     string
}

type DKIM struct {
	Result     Result
	Signatures []DKIMSignature
}

// DMARC stores both the policy published in DNS and the policy that is
// effective after RFC 9989 test-mode processing. Policy is what downstream
// filtering/enforcement must consume.
type DMARC struct {
	Result               Result
	FromDomain           string
	PolicyDomain         string
	OrganizationalDomain string
	PublishedPolicy      string
	Policy               string
	Testing              bool
	PSD                  string
	AlignedSPF           bool
	AlignedDKIM          bool
	Reason               string
}

type Results struct {
	SPF                   SPF
	DKIM                  DKIM
	DMARC                 DMARC
	AuthenticationResults string
}
