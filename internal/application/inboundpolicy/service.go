package inboundpolicy

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"postlane/internal/domain/authentication"
)

type Options struct {
	LocalDomain          string
	SpamThreshold        int
	DeferOnAuthTempError bool
	EnforceDMARC         bool
	DNSBLScore           int
	SPFFailScore         int
	SPFSoftFailScore     int
	DKIMFailScore        int
	DMARCFailScore       int
}

type Service struct {
	auth       Authenticator
	reputation ReputationChecker
	opts       Options
}

func NewService(auth Authenticator, reputation ReputationChecker, opts Options) (*Service, error) {
	if auth == nil {
		return nil, fmt.Errorf("inbound authenticator is required")
	}
	opts.LocalDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(opts.LocalDomain), "."))
	if opts.LocalDomain == "" {
		return nil, fmt.Errorf("local mail domain is required")
	}
	if opts.SpamThreshold <= 0 {
		return nil, fmt.Errorf("spam threshold must be positive")
	}
	if opts.DNSBLScore < 0 || opts.SPFFailScore < 0 || opts.SPFSoftFailScore < 0 || opts.DKIMFailScore < 0 || opts.DMARCFailScore < 0 {
		return nil, fmt.Errorf("spam scores must be non-negative")
	}
	return &Service{auth: auth, reputation: reputation, opts: opts}, nil
}

func (s *Service) Evaluate(ctx context.Context, in Input) (Assessment, error) {
	authn, err := s.auth.Evaluate(ctx, in.Auth)
	if err != nil {
		return Assessment{}, fmt.Errorf("evaluate message authentication: %w", err)
	}

	assessment := Assessment{Action: ActionAccept, Authentication: authn}
	if s.opts.DeferOnAuthTempError && hasAuthenticationTempError(authn) {
		assessment.Action = ActionDefer
		assessment.Reasons = append(assessment.Reasons, "temporary authentication DNS failure")
		return assessment, nil
	}

	score := 0
	var reasons []string
	switch authn.SPF.Result {
	case authentication.ResultFail:
		score += s.opts.SPFFailScore
		reasons = append(reasons, "SPF fail")
	case authentication.ResultSoftFail:
		score += s.opts.SPFSoftFailScore
		reasons = append(reasons, "SPF softfail")
	case authentication.ResultPermError:
		score++
		reasons = append(reasons, "SPF permerror")
	}
	if authn.DKIM.Result == authentication.ResultFail || authn.DKIM.Result == authentication.ResultPermError {
		score += s.opts.DKIMFailScore
		reasons = append(reasons, "DKIM verification failed")
	}
	if authn.DMARC.Result == authentication.ResultFail {
		score += s.opts.DMARCFailScore
		reasons = append(reasons, "DMARC failed")
	}

	nativeScore, nativeReasons := nativeSpamScore(in, s.opts.LocalDomain, authn.DMARC)
	score += nativeScore
	reasons = append(reasons, nativeReasons...)

	if s.reputation != nil && in.Auth.RemoteIP != nil {
		rep, repErr := s.reputation.Check(ctx, ReputationInput{RemoteIP: in.Auth.RemoteIP})
		if repErr != nil {
			// Reputation is a soft signal. A resolver outage must not make us lose mail.
			reasons = append(reasons, "reputation lookup unavailable")
		} else {
			if len(rep.TempErrors) > 0 {
				reasons = append(reasons, "some reputation lookups were temporarily unavailable")
			}
			if len(rep.ListedZones) > 0 {
				hits := append([]string(nil), rep.ListedZones...)
				sort.Strings(hits)
				assessment.DNSBLHits = hits
				score += s.opts.DNSBLScore * len(hits)
				reasons = append(reasons, "DNSBL: "+strings.Join(hits, ", "))
			}
		}
	}

	assessment.Score = score
	assessment.Reasons = reasons

	if authn.DMARC.Result == authentication.ResultFail {
		switch strings.ToLower(authn.DMARC.Policy) {
		case "quarantine":
			assessment.Action = ActionSpam
		case "reject":
			if s.opts.EnforceDMARC {
				assessment.Action = ActionReject
			} else {
				assessment.Action = ActionSpam
			}
		}
	}
	if assessment.Action == ActionAccept && score >= s.opts.SpamThreshold {
		assessment.Action = ActionSpam
	}
	return assessment, nil
}

func hasAuthenticationTempError(r authentication.Results) bool {
	// A passing DMARC result is already conclusive even if an unused SPF or
	// DKIM path encountered a transient failure. Otherwise, defer rather than
	// making a reject/quarantine decision from incomplete authentication data.
	if r.DMARC.Result == authentication.ResultPass {
		return false
	}
	return r.SPF.Result == authentication.ResultTempError ||
		r.DKIM.Result == authentication.ResultTempError ||
		r.DMARC.Result == authentication.ResultTempError
}
