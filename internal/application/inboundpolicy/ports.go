package inboundpolicy

import (
	"context"

	"postlane/internal/domain/authentication"
)

type Authenticator interface {
	Evaluate(context.Context, AuthInput) (authentication.Results, error)
}

type ReputationChecker interface {
	Check(context.Context, ReputationInput) (ReputationResult, error)
}
