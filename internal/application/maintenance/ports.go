package maintenance

import "context"

type Backend interface {
	Create(context.Context, string) (CreateResult, error)
	Verify(context.Context, string) (VerifyResult, error)
	Restore(context.Context, RestoreInput) (RestoreResult, error)
}
