package routing

import "context"

type Directory interface {
	LookupAddressRoute(ctx context.Context, localPart string) (AddressRoute, error)
	LookupAccountRoute(ctx context.Context, username string) (AccountRoute, error)
}
