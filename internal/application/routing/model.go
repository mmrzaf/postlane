package routing

type AccountRoute struct {
	ID       string
	Username string
	Active   bool
}

type AddressRoute struct {
	AddressID string
	LocalPart string
	Enabled   bool
	Targets   []AccountRoute
}

type ResolvedRecipient struct {
	EnvelopeAddress  string
	CanonicalAddress string
	AddressID        string
	PlusTag          string
	CatchAll         bool
	Targets          []AccountRoute
}

type MailboxDelivery struct {
	AccountID         string
	DeliveryAddressID string
	EnvelopeRecipient string
}
