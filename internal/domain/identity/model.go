package identity

import "time"

type Role string

const (
	RoleAdmin Role = "admin"
	RoleUser  Role = "user"
)

func (r Role) Valid() bool {
	return r == RoleAdmin || r == RoleUser
}

type Status string

const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
)

// Kind separates people from the backends that send mail on a business's behalf.
type Kind string

const (
	KindUser        Kind = "user"
	KindApplication Kind = "application"
)

func (k Kind) Valid() bool { return k == KindUser || k == KindApplication }

type Account struct {
	ID          string
	Username    string
	DisplayName string
	Role        Role
	Kind        Kind
	Status      Status
	// MessageTTL bounds how long queued mail from an application account stays
	// worth delivering; zero means no limit.
	MessageTTL time.Duration
	// TimeZone is the IANA zone the webmail shows times in; empty means the
	// server default.
	TimeZone string
	// Signature is plain text appended to new messages written in webmail.
	Signature string
	CreatedAt time.Time
	UpdatedAt time.Time
}

type Credentials struct {
	Account      Account
	PasswordHash string
	// CredentialVersion changes whenever the password is reset or MFA enabled.
	CredentialVersion int64
}

type Address struct {
	ID        string
	LocalPart string
	Enabled   bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

type AddressBinding struct {
	Address         Address
	AccountID       string
	AccountUsername string
	CanReceive      bool
	CanSend         bool
	IsDefaultSender bool
}

type CreateAccountInput struct {
	Username    string
	DisplayName string
	Address     string
	Password    string
	Role        Role
}

type AssignmentInput struct {
	Address         string
	Username        string
	CanReceive      bool
	CanSend         bool
	IsDefaultSender bool
}
