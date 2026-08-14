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

type Account struct {
	ID          string
	Username    string
	DisplayName string
	Role        Role
	Status      Status
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type Credentials struct {
	Account      Account
	PasswordHash string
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
