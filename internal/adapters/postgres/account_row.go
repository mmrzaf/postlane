package postgres

import (
	"strings"
	"time"

	domainidentity "postlane/internal/domain/identity"
)

var accountColumnNames = []string{
	"id::text", "username", "display_name", "role", "kind", "status",
	"COALESCE(message_ttl_seconds, 0)", "time_zone", "signature", "created_at", "updated_at",
}

// accountColumns lists the columns accountRow scans, each prefixed with alias
// (for example "a.").
func accountColumns(alias string) string {
	columns := make([]string, len(accountColumnNames))
	for i, name := range accountColumnNames {
		if strings.HasPrefix(name, "COALESCE(") {
			columns[i] = "COALESCE(" + alias + strings.TrimPrefix(name, "COALESCE(")
			continue
		}
		columns[i] = alias + name
	}
	return strings.Join(columns, ", ")
}

// accountRow is the scan target for accountColumns.
type accountRow struct {
	account            domainidentity.Account
	role, kind, status string
	messageTTLSeconds  int64
}

func (a *accountRow) targets() []any {
	return []any{
		&a.account.ID, &a.account.Username, &a.account.DisplayName, &a.role, &a.kind, &a.status,
		&a.messageTTLSeconds, &a.account.TimeZone, &a.account.Signature, &a.account.CreatedAt, &a.account.UpdatedAt,
	}
}

func (a *accountRow) value() domainidentity.Account {
	account := a.account
	account.Role = domainidentity.Role(a.role)
	account.Kind = domainidentity.Kind(a.kind)
	account.Status = domainidentity.Status(a.status)
	account.MessageTTL = time.Duration(a.messageTTLSeconds) * time.Second
	return account
}
