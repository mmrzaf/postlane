package httpweb

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"postlane/internal/application/operations"
	domainidentity "postlane/internal/domain/identity"
)

// Templates only fail when executed, so the admin pages that no HTTP test
// reaches (it takes an administrator session) are rendered directly.
func TestAdminPagesRenderApplicationAccountsAndQueueHealth(t *testing.T) {
	server, _ := newWebTestServer(t)
	base := adminBaseData{Title: "t", Domain: "example.com", Username: "admin", CSRF: "x", Section: "accounts"}

	render := func(name string, data any) string {
		t.Helper()
		var out bytes.Buffer
		if err := server.templates.ExecuteTemplate(&out, name, data); err != nil {
			t.Fatalf("render %s: %v", name, err)
		}
		return out.String()
	}

	accounts := render("admin-accounts", adminAccountsData{adminBaseData: base, Accounts: []domainidentity.Account{
		{Username: "alice", DisplayName: "Alice", Role: domainidentity.RoleUser, Kind: domainidentity.KindUser, Status: domainidentity.StatusActive},
		{Username: "billing", DisplayName: "Billing", Role: domainidentity.RoleUser, Kind: domainidentity.KindApplication, Status: domainidentity.StatusActive, MessageTTL: 10 * time.Minute},
	}})
	if !strings.Contains(accounts, "application") || !strings.Contains(accounts, "expires after 10m0s") || !strings.Contains(accounts, "person") {
		t.Fatalf("accounts page does not show account kinds:\n%s", accounts)
	}

	dashboard := render("admin-dashboard", adminDashboardData{adminBaseData: base, Summary: operations.Summary{
		QueueExpired: 3, OldestDueTransactionalSeconds: 95, OldestDueStandardSeconds: 0,
	}})
	if !strings.Contains(dashboard, "Oldest overdue message") || !strings.Contains(dashboard, "2m0s") || !strings.Contains(dashboard, "3 expired") {
		t.Fatalf("dashboard does not show queue health:\n%s", dashboard)
	}
}
