package httpweb

import (
	"bytes"
	"strings"
	"testing"
	"time"

	appauth "postlane/internal/application/auth"
	"postlane/internal/application/operations"
	domainidentity "postlane/internal/domain/identity"
)

// Templates only fail when executed, so the admin pages that no HTTP test
// reaches (it takes an administrator session) are rendered directly.
func TestAdminPagesRenderApplicationAccountsAndQueueHealth(t *testing.T) {
	server, _ := newWebTestServer(t)
	base := adminBaseData{Title: "t", Domain: "example.com", Username: "admin", CSRF: "x", Zone: time.UTC, Section: "accounts"}

	render := func(name string, data any) string {
		t.Helper()
		var out bytes.Buffer
		if err := server.templates.ExecuteTemplate(&out, name, data); err != nil {
			t.Fatalf("render %s: %v", name, err)
		}
		return out.String()
	}

	accounts := render("admin-accounts", adminAccountsData{adminBaseData: base, Accounts: accountRows([]domainidentity.Account{
		{Username: "alice", DisplayName: "Alice", Role: domainidentity.RoleUser, Kind: domainidentity.KindUser, Status: domainidentity.StatusActive},
		{Username: "billing", DisplayName: "Billing", Role: domainidentity.RoleUser, Kind: domainidentity.KindApplication, Status: domainidentity.StatusActive, MessageTTL: 10 * time.Minute},
	}, []domainidentity.AddressBinding{{Address: domainidentity.Address{LocalPart: "no-reply"}, AccountUsername: "billing"}})})
	if !strings.Contains(accounts, "gives up after 10 min") || !strings.Contains(accounts, ">no-reply</td>") || !strings.Contains(accounts, ">User</td>") {
		t.Fatalf("accounts page does not show account kinds:\n%s", accounts)
	}

	if !strings.Contains(accounts, `/admin/accounts/billing/credentials`) || strings.Contains(accounts, `/admin/accounts/alice/credentials`) {
		t.Fatalf("credentials link must appear for application accounts only:\n%s", accounts)
	}

	revoked := time.Now()
	credentials := render("admin-credentials", adminCredentialsData{adminBaseData: base, Account: "billing", NewToken: "plk_0123456789abcdef_secret", Credentials: []appauth.AppCredential{
		{KeyID: "0123456789abcdef", Label: "production", CreatedAt: time.Now()},
		{KeyID: "fedcba9876543210", Label: "old", CreatedAt: time.Now(), RevokedAt: &revoked},
	}})
	if !strings.Contains(credentials, "plk_0123456789abcdef_secret") || strings.Count(credentials, ">Revoke<") != 1 || !strings.Contains(credentials, "revoked") {
		t.Fatalf("credentials page wrong:\n%s", credentials)
	}

	dashboard := render("admin-dashboard", adminDashboardData{adminBaseData: base, Summary: operations.Summary{
		QueueExpired: 3, OldestDueTransactionalSeconds: 95, OldestDueStandardSeconds: 0,
	}})
	if !strings.Contains(dashboard, "oldest 1 min late") || !strings.Contains(dashboard, "3 expired") {
		t.Fatalf("dashboard does not show queue health:\n%s", dashboard)
	}
	if notices := overviewNotices(operations.Summary{OldestDueStandardSeconds: 3600, QueueDeferred: 1, LogicalMailStorageBytes: 85}, 100); len(notices) != 3 || notices[0].Class != "bad" {
		t.Fatalf("notices = %+v", notices)
	}
	if notices := overviewNotices(operations.Summary{QueueFailed: 9, LogicalMailStorageBytes: 85}, 0); len(notices) != 0 {
		t.Fatalf("nothing is wrong now, but notices = %+v", notices)
	}
}
