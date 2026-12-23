//go:build integration

package postgres_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	mailpostgres "postlane/internal/adapters/postgres"
	"postlane/internal/application/mailbox"
)

func TestMailboxViewsSearchAndOriginal(t *testing.T) {
	pool, ctx := openQueueTestPool(t)
	var owner, other string
	for name, id := range map[string]*string{"owner": &owner, "other": &other} {
		if err := pool.QueryRow(ctx, `
			INSERT INTO accounts (username, display_name, password_hash) VALUES ($1, $1, repeat('x', 40)) RETURNING id::text
		`, name).Scan(id); err != nil {
			t.Fatal(err)
		}
	}

	add := func(account, folder, from, subject, to string, starred, attachment, sentByAccount bool) (id string) {
		t.Helper()
		raw := "Subject: " + subject + "\r\n\r\nbody"
		var messageID string
		if err := pool.QueryRow(ctx, `
			INSERT INTO messages (trace_id, direction, from_header, subject, text_body, raw_message, transport_headers, size_bytes, storage_bytes, submitted_by_account_id)
			VALUES (gen_random_uuid()::text, CASE WHEN $5 THEN 'outbound' ELSE 'inbound' END, $1, $2, 'body', $3::bytea, E'Received: here\r\n', length($3::bytea), length($3::bytea), CASE WHEN $5 THEN $4::uuid END)
			RETURNING id::text
		`, from, subject, []byte(raw), account, sentByAccount).Scan(&messageID); err != nil {
			t.Fatal(err)
		}
		for _, recipient := range strings.Fields(to) {
			kind, address, _ := strings.Cut(recipient, ":")
			if _, err := pool.Exec(ctx, `INSERT INTO message_recipients (message_id, recipient_type, address) VALUES ($1::uuid, $2, $3)`, messageID, kind, address); err != nil {
				t.Fatal(err)
			}
		}
		if attachment {
			if _, err := pool.Exec(ctx, `INSERT INTO attachments (message_id, filename, size_bytes, content) VALUES ($1::uuid, 'a', 1, 'a')`, messageID); err != nil {
				t.Fatal(err)
			}
		}
		if !sentByAccount {
			if _, err := pool.Exec(ctx, `INSERT INTO message_security (message_id, verdict, spam_reasons, dmarc_result, dmarc_from_domain) VALUES ($1::uuid, 'accept', '{SPF fail}', 'pass', 'example.net')`, messageID); err != nil {
				t.Fatal(err)
			}
		}
		if err := pool.QueryRow(ctx, `
			INSERT INTO mailbox_messages (account_id, message_id, folder, is_starred, deleted_at)
			VALUES ($1::uuid, $2::uuid, $3::text, $4, CASE WHEN $3::text = 'trash' THEN now() END) RETURNING id::text
		`, account, messageID, folder, starred).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	plan := add(owner, "inbox", "Jane Doe <jane@example.net>", "plan", "to:me_1@example.com", true, true, false)
	report := add(owner, "archive", "bob@example.net", "report", "to:me21@example.com", false, false, false)
	old := add(owner, "trash", "jane@example.net", "old", "to:me_1@example.com", true, false, false)
	sent := add(owner, "sent", "me@example.com", "sent", "to:Sam@example.net bcc:hidden@example.net", false, false, true)
	// The same address blind-copied on mail this account only received.
	spam := add(owner, "spam", "x@example.org", "received", "to:me_1@example.com bcc:hidden@example.net", false, false, false)
	add(other, "inbox", "jane@example.net", "foreign", "to:other@example.com", true, true, false)

	repo := mailpostgres.NewMailboxRepository(pool)
	service, err := mailbox.NewService(repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		view  mailbox.View
		query string
		want  []string
	}{
		{mailbox.ViewAll, "", []string{"old", "plan", "received", "report", "sent"}},
		{mailbox.ViewStarred, "", []string{"plan"}},
		{mailbox.ViewAll, "from:jane", []string{"old", "plan"}},
		{mailbox.ViewAll, `from:"jane doe"`, []string{"plan"}},
		{mailbox.ViewAll, "from:jane subject:OLD", []string{"old"}},
		{mailbox.ViewAll, "has:attachment", []string{"plan"}},
		{mailbox.ViewAll, "to:me_1", []string{"old", "plan", "received"}},
		{mailbox.ViewAll, "me_1@", []string{"old", "plan", "received"}},
		{mailbox.ViewAll, "to:hidden@example.net", []string{"sent"}},
		{mailbox.ViewAll, "hidden@example.net", []string{"sent"}},
		{"inbox", "report", nil},
		{mailbox.ViewAll, "report", []string{"report"}},
	} {
		page, err := service.List(ctx, owner, mailbox.ListOptions{View: tc.view, Query: tc.query})
		if err != nil {
			t.Fatalf("%s %q: %v", tc.view, tc.query, err)
		}
		var got []string
		for _, message := range page.Messages {
			got = append(got, message.Subject)
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) || page.Total != len(tc.want) {
			t.Errorf("%s %q = %v (total %d), want %v", tc.view, tc.query, got, page.Total, tc.want)
		}
	}

	detail, err := service.Open(ctx, owner, plan)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Check == nil || detail.Check.DMARC != "pass" || detail.Check.Domain != "example.net" || !slices.Equal(detail.Check.Reasons, []string{"SPF fail"}) {
		t.Errorf("sender check = %+v", detail.Check)
	}
	original, err := service.Original(ctx, owner, plan)
	if err != nil || string(original) != "Received: here\r\nSubject: plan\r\n\r\nbody" {
		t.Errorf("original = %q, %v", original, err)
	}
	if _, err := service.Original(ctx, other, plan); err != mailbox.ErrMessageNotFound {
		t.Errorf("another account read the original: %v", err)
	}
	people, err := service.Correspondents(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	var addresses []string
	for _, person := range people {
		addresses = append(addresses, person.Address)
	}
	if want := []string{"Sam@example.net", "hidden@example.net", "bob@example.net", "jane@example.net"}; !slices.Equal(addresses, want) {
		t.Errorf("correspondents = %v, want %v", addresses, want)
	}

	// All mail selects across folders: each message moves, and Undo returns
	// each to the folder it came from.
	folders := func() map[string]mailbox.Folder {
		page, err := service.List(ctx, owner, mailbox.ListOptions{View: mailbox.ViewAll})
		if err != nil {
			t.Fatal(err)
		}
		found := make(map[string]mailbox.Folder)
		for _, message := range page.Messages {
			found[message.MailboxID] = message.Folder
		}
		return found
	}
	before := folders()
	selected := []string{plan, report, old, sent, spam}
	for _, target := range []mailbox.Folder{mailbox.FolderTrash, mailbox.FolderArchive} {
		moved, err := service.Move(ctx, owner, selected, target)
		if err != nil || len(moved) != len(selected)-1 {
			t.Fatalf("move to %s: %d moved, %v", target, len(moved), err)
		}
		for id, folder := range folders() {
			if folder != target {
				t.Errorf("%s is in %s, want %s", id, folder, target)
			}
		}
		if _, err := service.Restore(ctx, owner, mailbox.MovedIDs(moved), target); err != nil {
			t.Fatal(err)
		}
		if after := folders(); !maps.Equal(after, before) {
			t.Errorf("after undoing %s: %v, want %v", target, after, before)
		}
	}
}
