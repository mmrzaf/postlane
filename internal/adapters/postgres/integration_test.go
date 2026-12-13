//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"postlane/internal/application/inbound"
	"postlane/internal/application/inboundpolicy"
	"postlane/internal/application/mailbox"
	"postlane/internal/application/routing"
	"postlane/internal/application/submission"
	"postlane/internal/domain/authentication"
	"postlane/internal/platform/config"
	"postlane/internal/platform/database"
	"postlane/internal/platform/password"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	mailpostgres "postlane/internal/adapters/postgres"
	appauth "postlane/internal/application/auth"
	appidentity "postlane/internal/application/identity"

	appstorage "postlane/internal/application/storage"

	domaindelivery "postlane/internal/domain/delivery"
	domainidentity "postlane/internal/domain/identity"

	mailmime "postlane/internal/platform/mime"
)

func TestPostgresRepositoriesIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Fatal("TEST_DATABASE_URL is required for integration tests")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pool, err := database.Open(ctx, config.DatabaseConfig{
		URL:               databaseURL,
		MaxConns:          5,
		MinIdleConns:      0,
		MaxConnLifetime:   time.Hour,
		MaxConnIdleTime:   10 * time.Minute,
		HealthCheckPeriod: time.Minute,
	}, logger)
	if err != nil {
		t.Fatalf("database.Open() error = %v", err)
	}
	defer pool.Close()

	migrator := database.NewMigrator(logger)
	if err := migrator.Apply(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := migrator.Verify(ctx, pool); err != nil {
		t.Fatalf("verify migrated schema: %v", err)
	}
	t.Run("schema verification rejects future migration", func(t *testing.T) {
		if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (version, name, checksum) VALUES (999999, 'future_test', 'future')`); err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = pool.Exec(context.Background(), `DELETE FROM schema_migrations WHERE version=999999`) }()
		if err := migrator.Verify(ctx, pool); err == nil || !strings.Contains(err.Error(), "unknown migration") {
			t.Fatalf("Verify() error = %v", err)
		}
	})

	params := password.DefaultPasswordParams()
	params.Iterations = 1
	hasher, err := password.NewPasswordHasher(params)
	if err != nil {
		t.Fatalf("NewPasswordHasher(): %v", err)
	}

	identityRepo := mailpostgres.NewIdentityRepository(pool)
	identityService, err := appidentity.NewService(identityRepo, hasher, "example.com")
	if err != nil {
		t.Fatalf("NewService(): %v", err)
	}

	t.Run("bootstrap is serialized", func(t *testing.T) {
		truncateAll(t, ctx, pool)

		_, _, err := identityService.CreateAccount(ctx, appidentity.CreateAccountInput{
			Username:    "premature-user",
			DisplayName: "Premature User",
			Address:     "premature-user@example.com",
			Password:    "correct horse battery staple",
			Role:        domainidentity.RoleUser,
		})
		if !errors.Is(err, domainidentity.ErrBootstrapRequired) {
			t.Fatalf("CreateAccount() before bootstrap error = %v, want ErrBootstrapRequired", err)
		}

		type result struct{ err error }
		results := make(chan result, 2)
		var wg sync.WaitGroup
		for _, username := range []string{"admin-a", "admin-b"} {
			username := username
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _, err := identityService.BootstrapAdmin(ctx, appidentity.CreateAccountInput{
					Username:    username,
					DisplayName: "Administrator",
					Address:     username + "@example.com",
					Password:    "correct horse battery staple",
					Role:        domainidentity.RoleAdmin,
				})
				results <- result{err: err}
			}()
		}
		wg.Wait()
		close(results)

		var successes, alreadyComplete int
		for result := range results {
			switch {
			case result.err == nil:
				successes++
			case errors.Is(result.err, domainidentity.ErrBootstrapAlreadyComplete):
				alreadyComplete++
			default:
				t.Fatalf("unexpected bootstrap error: %v", result.err)
			}
		}
		if successes != 1 || alreadyComplete != 1 {
			t.Fatalf("bootstrap results: successes=%d already_complete=%d; want 1/1", successes, alreadyComplete)
		}
	})

	t.Run("web session lifecycle is persisted", func(t *testing.T) {
		truncateAll(t, ctx, pool)

		account, _, err := identityService.BootstrapAdmin(ctx, appidentity.CreateAccountInput{
			Username: "admin", DisplayName: "Administrator", Address: "admin@example.com",
			Password: "correct horse battery staple", Role: domainidentity.RoleAdmin,
		})
		if err != nil {
			t.Fatalf("BootstrapAdmin(): %v", err)
		}

		sessionRepo := mailpostgres.NewSessionRepository(pool)
		authService, err := appauth.NewService(identityRepo, sessionRepo, hasher, nil, time.Hour)
		if err != nil {
			t.Fatalf("auth.NewService(): %v", err)
		}
		login, err := authService.Login(ctx, account.Username, "correct horse battery staple", "", "integration-test", "127.0.0.1")
		if err != nil {
			t.Fatalf("Login(): %v", err)
		}
		if login.SessionToken == "" {
			t.Fatal("Login() returned empty session token")
		}
		if _, err := authService.Session(ctx, login.SessionToken); err != nil {
			t.Fatalf("Session(): %v", err)
		}
		if err := authService.Logout(ctx, login.SessionToken); err != nil {
			t.Fatalf("Logout(): %v", err)
		}
		if _, err := authService.Session(ctx, login.SessionToken); !errors.Is(err, appauth.ErrInvalidSession) {
			t.Fatalf("Session() after logout = %v, want ErrInvalidSession", err)
		}
	})

	t.Run("outbound submission is atomically stored queued and completed", func(t *testing.T) {
		truncateAll(t, ctx, pool)

		account, _, err := identityService.BootstrapAdmin(ctx, appidentity.CreateAccountInput{
			Username: "admin", DisplayName: "Administrator", Address: "admin@example.com",
			Password: "correct horse battery staple", Role: domainidentity.RoleAdmin,
		})
		if err != nil {
			t.Fatalf("BootstrapAdmin(): %v", err)
		}
		if _, err := identityService.CreateAddress(ctx, "support@example.com"); err != nil {
			t.Fatalf("CreateAddress(): %v", err)
		}
		if err := identityService.AssignAddress(ctx, appidentity.AssignmentInput{Address: "support@example.com", Username: account.Username, CanReceive: true, CanSend: true, IsDefaultSender: true}); err != nil {
			t.Fatalf("AssignAddress(): %v", err)
		}
		bob, _, err := identityService.CreateAccount(ctx, appidentity.CreateAccountInput{
			Username: "bob", DisplayName: "Bob", Address: "bob@example.com",
			Password: "another correct horse battery", Role: domainidentity.RoleUser,
		})
		if err != nil {
			t.Fatalf("CreateAccount(bob): %v", err)
		}

		parser, err := mailmime.NewParser(25 * 1024 * 1024)
		if err != nil {
			t.Fatal(err)
		}
		builder, err := mailmime.NewBuilder("example.com")
		if err != nil {
			t.Fatal(err)
		}
		submissionRepo := mailpostgres.NewSubmissionRepository(pool, "example.com", appstorage.Limits{})
		recipientRouter, err := routing.NewService(mailpostgres.NewInboundRepository(pool, appstorage.Limits{}), routing.Options{Domain: "example.com"})
		if err != nil {
			t.Fatal(err)
		}
		submissionService, err := submission.NewService(submissionRepo, submissionRepo, recipientRouter, builder, parser, nil, submission.Options{Domain: "example.com", MaxBytes: 25 * 1024 * 1024, MaxRecipients: 100})
		if err != nil {
			t.Fatal(err)
		}
		result, err := submissionService.SubmitCompose(ctx, submission.ComposeInput{
			AccountID: account.ID, From: "support@example.com",
			To:  []string{"support@example.com", "bob@example.com", "external@example.net"},
			BCC: []string{"hidden@example.org"}, Subject: "Outbound integration", TextBody: "hello outbound",
		})
		if err != nil {
			t.Fatalf("SubmitCompose(): %v", err)
		}
		if result.MessageID == "" || result.RecipientCount != 4 {
			t.Fatalf("result=%+v", result)
		}

		mailboxService, err := mailbox.NewService(mailpostgres.NewMailboxRepository(pool))
		if err != nil {
			t.Fatal(err)
		}
		sent, err := mailboxService.List(ctx, account.ID, mailbox.ListOptions{Folder: mailbox.FolderSent, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		if sent.Total != 1 || len(sent.Messages) != 1 {
			t.Fatalf("sent=%+v", sent)
		}
		selfInbox, err := mailboxService.List(ctx, account.ID, mailbox.ListOptions{Folder: mailbox.FolderInbox, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		if selfInbox.Total != 1 || len(selfInbox.Messages) != 1 || selfInbox.Messages[0].MessageID != result.MessageID {
			t.Fatalf("self inbox=%+v", selfInbox)
		}
		bobInbox, err := mailboxService.List(ctx, bob.ID, mailbox.ListOptions{Folder: mailbox.FolderInbox, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		if bobInbox.Total != 1 || len(bobInbox.Messages) != 1 || bobInbox.Messages[0].MessageID != result.MessageID {
			t.Fatalf("bob inbox=%+v", bobInbox)
		}
		bobDetail, err := mailboxService.Open(ctx, bob.ID, bobInbox.Messages[0].MailboxID)
		if err != nil {
			t.Fatal(err)
		}
		for _, recipient := range bobDetail.Recipients {
			if recipient.Type == "bcc" || strings.EqualFold(recipient.Address, "hidden@example.org") {
				t.Fatalf("local recipient can see Bcc metadata: %+v", bobDetail.Recipients)
			}
		}
		sentDetail, err := mailboxService.Open(ctx, account.ID, sent.Messages[0].MailboxID)
		if err != nil {
			t.Fatal(err)
		}
		seenBCC := false
		for _, recipient := range sentDetail.Recipients {
			if recipient.Type == "bcc" && strings.EqualFold(recipient.Address, "hidden@example.org") {
				seenBCC = true
			}
		}
		if !seenBCC {
			t.Fatalf("sender Sent copy lost Bcc metadata: %+v", sentDetail.Recipients)
		}
		bobHiddenSearch, err := mailboxService.List(ctx, bob.ID, mailbox.ListOptions{Folder: mailbox.FolderInbox, Query: "hidden@example.org", Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		if bobHiddenSearch.Total != 0 {
			t.Fatalf("local recipient inferred Bcc via search: %+v", bobHiddenSearch)
		}
		senderHiddenSearch, err := mailboxService.List(ctx, account.ID, mailbox.ListOptions{Folder: mailbox.FolderSent, Query: "hidden@example.org", Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		if senderHiddenSearch.Total != 1 {
			t.Fatalf("sender cannot search own Bcc recipient: %+v", senderHiddenSearch)
		}

		deliveryRepo := mailpostgres.NewDeliveryRepository(pool, appstorage.Limits{})
		now := time.Now().UTC().Add(time.Second)
		jobs, err := deliveryRepo.ClaimDue(ctx, "integration-worker", now, 10, time.Minute)
		if err != nil {
			t.Fatalf("ClaimDue(): %v", err)
		}
		if len(jobs) != 2 {
			t.Fatalf("jobs=%+v", jobs)
		}
		message, err := deliveryRepo.LoadMessage(ctx, jobs[0].MessageID)
		if err != nil {
			t.Fatalf("LoadMessage(): %v", err)
		}
		if message.EnvelopeSender != "support@example.com" || message.SubmitterAccountID != account.ID {
			t.Fatalf("message=%+v", message)
		}
		if strings.Contains(strings.ToLower(string(message.Raw)), "bcc:") {
			t.Fatal("Bcc leaked into outbound raw message")
		}

		// Deliver the second job and defer the first so manual-retry semantics can
		// be exercised without ever permitting duplicate retry of a delivered job.
		if err := deliveryRepo.FinishDeferred(ctx, jobs[0], domaindelivery.Result{Outcome: domaindelivery.OutcomeTemporary, RemoteHost: "mx.defer.test", SMTPCode: 451, Response: "try later"}, now.Add(time.Hour), now); err != nil {
			t.Fatalf("FinishDeferred(): %v", err)
		}
		if err := deliveryRepo.FinishDelivered(ctx, jobs[1], domaindelivery.Result{Outcome: domaindelivery.OutcomeDelivered, RemoteHost: "mx.test", SMTPCode: 250, Response: "queued"}, now); err != nil {
			t.Fatalf("FinishDelivered(): %v", err)
		}
		var delivered, attempts int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM delivery_jobs WHERE message_id=$1::uuid AND status='delivered'`, result.MessageID).Scan(&delivered); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM delivery_attempts da JOIN delivery_jobs dj ON dj.id=da.job_id WHERE dj.message_id=$1::uuid`, result.MessageID).Scan(&attempts); err != nil {
			t.Fatal(err)
		}
		if delivered != 1 || attempts != 2 {
			t.Fatalf("delivered=%d attempts=%d", delivered, attempts)
		}

		// An explicit admin retry starts a new generation without destroying the
		// first generation's attempt history or violating uniqueness constraints.
		operationsRepo := mailpostgres.NewOperationsRepository(pool)
		retryAt := now.Add(time.Minute)
		if err := operationsRepo.RetryQueueJob(ctx, jobs[0].ID, retryAt); err != nil {
			t.Fatalf("RetryQueueJob(): %v", err)
		}
		retried, err := deliveryRepo.ClaimDue(ctx, "integration-worker-2", retryAt.Add(time.Second), 10, time.Minute)
		if err != nil {
			t.Fatalf("ClaimDue(retry): %v", err)
		}
		if len(retried) != 1 || retried[0].ID != jobs[0].ID || retried[0].RetryGeneration != 1 || retried[0].Attempt != 1 {
			t.Fatalf("retried jobs=%+v", retried)
		}
		if err := deliveryRepo.FinishDelivered(ctx, retried[0], domaindelivery.Result{Outcome: domaindelivery.OutcomeDelivered, RemoteHost: "mx.retry.test", SMTPCode: 250, Response: "queued again"}, retryAt.Add(2*time.Second)); err != nil {
			t.Fatalf("FinishDelivered(retry): %v", err)
		}
		var generations int
		if err := pool.QueryRow(ctx, `SELECT count(DISTINCT retry_generation) FROM delivery_attempts WHERE job_id=$1::uuid`, jobs[0].ID).Scan(&generations); err != nil {
			t.Fatal(err)
		}
		if generations != 2 {
			t.Fatalf("retry generations=%d, want 2", generations)
		}
	})

	t.Run("concurrent cross-local submissions use deterministic locks", func(t *testing.T) {
		truncateAll(t, ctx, pool)

		alice, _, err := identityService.BootstrapAdmin(ctx, appidentity.CreateAccountInput{
			Username: "alice", DisplayName: "Alice", Address: "alice@example.com",
			Password: "alice correct horse battery", Role: domainidentity.RoleAdmin,
		})
		if err != nil {
			t.Fatalf("BootstrapAdmin(alice): %v", err)
		}
		bob, _, err := identityService.CreateAccount(ctx, appidentity.CreateAccountInput{
			Username: "bob", DisplayName: "Bob", Address: "bob@example.com",
			Password: "bob correct horse battery pack", Role: domainidentity.RoleUser,
		})
		if err != nil {
			t.Fatalf("CreateAccount(bob): %v", err)
		}

		parser, err := mailmime.NewParser(25 * 1024 * 1024)
		if err != nil {
			t.Fatal(err)
		}
		builder, err := mailmime.NewBuilder("example.com")
		if err != nil {
			t.Fatal(err)
		}
		submissionRepo := mailpostgres.NewSubmissionRepository(pool, "example.com", appstorage.Limits{})
		recipientRouter, err := routing.NewService(mailpostgres.NewInboundRepository(pool, appstorage.Limits{}), routing.Options{Domain: "example.com"})
		if err != nil {
			t.Fatal(err)
		}
		service, err := submission.NewService(submissionRepo, submissionRepo, recipientRouter, builder, parser, nil, submission.Options{Domain: "example.com", MaxBytes: 25 * 1024 * 1024, MaxRecipients: 100})
		if err != nil {
			t.Fatal(err)
		}

		type sendCase struct {
			accountID string
			from      string
			to        string
		}
		cases := []sendCase{
			{accountID: alice.ID, from: "alice@example.com", to: "bob@example.com"},
			{accountID: bob.ID, from: "bob@example.com", to: "alice@example.com"},
		}
		start := make(chan struct{})
		errs := make(chan error, len(cases))
		var wg sync.WaitGroup
		for _, tc := range cases {
			tc := tc
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := service.SubmitCompose(ctx, submission.ComposeInput{
					AccountID: tc.accountID, From: tc.from, To: []string{tc.to},
					Subject: "cross local", TextBody: "hello",
				})
				errs <- err
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent local SubmitCompose(): %v", err)
			}
		}

		var jobs int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM delivery_jobs`).Scan(&jobs); err != nil {
			t.Fatal(err)
		}
		if jobs != 0 {
			t.Fatalf("local-only delivery jobs=%d, want 0", jobs)
		}
		var inbox, sent int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mailbox_messages WHERE folder='inbox'`).Scan(&inbox); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mailbox_messages WHERE folder='sent'`).Scan(&sent); err != nil {
			t.Fatal(err)
		}
		if inbox != 2 || sent != 2 {
			t.Fatalf("mailbox copies inbox=%d sent=%d, want 2/2", inbox, sent)
		}
	})

	t.Run("inbound message is atomically stored and delivered", func(t *testing.T) {
		truncateAll(t, ctx, pool)

		account, _, err := identityService.BootstrapAdmin(ctx, appidentity.CreateAccountInput{
			Username:    "admin",
			DisplayName: "Administrator",
			Address:     "admin@example.com",
			Password:    "correct horse battery staple",
			Role:        domainidentity.RoleAdmin,
		})
		if err != nil {
			t.Fatalf("BootstrapAdmin(): %v", err)
		}
		if _, err := identityService.CreateAddress(ctx, "support@example.com"); err != nil {
			t.Fatalf("CreateAddress(): %v", err)
		}
		if err := identityService.AssignAddress(ctx, appidentity.AssignmentInput{
			Address:    "support@example.com",
			Username:   account.Username,
			CanReceive: true,
			CanSend:    true,
		}); err != nil {
			t.Fatalf("AssignAddress(): %v", err)
		}

		parser, err := mailmime.NewParser(25 * 1024 * 1024)
		if err != nil {
			t.Fatal(err)
		}
		inboundRepo := mailpostgres.NewInboundRepository(pool, appstorage.Limits{})
		recipientRouter, err := routing.NewService(inboundRepo, routing.Options{Domain: "example.com"})
		if err != nil {
			t.Fatal(err)
		}
		policy, err := inboundpolicy.NewService(integrationAuthenticator{}, nil, inboundpolicy.Options{
			LocalDomain: "example.com", SpamThreshold: 6, DNSBLScore: 5, SPFFailScore: 2, SPFSoftFailScore: 1, DKIMFailScore: 1, DMARCFailScore: 4,
		})
		if err != nil {
			t.Fatal(err)
		}
		inboundService, err := inbound.NewService(recipientRouter, inboundRepo, parser, policy, logger, inbound.Options{
			Hostname: "mx.example.com", MaxMessageBytes: 25 * 1024 * 1024,
		})
		if err != nil {
			t.Fatal(err)
		}

		if _, err := inboundService.CheckRecipient(ctx, "support+ticket123@example.com"); err != nil {
			t.Fatalf("CheckRecipient(): %v", err)
		}
		raw := []byte("From: Alice <alice@example.net>\r\n" +
			"To: Support <support@example.com>\r\n" +
			"Subject: Integration test\r\n" +
			"Date: Sun, 16 Aug 2026 12:00:00 +0000\r\n" +
			"Message-ID: <integration@example.net>\r\n" +
			"In-Reply-To: <parent@example.com>\r\n" +
			"References: <root@example.com> <parent@example.com>\r\n" +
			"Content-Type: text/plain; charset=utf-8\r\n" +
			"\r\n" +
			"hello from integration test\r\n")

		accepted, err := inboundService.Accept(ctx, inbound.AcceptInput{
			Envelope: inbound.Envelope{
				Sender:     "alice@example.net",
				Recipients: []string{"support+ticket123@example.com"},
				RemoteIP:   net.ParseIP("203.0.113.10"),
				HeloName:   "sender.example.net",
			},
			RawMessage: raw,
		})
		if err != nil {
			t.Fatalf("Accept(): %v", err)
		}
		if accepted.MessageID == "" || accepted.TraceID == "" {
			t.Fatalf("accepted = %#v", accepted)
		}

		mailboxService, err := mailbox.NewService(mailpostgres.NewMailboxRepository(pool))
		if err != nil {
			t.Fatalf("mailbox.NewService(): %v", err)
		}
		page, err := mailboxService.List(ctx, account.ID, mailbox.ListOptions{Folder: mailbox.FolderInbox, Query: "Integration", Limit: 50})
		if err != nil {
			t.Fatalf("Mailbox.List(): %v", err)
		}
		if page.Total != 1 || len(page.Messages) != 1 {
			t.Fatalf("mailbox page = %#v", page)
		}
		detail, err := mailboxService.Open(ctx, account.ID, page.Messages[0].MailboxID)
		if err != nil {
			t.Fatalf("Mailbox.Open(): %v", err)
		}
		if !detail.IsRead || detail.Subject != "Integration test" {
			t.Fatalf("message detail = %#v", detail)
		}
		if detail.InReplyTo != "<parent@example.com>" || detail.References != "<root@example.com> <parent@example.com>" {
			t.Fatalf("threading in-reply-to=%q references=%q", detail.InReplyTo, detail.References)
		}

		var storedRaw []byte
		var subject, envelopeRecipient string
		err = pool.QueryRow(ctx, `
			SELECT m.raw_message, m.subject, mm.envelope_recipient
			FROM messages m
			JOIN mailbox_messages mm ON mm.message_id = m.id
			WHERE m.id = $1::uuid
		`, accepted.MessageID).Scan(&storedRaw, &subject, &envelopeRecipient)
		if err != nil {
			t.Fatalf("query stored message: %v", err)
		}
		if string(storedRaw) != string(raw) {
			t.Fatalf("stored raw message changed")
		}
		var transportHeaders string
		if err := pool.QueryRow(ctx, `SELECT transport_headers FROM messages WHERE id = $1::uuid`, accepted.MessageID).Scan(&transportHeaders); err != nil {
			t.Fatalf("query transport headers: %v", err)
		}
		if !strings.Contains(transportHeaders, "Received:") || !strings.Contains(transportHeaders, "Authentication-Results:") || !strings.Contains(transportHeaders, "Return-Path:") {
			t.Fatalf("transport headers missing required local trace fields: %q", transportHeaders)
		}
		if subject != "Integration test" {
			t.Fatalf("subject = %q", subject)
		}
		if envelopeRecipient != "support+ticket123@example.com" {
			t.Fatalf("envelope recipient = %q", envelopeRecipient)
		}

		var verdict, spfResult, authResults string
		var spamScore int
		var spamReasons, dnsblHits []string
		if err := pool.QueryRow(ctx, `
			SELECT verdict, spam_score, spam_reasons, dnsbl_hits, spf_result, authentication_results
			FROM message_security
			WHERE message_id = $1::uuid
		`, accepted.MessageID).Scan(
			&verdict,
			&spamScore,
			&spamReasons,
			&dnsblHits,
			&spfResult,
			&authResults,
		); err != nil {
			t.Fatalf("query message security: %v", err)
		}
		if verdict != "accept" || spamScore != 0 || spfResult != "pass" || !strings.Contains(authResults, "spf=pass") {
			t.Fatalf("security verdict=%q score=%d spf=%q auth=%q", verdict, spamScore, spfResult, authResults)
		}
		if len(spamReasons) != 0 || len(dnsblHits) != 0 {
			t.Fatalf("security arrays reasons=%v dnsbl=%v, want empty arrays", spamReasons, dnsblHits)
		}

		usageBefore, err := mailboxService.StorageUsage(ctx, account.ID)
		if err != nil || usageBefore <= 0 {
			t.Fatalf("StorageUsage() before delete = %d, %v", usageBefore, err)
		}
		selected := []string{page.Messages[0].MailboxID}
		if deleted, err := mailboxService.DeleteForever(ctx, account.ID, selected); err != nil || deleted != 0 {
			t.Fatalf("DeleteForever() outside Trash deleted=%d err=%v, want nothing deleted", deleted, err)
		}
		trashed, err := mailboxService.Move(ctx, account.ID, selected, mailbox.FolderTrash)
		if err != nil || len(trashed) != 1 || trashed[0].Folder != mailbox.FolderTrash {
			t.Fatalf("Move() to Trash = %v, %v", trashed, err)
		}
		if deleted, err := mailboxService.DeleteForever(ctx, account.ID, mailbox.MovedIDs(trashed)); err != nil || deleted != 1 {
			t.Fatalf("DeleteForever() in Trash deleted=%d err=%v", deleted, err)
		}
		var messagesLeft int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM messages WHERE id=$1::uuid`, accepted.MessageID).Scan(&messagesLeft); err != nil {
			t.Fatal(err)
		}
		usageAfter, err := mailboxService.StorageUsage(ctx, account.ID)
		if err != nil || messagesLeft != 0 || usageAfter != 0 {
			t.Fatalf("permanent delete messages=%d usage=%d err=%v", messagesLeft, usageAfter, err)
		}
	})

	t.Run("empty trash releases self-send storage exactly once", func(t *testing.T) {
		truncateAll(t, ctx, pool)
		account, _, err := identityService.BootstrapAdmin(ctx, appidentity.CreateAccountInput{
			Username: "selfquota", DisplayName: "Self Quota", Address: "selfquota@example.com",
			Password: "correct horse battery staple", Role: domainidentity.RoleAdmin,
		})
		if err != nil {
			t.Fatal(err)
		}
		parser, err := mailmime.NewParser(25 * 1024 * 1024)
		if err != nil {
			t.Fatal(err)
		}
		builder, err := mailmime.NewBuilder("example.com")
		if err != nil {
			t.Fatal(err)
		}
		repo := mailpostgres.NewSubmissionRepository(pool, "example.com", appstorage.Limits{})
		router, err := routing.NewService(mailpostgres.NewInboundRepository(pool, appstorage.Limits{}), routing.Options{Domain: "example.com"})
		if err != nil {
			t.Fatal(err)
		}
		submitter, err := submission.NewService(repo, repo, router, builder, parser, nil, submission.Options{
			Domain: "example.com", MaxBytes: 25 * 1024 * 1024, MaxRecipients: 100,
		})
		if err != nil {
			t.Fatal(err)
		}
		first, err := submitter.SubmitCompose(ctx, submission.ComposeInput{
			AccountID: account.ID, From: "selfquota@example.com", To: []string{"selfquota@example.com"},
			Subject: "self one", TextBody: "small self-send",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := submitter.SubmitCompose(ctx, submission.ComposeInput{
			AccountID: account.ID, From: "selfquota@example.com", To: []string{"selfquota@example.com"},
			Subject: "self two", TextBody: strings.Repeat("keep-this-message-large ", 200),
		}); err != nil {
			t.Fatal(err)
		}

		mailboxService, err := mailbox.NewService(mailpostgres.NewMailboxRepository(pool))
		if err != nil {
			t.Fatal(err)
		}
		rows, err := pool.Query(ctx, `
			SELECT id::text
			FROM mailbox_messages
			WHERE account_id=$1::uuid AND message_id=$2::uuid
			ORDER BY id
		`, account.ID, first.MessageID)
		if err != nil {
			t.Fatal(err)
		}
		var mailboxIDs []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			mailboxIDs = append(mailboxIDs, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		rows.Close()
		if len(mailboxIDs) != 2 {
			t.Fatalf("self-send mailbox projections=%d, want 2", len(mailboxIDs))
		}
		trashed, err := mailboxService.Move(ctx, account.ID, mailboxIDs, mailbox.FolderTrash)
		if err != nil || len(trashed) != 2 || trashed[0].ID != trashed[1].ID {
			t.Fatalf("Move() of both projections = %v, %v; want both merged into one", trashed, err)
		}
		var trashCopies int
		if err := pool.QueryRow(ctx, `
			SELECT count(*) FROM mailbox_messages
			WHERE account_id=$1::uuid AND message_id=$2::uuid AND folder='trash'
		`, account.ID, first.MessageID).Scan(&trashCopies); err != nil {
			t.Fatal(err)
		}
		if trashCopies != 1 {
			t.Fatalf("merged self-send Trash projections=%d, want 1", trashCopies)
		}
		removed, more, err := mailboxService.EmptyTrash(ctx, account.ID, 500)
		if err != nil || more || removed != 1 {
			t.Fatalf("EmptyTrash() removed=%d more=%v err=%v", removed, more, err)
		}

		used, err := mailboxService.StorageUsage(ctx, account.ID)
		if err != nil {
			t.Fatal(err)
		}
		var expected int64
		if err := pool.QueryRow(ctx, `
			SELECT COALESCE(sum(m.storage_bytes), 0)::bigint
			FROM messages m
			JOIN (
				SELECT DISTINCT message_id
				FROM mailbox_messages
				WHERE account_id=$1::uuid
			) refs ON refs.message_id=m.id
		`, account.ID).Scan(&expected); err != nil {
			t.Fatal(err)
		}
		if expected <= 0 || used != expected {
			t.Fatalf("storage usage after batch delete=%d, referenced-message total=%d", used, expected)
		}
	})

	t.Run("conversations, moves and restores follow the stored thread", func(t *testing.T) {
		truncateAll(t, ctx, pool)
		account, _, err := identityService.BootstrapAdmin(ctx, appidentity.CreateAccountInput{
			Username: "thread", DisplayName: "Thread Reader", Address: "thread@example.com",
			Password: "correct horse battery staple", Role: domainidentity.RoleAdmin,
		})
		if err != nil {
			t.Fatal(err)
		}
		accept := integrationInbound(t, ctx, pool, logger)
		deliver := func(headers, body string) string {
			t.Helper()
			raw := []byte("From: Lena <lena@example.net>\r\nTo: thread@example.com\r\n" + headers + "Content-Type: text/plain; charset=utf-8\r\n\r\n" + body + "\r\n")
			accepted, err := accept(ctx, inbound.AcceptInput{
				Envelope:   inbound.Envelope{Sender: "lena@example.net", Recipients: []string{"thread@example.com"}, RemoteIP: net.ParseIP("203.0.113.10"), HeloName: "sender.example.net"},
				RawMessage: raw,
			})
			if err != nil {
				t.Fatalf("Accept(): %v", err)
			}
			return accepted.MessageID
		}
		rootID := deliver("Subject: Plan\r\nMessage-ID: <root@example.net>\r\n", "first")
		// The reply names only its parent: its thread comes from the parent's row.
		deliver("Subject: Re: Plan\r\nMessage-ID: <reply@example.net>\r\nIn-Reply-To: <root@example.net>\r\n", "second")
		deliver("Subject: Re: Plan\r\nMessage-ID: <third@example.net>\r\nReferences: <root@example.net> <reply@example.net>\r\n", "third")
		deliver("Subject: Unrelated\r\nMessage-ID: <other@example.net>\r\n", "other")

		var keys []string
		rows, err := pool.Query(ctx, `SELECT thread_key FROM messages ORDER BY received_at, id`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var key string
			if err := rows.Scan(&key); err != nil {
				t.Fatal(err)
			}
			keys = append(keys, key)
		}
		rows.Close()
		if strings.Join(keys, " ") != "<root@example.net> <root@example.net> <root@example.net> <other@example.net>" {
			t.Fatalf("thread keys = %q", keys)
		}

		mailboxService, err := mailbox.NewService(mailpostgres.NewMailboxRepository(pool))
		if err != nil {
			t.Fatal(err)
		}
		inbox, err := mailboxService.List(ctx, account.ID, mailbox.ListOptions{Folder: mailbox.FolderInbox, Limit: 50})
		if err != nil || inbox.Total != 4 {
			t.Fatalf("inbox = %+v, %v", inbox, err)
		}
		var root mailbox.MessageSummary
		for _, message := range inbox.Messages {
			if message.MessageID == rootID {
				root = message
			}
		}
		detail, err := mailboxService.Open(ctx, account.ID, root.MailboxID)
		if err != nil {
			t.Fatal(err)
		}
		conversation, err := mailboxService.Conversation(ctx, account.ID, detail)
		if err != nil || len(conversation) != 3 || conversation[0].MessageID != rootID {
			t.Fatalf("conversation = %+v, %v; want three messages, root first", conversation, err)
		}

		archived, err := mailboxService.Move(ctx, account.ID, []string{root.MailboxID}, mailbox.FolderArchive)
		if err != nil || mailbox.CommonFolder(archived) != mailbox.FolderArchive {
			t.Fatalf("Move() to Archive = %+v, %v", archived, err)
		}
		if moved, err := mailboxService.Restore(ctx, account.ID, mailbox.MovedIDs(archived), mailbox.FolderInbox); err != nil || len(moved) != 0 {
			t.Fatalf("Restore() from the wrong folder moved %+v, %v", moved, err)
		}
		undone, err := mailboxService.Restore(ctx, account.ID, mailbox.MovedIDs(archived), mailbox.FolderArchive)
		if err != nil || mailbox.CommonFolder(undone) != mailbox.FolderInbox {
			t.Fatalf("Undo of Archive = %+v, %v", undone, err)
		}

		trashed, err := mailboxService.Move(ctx, account.ID, []string{root.MailboxID}, mailbox.FolderTrash)
		if err != nil || len(trashed) != 1 {
			t.Fatalf("Move() to Trash = %+v, %v", trashed, err)
		}
		reply, err := mailboxService.List(ctx, account.ID, mailbox.ListOptions{Folder: mailbox.FolderInbox, Query: "second", Limit: 5})
		if err != nil || len(reply.Messages) != 1 {
			t.Fatalf("search for the reply = %+v, %v", reply, err)
		}
		replyDetail, err := mailboxService.Open(ctx, account.ID, reply.Messages[0].MailboxID)
		if err != nil {
			t.Fatal(err)
		}
		if conversation, err := mailboxService.Conversation(ctx, account.ID, replyDetail); err != nil || len(conversation) != 2 {
			t.Fatalf("conversation with the root in Trash = %+v, %v; want two", conversation, err)
		}
		var previous string
		if err := pool.QueryRow(ctx, `SELECT previous_folder FROM mailbox_messages WHERE id=$1::uuid`, root.MailboxID).Scan(&previous); err != nil || previous != "inbox" {
			t.Fatalf("previous_folder = %q, %v", previous, err)
		}
		restored, err := mailboxService.Restore(ctx, account.ID, mailbox.MovedIDs(trashed), mailbox.FolderTrash)
		if err != nil || mailbox.CommonFolder(restored) != mailbox.FolderInbox {
			t.Fatalf("Restore() from Trash = %+v, %v", restored, err)
		}
	})

	t.Run("search text is bounded for very long multibyte bodies", func(t *testing.T) {
		truncateAll(t, ctx, pool)
		account, _, err := identityService.BootstrapAdmin(ctx, appidentity.CreateAccountInput{
			Username: "longtext", DisplayName: "Long Text", Address: "longtext@example.com",
			Password: "correct horse battery staple", Role: domainidentity.RoleAdmin,
		})
		if err != nil {
			t.Fatal(err)
		}
		// 150,000 distinct four-character Persian words: over a megabyte of
		// lexemes if the whole body were indexed, which PostgreSQL refuses.
		letters := []rune("ابپتثجچحخدذرزژسشصضطظعغفقکگلمنوهی")
		var body strings.Builder
		body.WriteString("نشانه ")
		for i := range 150000 {
			n := i
			for range 4 {
				body.WriteRune(letters[n%len(letters)])
				n /= len(letters)
			}
			body.WriteByte(' ')
			if i%20 == 19 {
				body.WriteString("\r\n")
			}
		}
		raw := []byte("From: lena@example.net\r\nTo: longtext@example.com\r\nSubject: Long\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body.String() + "\r\n")
		accept := integrationInbound(t, ctx, pool, logger)
		if _, err := accept(ctx, inbound.AcceptInput{
			Envelope:   inbound.Envelope{Sender: "lena@example.net", Recipients: []string{"longtext@example.com"}, RemoteIP: net.ParseIP("203.0.113.10"), HeloName: "sender.example.net"},
			RawMessage: raw,
		}); err != nil {
			t.Fatalf("Accept() of a long multibyte body: %v", err)
		}
		mailboxService, err := mailbox.NewService(mailpostgres.NewMailboxRepository(pool))
		if err != nil {
			t.Fatal(err)
		}
		found, err := mailboxService.List(ctx, account.ID, mailbox.ListOptions{Folder: mailbox.FolderInbox, Query: "نشانه", Limit: 5})
		if err != nil || found.Total != 1 {
			t.Fatalf("search for the first word = %+v, %v", found, err)
		}
	})

	t.Run("preferences and sender names are stored and used", func(t *testing.T) {
		truncateAll(t, ctx, pool)
		account, _, err := identityService.BootstrapAdmin(ctx, appidentity.CreateAccountInput{
			Username: "prefs", DisplayName: "Pref Person", Address: "prefs@example.com",
			Password: "correct horse battery staple", Role: domainidentity.RoleAdmin,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := identityService.UpdatePreferences(ctx, account.ID, appidentity.Preferences{
			DisplayName: "Pref P. Person", TimeZone: "Asia/Tehran", Signature: "Pref\nOperations",
		}); err != nil {
			t.Fatalf("UpdatePreferences(): %v", err)
		}
		stored, err := identityRepo.FindAccountByUsername(ctx, "prefs")
		if err != nil || stored.DisplayName != "Pref P. Person" || stored.TimeZone != "Asia/Tehran" || stored.Signature != "Pref\nOperations" {
			t.Fatalf("stored account = %+v, %v", stored, err)
		}

		submissionRepo := mailpostgres.NewSubmissionRepository(pool, "example.com", appstorage.Limits{})
		senders, err := submissionRepo.ListSenders(ctx, account.ID)
		if err != nil || len(senders) != 1 || senders[0].Name != "Pref P. Person" || senders[0].SenderName != "" {
			t.Fatalf("senders before naming = %+v, %v", senders, err)
		}
		if err := submissionRepo.SetSenderName(ctx, account.ID, "prefs@example.com", "Pref Desk"); err != nil {
			t.Fatal(err)
		}
		sender, err := submissionRepo.AuthorizeSender(ctx, account.ID, "prefs@example.com")
		if err != nil || sender.Name != "Pref Desk" || sender.FromHeader() != `"Pref Desk" <prefs@example.com>` {
			t.Fatalf("AuthorizeSender() = %+v (%s), %v", sender, sender.FromHeader(), err)
		}
		if err := submissionRepo.SetSenderName(ctx, account.ID, "nobody@example.com", "Nobody"); err == nil {
			t.Fatal("SetSenderName() for an address the account cannot send from succeeded")
		}
	})

	t.Run("inbound mailbox quota rejects atomically", func(t *testing.T) {
		truncateAll(t, ctx, pool)
		account, _, err := identityService.BootstrapAdmin(ctx, appidentity.CreateAccountInput{
			Username: "quota", DisplayName: "Quota", Address: "quota@example.com",
			Password: "correct horse battery staple", Role: domainidentity.RoleAdmin,
		})
		if err != nil {
			t.Fatal(err)
		}
		parser, err := mailmime.NewParser(25 * 1024 * 1024)
		if err != nil {
			t.Fatal(err)
		}
		limits := appstorage.Limits{MailboxQuotaBytes: 64, SystemMaxBytes: 1 << 20}
		inboundRepo := mailpostgres.NewInboundRepository(pool, limits)
		recipientRouter, err := routing.NewService(inboundRepo, routing.Options{Domain: "example.com"})
		if err != nil {
			t.Fatal(err)
		}
		policy, err := inboundpolicy.NewService(integrationAuthenticator{}, nil, inboundpolicy.Options{LocalDomain: "example.com", SpamThreshold: 6})
		if err != nil {
			t.Fatal(err)
		}
		service, err := inbound.NewService(recipientRouter, inboundRepo, parser, policy, logger, inbound.Options{Hostname: "mx.example.com", MaxMessageBytes: 25 * 1024 * 1024})
		if err != nil {
			t.Fatal(err)
		}
		raw := []byte("From: sender@example.net\r\nTo: quota@example.com\r\nSubject: quota\r\n\r\nthis message is intentionally larger than sixty four logical bytes\r\n")
		_, err = service.Accept(ctx, inbound.AcceptInput{Envelope: inbound.Envelope{Sender: "sender@example.net", Recipients: []string{"quota@example.com"}, RemoteIP: net.ParseIP("203.0.113.10"), HeloName: "sender.example.net"}, RawMessage: raw})
		if !errors.Is(err, appstorage.ErrMailboxQuotaExceeded) {
			t.Fatalf("Accept() err=%v, want mailbox quota", err)
		}
		var messageCount, mailboxCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM messages`).Scan(&messageCount); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mailbox_messages WHERE account_id=$1::uuid`, account.ID).Scan(&mailboxCount); err != nil {
			t.Fatal(err)
		}
		if messageCount != 0 || mailboxCount != 0 {
			t.Fatalf("quota rejection leaked rows: messages=%d mailbox=%d", messageCount, mailboxCount)
		}
	})
}

type integrationAuthenticator struct{}

func (integrationAuthenticator) Evaluate(context.Context, inboundpolicy.AuthInput) (authentication.Results, error) {
	return authentication.Results{
		SPF:                   authentication.SPF{Result: authentication.ResultPass, Domain: "example.net", Identity: "mailfrom"},
		DKIM:                  authentication.DKIM{Result: authentication.ResultNone},
		DMARC:                 authentication.DMARC{Result: authentication.ResultNone},
		AuthenticationResults: "mail.example.com; spf=pass smtp.mailfrom=example.net; dkim=none; dmarc=none",
	}, nil
}

// integrationInbound builds the inbound path the SMTP listener uses, with
// authentication that always passes, and returns its Accept.
func integrationInbound(t *testing.T, ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger) func(context.Context, inbound.AcceptInput) (inbound.AcceptResult, error) {
	t.Helper()
	parser, err := mailmime.NewParser(25 * 1024 * 1024)
	if err != nil {
		t.Fatal(err)
	}
	repo := mailpostgres.NewInboundRepository(pool, appstorage.Limits{})
	router, err := routing.NewService(repo, routing.Options{Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := inboundpolicy.NewService(integrationAuthenticator{}, nil, inboundpolicy.Options{LocalDomain: "example.com", SpamThreshold: 6})
	if err != nil {
		t.Fatal(err)
	}
	service, err := inbound.NewService(router, repo, parser, policy, logger, inbound.Options{Hostname: "mx.example.com", MaxMessageBytes: 25 * 1024 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	return service.Accept
}

func truncateAll(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	if _, err := pool.Exec(ctx, `
		TRUNCATE mta_sts_policies, mailbox_usage, mail_storage_usage,
		         attachments, message_recipients, mailbox_messages, messages,
		         account_addresses, addresses, accounts CASCADE
	`); err != nil {
		t.Fatalf("truncate tables: %v", err)
	}
}
