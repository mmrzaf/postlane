//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	mailpostgres "postlane/internal/adapters/postgres"
	appauth "postlane/internal/application/auth"
	appidentity "postlane/internal/application/identity"
	"postlane/internal/application/inbound"
	"postlane/internal/application/inboundpolicy"
	"postlane/internal/application/mailbox"
	"postlane/internal/application/routing"
	"postlane/internal/application/submission"
	"postlane/internal/domain/authentication"
	domaindelivery "postlane/internal/domain/delivery"
	domainidentity "postlane/internal/domain/identity"
	"postlane/internal/platform/config"
	"postlane/internal/platform/database"
	mailmime "postlane/internal/platform/mime"
	"postlane/internal/platform/password"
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
		authService, err := appauth.NewService(identityRepo, sessionRepo, hasher, time.Hour)
		if err != nil {
			t.Fatalf("auth.NewService(): %v", err)
		}
		login, err := authService.Login(ctx, account.Username, "correct horse battery staple", "integration-test", "127.0.0.1")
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
		submissionRepo := mailpostgres.NewSubmissionRepository(pool, "example.com")
		recipientRouter, err := routing.NewService(mailpostgres.NewInboundRepository(pool), routing.Options{Domain: "example.com"})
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

		deliveryRepo := mailpostgres.NewDeliveryRepository(pool)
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
		submissionRepo := mailpostgres.NewSubmissionRepository(pool, "example.com")
		recipientRouter, err := routing.NewService(mailpostgres.NewInboundRepository(pool), routing.Options{Domain: "example.com"})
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
		inboundRepo := mailpostgres.NewInboundRepository(pool)
		recipientRouter, err := routing.NewService(inboundRepo, routing.Options{Domain: "example.com"})
		if err != nil {
			t.Fatal(err)
		}
		policy, err := inboundpolicy.NewService(integrationAuthenticator{}, nil, inboundpolicy.Options{
			SpamThreshold: 6, DNSBLScore: 5, SPFFailScore: 2, SPFSoftFailScore: 1, DKIMFailScore: 1, DMARCFailScore: 4,
		})
		if err != nil {
			t.Fatal(err)
		}
		inboundService, err := inbound.NewService(recipientRouter, inboundRepo, parser, policy, logger, inbound.Options{
			MaxMessageBytes: 25 * 1024 * 1024,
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
			"Message-ID: <integration@example.net>\r\n" +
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

func truncateAll(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	if _, err := pool.Exec(ctx, `
		TRUNCATE attachments, message_recipients, mailbox_messages, messages,
		         account_addresses, addresses, accounts CASCADE
	`); err != nil {
		t.Fatalf("truncate tables: %v", err)
	}
}
