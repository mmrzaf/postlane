package httpweb

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"postlane/internal/application/abuse"
	appauth "postlane/internal/application/auth"
	appdelivery "postlane/internal/application/delivery"
	appdiagnostics "postlane/internal/application/diagnostics"
	appidentity "postlane/internal/application/identity"
	"postlane/internal/application/mailbox"
	"postlane/internal/application/mfa"
	"postlane/internal/application/operations"
	"postlane/internal/application/submission"
)

//go:embed web/templates/*.html web/static/*
var webFiles embed.FS

type Config struct {
	ListenAddress     string
	PublicOrigin      string
	Domain            string
	TrustedProxyCIDRs []netip.Prefix
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	TransferTimeout   time.Duration
	IdleTimeout       time.Duration
	MaxMessageBytes   int64
	MaxHeaderBytes    int
	MetricsToken      string
	Hostname          string
	DKIMSelector      string
	CatchAllEnabled   bool
	CatchAllAccount   string
	MailboxQuotaBytes int64
	// SystemStorageBytes is the limit on all mail together; zero means none.
	SystemStorageBytes int64
	Brand              Brand
	AdminMFAOptional   bool
	// DefaultZone is where times are shown for accounts without a time zone.
	DefaultZone *time.Location
}

type Counter interface{ Inc(string) }

type Dependencies struct {
	Auth        *appauth.Service
	Mailbox     *mailbox.Service
	Submission  *submission.Service
	Identity    *appidentity.Service
	MFA         *mfa.Service
	Operations  *operations.Service
	Diagnostics *appdiagnostics.Service
	Credentials *abuse.CredentialGate
	Statuses    *appdelivery.StatusService
	Metrics     Counter
	Logger      *slog.Logger
}

type Server struct {
	cfg         Config
	auth        *appauth.Service
	mailbox     *mailbox.Service
	submission  *submission.Service
	identity    *appidentity.Service
	mfa         *mfa.Service
	operations  *operations.Service
	diagnostics *appdiagnostics.Service
	credentials *abuse.CredentialGate
	statuses    *appdelivery.StatusService
	apiFailures *abuse.CredentialGate
	apiRate     *abuse.KeyRateGate
	metrics     Counter
	logger      *slog.Logger
	templates   *template.Template
	static      http.Handler
	brand       brandAssets
	zones       zoneCache
}

func NewServer(cfg Config, deps Dependencies) (*Server, error) {
	if strings.TrimSpace(cfg.ListenAddress) == "" {
		return nil, errors.New("http listen address is required")
	}
	if strings.TrimSpace(cfg.PublicOrigin) == "" {
		return nil, errors.New("http public origin is required")
	}
	origin, err := url.Parse(cfg.PublicOrigin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || (origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" || origin.Fragment != "" {
		return nil, errors.New("http public origin must be an https origin without credentials, path, query, or fragment")
	}
	cfg.PublicOrigin = strings.TrimRight(origin.String(), "/")
	if strings.TrimSpace(cfg.Domain) == "" {
		return nil, errors.New("mail domain is required")
	}
	if deps.Auth == nil || deps.Mailbox == nil || deps.Submission == nil || deps.Identity == nil || deps.MFA == nil || deps.Operations == nil || deps.Diagnostics == nil || deps.Credentials == nil || deps.Statuses == nil || deps.Metrics == nil || deps.Logger == nil {
		return nil, errors.New("http dependencies are required")
	}
	if cfg.MaxMessageBytes < 1024 {
		return nil, errors.New("http max message bytes must be at least 1024")
	}
	if cfg.DefaultZone == nil {
		return nil, errors.New("http default time zone is required")
	}
	if cfg.MaxHeaderBytes == 0 {
		cfg.MaxHeaderBytes = 64 * 1024
	}
	if cfg.MaxHeaderBytes < 8*1024 || cfg.MaxHeaderBytes > 1024*1024 {
		return nil, errors.New("http max header bytes must be between 8 KiB and 1 MiB")
	}

	if strings.TrimSpace(cfg.Brand.Name) == "" || cfg.Brand.Accent == "" || cfg.Brand.AccentForeground == "" || cfg.Brand.DarkAccent == "" || cfg.Brand.DarkAccentForeground == "" {
		return nil, errors.New("http brand name and accent are required")
	}
	appCSS, err := webFiles.ReadFile("web/static/app.css")
	if err != nil {
		return nil, fmt.Errorf("read app stylesheet: %w", err)
	}
	defaultFavicon, err := webFiles.ReadFile("web/static/favicon.svg")
	if err != nil {
		return nil, fmt.Errorf("read default favicon: %w", err)
	}
	brand := newBrandAssets(cfg.Brand, appCSS, defaultFavicon)

	templates, err := template.New("webmail").Funcs(template.FuncMap{
		"brand":         func() brandView { return brand.view },
		"senderName":    senderName,
		"senderAddress": senderAddress,
		"avatarInitial": avatarInitial,
		"avatarTone":    avatarTone,
		"clientName":    clientName,
		"shortTime":     func(v time.Time, zone *time.Location) string { return shortTimeAt(time.Now(), v, zone) },
		"formatTime":    func(v time.Time, zone *time.Location) string { return v.In(zone).Format("02 Jan 2006 15:04") },
		"isoTime":       func(v time.Time) string { return v.UTC().Format(time.RFC3339) },
		"messageText":   messageText,
		"fileKind":      attachmentKind,
		"hasThumbnail":  hasThumbnail,
		"fileLabel":     fileLabel,
		"longTime":      func(v time.Time, zone *time.Location) string { return longTimeAt(time.Now(), v, zone) },
		"view":          func(v string) mailbox.View { return mailbox.View(v) },
		"row":           newRowView,
		"actions":       newMessageActions,
		"share":         newShare,
		"boxes":         newAccessBoxes,
		"add64": func(values ...int64) int64 {
			var sum int64
			for _, v := range values {
				sum += v
			}
			return sum
		},
		"addresseeSummary": addresseeSummary,
		"now":              func() int64 { return time.Now().UnixMilli() },
		"clock":            func(v time.Time, zone *time.Location) string { return v.In(zone).Format("15:04") },
		"deliveryLabel":    deliveryLabel,
		"formatBytes":      formatBytes,
		"seconds":          func(v float64) time.Duration { return time.Duration(v * float64(time.Second)) },
		"initial": func(value string) string {
			value = strings.TrimSpace(value)
			if value == "" {
				return "U"
			}
			for _, r := range value {
				return strings.ToUpper(string(r))
			}
			return "U"
		},
		"count":          func(v mailbox.FolderCounts, folder string) int { return v[mailbox.Folder(folder)] },
		"add":            func(a, b int) int { return a + b },
		"badgeCount":     badgeCount,
		"slice":          func(values ...string) []string { return values },
		"formatDuration": formatDuration,
		"jobLabel":       jobLabel,
		"attemptOutcome": attemptOutcome,
		"percentOf":      percentOf,
		"statusClass": func(v any) string {
			value := strings.ToLower(strings.TrimSpace(fmt.Sprint(v)))
			switch value {
			case "pass", "active", "enabled", "delivered", "info", "delivered_locally", "remotely_accepted":
				return "good"
			case "warn", "deferred", "processing", "pending", "queued", "attempting":
				return "warn"
			case "fail", "failed", "disabled", "spam", "error", "expired":
				return "bad"
			default:
				return "neutral"
			}
		},
		"folderTitle":   folderTitle,
		"viewTitle":     viewTitle,
		"senderVerdict": senderVerdict,
		"checkResult":   checkResult,
	}).ParseFS(webFiles, "web/templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse web templates: %w", err)
	}
	staticFS, err := fs.Sub(webFiles, "web/static")
	if err != nil {
		return nil, fmt.Errorf("open static assets: %w", err)
	}

	// Status-API limiters are independent of the sign-in gate (see authenticateAPI).
	apiFailures, err := abuse.NewCredentialGate(abuse.CredentialOptions{
		SourceAttemptRate: 6000, SourceAttemptWindow: time.Minute,
		AttemptRate: 6000, AttemptWindow: time.Minute,
		FailureLimit: 20, FailureWindow: 5 * time.Minute, BlockDuration: 5 * time.Minute,
	})
	if err != nil {
		return nil, fmt.Errorf("create api failure gate: %w", err)
	}
	apiRate, err := abuse.NewKeyRateGate(1200, time.Minute)
	if err != nil {
		return nil, fmt.Errorf("create api rate gate: %w", err)
	}

	return &Server{
		apiFailures: apiFailures, apiRate: apiRate,
		cfg: cfg, auth: deps.Auth, mailbox: deps.Mailbox, submission: deps.Submission,
		identity: deps.Identity, mfa: deps.MFA, operations: deps.Operations, diagnostics: deps.Diagnostics,
		credentials: deps.Credentials, statuses: deps.Statuses, metrics: deps.Metrics, logger: deps.Logger,
		templates: templates, static: http.FileServer(http.FS(staticFS)), brand: brand,
	}, nil
}

func (s *Server) Run(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.cfg.ListenAddress)
	if err != nil {
		return fmt.Errorf("listen http %s: %w", s.cfg.ListenAddress, err)
	}

	server := &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: s.cfg.ReadHeaderTimeout,
		ReadTimeout:       s.cfg.ReadTimeout,
		WriteTimeout:      s.cfg.WriteTimeout,
		IdleTimeout:       s.cfg.IdleTimeout,
		MaxHeaderBytes:    s.cfg.MaxHeaderBytes,
	}

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	s.logger.Info("webmail listening", "address", listener.Addr().String())
	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	if ctx.Err() != nil {
		<-shutdownDone
	}
	if err != nil {
		return fmt.Errorf("serve webmail: %w", err)
	}
	return nil
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /assets/app.css", http.StripPrefix("/assets/", s.static))
	mux.HandleFunc("GET /assets/"+brandCSSName, s.handleThemeCSS)
	mux.HandleFunc("GET "+fontPath+"{name}", s.handleFont)
	mux.HandleFunc("GET "+brandFaviconPath, s.brandImage(s.brand.favicon))
	mux.HandleFunc("GET /favicon.ico", s.brandImage(s.brand.favicon))
	if s.brand.logo != nil {
		mux.HandleFunc("GET "+brandLogoPath, s.brandImage(s.brand.logo))
	}
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("GET /api/v1/messages/{trace}", s.handleAPIMessageStatus)
	mux.HandleFunc("GET /api/v1/messages", s.handleAPIMessageLookup)
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.Handle("POST /login", s.csrf(http.HandlerFunc(s.handleLogin)))

	mux.Handle("GET /", s.requireSession(http.HandlerFunc(s.handleRoot)))
	mux.Handle("POST /logout", s.requireSession(s.csrf(http.HandlerFunc(s.handleLogout))))
	mux.Handle("GET /compose", s.requireSession(http.HandlerFunc(s.handleComposePage)))
	mux.Handle("POST /compose", s.requireSession(s.csrf(http.HandlerFunc(s.handleComposeSubmit))))
	mux.Handle("GET "+pulsePath, s.requireSession(http.HandlerFunc(s.handlePulse)))
	mux.Handle("GET /mail/{view}", s.requireSession(http.HandlerFunc(s.handleMailbox)))
	mux.Handle("GET /messages/{id}", s.requireSession(http.HandlerFunc(s.handleMessage)))
	mux.Handle("GET /messages/{id}/html", s.requireSession(http.HandlerFunc(s.handleMessageHTML)))
	mux.Handle("GET /messages/{id}/original", s.requireSession(http.HandlerFunc(s.handleOriginal)))
	mux.Handle("GET /messages/{id}/original.eml", s.requireSession(http.HandlerFunc(s.handleOriginalDownload)))
	mux.Handle("GET /attachments/{id}", s.requireSession(http.HandlerFunc(s.handleAttachment)))
	mux.Handle("POST /messages/{id}/reply", s.requireSession(s.csrf(http.HandlerFunc(s.handleReply))))
	mux.Handle("POST /messages/{id}/star", s.requireSession(s.csrf(http.HandlerFunc(s.handleSetStar))))
	mux.Handle("POST /mail/batch", s.requireSession(s.csrf(http.HandlerFunc(s.handleBatch))))
	mux.Handle("GET /mail/trash/empty", s.requireSession(http.HandlerFunc(s.handleEmptyTrashConfirm)))
	mux.Handle("POST /mail/trash/empty", s.requireSession(s.csrf(http.HandlerFunc(s.handleEmptyTrash))))
	mux.Handle("GET /settings", s.requireSession(http.HandlerFunc(s.handleSettings)))
	mux.Handle("GET /settings/security", s.requireSession(http.HandlerFunc(s.handleSettings)))
	mux.Handle("POST /settings/profile", s.requireSession(s.csrf(http.HandlerFunc(s.handleProfile))))
	mux.Handle("POST /settings/password", s.requireSession(s.csrf(http.HandlerFunc(s.handleChangePassword))))
	mux.Handle("POST /settings/mfa/setup", s.requireSession(s.csrf(http.HandlerFunc(s.handleMFASetup))))
	mux.Handle("POST /settings/mfa/confirm", s.requireSession(s.csrf(http.HandlerFunc(s.handleMFAConfirm))))
	mux.Handle("POST /settings/mfa/recovery", s.requireSession(s.csrf(http.HandlerFunc(s.handleMFARecoveryRegenerate))))
	mux.Handle("POST /settings/mfa/disable", s.requireSession(s.csrf(http.HandlerFunc(s.handleMFADisable))))
	mux.Handle("POST /settings/sessions/revoke-all", s.requireSession(s.csrf(http.HandlerFunc(s.handleRevokeAllSessions))))
	mux.Handle("POST /settings/sessions/{id}/revoke", s.requireSession(s.csrf(http.HandlerFunc(s.handleRevokeSession))))

	adminGET := func(handler http.HandlerFunc) http.Handler { return s.requireSession(s.requireAdmin(handler)) }
	adminPOST := func(handler http.HandlerFunc) http.Handler { return s.requireSession(s.requireAdmin(s.csrf(handler))) }
	mux.Handle("GET /admin", adminGET(s.handleAdminDashboard))
	mux.Handle("GET /admin/accounts", adminGET(s.handleAdminAccounts))
	mux.Handle("POST /admin/accounts", adminPOST(s.handleAdminAccountCreate))
	mux.Handle("POST /admin/accounts/{username}/status", adminPOST(s.handleAdminAccountStatus))
	mux.Handle("POST /admin/accounts/{username}/password", adminPOST(s.handleAdminAccountPassword))
	mux.Handle("POST /admin/application-accounts", adminPOST(s.handleAdminApplicationCreate))
	mux.Handle("GET /admin/accounts/{username}/credentials", adminGET(s.handleAdminCredentials))
	mux.Handle("POST /admin/accounts/{username}/credentials", adminPOST(s.handleAdminCredentialCreate))
	mux.Handle("POST /admin/accounts/{username}/credentials/{key}/revoke", adminPOST(s.handleAdminCredentialRevoke))
	mux.Handle("GET /admin/addresses", adminGET(s.handleAdminAddresses))
	mux.Handle("POST /admin/addresses", adminPOST(s.handleAdminAddressCreate))
	mux.Handle("POST /admin/addresses/{address}/status", adminPOST(s.handleAdminAddressStatus))
	mux.Handle("POST /admin/address-assign", adminPOST(s.handleAdminAddressAssign))
	mux.Handle("POST /admin/addresses/{address}/unassign", adminPOST(s.handleAdminAddressUnassign))
	mux.Handle("POST /admin/addresses/{address}/delete", adminPOST(s.handleAdminAddressDelete))
	mux.Handle("GET /admin/queue", adminGET(s.handleAdminQueue))
	mux.Handle("GET /admin/queue/{id}", adminGET(s.handleAdminQueueDetail))
	mux.Handle("POST /admin/queue/{id}/retry", adminPOST(s.handleAdminQueueRetry))
	mux.Handle("GET /admin/diagnostics", adminGET(s.handleAdminDiagnostics))
	mux.Handle("GET /admin/logs", adminGET(s.handleAdminLogs))

	return s.instrument(s.recoverer(s.securityHeaders(mux)))
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for value := n / unit; value >= unit && exp < 3; value /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGT"[exp])
}
