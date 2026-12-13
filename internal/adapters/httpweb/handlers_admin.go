package httpweb

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	appauth "postlane/internal/application/auth"
	appdiagnostics "postlane/internal/application/diagnostics"
	appidentity "postlane/internal/application/identity"
	"postlane/internal/application/operations"
	"postlane/internal/domain/addressing"
	domainidentity "postlane/internal/domain/identity"
)

type adminBaseData struct {
	Title       string
	Domain      string
	Username    string
	DisplayName string
	CSRF        string
	Zone        *time.Location
	Section     string
	Flash       string
	Error       string
}

type adminDashboardData struct {
	adminBaseData
	Summary         operations.Summary
	DKIMSelector    string
	CatchAllEnabled bool
	CatchAllAccount string
}

type adminAccountsData struct {
	adminBaseData
	Accounts []domainidentity.Account
}

type adminCredentialsData struct {
	adminBaseData
	Account     string
	Credentials []appauth.AppCredential
	NewToken    string
}

type adminAddressesData struct {
	adminBaseData
	Bindings []domainidentity.AddressBinding
	Accounts []domainidentity.Account
}

type adminQueueData struct {
	adminBaseData
	Jobs   []operations.QueueJob
	Status string
}

type adminQueueDetailData struct {
	adminBaseData
	Detail operations.JobDetail
}

type adminDiagnosticsData struct {
	adminBaseData
	Report appdiagnostics.Report
}

type adminLogsData struct {
	adminBaseData
	Entries []operations.LogEntry
}

func (s *Server) baseWithWriter(w http.ResponseWriter, r *http.Request, title, section string) adminBaseData {
	session := sessionFromContext(r.Context())
	return adminBaseData{
		Title: title, Domain: s.cfg.Domain, Username: session.Account.Username,
		DisplayName: session.Account.DisplayName, CSRF: s.ensureCSRFCookie(w, r), Zone: s.zone(session.Account), Section: section,
		Flash: strings.TrimSpace(r.URL.Query().Get("ok")),
	}
}

func (s *Server) handleAdminDashboard(w http.ResponseWriter, r *http.Request) {
	summary, err := s.operations.Summary(r.Context())
	if err != nil {
		s.adminError(w, r, "load admin dashboard", err)
		return
	}
	s.render(w, http.StatusOK, "admin-dashboard", adminDashboardData{
		adminBaseData: s.baseWithWriter(w, r, "Admin", "dashboard"), Summary: summary,
		DKIMSelector:    s.cfg.DKIMSelector,
		CatchAllEnabled: s.cfg.CatchAllEnabled, CatchAllAccount: s.cfg.CatchAllAccount,
	})
}

func (s *Server) handleAdminAccounts(w http.ResponseWriter, r *http.Request) {
	accounts, err := s.identity.ListAccounts(r.Context())
	if err != nil {
		s.adminError(w, r, "list accounts", err)
		return
	}
	s.render(w, http.StatusOK, "admin-accounts", adminAccountsData{adminBaseData: s.baseWithWriter(w, r, "Accounts", "accounts"), Accounts: accounts})
}

func (s *Server) handleAdminAccountCreate(w http.ResponseWriter, r *http.Request) {
	role := domainidentity.Role(strings.ToLower(strings.TrimSpace(r.Form.Get("role"))))
	if role == "" {
		role = domainidentity.RoleUser
	}
	_, _, err := s.identity.CreateAccount(r.Context(), appidentity.CreateAccountInput{
		Username: r.Form.Get("username"), DisplayName: r.Form.Get("display_name"), Address: r.Form.Get("address"),
		Password: r.Form.Get("password"), Role: role,
	})
	if err != nil {
		s.renderAdminAccountsError(w, r, err)
		return
	}
	s.logger.Info("admin created account", "component", "admin", "actor", sessionFromContext(r.Context()).Account.Username, "target", strings.TrimSpace(r.Form.Get("username")))
	s.metric("admin_actions_total")
	s.adminRedirect(w, r, "/admin/accounts", "Account created")
}

func (s *Server) handleAdminAccountStatus(w http.ResponseWriter, r *http.Request) {
	target := r.PathValue("username")
	session := sessionFromContext(r.Context())
	if strings.EqualFold(target, session.Account.Username) && r.Form.Get("status") == string(domainidentity.StatusDisabled) {
		http.Error(w, "you cannot disable your current administrator account", http.StatusBadRequest)
		return
	}
	status := domainidentity.Status(strings.ToLower(strings.TrimSpace(r.Form.Get("status"))))
	if err := s.identity.SetAccountStatus(r.Context(), target, status); err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.logger.Info("admin changed account status", "component", "admin", "actor", session.Account.Username, "target", target, "status", status)
	s.metric("admin_actions_total")
	s.adminRedirect(w, r, "/admin/accounts", "Account updated")
}

func (s *Server) handleAdminAccountPassword(w http.ResponseWriter, r *http.Request) {
	target := r.PathValue("username")
	if err := s.identity.SetPassword(r.Context(), target, r.Form.Get("password")); err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.logger.Info("admin reset account password", "component", "admin", "actor", sessionFromContext(r.Context()).Account.Username, "target", target)
	s.metric("admin_actions_total")
	if strings.EqualFold(target, sessionFromContext(r.Context()).Account.Username) {
		s.clearSessionCookie(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.adminRedirect(w, r, "/admin/accounts", "Password reset")
}

func (s *Server) handleAdminAddresses(w http.ResponseWriter, r *http.Request) {
	bindings, err := s.identity.ListAddressBindings(r.Context())
	if err != nil {
		s.adminError(w, r, "list addresses", err)
		return
	}
	accounts, err := s.identity.ListAccounts(r.Context())
	if err != nil {
		s.adminError(w, r, "list accounts for addresses", err)
		return
	}
	s.render(w, http.StatusOK, "admin-addresses", adminAddressesData{adminBaseData: s.baseWithWriter(w, r, "Addresses", "addresses"), Bindings: bindings, Accounts: accounts})
}

func (s *Server) handleAdminAddressCreate(w http.ResponseWriter, r *http.Request) {
	address, err := s.identity.CreateAddress(r.Context(), r.Form.Get("address"))
	if err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.adminAudit(r, "created address", r.Form.Get("address"))
	if username := r.Form.Get("username"); username != "" {
		input := appidentity.AssignmentInput{Address: s.identity.FullAddress(address.LocalPart), Username: username, CanReceive: r.Form.Get("receive") == "on", CanSend: r.Form.Get("send") == "on", IsDefaultSender: r.Form.Get("default") == "on"}
		if err := s.identity.AssignAddress(r.Context(), input); err != nil {
			s.adminMutationError(w, r, err)
			return
		}
		s.adminAudit(r, "assigned address", input.Address+" -> "+username)
	}
	s.adminRedirect(w, r, "/admin/addresses", "Address saved")
}

func (s *Server) handleAdminAddressStatus(w http.ResponseWriter, r *http.Request) {
	enabled := r.Form.Get("enabled") == "true"
	if err := s.identity.SetAddressEnabled(r.Context(), r.PathValue("address"), enabled); err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.adminAudit(r, "changed address status", r.PathValue("address"))
	s.adminRedirect(w, r, "/admin/addresses", "Address updated")
}

func (s *Server) handleAdminAddressAssign(w http.ResponseWriter, r *http.Request) {
	input := appidentity.AssignmentInput{Address: r.Form.Get("address"), Username: r.Form.Get("username"), CanReceive: r.Form.Get("receive") == "on", CanSend: r.Form.Get("send") == "on", IsDefaultSender: r.Form.Get("default") == "on"}
	if err := s.identity.AssignAddress(r.Context(), input); err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.adminAudit(r, "assigned address", input.Address+" -> "+input.Username)
	s.adminRedirect(w, r, "/admin/addresses", "Assignment saved")
}

func (s *Server) handleAdminAddressUnassign(w http.ResponseWriter, r *http.Request) {
	if err := s.identity.UnassignAddress(r.Context(), r.PathValue("address"), r.Form.Get("username")); err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.adminAudit(r, "unassigned address", r.PathValue("address"))
	s.adminRedirect(w, r, "/admin/addresses", "Assignment removed")
}

func (s *Server) handleAdminAddressDelete(w http.ResponseWriter, r *http.Request) {
	force := r.Form.Get("force") == "true"
	if err := s.identity.DeleteAddress(r.Context(), r.PathValue("address"), force); err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.adminAudit(r, "deleted address", r.PathValue("address"))
	s.adminRedirect(w, r, "/admin/addresses", "Address deleted")
}

func (s *Server) handleAdminQueue(w http.ResponseWriter, r *http.Request) {
	status := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	jobs, err := s.operations.ListQueue(r.Context(), operations.QueueFilter{Status: status, Limit: 200})
	if err != nil {
		s.adminError(w, r, "list delivery queue", err)
		return
	}
	s.render(w, http.StatusOK, "admin-queue", adminQueueData{adminBaseData: s.baseWithWriter(w, r, "Delivery queue", "queue"), Jobs: jobs, Status: status})
}

func (s *Server) handleAdminQueueDetail(w http.ResponseWriter, r *http.Request) {
	detail, err := s.operations.QueueJob(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, operations.ErrJobNotFound) {
			http.NotFound(w, r)
			return
		}
		s.adminError(w, r, "load delivery job", err)
		return
	}
	s.render(w, http.StatusOK, "admin-queue-detail", adminQueueDetailData{adminBaseData: s.baseWithWriter(w, r, "Delivery job", "queue"), Detail: detail})
}

func (s *Server) handleAdminQueueRetry(w http.ResponseWriter, r *http.Request) {
	if err := s.operations.RetryQueueJob(r.Context(), r.PathValue("id")); err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.adminAudit(r, "retried delivery job", r.PathValue("id"))
	s.adminRedirect(w, r, "/admin/queue/"+url.PathEscape(r.PathValue("id")), "Retry queued")
}

func (s *Server) handleAdminDiagnostics(w http.ResponseWriter, r *http.Request) {
	report := s.diagnostics.Run(r.Context())
	s.render(w, http.StatusOK, "admin-diagnostics", adminDiagnosticsData{adminBaseData: s.baseWithWriter(w, r, "Diagnostics", "diagnostics"), Report: report})
}

func (s *Server) handleAdminLogs(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "admin-logs", adminLogsData{adminBaseData: s.baseWithWriter(w, r, "Recent logs", "logs"), Entries: s.operations.RecentLogs(250)})
}

func (s *Server) adminAudit(r *http.Request, action, target string) {
	s.logger.Info(action, "component", "admin", "actor", sessionFromContext(r.Context()).Account.Username, "target", strings.TrimSpace(target))
	s.metric("admin_actions_total")
}

func (s *Server) adminRedirect(w http.ResponseWriter, r *http.Request, path, message string) {
	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	http.Redirect(w, r, path+separator+"ok="+url.QueryEscape(message), http.StatusSeeOther)
}

func (s *Server) adminError(w http.ResponseWriter, r *http.Request, operation string, err error) {
	s.logger.Error(operation, "component", "admin", "error", err)
	http.Error(w, "internal server error", http.StatusInternalServerError)
}
func (s *Server) adminMutationError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, appidentity.ErrPasswordCapacity):
		w.Header().Set("Retry-After", "5")
		http.Error(w, "password hashing is temporarily busy; try again in a few seconds", http.StatusServiceUnavailable)
	case errors.Is(err, domainidentity.ErrAccountNotFound), errors.Is(err, domainidentity.ErrAddressNotFound), errors.Is(err, operations.ErrJobNotFound):
		http.NotFound(w, r)
	case errors.Is(err, operations.ErrJobBusy), errors.Is(err, operations.ErrJobNotRetryable), errors.Is(err, domainidentity.ErrAddressInUse):
		http.Error(w, err.Error(), http.StatusConflict)
	case isAdminValidationError(err):
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		s.adminError(w, r, "admin mutation failed", err)
	}
}

func isAdminValidationError(err error) bool {
	return errors.Is(err, domainidentity.ErrUsernameConflict) ||
		errors.Is(err, domainidentity.ErrAddressConflict) ||
		errors.Is(err, domainidentity.ErrInvalidPassword) ||
		errors.Is(err, domainidentity.ErrInvalidDisplayName) ||
		errors.Is(err, domainidentity.ErrInvalidRole) ||
		errors.Is(err, domainidentity.ErrInvalidAssignment) ||
		errors.Is(err, domainidentity.ErrAssignmentNotFound) ||
		errors.Is(err, addressing.ErrInvalidDomain) ||
		errors.Is(err, addressing.ErrInvalidLocalPart) ||
		errors.Is(err, addressing.ErrInvalidUsername)
}

func (s *Server) renderAdminAccountsError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, appidentity.ErrPasswordCapacity) {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "password hashing is temporarily busy; try again in a few seconds", http.StatusServiceUnavailable)
		return
	}
	if !isAdminValidationError(err) {
		s.adminError(w, r, "create account", err)
		return
	}
	accounts, listErr := s.identity.ListAccounts(r.Context())
	if listErr != nil {
		s.adminError(w, r, "reload accounts after validation error", listErr)
		return
	}
	base := s.baseWithWriter(w, r, "Accounts", "accounts")
	base.Error = err.Error()
	s.render(w, http.StatusBadRequest, "admin-accounts", adminAccountsData{adminBaseData: base, Accounts: accounts})
}

func (s *Server) handleAdminApplicationCreate(w http.ResponseWriter, r *http.Request) {
	var ttl time.Duration
	if raw := strings.TrimSpace(r.Form.Get("message_ttl")); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			http.Error(w, "message lifetime must be a duration such as 10m or 2h", http.StatusBadRequest)
			return
		}
		ttl = parsed
	}
	username := r.Form.Get("username")
	display := strings.TrimSpace(r.Form.Get("display_name"))
	if display == "" {
		display = strings.TrimSpace(username)
	}
	account, _, err := s.identity.CreateApplicationAccount(r.Context(), appidentity.CreateApplicationInput{
		Username: username, DisplayName: display, Address: r.Form.Get("address"), MessageTTL: ttl,
	})
	if err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.adminAudit(r, "created application account", account.Username)
	s.adminRedirect(w, r, "/admin/accounts/"+url.PathEscape(account.Username)+"/credentials", "Application account created. Create a credential for it below.")
}

func (s *Server) renderAdminCredentials(w http.ResponseWriter, r *http.Request, username, newToken string) {
	credentials, err := s.auth.ListAppCredentials(r.Context(), username)
	if err != nil {
		s.adminCredentialError(w, r, err)
		return
	}
	s.render(w, http.StatusOK, "admin-credentials", adminCredentialsData{adminBaseData: s.baseWithWriter(w, r, "Credentials", "accounts"), Account: username, Credentials: credentials, NewToken: newToken})
}

func (s *Server) handleAdminCredentials(w http.ResponseWriter, r *http.Request) {
	s.renderAdminCredentials(w, r, r.PathValue("username"), "")
}

func (s *Server) handleAdminCredentialCreate(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	created, err := s.auth.CreateAppCredential(r.Context(), username, r.Form.Get("label"))
	if err != nil {
		s.adminCredentialError(w, r, err)
		return
	}
	s.adminAudit(r, "created application credential", username+" "+created.KeyID)
	s.renderAdminCredentials(w, r, username, created.Token)
}

func (s *Server) handleAdminCredentialRevoke(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	if err := s.auth.RevokeAppCredential(r.Context(), username, r.PathValue("key")); err != nil {
		s.adminCredentialError(w, r, err)
		return
	}
	s.adminAudit(r, "revoked application credential", username+" "+r.PathValue("key"))
	s.adminRedirect(w, r, "/admin/accounts/"+url.PathEscape(username)+"/credentials", "Credential revoked")
}

func (s *Server) adminCredentialError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, appauth.ErrAppCredentialNotFound), errors.Is(err, appauth.ErrNotApplicationAccount), errors.Is(err, domainidentity.ErrAccountNotFound):
		http.NotFound(w, r)
	default:
		s.adminMutationError(w, r, err)
	}
}
