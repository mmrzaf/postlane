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
	IsAdmin     bool
	CSRF        string
	Zone        *time.Location
	Section     string
	Flash       string
	Error       string
}

type adminDashboardData struct {
	adminBaseData
	Summary         operations.Summary
	Notices         []notice
	StorageLimit    int64
	DKIMSelector    string
	CatchAllEnabled bool
	CatchAllAccount string
}

type adminAccountsData struct {
	adminBaseData
	Accounts []accountRow
	Form     submittedForm
}

type adminCredentialsData struct {
	adminBaseData
	Account     string
	Credentials []appauth.AppCredential
	NewToken    string
}

type adminAddressesData struct {
	adminBaseData
	Addresses []addressRow
	Accounts  []accountRow
	Form      submittedForm
}

type adminQueueData struct {
	adminBaseData
	Jobs   []operations.QueueJob
	Status string
	Tabs   []queueTab
}

type adminQueueDetailData struct {
	adminBaseData
	Detail operations.JobDetail
}

type adminDiagnosticsData struct {
	adminBaseData
	Report           appdiagnostics.Report
	Pass, Warn, Fail int
}

type adminLogsData struct {
	adminBaseData
	Entries  []operations.LogEntry
	Problems bool
}

func (s *Server) adminBase(r *http.Request, title, section string) adminBaseData {
	session := sessionFromContext(r.Context())
	return adminBaseData{
		Title: title, Domain: s.cfg.Domain, Username: session.Account.Username,
		DisplayName: session.Account.DisplayName, IsAdmin: true, CSRF: csrfFromContext(r.Context()), Zone: s.zone(session.Account), Section: section,
		Flash: adminNotices[r.URL.Query().Get("done")],
	}
}

func (s *Server) handleAdminDashboard(w http.ResponseWriter, r *http.Request) {
	summary, err := s.operations.Summary(r.Context())
	if err != nil {
		s.adminError(w, r, "load admin dashboard", err)
		return
	}
	s.render(w, http.StatusOK, "admin-dashboard", adminDashboardData{
		adminBaseData: s.adminBase(r, "Admin", "dashboard"), Summary: summary,
		Notices: overviewNotices(summary, s.cfg.SystemStorageBytes), StorageLimit: s.cfg.SystemStorageBytes,
		DKIMSelector:    s.cfg.DKIMSelector,
		CatchAllEnabled: s.cfg.CatchAllEnabled, CatchAllAccount: s.cfg.CatchAllAccount,
	})
}

func (s *Server) handleAdminAccounts(w http.ResponseWriter, r *http.Request) {
	s.renderAdminAccounts(w, r, http.StatusOK, "", submittedForm{})
}

func (s *Server) renderAdminAccounts(w http.ResponseWriter, r *http.Request, status int, problem string, form submittedForm) {
	accounts, bindings, err := s.directory(r)
	if err != nil {
		s.adminError(w, r, "list accounts", err)
		return
	}
	base := s.adminBase(r, "Accounts", "accounts")
	base.Error = problem
	s.render(w, status, "admin-accounts", adminAccountsData{adminBaseData: base, Accounts: accountRows(accounts, bindings), Form: form})
}

// directory lists every account and who uses which address.
func (s *Server) directory(r *http.Request) ([]domainidentity.Account, []domainidentity.AddressBinding, error) {
	accounts, err := s.identity.ListAccounts(r.Context())
	if err != nil {
		return nil, nil, err
	}
	bindings, err := s.identity.ListAddressBindings(r.Context())
	return accounts, bindings, err
}

// refuseAdminForm shows the page again with the form as it was sent, when what
// was typed is the reason.
func (s *Server) refuseAdminForm(w http.ResponseWriter, r *http.Request, err error, form string, render func(http.ResponseWriter, *http.Request, int, string, submittedForm)) {
	if !isAdminValidationError(err) {
		s.adminMutationError(w, r, err)
		return
	}
	render(w, r, http.StatusBadRequest, sentence(err), submitted(r, form))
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
		s.refuseAdminForm(w, r, err, "person", s.renderAdminAccounts)
		return
	}
	s.logger.Info("admin created account", "component", "admin", "actor", sessionFromContext(r.Context()).Account.Username, "target", strings.TrimSpace(r.Form.Get("username")))
	s.metric("admin_actions_total")
	s.adminRedirect(w, r, "/admin/accounts", "account-created")
}

func (s *Server) handleAdminAccountStatus(w http.ResponseWriter, r *http.Request) {
	target := r.PathValue("username")
	session := sessionFromContext(r.Context())
	if strings.EqualFold(target, session.Account.Username) && r.Form.Get("status") == string(domainidentity.StatusDisabled) {
		s.errorPage(w, r, http.StatusBadRequest, "You cannot disable the account you are signed in with.")
		return
	}
	status := domainidentity.Status(strings.ToLower(strings.TrimSpace(r.Form.Get("status"))))
	if err := s.identity.SetAccountStatus(r.Context(), target, status); err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.logger.Info("admin changed account status", "component", "admin", "actor", session.Account.Username, "target", target, "status", status)
	s.metric("admin_actions_total")
	s.adminRedirect(w, r, "/admin/accounts", "account-updated")
}

func (s *Server) handleAdminAccountPassword(w http.ResponseWriter, r *http.Request) {
	target, actor := r.PathValue("username"), sessionFromContext(r.Context()).Account.Username
	if strings.EqualFold(target, actor) {
		// Settings asks for the current password. A way around that here would
		// let whoever finds an open administrator session take the account.
		s.errorPage(w, r, http.StatusBadRequest, "Change your own password in Settings, which asks for the current one.")
		return
	}
	if err := s.identity.SetPassword(r.Context(), target, r.Form.Get("password")); err != nil {
		s.refuseAdminForm(w, r, err, "", s.renderAdminAccounts)
		return
	}
	s.logger.Info("admin reset account password", "component", "admin", "actor", actor, "target", target)
	s.metric("admin_actions_total")
	s.adminRedirect(w, r, "/admin/accounts", "password-reset")
}

func (s *Server) handleAdminAddresses(w http.ResponseWriter, r *http.Request) {
	s.renderAdminAddresses(w, r, http.StatusOK, "", submittedForm{})
}

func (s *Server) renderAdminAddresses(w http.ResponseWriter, r *http.Request, status int, problem string, form submittedForm) {
	accounts, bindings, err := s.directory(r)
	if err != nil {
		s.adminError(w, r, "list addresses", err)
		return
	}
	base := s.adminBase(r, "Addresses", "addresses")
	base.Error = problem
	s.render(w, status, "admin-addresses", adminAddressesData{
		adminBaseData: base, Addresses: addressRows(bindings), Accounts: accountRows(accounts, bindings), Form: form,
	})
}

func (s *Server) handleAdminAddressCreate(w http.ResponseWriter, r *http.Request) {
	address, err := s.identity.CreateAddress(r.Context(), r.Form.Get("address"))
	if err != nil {
		s.refuseAdminForm(w, r, err, "address", s.renderAdminAddresses)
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
	s.adminRedirect(w, r, "/admin/addresses", "address-saved")
}

func (s *Server) handleAdminAddressStatus(w http.ResponseWriter, r *http.Request) {
	enabled := r.Form.Get("enabled") == "true"
	if err := s.identity.SetAddressEnabled(r.Context(), r.PathValue("address"), enabled); err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.adminAudit(r, "changed address status", r.PathValue("address"))
	s.adminRedirect(w, r, "/admin/addresses", "address-updated")
}

func (s *Server) handleAdminAddressAssign(w http.ResponseWriter, r *http.Request) {
	input := appidentity.AssignmentInput{Address: r.Form.Get("address"), Username: r.Form.Get("username"), CanReceive: r.Form.Get("receive") == "on", CanSend: r.Form.Get("send") == "on", IsDefaultSender: r.Form.Get("default") == "on"}
	if err := s.identity.AssignAddress(r.Context(), input); err != nil {
		s.refuseAdminForm(w, r, err, "access", s.renderAdminAddresses)
		return
	}
	s.adminAudit(r, "assigned address", input.Address+" -> "+input.Username)
	s.adminRedirect(w, r, "/admin/addresses", "assignment-saved")
}

func (s *Server) handleAdminAddressUnassign(w http.ResponseWriter, r *http.Request) {
	if err := s.identity.UnassignAddress(r.Context(), r.PathValue("address"), r.Form.Get("username")); err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.adminAudit(r, "unassigned address", r.PathValue("address"))
	s.adminRedirect(w, r, "/admin/addresses", "assignment-removed")
}

func (s *Server) handleAdminAddressDelete(w http.ResponseWriter, r *http.Request) {
	force := r.Form.Get("force") == "true"
	if err := s.identity.DeleteAddress(r.Context(), r.PathValue("address"), force); err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.adminAudit(r, "deleted address", r.PathValue("address"))
	s.adminRedirect(w, r, "/admin/addresses", "address-deleted")
}

func (s *Server) handleAdminQueue(w http.ResponseWriter, r *http.Request) {
	status := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	jobs, err := s.operations.ListQueue(r.Context(), operations.QueueFilter{Status: status, Limit: 200})
	if errors.Is(err, operations.ErrInvalidStatus) {
		s.errorPage(w, r, http.StatusBadRequest, sentence(err))
		return
	}
	if err != nil {
		s.adminError(w, r, "list delivery queue", err)
		return
	}
	summary, err := s.operations.Summary(r.Context())
	if err != nil {
		s.adminError(w, r, "count delivery queue", err)
		return
	}
	s.render(w, http.StatusOK, "admin-queue", adminQueueData{adminBaseData: s.adminBase(r, "Delivery queue", "queue"), Jobs: jobs, Status: status, Tabs: queueTabs(summary)})
}

func (s *Server) handleAdminQueueDetail(w http.ResponseWriter, r *http.Request) {
	detail, err := s.operations.QueueJob(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, operations.ErrJobNotFound) {
			s.errorPage(w, r, http.StatusNotFound, "")
			return
		}
		s.adminError(w, r, "load delivery job", err)
		return
	}
	s.render(w, http.StatusOK, "admin-queue-detail", adminQueueDetailData{adminBaseData: s.adminBase(r, "Delivery job", "queue"), Detail: detail})
}

func (s *Server) handleAdminQueueRetry(w http.ResponseWriter, r *http.Request) {
	if err := s.operations.RetryQueueJob(r.Context(), r.PathValue("id")); err != nil {
		s.adminMutationError(w, r, err)
		return
	}
	s.adminAudit(r, "retried delivery job", r.PathValue("id"))
	s.adminRedirect(w, r, "/admin/queue/"+url.PathEscape(r.PathValue("id")), "retry-queued")
}

func (s *Server) handleAdminDiagnostics(w http.ResponseWriter, r *http.Request) {
	report := s.diagnostics.Run(r.Context())
	data := adminDiagnosticsData{adminBaseData: s.adminBase(r, "Diagnostics", "diagnostics"), Report: report}
	data.Pass, data.Warn, data.Fail = report.Counts()
	data.Report.Checks = worstFirst(report.Checks)
	s.render(w, http.StatusOK, "admin-diagnostics", data)
}

func (s *Server) handleAdminLogs(w http.ResponseWriter, r *http.Request) {
	data := adminLogsData{adminBaseData: s.adminBase(r, "Recent logs", "logs"), Entries: s.operations.RecentLogs(250), Problems: r.URL.Query().Get("show") == "problems"}
	if data.Problems {
		data.Entries = problemsOnly(data.Entries)
	}
	s.render(w, http.StatusOK, "admin-logs", data)
}

func (s *Server) adminAudit(r *http.Request, action, target string) {
	s.logger.Info(action, "component", "admin", "actor", sessionFromContext(r.Context()).Account.Username, "target", strings.TrimSpace(target))
	s.metric("admin_actions_total")
}

// adminNotices are the confirmations shown after an action. The redirect names
// one by its key, so a crafted link cannot put its own words on an admin page.
var adminNotices = map[string]string{
	"account-created":     "Account created.",
	"account-updated":     "Account updated.",
	"password-reset":      "Password reset.",
	"address-saved":       "Address saved.",
	"address-updated":     "Address updated.",
	"assignment-saved":    "Assignment saved.",
	"assignment-removed":  "Assignment removed.",
	"address-deleted":     "Address deleted.",
	"retry-queued":        "Retry queued.",
	"application-created": "Application account created. Create a credential for it below.",
	"credential-revoked":  "Credential revoked.",
}

func (s *Server) adminRedirect(w http.ResponseWriter, r *http.Request, path, notice string) {
	http.Redirect(w, r, path+"?done="+notice, http.StatusSeeOther)
}

func (s *Server) adminError(w http.ResponseWriter, r *http.Request, operation string, err error) {
	s.logger.Error(operation, "component", "admin", "error", err)
	s.errorPage(w, r, http.StatusInternalServerError, "")
}

func (s *Server) adminMutationError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, appidentity.ErrPasswordCapacity):
		w.Header().Set("Retry-After", "5")
		s.errorPage(w, r, http.StatusServiceUnavailable, "")
	case errors.Is(err, domainidentity.ErrAccountNotFound), errors.Is(err, domainidentity.ErrAddressNotFound), errors.Is(err, operations.ErrJobNotFound):
		s.errorPage(w, r, http.StatusNotFound, "")
	case errors.Is(err, operations.ErrJobBusy), errors.Is(err, operations.ErrJobNotRetryable), errors.Is(err, operations.ErrJobExpired), errors.Is(err, domainidentity.ErrAddressInUse):
		s.errorPage(w, r, http.StatusConflict, sentence(err))
	case isAdminValidationError(err):
		s.errorPage(w, r, http.StatusBadRequest, sentence(err))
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

func (s *Server) handleAdminApplicationCreate(w http.ResponseWriter, r *http.Request) {
	var ttl time.Duration
	if raw := strings.TrimSpace(r.Form.Get("message_ttl")); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			s.renderAdminAccounts(w, r, http.StatusBadRequest, "Message lifetime must be a duration such as 10m or 2h.", submitted(r, "application"))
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
		s.refuseAdminForm(w, r, err, "application", s.renderAdminAccounts)
		return
	}
	s.adminAudit(r, "created application account", account.Username)
	s.adminRedirect(w, r, "/admin/accounts/"+url.PathEscape(account.Username)+"/credentials", "application-created")
}

func (s *Server) renderAdminCredentials(w http.ResponseWriter, r *http.Request, username, newToken string) {
	credentials, err := s.auth.ListAppCredentials(r.Context(), username)
	if err != nil {
		s.adminCredentialError(w, r, err)
		return
	}
	s.render(w, http.StatusOK, "admin-credentials", adminCredentialsData{adminBaseData: s.adminBase(r, "Credentials", "accounts"), Account: username, Credentials: credentials, NewToken: newToken})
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
	s.adminRedirect(w, r, "/admin/accounts/"+url.PathEscape(username)+"/credentials", "credential-revoked")
}

func (s *Server) adminCredentialError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, appauth.ErrAppCredentialNotFound), errors.Is(err, appauth.ErrNotApplicationAccount), errors.Is(err, domainidentity.ErrAccountNotFound):
		s.errorPage(w, r, http.StatusNotFound, "")
	default:
		s.adminMutationError(w, r, err)
	}
}
