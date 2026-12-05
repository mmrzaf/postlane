package httpweb

import (
	"errors"
	"net/http"
	"strings"

	appauth "postlane/internal/application/auth"
	appidentity "postlane/internal/application/identity"
	"postlane/internal/application/mailbox"
	appmfa "postlane/internal/application/mfa"
	domainidentity "postlane/internal/domain/identity"
)

type securityPageData struct {
	Title            string
	Domain           string
	Username         string
	DisplayName      string
	IsAdmin          bool
	CSRF             string
	Folder           mailbox.Folder
	Counts           mailbox.FolderCounts
	Sessions         []appauth.SessionRecord
	CurrentSessionID string
	StorageUsed      int64
	StorageQuota     int64
	MFAEnabled       bool
	MFAPending       bool
	MFARecoveryLeft  int
	MFASetup         *appmfa.Setup
	MFARecoveryCodes []string
	Error            string
	Notice           string
}

// securityPageDataWithWriter is kept separate because ensureCSRFCookie may need
// to set a cookie on first visit.
func (s *Server) securityPageDataWithWriter(w http.ResponseWriter, r *http.Request) (securityPageData, error) {
	session := sessionFromContext(r.Context())
	counts, err := s.mailbox.Counts(r.Context(), session.Account.ID)
	if err != nil {
		return securityPageData{}, err
	}
	sessions, err := s.auth.ListAccountSessions(r.Context(), session.Account.ID)
	if err != nil {
		return securityPageData{}, err
	}
	storageUsed, err := s.mailbox.StorageUsage(r.Context(), session.Account.ID)
	if err != nil {
		return securityPageData{}, err
	}
	mfaStatus, err := s.mfa.Status(r.Context(), session.Account.ID)
	if err != nil {
		return securityPageData{}, err
	}
	return securityPageData{
		Title: "Security", Domain: s.cfg.Domain, Username: session.Account.Username,
		DisplayName: session.Account.DisplayName, IsAdmin: session.Account.Role == domainidentity.RoleAdmin,
		CSRF: s.ensureCSRFCookie(w, r), Counts: counts, Sessions: sessions, CurrentSessionID: session.ID,
		StorageUsed: storageUsed, StorageQuota: s.cfg.MailboxQuotaBytes,
		MFAEnabled: mfaStatus.Enabled, MFAPending: mfaStatus.Pending, MFARecoveryLeft: mfaStatus.RecoveryLeft,
	}, nil
}

func (s *Server) handleSecurity(w http.ResponseWriter, r *http.Request) {
	data, err := s.securityPageDataWithWriter(w, r)
	if err != nil {
		s.logger.Error("prepare security page", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if r.URL.Query().Get("session_revoked") == "1" {
		data.Notice = "Session revoked."
	}
	if r.URL.Query().Get("mfa_disabled") == "1" {
		data.Notice = "Two-factor authentication disabled."
	}
	if r.URL.Query().Get("mfa_required") == "1" {
		data.Notice = "Administrators must enable two-factor authentication before using administration tools."
	}
	s.render(w, http.StatusOK, "security", data)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	current := r.Form.Get("current_password")
	newPassword := r.Form.Get("new_password")
	confirm := r.Form.Get("confirm_password")

	data, dataErr := s.securityPageDataWithWriter(w, r)
	if dataErr != nil {
		s.logger.Error("prepare password change page", "error", dataErr)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if newPassword != confirm {
		data.Error = "New password and confirmation do not match."
		s.render(w, http.StatusBadRequest, "security", data)
		return
	}
	clientIP := s.clientIP(r)
	sourceKey := clientIP
	credentialKey := sourceKey + "|" + strings.ToLower(session.Account.Username)
	if err := s.credentials.Allow(sourceKey, credentialKey); err != nil {
		s.metric("password_verify_rate_limited_total")
		data.Error = "Too many password verification attempts. Try again later."
		s.render(w, http.StatusTooManyRequests, "security", data)
		return
	}
	account, _, err := s.auth.Authenticate(r.Context(), session.Account.Username, current)
	if err != nil {
		if errors.Is(err, appauth.ErrAuthenticationBusy) {
			w.Header().Set("Retry-After", "5")
			data.Error = "Password verification is temporarily busy. Try again in a few seconds."
			s.render(w, http.StatusServiceUnavailable, "security", data)
			return
		}
		if errors.Is(err, appauth.ErrInvalidCredentials) {
			s.metric("password_verify_failure_total")
			blocked := s.credentials.RecordFailure(credentialKey)
			if blocked {
				data.Error = "Too many password verification attempts. Try again later."
				s.render(w, http.StatusTooManyRequests, "security", data)
				return
			}
			data.Error = "Current password is incorrect."
			s.render(w, http.StatusUnauthorized, "security", data)
			return
		}
		s.logger.Error("verify current password", "error", err, "account_id", session.Account.ID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if account.ID != session.Account.ID {
		http.Error(w, "account changed during password update", http.StatusConflict)
		return
	}
	s.credentials.RecordSuccess(credentialKey)
	if err := s.identity.SetPassword(r.Context(), session.Account.Username, newPassword); err != nil {
		if errors.Is(err, domainidentity.ErrInvalidPassword) {
			data.Error = "Use a password between 12 and 1024 characters."
			s.render(w, http.StatusBadRequest, "security", data)
			return
		}
		if errors.Is(err, appidentity.ErrPasswordCapacity) {
			w.Header().Set("Retry-After", "5")
			data.Error = "Password hashing is temporarily busy. Try again in a few seconds."
			s.render(w, http.StatusServiceUnavailable, "security", data)
			return
		}
		s.logger.Error("change password", "error", err, "account_id", session.Account.ID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	s.clearSessionCookie(w)
	http.Redirect(w, r, "/login?password_changed=1", http.StatusSeeOther)
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	sessionID := strings.TrimSpace(r.PathValue("id"))
	if err := s.auth.RevokeAccountSession(r.Context(), session.Account.ID, sessionID); err != nil && !errors.Is(err, appauth.ErrInvalidSession) {
		s.logger.Error("revoke session", "error", err, "account_id", session.Account.ID, "session_id", sessionID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if sessionID == session.ID {
		s.clearSessionCookie(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings/security?session_revoked=1", http.StatusSeeOther)
}

func (s *Server) handleRevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	if err := s.auth.RevokeAccountSessions(r.Context(), session.Account.ID); err != nil {
		s.logger.Error("revoke all sessions", "error", err, "account_id", session.Account.ID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	s.clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleMFASetup(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	data, err := s.securityPageDataWithWriter(w, r)
	if err != nil {
		s.logger.Error("prepare MFA setup page", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if data.MFAEnabled {
		data.Error = "Two-factor authentication is already enabled."
		s.render(w, http.StatusConflict, "security", data)
		return
	}
	if !s.verifySecurityPassword(w, r, &data, r.Form.Get("current_password")) {
		return
	}
	setup, err := s.mfa.BeginSetup(r.Context(), session.Account.ID, session.Account.Username+"@"+s.cfg.Domain)
	if err != nil {
		if errors.Is(err, appmfa.ErrAlreadyEnabled) {
			data.Error = "Two-factor authentication is already enabled."
			s.render(w, http.StatusConflict, "security", data)
			return
		}
		s.logger.Error("begin MFA setup", "error", err, "account_id", session.Account.ID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	data.MFASetup = &setup
	data.Notice = "Add the authenticator secret, then enter a code to finish setup."
	s.render(w, http.StatusOK, "security", data)
}

func (s *Server) handleMFAConfirm(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	data, err := s.securityPageDataWithWriter(w, r)
	if err != nil {
		s.logger.Error("prepare MFA confirmation page", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if data.MFAEnabled {
		data.Error = "Two-factor authentication is already enabled."
		s.render(w, http.StatusConflict, "security", data)
		return
	}
	codes, err := s.mfa.ConfirmSetup(r.Context(), session.Account.ID, session.ID, r.Form.Get("code"))
	if err != nil {
		if errors.Is(err, appmfa.ErrInvalidCode) {
			data.Error = "That authenticator code is not valid. Check the device clock and try again."
			s.render(w, http.StatusUnauthorized, "security", data)
			return
		}
		if errors.Is(err, appmfa.ErrAlreadyEnabled) {
			data.Error = "Two-factor authentication is already enabled; your recovery codes were shown when it was first confirmed."
			s.render(w, http.StatusConflict, "security", data)
			return
		}
		if errors.Is(err, appmfa.ErrSetupChanged) {
			data.Error = "Setup was restarted in another window. Scan the new code and try again."
			s.render(w, http.StatusConflict, "security", data)
			return
		}
		if errors.Is(err, appmfa.ErrNotEnabled) {
			data.Error = "Start two-factor setup first."
			s.render(w, http.StatusBadRequest, "security", data)
			return
		}
		s.logger.Error("confirm MFA setup", "error", err, "account_id", session.Account.ID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	data.MFAEnabled = true
	data.MFAPending = false
	data.MFARecoveryLeft = len(codes)
	data.MFARecoveryCodes = codes
	if sessions, listErr := s.auth.ListAccountSessions(r.Context(), session.Account.ID); listErr == nil {
		data.Sessions = sessions
	}
	data.Notice = "Two-factor authentication is enabled. Save these recovery codes now; they are shown only once."
	s.render(w, http.StatusOK, "security", data)
}

func (s *Server) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	data, err := s.securityPageDataWithWriter(w, r)
	if err != nil {
		s.logger.Error("prepare MFA disable page", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !data.MFAEnabled {
		data.Error = "Two-factor authentication is not enabled."
		s.render(w, http.StatusBadRequest, "security", data)
		return
	}
	if !s.verifySecurityPassword(w, r, &data, r.Form.Get("current_password")) {
		return
	}
	ok, err := s.mfa.Verify(r.Context(), session.Account.ID, r.Form.Get("code"))
	if err != nil {
		s.logger.Error("verify MFA before disable", "error", err, "account_id", session.Account.ID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !ok {
		data.Error = "Authenticator or recovery code is not valid."
		s.render(w, http.StatusUnauthorized, "security", data)
		return
	}
	if err := s.mfa.Disable(r.Context(), session.Account.ID); err != nil {
		s.logger.Error("disable MFA", "error", err, "account_id", session.Account.ID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	s.clearSessionCookie(w)
	http.Redirect(w, r, "/login?mfa_disabled=1", http.StatusSeeOther)
}

func (s *Server) handleMFARecoveryRegenerate(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	data, err := s.securityPageDataWithWriter(w, r)
	if err != nil {
		s.logger.Error("prepare recovery regenerate page", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !data.MFAEnabled {
		data.Error = "Two-factor authentication is not enabled."
		s.render(w, http.StatusBadRequest, "security", data)
		return
	}
	if !s.verifySecurityPassword(w, r, &data, r.Form.Get("current_password")) {
		return
	}
	ok, err := s.mfa.Verify(r.Context(), session.Account.ID, r.Form.Get("code"))
	if err != nil {
		s.logger.Error("verify MFA before recovery regenerate", "error", err, "account_id", session.Account.ID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !ok {
		data.Error = "Authenticator or recovery code is not valid."
		s.render(w, http.StatusUnauthorized, "security", data)
		return
	}
	codes, err := s.mfa.RegenerateRecoveryCodes(r.Context(), session.Account.ID)
	if err != nil {
		s.logger.Error("regenerate recovery codes", "error", err, "account_id", session.Account.ID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	data.MFARecoveryLeft = len(codes)
	data.MFARecoveryCodes = codes
	data.Notice = "New recovery codes created. The previous codes no longer work. Save these now; they are shown only once."
	s.render(w, http.StatusOK, "security", data)
}

func (s *Server) verifySecurityPassword(w http.ResponseWriter, r *http.Request, data *securityPageData, password string) bool {
	session := sessionFromContext(r.Context())
	clientIP := s.clientIP(r)
	credentialKey := clientIP + "|" + strings.ToLower(session.Account.Username)
	if err := s.credentials.Allow(clientIP, credentialKey); err != nil {
		s.metric("password_verify_rate_limited_total")
		data.Error = "Too many password verification attempts. Try again later."
		s.render(w, http.StatusTooManyRequests, "security", *data)
		return false
	}
	account, _, err := s.auth.Authenticate(r.Context(), session.Account.Username, password)
	if err != nil {
		if errors.Is(err, appauth.ErrAuthenticationBusy) {
			w.Header().Set("Retry-After", "5")
			data.Error = "Password verification is temporarily busy. Try again in a few seconds."
			s.render(w, http.StatusServiceUnavailable, "security", *data)
			return false
		}
		if errors.Is(err, appauth.ErrInvalidCredentials) {
			s.metric("password_verify_failure_total")
			blocked := s.credentials.RecordFailure(credentialKey)
			if blocked {
				data.Error = "Too many password verification attempts. Try again later."
				s.render(w, http.StatusTooManyRequests, "security", *data)
				return false
			}
			data.Error = "Current password is incorrect."
			s.render(w, http.StatusUnauthorized, "security", *data)
			return false
		}
		s.logger.Error("verify current password", "error", err, "account_id", session.Account.ID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return false
	}
	if account.ID != session.Account.ID {
		http.Error(w, "account changed during security update", http.StatusConflict)
		return false
	}
	s.credentials.RecordSuccess(credentialKey)
	return true
}
