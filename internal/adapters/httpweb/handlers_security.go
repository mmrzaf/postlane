package httpweb

import (
	"errors"
	"net/http"
	"strings"

	"slices"

	appauth "postlane/internal/application/auth"
	appidentity "postlane/internal/application/identity"
	appmfa "postlane/internal/application/mfa"
	"postlane/internal/application/submission"
	domainidentity "postlane/internal/domain/identity"
)

type settingsPageData struct {
	chrome
	// Profile holds the account's preferences, or what was just submitted when
	// it was refused, so nothing typed is lost.
	Profile          appidentity.Preferences
	Senders          []submission.SenderIdentity
	ZoneSuggestions  []string
	DefaultZone      string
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

// loadSettingsPage gathers everything the settings page shows. It takes the
// writer because a first visit sets the CSRF cookie.
func (s *Server) loadSettingsPage(w http.ResponseWriter, r *http.Request) (settingsPageData, error) {
	session := sessionFromContext(r.Context())
	page, err := s.pageChrome(w, r, "Settings", "")
	if err != nil {
		return settingsPageData{}, err
	}
	senders, err := s.submission.ListSenders(r.Context(), session.Account.ID)
	if err != nil {
		return settingsPageData{}, err
	}
	sessions, err := s.auth.ListAccountSessions(r.Context(), session.Account.ID)
	if err != nil {
		return settingsPageData{}, err
	}
	storageUsed, err := s.mailbox.StorageUsage(r.Context(), session.Account.ID)
	if err != nil {
		return settingsPageData{}, err
	}
	mfaStatus, err := s.mfa.Status(r.Context(), session.Account.ID)
	if err != nil {
		return settingsPageData{}, err
	}
	return settingsPageData{
		chrome: page,
		Profile: appidentity.Preferences{
			DisplayName: session.Account.DisplayName, TimeZone: session.Account.TimeZone, Signature: session.Account.Signature,
		},
		Senders: senders, ZoneSuggestions: zoneSuggestions, DefaultZone: s.cfg.DefaultZone.String(),
		Sessions: sessions, CurrentSessionID: session.ID,
		StorageUsed: storageUsed, StorageQuota: s.cfg.MailboxQuotaBytes,
		MFAEnabled: mfaStatus.Enabled, MFAPending: mfaStatus.Pending, MFARecoveryLeft: mfaStatus.RecoveryLeft,
	}, nil
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	data, err := s.loadSettingsPage(w, r)
	if err != nil {
		s.logger.Error("prepare settings page", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	switch {
	case r.URL.Query().Get("saved") == "1":
		data.Notice = "Settings saved."
	case r.URL.Query().Get("session_revoked") == "1":
		data.Notice = "Session revoked."
	case r.URL.Query().Get("mfa_disabled") == "1":
		data.Notice = "Two-factor authentication disabled."
	case r.URL.Query().Get("mfa_required") == "1":
		data.Notice = "Administrators must enable two-factor authentication before using administration tools."
	}
	s.render(w, http.StatusOK, "settings", data)
}

// handleProfile saves the account's name, time zone, signature and the name
// shown for each sending address.
func (s *Server) handleProfile(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	profile := appidentity.Preferences{
		DisplayName: r.Form.Get("display_name"),
		TimeZone:    r.Form.Get("time_zone"),
		Signature:   r.Form.Get("signature"),
	}
	addresses, names := r.Form["sender_address"], r.Form["sender_name"]
	refuse := func(message string) {
		data, err := s.loadSettingsPage(w, r)
		if err != nil {
			s.logger.Error("prepare settings page", "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		data.Profile, data.Error = profile, message
		for i := range data.Senders {
			if j := slices.Index(addresses, data.Senders[i].Address); j >= 0 && j < len(names) {
				data.Senders[i].SenderName = names[j]
			}
		}
		s.render(w, http.StatusBadRequest, "settings", data)
	}
	if len(addresses) != len(names) || len(addresses) > maxSenderAddresses {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	// Check every part before saving any, so a refusal leaves nothing half saved.
	for _, name := range names {
		if _, err := domainidentity.NormalizeSenderName(name); err != nil {
			refuse("Keep each sender name to 200 characters on one line.")
			return
		}
	}
	if err := s.identity.UpdatePreferences(r.Context(), session.Account.ID, profile); err != nil {
		switch {
		case errors.Is(err, domainidentity.ErrInvalidDisplayName):
			refuse("Enter a name of at most 200 characters.")
		case errors.Is(err, domainidentity.ErrInvalidTimeZone):
			refuse("Choose a time zone from the list, such as Europe/Berlin.")
		case errors.Is(err, domainidentity.ErrInvalidSignature):
			refuse("Keep the signature to 2000 characters of plain text.")
		default:
			s.logger.Error("update preferences", "error", err, "account_id", session.Account.ID)
			http.Error(w, "internal server error", http.StatusInternalServerError)
		}
		return
	}
	for i, address := range addresses {
		if err := s.submission.SetSenderName(r.Context(), session.Account.ID, address, names[i]); err != nil {
			switch {
			case errors.Is(err, domainidentity.ErrInvalidSenderName):
				refuse("Keep each sender name to 200 characters on one line.")
			case errors.Is(err, submission.ErrUnauthorizedSender):
				http.Error(w, "invalid request", http.StatusBadRequest)
			default:
				s.logger.Error("update sender name", "error", err, "account_id", session.Account.ID)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
			return
		}
	}
	http.Redirect(w, r, "/settings?saved=1", http.StatusSeeOther)
}

// maxSenderAddresses bounds one settings form; accounts hold a handful.
const maxSenderAddresses = 100

// zoneSuggestions are offered while typing a time zone. Any IANA name is
// accepted; these are only the likely ones.
var zoneSuggestions = []string{
	"UTC",
	"Africa/Cairo", "Africa/Johannesburg", "Africa/Lagos", "Africa/Nairobi", "Africa/Casablanca",
	"America/Anchorage", "America/Argentina/Buenos_Aires", "America/Bogota", "America/Chicago",
	"America/Denver", "America/Halifax", "America/Los_Angeles", "America/Mexico_City",
	"America/New_York", "America/Phoenix", "America/Santiago", "America/Sao_Paulo", "America/Toronto",
	"America/Vancouver", "Asia/Baghdad", "Asia/Bangkok", "Asia/Dhaka", "Asia/Dubai", "Asia/Hong_Kong",
	"Asia/Jakarta", "Asia/Jerusalem", "Asia/Kabul", "Asia/Karachi", "Asia/Kathmandu", "Asia/Kolkata",
	"Asia/Manila", "Asia/Riyadh", "Asia/Seoul", "Asia/Shanghai", "Asia/Singapore", "Asia/Taipei",
	"Asia/Tashkent", "Asia/Tehran", "Asia/Tokyo", "Atlantic/Reykjavik", "Australia/Adelaide",
	"Australia/Brisbane", "Australia/Perth", "Australia/Sydney", "Europe/Amsterdam", "Europe/Athens",
	"Europe/Berlin", "Europe/Brussels", "Europe/Bucharest", "Europe/Dublin", "Europe/Helsinki",
	"Europe/Istanbul", "Europe/Kyiv", "Europe/Lisbon", "Europe/London", "Europe/Madrid", "Europe/Moscow",
	"Europe/Paris", "Europe/Rome", "Europe/Stockholm", "Europe/Warsaw", "Europe/Zurich",
	"Pacific/Auckland", "Pacific/Honolulu",
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	current := r.Form.Get("current_password")
	newPassword := r.Form.Get("new_password")
	confirm := r.Form.Get("confirm_password")

	data, dataErr := s.loadSettingsPage(w, r)
	if dataErr != nil {
		s.logger.Error("prepare password change page", "error", dataErr)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if newPassword != confirm {
		data.Error = "New password and confirmation do not match."
		s.render(w, http.StatusBadRequest, "settings", data)
		return
	}
	clientIP := s.clientIP(r)
	sourceKey := clientIP
	credentialKey := sourceKey + "|" + strings.ToLower(session.Account.Username)
	if err := s.credentials.Allow(sourceKey, credentialKey); err != nil {
		s.metric("password_verify_rate_limited_total")
		data.Error = "Too many password verification attempts. Try again later."
		s.render(w, http.StatusTooManyRequests, "settings", data)
		return
	}
	account, _, err := s.auth.Authenticate(r.Context(), session.Account.Username, current)
	if err != nil {
		if errors.Is(err, appauth.ErrAuthenticationBusy) {
			w.Header().Set("Retry-After", "5")
			data.Error = "Password verification is temporarily busy. Try again in a few seconds."
			s.render(w, http.StatusServiceUnavailable, "settings", data)
			return
		}
		if errors.Is(err, appauth.ErrInvalidCredentials) {
			s.metric("password_verify_failure_total")
			blocked := s.credentials.RecordFailure(credentialKey)
			if blocked {
				data.Error = "Too many password verification attempts. Try again later."
				s.render(w, http.StatusTooManyRequests, "settings", data)
				return
			}
			data.Error = "Current password is incorrect."
			s.render(w, http.StatusUnauthorized, "settings", data)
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
			s.render(w, http.StatusBadRequest, "settings", data)
			return
		}
		if errors.Is(err, appidentity.ErrPasswordCapacity) {
			w.Header().Set("Retry-After", "5")
			data.Error = "Password hashing is temporarily busy. Try again in a few seconds."
			s.render(w, http.StatusServiceUnavailable, "settings", data)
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
	http.Redirect(w, r, "/settings?session_revoked=1", http.StatusSeeOther)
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
	data, err := s.loadSettingsPage(w, r)
	if err != nil {
		s.logger.Error("prepare MFA setup page", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if data.MFAEnabled {
		data.Error = "Two-factor authentication is already enabled."
		s.render(w, http.StatusConflict, "settings", data)
		return
	}
	if !s.verifySecurityPassword(w, r, &data, r.Form.Get("current_password")) {
		return
	}
	setup, err := s.mfa.BeginSetup(r.Context(), session.Account.ID, session.Account.Username+"@"+s.cfg.Domain)
	if err != nil {
		if errors.Is(err, appmfa.ErrAlreadyEnabled) {
			data.Error = "Two-factor authentication is already enabled."
			s.render(w, http.StatusConflict, "settings", data)
			return
		}
		s.logger.Error("begin MFA setup", "error", err, "account_id", session.Account.ID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	data.MFASetup = &setup
	data.Notice = "Add the authenticator secret, then enter a code to finish setup."
	s.render(w, http.StatusOK, "settings", data)
}

func (s *Server) handleMFAConfirm(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	data, err := s.loadSettingsPage(w, r)
	if err != nil {
		s.logger.Error("prepare MFA confirmation page", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if data.MFAEnabled {
		data.Error = "Two-factor authentication is already enabled."
		s.render(w, http.StatusConflict, "settings", data)
		return
	}
	codes, err := s.mfa.ConfirmSetup(r.Context(), session.Account.ID, session.ID, r.Form.Get("code"))
	if err != nil {
		if errors.Is(err, appmfa.ErrInvalidCode) {
			data.Error = "That authenticator code is not valid. Check the device clock and try again."
			s.render(w, http.StatusUnauthorized, "settings", data)
			return
		}
		if errors.Is(err, appmfa.ErrAlreadyEnabled) {
			data.Error = "Two-factor authentication is already enabled; your recovery codes were shown when it was first confirmed."
			s.render(w, http.StatusConflict, "settings", data)
			return
		}
		if errors.Is(err, appmfa.ErrSetupChanged) {
			data.Error = "Setup was restarted in another window. Scan the new code and try again."
			s.render(w, http.StatusConflict, "settings", data)
			return
		}
		if errors.Is(err, appmfa.ErrNotEnabled) {
			data.Error = "Start two-factor setup first."
			s.render(w, http.StatusBadRequest, "settings", data)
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
	s.render(w, http.StatusOK, "settings", data)
}

func (s *Server) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	data, err := s.loadSettingsPage(w, r)
	if err != nil {
		s.logger.Error("prepare MFA disable page", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !data.MFAEnabled {
		data.Error = "Two-factor authentication is not enabled."
		s.render(w, http.StatusBadRequest, "settings", data)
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
		s.render(w, http.StatusUnauthorized, "settings", data)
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
	data, err := s.loadSettingsPage(w, r)
	if err != nil {
		s.logger.Error("prepare recovery regenerate page", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !data.MFAEnabled {
		data.Error = "Two-factor authentication is not enabled."
		s.render(w, http.StatusBadRequest, "settings", data)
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
		s.render(w, http.StatusUnauthorized, "settings", data)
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
	s.render(w, http.StatusOK, "settings", data)
}

func (s *Server) verifySecurityPassword(w http.ResponseWriter, r *http.Request, data *settingsPageData, password string) bool {
	session := sessionFromContext(r.Context())
	clientIP := s.clientIP(r)
	credentialKey := clientIP + "|" + strings.ToLower(session.Account.Username)
	if err := s.credentials.Allow(clientIP, credentialKey); err != nil {
		s.metric("password_verify_rate_limited_total")
		data.Error = "Too many password verification attempts. Try again later."
		s.render(w, http.StatusTooManyRequests, "settings", *data)
		return false
	}
	account, _, err := s.auth.Authenticate(r.Context(), session.Account.Username, password)
	if err != nil {
		if errors.Is(err, appauth.ErrAuthenticationBusy) {
			w.Header().Set("Retry-After", "5")
			data.Error = "Password verification is temporarily busy. Try again in a few seconds."
			s.render(w, http.StatusServiceUnavailable, "settings", *data)
			return false
		}
		if errors.Is(err, appauth.ErrInvalidCredentials) {
			s.metric("password_verify_failure_total")
			blocked := s.credentials.RecordFailure(credentialKey)
			if blocked {
				data.Error = "Too many password verification attempts. Try again later."
				s.render(w, http.StatusTooManyRequests, "settings", *data)
				return false
			}
			data.Error = "Current password is incorrect."
			s.render(w, http.StatusUnauthorized, "settings", *data)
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
