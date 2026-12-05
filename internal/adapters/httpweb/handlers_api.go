package httpweb

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	appauth "postlane/internal/application/auth"
	appdelivery "postlane/internal/application/delivery"
)

// The HTTP API is deliberately tiny: backends submit mail over SMTP and use this
// read-only endpoint to learn what happened to it. It authenticates with the
// same application credential as SMTP, sent as a Bearer token.

type apiRecipient struct {
	Address       string     `json:"address"`
	State         string     `json:"state"`
	Attempts      int        `json:"attempts"`
	LastSMTPCode  int        `json:"last_smtp_code,omitempty"`
	LastResponse  string     `json:"last_response,omitempty"`
	NextAttemptAt *time.Time `json:"next_attempt_at,omitempty"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

type apiMessageStatus struct {
	TraceID     string         `json:"trace_id"`
	SubmittedAt time.Time      `json:"submitted_at"`
	Recipients  []apiRecipient `json:"recipients"`
}

type apiError struct {
	Error string `json:"error"`
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (s *Server) apiRateLimited(w http.ResponseWriter) {
	s.metric("api_rate_limited_total")
	w.Header().Set("Retry-After", "60")
	s.writeJSON(w, http.StatusTooManyRequests, apiError{Error: "too many requests"})
}

func (s *Server) apiUnauthorized(w http.ResponseWriter, message string) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="postlane"`)
	s.writeJSON(w, http.StatusUnauthorized, apiError{Error: message})
}

// authenticateAPI resolves the bearer token to an application account and
// writes the error response itself when it cannot.
//
// The API has its own limiters, separate from the sign-in gate. Token checks
// are a cheap hash comparison, so only repeated *failures* are throttled per
// IP; successful requests are limited per account. Sharing the login gate
// would let a polling backend lock administrators out of webmail.
func (s *Server) authenticateAPI(w http.ResponseWriter, r *http.Request) (string, bool) {
	clientIP := s.clientIP(r)
	if err := s.apiFailures.Allow(clientIP, clientIP); err != nil {
		s.apiRateLimited(w)
		return "", false
	}
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		s.apiUnauthorized(w, "application credential required")
		return "", false
	}
	account, err := s.auth.AuthenticateAppBearer(r.Context(), strings.TrimSpace(token))
	if err != nil {
		if errors.Is(err, appauth.ErrInvalidCredentials) {
			s.metric("api_auth_failure_total")
			s.apiFailures.RecordFailure(clientIP)
			s.apiUnauthorized(w, "invalid application credential")
			return "", false
		}
		s.logger.Error("api authentication failed", "error", err)
		s.writeJSON(w, http.StatusInternalServerError, apiError{Error: "internal error"})
		return "", false
	}
	if err := s.apiRate.Allow(account.ID); err != nil {
		s.apiRateLimited(w)
		return "", false
	}
	return account.ID, true
}

func (s *Server) handleAPIMessageStatus(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.authenticateAPI(w, r)
	if !ok {
		return
	}
	status, err := s.statuses.MessageStatus(r.Context(), accountID, r.PathValue("trace"))
	s.writeStatus(w, accountID, status, err)
}

// handleAPIMessageLookup finds a message by the Message-ID the backend set. Most
// SMTP libraries never expose the server's trace id, but they all know this.
func (s *Server) handleAPIMessageLookup(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.authenticateAPI(w, r)
	if !ok {
		return
	}
	status, err := s.statuses.MessageStatusByMessageID(r.Context(), accountID, r.URL.Query().Get("message_id"))
	s.writeStatus(w, accountID, status, err)
}

func (s *Server) writeStatus(w http.ResponseWriter, accountID string, status appdelivery.MessageStatus, err error) {
	if errors.Is(err, appdelivery.ErrMessageNotFound) {
		s.writeJSON(w, http.StatusNotFound, apiError{Error: "message not found"})
		return
	}
	if err != nil {
		s.logger.Error("api message status failed", "error", err, "account_id", accountID)
		s.writeJSON(w, http.StatusInternalServerError, apiError{Error: "internal error"})
		return
	}
	out := apiMessageStatus{TraceID: status.TraceID, SubmittedAt: status.SubmittedAt, Recipients: make([]apiRecipient, 0, len(status.Recipients))}
	for _, recipient := range status.Recipients {
		out.Recipients = append(out.Recipients, apiRecipient{
			Address: recipient.Address, State: string(recipient.State), Attempts: recipient.Attempts,
			LastSMTPCode: recipient.LastSMTPCode, LastResponse: recipient.LastResponse,
			NextAttemptAt: recipient.NextAttemptAt, UpdatedAt: recipient.UpdatedAt,
		})
	}
	s.writeJSON(w, http.StatusOK, out)
}
