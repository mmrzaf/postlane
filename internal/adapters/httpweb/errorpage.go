package httpweb

import (
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	domainidentity "postlane/internal/domain/identity"
)

// expiredForm explains a refused form token. Nearly always the page was open
// since an earlier sign-in, or the browser dropped the cookie.
const expiredForm = "This form is out of date, so nothing was done. Open the page again and repeat the action."

type errorPageData struct {
	Title     string
	Domain    string
	Detail    string
	BackURL   string
	BackLabel string
}

// errorPage answers a page request that failed. It reads neither the database
// nor the session store: when one of them is the reason, the page must still
// render. An empty detail uses the standard text for the status.
func (s *Server) errorPage(w http.ResponseWriter, r *http.Request, status int, detail string) {
	title, standard := "This did not work", "The request was not understood, so nothing was done. Go back and try again."
	switch status {
	case http.StatusForbidden:
		title = "Not allowed"
	case http.StatusNotFound:
		title, standard = "Not found", "There is nothing at this address. It may have been moved or deleted."
	case http.StatusConflict:
		standard = "Something changed in the meantime. Open the page again and repeat the action."
	case http.StatusInternalServerError:
		title, standard = "Something went wrong", "The server could not finish this. Try again; if it keeps happening, tell the administrator."
	case http.StatusServiceUnavailable:
		title, standard = "Temporarily unavailable", "The server is busy or cannot reach its database. Try again in a moment."
	}
	if detail == "" {
		detail = standard
	}
	data := errorPageData{Title: title, Domain: s.cfg.Domain, Detail: detail}
	data.BackURL, data.BackLabel = errorPageExit(r)
	s.render(w, status, "error", data)
}

// errorPageExit is the page a failed request most likely came from.
func errorPageExit(r *http.Request) (url, label string) {
	section, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	switch section {
	case "login":
		return "/login", "Sign in"
	case "settings":
		if rest != "" && rest != "profile" {
			return "/settings/security", "Back to Settings"
		}
		return "/settings", "Back to Settings"
	case "admin":
		if sessionFromContext(r.Context()).Account.Role != domainidentity.RoleAdmin {
			break
		}
		switch part, _, _ := strings.Cut(rest, "/"); part {
		case "accounts", "application-accounts":
			return "/admin/accounts", "Back to Accounts"
		case "addresses", "address-assign":
			return "/admin/addresses", "Back to Addresses"
		case "queue":
			return "/admin/queue", "Back to Delivery queue"
		}
		return "/admin", "Back to Administration"
	}
	return "/mail/inbox", "Back to Inbox"
}

// sentence shows a validation error, written in Go's lower-case style, as text.
func sentence(err error) string {
	text := strings.TrimSuffix(err.Error(), ".")
	first, size := utf8.DecodeRuneInString(text)
	return string(unicode.ToUpper(first)) + text[size:] + "."
}
