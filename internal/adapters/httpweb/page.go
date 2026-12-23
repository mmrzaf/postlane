package httpweb

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"postlane/internal/application/mailbox"
	"postlane/internal/domain/identifier"
	domainidentity "postlane/internal/domain/identity"
)

// chrome is what every signed-in mail page shows around its content: the
// account, the folder pills with unread counts, and the zone times are shown in.
type chrome struct {
	Title       string
	Domain      string
	Username    string
	DisplayName string
	IsAdmin     bool
	CSRF        string
	Zone        *time.Location
	View        mailbox.View
	Counts      mailbox.FolderCounts
	// StorageFull is how full the mailbox is in percent, once that matters.
	StorageFull int
}

func (s *Server) pageChrome(r *http.Request, title string, view mailbox.View) (chrome, error) {
	session := sessionFromContext(r.Context())
	counts, err := s.mailbox.Counts(r.Context(), session.Account.ID)
	if err != nil {
		return chrome{}, err
	}
	used, err := s.mailbox.StorageUsage(r.Context(), session.Account.ID)
	if err != nil {
		return chrome{}, err
	}
	full := percentOf(used, s.cfg.MailboxQuotaBytes)
	if full < storageNotice {
		full = 0
	}
	return chrome{
		Title: title, Domain: s.cfg.Domain, Username: session.Account.Username,
		DisplayName: session.Account.DisplayName, IsAdmin: session.Account.Role == domainidentity.RoleAdmin,
		CSRF: csrfFromContext(r.Context()), Zone: s.zone(session.Account), View: view, Counts: counts, StorageFull: full,
	}, nil
}

// zone is the location the account reads times in. Names were validated when
// saved; one that no longer loads (an older tzdata) falls back to the default.
func (s *Server) zone(account domainidentity.Account) *time.Location {
	if account.TimeZone == "" {
		return s.cfg.DefaultZone
	}
	if cached, ok := s.zones.Load(account.TimeZone); ok {
		return cached.(*time.Location)
	}
	location, err := time.LoadLocation(account.TimeZone)
	if err != nil {
		return s.cfg.DefaultZone
	}
	s.zones.Store(account.TimeZone, location)
	return location
}

// zoneCache maps IANA names to loaded locations. The set of names is bounded
// by the zone database, so the cache cannot grow without limit.
type zoneCache = sync.Map

// flash is a one-shot notice carried across the redirect after an action. It
// holds only what the action did; the text is rendered on display.
type flash struct {
	Kind   flashKind
	Folder mailbox.Folder
	Count  int
	// IDs are the moved messages, for Undo, or the copy of the sent one.
	IDs []string
}

type flashKind string

const (
	flashMoved       flashKind = "moved"
	flashRestored    flashKind = "restored"
	flashDeleted     flashKind = "deleted"
	flashMarkedRead  flashKind = "read"
	flashMarkedNew   flashKind = "unread"
	flashEmptied     flashKind = "emptied"
	flashPartial     flashKind = "partial"
	flashNoSelection flashKind = "none"
	flashSent        flashKind = "sent"
)

const flashCookieName = "__Host-postlane_flash"

func (s *Server) setFlash(w http.ResponseWriter, f flash) {
	value := strings.Join([]string{string(f.Kind), string(f.Folder), strconv.Itoa(f.Count), strings.Join(f.IDs, ",")}, ":")
	http.SetCookie(w, &http.Cookie{
		Name: flashCookieName, Value: value, Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 60,
	})
}

// takeFlash reads and clears the flash. A malformed or tampered value is
// dropped: it can only name the account's own messages, but it must parse.
func (s *Server) takeFlash(w http.ResponseWriter, r *http.Request) (flash, bool) {
	cookie, err := r.Cookie(flashCookieName)
	if err != nil {
		return flash{}, false
	}
	http.SetCookie(w, &http.Cookie{Name: flashCookieName, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	parts := strings.SplitN(cookie.Value, ":", 4)
	if len(parts) != 4 {
		return flash{}, false
	}
	f := flash{Kind: flashKind(parts[0]), Folder: mailbox.Folder(parts[1])}
	if f.Text() == "" || f.Folder != "" && !f.Folder.Valid() {
		return flash{}, false
	}
	if f.Count, err = strconv.Atoi(parts[2]); err != nil || f.Count < 0 || f.Count > mailbox.MaxSelection*20 {
		return flash{}, false
	}
	if parts[3] != "" {
		f.IDs = strings.Split(parts[3], ",")
		if len(f.IDs) > mailbox.MaxSelection {
			return flash{}, false
		}
		for _, id := range f.IDs {
			if !identifier.ValidUUID(id) {
				return flash{}, false
			}
		}
	}
	return f, true
}

// Text is the notice shown for the flash.
func (f flash) Text() string {
	messages := strconv.Itoa(f.Count) + " messages"
	if f.Count == 1 {
		messages = "1 message"
	}
	switch f.Kind {
	case flashMoved:
		if f.Folder == "" {
			return ""
		}
		return "Moved " + messages + " to " + folderTitle(f.Folder) + "."
	case flashRestored:
		if f.Folder == "" {
			return "Restored " + messages + " to the folders they came from."
		}
		return "Restored " + messages + " to " + folderTitle(f.Folder) + "."
	case flashDeleted:
		return "Permanently deleted " + messages + "."
	case flashMarkedRead:
		return "Marked " + messages + " as read."
	case flashMarkedNew:
		return "Marked " + messages + " as unread."
	case flashEmptied:
		return "Trash emptied."
	case flashPartial:
		return "Trash was partly emptied. Run Empty trash again to finish."
	case flashSent:
		return "Message sent."
	case flashNoSelection:
		return "Select at least one message first."
	}
	return ""
}

// SentCopy is the message a sent notice links to, or "".
func (f flash) SentCopy() string {
	if f.Kind != flashSent || len(f.IDs) != 1 {
		return ""
	}
	return f.IDs[0]
}

// Undoable reports whether the notice offers Undo.
func (f flash) Undoable() bool { return f.Kind == flashMoved && len(f.IDs) > 0 }
