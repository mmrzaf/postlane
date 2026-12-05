package httpweb

import (
	"errors"
	"fmt"
	stdmime "mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"postlane/internal/application/mailbox"
)

type mailboxPageData struct {
	Title       string
	Domain      string
	Username    string
	DisplayName string
	IsAdmin     bool
	CSRF        string
	Folder      mailbox.Folder
	Counts      mailbox.FolderCounts
	Page        mailbox.Page
	Query       string
	PageNumber  int
	PrevURL     string
	NextURL     string
	Notice      string
}

type messagePageData struct {
	Title       string
	Domain      string
	Username    string
	DisplayName string
	IsAdmin     bool
	CSRF        string
	Folder      mailbox.Folder
	Counts      mailbox.FolderCounts
	Message     mailbox.MessageDetail
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/mail/inbox", http.StatusSeeOther)
}

func (s *Server) handleMailbox(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	folder := mailbox.Folder(strings.ToLower(r.PathValue("folder")))
	if !folder.Valid() {
		http.NotFound(w, r)
		return
	}
	pageNumber := parsePositiveInt(r.URL.Query().Get("page"), 1)
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	const pageSize = 50
	page, err := s.mailbox.List(r.Context(), session.Account.ID, mailbox.ListOptions{
		Folder: folder, Query: query, Limit: pageSize, Offset: (pageNumber - 1) * pageSize,
	})
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	counts, err := s.mailbox.Counts(r.Context(), session.Account.ID)
	if err != nil {
		s.logger.Error("folder counts failed", "error", err, "account_id", session.Account.ID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	data := mailboxPageData{
		Title: folderTitle(folder), Domain: s.cfg.Domain, Username: session.Account.Username,
		DisplayName: session.Account.DisplayName, IsAdmin: session.Account.Role == "admin", CSRF: s.ensureCSRFCookie(w, r), Folder: folder,
		Counts: counts, Page: page, Query: query, PageNumber: pageNumber,
	}
	if folder == mailbox.FolderTrash {
		switch r.URL.Query().Get("emptied") {
		case "1":
			data.Notice = "Trash emptied."
		case "partial":
			data.Notice = "A large Trash folder was partially emptied. Run Empty trash again to continue."
		}
	}
	if pageNumber > 1 {
		data.PrevURL = mailboxURL(folder, query, pageNumber-1)
	}
	if page.Offset+len(page.Messages) < page.Total {
		data.NextURL = mailboxURL(folder, query, pageNumber+1)
	}
	s.render(w, http.StatusOK, "mailbox", data)
}

func (s *Server) handleMessage(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	detail, err := s.mailbox.Open(r.Context(), session.Account.ID, r.PathValue("id"))
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	counts, err := s.mailbox.Counts(r.Context(), session.Account.ID)
	if err != nil {
		s.logger.Error("folder counts failed", "error", err, "account_id", session.Account.ID)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	title := detail.Subject
	if title == "" {
		title = "(no subject)"
	}
	s.render(w, http.StatusOK, "message", messagePageData{
		Title: title, Domain: s.cfg.Domain, Username: session.Account.Username,
		DisplayName: session.Account.DisplayName, IsAdmin: session.Account.Role == "admin", CSRF: s.ensureCSRFCookie(w, r), Folder: detail.Folder, Counts: counts, Message: detail,
	})
}

func (s *Server) handleMessageHTML(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	detail, err := s.mailbox.Open(r.Context(), session.Account.ID, r.PathValue("id"))
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	if strings.TrimSpace(detail.HTMLBody) == "" {
		http.NotFound(w, r)
		return
	}

	// This response is deliberately a different security boundary from the
	// webmail chrome. No scripts, network resources, forms, frames, objects or
	// same-origin privileges are granted to message HTML.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "sandbox allow-popups allow-popups-to-escape-sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; font-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "private, no-store")
	_, _ = fmt.Fprint(w, isolateMessageHTML(detail.HTMLBody))
}

func (s *Server) handleAttachment(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	attachment, err := s.mailbox.Attachment(r.Context(), session.Account.ID, r.PathValue("id"))
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	contentType := attachment.ContentType
	if _, _, err := stdmime.ParseMediaType(contentType); err != nil {
		contentType = "application/octet-stream"
	}
	filename := attachment.Filename
	if strings.TrimSpace(filename) == "" {
		filename = "attachment"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", stdmime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.Header().Set("Content-Length", strconv.FormatInt(int64(len(attachment.Content)), 10))
	w.Header().Set("Cache-Control", "private, no-store")
	_, _ = w.Write(attachment.Content)
}

func (s *Server) handleSetRead(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	read := r.Form.Get("read") != "false"
	if err := s.mailbox.SetRead(r.Context(), session.Account.ID, r.PathValue("id"), read); err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	http.Redirect(w, r, safeRelative(r.Form.Get("return_to"), "/mail/inbox"), http.StatusSeeOther)
}

func (s *Server) handleSetStar(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	starred := r.Form.Get("starred") != "false"
	if err := s.mailbox.SetStarred(r.Context(), session.Account.ID, r.PathValue("id"), starred); err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	http.Redirect(w, r, safeRelative(r.Form.Get("return_to"), "/mail/inbox"), http.StatusSeeOther)
}

func (s *Server) handleMove(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	folder := mailbox.Folder(strings.ToLower(r.Form.Get("folder")))
	if err := s.mailbox.Move(r.Context(), session.Account.ID, r.PathValue("id"), folder); err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	http.Redirect(w, r, safeRelative(r.Form.Get("return_to"), "/mail/"+string(folder)), http.StatusSeeOther)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	permanent, err := s.mailbox.Delete(r.Context(), session.Account.ID, r.PathValue("id"))
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	fallback := "/mail/inbox"
	if permanent {
		fallback = "/mail/trash"
	}
	http.Redirect(w, r, safeRelative(r.Form.Get("return_to"), fallback), http.StatusSeeOther)
}

func (s *Server) handleEmptyTrashConfirm(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	counts, err := s.mailbox.Counts(r.Context(), session.Account.ID)
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	s.render(w, http.StatusOK, "empty-trash", mailboxPageData{
		Title: "Empty trash", Domain: s.cfg.Domain, Username: session.Account.Username, DisplayName: session.Account.DisplayName,
		IsAdmin: session.Account.Role == "admin", CSRF: s.ensureCSRFCookie(w, r), Folder: mailbox.FolderTrash, Counts: counts,
	})
}

func (s *Server) handleEmptyTrash(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	// Use several bounded transactions rather than one unbounded delete. This
	// keeps row locks and quota-accounting work predictable while still making
	// the common user action empty the whole folder in one request.
	const (
		batchSize  = 500
		maxBatches = 10
	)
	more := false
	for i := 0; i < maxBatches; i++ {
		_, batchMore, err := s.mailbox.EmptyTrash(r.Context(), session.Account.ID, batchSize)
		if err != nil {
			s.handleMailboxError(w, r, err)
			return
		}
		more = batchMore
		if !more {
			break
		}
	}
	target := "/mail/trash?emptied=1"
	if more {
		target = "/mail/trash?emptied=partial"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Server) handleMailboxError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, mailbox.ErrMessageNotFound), errors.Is(err, mailbox.ErrAttachmentNotFound):
		http.NotFound(w, r)
	case errors.Is(err, mailbox.ErrInvalidFolder), errors.Is(err, mailbox.ErrInvalidQuery):
		http.Error(w, "invalid request", http.StatusBadRequest)
	default:
		s.logger.Error("mailbox request failed", "error", err, "method", r.Method, "path", r.URL.Path)
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}

func parsePositiveInt(value string, fallback int) int {
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > 1_000_000 {
		return fallback
	}
	return n
}

func mailboxURL(folder mailbox.Folder, query string, page int) string {
	values := make([]string, 0, 2)
	if query != "" {
		values = append(values, "q="+url.QueryEscape(query))
	}
	if page > 1 {
		values = append(values, "page="+strconv.Itoa(page))
	}
	if len(values) == 0 {
		return "/mail/" + string(folder)
	}
	return "/mail/" + string(folder) + "?" + strings.Join(values, "&")
}

func folderTitle(folder mailbox.Folder) string {
	if folder == "" {
		return "Inbox"
	}
	return strings.ToUpper(string(folder[:1])) + string(folder[1:])
}
