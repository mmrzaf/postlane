package httpweb

import (
	"encoding/base64"
	"errors"
	"fmt"
	stdmime "mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	appdelivery "postlane/internal/application/delivery"
	"postlane/internal/application/mailbox"
	domainmail "postlane/internal/domain/mail"
	"postlane/internal/domain/textutil"
)

type mailboxPageData struct {
	chrome
	Page       mailbox.Page
	Query      string
	PageNumber int
	PrevURL    string
	NextURL    string
	// SelfURL is this list without the selection, where actions return.
	SelfURL      string
	SelectAllURL string
	SelectAll    bool
	// SearchAllURL repeats a search within one view over all mail.
	SearchAllURL string
	Flash        *flash
}

type messagePageData struct {
	chrome
	Message mailbox.MessageDetail
	// Attachments omits inline images the HTML body already shows.
	Attachments  []mailbox.AttachmentMeta
	To, Cc, Bcc  []string
	Conversation []mailbox.MessageSummary
	// Delivery is the per-recipient state of a message this account sent.
	Delivery []appdelivery.RecipientStatus
	// Unsubscribe is how to leave the mailing list the message came from.
	Unsubscribe domainmail.Unsubscribe
}

// addressees splits a message's header recipients for display. Bcc is shown
// only on the sender's own Sent copy: a recipient must never learn who else
// was blind-copied, even if storage handed the list over.
func addressees(detail mailbox.MessageDetail) (to, cc, bcc []string) {
	for _, recipient := range detail.Recipients {
		switch recipient.Type {
		case "to":
			to = append(to, recipient.Address)
		case "cc":
			cc = append(cc, recipient.Address)
		case "bcc":
			if detail.Folder == mailbox.FolderSent {
				bcc = append(bcc, recipient.Address)
			}
		}
	}
	return to, cc, bcc
}

// confirmPageData asks before an action that cannot be undone.
type confirmPageData struct {
	chrome
	Heading   string
	Body      string
	Action    string
	Button    string
	CancelURL string
	Fields    []hiddenField
}

type hiddenField struct{ Name, Value string }

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	http.Redirect(w, r, "/mail/inbox", http.StatusSeeOther)
}

const mailboxPageSize = 50

func (s *Server) handleMailbox(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	view := mailbox.View(strings.ToLower(r.PathValue("view")))
	if !view.Valid() {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	pageNumber := parsePositiveInt(r.URL.Query().Get("page"), 1)
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	list, err := s.mailbox.List(r.Context(), session.Account.ID, mailbox.ListOptions{
		View: view, Query: query, Limit: mailboxPageSize, Offset: (pageNumber - 1) * mailboxPageSize,
	})
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	if len(list.Messages) == 0 && pageNumber > 1 {
		// The last page was emptied by a move or a delete.
		last := max(1, (list.Total+mailboxPageSize-1)/mailboxPageSize)
		http.Redirect(w, r, mailboxURL(view, query, last), http.StatusSeeOther)
		return
	}
	page, err := s.pageChrome(r, viewTitle(view), view)
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	data := mailboxPageData{
		chrome: page, Page: list, Query: query, PageNumber: pageNumber,
		SelfURL: mailboxURL(view, query, pageNumber), SelectAll: r.URL.Query().Get("select") == "all",
	}
	if query != "" && view != mailbox.ViewAll {
		data.SearchAllURL = mailboxURL(mailbox.ViewAll, query, 1)
	}
	if strings.Contains(data.SelfURL, "?") {
		data.SelectAllURL = data.SelfURL + "&select=all"
	} else {
		data.SelectAllURL = data.SelfURL + "?select=all"
	}
	if f, ok := s.takeFlash(w, r); ok {
		data.Flash = &f
	}
	if pageNumber > 1 {
		data.PrevURL = mailboxURL(view, query, pageNumber-1)
	}
	if list.Offset+len(list.Messages) < list.Total {
		data.NextURL = mailboxURL(view, query, pageNumber+1)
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
	conversation, err := s.mailbox.Conversation(r.Context(), session.Account.ID, detail)
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	title := detail.Subject
	if title == "" {
		title = "(no subject)"
	}
	page, err := s.pageChrome(r, title, mailbox.View(detail.Folder))
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	data := messagePageData{chrome: page, Message: detail, Attachments: listedAttachments(detail), Conversation: conversation}
	data.To, data.Cc, data.Bcc = addressees(detail)
	if data.Unsubscribe, err = s.mailbox.Unsubscribe(r.Context(), session.Account.ID, detail); err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	if detail.Folder == mailbox.FolderSent {
		status, err := s.statuses.MessageStatus(r.Context(), session.Account.ID, detail.TraceID)
		switch {
		case err == nil:
			data.Delivery = status.Recipients
		case !errors.Is(err, appdelivery.ErrMessageNotFound):
			s.handleMailboxError(w, r, err)
			return
		}
	}
	s.render(w, http.StatusOK, "message", data)
}

type originalPageData struct {
	chrome
	MailboxID string
	Subject   string
	Headers   string
}

// handleOriginal shows a message's headers as they arrived.
func (s *Server) handleOriginal(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	detail, err := s.mailbox.Open(r.Context(), session.Account.ID, r.PathValue("id"))
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	headers, err := s.mailbox.Headers(r.Context(), session.Account.ID, detail.MailboxID)
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	page, err := s.pageChrome(r, "Original message", mailbox.View(detail.Folder))
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	s.render(w, http.StatusOK, "original", originalPageData{
		chrome: page, MailboxID: detail.MailboxID, Subject: detail.Subject,
		Headers: textutil.ValidText(textutil.Legacy8Bit(strings.ReplaceAll(string(headers), "\r\n", "\n"))),
	})
}

// handleOriginalDownload serves the complete message as an .eml file.
func (s *Server) handleOriginalDownload(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	mailboxID := r.PathValue("id")
	original, err := s.mailbox.Original(r.Context(), session.Account.ID, mailboxID)
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	s.serveDownload(w, "message/rfc822", "message-"+mailboxID[:8]+".eml", original)
}

func (s *Server) handleMessageHTML(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	detail, err := s.mailbox.Open(r.Context(), session.Account.ID, r.PathValue("id"))
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	if strings.TrimSpace(detail.HTMLBody) == "" {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}

	// This response is deliberately a different security boundary from the
	// webmail chrome. No scripts, network resources, forms, frames, objects or
	// same-origin privileges are granted to message HTML.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "sandbox allow-popups allow-popups-to-escape-sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "private, no-store")
	s.extendTransfer(w, false)
	_, _ = fmt.Fprint(w, isolateMessageHTML(detail.HTMLBody, s.inlineImages(r, session.Account.ID, detail.Attachments)))
}

func listedAttachments(detail mailbox.MessageDetail) []mailbox.AttachmentMeta {
	inline := inlineContentIDs(detail.HTMLBody)
	listed := make([]mailbox.AttachmentMeta, 0, len(detail.Attachments))
	for _, attachment := range detail.Attachments {
		shown := attachment.ContentID != "" && inline[strings.ToLower(attachment.ContentID)] &&
			strings.HasPrefix(attachment.ContentType, "image/") && attachment.SizeBytes <= maxInlineImageBytes
		if !shown {
			listed = append(listed, attachment)
		}
	}
	return listed
}

// Inline images are embedded as data: URLs rather than linked: the message
// frame is an opaque-origin sandbox, so a linked image would load without the
// session cookie, and embedding keeps every network image blocked by the CSP.
const (
	maxInlineImageBytes      = 5 << 20
	maxInlineImageTotalBytes = 15 << 20
)

func (s *Server) inlineImages(r *http.Request, accountID string, attachments []mailbox.AttachmentMeta) inlineImageResolver {
	byContentID := make(map[string]mailbox.AttachmentMeta)
	for _, attachment := range attachments {
		if attachment.ContentID != "" && attachment.SizeBytes <= maxInlineImageBytes {
			byContentID[strings.ToLower(attachment.ContentID)] = attachment
		}
	}
	budget := int64(maxInlineImageTotalBytes)
	embedded := make(map[string]string)
	return func(contentID string) (string, bool) {
		meta, ok := byContentID[strings.ToLower(contentID)]
		if !ok {
			return "", false
		}
		if dataURL, done := embedded[meta.ID]; done {
			return dataURL, dataURL != ""
		}
		embedded[meta.ID] = ""
		if meta.SizeBytes > budget {
			return "", false
		}
		attachment, err := s.mailbox.Attachment(r.Context(), accountID, meta.ID)
		if err != nil {
			s.logger.Warn("inline image unavailable", "error", err, "attachment_id", meta.ID)
			return "", false
		}
		// The declared type is the sender's claim; the bytes decide.
		mediaType := http.DetectContentType(attachment.Content)
		if !slices.Contains(rasterImageTypes, mediaType) {
			return "", false
		}
		budget -= int64(len(attachment.Content))
		dataURL := "data:" + mediaType + ";base64," + base64.StdEncoding.EncodeToString(attachment.Content)
		embedded[meta.ID] = dataURL
		return dataURL, true
	}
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
	s.serveDownload(w, contentType, filename, attachment.Content)
}

// serveDownload sends the sender's bytes as a file. Should a client ever
// render one instead of saving it, it runs with no origin, scripts or network.
func (s *Server) serveDownload(w http.ResponseWriter, contentType, filename string, content []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", stdmime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Content-Length", strconv.FormatInt(int64(len(content)), 10))
	s.extendTransfer(w, false)
	w.Header().Set("Cache-Control", "private, no-store")
	_, _ = w.Write(content)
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

// handleBatch applies one action to the selected messages, from the list or
// from a single message, and returns where the action started. Moves leave a
// notice with Undo; permanent deletion asks first.
func (s *Server) handleBatch(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	accountID := session.Account.ID
	ids := r.Form["id"]
	from := mailbox.Folder(r.Form.Get("from"))
	if !from.Valid() {
		from = mailbox.FolderInbox
	}
	returnTo := safeRelative(r.Form.Get("return_to"), "/mail/"+string(from))

	var result flash
	var err error
	switch action := r.Form.Get("action"); action {
	case "archive", "inbox", "spam", "trash":
		var moved []mailbox.Moved
		moved, err = s.mailbox.Move(r.Context(), accountID, ids, mailbox.Folder(action))
		result = flash{Kind: flashMoved, Folder: mailbox.Folder(action), Count: len(moved), IDs: mailbox.MovedIDs(moved)}
	case "read", "unread":
		err = s.mailbox.SetRead(r.Context(), accountID, ids, action == "read")
		result = flash{Kind: flashMarkedRead, Count: len(ids)}
		if action == "unread" {
			result.Kind = flashMarkedNew
		}
	case "restore":
		var restored []mailbox.Moved
		restored, err = s.mailbox.Restore(r.Context(), accountID, ids, from)
		result = flash{Kind: flashRestored, Folder: mailbox.CommonFolder(restored), Count: len(restored)}
	case "delete":
		if r.Form.Get("confirm") != "yes" {
			s.confirmDeleteForever(w, r, ids, returnTo)
			return
		}
		var deleted int
		deleted, err = s.mailbox.DeleteForever(r.Context(), accountID, ids)
		result = flash{Kind: flashDeleted, Count: deleted}
	default:
		s.errorPage(w, r, http.StatusBadRequest, "")
		return
	}
	switch {
	case errors.Is(err, mailbox.ErrNothingSelected):
		result = flash{Kind: flashNoSelection}
	case err != nil:
		s.handleMailboxError(w, r, err)
		return
	}
	if result.Count > 0 || result.Kind == flashNoSelection {
		s.setFlash(w, result)
	}
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

func (s *Server) confirmDeleteForever(w http.ResponseWriter, r *http.Request, ids []string, returnTo string) {
	if len(ids) == 0 {
		s.setFlash(w, flash{Kind: flashNoSelection})
		http.Redirect(w, r, returnTo, http.StatusSeeOther)
		return
	}
	if len(ids) > mailbox.MaxSelection {
		s.errorPage(w, r, http.StatusBadRequest, "")
		return
	}
	page, err := s.pageChrome(r, "Delete forever", mailbox.View(mailbox.FolderTrash))
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	body := "The selected message will be deleted permanently. This cannot be undone."
	if len(ids) > 1 {
		body = "The " + strconv.Itoa(len(ids)) + " selected messages will be deleted permanently. This cannot be undone."
	}
	fields := []hiddenField{{"action", "delete"}, {"confirm", "yes"}, {"from", string(mailbox.FolderTrash)}, {"return_to", returnTo}}
	for _, id := range ids {
		fields = append(fields, hiddenField{"id", id})
	}
	s.render(w, http.StatusOK, "confirm", confirmPageData{
		chrome: page, Heading: "Delete forever?", Body: body, Action: "/mail/batch",
		Button: "Delete forever", CancelURL: returnTo, Fields: fields,
	})
}

func (s *Server) handleEmptyTrashConfirm(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	trash, err := s.mailbox.List(r.Context(), session.Account.ID, mailbox.ListOptions{View: mailbox.View(mailbox.FolderTrash), Limit: 1})
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	if trash.Total == 0 {
		http.Redirect(w, r, "/mail/trash", http.StatusSeeOther)
		return
	}
	page, err := s.pageChrome(r, "Empty trash", mailbox.View(mailbox.FolderTrash))
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	body := "The message in Trash will be deleted permanently. This cannot be undone."
	if trash.Total > 1 {
		body = "All " + strconv.Itoa(trash.Total) + " messages in Trash will be deleted permanently. This cannot be undone."
	}
	s.render(w, http.StatusOK, "confirm", confirmPageData{
		chrome: page, Heading: "Empty trash?", Body: body, Action: "/mail/trash/empty",
		Button: "Empty trash", CancelURL: "/mail/trash",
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
	result := flash{Kind: flashEmptied}
	if more {
		result.Kind = flashPartial
	}
	s.setFlash(w, result)
	http.Redirect(w, r, "/mail/trash", http.StatusSeeOther)
}

func (s *Server) handleMailboxError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, mailbox.ErrMessageNotFound), errors.Is(err, mailbox.ErrAttachmentNotFound):
		s.errorPage(w, r, http.StatusNotFound, "")
	case errors.Is(err, mailbox.ErrInvalidFolder), errors.Is(err, mailbox.ErrInvalidQuery), errors.Is(err, mailbox.ErrTooManySelected):
		s.errorPage(w, r, http.StatusBadRequest, "")
	default:
		s.logger.Error("mailbox request failed", "error", err, "method", r.Method, "path", r.URL.Path)
		s.errorPage(w, r, http.StatusInternalServerError, "")
	}
}

func parsePositiveInt(value string, fallback int) int {
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > 1_000_000 {
		return fallback
	}
	return n
}

func mailboxURL(view mailbox.View, query string, page int) string {
	values := url.Values{}
	if query != "" {
		values.Set("q", query)
	}
	if page > 1 {
		values.Set("page", strconv.Itoa(page))
	}
	if len(values) == 0 {
		return "/mail/" + string(view)
	}
	return "/mail/" + string(view) + "?" + values.Encode()
}

// viewTitle names a view for people; a page without one is Inbox.
func viewTitle(view mailbox.View) string {
	switch view {
	case "":
		return "Inbox"
	case mailbox.ViewAll:
		return "All mail"
	default:
		return strings.ToUpper(string(view[:1])) + string(view[1:])
	}
}

func folderTitle(folder mailbox.Folder) string { return viewTitle(mailbox.View(folder)) }
