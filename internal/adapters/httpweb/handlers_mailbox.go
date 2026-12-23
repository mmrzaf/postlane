package httpweb

import (
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	stdmime "mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	appdelivery "postlane/internal/application/delivery"
	"postlane/internal/application/mailbox"
	domainmail "postlane/internal/domain/mail"
	"postlane/internal/domain/textutil"
)

type mailboxPageData struct {
	chrome
	List  listPane
	Query string
	// WindowTitle carries the unread count, which is all a background tab shows.
	WindowTitle string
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
	Attachments []mailbox.AttachmentMeta
	To, Cc, Bcc []string
	// Earlier and Later are the rest of the conversation around the message;
	// Folded is the older part of a long one.
	Folded, Earlier, Later []mailbox.MessageSummary
	// Delivery is the per-recipient state of a message this account sent.
	Delivery []appdelivery.RecipientStatus
	// Unsubscribe is how to leave the mailing list the message came from.
	Unsubscribe domainmail.Unsubscribe
	// List is the list the message was opened from.
	List               listPane
	SelfURL            string
	NewerURL, OlderURL string
	Reply              *replyForm
	Flash              *flash
}

// NextURL is where the list beside the message goes on after an action moved
// the message away: the older neighbour, else the newer one, else the list.
func (d messagePageData) NextURL() string {
	return cmp.Or(d.OlderURL, d.NewerURL, d.List.Position.URL())
}

// messageActions are the buttons that move or mark the open message.
type messageActions struct {
	Message  mailbox.MessageDetail
	CSRF     string
	Class    string
	ReturnTo string
}

func newMessageActions(data messagePageData, class, returnTo string) messageActions {
	return messageActions{Message: data.Message, CSRF: data.CSRF, Class: class, ReturnTo: returnTo}
}

// replyForm is the reply written under the message without leaving it.
type replyForm struct {
	To string
	// Others counts the further people a reply to everyone would reach.
	Others        int
	SubmissionKey string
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

func (s *Server) handleMailbox(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	position := listPosition{
		View: mailbox.View(strings.ToLower(r.PathValue("view"))), Query: strings.TrimSpace(r.URL.Query().Get("q")),
		Page: parsePositiveInt(r.URL.Query().Get("page"), 1),
	}
	if !position.View.Valid() {
		s.errorPage(w, r, http.StatusNotFound, "")
		return
	}
	list, err := s.loadList(r.Context(), session.Account.ID, position, s.zone(session.Account))
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	if len(list.Page.Messages) == 0 && position.Page > 1 {
		// The last page was emptied by a move or a delete.
		last := max(1, (list.Page.Total+mailboxPageSize-1)/mailboxPageSize)
		http.Redirect(w, r, position.at(last).URL(), http.StatusSeeOther)
		return
	}
	page, err := s.pageChrome(r, viewTitle(position.View), position.View)
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	data := mailboxPageData{
		chrome: page, List: list, Query: position.Query,
		SelfURL: position.URL(), SelectAll: r.URL.Query().Get("select") == "all",
	}
	data.WindowTitle = page.Title
	if unread := page.Counts[position.View.Folder()]; unread > 0 {
		data.WindowTitle = "(" + strconv.Itoa(unread) + ") " + page.Title
	}
	if position.Query != "" && position.View != mailbox.ViewAll {
		data.SearchAllURL = listPosition{View: mailbox.ViewAll, Query: position.Query}.URL()
	}
	selecting := position.values()
	selecting.Set("select", "all")
	data.SelectAllURL = withQuery("/mail/"+string(position.View), selecting)
	if f, ok := s.takeFlash(w, r); ok {
		data.Flash = &f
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
	position := positionFrom(r.URL.Query(), detail.Folder)
	list, err := s.loadList(r.Context(), session.Account.ID, position, s.zone(session.Account))
	if errors.Is(err, mailbox.ErrInvalidQuery) {
		position = listPosition{View: mailbox.View(detail.Folder), Page: 1}
		list, err = s.loadList(r.Context(), session.Account.ID, position, s.zone(session.Account))
	}
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	page, err := s.pageChrome(r, subjectOrNone(detail.Subject), position.View)
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	data := messagePageData{
		chrome: page, Message: detail, Attachments: listedAttachments(detail), List: list,
		SelfURL: position.MessageURL(detail.MailboxID, detail.Folder),
	}
	data.NewerURL, data.OlderURL = list.neighbours(detail.MailboxID)
	data.Earlier, data.Later = around(conversation, detail.MessageID)
	if n := len(data.Earlier); n > maxEarlierShown {
		data.Folded, data.Earlier = data.Earlier[:n-2], data.Earlier[n-2:]
	}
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
	if data.Reply, err = s.replyForm(r, detail); err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	if f, ok := s.takeFlash(w, r); ok {
		data.Flash = &f
	}
	s.render(w, http.StatusOK, "message", data)
}

// maxEarlierShown is how many earlier messages are listed before the older ones
// are folded, so the open message stays near the top.
const maxEarlierShown = 4

// around splits a conversation at the open message. A message that is not part
// of it, such as one in Trash, has nothing around it.
func around(conversation []mailbox.MessageSummary, messageID string) (earlier, later []mailbox.MessageSummary) {
	for i, message := range conversation {
		if message.MessageID == messageID {
			return conversation[:i], conversation[i+1:]
		}
	}
	return nil, nil
}

func subjectOrNone(subject string) string {
	if strings.TrimSpace(subject) == "" {
		return "(no subject)"
	}
	return subject
}

const (
	pulsePath = "/mail/pulse"
	// pulseRefresh is how many seconds the notice waits before it asks again.
	pulseRefresh = "60"
)

type pulsePageData struct {
	New       int
	CheckedAt time.Time
	Zone      *time.Location
	SignedOut bool
	Failed    bool
}

// handlePulse says in the sidebar whether mail arrived since the page around it
// was loaded. It is a frame that asks again every minute, because the page has
// no script and reloading all of it would drop a selection or a scroll position.
func (s *Server) handlePulse(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	data := pulsePageData{CheckedAt: time.Now(), Zone: s.zone(session.Account)}
	since, err := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	if err != nil {
		s.errorPage(w, r, http.StatusBadRequest, "")
		return
	}
	if data.New, err = s.mailbox.NewSince(r.Context(), session.Account.ID, time.UnixMilli(since)); err != nil {
		s.logger.Warn("check for new mail", "error", err)
		data.Failed = true
	}
	w.Header().Set("Refresh", pulseRefresh)
	s.render(w, http.StatusOK, "pulse", data)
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
	_, _ = fmt.Fprint(w, isolateMessageHTML(detail.HTMLBody, s.inlineImages(r, session.Account.ID, detail.Attachments)).document(messageBaseCSS))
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
	action := r.Form.Get("action")
	if quick, id, ok := strings.Cut(r.Form.Get("one"), ":"); ok {
		// The button on a single row acts on that row, whatever is selected.
		action, ids = quick, []string{id}
	}

	var result flash
	var err error
	switch action {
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
