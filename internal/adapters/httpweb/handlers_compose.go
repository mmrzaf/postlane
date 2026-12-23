package httpweb

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"postlane/internal/application/mailbox"
	appstorage "postlane/internal/application/storage"
	"postlane/internal/application/submission"
	"postlane/internal/domain/addressing"
	domainmail "postlane/internal/domain/mail"
)

type composePageData struct {
	chrome
	// SignOff is the signature block placed under new text.
	SignOff string
	// People are suggested while typing a recipient.
	People             []domainmail.Mailbox
	Senders            []submission.SenderIdentity
	From               string
	To                 string
	CC                 string
	BCC                string
	Subject            string
	Body               string
	InReplyTo          string
	References         string
	ForwardMessageID   string
	ForwardAttachments []mailbox.AttachmentMeta
	SubmissionKey      string
	// ReturnTo is where Discard and a sent message lead.
	ReturnTo string
	Error    string
}

func (s *Server) handleComposePage(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	data, err := s.newComposePageData(r)
	if err != nil {
		s.logger.Error("prepare compose page", "error", err, "account_id", session.Account.ID)
		s.errorPage(w, r, http.StatusInternalServerError, "")
		return
	}
	data.Body = withSignature(data.SignOff, "")

	if replyAllID := strings.TrimSpace(r.URL.Query().Get("reply_all")); replyAllID != "" {
		message, err := s.mailbox.Open(r.Context(), session.Account.ID, replyAllID)
		if err != nil {
			s.handleMailboxError(w, r, err)
			return
		}
		populateReplyAll(&data, message)
	} else if replyID := strings.TrimSpace(r.URL.Query().Get("reply")); replyID != "" {
		message, err := s.mailbox.Open(r.Context(), session.Account.ID, replyID)
		if err != nil {
			s.handleMailboxError(w, r, err)
			return
		}
		populateReply(&data, message)
	}
	if forwardID := strings.TrimSpace(r.URL.Query().Get("forward")); forwardID != "" {
		message, err := s.mailbox.Open(r.Context(), session.Account.ID, forwardID)
		if err != nil {
			s.handleMailboxError(w, r, err)
			return
		}
		populateForward(&data, message)
	}
	if listID := strings.TrimSpace(r.URL.Query().Get("unsubscribe")); listID != "" {
		message, err := s.mailbox.Open(r.Context(), session.Account.ID, listID)
		if err != nil {
			s.handleMailboxError(w, r, err)
			return
		}
		leave, err := s.mailbox.Unsubscribe(r.Context(), session.Account.ID, message)
		if err != nil {
			s.handleMailboxError(w, r, err)
			return
		}
		if leave.Address == "" {
			s.errorPage(w, r, http.StatusNotFound, "")
			return
		}
		populateUnsubscribe(&data, message, leave)
	}
	if to := strings.TrimSpace(r.URL.Query().Get("to")); to != "" && data.To == "" {
		data.To = to
	}
	s.render(w, http.StatusOK, "compose", data)
}

// replyForm prepares the reply under an open message, or nil when there is
// nobody to answer or nothing to answer from.
func (s *Server) replyForm(r *http.Request, message mailbox.MessageDetail) (*replyForm, error) {
	if message.Folder == mailbox.FolderTrash || message.Folder == mailbox.FolderSpam {
		return nil, nil
	}
	session := sessionFromContext(r.Context())
	senders, err := s.submission.ListSenders(r.Context(), session.Account.ID)
	if err != nil {
		return nil, err
	}
	data := composePageData{chrome: chrome{Zone: s.zone(session.Account)}, Senders: senders}
	populateReplyAll(&data, message)
	to := mailboxAddresses(data.To)
	if len(senders) == 0 || len(to) == 0 {
		return nil, nil
	}
	form := &replyForm{To: senderName(data.To), Others: len(mailboxAddresses(data.CC))}
	if len(to) > 1 {
		form.To = strconv.Itoa(len(to)) + " people"
	}
	form.SubmissionKey, err = newSubmissionKey()
	return form, err
}

// handleReply sends the reply written under a message, or opens it in the full
// form when asked to or when it cannot be sent as it is.
func (s *Server) handleReply(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	message, err := s.mailbox.Open(r.Context(), session.Account.ID, r.PathValue("id"))
	if err != nil {
		s.handleMailboxError(w, r, err)
		return
	}
	data, err := s.newComposePageData(r)
	if err != nil {
		s.logger.Error("prepare reply", "error", err, "account_id", session.Account.ID)
		s.errorPage(w, r, http.StatusInternalServerError, "")
		return
	}
	action := r.Form.Get("action")
	if action == "all" || r.Form.Get("everyone") != "" {
		populateReplyAll(&data, message)
	} else {
		populateReply(&data, message)
	}
	data.ReturnTo = safeRelative(r.Form.Get("return_to"), data.ReturnTo)
	if key := strings.TrimSpace(r.Form.Get("submission_key")); submissionKeyPattern.MatchString(key) {
		data.SubmissionKey = key
	}
	text := strings.TrimRight(r.Form.Get("body"), " \t\r\n")
	data.Body = text + data.Body
	switch {
	case staleForm(r.Context()):
		data.Error = staleComposeText
		s.render(w, http.StatusConflict, "compose", data)
	case action == "open":
		s.render(w, http.StatusOK, "compose", data)
	case strings.TrimSpace(text) == "":
		data.Error = "Write something before sending."
		s.render(w, http.StatusBadRequest, "compose", data)
	default:
		s.submitCompose(w, r, data, nil)
	}
}

const staleComposeText = "You signed in again after opening this form, so nothing was sent. Check the message, add any attachments again, and send it."

func (s *Server) handleComposeSubmit(w http.ResponseWriter, r *http.Request) {
	session := sessionFromContext(r.Context())
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	data, err := s.newComposePageData(r)
	if err != nil {
		s.logger.Error("prepare compose submission", "error", err, "account_id", session.Account.ID)
		s.errorPage(w, r, http.StatusInternalServerError, "")
		return
	}
	data.From = strings.TrimSpace(r.Form.Get("from"))
	data.To = strings.TrimSpace(r.Form.Get("to"))
	data.CC = strings.TrimSpace(r.Form.Get("cc"))
	data.BCC = strings.TrimSpace(r.Form.Get("bcc"))
	data.Subject = r.Form.Get("subject")
	data.Body = r.Form.Get("body")
	data.InReplyTo = strings.TrimSpace(r.Form.Get("in_reply_to"))
	data.References = strings.TrimSpace(r.Form.Get("references"))
	data.ForwardMessageID = strings.TrimSpace(r.Form.Get("forward_message_id"))
	data.ReturnTo = safeRelative(r.Form.Get("return_to"), data.ReturnTo)
	if key := strings.TrimSpace(r.Form.Get("submission_key")); submissionKeyPattern.MatchString(key) {
		data.SubmissionKey = key
	}

	if staleForm(r.Context()) {
		data.Error = staleComposeText
		s.render(w, http.StatusConflict, "compose", data)
		return
	}

	attachments, err := readComposeAttachments(r, s.cfg.MaxMessageBytes)
	if err != nil {
		data.Error = "Could not read an attachment."
		if errors.Is(err, errAttachmentsTooLarge) {
			data.Error = "Attachments exceed the message size limit."
		}
		s.render(w, http.StatusBadRequest, "compose", data)
		return
	}
	if data.ForwardMessageID != "" {
		forwarded, metas, err := s.forwardedAttachments(r, session.Account.ID, data.ForwardMessageID, s.cfg.MaxMessageBytes)
		if err != nil {
			if errors.Is(err, submission.ErrMessageTooLarge) {
				data.Error = "Forwarded attachments exceed the message size limit."
				s.render(w, http.StatusBadRequest, "compose", data)
				return
			}
			s.handleMailboxError(w, r, err)
			return
		}
		data.ForwardAttachments = metas
		attachments = append(forwarded, attachments...)
	}
	s.submitCompose(w, r, data, attachments)
}

// submitCompose sends the message, or shows the form again with the reason it
// could not be sent.
func (s *Server) submitCompose(w http.ResponseWriter, r *http.Request, data composePageData, attachments []submission.AttachmentInput) {
	session := sessionFromContext(r.Context())
	html := ""
	if strings.TrimSpace(data.Body) != "" {
		html = messageHTML(data.Body, data.SignOff, s.cfg.Brand.Accent)
	}
	result, err := s.submission.SubmitCompose(r.Context(), submission.ComposeInput{
		AccountID:     session.Account.ID,
		From:          data.From,
		To:            []string{data.To},
		CC:            []string{data.CC},
		BCC:           []string{data.BCC},
		Subject:       data.Subject,
		TextBody:      data.Body,
		HTMLBody:      html,
		Attachments:   attachments,
		InReplyTo:     data.InReplyTo,
		References:    data.References,
		SubmissionKey: data.SubmissionKey,
	})
	if err != nil {
		status := http.StatusBadRequest
		var rejected submission.RejectedRecipientError
		switch {
		case errors.As(err, &rejected):
			data.Error = "There is no mailbox for " + rejected.Address + "."
		case errors.Is(err, submission.ErrUnauthorizedSender):
			data.Error = "That From address is not authorized for your account."
		case errors.Is(err, submission.ErrNoRecipients), errors.Is(err, submission.ErrInvalidRecipient):
			data.Error = "Enter at least one valid recipient address."
		case errors.Is(err, submission.ErrTooManyRecipients):
			data.Error = "This message has too many recipients."
		case errors.Is(err, submission.ErrMessageTooLarge):
			data.Error = "The encoded message is larger than the server limit."
		case errors.Is(err, submission.ErrInvalidMessage):
			data.Error = "The message contains invalid header data."
		case errors.Is(err, submission.ErrMessageIDReused):
			status = http.StatusConflict
			data.Error = "This form was already sent. Open Compose again to write a new message."
		case errors.Is(err, submission.ErrRateLimited):
			status = http.StatusTooManyRequests
			w.Header().Set("Retry-After", "300")
			data.Error = "You are sending messages too quickly. Try again in a few minutes."
		case errors.Is(err, appstorage.ErrMailboxQuotaExceeded):
			status = http.StatusInsufficientStorage
			data.Error = "Your mailbox storage quota is full. Permanently delete mail from Trash and try again."
		case errors.Is(err, appstorage.ErrSystemStorageExceeded):
			status = http.StatusServiceUnavailable
			w.Header().Set("Retry-After", "300")
			data.Error = "Mail storage is temporarily full. Try again later."
		default:
			s.logger.Error("queue composed message", "error", err, "account_id", session.Account.ID)
			s.errorPage(w, r, http.StatusInternalServerError, "")
			return
		}
		s.render(w, status, "compose", data)
		return
	}
	s.metric("webmail_messages_submitted_total")
	sent := flash{Kind: flashSent, Count: 1}
	if result.SentCopyID != "" {
		sent.IDs = []string{result.SentCopyID}
	}
	s.setFlash(w, sent)
	http.Redirect(w, r, data.ReturnTo, http.StatusSeeOther)
}

func (s *Server) newComposePageData(r *http.Request) (composePageData, error) {
	session := sessionFromContext(r.Context())
	senders, err := s.submission.ListSenders(r.Context(), session.Account.ID)
	if err != nil {
		return composePageData{}, err
	}
	page, err := s.pageChrome(r, "New message", "")
	if err != nil {
		return composePageData{}, err
	}
	people, err := s.mailbox.Correspondents(r.Context(), session.Account.ID)
	if err != nil {
		// Suggestions are a convenience; writing mail does not depend on them.
		s.logger.Warn("address suggestions unavailable", "error", err, "account_id", session.Account.ID)
	}
	data := composePageData{chrome: page, People: people, Senders: senders, SignOff: s.signOff(session.Account.DisplayName, session.Account.Signature)}
	key, err := newSubmissionKey()
	if err != nil {
		return composePageData{}, err
	}
	data.SubmissionKey = key
	data.ReturnTo = "/mail/sent"
	for _, sender := range senders {
		if data.From == "" || sender.Default {
			data.From = sender.Address
		}
		if sender.Default {
			break
		}
	}
	return data, nil
}

func populateReply(data *composePageData, message mailbox.MessageDetail) {
	data.Title = "Reply"
	data.ReturnTo = "/messages/" + message.MailboxID
	if message.Folder == mailbox.FolderSent {
		// Replying to one's own message continues it to the same people.
		data.From = preferredReplySender(data.Senders, mailboxAddress(message.From), data.From)
		data.To = strings.Join(recipientsOfType(message, "to"), ", ")
	} else {
		data.From = preferredReplySender(data.Senders, message.EnvelopeRecipient, data.From)
		data.To = replyAddress(message)
	}
	data.Subject = prefixedSubject(message.Subject, "Re:")
	data.InReplyTo = strings.TrimSpace(message.InternetMessageID)
	data.References = domainmail.ReplyReferences(message.References, message.InReplyTo, message.InternetMessageID)
	data.Body = withSignature(data.SignOff, quoteMessage(message, data.Zone))
}

func recipientsOfType(message mailbox.MessageDetail, kind string) []string {
	var addresses []string
	for _, recipient := range message.Recipients {
		if recipient.Type == kind {
			addresses = append(addresses, recipient.Address)
		}
	}
	return addresses
}

func populateReplyAll(data *composePageData, message mailbox.MessageDetail) {
	populateReply(data, message)
	data.Title = "Reply all"
	seen := map[string]struct{}{}
	for _, primary := range mailboxAddresses(data.To) {
		seen[strings.ToLower(primary)] = struct{}{}
	}
	var cc []string
	for _, recipient := range message.Recipients {
		if recipient.Type != "to" && recipient.Type != "cc" {
			continue
		}
		address := mailboxAddress(recipient.Address)
		if address == "" || isOwnReplyAddress(address, data.Senders, message.EnvelopeRecipient) {
			continue
		}
		key := strings.ToLower(address)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		cc = append(cc, address)
	}
	data.CC = strings.Join(cc, ", ")
}

func populateForward(data *composePageData, message mailbox.MessageDetail) {
	data.Title = "Forward"
	data.ReturnTo = "/messages/" + message.MailboxID
	data.Subject = prefixedSubject(message.Subject, "Fwd:")
	data.ForwardMessageID = message.MailboxID
	data.ForwardAttachments = append([]mailbox.AttachmentMeta(nil), message.Attachments...)
	data.Body = withSignature(data.SignOff, "---------- Forwarded message ----------\n"+
		"From: "+nonemptyString(message.From, message.EnvelopeSender)+"\n"+
		"Subject: "+nonemptyString(message.Subject, "(no subject)")+"\n\n"+message.ReadableText())
}

// populateUnsubscribe prepares the message that leaves a mailing list. It goes
// out from the subscribed address and says only what the list asked for.
func populateUnsubscribe(data *composePageData, message mailbox.MessageDetail, leave domainmail.Unsubscribe) {
	data.Title = "Unsubscribe"
	data.ReturnTo = "/messages/" + message.MailboxID
	data.From = preferredReplySender(data.Senders, message.EnvelopeRecipient, data.From)
	data.To = leave.Address
	data.Subject = nonemptyString(leave.Subject, "unsubscribe")
	data.Body = nonemptyString(leave.Body, "unsubscribe")
}

func preferredReplySender(senders []submission.SenderIdentity, envelopeRecipient, fallback string) string {
	candidate := strings.TrimSpace(envelopeRecipient)
	for _, sender := range senders {
		if strings.EqualFold(sender.Address, candidate) {
			return sender.Address
		}
	}
	local, domain, _, err := addressing.ParseAddress(candidate)
	if err == nil {
		if base, _, ok := addressing.SplitPlusAddress(local); ok {
			baseAddress := base + "@" + domain
			for _, sender := range senders {
				if strings.EqualFold(sender.Address, baseAddress) {
					return sender.Address
				}
			}
		}
	}
	return fallback
}

// replyAddress is where a reply goes: Reply-To, else From. The envelope sender
// is often a bounce address, so it serves only when the message names no author.
func replyAddress(message mailbox.MessageDetail) string {
	for _, value := range []string{message.ReplyTo, message.From} {
		if parsed, err := domainmail.ParseReceivedMailboxes(value); err == nil && len(parsed) > 0 {
			return domainmail.FormatMailboxes(parsed)
		}
	}
	if strings.TrimSpace(message.From) != "" {
		return ""
	}
	return strings.TrimSpace(message.EnvelopeSender)
}

func mailboxAddresses(value string) []string {
	parsed, err := domainmail.ParseReceivedMailboxes(value)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(parsed))
	for _, mailbox := range parsed {
		if normalized, err := addressing.NormalizeMailbox(mailbox.Address); err == nil {
			out = append(out, normalized)
		}
	}
	return out
}

func mailboxAddress(value string) string {
	if addresses := mailboxAddresses(value); len(addresses) == 1 {
		return addresses[0]
	}
	return ""
}

func isOwnReplyAddress(value string, senders []submission.SenderIdentity, envelopeRecipient string) bool {
	candidate := mailboxAddress(value)
	if candidate == "" {
		return false
	}
	for _, sender := range senders {
		if strings.EqualFold(candidate, sender.Address) {
			return true
		}
	}
	envelope := mailboxAddress(envelopeRecipient)
	if envelope != "" && strings.EqualFold(candidate, envelope) {
		return true
	}
	local, domain, _, err := addressing.ParseAddress(candidate)
	if err == nil {
		if base, _, ok := addressing.SplitPlusAddress(local); ok {
			baseAddress := base + "@" + domain
			for _, sender := range senders {
				if strings.EqualFold(baseAddress, sender.Address) {
					return true
				}
			}
		}
	}
	return false
}

func prefixedSubject(subject, prefix string) string {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return prefix
	}
	if strings.HasPrefix(strings.ToLower(subject), strings.ToLower(prefix)) {
		return subject
	}
	return prefix + " " + subject
}

func quoteMessage(message mailbox.MessageDetail, zone *time.Location) string {
	body := message.ReadableText()
	if strings.TrimSpace(body) == "" {
		body = "(message has no plain-text body)"
	}
	lines := strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	for i := range lines {
		lines[i] = "> " + lines[i]
	}
	return fmt.Sprintf("On %s, %s wrote:\n%s", message.ReceivedAt.In(zone).Format("02 Jan 2006 15:04"), nonemptyString(message.From, message.EnvelopeSender), strings.Join(lines, "\n"))
}

func (s *Server) forwardedAttachments(r *http.Request, accountID, mailboxID string, maxBytes int64) ([]submission.AttachmentInput, []mailbox.AttachmentMeta, error) {
	message, err := s.mailbox.Open(r.Context(), accountID, mailboxID)
	if err != nil {
		return nil, nil, err
	}
	attachments := make([]submission.AttachmentInput, 0, len(message.Attachments))
	var total int64
	for _, meta := range message.Attachments {
		if meta.SizeBytes < 0 || total+meta.SizeBytes > maxBytes {
			return nil, nil, submission.ErrMessageTooLarge
		}
		attachment, err := s.mailbox.Attachment(r.Context(), accountID, meta.ID)
		if err != nil {
			return nil, nil, err
		}
		total += int64(len(attachment.Content))
		if total > maxBytes {
			return nil, nil, submission.ErrMessageTooLarge
		}
		attachments = append(attachments, submission.AttachmentInput{Filename: attachment.Filename, ContentType: attachment.ContentType, Content: attachment.Content})
	}
	return attachments, append([]mailbox.AttachmentMeta(nil), message.Attachments...), nil
}

var (
	errAttachmentUnreadable = errors.New("attachment could not be read")
	errAttachmentsTooLarge  = errors.New("attachments exceed the message size limit")
)

func readComposeAttachments(r *http.Request, maxBytes int64) ([]submission.AttachmentInput, error) {
	if r.MultipartForm == nil {
		return nil, nil
	}
	files := r.MultipartForm.File["attachments"]
	attachments := make([]submission.AttachmentInput, 0, len(files))
	var total int64
	for _, header := range files {
		if header.Filename == "" && header.Size == 0 {
			// The file field was left empty.
			continue
		}
		file, err := header.Open()
		if err != nil {
			return nil, errAttachmentUnreadable
		}
		remaining := maxBytes - total
		content, readErr := io.ReadAll(io.LimitReader(file, remaining+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil {
			return nil, errAttachmentUnreadable
		}
		if int64(len(content)) > remaining {
			return nil, errAttachmentsTooLarge
		}
		total += int64(len(content))
		contentType := strings.TrimSpace(header.Header.Get("Content-Type"))
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		attachments = append(attachments, submission.AttachmentInput{Filename: header.Filename, ContentType: contentType, Content: content})
	}
	return attachments, nil
}

func nonemptyString(value, fallback string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
}

var submissionKeyPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func newSubmissionKey() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate submission key: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}
