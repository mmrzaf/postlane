package httpweb

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"

	"postlane/internal/application/mailbox"
)

// listPosition is a place in the mail: a view, a search in it and a page. A
// message opened from a list carries it, so the list beside the message, the
// way back and the neighbouring messages are those of the list it came from.
type listPosition struct {
	View  mailbox.View
	Query string
	Page  int
}

// positionFrom reads the position a message was opened from. Without one, or
// with one that does not exist, it is the first page of the message's folder.
func positionFrom(values url.Values, folder mailbox.Folder) listPosition {
	position := listPosition{
		View: mailbox.View(values.Get("in")), Query: strings.TrimSpace(values.Get("q")), Page: parsePositiveInt(values.Get("page"), 1),
	}
	if !position.View.Valid() {
		return listPosition{View: mailbox.View(folder), Page: 1}
	}
	return position
}

func (p listPosition) values() url.Values {
	values := url.Values{}
	if p.Query != "" {
		values.Set("q", p.Query)
	}
	if p.Page > 1 {
		values.Set("page", strconv.Itoa(p.Page))
	}
	return values
}

// URL is the list itself.
func (p listPosition) URL() string {
	return withQuery("/mail/"+string(p.View), p.values())
}

// ReturnURL is the list scrolled to the message that was open.
func (p listPosition) ReturnURL(mailboxID string) string { return p.URL() + "#m-" + mailboxID }

// MessageURL opens a message of this list. The fragment keeps its row in sight
// where the list is shown beside it.
func (p listPosition) MessageURL(mailboxID string, folder mailbox.Folder) string {
	values := p.values()
	if len(values) > 0 || p.View != mailbox.View(folder) {
		values.Set("in", string(p.View))
	}
	return withQuery("/messages/"+mailboxID, values) + "#m-" + mailboxID
}

func (p listPosition) at(page int) listPosition {
	p.Page = page
	return p
}

func withQuery(path string, values url.Values) string {
	if len(values) == 0 {
		return path
	}
	return path + "?" + values.Encode()
}

// messageGroup is a run of messages under one date heading.
type messageGroup struct {
	Label    string
	Messages []mailbox.MessageSummary
}

// listPane is one page of a list, shown alone or beside an open message.
type listPane struct {
	Position listPosition
	Page     mailbox.Page
	Groups   []messageGroup
	NewerURL string
	OlderURL string
}

const mailboxPageSize = 50

func (s *Server) loadList(ctx context.Context, accountID string, position listPosition, zone *time.Location) (listPane, error) {
	page, err := s.mailbox.List(ctx, accountID, mailbox.ListOptions{
		View: position.View, Query: position.Query, Limit: mailboxPageSize, Offset: (position.Page - 1) * mailboxPageSize,
	})
	if err != nil {
		return listPane{}, err
	}
	pane := listPane{Position: position, Page: page, Groups: groupByDate(page.Messages, time.Now(), zone)}
	if position.Page > 1 {
		pane.NewerURL = position.at(position.Page - 1).URL()
	}
	if page.Offset+len(page.Messages) < page.Total {
		pane.OlderURL = position.at(position.Page + 1).URL()
	}
	return pane, nil
}

// neighbours are the messages above and below the open one on this page, or ""
// at its ends.
func (p listPane) neighbours(mailboxID string) (newer, older string) {
	messages := p.Page.Messages
	for i, message := range messages {
		if message.MailboxID != mailboxID {
			continue
		}
		if i > 0 {
			newer = p.Position.MessageURL(messages[i-1].MailboxID, messages[i-1].Folder)
		}
		if i+1 < len(messages) {
			older = p.Position.MessageURL(messages[i+1].MailboxID, messages[i+1].Folder)
		}
	}
	return newer, older
}

// groupByDate puts consecutive messages of the same period under one heading:
// finer for recent mail, by month further back.
func groupByDate(messages []mailbox.MessageSummary, now time.Time, zone *time.Location) []messageGroup {
	var groups []messageGroup
	for _, message := range messages {
		label := periodLabel(now, message.ReceivedAt, zone)
		if len(groups) == 0 || groups[len(groups)-1].Label != label {
			groups = append(groups, messageGroup{Label: label})
		}
		last := &groups[len(groups)-1]
		last.Messages = append(last.Messages, message)
	}
	return groups
}

func periodLabel(now, t time.Time, zone *time.Location) string {
	now, t = now.In(zone), t.In(zone)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, zone)
	switch {
	case !t.Before(today):
		return "Today"
	case !t.Before(today.AddDate(0, 0, -1)):
		return "Yesterday"
	case !t.Before(today.AddDate(0, 0, -6)):
		return "Last 7 days"
	case t.Year() == now.Year() && t.Month() == now.Month():
		return "Earlier this month"
	case t.Year() == now.Year():
		return t.Format("January")
	default:
		return t.Format("January 2006")
	}
}

// rowView is what one row of a list shows.
type rowView struct {
	mailbox.MessageSummary
	URL     string
	Zone    *time.Location
	Current bool
	// ShowFolder tells where the message is, in a list that spans folders.
	ShowFolder bool
}

func newRowView(list listPane, message mailbox.MessageSummary, zone *time.Location, currentID string) rowView {
	return rowView{
		MessageSummary: message, URL: list.Position.MessageURL(message.MailboxID, message.Folder), Zone: zone,
		Current: message.MailboxID == currentID, ShowFolder: list.Position.View.Folder() == "",
	}
}
