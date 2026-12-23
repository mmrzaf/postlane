package mail

import (
	"errors"
	"fmt"
	stdmail "net/mail"
	"strings"
	"unicode"

	"postlane/internal/domain/textutil"
)

// Mailbox is one address of an address header, with its display name decoded.
type Mailbox struct {
	Name    string
	Address string
}

// Domain is the lower-case domain of the address, or "" when it has none.
func (m Mailbox) Domain() string {
	at := strings.LastIndexByte(m.Address, '@')
	if at < 0 {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(m.Address[at+1:])), ".")
}

// String renders the mailbox for people: the name stays readable text instead
// of RFC 2047 encoded words, and is quoted only when it has to be. Parsing the
// result yields the same mailbox, so it can be stored and read back.
func (m Mailbox) String() string {
	address := (&stdmail.Address{Address: m.Address}).String()
	if m.Name == "" {
		return strings.TrimSuffix(strings.TrimPrefix(address, "<"), ">")
	}
	plain := m.Name + " " + address
	if parsed, err := ParseMailboxes(plain); err == nil && len(parsed) == 1 && parsed[0] == m {
		return plain
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(m.Name) + `" ` + address
}

// Header renders the mailbox for a message header, with a non-ASCII name as
// RFC 2047 encoded words.
func (m Mailbox) Header() string {
	return (&stdmail.Address{Name: m.Name, Address: m.Address}).String()
}

// FormatMailboxes renders an address list ParseMailboxes can read back.
func FormatMailboxes(mailboxes []Mailbox) string {
	parts := make([]string, len(mailboxes))
	for i, mailbox := range mailboxes {
		parts[i] = mailbox.String()
	}
	return strings.Join(parts, ", ")
}

// ParseMailboxes parses an RFC 5322 address list. Names may be encoded in any
// charset; an empty group such as "undisclosed-recipients:;" is an empty list.
func ParseMailboxes(raw string) ([]Mailbox, error) {
	parser := stdmail.AddressParser{WordDecoder: textutil.HeaderDecoder()}
	addresses, err := parser.ParseList(raw)
	if err != nil {
		return nil, err
	}
	mailboxes := make([]Mailbox, 0, len(addresses))
	for _, address := range addresses {
		mailboxes = append(mailboxes, Mailbox{Name: cleanName(address.Name), Address: textutil.ValidText(address.Address)})
	}
	return mailboxes, nil
}

var errAmbiguousMailbox = errors.New("address header does not name a mailbox")

// ParseReceivedMailboxes is ParseMailboxes for mail written by others. Real
// senders leave names unquoted that need quotes, as in
//
//	billing@example.com <billing@example.com>
//	Doe, Jane <jane@example.com>
//
// Every mail client shows such a header as one sender, so refusing to parse it
// would hide who the message claims to be from. When strict parsing fails, a
// value with a single angle-bracketed address at its end is read that way.
func ParseReceivedMailboxes(raw string) ([]Mailbox, error) {
	raw = textutil.Legacy8Bit(raw)
	mailboxes, err := ParseMailboxes(raw)
	if err == nil {
		return mailboxes, nil
	}
	value := strings.TrimSpace(raw)
	open := strings.IndexByte(value, '<')
	if open < 0 || strings.Count(value, "<") != 1 || strings.IndexByte(value, '>') != len(value)-1 {
		return nil, errAmbiguousMailbox
	}
	address, addressErr := stdmail.ParseAddress(value[open:])
	if addressErr != nil {
		return nil, errAmbiguousMailbox
	}
	name := strings.Trim(strings.TrimSpace(value[:open]), `"`)
	return []Mailbox{{Name: cleanName(textutil.DecodeHeader(name)), Address: textutil.ValidText(address.Address)}}, nil
}

// Authors returns the mailboxes of the From field. DMARC and every check on who
// a message claims to be from depend on it, so a message with no From field, or
// with several, is an error instead of a choice between them.
func Authors(header stdmail.Header) ([]Mailbox, error) {
	fields := header["From"]
	if len(fields) != 1 {
		return nil, fmt.Errorf("message has %d From fields, want one", len(fields))
	}
	authors, err := ParseReceivedMailboxes(fields[0])
	if err != nil {
		return nil, fmt.Errorf("parse From field: %w", err)
	}
	if len(authors) == 0 {
		return nil, errAmbiguousMailbox
	}
	return authors, nil
}

// AuthorDomain is the one domain all authors share, or "" when they have none
// or differ.
func AuthorDomain(authors []Mailbox) string {
	domain := ""
	for i, author := range authors {
		switch current := author.Domain(); {
		case current == "" || i > 0 && current != domain:
			return ""
		default:
			domain = current
		}
	}
	return domain
}

// cleanName keeps a display name on one line of visible text.
func cleanName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, textutil.ValidText(name))
	return strings.Join(strings.Fields(name), " ")
}
