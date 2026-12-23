package mailbox

import "strings"

// Search is a parsed query: free text plus the fields it is narrowed to. All
// parts must match.
type Search struct {
	// Text is matched against senders, subjects, bodies and recipients.
	Text          string
	From          []string
	To            []string
	Subject       []string
	HasAttachment bool
}

// ParseSearch reads from:, to:, subject: and has:attachment out of a query. A
// value with spaces is quoted, as in from:"Jane Doe". Anything else, including
// an operator without a value, stays part of the text.
func ParseSearch(query string) Search {
	var search Search
	var text []string
	for _, term := range splitTerms(query) {
		operator, value, found := strings.Cut(term, ":")
		value = strings.TrimSpace(strings.ReplaceAll(value, `"`, ""))
		if !found || value == "" {
			text = append(text, term)
			continue
		}
		switch strings.ToLower(operator) {
		case "from":
			search.From = append(search.From, value)
		case "to":
			search.To = append(search.To, value)
		case "subject":
			search.Subject = append(search.Subject, value)
		case "has":
			if value = strings.ToLower(value); value != "attachment" && value != "attachments" {
				text = append(text, term)
				continue
			}
			search.HasAttachment = true
		default:
			text = append(text, term)
		}
	}
	search.Text = strings.Join(text, " ")
	return search
}

// splitTerms splits at spaces outside double quotes.
func splitTerms(query string) []string {
	quoted := false
	return strings.FieldsFunc(query, func(r rune) bool {
		if r == '"' {
			quoted = !quoted
		}
		return !quoted && (r == ' ' || r == '\t')
	})
}
