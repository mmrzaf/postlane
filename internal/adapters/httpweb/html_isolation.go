package httpweb

import "regexp"

// CSP is the primary HTML-mail security boundary. We also remove metadata tags
// that can affect document navigation before the browser parses the message.
// This is deliberately not presented as a general-purpose HTML sanitizer.
var navigationMetadata = regexp.MustCompile(`(?is)<\s*(?:meta|base)\b[^>]*>`)

const strippedNavigationMetadata = "<!-- postlane: stripped navigation metadata -->"

func isolateMessageHTML(value string) string {
	// Do not replace with an empty string. Empty replacement can splice the
	// bytes around a removed tag into a *new* <meta>/<base> token (for example
	// <<meta>meta>). A harmless comment creates a hard separator and keeps the
	// transformation idempotently free of navigation metadata.
	return navigationMetadata.ReplaceAllString(value, strippedNavigationMetadata)
}
