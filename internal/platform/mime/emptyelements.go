package mime

import (
	"strings"

	"golang.org/x/net/html"
)

// swallowingElements hide everything up to their end tag from the reader.
var swallowingElements = map[string]bool{
	"iframe": true, "noembed": true, "noframes": true, "noscript": true, "object": true,
	"script": true, "style": true, "template": true, "textarea": true, "title": true, "xmp": true,
}

// ExpandEmptyElements writes "<title/>" as "<title></title>", and likewise for
// every element that hides what follows it. Mail generated from XML uses the
// short form for an empty element, but HTML ignores the slash, so the message
// itself would become the title. Everything else is returned as it was.
func ExpandEmptyElements(value string) string {
	if !strings.Contains(value, "/>") {
		return value
	}
	var out strings.Builder
	out.Grow(len(value))
	z := html.NewTokenizer(strings.NewReader(value))
	for {
		tt := z.Next()
		raw := string(z.Raw())
		if tt == html.SelfClosingTagToken {
			if name, _ := z.TagName(); swallowingElements[string(name)] {
				z.NextIsNotRawText()
				raw = "<" + string(name) + "></" + string(name) + ">"
			}
		}
		out.WriteString(raw)
		if tt == html.ErrorToken {
			return out.String()
		}
	}
}
