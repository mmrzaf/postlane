package mail

import (
	"strings"
	"unicode/utf8"
)

// maxReplyReferencesBytes keeps a generated References field well inside the
// submission bound and the 998-octet line limit once folded.
const maxReplyReferencesBytes = 3000

// MessageIDs returns the bracketed msg-ids in a header such as References.
// Past max entries (no bound when max <= 0) it keeps the first, which names
// the thread root, and the newest max-1. Text outside angle brackets
// (comments, legacy phrases) is ignored, and ids containing whitespace or
// brackets are dropped.
func MessageIDs(raw string, max int) []string {
	var ids []string
	for {
		start := strings.IndexByte(raw, '<')
		if start < 0 {
			break
		}
		end := strings.IndexByte(raw[start:], '>')
		if end < 0 {
			break
		}
		id := raw[start : start+end+1]
		raw = raw[start+end+1:]
		inner := id[1 : len(id)-1]
		if inner == "" || len(id) > 998 || strings.ContainsAny(inner, "<> \t\r\n") || !utf8.ValidString(inner) {
			continue
		}
		ids = append(ids, id)
	}
	switch {
	case max == 1 && len(ids) > 1:
		ids = ids[:1]
	case max > 1 && len(ids) > max:
		ids = append(ids[:1], ids[len(ids)-max+1:]...)
	}
	return ids
}

// ThreadAnchor names the conversation of a message as far as its own headers
// can. With References that is the first entry, the thread root (RFC 5322
// 3.6.4); with neither References nor In-Reply-To it is the message's own
// Message-ID. A message that names only its parent returns parent instead:
// the parent's own conversation is known only to the store.
func ThreadAnchor(references, inReplyTo, messageID string) (key, parent string) {
	if ids := MessageIDs(references, 1); len(ids) == 1 {
		return ids[0], ""
	}
	if ids := MessageIDs(inReplyTo, 1); len(ids) == 1 {
		return "", ids[0]
	}
	if ids := MessageIDs(messageID, 1); len(ids) == 1 {
		return ids[0], ""
	}
	return "", ""
}

// ReplyReferences builds the References field of a reply (RFC 5322 3.6.4): the
// parent's References, or failing that its single In-Reply-To id, followed by
// the parent's Message-ID. When the chain is too long the thread root and the
// newest ids are kept, which is what threading clients rely on.
func ReplyReferences(parentReferences, parentInReplyTo, parentMessageID string) string {
	chain := MessageIDs(parentReferences, 0)
	if len(chain) == 0 {
		chain = MessageIDs(parentInReplyTo, 1)
	}
	chain = append(chain, MessageIDs(parentMessageID, 1)...)
	if len(chain) == 0 {
		return ""
	}
	for len(chain) > 2 && len(strings.Join(chain, " ")) > maxReplyReferencesBytes {
		chain = append(chain[:1], chain[2:]...)
	}
	return strings.Join(chain, " ")
}
