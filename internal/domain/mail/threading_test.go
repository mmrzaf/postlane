package mail

import (
	"fmt"
	"strings"
	"testing"
)

func TestReplyReferences(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, refs, inReplyTo, id, want string
	}{
		{"first reply", "", "", "<a@x>", "<a@x>"},
		{"extends chain", "<root@x> <b@x>", "<b@x>", "<c@x>", "<root@x> <b@x> <c@x>"},
		{"falls back to in-reply-to", "", "<p@x>", "<c@x>", "<p@x> <c@x>"},
		{"no parent id", "<root@x>", "", "", "<root@x>"},
		{"garbage ignored", "junk <bad id> <r@x>", "", "not-an-id", "<r@x>"},
	}
	for _, tc := range cases {
		if got := ReplyReferences(tc.refs, tc.inReplyTo, tc.id); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestReplyReferencesKeepsRootAndNewest(t *testing.T) {
	t.Parallel()
	var refs []string
	for i := range 200 {
		refs = append(refs, fmt.Sprintf("<message-%03d@example.net>", i))
	}
	got := ReplyReferences(strings.Join(refs, " "), "", "<new@example.net>")
	if len(got) > maxReplyReferencesBytes {
		t.Fatalf("length %d exceeds bound", len(got))
	}
	ids := MessageIDs(got, 0)
	if ids[0] != "<message-000@example.net>" || ids[len(ids)-1] != "<new@example.net>" || ids[len(ids)-2] != "<message-199@example.net>" {
		t.Fatalf("chain = %v", ids)
	}
}

func TestMessageIDsKeepsRootAndNewest(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	for i := range 50 {
		fmt.Fprintf(&b, "<m%d@x> ", i)
	}
	ids := MessageIDs(b.String(), 40)
	if len(ids) != 40 || ids[0] != "<m0@x>" || ids[1] != "<m11@x>" || ids[39] != "<m49@x>" {
		t.Fatalf("ids = %v", ids)
	}
	if first := MessageIDs(b.String(), 1); len(first) != 1 || first[0] != "<m0@x>" {
		t.Fatalf("first = %v", first)
	}
}

func TestThreadAnchor(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, refs, inReplyTo, id, key, parent string
	}{
		{"root of references", "<root@x> <b@x>", "<b@x>", "<c@x>", "<root@x>", ""},
		{"parent only", "", "<p@x>", "<c@x>", "", "<p@x>"},
		{"new conversation", "", "", "<c@x>", "<c@x>", ""},
		{"nothing to go on", "", "", "", "", ""},
		{"garbage ignored", "junk", "also junk", "<c@x>", "<c@x>", ""},
	}
	for _, tc := range cases {
		key, parent := ThreadAnchor(tc.refs, tc.inReplyTo, tc.id)
		if key != tc.key || parent != tc.parent {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", tc.name, key, parent, tc.key, tc.parent)
		}
	}
}
