package mime

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTextFromHTML(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, in, want string }{
		{"paragraphs", `<p>Hello <b>world</b></p><p>Second</p>`, "Hello world\nSecond"},
		{"inline elements keep word boundaries", `foo<b>bar</b> <i>baz</i>`, "foobar baz"},
		{"leading space inside inline element", `foo<b> bar</b>`, "foo bar"},
		{"head and entities", `<html><head><title>T</title><style>p{}</style></head><body>Hi&nbsp;there &amp; you</body></html>`, "Hi there & you"},
		{"line breaks", `Line one<br>Line two<br/><br>Line four`, "Line one\nLine two\n\nLine four"},
		{"list", `<ul><li>one</li><li>two</li></ul>`, "• one\n• two"},
		{"table cells", `<table><tr><td>a</td><td>b</td></tr><tr><td>c</td></tr></table>`, "a b\nc"},
		{"nested blocks", `<div><div><div>deep</div></div></div><p></p><p></p><p>after</p>`, "deep\nafter"},
		{"script and svg", `<script>alert(1)</script><svg><text>x</text></svg>ok`, "ok"},
		{"rtl text", `<p dir="rtl">سلام دنیا</p>`, "سلام دنیا"},
		// The HTML5 parser ends an unclosed head at the first body content, so
		// legal but unclosed markup cannot swallow the message.
		{"unclosed head", `<html><head><title>T</title><body><p>Visible</p>`, "Visible"},
		{"unclosed svg", `<svg><circle/>`, ""},
		{"unclosed title", `<title>Subject line`, ""},
		// XML serializers write empty elements this way, and mean them empty.
		{"self-closed title", `<head><title/></head><body><p>Hello</p></body>`, "Hello"},
		{"self-closed style and script", `<head><style/><script src="x"/></head><body><p>Hello</p></body>`, "Hello"},
		{"self-closed object", `<p>before</p><object data="x"/><p>after</p>`, "before\nafter"},
		{"text after unclosed object", `<p>before</p><object><p>after`, "before"},
	}
	for _, tc := range cases {
		if got := TextFromHTML(tc.in); got != tc.want {
			t.Errorf("%s: TextFromHTML(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

func TestTextFromHTMLIsBoundedOnARuneBoundary(t *testing.T) {
	t.Parallel()
	got := TextFromHTML("<p>" + strings.Repeat("ب", MaxDerivedTextBytes) + "</p>")
	if len(got) > MaxDerivedTextBytes || len(got) < MaxDerivedTextBytes-4 {
		t.Fatalf("derived text is %d bytes, want just under %d", len(got), MaxDerivedTextBytes)
	}
	if !utf8.ValidString(got) {
		t.Fatal("derived text was cut inside a rune")
	}
}

func FuzzTextFromHTML(f *testing.F) {
	for _, seed := range []string{
		`<p>Hello <b>world</b></p>`, `<html><head><title>x`, `<svg><p>y`, `<table><td>a<td>b`,
		"<p>\xff\xfe broken</p>", `<ul><li>a<li>b</ul><br><br>`, `<template><p>hidden</template>shown`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		got := TextFromHTML(value)
		if len(got) > MaxDerivedTextBytes {
			t.Fatalf("derived %d bytes, over the bound", len(got))
		}
		if !utf8.ValidString(got) && utf8.ValidString(value) {
			t.Fatalf("valid input produced invalid UTF-8: %q", got)
		}
		if strings.Contains(got, "\n\n\n") && !strings.Contains(strings.ToLower(value), "br") {
			t.Fatalf("blank lines without <br>: %q", got)
		}
	})
}
