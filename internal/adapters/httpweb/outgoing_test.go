package httpweb

import (
	"strings"
	"testing"
)

func TestSignOffCarriesTheBrandOnlyWhenNamed(t *testing.T) {
	t.Parallel()
	plain, _ := newWebTestServer(t)
	brand := testBrand
	brand.Name, brand.Named = "Acme", true
	branded, _ := newWebTestServerBranded(t, brand)
	for _, tc := range []struct {
		server                *Server
		name, signature, want string
	}{
		{plain, "Alice", "", ""},
		{plain, "Alice", "Alice\r\nSupport", "Alice\nSupport"},
		{branded, "Alice", "", "Alice\nAcme · example.com"},
		{branded, "Alice", "Alice\nSupport", "Alice\nSupport\nAcme · example.com"},
	} {
		if got := tc.server.signOff(tc.name, tc.signature); got != tc.want {
			t.Errorf("signOff(%q, %q) = %q, want %q", tc.name, tc.signature, got, tc.want)
		}
	}
}

func TestMessageHTMLSaysWhatTheTextSays(t *testing.T) {
	t.Parallel()
	signOff := "Alice\n\nAcme · example.com"
	body := strings.ReplaceAll("Hi <b>Bob</b>,\nsee https://example.net/a?b=1&c=2.\n\nسلام\n"+withSignature(signOff, "On 1 Jan, Bob wrote:\n> first\n>\n> > older\n> last\n"), "\n", "\r\n")
	html := messageHTML(body, signOff, "#336699")
	for _, want := range []string{
		"Hi &lt;b&gt;Bob&lt;/b&gt;,<br>",
		`<a href="https://example.net/a?b=1&amp;c=2"`,
		`<p dir="auto" style="margin:0 0 1em">سلام</p>`,
		"background:#336699",
		"Alice<br>\n<br>\nAcme · example.com</div>",
		"On 1 Jan, Bob wrote:",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("html lacks %q:\n%s", want, html)
		}
	}
	if strings.Count(html, "<blockquote") != 2 || strings.Count(html, "</blockquote>") != 2 {
		t.Errorf("quotes are not nested as written:\n%s", html)
	}
	if strings.Contains(html, ">-- <") || strings.Contains(html, "<img") {
		t.Error("the separator or an image reached the HTML form")
	}
}

func TestMessageHTMLHandlesEditedSignOffAndDeepQuotes(t *testing.T) {
	t.Parallel()
	html := messageHTML("Text\n\n-- \nAlice, on the road\n\nafter", "Alice", "#336699")
	if !strings.Contains(html, "Alice, on the road</div>") || !strings.Contains(html, ">after</p>") {
		t.Errorf("edited sign-off:\n%s", html)
	}
	if html := messageHTML("Text\n\n-- \nnot mine", "", "#336699"); strings.Contains(html, "#336699") {
		t.Error("a message without a sign-off got one")
	}
	if deep := messageHTML(strings.Repeat(">", 100_000), "", "#336699"); strings.Count(deep, "<blockquote") > maxQuoteDepth+1 {
		t.Error("quote nesting is not bounded")
	}
}
