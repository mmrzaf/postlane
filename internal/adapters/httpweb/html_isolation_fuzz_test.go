package httpweb

import (
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// assertIsolated parses sanitizer output with the full HTML5 tree builder, as a
// browser would (foreign content such as svg included), and fails if anything
// active or navigation-controlling is present. Using the tree builder rather
// than the sanitizer's own tokenizer lets it see markup the tokenizer treats as
// raw text.
func assertIsolated(t *testing.T, out string) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(out))
	if err != nil {
		t.Fatalf("parse sanitizer output: %v", err)
	}
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			checkElement(t, n, out)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
}

func checkElement(t *testing.T, n *html.Node, out string) {
	t.Helper()
	tag := n.Data
	// The tree builder always supplies html, head and body; they are not input.
	if tag != "html" && tag != "head" && tag != "body" && (dropWithContent[tag] || dropTag[tag]) {
		t.Fatalf("forbidden element %q survived: %q", tag, out)
	}
	var target, rel string
	for _, attr := range n.Attr {
		k := strings.ToLower(attr.Key)
		if strings.HasPrefix(k, "on") || k == "srcdoc" {
			t.Fatalf("active attribute %q survived: %q", k, out)
		}
		if k == "target" {
			target = attr.Val
		}
		if k == "rel" {
			rel = attr.Val
		}
		if k == "href" && (tag == "a" || tag == "area") {
			if l := strings.ToLower(strings.TrimSpace(attr.Val)); !strings.HasPrefix(l, "http:") && !strings.HasPrefix(l, "https:") && !strings.HasPrefix(l, "mailto:") {
				t.Fatalf("unsafe link %q survived: %q", attr.Val, out)
			}
		}
	}
	if (tag == "a" || tag == "area") && (target != "_blank" || !strings.Contains(rel, "noopener")) {
		t.Fatalf("link not isolated: %q", out)
	}
}

func TestIsolationDropsForeignContentStyleSmuggling(t *testing.T) {
	for _, input := range []string{
		`<svg><style><meta http-equiv=refresh content="0;url=http://evil"><a href="http://e" a="</style>">`,
		`<math><mi><style><img src=x onerror=alert(1)></style></mi></math>`,
		`<svg><svg></svg><style><meta http-equiv=refresh content="0;url=http://evil"></style></svg>`,
		`<style><meta http-equiv=refresh content="0;url=http://evil"></style>`,
	} {
		out := isolateMessageHTML(input, nil).document("")
		assertIsolated(t, out)
		if strings.Contains(out, "<meta") || strings.Contains(out, "onerror") {
			t.Fatalf("input %q kept %q", input, out)
		}
	}
}

func FuzzHTMLIsolation(f *testing.F) {
	for _, seed := range []string{
		"<p>Hello</p>", `<meta http-equiv="refresh" content="0;url=https://evil.example"><p>x</p>`,
		`<base href="https://evil.example/"><img src=x>`, "<META charset=utf-8>", "<<metA>metA>",
		`<a href="javascript:alert(1)" target=_top onclick=x>t</a>`, `<A HREF=" https://ok.example/ ">ok</A>`,
		`<script>alert(1)</script><p>after</p>`, `<form action=/mail/trash/empty><button>go</button></form>`,
		`<style>a>b{color:red}</style>`, `<svg><style><meta http-equiv=refresh content="0;url=http://evil"></style></svg>`, `<a href="/mail/trash">relative</a>`,
		`<style/>p{color:red}`, `<style/><img src=x onerror=alert(1)></style><p>after</p>`, `<style //><p>x</p>`,
		`<svg><title/><style/><script/>alert(1)</script></svg><embed src=x><title/><p onclick=x>after</p>`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 256*1024 {
			t.Skip()
		}
		out := isolateMessageHTML(input, nil).document("")
		assertIsolated(t, out)
		if again := isolateMessageHTML(out, nil).document(""); again != out {
			t.Fatalf("not idempotent:\n first: %q\nsecond: %q", out, again)
		}
	})
}
