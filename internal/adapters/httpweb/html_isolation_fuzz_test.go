package httpweb

import "testing"

func FuzzHTMLIsolation(f *testing.F) {
	for _, seed := range []string{"<p>Hello</p>", `<meta http-equiv="refresh" content="0;url=https://evil.example"><p>x</p>`, `<base href="https://evil.example/"><img src=x>`, "<META charset=utf-8>", "<<metA>metA>", "<metadata>allowed</metadata>"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 256*1024 {
			t.Skip()
		}
		out := isolateMessageHTML(input)
		if navigationMetadata.MatchString(out) {
			t.Fatalf("navigation metadata survived isolation: %q", out)
		}
	})
}
