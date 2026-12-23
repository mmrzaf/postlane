//go:build browser

package httpweb

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"

	domainidentity "postlane/internal/domain/identity"
)

// TestBrowserMessageIsolation exercises the real sandbox and sanitizer in
// Chromium. Run it with
//
//	POSTLANE_PLAYWRIGHT_DIR=/path/with/node_modules go test -tags browser -run Browser ./internal/adapters/httpweb
//
// where the directory contains the playwright package. POSTLANE_CHROMIUM may
// point at a Chromium binary.
func TestBrowserMessageIsolation(t *testing.T) {
	playwrightDir := os.Getenv("POSTLANE_PLAYWRIGHT_DIR")
	if playwrightDir == "" {
		t.Fatal("POSTLANE_PLAYWRIGHT_DIR is required for browser tests")
	}

	var pixel, landing atomic.Int64
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pixel":
			pixel.Add(1)
		case "/landing":
			landing.Add(1)
			_, _ = w.Write([]byte("<!doctype html><title>landing</title>landing"))
		case "/__hits":
			w.Header().Set("Access-Control-Allow-Origin", "*")
			_ = json.NewEncoder(w).Encode(map[string]int64{"pixel": pixel.Load(), "landing": landing.Load()})
		}
	}))
	defer external.Close()

	webMessageHTML = `<meta http-equiv="refresh" content="0;url=` + external.URL + `/landing">` +
		`<base href="` + external.URL + `/"><script>alert(1);top.document.title='pwned'</script>` +
		`<p id="marker" onclick="alert(2)">Hello</p><img src="` + external.URL + `/pixel">` +
		`<a id="ext" href="` + external.URL + `/landing" target="_top">external</a>` +
		`<a id="bad" href="/mail/trash">relative</a><a href="javascript:alert(3)">js</a>` +
		`<form action="/mail/trash/empty" method="post"><button>x</button></form><iframe src="` + external.URL + `/landing"></iframe>`

	server, handler := newWebTestServer(t)
	login, err := server.auth.Login(context.Background(), "alice", "secret-password", "", "test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	app := httptest.NewServer(handler)
	defer app.Close()

	cmd := exec.Command("node", "testdata/browser/isolation.mjs")
	cmd.Env = append(os.Environ(),
		"PLAYWRIGHT_DIR="+playwrightDir, "BASE="+app.URL, "EXT="+external.URL,
		"COOKIE_NAME="+sessionCookieName, "TOKEN="+login.SessionToken,
		"MESSAGE_ID=11111111-1111-4111-8111-111111111111", "CHROMIUM="+os.Getenv("POSTLANE_CHROMIUM"))
	output, err := cmd.CombinedOutput()
	t.Logf("%s", output)
	if err != nil {
		t.Fatalf("browser checks failed: %v", err)
	}
}

// TestBrowserUI runs axe (WCAG 2.2 AA) and layout/keyboard checks over the main
// pages at desktop and phone widths. POSTLANE_AXE must name axe.min.js;
// POSTLANE_SHOTS, when set, receives full-page screenshots.
func TestBrowserUI(t *testing.T) {
	playwrightDir, axe := os.Getenv("POSTLANE_PLAYWRIGHT_DIR"), os.Getenv("POSTLANE_AXE")
	if playwrightDir == "" || axe == "" {
		t.Fatal("POSTLANE_PLAYWRIGHT_DIR and POSTLANE_AXE are required for browser tests")
	}
	webMessageHTML = `<p>Hello</p>`
	server, handler := newWebTestServerFor(t, testBrand, domainidentity.RoleAdmin)
	server.cfg.AdminMFAOptional = true
	login, err := server.auth.Login(context.Background(), "alice", "secret-password", "", "test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	app := httptest.NewServer(handler)
	defer app.Close()

	cmd := exec.Command("node", "testdata/browser/ui.mjs")
	cmd.Env = append(os.Environ(),
		"PLAYWRIGHT_DIR="+playwrightDir, "BASE="+app.URL, "AXE="+axe, "SHOTS="+os.Getenv("POSTLANE_SHOTS"),
		"COOKIE_NAME="+sessionCookieName, "TOKEN="+login.SessionToken,
		"MESSAGE_ID=11111111-1111-4111-8111-111111111111", "CHROMIUM="+os.Getenv("POSTLANE_CHROMIUM"))
	output, err := cmd.CombinedOutput()
	t.Logf("%s", output)
	if err != nil {
		t.Fatalf("ui checks failed: %v", err)
	}
}
