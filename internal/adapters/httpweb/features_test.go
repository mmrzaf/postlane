package httpweb

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"postlane/internal/application/mailbox"
	"postlane/internal/domain/authentication"
)

func TestViewsAcrossFolders(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	starred := c.get("/mail/starred").Body.String()
	if !strings.Contains(starred, "<h1>Starred</h1>") || !strings.Contains(starred, `<span class="folder-tag">Archive</span>`) {
		t.Error("the starred view does not show where each message is")
	}
	inbox := c.get("/mail/inbox?q=plan").Body.String()
	if !strings.Contains(inbox, `href="/mail/all?q=plan"`) || strings.Contains(inbox, `class="folder-tag"`) {
		t.Error("a search in one folder does not offer all mail")
	}
	all := c.get("/mail/all?q=plan").Body.String()
	if !strings.Contains(all, "results in All mail") || strings.Contains(all, ">Search all mail<") {
		t.Error("search over all mail")
	}
	if c.get("/mail/drafts").Code != http.StatusNotFound {
		t.Error("an unknown view must not exist")
	}
}

func TestMessageShowsSenderCheckAndWayOut(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	page := c.get("/messages/" + testMessageID).Body.String()
	for _, want := range []string{"Verified sender", "does not make its content trustworthy", `href="/compose?unsubscribe=` + testMessageID, `/original"`} {
		if !strings.Contains(page, want) {
			t.Errorf("message page lacks %q", want)
		}
	}
	form := c.get("/compose?unsubscribe=" + testMessageID).Body.String()
	for _, want := range []string{`value="leave@example.net"`, `value="leave"`, ">\nunsubscribe</textarea>"} {
		if !strings.Contains(form, want) {
			t.Errorf("unsubscribe form lacks %q", want)
		}
	}
}

func TestOriginalIsShownEscapedAndServedAsAFile(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	page := c.get("/messages/" + testMessageID + "/original").Body.String()
	if !strings.Contains(page, "Subject: &lt;b&gt;Hello&lt;/b&gt;") || strings.Contains(page, "Plain body") {
		t.Error("headers are not shown as text, or the body is shown with them")
	}
	file := c.get("/messages/" + testMessageID + "/original.eml")
	if file.Header().Get("Content-Type") != "message/rfc822" || !strings.HasPrefix(file.Header().Get("Content-Disposition"), "attachment;") ||
		!strings.Contains(file.Header().Get("Content-Security-Policy"), "sandbox") || !strings.HasSuffix(file.Body.String(), "Plain body\r\n") {
		t.Errorf("download headers = %v", file.Header())
	}
}

func TestSendingSaysSoAndLinksToTheCopy(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	if form := c.get("/compose").Body.String(); !strings.Contains(form, `<option value="&#34;Doe, Jane&#34; &lt;jane@example.net&gt;">`) || !strings.Contains(form, `list="people"`) {
		t.Error("the form suggests nobody")
	}
	sent := c.post("/compose", url.Values{"from": {"alice@example.com"}, "to": {"bob@example.net"}, "subject": {"Hi"}, "body": {"Text"}})
	if sent.Code != http.StatusSeeOther {
		t.Fatalf("status=%d", sent.Code)
	}
	list := c.get("/mail/sent").Body.String()
	if !strings.Contains(list, "Message sent.") || !strings.Contains(list, `href="/messages/44444444-4444-4444-8444-444444444444"`) {
		t.Error("the list does not confirm the message")
	}
}

func TestSenderVerdictNeverOverstates(t *testing.T) {
	t.Parallel()
	for dmarc, want := range map[authentication.Result]string{
		"pass": "good", "fail": "bad", "none": "warn", "temperror": "warn", "permerror": "warn",
	} {
		if got := senderVerdict(mailbox.SenderCheck{Domain: "example.net", SPF: "pass", DKIM: "pass", DMARC: dmarc}); got.Class != want {
			t.Errorf("DMARC %s: %+v", dmarc, got)
		}
	}
	if got := senderVerdict(mailbox.SenderCheck{DMARC: "pass"}); got.Class != "bad" {
		t.Errorf("no sender domain: %+v", got)
	}
}

func TestBatchFromAViewReturnsThereAndOffersUndo(t *testing.T) {
	t.Parallel()
	for _, start := range []string{"/mail/all?q=plan", "/mail/starred"} {
		c := signIn(t)
		view := strings.TrimPrefix(strings.Split(start, "?")[0], "/mail/")
		moved := c.post("/mail/batch", url.Values{"action": {"archive"}, "from": {view}, "id": {testMessageID}, "return_to": {start}})
		if moved.Code != http.StatusSeeOther || moved.Header().Get("Location") != start {
			t.Fatalf("%s: status=%d location=%q", start, moved.Code, moved.Header().Get("Location"))
		}
		list := c.get(start).Body.String()
		for _, want := range []string{"Moved 1 message to Archive.", `name="action" value="restore"`, `name="from" value="archive"`} {
			if !strings.Contains(list, want) {
				t.Errorf("%s lacks %q", start, want)
			}
		}
	}
}
