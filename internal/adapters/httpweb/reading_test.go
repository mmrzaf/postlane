package httpweb

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"postlane/internal/application/mailbox"
	domainidentity "postlane/internal/domain/identity"
)

func TestMessageTextFoldsHistoryAndKeepsAnswersInPlace(t *testing.T) {
	t.Parallel()
	reply := string(messageText("Fine with me.\r\n\r\nOn Monday, Lee wrote:\r\n> Shall we?\r\n>\r\n> > An older line\r\n\r\n-- \r\nLee\r\n"))
	before, folded, found := strings.Cut(reply, `<details class="quoted">`)
	if !found || !strings.Contains(before, "Fine with me.") || strings.Contains(before, "On Monday") {
		t.Errorf("history is not folded under the answer: %s", reply)
	}
	if !strings.Contains(folded, "On Monday, Lee wrote:") || strings.Count(folded, "<blockquote>") != 2 || strings.Contains(folded, "&gt;") {
		t.Errorf("history = %s", folded)
	}

	inline := string(messageText("> Tuesday?\nYes.\n> At nine?\nTen is better.\n-- \nMina"))
	if strings.Contains(inline, "<details") || strings.Count(inline, "<blockquote>") != 2 || !strings.Contains(inline, `<pre class="signature">Mina</pre>`) {
		t.Errorf("answers between quotes = %s", inline)
	}
	// Our own replies carry the signature above the history.
	if own := string(messageText("Yes.\n\n-- \nMina\n\nOn Monday, Lee wrote:\n> Shall we?")); !strings.Contains(own, `signature">Mina</pre><details`) {
		t.Errorf("signature above the history = %s", own)
	}
	for _, whole := range []string{"> only a quote", "plain", "a -- b\n--- \n1 > 2"} {
		if out := string(messageText(whole)); strings.Contains(out, "<details") {
			t.Errorf("%q was folded: %s", whole, out)
		}
	}
	if out := string(messageText("<script>x</script>\n> <img src=x onerror=y>\n" + strings.Repeat(">", 500) + " deep")); strings.Contains(out, "<script") || strings.Contains(out, "<img") || strings.Count(out, "<blockquote>") > maxQuoteDepth+1 {
		t.Errorf("hostile text = %.300s", out)
	}
}

func TestListRemembersWhereAMessageWasOpened(t *testing.T) {
	t.Parallel()
	position := positionFrom(url.Values{"in": {"all"}, "q": {" from:lee "}, "page": {"3"}}, mailbox.FolderInbox)
	if got := position.MessageURL("id", mailbox.FolderInbox); got != "/messages/id?in=all&page=3&q=from%3Alee#m-id" {
		t.Errorf("message url = %s", got)
	}
	if got := position.ReturnURL("id"); got != "/mail/all?page=3&q=from%3Alee#m-id" {
		t.Errorf("return url = %s", got)
	}
	for _, in := range []string{"", "drafts", "//evil.example"} {
		if got := positionFrom(url.Values{"in": {in}, "q": {"x"}}, mailbox.FolderArchive); got.URL() != "/mail/archive" || got.MessageURL("id", mailbox.FolderArchive) != "/messages/id#m-id" {
			t.Errorf("in=%q: %+v", in, got)
		}
	}
	pane := listPane{Position: position, Page: mailbox.Page{Messages: []mailbox.MessageSummary{{MailboxID: "a"}, {MailboxID: "b"}, {MailboxID: "c"}}}}
	if newer, older := pane.neighbours("a"); newer != "" || !strings.Contains(older, "/messages/b?") {
		t.Errorf("neighbours of the first = %q, %q", newer, older)
	}
	if newer, older := pane.neighbours("elsewhere"); newer != "" || older != "" {
		t.Errorf("a message outside the page has neighbours %q, %q", newer, older)
	}
}

func TestActionsGoOnBesideTheListAndBackWithoutIt(t *testing.T) {
	t.Parallel()
	list := listPosition{View: "inbox", Page: 1}
	if got := (messagePageData{List: listPane{Position: list}, NewerURL: "/newer", OlderURL: "/older"}).NextURL(); got != "/older" {
		t.Errorf("next = %s", got)
	}
	if got := (messagePageData{List: listPane{Position: list}, NewerURL: "/newer"}).NextURL(); got != "/newer" {
		t.Errorf("next after the last = %s", got)
	}
	if got := (messagePageData{List: listPane{Position: list}}).NextURL(); got != "/mail/inbox" {
		t.Errorf("next after the only one = %s", got)
	}
	c := signIn(t)
	page := c.get("/messages/" + testMessageID).Body.String()
	narrow, beside, _ := strings.Cut(page[strings.Index(page, `class="narrow"`):], `class="beside-list"`)
	if !strings.Contains(narrow, `name="return_to" value="/mail/inbox"`) || !strings.Contains(beside, `name="return_to" value="/messages/22222222-2222-4222-8222-222222222222#m-`) {
		t.Error("the two sets of actions do not return where they should")
	}
}

func TestGroupByDateFollowsTheReadersClock(t *testing.T) {
	t.Parallel()
	zone, err := time.LoadLocation("Asia/Tehran")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 3, 2, 0, 30, 0, 0, zone)
	at := func(d time.Duration) mailbox.MessageSummary {
		return mailbox.MessageSummary{ReceivedAt: now.Add(-d).UTC()}
	}
	groups := groupByDate([]mailbox.MessageSummary{
		at(10 * time.Minute), at(time.Hour), at(5 * time.Hour), at(26 * time.Hour), at(4 * 24 * time.Hour), at(9 * 24 * time.Hour), at(90 * 24 * time.Hour),
	}, now, zone)
	var labels []string
	for _, group := range groups {
		labels = append(labels, group.Label)
	}
	if got := strings.Join(labels, "|"); got != "Today|Yesterday|Last 7 days|February|December 2025" {
		t.Errorf("groups = %s", got)
	}
	if len(groups[1].Messages) != 2 {
		t.Errorf("yesterday holds %d messages", len(groups[1].Messages))
	}
}

func TestReplyUnderAMessage(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	path := "/messages/" + testMessageID
	page := c.get(path).Body.String()
	if !strings.Contains(page, `action="`+path+`/reply"`) || !strings.Contains(page, "Reply to Alice") {
		t.Fatal("the message offers no reply")
	}
	back := path + "?in=all&q=plan#m-" + testMessageID
	sent := c.post(path+"/reply", url.Values{"action": {"send"}, "body": {"Fine."}, "return_to": {back}})
	if sent.Code != http.StatusSeeOther || sent.Header().Get("Location") != back {
		t.Fatalf("sent: status=%d location=%q", sent.Code, sent.Header().Get("Location"))
	}
	if after := c.get(path).Body.String(); !strings.Contains(after, "Message sent.") {
		t.Error("the message does not confirm the reply")
	}

	empty := c.post(path+"/reply", url.Values{"action": {"send"}, "body": {" \r\n"}})
	if empty.Code != http.StatusBadRequest || !strings.Contains(empty.Body.String(), "Write something") {
		t.Errorf("empty reply: status=%d", empty.Code)
	}
	open := c.post(path+"/reply", url.Values{"action": {"open"}, "body": {"Half a thought"}, "return_to": {"https://evil.example/"}})
	body := open.Body.String()
	if open.Code != http.StatusOK || !strings.Contains(body, "\nHalf a thought\n") || !strings.Contains(body, `value="Re: Hello"`) || strings.Contains(body, "evil.example") {
		t.Errorf("full form: status=%d", open.Code)
	}
	if missing := c.post("/messages/22222222-2222-4222-8222-222222222222/reply", url.Values{"body": {"x"}}); missing.Code != http.StatusNotFound {
		t.Errorf("reply to a message of another account: status=%d", missing.Code)
	}
	// Signed in again since: the text comes back, nothing is sent.
	c.csrf = "from-an-earlier-sign-in"
	stale := c.post(path+"/reply", url.Values{"action": {"send"}, "body": {"A long letter"}})
	if stale.Code != http.StatusConflict || !strings.Contains(stale.Body.String(), "nothing was sent") || !strings.Contains(stale.Body.String(), "A long letter") {
		t.Errorf("stale reply: status=%d", stale.Code)
	}
}

func TestPulseIsTheOnlyPageOfTheChromeThatCanBeFramed(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	notice := c.get(pulsePath + "?since=1000")
	if notice.Code != http.StatusOK || !strings.Contains(notice.Body.String(), "2 new messages") || notice.Header().Get("Refresh") != "60" {
		t.Fatalf("status=%d refresh=%q", notice.Code, notice.Header().Get("Refresh"))
	}
	policy := notice.Header().Get("Content-Security-Policy")
	if !strings.Contains(policy, "frame-ancestors 'self'") || !strings.Contains(policy, "form-action 'none'") || notice.Header().Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Errorf("policy = %s", policy)
	}
	if inbox := c.get("/mail/inbox").Header(); inbox.Get("X-Frame-Options") != "DENY" || inbox.Get("Refresh") != "" {
		t.Errorf("inbox headers = %v", inbox)
	}
	if bad := c.get(pulsePath + "?since=yesterday"); bad.Code != http.StatusBadRequest {
		t.Errorf("status=%d", bad.Code)
	}
	delete(c.cookies, sessionCookieName)
	if out := c.get(pulsePath + "?since=1000"); out.Code != http.StatusUnauthorized || !strings.Contains(out.Body.String(), `target="_top"`) || out.Header().Get("Refresh") != "" {
		t.Errorf("signed out: status=%d", out.Code)
	}
}

func TestRowButtonActsOnItsRowOnly(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	page := c.get("/mail/inbox").Body.String()
	form := page[strings.Index(page, `class="mail-form"`):]
	if first := form[strings.Index(form, `type="submit"`):]; !strings.HasPrefix(first, `type="submit" formmethod="dialog" hidden`) {
		t.Errorf("Enter in a checkbox would press %.80s", first)
	}
	other := "22222222-2222-4222-8222-222222222222"
	moved := c.post("/mail/batch", url.Values{"one": {"archive:" + testMessageID}, "id": {other}, "from": {"inbox"}, "return_to": {"/mail/inbox"}})
	if moved.Code != http.StatusSeeOther {
		t.Fatalf("status=%d", moved.Code)
	}
	if flash := c.cookies[flashCookieName].Value; !strings.Contains(flash, testMessageID) || strings.Contains(flash, other) {
		t.Errorf("flash = %s", flash)
	}
	if asked := c.post("/mail/batch", url.Values{"one": {"delete:" + testMessageID}, "from": {"trash"}}); asked.Code != http.StatusOK || !strings.Contains(asked.Body.String(), "Delete forever?") {
		t.Errorf("deleting a row did not ask: status=%d", asked.Code)
	}
}

func TestFontsAreServedForGoodAndNothingElseIs(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	font := c.get("/assets/fonts/vazirmatn-5.3.0-arabic.woff2")
	if font.Code != http.StatusOK || font.Header().Get("Content-Type") != "font/woff2" || !strings.Contains(font.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("status=%d headers=%v", font.Code, font.Header())
	}
	for _, path := range []string{"/assets/fonts/", "/assets/fonts/LICENSE-inter.txt", "/assets/fonts/..%2Fapp.css"} {
		if response := c.get(path); response.Code == http.StatusOK {
			t.Errorf("%s: status=%d", path, response.Code)
		}
	}
	// Every typeface the stylesheet names is there.
	css := c.get("/assets/app.css").Body.String()
	for _, part := range strings.Split(css, `url("`)[1:] {
		if name, _, _ := strings.Cut(part, `"`); c.get("/assets/"+name).Code != http.StatusOK {
			t.Errorf("the stylesheet names a missing file %s", name)
		}
	}
}

func TestRefusedAdminFormOpensAsItWasSent(t *testing.T) {
	t.Parallel()
	c := signInAs(t, domainidentity.RoleAdmin)
	refused := c.post("/admin/accounts", url.Values{"username": {"no spaces allowed"}, "display_name": {"New Person"}, "address": {"new@example.com"}, "password": {"a long enough secret"}, "role": {"admin"}})
	body := refused.Body.String()
	for _, want := range []string{`value="no spaces allowed"`, `value="New Person"`, `value="admin" selected`, "Invalid username."} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if refused.Code != http.StatusBadRequest || strings.Contains(body, "a long enough secret") {
		t.Errorf("status=%d, or the password was sent back", refused.Code)
	}
	if strings.Contains(body, `aria-labelledby="new-person-title" popover`) || !strings.Contains(body, `aria-labelledby="new-application-title" popover`) {
		t.Error("the refused form is hidden, or the other one is not")
	}
}

func TestSmallReadingHelpers(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"Report.PDF": "pdf", "a.tar.gz": "archive", "invoice.pdf.exe": "file", "photo": "image"} {
		if got := attachmentKind(name, "image/png"); got != want {
			t.Errorf("attachmentKind(%q) = %q", name, got)
		}
	}
	if got := fileLabel("invoice.pdf.exe", "application/pdf"); got != "" {
		t.Errorf("an unknown type is labelled %q", got)
	}
	if hasThumbnail("a.svg", "image/svg+xml", 100) || hasThumbnail("a.png", "image/png", maxThumbnailBytes+1) || hasThumbnail("a.exe", "image/png", 100) || !hasThumbnail("a.png", "image/png", 100) {
		t.Error("thumbnails")
	}
	for want, to := range map[string][]string{
		"me, Lee":            {"Me <me@example.com>", "Lee <lee@example.net>"},
		"me, Lee and 2 more": {"me@example.com", "Lee <lee@example.net>", "a@example.net", "b@example.net"},
	} {
		if got := addresseeSummary(to, nil, "me@example.com"); got != want {
			t.Errorf("addresseeSummary = %q, want %q", got, want)
		}
	}
	for duration, want := range map[time.Duration]string{45 * time.Second: "45 s", 90 * time.Minute: "1 h 30 min", 30 * time.Hour: "1 day", 100 * time.Hour: "4 days"} {
		if got := formatDuration(duration); got != want {
			t.Errorf("formatDuration(%s) = %q", duration, got)
		}
	}
}
