package mime

import (
	"testing"

	domainmail "postlane/internal/domain/mail"
	"postlane/internal/domain/textutil"
)

func FuzzParser(f *testing.F) {
	seeds := [][]byte{
		[]byte("From: a@example.com\r\nTo: b@example.com\r\nSubject: hi\r\n\r\nhello"),
		[]byte("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhello\r\n--x--\r\n"),
		[]byte("From: \"\xff\" <a\xfe@example.com>\r\nTo: b\xfd@example.com\r\nSubject: \x00\xff\r\nMessage-ID: <\xff@x>\r\nReferences: <\xfe@x>\r\nContent-Type: image/\xff; name=\"\xff.png\"\r\nContent-ID: <\xff>\r\nContent-Disposition: \xff\r\n\r\nhi"),
		[]byte("not-mail"),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	parser, err := NewParser(64 * 1024)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 64*1024 {
			t.Skip()
		}
		// A damaged message is stored too, so its error changes nothing here.
		parsed, _ := parser.Parse(raw)
		for _, value := range storedText(parsed) {
			if textutil.ValidText(value) != value {
				t.Fatalf("PostgreSQL would refuse %q", value)
			}
		}
		for _, a := range parsed.Attachments {
			if len(a.Content) > 64*1024 {
				t.Fatalf("attachment exceeded parser limit: %d", len(a.Content))
			}
		}
	})
}

// storedText is every string of a message that goes into a TEXT column. One
// the database refuses would make the message bounce back forever.
func storedText(parsed domainmail.Parsed) []string {
	values := []string{
		parsed.InternetMessageID, parsed.InReplyTo, parsed.References, parsed.FromHeader, parsed.ReplyToHeader,
		parsed.Subject, parsed.TextBody, parsed.HTMLBody, parsed.DerivedText,
	}
	for _, recipient := range parsed.Recipients {
		values = append(values, recipient.Address)
	}
	for _, a := range parsed.Attachments {
		values = append(values, a.Filename, a.ContentType, a.ContentID, a.Disposition)
	}
	return values
}
