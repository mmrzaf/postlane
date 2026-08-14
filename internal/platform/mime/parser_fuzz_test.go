package mime

import "testing"

func FuzzParser(f *testing.F) {
	seeds := [][]byte{
		[]byte("From: a@example.com\r\nTo: b@example.com\r\nSubject: hi\r\n\r\nhello"),
		[]byte("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhello\r\n--x--\r\n"),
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
		parsed, err := parser.Parse(raw)
		if err != nil {
			return
		}
		for _, a := range parsed.Attachments {
			if len(a.Content) > 64*1024 {
				t.Fatalf("attachment exceeded parser limit: %d", len(a.Content))
			}
		}
	})
}
