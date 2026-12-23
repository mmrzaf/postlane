package mail

import (
	stdmail "net/mail"
	"testing"
)

func TestParseReceivedMailboxes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, raw string
		want      []Mailbox
	}{
		{"plain", "ada@example.net", []Mailbox{{"", "ada@example.net"}}},
		{"quoted comma", `"Doe, Jane" <jane@example.net>`, []Mailbox{{"Doe, Jane", "jane@example.net"}}},
		{"unquoted comma", `Doe, Jane <jane@example.net>`, []Mailbox{{"Doe, Jane", "jane@example.net"}}},
		{"address as name", `billing@example.net <billing@example.net>`, []Mailbox{{"billing@example.net", "billing@example.net"}}},
		{"legacy charset", `=?windows-1256?B?48zj5g==?= <a@example.net>`, []Mailbox{{"مجمو", "a@example.net"}}},
		{"unknown charset keeps the address", `=?x-unknown?Q?Hi=FFthere?= <a@example.net>`, []Mailbox{{"Hi\uFFFDthere", "a@example.net"}}},
		{"raw 8-bit name", "Jos\xe9 <jose@example.net>", []Mailbox{{"José", "jose@example.net"}}},
		{"encoded comma", `=?utf-8?Q?M=C3=BCller=2C_Hans?= <hans@example.net>`, []Mailbox{{"Müller, Hans", "hans@example.net"}}},
		{"two authors", `A <a@example.net>, B <b@example.net>`, []Mailbox{{"A", "a@example.net"}, {"B", "b@example.net"}}},
		{"empty group", `undisclosed-recipients:;`, []Mailbox{}},
	}
	for _, tc := range cases {
		got, err := ParseReceivedMailboxes(tc.raw)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if len(got) != len(tc.want) {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s: got %+v, want %+v", tc.name, got[i], tc.want[i])
			}
		}
	}
}

func TestParseReceivedMailboxesRefusesAmbiguousSenders(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"", "nobody", "Jane Doe", "<a@example.net> <b@example.com>",
		"x, <a@example.net> trailing", `One <a@example.net> Two <b@example.com>`, "Jane <not an address>",
	} {
		if got, err := ParseReceivedMailboxes(raw); err == nil {
			t.Errorf("%q parsed as %+v", raw, got)
		}
	}
}

func TestMailboxStringIsReadableAndRoundTrips(t *testing.T) {
	t.Parallel()
	for mailbox, want := range map[Mailbox]string{
		{"", "ada@example.net"}:             "ada@example.net",
		{"Ada Byron", "ada@example.net"}:    "Ada Byron <ada@example.net>",
		{"علی", "ali@example.net"}:          "علی <ali@example.net>",
		{"Doe, Jane", "jane@example.net"}:   `"Doe, Jane" <jane@example.net>`,
		{`Say "hi" \o/`, "s@example.net"}:   `"Say \"hi\" \\o/" <s@example.net>`,
		{"=?utf-8?Q?x?=", "e@example.net"}:  `"=?utf-8?Q?x?=" <e@example.net>`,
		{"a@example.com", "a@example.net"}:  `"a@example.com" <a@example.net>`,
		{"Odd local", `two words@odd.test`}: `Odd local <"two words"@odd.test>`,
	} {
		if got := mailbox.String(); got != want {
			t.Errorf("String(%+v) = %q, want %q", mailbox, got, want)
		}
		parsed, err := ParseMailboxes(mailbox.String())
		if err != nil || len(parsed) != 1 || parsed[0] != mailbox {
			t.Errorf("round trip of %+v = %+v, %v", mailbox, parsed, err)
		}
	}
}

// Whatever a sender writes, what Postlane stores must name the same sender when
// it is read back for a reply.
func FuzzMailboxRoundTrip(f *testing.F) {
	for _, seed := range []string{
		`"Doe, Jane" <jane@example.net>`, `Doe, Jane <jane@example.net>`, `=?utf-8?Q?a=2C_=22b=22?= <c@example.net>`,
		`=?x?Q?=00=0D=0A?= <c@example.net>`, `a:b@example.net,c@example.net;`, `"a\"b"@example.net`, `. <a@example.net>`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		mailboxes, err := ParseReceivedMailboxes(raw)
		if err != nil {
			return
		}
		for _, mailbox := range mailboxes {
			// The address must be one net/mail itself can write and read.
			if _, err := stdmail.ParseAddress((&stdmail.Address{Address: mailbox.Address}).String()); err != nil {
				continue
			}
			parsed, err := ParseMailboxes(mailbox.String())
			if err != nil || len(parsed) != 1 || parsed[0] != mailbox {
				t.Fatalf("%q: %+v stored as %q read back as %+v (%v)", raw, mailbox, mailbox.String(), parsed, err)
			}
		}
	})
}
