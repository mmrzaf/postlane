package mail

import (
	stdmail "net/mail"
	"testing"
)

func TestParseUnsubscribe(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]Unsubscribe{
		"":                                   {},
		"<mailto:leave@lists.example.net>":   {Address: "leave@lists.example.net"},
		"<https://example.net/u?id=1&t=a+b>": {URL: "https://example.net/u?id=1&t=a+b"},
		"(web) <https://example.net/u>, <mailto:leave+7@example.net?subject=leave%20list&body=id%0A7>": {
			Address: "leave+7@example.net", Subject: "leave list", Body: "id\n7", URL: "https://example.net/u",
		},
		"<mailto:leave@example.net?subject=a%0D%0ABcc:%20x@example.net>": {Address: "leave@example.net", Subject: "a Bcc: x@example.net"},
		"<https://example.net/\r\n long>":                                {URL: "https://example.net/long"},
		"<http://example.net/u>":                                         {},
		"<javascript:alert(1)>, <https:///nohost>":                       {},
		"<mailto:a@example.net,b@example.net>":                           {},
		"<mailto:?subject=x>":                                            {},
		"<https://example.net/unclosed":                                  {},
	} {
		if got := ParseUnsubscribe(stdmail.Header{"List-Unsubscribe": {value}}); got != want {
			t.Errorf("%q = %+v, want %+v", value, got, want)
		}
	}
}
