package mailbox

import (
	"reflect"
	"testing"
)

func TestParseSearch(t *testing.T) {
	t.Parallel()
	for query, want := range map[string]Search{
		"":                                   {},
		"quarterly plan":                     {Text: "quarterly plan"},
		`"quarterly plan"`:                   {Text: `"quarterly plan"`},
		"from:jane plan":                     {Text: "plan", From: []string{"jane"}},
		`FROM:"Jane Doe" to:sam@example.net`: {From: []string{"Jane Doe"}, To: []string{"sam@example.net"}},
		"subject:a subject:b":                {Subject: []string{"a", "b"}},
		"has:attachment report":              {Text: "report", HasAttachment: true},
		"has:star from: 10:30":               {Text: "has:star from: 10:30"},
		"https://example.net/a":              {Text: "https://example.net/a"},
		`from:"unclosed name`:                {From: []string{"unclosed name"}},
	} {
		if got := ParseSearch(query); !reflect.DeepEqual(got, want) {
			t.Errorf("ParseSearch(%q) = %+v, want %+v", query, got, want)
		}
	}
}
