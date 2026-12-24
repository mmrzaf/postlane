package mime

import "testing"

func TestExpandEmptyElements(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		`<title/><p>x</p>`:                               `<title></title><p>x</p>`,
		`<STYLE type="text/css" /><p>x`:                  `<style></style><p>x`,
		`<style //><p>x</p>`:                             `<style></style><p>x</p>`,
		`<title/><style/><P>x</P>`:                       `<title></title><style></style><P>x</P>`,
		`<BR/><IMG src="a/b"/>x`:                         `<BR/><IMG src="a/b"/>x`,
		`<title>a <style/> b</title><br/>`:               `<title>a <style/> b</title><br/>`,
		`<!-- <title/> --><a href="<title/>">x</a><br/>`: `<!-- <title/> --><a href="<title/>">x</a><br/>`,
		`<script src=x/>code</script>`:                   `<script src=x/>code</script>`,
		`<br/><p title="cut`:                             `<br/><p title="cut`,
		`no markup`:                                      `no markup`,
	} {
		if got := ExpandEmptyElements(in); got != want {
			t.Errorf("ExpandEmptyElements(%q) = %q, want %q", in, got, want)
		}
	}
}
