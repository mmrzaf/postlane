package buildinfo

import "testing"

func TestString(t *testing.T) {
	oldVersion, oldCommit, oldBuiltAt := Version, Commit, BuiltAt
	t.Cleanup(func() {
		Version, Commit, BuiltAt = oldVersion, oldCommit, oldBuiltAt
	})

	Version = "v1.2.3"
	Commit = "0123456789abcdef"
	BuiltAt = "2026-08-14T16:00:00Z"

	want := "postlane v1.2.3 (0123456789ab, 2026-08-14T16:00:00Z)"
	if got := String(); got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}
