package buildinfo

import (
	"fmt"
	"strings"
)

// These values are intentionally variables so release builds can inject them
// with -ldflags without coupling the rest of the application to a build system.
var (
	Version = "source"
	Commit  = "unknown"
	BuiltAt = "unknown"
)

func String() string {
	version := strings.TrimSpace(Version)
	if version == "" {
		version = "source"
	}
	commit := strings.TrimSpace(Commit)
	builtAt := strings.TrimSpace(BuiltAt)

	if commit == "" || commit == "unknown" {
		return "postlane " + version
	}
	if len(commit) > 12 {
		commit = commit[:12]
	}
	if builtAt == "" || builtAt == "unknown" {
		return fmt.Sprintf("postlane %s (%s)", version, commit)
	}
	return fmt.Sprintf("postlane %s (%s, %s)", version, commit, builtAt)
}
