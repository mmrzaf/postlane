package maintenance

import "time"

type CreateResult struct {
	ArchivePath   string
	ManifestPath  string
	SHA256        string
	Bytes         int64
	CreatedAt     time.Time
	PGDumpVersion string
}

type VerifyResult struct {
	ArchivePath      string
	ManifestPath     string
	SHA256           string
	Bytes            int64
	Entries          int
	ManifestPresent  bool
	ManifestMatched  bool
	PGRestoreVersion string
}

type RestoreInput struct {
	ArchivePath           string
	TargetDatabaseURL     string
	Confirmed             bool
	AllowConfiguredTarget bool
}

type RestoreResult struct {
	ArchivePath string
	Target      string
	RestoredAt  time.Time
}
