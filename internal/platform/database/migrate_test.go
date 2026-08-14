package database

import "testing"

func TestLoadMigrations(t *testing.T) {
	t.Parallel()

	migrations, err := loadMigrations()
	if err != nil {
		t.Fatalf("loadMigrations() error = %v", err)
	}
	if len(migrations) == 0 {
		t.Fatal("expected embedded migrations")
	}

	var last int64
	for _, migration := range migrations {
		if migration.Version <= last {
			t.Fatalf("migrations not strictly sorted: %d after %d", migration.Version, last)
		}
		if migration.Checksum == "" {
			t.Fatalf("migration %d has empty checksum", migration.Version)
		}
		last = migration.Version
	}
}

func TestParseMigrationFilename(t *testing.T) {
	t.Parallel()

	version, name, err := parseMigrationFilename("001_identity.sql")
	if err != nil {
		t.Fatalf("parseMigrationFilename() error = %v", err)
	}
	if version != 1 || name != "identity" {
		t.Fatalf("got version=%d name=%q", version, name)
	}

	if _, _, err := parseMigrationFilename("bad.sql"); err == nil {
		t.Fatal("expected invalid filename error")
	}
}

func TestValidateMigrationSetRejectsDrift(t *testing.T) {
	migrations := []Migration{{Version: 1, Name: "one", Checksum: "aaa"}, {Version: 2, Name: "two", Checksum: "bbb"}}
	if err := validateMigrationSet(migrations, map[int64]string{1: "aaa", 2: "bbb"}, true); err != nil {
		t.Fatalf("valid set rejected: %v", err)
	}
	if err := validateMigrationSet(migrations, map[int64]string{1: "aaa"}, true); err == nil {
		t.Fatal("expected missing migration rejection")
	}
	if err := validateMigrationSet(migrations, map[int64]string{1: "changed", 2: "bbb"}, true); err == nil {
		t.Fatal("expected checksum drift rejection")
	}
	if err := validateMigrationSet(migrations, map[int64]string{1: "aaa", 2: "bbb", 3: "future"}, true); err == nil {
		t.Fatal("expected future migration rejection")
	}
	// Apply mode may have expected migrations missing, but it must still reject
	// unknown/newer versions before modifying the schema.
	if err := validateMigrationSet(migrations, map[int64]string{1: "aaa"}, false); err != nil {
		t.Fatalf("apply-mode missing migration rejected: %v", err)
	}
}
