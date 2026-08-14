package maintenance

import (
	"context"
	"errors"
	"testing"
)

type fakeBackend struct {
	create  string
	verify  string
	restore RestoreInput
}

func (f *fakeBackend) Create(_ context.Context, path string) (CreateResult, error) {
	f.create = path
	return CreateResult{ArchivePath: path}, nil
}
func (f *fakeBackend) Verify(_ context.Context, path string) (VerifyResult, error) {
	f.verify = path
	return VerifyResult{ArchivePath: path}, nil
}
func (f *fakeBackend) Restore(_ context.Context, input RestoreInput) (RestoreResult, error) {
	f.restore = input
	return RestoreResult{ArchivePath: input.ArchivePath}, nil
}

func TestRestoreRequiresExplicitConfirmation(t *testing.T) {
	backend := &fakeBackend{}
	svc, err := NewService(backend)
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Restore(context.Background(), RestoreInput{ArchivePath: "mail.dump", TargetDatabaseURL: "postgres://db/example"})
	if !errors.Is(err, ErrConfirmationRequired) {
		t.Fatalf("error = %v", err)
	}
	if backend.restore.ArchivePath != "" {
		t.Fatal("backend called without confirmation")
	}
}
