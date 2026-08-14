package maintenance

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

var (
	ErrConfirmationRequired = errors.New("restore confirmation is required")
	ErrArchivePathRequired  = errors.New("backup archive path is required")
	ErrTargetRequired       = errors.New("restore target database URL is required")
)

type Service struct{ backend Backend }

func NewService(backend Backend) (*Service, error) {
	if backend == nil {
		return nil, errors.New("maintenance backend is required")
	}
	return &Service{backend: backend}, nil
}

func (s *Service) Create(ctx context.Context, output string) (CreateResult, error) {
	output = strings.TrimSpace(output)
	if output == "" {
		return CreateResult{}, ErrArchivePathRequired
	}
	result, err := s.backend.Create(ctx, output)
	if err != nil {
		return CreateResult{}, fmt.Errorf("create backup: %w", err)
	}
	return result, nil
}

func (s *Service) Verify(ctx context.Context, archive string) (VerifyResult, error) {
	archive = strings.TrimSpace(archive)
	if archive == "" {
		return VerifyResult{}, ErrArchivePathRequired
	}
	result, err := s.backend.Verify(ctx, archive)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("verify backup: %w", err)
	}
	return result, nil
}

func (s *Service) Restore(ctx context.Context, input RestoreInput) (RestoreResult, error) {
	input.ArchivePath = strings.TrimSpace(input.ArchivePath)
	input.TargetDatabaseURL = strings.TrimSpace(input.TargetDatabaseURL)
	if input.ArchivePath == "" {
		return RestoreResult{}, ErrArchivePathRequired
	}
	if input.TargetDatabaseURL == "" {
		return RestoreResult{}, ErrTargetRequired
	}
	if !input.Confirmed {
		return RestoreResult{}, ErrConfirmationRequired
	}
	result, err := s.backend.Restore(ctx, input)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("restore backup: %w", err)
	}
	return result, nil
}
