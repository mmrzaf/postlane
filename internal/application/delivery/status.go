package delivery

import (
	"context"
	"errors"
	"strings"
	"time"

	domaindelivery "postlane/internal/domain/delivery"
	"postlane/internal/domain/textutil"
)

// RecipientState is what a backend is told about one recipient. The names
// describe what Postlane knows, and stop short of what it cannot know:
// remotely_accepted means the recipient's mail server accepted the message over
// SMTP. It is not inbox placement and not a read receipt.
type RecipientState string

const (
	StateQueued           RecipientState = "queued"
	StateAttempting       RecipientState = "attempting"
	StateDeferred         RecipientState = "deferred"
	StateRemotelyAccepted RecipientState = "remotely_accepted"
	StateFailed           RecipientState = "failed"
	StateExpired          RecipientState = "expired"
	StateDeliveredLocally RecipientState = "delivered_locally"
	// StateUnknown means delivery history for this recipient was purged by
	// retention, so Postlane can no longer say what happened.
	StateUnknown RecipientState = "unknown"
)

// StateFromJobStatus maps a queue job status to the backend-visible state.
func StateFromJobStatus(status domaindelivery.JobStatus) RecipientState {
	switch status {
	case domaindelivery.StatusPending:
		return StateQueued
	case domaindelivery.StatusProcessing:
		return StateAttempting
	case domaindelivery.StatusDeferred:
		return StateDeferred
	case domaindelivery.StatusDelivered:
		return StateRemotelyAccepted
	case domaindelivery.StatusExpired:
		return StateExpired
	default:
		return StateFailed
	}
}

type RecipientStatus struct {
	Address       string
	State         RecipientState
	Attempts      int
	LastSMTPCode  int
	LastResponse  string
	NextAttemptAt *time.Time
	UpdatedAt     time.Time
}

type MessageStatus struct {
	TraceID     string
	MessageID   string
	SubmittedAt time.Time
	Recipients  []RecipientStatus
}

var ErrMessageNotFound = errors.New("message not found")

type StatusRepository interface {
	// Both return ErrMessageNotFound unless the account submitted the message.
	MessageStatus(ctx context.Context, accountID, traceID string) (MessageStatus, error)
	MessageStatusByMessageID(ctx context.Context, accountID, internetMessageID string) (MessageStatus, error)
}

type StatusService struct{ repo StatusRepository }

func NewStatusService(repo StatusRepository) (*StatusService, error) {
	if repo == nil {
		return nil, errors.New("status repository is required")
	}
	return &StatusService{repo: repo}, nil
}

func (s *StatusService) MessageStatus(ctx context.Context, accountID, traceID string) (MessageStatus, error) {
	if textutil.ValidText(traceID) != traceID {
		return MessageStatus{}, ErrMessageNotFound
	}
	return s.repo.MessageStatus(ctx, accountID, traceID)
}

// MessageStatusByMessageID looks a message up by the Message-ID header the
// backend set, which is the one identifier every SMTP client knows. Angle
// brackets are optional.
func (s *StatusService) MessageStatusByMessageID(ctx context.Context, accountID, messageID string) (MessageStatus, error) {
	messageID = strings.TrimSpace(messageID)
	if messageID == "" || textutil.ValidText(messageID) != messageID {
		return MessageStatus{}, ErrMessageNotFound
	}
	if !strings.HasPrefix(messageID, "<") {
		messageID = "<" + messageID + ">"
	}
	return s.repo.MessageStatusByMessageID(ctx, accountID, messageID)
}
