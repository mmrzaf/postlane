package delivery

import (
	"context"
	"errors"
	"testing"
)

// refusingStatusRepo fails like PostgreSQL does on text it cannot store.
type refusingStatusRepo struct{ StatusRepository }

func (refusingStatusRepo) MessageStatusByMessageID(context.Context, string, string) (MessageStatus, error) {
	return MessageStatus{}, errors.New("invalid byte sequence")
}

func TestLookupByUnstorableMessageIDFindsNothing(t *testing.T) {
	t.Parallel()
	service := &StatusService{repo: refusingStatusRepo{}}
	for _, id := range []string{"", " ", "a\x00b@example.com", "\xff@example.com"} {
		if _, err := service.MessageStatusByMessageID(context.Background(), "account", id); !errors.Is(err, ErrMessageNotFound) {
			t.Errorf("message id %q: %v, want ErrMessageNotFound", id, err)
		}
	}
}
