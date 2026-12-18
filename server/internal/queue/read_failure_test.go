package queue

import (
	"log/slog"
	"postwerk/internal/store"
	"testing"
	"time"
)

func TestUnreadableQueuedMail(t *testing.T) {
	ctx := t.Context()
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, err := s.Enqueue(ctx, "from@example.test", []string{"to@example.test"}, "missing", 4)
	if err != nil {
		t.Fatal(err)
	}
	q := New(s, nil, nil, slog.Default())
	it, err := s.GetQueueItem(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	q.attempt(ctx, it, Relay{})
	it, err = s.GetQueueItem(ctx, id)
	if err != nil || it.Held || it.Attempts != 1 || it.LastError == nil || !it.NextAttempt.After(time.Now()) {
		t.Fatal("not deferred", err)
	}
	it.CreatedAt = time.Now().Add(-maxAge - time.Hour)
	q.attempt(ctx, it, Relay{})
	it, err = s.GetQueueItem(ctx, id)
	if err != nil || !it.Held {
		t.Fatal("not retained", err)
	}
	if err = s.RetryQueueItem(ctx, id); err != nil {
		t.Fatal(err)
	}
	if due, err := s.DueQueue(ctx); err != nil || len(due) != 1 || due[0].Held {
		t.Fatal("manual retry failed", err)
	}
}
